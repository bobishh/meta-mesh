use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    future::Future,
    ops::Range,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use automerge::transaction::CommitOptions;
use bytes::Bytes;
use futures_lite::{Stream, StreamExt, stream};
use futures_util::stream::FuturesUnordered;
use iroh::EndpointAddr;
use meta_mesh_core::{
    IncomingWorkspaceChangeAuthorization, MAX_TRANSFER_DEADLINE_MS, SignedEnvelope,
    WorkspaceWriteAuthorizationSnapshot,
    blob::{
        BLOB_CHUNK_BYTES, BlobDescriptor,
        bao::decode_peer_chunk,
        chunk_index, decrypt_blob_chunk, derive_rusty_blob_chunk,
        range::{BlobRange, encode_proof_frame},
    },
    public_key_from_seed, public_key_id,
};
use meta_mesh_workspace::{
    AppAuthority, Changes, Effect, Event, Participant, PeerBatch, WorkspaceConfig, WorkspaceEngine,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};

use crate::{
    FileScopeStore, NativeNode, NativeRpcRequest,
    node::{BoxError, NativeRpcResponseStream},
    rusty_workspace::{RustyCheckpointRequired, RustyWorkspaceClient},
};

pub use meta_mesh_core::blob::BlobDescriptor as WorkspaceBlobDescriptor;
pub type GatewayBlobStream<'a> =
    std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, BoxError>> + 'a>>;

const PROTOCOL: &str = "meta-mesh-workspace/1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRequest {
    protocol: String,
    handshake: Value,
    id: String,
    frame: Changes,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerResponse {
    ack: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerPull {
    protocol: String,
    handshake: Value,
    after: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerPullResponse {
    handshake: Value,
    batch: Option<PeerBatch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerProbe {
    protocol: String,
    handshake: Value,
    probe: bool,
}

#[derive(Serialize)]
struct PeerProbeResponse {
    handshake: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    notice: Option<meta_mesh_core::session_admission::WorkspaceAccessNotice>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobRequest {
    protocol: String,
    handshake: Value,
    descriptor: BlobDescriptor,
    range: SignedEnvelope<BlobRange>,
}

type ActiveBlobPeer = (String, NativeRpcResponseStream);

#[derive(Deserialize)]
#[serde(untagged)]
enum RpcRequest {
    Probe(PeerProbe),
    Changes(PeerRequest),
    Pull(PeerPull),
    Blob(BlobRequest),
}

/// One persisted workspace. The file is locked across processes. Application
/// identity secrets are supplied separately from the encrypted replica.
pub struct NativeWorkspaceRunner<A> {
    authority: Box<dyn Fn() -> A + Send + Sync>,
    initial: WorkspaceWriteAuthorizationSnapshot,
    config: WorkspaceConfig,
    handshake: Value,
    node: Arc<NativeNode>,
    addresses: Mutex<BTreeMap<String, EndpointAddr>>,
    rusty: Option<RustyWorkspaceClient>,
    checkpoint: Mutex<Option<Vec<u8>>>,
    file: Arc<FileScopeStore>,
    storage_key: [u8; 32],
    blob_signing_key: Option<[u8; 32]>,
    blob_upload_slots: Semaphore,
    _lease: File,
}

impl<A: AppAuthority> NativeWorkspaceRunner<A>
where
    A::Error: std::fmt::Display,
{
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        authority: impl Fn() -> A + Send + Sync + 'static,
        initial: WorkspaceWriteAuthorizationSnapshot,
        config: WorkspaceConfig,
        handshake: Value,
        node: Arc<NativeNode>,
        rusty: Option<RustyWorkspaceClient>,
        path: &Path,
        storage_key: [u8; 32],
    ) -> Result<Self, BoxError> {
        if node.raw_blobs {
            return Err(
                "Workspace runner requires a scoped Iroh node from NativeNode::start_workspace"
                    .into(),
            );
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("workspace-lock"))?;
        lease.try_lock()?;
        let file = Arc::new(FileScopeStore::new(path));
        let checkpoint = file
            .read()?
            .map(|bytes| decrypt(&storage_key, &initial.workspace_id, &bytes))
            .transpose()?;
        let runner = Self {
            authority: Box::new(authority),
            initial,
            config,
            handshake,
            node,
            rusty,
            checkpoint: Mutex::new(checkpoint.clone()),
            addresses: Mutex::new(BTreeMap::new()),
            file,
            storage_key,
            blob_signing_key: None,
            blob_upload_slots: Semaphore::new(4),
            _lease: lease,
        };
        runner.engine(checkpoint.as_deref())?;
        Ok(runner)
    }

    pub fn with_peer_blob_signing_key(mut self, key: [u8; 32]) -> Result<Self, BoxError> {
        if public_key_id(&public_key_from_seed(&key)?)? != self.config.local_device {
            return Err("Blob signing key does not match the workspace device".into());
        }
        self.blob_signing_key = Some(key);
        Ok(self)
    }

    /// Flushes the persistent blob store before releasing this runner's checkpoint lease.
    /// The caller must release other handles to the node before closing the runner.
    pub async fn close(self) -> Result<(), BoxError> {
        Arc::try_unwrap(self.node)
            .map_err(|_| "Workspace node still has active owners")?
            .close()
            .await
    }

    fn engine(&self, checkpoint: Option<&[u8]>) -> Result<WorkspaceEngine<A>, BoxError> {
        let engine = match checkpoint {
            Some(bytes) => {
                WorkspaceEngine::restore((self.authority)(), self.config.clone(), bytes, now_ms()?)?
            }
            None => WorkspaceEngine::new(
                (self.authority)(),
                self.config.clone(),
                self.initial.clone(),
                now_ms()?,
            )?,
        };
        if engine.workspace_id() != self.initial.workspace_id {
            return Err("Workspace checkpoint scope mismatch".into());
        }
        Ok(engine)
    }

    async fn transition(
        &self,
        apply: impl FnOnce(&mut WorkspaceEngine<A>, u64) -> Result<Vec<Effect>, String>,
    ) -> Result<Vec<Effect>, BoxError> {
        let mut checkpoint = self.checkpoint.lock().await;
        let (effects, bytes) = {
            let mut engine = self.engine(checkpoint.as_deref())?;
            let effects = apply(&mut engine, now_ms()?)?;
            (effects, engine.checkpoint()?)
        };
        self.persist_checkpoint(&mut checkpoint, bytes)?;
        Ok(effects)
    }

    fn persist_checkpoint(
        &self,
        checkpoint: &mut Option<Vec<u8>>,
        bytes: Vec<u8>,
    ) -> Result<(), BoxError> {
        if checkpoint.as_ref() != Some(&bytes) {
            let encrypted = encrypt(&self.storage_key, &self.initial.workspace_id, &bytes)?;
            // Write the file and update the in-memory checkpoint without a cancellation point.
            self.file.write_validated(&encrypted, None, |_, _| Ok(()))?;
            *checkpoint = Some(bytes);
        }
        Ok(())
    }

    /// Seed a new replica with complete write evidence under its configured authority.
    /// An exact retry is allowed. Existing checkpoints are never replaced by imports.
    pub async fn import_signed_history(
        &self,
        document: Vec<u8>,
        proofs: Vec<IncomingWorkspaceChangeAuthorization>,
    ) -> Result<(), BoxError> {
        let mut checkpoint = self.checkpoint.lock().await;
        let mut snapshot = self.initial.clone();
        snapshot.document = document;
        let engine = WorkspaceEngine::import_signed_history(
            (self.authority)(),
            self.config.clone(),
            snapshot,
            proofs,
            now_ms()?,
        )?;
        let bytes = engine.checkpoint()?;
        if checkpoint
            .as_ref()
            .is_some_and(|existing| existing != &bytes)
        {
            return Err("Workspace checkpoint already contains a different state".into());
        }
        self.persist_checkpoint(&mut checkpoint, bytes)
    }

    pub async fn dispatch(&self, event: Event) -> Result<Vec<Effect>, BoxError> {
        self.transition(|engine, now| engine.dispatch(event, now))
            .await
    }

    pub async fn register_peer(
        &self,
        address: EndpointAddr,
        handshake: Value,
    ) -> Result<(), BoxError> {
        let endpoint = address.id.to_string();
        self.dispatch(Event::PeerRoute {
            endpoint: endpoint.clone(),
            handshake,
        })
        .await?;
        self.node.authorize_peer(address.id.clone());
        self.addresses.lock().await.insert(endpoint, address);
        Ok(())
    }

    /// Fetch current workspace batches from a provisioned Iroh address. Each
    /// response is admitted against its signed route before the address is saved.
    pub async fn pull_peer(&self, address: EndpointAddr) -> Result<Vec<Effect>, BoxError> {
        let endpoint = address.id.to_string();
        let mut after = None;
        let mut received = Vec::new();
        loop {
            self.ensure_current().await?;
            let request = PeerPull {
                protocol: PROTOCOL.into(),
                handshake: self.handshake.clone(),
                after: after.clone(),
            };
            let response = self
                .node
                .request(
                    address.clone(),
                    &serde_json::to_vec(&request)?,
                    Duration::from_secs(15),
                )
                .await?;
            let response: PeerPullResponse = serde_json::from_slice(&response)?;
            let Some(batch) = response.batch else {
                self.register_peer(address, response.handshake).await?;
                received.retain(|effect| {
                    !matches!(effect, Effect::AckPeer { .. } | Effect::Invalidate { .. })
                });
                received.push(Effect::Invalidate {
                    workspace: self.initial.workspace_id.clone(),
                });
                return Ok(received);
            };
            if after
                .as_ref()
                .is_some_and(|cursor: &String| batch.id.as_str() <= cursor.as_str())
            {
                return Err("Workspace peer cursor did not advance".into());
            }
            after = Some(batch.id.clone());
            received.extend(
                self.dispatch(Event::PeerFrame {
                    endpoint: endpoint.clone(),
                    handshake: response.handshake,
                    id: batch.id,
                    frame: batch.frame,
                    retain_departure_receipt: false,
                })
                .await?,
            );
        }
    }

    pub fn replace_handshake(&mut self, handshake: Value) {
        self.handshake = handshake;
    }

    pub async fn submit(
        &self,
        command: &A::Command,
        participant: &Participant,
        options: CommitOptions,
    ) -> Result<Vec<Effect>, BoxError> {
        self.transition(|engine, now| engine.submit(command, participant, options, now))
            .await
    }

    pub async fn read_projection(&self) -> Result<A::State, BoxError> {
        Ok(self
            .engine(self.checkpoint.lock().await.as_deref())?
            .project_state()?)
    }

    pub async fn read_public_projection(&self) -> Result<Option<A::PublicProjection>, BoxError> {
        Ok(self
            .engine(self.checkpoint.lock().await.as_deref())?
            .public_projection()?)
    }

    async fn ensure_current(&self) -> Result<(), BoxError> {
        if !self
            .engine(self.checkpoint.lock().await.as_deref())?
            .transfer_allowed()
        {
            return Err("Workspace transfer access is fenced".into());
        }
        Ok(())
    }

    pub async fn handle_rpc(&self, request: NativeRpcRequest) -> Result<Vec<Effect>, BoxError> {
        let wire = match serde_json::from_slice(request.payload())? {
            RpcRequest::Changes(wire) => wire,
            RpcRequest::Probe(wire) => {
                if wire.protocol != PROTOCOL || !wire.probe {
                    return Err("Invalid workspace presence probe".into());
                }
                let endpoint = request.remote_endpoint_id().to_string();
                let checkpoint = self.checkpoint.lock().await;
                let engine = self.engine(checkpoint.as_deref())?;
                let now = now_ms()?;
                let notice = match engine.verify_peer_access(&endpoint, wire.handshake.clone(), now)
                {
                    Ok(_) => None,
                    Err(error) => Some(
                        engine
                            .peer_access_notice(&endpoint, wire.handshake, now)?
                            .ok_or(error)?,
                    ),
                };
                request.respond(serde_json::to_vec(&PeerProbeResponse {
                    handshake: self.handshake.clone(),
                    notice,
                })?)?;
                return Ok(vec![]);
            }
            RpcRequest::Pull(wire) => {
                if wire.protocol != PROTOCOL {
                    return Err("Unexpected workspace RPC protocol".into());
                }
                let checkpoint = self.checkpoint.lock().await;
                let batch = self.engine(checkpoint.as_deref())?.peer_batch(
                    &request.remote_endpoint_id().to_string(),
                    wire.handshake,
                    wire.after.as_deref(),
                    now_ms()?,
                )?;
                request.respond(serde_json::to_vec(&PeerPullResponse {
                    handshake: self.handshake.clone(),
                    batch,
                })?)?;
                return Ok(vec![]);
            }
            RpcRequest::Blob(wire) => {
                self.serve_blob_range(request, wire).await?;
                return Ok(vec![]);
            }
        };
        if wire.protocol != PROTOCOL {
            return Err("Unexpected workspace RPC protocol".into());
        }
        let endpoint = request.remote_endpoint_id().to_string();
        if !wire.frame.departure_blobs.is_empty() {
            let already_received = {
                let checkpoint = self.checkpoint.lock().await;
                let engine = self.engine(checkpoint.as_deref())?;
                engine.verify_departure_blobs(
                    &endpoint,
                    wire.handshake.clone(),
                    &wire.id,
                    &wire.frame,
                    now_ms()?,
                )?
            };
            if !already_received {
                self.dispatch(Event::PeerRoute {
                    endpoint: endpoint.clone(),
                    handshake: wire.handshake.clone(),
                })
                .await?;
                for descriptor in &wire.frame.departure_blobs {
                    self.cache_blob(descriptor.clone()).await?;
                }
            }
        }
        let effects = self
            .dispatch(Event::PeerFrame {
                endpoint,
                handshake: wire.handshake,
                id: wire.id,
                frame: wire.frame,
                retain_departure_receipt: true,
            })
            .await?;
        let Some(ack) = effects.iter().find_map(|effect| match effect {
            Effect::AckPeer { id, .. } => Some(id.clone()),
            _ => None,
        }) else {
            return Err("Workspace RPC did not produce a durable ACK".into());
        };
        request.respond(serde_json::to_vec(&PeerResponse { ack })?)?;
        Ok(effects)
    }

    /// Drive scheduled effects independently of the Iroh listener. A failed
    /// operation leaves its persisted intent eligible for the engine's next retry.
    pub async fn run<H, F>(&self, hooks: H, report_error: impl Fn(&str)) -> Result<(), BoxError>
    where
        H: Fn(Effect) -> F,
        F: Future<Output = Result<Option<Event>, BoxError>>,
    {
        let inbox = self.node.rpc_inbox();
        let receive = async {
            let mut active = FuturesUnordered::new();
            loop {
                tokio::select! {
                    request = inbox.receive(), if active.len() < 16 => {
                        let Some(request) = request else { break Err::<(), BoxError>("Iroh workspace inbox closed".into()); };
                        let (hooks, report_error) = (&hooks, &report_error);
                        active.push(async move {
                            let effects = self.handle_rpc(request).await?;
                            self.drive(effects, hooks, report_error).await;
                            Ok::<_, BoxError>(())
                        });
                    }
                    result = active.next(), if !active.is_empty() => {
                        if let Some(Err(error)) = result { report_error(&error.to_string()); }
                    }
                }
            }
        };
        let send = async {
            let mut timer = tokio::time::interval(Duration::from_secs(1));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                match self.dispatch(Event::Tick).await {
                    Ok(effects) => self.drive(effects, &hooks, &report_error).await,
                    Err(error) => report_error(&error.to_string()),
                }
            }
        };
        tokio::select! {
            result = receive => result,
            _ = send => Err("Workspace timer stopped".into()),
        }
    }

    pub async fn drive<H, F>(&self, effects: Vec<Effect>, hooks: &H, report_error: &impl Fn(&str))
    where
        H: Fn(Effect) -> F,
        F: Future<Output = Result<Option<Event>, BoxError>>,
    {
        let mut pending = std::collections::VecDeque::from(effects);
        while let Some(effect) = pending.pop_front() {
            let result = async {
                if let Some(event) = self.perform(effect, hooks).await? {
                    pending.extend(self.dispatch(event).await?);
                }
                Ok::<_, BoxError>(())
            }
            .await;
            if let Err(error) = result {
                report_error(&error.to_string());
            }
        }
    }

    async fn perform<H, F>(&self, effect: Effect, hooks: &H) -> Result<Option<Event>, BoxError>
    where
        H: Fn(Effect) -> F,
        F: Future<Output = Result<Option<Event>, BoxError>>,
    {
        match effect {
            Effect::AckPeer { .. } => return Ok(None),
            Effect::Invalidate { .. }
            | Effect::Departed { .. }
            | Effect::SendPeerPayload { .. }
            | Effect::RecoverWorkspace { .. }
            | Effect::ProvisionKeeper { .. } => return hooks(effect).await,
            _ => self.ensure_current().await?,
        }
        let event = match effect {
            Effect::SendPeer {
                device,
                endpoint,
                id,
                frame,
            } => {
                if !self
                    .engine(self.checkpoint.lock().await.as_deref())?
                    .peer_endpoints(now_ms()?)
                    .contains(&endpoint)
                {
                    return Err("Workspace peer route is no longer admitted".into());
                }
                let address = self.address(&endpoint).await?;
                self.node.authorize_peer(address.id.clone());
                let message = PeerRequest {
                    protocol: PROTOCOL.into(),
                    handshake: self.handshake.clone(),
                    id: id.clone(),
                    frame,
                };
                let bytes = self
                    .node
                    .request(
                        address,
                        &serde_json::to_vec(&message)?,
                        Duration::from_secs(15),
                    )
                    .await?;
                let response: PeerResponse = serde_json::from_slice(&bytes)?;
                if response.ack != id {
                    return Err("Iroh workspace ACK does not match batch".into());
                }
                Event::PeerAck {
                    endpoint,
                    device,
                    id,
                }
            }
            Effect::Inventory { after } => Event::MirrorInventory {
                after,
                entries: self.rusty()?.inventory(after).await?,
            },
            Effect::GetObject {
                sequence,
                object_id,
            } => Event::MirrorObject {
                sequence,
                object: self.rusty()?.get_object(&object_id).await?,
            },
            Effect::PutObject {
                id,
                object,
                observed_sequence,
            } => match self.rusty()?.put_object(&object, observed_sequence).await {
                Ok(()) => Event::MirrorStored { id },
                Err(error) if error.is::<RustyCheckpointRequired>() => {
                    Event::MirrorWriteRejected { id }
                }
                Err(error) => return Err(error),
            },
            Effect::ReadLocalBlob {
                descriptor,
                index,
                offset,
                length,
            } => {
                let stream = self
                    .node
                    .blob_store()
                    .read_range(&descriptor.blob_id, offset, length as u64)
                    .await?;
                futures_lite::pin!(stream);
                let mut bytes = Vec::with_capacity(length);
                while let Some(part) = stream.try_next().await? {
                    bytes.extend_from_slice(&part);
                }
                Event::BlobPlaintext {
                    descriptor,
                    index,
                    bytes,
                }
            }
            Effect::PutChunk {
                descriptor,
                index,
                object_id,
                bytes,
            } => {
                let receipt = self.rusty()?.put_chunk(&object_id, &bytes).await?;
                Event::BlobStored {
                    blob_id: descriptor.blob_id,
                    index,
                    object_id,
                    receipt,
                }
            }
            _ => unreachable!("host effects handled above"),
        };
        Ok(Some(event))
    }

    fn rusty(&self) -> Result<&RustyWorkspaceClient, BoxError> {
        Ok(self
            .rusty
            .as_ref()
            .ok_or("Rusty workspace client unavailable")?)
    }

    async fn verify_blob_peer(
        &self,
        endpoint: &str,
        handshake: Value,
        descriptor: &BlobDescriptor,
    ) -> Result<(), BoxError> {
        let engine = self.engine(self.checkpoint.lock().await.as_deref())?;
        engine.verify_peer_access(endpoint, handshake, now_ms()?)?;
        engine.verify_blob_reference(descriptor)?;
        Ok(())
    }

    async fn serve_blob_range(
        &self,
        request: NativeRpcRequest,
        wire: BlobRequest,
    ) -> Result<(), BoxError> {
        if wire.protocol != PROTOCOL {
            return Err("Unexpected workspace RPC protocol".into());
        }
        let _slot = self
            .blob_upload_slots
            .try_acquire()
            .map_err(|_| "Keeper blob stream limit reached")?;
        let endpoint = request.remote_endpoint_id().to_string();
        let (range, _) = self
            .engine(self.checkpoint.lock().await.as_deref())?
            .verify_peer_blob_range(
                &endpoint,
                wire.handshake.clone(),
                &wire.descriptor,
                &wire.range,
                now_ms()?,
            )?;
        let end = chunk_index(range.end - 1) + 1;
        let blob_store = self.node.blob_store();
        let body = stream::try_unfold(chunk_index(range.start), |index| {
            let (endpoint, wire, blob_store) = (&endpoint, &wire, &blob_store);
            async move {
                if index == end {
                    return Ok(None);
                }
                self.verify_blob_peer(endpoint, wire.handshake.clone(), &wire.descriptor)
                    .await?;
                let proof = blob_store.export_bao_chunk(&wire.descriptor, index).await?;
                self.verify_blob_peer(endpoint, wire.handshake.clone(), &wire.descriptor)
                    .await?;
                Ok(Some((encode_proof_frame(proof)?, index + 1)))
            }
        });
        request.respond_stream(body).await
    }

    async fn open_peer_blob_range(
        &self,
        descriptor: &BlobDescriptor,
        range: Range<u64>,
    ) -> Result<(ActiveBlobPeer, Vec<u8>), BoxError> {
        let routes = self
            .engine(self.checkpoint.lock().await.as_deref())?
            .peer_endpoints(now_ms()?);
        let seed = self
            .blob_signing_key
            .as_ref()
            .ok_or("Workspace has no blob signing key")?;
        let index = chunk_index(range.start);
        let signed = BlobRange::sign(
            seed,
            &format!("{:032x}", rand::random::<u128>()),
            &self.initial.workspace_id,
            &self.config.local_person,
            &self.config.local_device,
            descriptor,
            range,
            now_ms()?,
        )?;
        let wire = serde_json::to_vec(&BlobRequest {
            protocol: PROTOCOL.into(),
            handshake: self.handshake.clone(),
            descriptor: descriptor.clone(),
            range: signed,
        })?;
        for endpoint in routes {
            self.ensure_current().await?;
            let address = self.address(&endpoint).await?;
            if let Ok(mut response) = self
                .node
                .request_stream(
                    address,
                    &wire,
                    Duration::from_millis(MAX_TRANSFER_DEADLINE_MS.into()),
                )
                .await
                && let Ok(bytes) = self
                    .read_peer_blob_proof(&endpoint, &mut response, descriptor, index)
                    .await
            {
                return Ok(((endpoint, response), bytes));
            }
        }
        Err("No authorized peer supplied a verified blob chunk".into())
    }

    async fn read_peer_blob_proof(
        &self,
        endpoint: &str,
        response: &mut NativeRpcResponseStream,
        descriptor: &BlobDescriptor,
        index: u64,
    ) -> Result<Vec<u8>, BoxError> {
        let proof = response.read_proof().await?;
        self.ensure_current().await?;
        if !self
            .engine(self.checkpoint.lock().await.as_deref())?
            .peer_endpoints(now_ms()?)
            .iter()
            .any(|peer| peer == endpoint)
        {
            return Err("Blob peer is no longer admitted".into());
        }
        Ok(decode_peer_chunk(descriptor, index, &proof)?)
    }

    async fn address(&self, endpoint: &str) -> Result<EndpointAddr, BoxError> {
        Ok(match self.addresses.lock().await.get(endpoint).cloned() {
            Some(address) => address,
            None => EndpointAddr::new(endpoint.parse()?),
        })
    }

    async fn read_mirrored_chunk(
        &self,
        descriptor: &BlobDescriptor,
        index: u64,
    ) -> Result<Vec<u8>, BoxError> {
        let scope = self
            .config
            .mirror
            .as_ref()
            .ok_or("Workspace has no Rusty mirror")?;
        let rusty = self.rusty()?;
        for key in scope.blob_keys() {
            let chunk = derive_rusty_blob_chunk(key, descriptor, index)?;
            if let Some(ciphertext) = rusty.get_chunk(&chunk.object_id).await? {
                let engine = self.engine(self.checkpoint.lock().await.as_deref())?;
                if !engine.transfer_allowed() {
                    return Err("Workspace transfer access is fenced".into());
                }
                engine.verify_blob_reference(descriptor)?;
                return Ok(decrypt_blob_chunk(&chunk, &ciphertext)?);
            }
        }
        Err("Rusty blob chunk unavailable".into())
    }

    pub async fn store_blob(
        &self,
        descriptor: BlobDescriptor,
        source: impl tokio::io::AsyncRead + Unpin,
    ) -> Result<(), BoxError> {
        self.ensure_current().await?;
        self.node
            .blob_store()
            .put_stream(&descriptor, source)
            .await?;
        if self.config.mirror.is_some() {
            self.dispatch(Event::QueueBlobs {
                descriptors: vec![descriptor],
            })
            .await?;
        }
        Ok(())
    }

    /// Cache an admitted attachment from a remote peer or Rusty, and queue
    /// its verified bytes for mirroring when this runner has a mirror.
    pub async fn cache_blob(&self, descriptor: BlobDescriptor) -> Result<(), BoxError> {
        self.ensure_current().await?;
        if self.node.blob_store().contains(&descriptor).await? {
            return Ok(());
        }
        let source = self
            .read_blob_range(descriptor.clone(), 0, descriptor.size)
            .await?;
        let source = source.map(|result| result.map_err(std::io::Error::other));
        self.store_blob(
            descriptor,
            tokio_util::io::StreamReader::new(Box::pin(source)),
        )
        .await
    }

    /// Keep admitted attachment bytes on this replica while the source peer is reachable.
    pub async fn cache_referenced_blobs(&self) -> Result<(), BoxError> {
        let files = self
            .engine(self.checkpoint.lock().await.as_deref())?
            .referenced_blobs()?
            .unwrap_or_default();
        let mut failure = None;
        for descriptor in files {
            if let Err(error) = self.cache_blob(descriptor).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub async fn read_blob_range(
        &self,
        descriptor: BlobDescriptor,
        offset: u64,
        length: u64,
    ) -> Result<impl Stream<Item = Result<Bytes, BoxError>> + '_, BoxError> {
        descriptor.validate()?;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= descriptor.size)
            .ok_or("Invalid blob range")?;
        self.ensure_current().await?;
        self.engine(self.checkpoint.lock().await.as_deref())?
            .verify_blob_reference(&descriptor)?;
        let local = self
            .node
            .blob_store()
            .read_range(&descriptor.blob_id, offset, length)
            .await;
        Ok(stream::try_unfold(
            (
                offset,
                descriptor,
                local.ok().map(Box::pin),
                None::<ActiveBlobPeer>,
            ),
            move |(offset, descriptor, local, mut peer)| async move {
                if offset == end {
                    return Ok(None);
                }
                self.ensure_current().await?;
                if let Some(mut local) = local {
                    let bytes = local
                        .try_next()
                        .await?
                        .ok_or("Incomplete local blob range")?;
                    return Ok(Some((
                        bytes.clone(),
                        (offset + bytes.len() as u64, descriptor, Some(local), None),
                    )));
                }
                let index = chunk_index(offset);
                let bytes = if let Some((endpoint, response)) = &mut peer {
                    self.read_peer_blob_proof(endpoint, response, &descriptor, index)
                        .await?
                } else if self.rusty.is_some()
                    && let Ok(bytes) = self.read_mirrored_chunk(&descriptor, index).await
                {
                    bytes
                } else {
                    let (opened, bytes) =
                        self.open_peer_blob_range(&descriptor, offset..end).await?;
                    peer = Some(opened);
                    bytes
                };
                let start = (offset % BLOB_CHUNK_BYTES as u64) as usize;
                let count =
                    (bytes.len() - start).min((end - offset).try_into().unwrap_or(usize::MAX));
                if offset + count as u64 == end
                    && let Some((_, response)) = &mut peer
                {
                    response.finish().await?;
                    self.ensure_current().await?;
                }
                Ok(Some((
                    Bytes::from(bytes).slice(start..start + count),
                    (offset + count as u64, descriptor, None, peer),
                )))
            },
        ))
    }
}

fn now_ms() -> Result<u64, BoxError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn encrypt(key: &[u8; 32], workspace: &str, plaintext: &[u8]) -> Result<Vec<u8>, BoxError> {
    let nonce = rand::random::<[u8; 12]>();
    let ciphertext = Aes256Gcm::new(key.into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: workspace.as_bytes(),
            },
        )
        .map_err(|_| "Cannot encrypt workspace checkpoint")?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

fn decrypt(key: &[u8; 32], workspace: &str, data: &[u8]) -> Result<Vec<u8>, BoxError> {
    let (nonce, ciphertext) = data
        .split_at_checked(12)
        .ok_or("Truncated encrypted checkpoint")?;
    Ok(Aes256Gcm::new(key.into())
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: workspace.as_bytes(),
            },
        )
        .map_err(|_| "Workspace checkpoint authentication failed")?)
}
