//! Durable workspace replication. The host checkpoints successful transitions
//! before performing their effects and supplies authenticated transport endpoints.

mod archive;
mod catalog;
mod mirror;
mod pairing;
mod replica;
#[cfg(feature = "wasm")]
pub mod wasm;

use std::{collections::BTreeSet, ops::Bound};

use automerge::{ActorId, AutoCommit, Change, transaction::CommitOptions};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    DEFAULT_SIGNATURE_DOMAIN, WorkspaceAuthority, WorkspaceChangeAuthorizationPayload,
    WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer,
    authority::{WorkspaceDeparture, verify_workspace_departure},
    authorization::admit_workspace_change_candidate,
    blob::{
        BLOB_CHUNK_BYTES, BlobDescriptor, decrypt_blob_chunk, derive_rusty_blob_chunk,
        encrypt_blob_chunk, range::BlobRange,
    },
    causal_admission::{CausalAdmissionPlan, CausalAdmissionStatus},
    public_key_from_seed, public_key_id, sign_json_envelope,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use archive::HistoryBaseline;
pub use meta_mesh_core::AppAuthority;
pub use mirror::{BlindObject, MirrorScope};
pub use pairing::KeeperPolicy;
pub use replica::Changes;

use archive::Archive;
use catalog::Delivery;
use mirror::{BlobUpload, Mirror, MirrorRecord, MirrorUpload};
use pairing::KeeperPairing;
use replica::Replica;

const POLL_MS: u64 = 10_000;
const MAX_ARCHIVE_ROUTE_BYTES: usize = 256 * 1024;

/// Trusted workspace configuration from joining or creating the workspace.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub local_device: String,
    pub local_person: String,
    pub local_access_epoch: u64,
    pub mirror: Option<MirrorScope>,
    pub archive_authority: Option<meta_mesh_core::ScopeAuthoritySnapshot>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Checkpoint {
    policy: String,
    replica: Replica,
    delivery: Delivery,
    mirror: Mirror,
    pending_mirror: BTreeSet<String>,
    baselines: Vec<HistoryBaseline>,
    departure: Option<(String, WorkspaceDeparture)>,
    left: bool,
    keeper: KeeperPairing,
    catalog: BTreeSet<String>,
    recovery: BTreeSet<String>,
    chunk_at: u64,
    poll_at: u64,
    upload_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Event {
    Tick,
    TickPeers,
    TickMirror {
        send: bool,
    },
    PeerRoute {
        endpoint: String,
        handshake: Value,
    },
    PeerFrame {
        endpoint: String,
        handshake: Value,
        id: String,
        frame: Changes,
    },
    PeerAck {
        endpoint: String,
        device: String,
        id: String,
    },
    FlushPeer {
        endpoint: String,
    },
    MirrorSnapshot {
        /// Opaque application archive route for the current verified baseline.
        #[serde(default)]
        route: String,
        #[serde(default)]
        baseline: String,
    },
    MirrorDetached,
    MirrorRekey {
        previous_epoch: u64,
        send: bool,
    },
    MirrorStored {
        id: String,
    },
    MirrorWriteRejected {
        id: String,
    },
    MirrorInventory {
        after: u64,
        entries: Vec<InventoryEntry>,
    },
    MirrorObject {
        sequence: u64,
        object: BlindObject,
    },
    QueueBlob {
        descriptor: BlobDescriptor,
    },
    BlobPlaintext {
        descriptor: BlobDescriptor,
        index: u64,
        bytes: Vec<u8>,
    },
    BlobStored {
        blob_id: String,
        index: u64,
        object_id: String,
    },
    ReadBlobChunk {
        descriptor: BlobDescriptor,
        index: u64,
    },
    BlobCiphertext {
        descriptor: BlobDescriptor,
        index: u64,
        bytes: Vec<u8>,
    },
    Authority {
        snapshot: WorkspaceWriteAuthorizationSnapshot,
    },
    BeginDeparture {
        record: WorkspaceDeparture,
        signer: WorkspaceAuthority,
    },
    HistoryLineage {
        baselines: Vec<HistoryBaseline>,
    },
    KeeperPaired {
        keeper: String,
        policy: KeeperPolicy,
    },
    WorkspaceDiscovered {
        workspace: String,
        created_here: bool,
    },
    WorkspaceRecovered {
        workspace: String,
    },
    KeeperProvisioned {
        keeper: String,
        workspace: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InventoryEntry {
    pub object_id: String,
    pub sequence: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerBatch {
    pub id: String,
    pub frame: Changes,
}

/// Completion events for storage and network effects must come from the host.
/// A peer payload can enter only through PeerFrame or PeerAck.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Effect {
    Invalidate {
        workspace: String,
    },
    SendPeer {
        device: String,
        endpoint: String,
        id: String,
        frame: Changes,
    },
    AckPeer {
        id: String,
    },
    Inventory {
        after: u64,
    },
    GetObject {
        sequence: u64,
        object_id: String,
    },
    PutObject {
        id: String,
        object: BlindObject,
        observed_sequence: u64,
        change_hashes: Vec<String>,
    },
    ReadLocalBlob {
        descriptor: BlobDescriptor,
        index: u64,
        offset: u64,
        length: usize,
    },
    PutChunk {
        descriptor: BlobDescriptor,
        index: u64,
        object_id: String,
        bytes: Vec<u8>,
    },
    GetChunk {
        descriptor: BlobDescriptor,
        index: u64,
        object_id: String,
    },
    VerifiedChunk {
        descriptor: BlobDescriptor,
        index: u64,
        bytes: Vec<u8>,
    },
    Departed {
        record: WorkspaceDeparture,
    },
    RecoverWorkspace {
        workspace: String,
    },
    ProvisionKeeper {
        keeper: String,
        workspace: String,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedCommand {
    pub change: Vec<u8>,
    pub payload: WorkspaceChangeAuthorizationPayload,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Participant {
    pub device_seed: [u8; 32],
    pub identity: WorkspaceAuthority,
    pub grant: Option<meta_mesh_core::WorkspaceGrant>,
    pub automation_operation: Option<meta_mesh_core::AutomationOperationEvidence>,
}

/// A policy instance is local to this engine. Its admission implementation must
/// produce the same result on replay, including after any rejected transition.
pub struct WorkspaceEngine<A: AppAuthority> {
    app: A,
    config: WorkspaceConfig,
    state: Checkpoint,
    archive: Archive,
}

impl<A: AppAuthority> WorkspaceEngine<A>
where
    A::Error: std::fmt::Display,
{
    pub fn new(
        app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
    ) -> Result<Self, String> {
        Self::initialize(app, config, snapshot, None, now_ms)
    }

    /// Initialize from complete signed history retained by an existing replica.
    /// The caller checkpoints the verified result before switching storage or transport.
    pub fn import_signed_history(
        app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        now_ms: u64,
    ) -> Result<Self, String> {
        Self::initialize(app, config, snapshot, Some(proofs), now_ms)
    }

    fn initialize(
        mut app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        proofs: Option<Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>>,
        now_ms: u64,
    ) -> Result<Self, String> {
        if let Some(scope) = &config.mirror {
            scope.validate()?;
        }
        let archive = Archive::default();
        let mut replica = Replica::new(snapshot);
        let from_signed_history = proofs.is_some();
        if let Some(proofs) = proofs {
            replica.import_signed_history(proofs, &mut app, &archive, now_ms)?;
        } else {
            replica.evaluate(&mut app, &archive, now_ms)?;
        }
        let mut state = Checkpoint {
            policy: app.policy_id().into(),
            replica,
            delivery: Delivery::default(),
            mirror: Mirror::default(),
            pending_mirror: BTreeSet::new(),
            baselines: vec![],
            departure: None,
            left: false,
            keeper: KeeperPairing::default(),
            catalog: BTreeSet::new(),
            recovery: BTreeSet::new(),
            poll_at: 0,
            upload_at: 0,
            chunk_at: 0,
        };
        if from_signed_history {
            for frame in state.replica.signed_frames(|_| true)? {
                state.record(frame, None)?;
            }
        }
        Ok(Self {
            app,
            config,
            state,
            archive,
        })
    }

    /// Merge a signed document received in an approved device bootstrap while
    /// retaining this device's pending batches, receipts and mirror cursor.
    pub fn merge_signed_history(
        &mut self,
        document: Vec<u8>,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        self.ensure_writable()?;
        let mut snapshot = self.state.replica.snapshot.clone();
        snapshot.document = document;
        let mut bootstrap = Replica::new(snapshot);
        bootstrap.import_signed_history(proofs, &mut self.app, &self.archive, now_ms)?;
        let mut local =
            AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
        let mut next = self.state.clone();
        let frames =
            bootstrap.signed_frames(|change| local.get_change_by_hash(&change.hash()).is_none())?;
        if frames.is_empty() {
            return Ok(vec![]);
        }
        // The bootstrap frames are in causal order. Admit their union with the
        // local journal once, then retain bounded frames for delivery.
        let (plan, _) =
            next.replica
                .receive_frames(&frames, &mut self.app, &self.archive, now_ms)?;
        for frame in frames {
            next.record(frame, None)?;
        }
        next.resolve_admission(&plan, self.config.mirror.as_ref())?;
        if next.replica.admitted == self.state.replica.admitted {
            return Ok(vec![]);
        }
        self.state = next;
        Ok(vec![self.invalidation()])
    }

    /// Checkpoint bytes are local trusted storage. Restore replays product
    /// admission and verifies the archive lineage with the configured anchor.
    pub fn restore(
        mut app: A,
        config: WorkspaceConfig,
        checkpoint: &[u8],
        now_ms: u64,
    ) -> Result<Self, String> {
        if let Some(scope) = &config.mirror {
            scope.validate()?;
        }
        let mut state: Checkpoint =
            serde_json::from_slice(checkpoint).map_err(|error| error.to_string())?;
        if state.policy != app.policy_id() {
            return Err("Workspace checkpoint policy mismatch".into());
        }
        let archive = Archive::restore(
            &state.baselines,
            config.archive_authority.as_ref(),
            app.policy_id(),
        )?;
        state.replica.evaluate(&mut app, &archive, now_ms)?;
        Ok(Self {
            app,
            config,
            state,
            archive,
        })
    }

    pub fn checkpoint(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&self.state).map_err(|error| error.to_string())
    }

    pub fn admitted_document(&self) -> &[u8] {
        &self.state.replica.admitted
    }

    pub fn project_state(&self) -> Result<A::State, String> {
        self.app
            .project_state(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    pub fn public_projection(&self) -> Result<Option<A::PublicProjection>, String> {
        self.app
            .public_projection(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    pub fn referenced_blobs(&self) -> Result<Option<Vec<BlobDescriptor>>, String> {
        self.app
            .referenced_blobs(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    pub fn verify_blob_reference(&self, descriptor: &BlobDescriptor) -> Result<(), String> {
        if self
            .referenced_blobs()?
            .is_some_and(|files| !files.iter().any(|file| file == descriptor))
        {
            return Err("Blob is not referenced by this workspace".into());
        }
        Ok(())
    }

    pub fn history_lineage(&self) -> &[HistoryBaseline] {
        &self.state.baselines
    }

    pub fn history_baseline_id(&self) -> Option<&str> {
        self.archive
            .verified()
            .map(|basis| basis.envelope().payload.baseline_id.as_str())
    }

    pub fn verify_archived_frontier(&self, baseline: &str, heads: &[String]) -> Result<(), String> {
        let current = self
            .archive
            .verified()
            .ok_or("Workspace has no active archive")?;
        if current.envelope().payload.baseline_id != baseline {
            return Err("Workspace archive is not the requested baseline".into());
        }
        let proof = self
            .state
            .baselines
            .last()
            .ok_or("Workspace archive proof is unavailable")?;
        self.archive.verify_frontier(heads, proof)
    }

    pub fn workspace_id(&self) -> &str {
        &self.state.replica.snapshot.workspace_id
    }
    pub fn mirror_cursor(&self) -> u64 {
        self.state.mirror.cursor
    }
    /// Recheck the transport's signed membership before serving workspace data.
    pub fn verify_peer_access(
        &self,
        endpoint: &str,
        handshake: Value,
        now_ms: u64,
    ) -> Result<(), String> {
        if !self.transfer_allowed() {
            return Err("Workspace transfer access is fenced".into());
        }
        admit_mesh_peer(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            now_ms.into(),
        )?;
        Ok(())
    }

    pub fn verify_peer_blob_range(
        &self,
        endpoint: &str,
        handshake: Value,
        descriptor: &BlobDescriptor,
        signed: &meta_mesh_core::SignedEnvelope<BlobRange>,
        now_ms: u64,
    ) -> Result<std::ops::Range<u64>, String> {
        if !self.transfer_allowed() {
            return Err("Workspace transfer access is fenced".into());
        }
        let range = meta_mesh_core::session_admission::admit_mesh_blob_range(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            now_ms.into(),
            descriptor,
            signed,
        )?;
        self.verify_blob_reference(descriptor)?;
        Ok(range)
    }

    /// Read one retained delivery batch without scheduling a send or advancing a receipt.
    pub fn peer_batch(
        &self,
        endpoint: &str,
        handshake: Value,
        after: Option<&str>,
        now_ms: u64,
    ) -> Result<Option<PeerBatch>, String> {
        self.verify_peer_access(endpoint, handshake, now_ms)?;
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        Ok(self
            .state
            .delivery
            .journal
            .range::<str, _>((start, Bound::Unbounded))
            .next()
            .map(|(id, frame)| PeerBatch {
                id: id.clone(),
                frame: frame.clone(),
            }))
    }

    pub fn peer_endpoints(&self, now_ms: u64) -> Vec<String> {
        self.state
            .delivery
            .preferred_routes(&self.state.replica.snapshot, now_ms)
            .map(|(_, route)| route.endpoint.clone())
            .collect()
    }

    pub fn transfer_allowed(&self) -> bool {
        !self.state.left && !self.fenced()
    }

    pub fn prepare_command(
        &self,
        command: &A::Command,
        person: &str,
        device: &str,
        grant: Option<&meta_mesh_core::WorkspaceGrant>,
        mut options: CommitOptions,
    ) -> Result<PreparedCommand, String> {
        self.ensure_writable()?;
        let mut metadata = match options.message.take() {
            Some(message) => serde_json::from_str::<Value>(&message)
                .ok()
                .and_then(|value| value.as_object().cloned())
                .unwrap_or_else(|| {
                    serde_json::Map::from_iter([("message".into(), Value::String(message))])
                }),
            None => serde_json::Map::new(),
        };
        metadata.insert("kind".into(), "workspace-change-metadata".into());
        metadata.insert("version".into(), 1.into());
        metadata.insert("personId".into(), person.into());
        metadata.insert("deviceId".into(), device.into());
        if let Some(grant) = grant {
            let value = serde_json::to_value(grant).map_err(|error| error.to_string())?;
            let canonical = meta_mesh_core::identity::canonicalize_json(&value)?;
            metadata.insert(
                "authorityGrantHash".into(),
                BASE64.encode(Sha256::digest(canonical.as_bytes())).into(),
            );
        } else {
            metadata.remove("authorityGrantHash");
        }
        options.message = Some(Value::Object(metadata).to_string());
        options.time.get_or_insert(0);
        let change = self
            .app
            .validate_and_encode_command(
                self.admitted_document(),
                &ActorId::from(device.as_bytes()),
                command,
                options,
            )
            .map_err(|error| error.to_string())?;
        let payload = WorkspaceChangeAuthorizationPayload {
            kind: "workspace-changes".into(),
            version: 1,
            workspace_id: self.workspace_id().into(),
            hashes: vec![change.hash().to_string()],
            person_id: person.into(),
            device_id: device.into(),
        };
        Ok(PreparedCommand {
            change: change.raw_bytes().to_vec(),
            payload,
        })
    }

    pub fn submit(
        &mut self,
        command: &A::Command,
        participant: &Participant,
        options: CommitOptions,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        let device = public_key_id(&public_key_from_seed(&participant.device_seed)?)?;
        let prepared = self.prepare_command(
            command,
            &participant.identity.person_id,
            &device,
            participant.grant.as_ref(),
            options,
        )?;
        let signed = sign_json_envelope(
            &participant.device_seed,
            serde_json::to_value(prepared.payload).map_err(|error| error.to_string())?,
            &device,
            DEFAULT_SIGNATURE_DOMAIN,
        )?;
        self.commit_local(
            Changes {
                changes: vec![prepared.change],
                baselines: vec![],
                departure: None,
                proofs: vec![meta_mesh_core::IncomingWorkspaceChangeAuthorization {
                    signed: serde_json::from_value(
                        serde_json::to_value(signed).map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?,
                    public_key: participant.identity.public_key.clone(),
                    certificates: participant.identity.certificates.clone(),
                    grant: participant.grant.clone(),
                    automation_operation: participant.automation_operation.clone(),
                }],
            },
            now_ms,
        )
    }

    /// Admit an application-authored change against the current local workspace.
    pub fn commit_signed_change(
        &mut self,
        change: Vec<u8>,
        proof: meta_mesh_core::IncomingWorkspaceChangeAuthorization,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        let signer = &proof.signed.payload;
        if signer.person_id != self.config.local_person
            || signer.device_id != self.config.local_device
        {
            return Err("Signed local change belongs to another device".into());
        }
        self.commit_local(
            Changes {
                changes: vec![change],
                baselines: vec![],
                departure: None,
                proofs: vec![proof],
            },
            now_ms,
        )
    }

    fn commit_local(&mut self, frame: Changes, now_ms: u64) -> Result<Vec<Effect>, String> {
        self.ensure_writable()?;
        let ([bytes], [proof]) = (frame.changes.as_slice(), frame.proofs.as_slice()) else {
            return Err("Local commit requires one signed change".into());
        };
        let change = Change::try_from(bytes.as_slice()).map_err(|error| error.to_string())?;
        let mut base =
            AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
        if proof.signed.payload.hashes != [change.hash().to_string()]
            || base
                .get_heads()
                .iter()
                .any(|head| !change.deps().contains(head))
            || base.get_change_by_hash(&change.hash()).is_some()
        {
            return Err("Local command no longer extends the admitted workspace".into());
        }
        let mut next = self.state.clone();
        let (plan, _) = next
            .replica
            .receive(&frame, &mut self.app, &self.archive, now_ms)?;
        if admit_workspace_change_candidate(
            proof,
            &next.replica.snapshot,
            &proof.signed.payload.hashes,
            now_ms.into(),
        )?
        .is_empty()
        {
            return Err("Participant does not have current write authority".into());
        }

        if !plan.decisions.iter().any(|decision| {
            decision.hash == change.hash().to_string()
                && matches!(decision.status, CausalAdmissionStatus::Admitted { .. })
        }) {
            return Err("Local workspace command was not admitted".into());
        }
        next.record(frame, self.config.mirror.as_ref())?;
        next.resolve_admission(&plan, self.config.mirror.as_ref())?;
        self.state = next;
        Ok(vec![self.invalidation()])
    }

    pub fn dispatch(&mut self, event: Event, now_ms: u64) -> Result<Vec<Effect>, String> {
        let mut next = self.state.clone();
        let mut effects = vec![];
        let workspace = self.workspace_id().to_owned();
        if self.state.left {
            return if let (
                Event::Tick | Event::TickPeers | Event::TickMirror { .. },
                Some((_, record)),
            ) = (event, &next.departure)
            {
                Ok(vec![Effect::Departed {
                    record: record.clone(),
                }])
            } else {
                Err("Workspace has departed".into())
            };
        }
        // Authority can still move a fenced replica forward. Tick becomes inert
        // while fenced, and every other completion is rejected.
        if self.fenced() && !matches!(event, Event::Authority { .. }) {
            return if matches!(
                event,
                Event::Tick | Event::TickPeers | Event::TickMirror { .. }
            ) {
                Ok(vec![])
            } else {
                Err("Workspace device access is revoked".into())
            };
        }
        let mut archive = None;
        match event {
            Event::Tick => {
                next.schedule_peers(now_ms, &mut effects);
                if self.config.mirror.is_some() {
                    next.schedule_mirror(now_ms, &mut effects, true, false);
                }
            }
            Event::TickPeers => next.schedule_peers(now_ms, &mut effects),
            Event::TickMirror { send } => {
                self.scope()?;
                next.schedule_mirror(now_ms, &mut effects, send, true);
            }
            Event::PeerRoute {
                endpoint,
                handshake,
            } => {
                next.delivery.route(
                    endpoint,
                    handshake,
                    &next.replica.snapshot,
                    now_ms,
                    &self.config.local_device,
                )?;
            }
            Event::PeerFrame {
                endpoint,
                handshake,
                id,
                frame,
            } => {
                self.ensure_writable()?;
                if id != frame.id()? {
                    return Err("Workspace batch ID mismatch".into());
                }
                let peer = admit_mesh_peer(
                    handshake.clone(),
                    &next.replica.snapshot,
                    &endpoint,
                    now_ms.into(),
                )?;
                next.delivery.route(
                    endpoint,
                    handshake,
                    &next.replica.snapshot,
                    now_ms,
                    &self.config.local_device,
                )?;
                if !next.delivery.journal.contains_key(&id) {
                    let before = next.replica.admitted.clone();
                    archive = self.activate_lineage(&mut next, &frame.baselines, now_ms)?;
                    let (mut plan, hashes) = next.replica.receive(
                        &frame,
                        &mut self.app,
                        archive.as_ref().unwrap_or(&self.archive),
                        now_ms,
                    )?;
                    if self.receive_departure(&mut next, frame.departure.as_ref(), now_ms)? {
                        plan = next.replica.evaluate(
                            &mut self.app,
                            archive.as_ref().unwrap_or(&self.archive),
                            now_ms,
                        )?;
                    }
                    let mirror = hashes
                        .iter()
                        .all(|hash| {
                            plan.decisions.iter().any(|decision| {
                                &decision.hash == hash
                                    && matches!(
                                        decision.status,
                                        CausalAdmissionStatus::Admitted { .. }
                                    )
                            })
                        })
                        .then_some(self.config.mirror.as_ref())
                        .flatten();
                    if mirror.is_none() && self.config.mirror.is_some() {
                        next.pending_mirror.insert(id.clone());
                    }
                    next.record(frame, mirror)?;
                    next.resolve_admission(&plan, self.config.mirror.as_ref())?;
                    if before != next.replica.admitted {
                        effects.push(self.invalidation());
                    }
                }
                next.delivery.confirm(&peer.device_id, &id);
                effects.push(Effect::AckPeer { id });
            }
            Event::PeerAck {
                endpoint,
                device,
                id,
            } => {
                let route = next
                    .delivery
                    .routes
                    .get(&device)
                    .and_then(|routes| routes.values().find(|route| route.endpoint == endpoint))
                    .ok_or("ACK has no admitted route")?;
                admit_mesh_peer(
                    route.handshake.clone(),
                    &next.replica.snapshot,
                    &endpoint,
                    now_ms.into(),
                )?;
                next.delivery.confirm(&device, &id);
            }
            Event::FlushPeer { endpoint } => {
                let (device, _) = next
                    .delivery
                    .preferred_routes(&next.replica.snapshot, now_ms)
                    .find(|(_, route)| route.endpoint == endpoint)
                    .ok_or("Workspace peer route is no longer admitted")?;
                effects.extend(next.delivery.next_send(device, &endpoint));
            }
            Event::MirrorSnapshot { baseline, route } => {
                if !route.is_empty() {
                    if self.history_baseline_id() != Some(&baseline)
                        || route.len() > MAX_ARCHIVE_ROUTE_BYTES
                    {
                        return Err("Invalid workspace mirror archive route".into());
                    }
                    next.mirror.archive_route = Some(route);
                }
                next.queue_snapshot(self.scope()?)?;
            }
            Event::MirrorDetached => {
                if self.config.mirror.is_some() {
                    return Err("Workspace mirror scope remains configured".into());
                }
                next.mirror = Mirror::default();
                next.pending_mirror.clear();
                next.poll_at = 0;
                next.upload_at = 0;
                next.chunk_at = 0;
            }
            Event::MirrorRekey {
                previous_epoch,
                send,
            } => {
                let mirror = self.scope()?;
                if mirror.key_epoch <= previous_epoch
                    || !mirror.history.contains_key(&previous_epoch)
                {
                    return Err("Workspace mirror rotation must retain its prior epoch".into());
                }
                next.mirror.outbox.clear();
                next.mirror.in_flight_upload = None;
                next.mirror.uploaded.clear();
                next.mirror.uploaded_blobs.clear();
                for upload in next.mirror.upload_blobs.values_mut() {
                    upload.next = 0;
                }
                next.poll_at = 0;
                next.upload_at = 0;
                next.chunk_at = 0;
                if send {
                    next.queue_snapshot(mirror)?;
                }
            }
            Event::MirrorStored { id } => {
                if next.mirror.outbox.remove(&id).is_some() {
                    if next.mirror.in_flight_upload.as_deref() == Some(id.as_str()) {
                        next.mirror.in_flight_upload = None;
                    }
                    next.mirror.uploaded.insert(id);
                    next.upload_at = 0;
                }
            }
            Event::MirrorWriteRejected { id } => {
                self.scope()?;
                if let Some(upload) = next.mirror.outbox.get_mut(&id) {
                    upload.refresh_required = true;
                    next.poll_at = 0;
                    next.upload_at = 0;
                }
            }
            Event::MirrorInventory { after, entries } => {
                self.scope()?;
                if after == next.mirror.scan_after() {
                    let mut previous = after;
                    if entries.len() > 128 {
                        return Err("Invalid Rusty inventory size".into());
                    }
                    for entry in &entries {
                        if entry.sequence <= previous || !valid_object_id(&entry.object_id) {
                            return Err("Invalid Rusty inventory entry".into());
                        }
                        previous = entry.sequence;
                    }
                    if let Some(entry) = entries.into_iter().next() {
                        effects.push(Effect::GetObject {
                            sequence: entry.sequence,
                            object_id: entry.object_id,
                        });
                    } else if next.mirror.waiting.is_empty() {
                        for upload in next.mirror.outbox.values_mut() {
                            if upload.refresh_required
                                && next.mirror.cursor > upload.observed_sequence
                            {
                                upload.observed_sequence = next.mirror.cursor;
                                upload.refresh_required = false;
                            }
                        }
                    }
                }
            }
            Event::MirrorObject { sequence, object } => {
                self.ensure_writable()?;
                if sequence <= next.mirror.scan_after() {
                    return Ok(effects);
                }
                let (mut frame, baselines, route) = match self.scope()?.open(object)? {
                    MirrorRecord::Delta { frame } => (frame, vec![], None),
                    MirrorRecord::Snapshot {
                        frame,
                        baselines,
                        archive_route,
                    } => (frame, baselines, archive_route),
                };
                let lineage = if baselines.is_empty() {
                    &frame.baselines
                } else {
                    &baselines
                };
                let carries_history = !lineage.is_empty();
                archive = self.activate_lineage(&mut next, lineage, now_ms)?;
                if let Some(route) = route
                    && route.len() <= MAX_ARCHIVE_ROUTE_BYTES
                    && !baselines.is_empty()
                    && baselines.len() == next.baselines.len()
                {
                    next.mirror.archive_route = Some(route);
                }
                let active_archive = archive.as_ref().unwrap_or(&self.archive);
                let had_changes = !frame.changes.is_empty();
                if let Some(basis) = active_archive.verified() {
                    frame.id()?;
                    let active = next
                        .baselines
                        .last()
                        .ok_or("Workspace archive proof is unavailable")?;
                    next.replica.exclude_superseded_mirror_changes(
                        &mut frame,
                        &mut next.mirror.superseded,
                        |hash| {
                            let hash = hash.to_string();
                            hash != basis.envelope().payload.genesis_hash
                                && active_archive.verify_frontier(&[hash], active).is_ok()
                        },
                    )?;
                }
                let before = next.replica.admitted.clone();
                let (mut plan, hashes) =
                    next.replica
                        .receive(&frame, &mut self.app, active_archive, now_ms)?;
                if self.receive_departure(&mut next, frame.departure.as_ref(), now_ms)? {
                    plan = next.replica.evaluate(
                        &mut self.app,
                        archive.as_ref().unwrap_or(&self.archive),
                        now_ms,
                    )?;
                }
                next.mirror.waiting.insert(sequence, hashes);
                next.resolve_admission(&plan, self.config.mirror.as_ref())?;
                let mut frame = frame;
                if carries_history {
                    frame.baselines.clone_from(&next.baselines);
                }
                if !had_changes || !frame.changes.is_empty() || frame.departure.is_some() {
                    next.delivery.journal.entry(frame.id()?).or_insert(frame);
                }
                next.poll_at = 0;
                if archive.is_some() || before != next.replica.admitted {
                    effects.push(self.invalidation());
                }
            }
            Event::QueueBlob { descriptor } => {
                self.ensure_writable()?;
                self.scope()?;
                descriptor.validate()?;
                if !next.mirror.uploaded_blobs.contains(&descriptor.blob_id) {
                    next.mirror
                        .upload_blobs
                        .entry(descriptor.blob_id.clone())
                        .or_insert(BlobUpload {
                            descriptor,
                            next: 0,
                        });
                }
            }
            Event::BlobPlaintext {
                descriptor,
                index,
                bytes,
            } => {
                let scope = self.scope()?;
                if next
                    .mirror
                    .upload_blobs
                    .get(&descriptor.blob_id)
                    .is_some_and(|job| job.next == index && job.descriptor == descriptor)
                {
                    let chunk = derive_rusty_blob_chunk(&scope.key, &descriptor, index)?;
                    let bytes = encrypt_blob_chunk(&chunk, &bytes)?;
                    effects.push(Effect::PutChunk {
                        descriptor,
                        index,
                        object_id: chunk.object_id,
                        bytes,
                    });
                }
            }
            Event::BlobStored {
                blob_id,
                index,
                object_id,
            } => {
                let scope = self.scope()?;
                if let Some(job) = next.mirror.upload_blobs.get(&blob_id) {
                    if derive_rusty_blob_chunk(&scope.key, &job.descriptor, index)?.object_id
                        != object_id
                    {
                        return Err("Rusty blob completion does not match scheduled chunk".into());
                    }
                    next.mirror.chunk_stored(&blob_id, index);
                    next.chunk_at = 0;
                }
            }
            Event::ReadBlobChunk { descriptor, index } => {
                let chunk = derive_rusty_blob_chunk(&self.scope()?.key, &descriptor, index)?;
                effects.push(Effect::GetChunk {
                    descriptor,
                    index,
                    object_id: chunk.object_id,
                });
            }
            Event::BlobCiphertext {
                descriptor,
                index,
                bytes,
            } => {
                let chunk = derive_rusty_blob_chunk(&self.scope()?.key, &descriptor, index)?;
                effects.push(Effect::VerifiedChunk {
                    descriptor,
                    index,
                    bytes: decrypt_blob_chunk(&chunk, &bytes)?,
                });
            }
            Event::Authority { mut snapshot } => {
                let old = &next.replica.snapshot;
                if snapshot.workspace_id != workspace
                    || snapshot.genesis_owner.person_id != old.genesis_owner.person_id
                    || snapshot.genesis_owner.public_key != old.genesis_owner.public_key
                    || snapshot.genesis_epoch != old.genesis_epoch
                    || !preserves(&old.ownership_transfers, &snapshot.ownership_transfers)
                    || !preserves(&old.succession_claims, &snapshot.succession_claims)
                    || !preserves(&old.revocations, &snapshot.revocations)
                    || !preserves(&old.device_revocations, &snapshot.device_revocations)
                    || !preserves(&old.departures, &snapshot.departures)
                {
                    return Err("Workspace authority regressed or changed genesis".into());
                }
                retain_authority_certificates(&mut snapshot.genesis_owner, &old.genesis_owner);
                retain_authority_certificates(
                    &mut snapshot.expected_current_owner,
                    &old.expected_current_owner,
                );
                snapshot.document.clone_from(&old.document);
                next.replica.snapshot = snapshot;
                let plan = next
                    .replica
                    .evaluate(&mut self.app, &self.archive, now_ms)?;
                next.resolve_admission(&plan, self.config.mirror.as_ref())?;
                effects.push(self.invalidation());
            }
            Event::BeginDeparture { record, signer } => {
                self.ensure_writable()?;
                let mut document =
                    AutoCommit::load(&next.replica.admitted).map_err(|error| error.to_string())?;
                let heads: BTreeSet<_> = document
                    .get_heads()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if signer.person_id != self.config.local_person
                    || signer.person_id == next.replica.snapshot.expected_current_owner.person_id
                    || record.payload.access_epoch != self.config.local_access_epoch
                    || record
                        .payload
                        .workspace_heads
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        != heads
                {
                    return Err(
                        "Departure does not cover local membership and final frontier".into(),
                    );
                }
                verify_workspace_departure(&record, &workspace, &signer, now_ms.into())?;
                let mut frame = next.replica.export()?;
                frame.baselines.clone_from(&next.baselines);
                frame.departure = Some(meta_mesh_core::authorization::WorkspaceDepartureEvidence {
                    record: record.clone(),
                    authority: signer,
                });
                let id = frame.id()?;
                if let Some(scope) = &self.config.mirror {
                    next.queue_snapshot_frame(scope, frame.clone())?;
                }
                next.delivery.journal.insert(id.clone(), frame);
                next.departure = Some((id, record));
            }
            Event::HistoryLineage { baselines } => {
                self.ensure_writable()?;
                archive = self.activate_lineage(&mut next, &baselines, now_ms)?;
                if archive.is_some() {
                    let mut frame = next.replica.export()?;
                    frame.baselines.clone_from(&next.baselines);
                    next.record(frame, None)?;
                    if let Some(scope) = &self.config.mirror {
                        next.queue_snapshot(scope)?;
                    }
                    effects.push(self.invalidation());
                }
            }
            Event::KeeperPaired { keeper, policy } => {
                next.keeper.policies.insert(keeper, policy);
            }
            Event::WorkspaceDiscovered {
                workspace,
                created_here,
            } => {
                if next.catalog.insert(workspace.clone()) {
                    if created_here {
                        next.keeper.created(&workspace);
                    }
                    next.recovery.insert(workspace.clone());
                    effects.push(Effect::RecoverWorkspace { workspace });
                }
            }
            Event::WorkspaceRecovered { workspace } => {
                next.recovery.remove(&workspace);
            }
            Event::KeeperProvisioned { keeper, workspace } => {
                next.keeper.provisioned(keeper, workspace)
            }
        }
        if let Some((id, record)) = &next.departure {
            let delivered = if self.config.mirror.is_some() {
                next.mirror.outbox.is_empty() && next.mirror.upload_blobs.is_empty()
            } else {
                next.delivery.has_confirmation(id)
            };
            if delivered {
                effects.push(Effect::Departed {
                    record: record.clone(),
                });
                next.left = true;
            }
        }
        self.state = next;
        if let Some(archive) = archive {
            self.archive = archive;
        }
        Ok(effects)
    }

    fn receive_departure(
        &self,
        next: &mut Checkpoint,
        departure: Option<&meta_mesh_core::authorization::WorkspaceDepartureEvidence>,
        now_ms: u64,
    ) -> Result<bool, String> {
        let Some(departure) = departure else {
            return Ok(false);
        };
        let snapshot = &mut next.replica.snapshot;
        verify_workspace_departure(
            &departure.record,
            &snapshot.workspace_id,
            &departure.authority,
            now_ms.into(),
        )?;
        if departure.authority.person_id == snapshot.expected_current_owner.person_id {
            return Err("Workspace owner must transfer control before departing".into());
        }
        let mut document =
            AutoCommit::load(&next.replica.admitted).map_err(|error| error.to_string())?;
        let admitted: BTreeSet<_> = document
            .get_changes(&[])
            .iter()
            .map(|change| change.hash().to_string())
            .collect();
        if departure
            .record
            .payload
            .workspace_heads
            .iter()
            .any(|head| !admitted.contains(head))
        {
            return Err("Departure snapshot is missing an admitted frontier".into());
        }
        if snapshot.departures.contains(departure) {
            return Ok(false);
        }
        snapshot.departures.push(departure.clone());
        Ok(true)
    }

    fn activate_lineage(
        &mut self,
        next: &mut Checkpoint,
        supplied: &[HistoryBaseline],
        now_ms: u64,
    ) -> Result<Option<Archive>, String> {
        if supplied.is_empty() {
            return Ok(None);
        }
        let count = supplied.len().min(next.baselines.len());
        if supplied[..count]
            .iter()
            .zip(&next.baselines[..count])
            .any(|(offered, current)| {
                offered.signed != current.signed || offered.document != current.document
            })
        {
            return Err("History baseline lineage conflicts with local history".into());
        }
        let additional = &supplied[count..];
        if additional.is_empty() {
            return Ok(None);
        }
        self.activate(next, additional, now_ms).map(Some)
    }

    fn activate(
        &mut self,
        next: &mut Checkpoint,
        additional: &[HistoryBaseline],
        now_ms: u64,
    ) -> Result<Archive, String> {
        let start = next.baselines.len();
        next.baselines.extend_from_slice(additional);
        next.mirror.archive_route = None;
        let trust = self.config.archive_authority.as_ref();
        let policy = self.app.policy_id();
        let first = Archive::restore(&next.baselines[..start + 1], trust, policy)?;
        let mut current =
            AutoCommit::load(&next.replica.admitted).map_err(|error| error.to_string())?;
        let heads: BTreeSet<_> = current
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        let source: BTreeSet<_> = first
            .verified()
            .expect("baseline was supplied")
            .envelope()
            .payload
            .source_heads
            .iter()
            .cloned()
            .collect();
        let earlier: Vec<_> = heads.difference(&source).cloned().collect();
        if !earlier.is_empty() {
            first
                .verify_frontier(&earlier, &additional[0])
                .map_err(|error| {
                    format!("History baseline does not cover the local frontier: {error}")
                })?;
        }
        let archive = if additional.len() == 1 {
            first
        } else {
            Archive::restore(&next.baselines, trust, policy)?
        };
        let basis = archive.verified().expect("baseline was supplied");
        let current_genesis = &basis.envelope().payload.genesis_hash;
        // The signed archive proved it covers the prior journal. Remember its
        // roots so an older Rusty inventory cannot replay that lineage.
        next.mirror.superseded.extend(
            current
                .get_changes(&[])
                .iter()
                .filter(|change| {
                    change.deps().is_empty() && change.hash().to_string() != *current_genesis
                })
                .map(Change::hash),
        );
        for package in &next.baselines[..next.baselines.len() - 1] {
            let envelope: meta_mesh_core::history_baseline::HistoryBaselineEnvelope =
                serde_json::from_slice(&package.signed).map_err(|error| error.to_string())?;
            let genesis = envelope.payload.genesis_hash;
            if genesis != *current_genesis {
                next.mirror.superseded.insert(
                    genesis
                        .parse()
                        .map_err(|_| "Invalid compact history root")?,
                );
            }
        }
        let mut snapshot = next.replica.snapshot.clone();
        snapshot.document = basis.document().to_vec();
        let mut replica = Replica::new(snapshot);
        replica.evaluate(&mut self.app, &archive, now_ms)?;
        next.replica = replica;
        next.delivery.reset_history();
        next.pending_mirror.clear();
        Ok(archive)
    }

    fn scope(&self) -> Result<&MirrorScope, String> {
        self.config
            .mirror
            .as_ref()
            .ok_or_else(|| "Workspace has no Rusty mirror".into())
    }

    fn invalidation(&self) -> Effect {
        Effect::Invalidate {
            workspace: self.workspace_id().into(),
        }
    }

    fn ensure_writable(&self) -> Result<(), String> {
        if self.state.left || self.state.departure.is_some() || self.fenced() {
            return Err("Workspace is fenced for writes".into());
        }
        Ok(())
    }

    fn fenced(&self) -> bool {
        let snapshot = &self.state.replica.snapshot;
        snapshot.device_revocations.iter().any(|entry| {
            entry.record.payload.device_id == self.config.local_device
                && entry.record.payload.person_id == self.config.local_person
        }) || snapshot.revocations.iter().any(|entry| {
            entry.payload.person_id == self.config.local_person
                && entry.payload.epoch >= self.config.local_access_epoch
        }) || snapshot.departures.iter().any(|entry| {
            entry.record.payload.person_id == self.config.local_person
                && entry.record.payload.access_epoch >= self.config.local_access_epoch
        })
    }
}

fn preserves<T: PartialEq>(current: &[T], incoming: &[T]) -> bool {
    current.iter().all(|record| incoming.contains(record))
}

fn retain_authority_certificates(current: &mut WorkspaceAuthority, prior: &WorkspaceAuthority) {
    if current.person_id == prior.person_id && current.public_key == prior.public_key {
        for certificate in &prior.certificates {
            if !current.certificates.contains(certificate) {
                current.certificates.push(certificate.clone());
            }
        }
    }
}

fn valid_object_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

impl Checkpoint {
    fn resolve_admission(
        &mut self,
        plan: &CausalAdmissionPlan,
        scope: Option<&MirrorScope>,
    ) -> Result<(), String> {
        self.mirror.resolve(plan);
        let Some(scope) = scope else {
            return Ok(());
        };
        for id in self.pending_mirror.clone() {
            let frame = &self.delivery.journal[&id];
            let mut ready = true;
            let mut quarantined = false;
            for bytes in &frame.changes {
                let hash = Change::try_from(bytes.as_slice())
                    .map_err(|error| error.to_string())?
                    .hash()
                    .to_string();
                match plan
                    .decisions
                    .iter()
                    .find(|decision| decision.hash == hash)
                    .map(|decision| &decision.status)
                {
                    Some(CausalAdmissionStatus::Admitted { .. }) => (),
                    Some(CausalAdmissionStatus::Quarantined { .. }) => {
                        quarantined = true;
                        ready = false;
                    }
                    _ => ready = false,
                }
            }
            if ready {
                self.record(frame.clone(), Some(scope))?;
            }
            if ready || quarantined {
                self.pending_mirror.remove(&id);
            }
        }
        Ok(())
    }

    fn record(&mut self, frame: Changes, scope: Option<&MirrorScope>) -> Result<(), String> {
        let id = frame.id()?;
        if let Some(scope) = scope {
            if !self.mirror.uploaded.contains(&id) && !self.mirror.outbox.contains_key(&id) {
                self.mirror.outbox.insert(
                    id.clone(),
                    MirrorUpload {
                        object: scope.seal(&MirrorRecord::Delta {
                            frame: frame.clone(),
                        })?,
                        observed_sequence: self.mirror.cursor,
                        change_hashes: frame.change_hashes()?,
                        refresh_required: false,
                    },
                );
            }
        }
        self.delivery.journal.entry(id).or_insert(frame);
        Ok(())
    }

    fn queue_snapshot(&mut self, scope: &MirrorScope) -> Result<(), String> {
        self.queue_snapshot_frame(scope, self.replica.export()?)
    }

    fn queue_snapshot_frame(
        &mut self,
        scope: &MirrorScope,
        mut frame: Changes,
    ) -> Result<(), String> {
        frame.baselines.clear();
        let change_hashes = frame.change_hashes()?;
        let record = MirrorRecord::Snapshot {
            frame,
            baselines: self.baselines.clone(),
            archive_route: self.mirror.archive_route.clone(),
        };
        let object = scope.seal(&record)?;
        let id = format!("snapshot-{}", object.nonce);
        if !self.mirror.uploaded.contains(&id) {
            self.mirror.outbox.insert(
                id,
                MirrorUpload {
                    object,
                    observed_sequence: self.mirror.cursor,
                    change_hashes,
                    refresh_required: false,
                },
            );
        }
        Ok(())
    }

    fn schedule_peers(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        effects.extend(self.delivery.schedule(&self.replica.snapshot, now_ms));
        effects.extend(
            self.recovery
                .iter()
                .map(|workspace| Effect::RecoverWorkspace {
                    workspace: workspace.clone(),
                }),
        );
        for workspace in &self.catalog {
            for keeper in self.keeper.pending(workspace) {
                effects.push(Effect::ProvisionKeeper {
                    keeper: keeper.clone(),
                    workspace: workspace.clone(),
                });
            }
        }
    }

    fn schedule_mirror(&mut self, now_ms: u64, effects: &mut Vec<Effect>, send: bool, poll: bool) {
        if self.departure.is_none() && (poll || now_ms >= self.poll_at) {
            if !poll {
                self.poll_at = now_ms.saturating_add(POLL_MS);
            }
            effects.push(Effect::Inventory {
                after: self.mirror.scan_after(),
            });
        }
        if !send {
            return;
        }
        let next_upload = self
            .mirror
            .in_flight_upload
            .as_ref()
            .and_then(|id| self.mirror.outbox.get_key_value(id))
            .or_else(|| self.mirror.outbox.first_key_value());
        if (poll || now_ms >= self.upload_at)
            && let Some((id, upload)) = next_upload
            && !upload.refresh_required
        {
            self.mirror.in_flight_upload = Some(id.clone());
            self.upload_at = now_ms.saturating_add(POLL_MS);
            effects.push(Effect::PutObject {
                id: id.clone(),
                object: upload.object.clone(),
                observed_sequence: upload.observed_sequence,
                change_hashes: upload.change_hashes.clone(),
            });
        }
        if now_ms >= self.chunk_at
            && let Some(job) = self.mirror.upload_blobs.values().next()
        {
            self.chunk_at = now_ms.saturating_add(POLL_MS);
            let index = job.next;
            effects.push(Effect::ReadLocalBlob {
                descriptor: job.descriptor.clone(),
                index,
                offset: index * BLOB_CHUNK_BYTES as u64,
                length: meta_mesh_core::blob::chunk_plaintext_len(job.descriptor.size, index)
                    .expect("queued chunk exists"),
            });
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
