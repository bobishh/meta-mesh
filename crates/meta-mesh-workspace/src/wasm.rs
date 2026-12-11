//! An application exports its own WasmWorkspace backed by its compiled policy.

use automerge::{AutoCommit, transaction::CommitOptions};
use meta_mesh_core::{
    SignedEnvelope,
    blob::{BlobDescriptor, range::BlobRange},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    AppAuthority, Changes, Effect, Event, HistoryBaseline, Participant, PeerBatch, PreparedCommand,
    WorkspaceConfig, WorkspaceEngine,
};

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request<C> {
    Dispatch {
        event: Event,
        #[serde(default)]
        include_editor_document: bool,
    },
    Submit {
        command: C,
        participant: Box<Participant>,
        message: Option<String>,
    },
    Prepare {
        command: C,
        person: String,
        device: String,
        grant: Option<Box<meta_mesh_core::WorkspaceGrant>>,
        message: Option<String>,
    },
    Commit {
        command: C,
        message: Option<String>,
        frame: Changes,
    },
    CommitSignedChange {
        change: Vec<u8>,
        proof: Box<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        #[serde(default)]
        include_editor_document: bool,
    },
    MergeSignedHistory {
        document: Vec<u8>,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
    },
    Inspect,
    InspectEditor,
    InspectEditorEvidence,
    InspectArchiveSource,
    InspectHistoryLineage,
    InspectPublicProjection,
    VerifyArchivedFrontier {
        baseline: String,
        heads: Vec<String>,
    },
    InspectPeerBatch {
        endpoint: String,
        handshake: serde_json::Value,
        after: Option<String>,
    },
    VerifyPeerBlobRange {
        endpoint: String,
        handshake: serde_json::Value,
        descriptor: BlobDescriptor,
        range: SignedEnvelope<BlobRange>,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum InitialWorkspace {
    Empty {
        empty: meta_mesh_core::WorkspaceWriteAuthorizationSnapshot,
    },
    Retained {
        snapshot: meta_mesh_core::WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
    },
    Genesis(meta_mesh_core::WorkspaceWriteAuthorizationSnapshot),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultFrame<'a, S, P> {
    checkpoint: String,
    effects: Vec<Effect>,
    state: S,
    public_projection: Option<P>,
    rejection: Option<String>,
    transfer_allowed: bool,
    peer_endpoints: Vec<String>,
    prepared: Option<PreparedCommand>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_document: Option<&'a [u8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_heads: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_proofs: Option<&'a [meta_mesh_core::IncomingWorkspaceChangeAuthorization]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_lineage: Option<&'a [HistoryBaseline]>,
    history_baseline_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_source_ready: Option<bool>,
    mirror: Option<MirrorProgress<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_batch: Option<PeerBatch>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MirrorProgress<'a> {
    has_pending_reads: bool,
    has_pending_writes: bool,
    has_pending_blobs: bool,
    uploaded_blobs: &'a std::collections::BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_route: Option<&'a str>,
}

pub fn evaluate<A>(
    app: A,
    config: &str,
    initial_snapshot: &str,
    checkpoint: Option<&str>,
    request: &str,
    now_ms: u64,
) -> Result<String, String>
where
    A: AppAuthority,
    A::Command: DeserializeOwned,
    A::State: Serialize,
    A::PublicProjection: Serialize,
    A::Error: std::fmt::Display,
{
    let config: WorkspaceConfig =
        serde_json::from_str(config).map_err(|error| error.to_string())?;
    let request: Request<A::Command> =
        serde_json::from_str(request).map_err(|error| error.to_string())?;
    let mut engine = match checkpoint {
        Some(checkpoint) => WorkspaceEngine::restore(app, config, checkpoint.as_bytes(), now_ms)?,
        None => match serde_json::from_str(initial_snapshot).map_err(|error| error.to_string())? {
            InitialWorkspace::Empty { mut empty } => {
                empty.document = AutoCommit::new().save();
                WorkspaceEngine::new(app, config, empty, now_ms)?
            }
            InitialWorkspace::Retained { snapshot, proofs } => {
                WorkspaceEngine::import_signed_history(app, config, snapshot, proofs, now_ms)?
            }
            InitialWorkspace::Genesis(snapshot) => {
                WorkspaceEngine::new(app, config, snapshot, now_ms)?
            }
        },
    };
    let public_projection = match request {
        Request::InspectPublicProjection => engine.public_projection()?,
        _ => None,
    };
    let mut prepared = None;
    let mut peer_batch = None;
    let history_len = engine.history_lineage().len();
    let inspect_history = matches!(request, Request::InspectHistoryLineage);
    let inspect_archive_source = matches!(request, Request::InspectArchiveSource);
    let inspect_evidence = matches!(request, Request::InspectEditorEvidence);
    let inspect_editor = matches!(
        request,
        Request::InspectEditor
            | Request::InspectEditorEvidence
            | Request::InspectArchiveSource
            | Request::MergeSignedHistory { .. }
            | Request::CommitSignedChange {
                include_editor_document: true,
                ..
            }
    );
    let project_dispatch = matches!(
        request,
        Request::Dispatch {
            include_editor_document: true,
            ..
        }
    );
    let result = match request {
        Request::Dispatch { event, .. } => engine.dispatch(event, now_ms),
        Request::Submit {
            command,
            participant,
            message,
        } => {
            let options = CommitOptions {
                message,
                time: Some(0),
            };
            engine.submit(&command, &participant, options, now_ms)
        }
        Request::Prepare {
            command,
            person,
            device,
            grant,
            message,
        } => engine
            .prepare_command(
                &command,
                &person,
                &device,
                grant.as_deref(),
                CommitOptions {
                    message,
                    time: Some(0),
                },
            )
            .map(|command| {
                prepared = Some(command);
                vec![]
            }),
        Request::Commit {
            command,
            message,
            frame,
        } => (|| {
            let [proof] = frame.proofs.as_slice() else {
                return Err("Missing local command proof".into());
            };
            let signer = &proof.signed.payload;
            let expected = engine.prepare_command(
                &command,
                &signer.person_id,
                &signer.device_id,
                proof.grant.as_ref(),
                CommitOptions {
                    message,
                    time: Some(0),
                },
            )?;
            if frame.changes != [expected.change] {
                return Err("Signed change differs from the validated command".into());
            }
            engine.commit_local(frame, now_ms)
        })(),
        Request::CommitSignedChange { change, proof, .. } => {
            engine.commit_signed_change(change, *proof, now_ms)
        }
        Request::MergeSignedHistory { document, proofs } => {
            engine.merge_signed_history(document, proofs, now_ms)
        }
        Request::VerifyArchivedFrontier { baseline, heads } => engine
            .verify_archived_frontier(&baseline, &heads)
            .map(|()| vec![]),
        Request::InspectPeerBatch {
            endpoint,
            handshake,
            after,
        } => engine
            .peer_batch(&endpoint, handshake, after.as_deref(), now_ms)
            .map(|batch| {
                peer_batch = batch;
                vec![]
            }),
        Request::VerifyPeerBlobRange {
            endpoint,
            handshake,
            descriptor,
            range,
        } => engine
            .verify_peer_blob_range(&endpoint, handshake, &descriptor, &range, now_ms)
            .map(|_| vec![]),
        Request::Inspect
        | Request::InspectEditor
        | Request::InspectEditorEvidence
        | Request::InspectArchiveSource
        | Request::InspectHistoryLineage
        | Request::InspectPublicProjection => Ok(vec![]),
    };
    let (effects, rejection) = match result {
        Ok(effects) => (effects, None),
        Err(error) => (vec![], Some(error)),
    };
    let editor_document = (inspect_editor
        || project_dispatch
            && effects
                .iter()
                .any(|effect| matches!(effect, Effect::Invalidate { .. })))
    .then(|| engine.admitted_document());
    let editor_heads = editor_document
        .map(|bytes| {
            AutoCommit::load(bytes).map(|mut doc| {
                doc.get_heads()
                    .into_iter()
                    .map(|head| head.to_string())
                    .collect()
            })
        })
        .transpose()
        .map_err(|error| error.to_string())?;
    serde_json::to_string(&ResultFrame {
        checkpoint: String::from_utf8(engine.checkpoint()?).map_err(|error| error.to_string())?,
        effects,
        state: engine.project_state()?,
        public_projection,
        rejection,
        transfer_allowed: engine.transfer_allowed(),
        peer_endpoints: engine.peer_endpoints(now_ms),
        prepared,
        editor_document,
        editor_heads,
        editor_proofs: inspect_evidence.then(|| engine.state.replica.retained_proofs()),
        history_lineage: (inspect_history
            || project_dispatch && engine.history_lineage().len() != history_len)
            .then(|| engine.history_lineage()),
        history_baseline_id: engine.history_baseline_id(),
        archive_source_ready: inspect_archive_source
            .then(|| engine.state.replica.is_fully_admitted())
            .transpose()?,
        mirror: engine.config.mirror.as_ref().map(|_| MirrorProgress {
            has_pending_reads: !engine.state.mirror.waiting.is_empty(),
            has_pending_writes: !engine.state.mirror.outbox.is_empty(),
            has_pending_blobs: !engine.state.mirror.upload_blobs.is_empty(),
            uploaded_blobs: &engine.state.mirror.uploaded_blobs,
            archive_route: engine.state.mirror.archive_route.as_deref(),
        }),
        peer_batch,
    })
    .map_err(|error| error.to_string())
}

/// Define the browser entry point in the application's policy cdylib.
/// The factory must return a fresh instance of the same AppAuthority used natively.
#[macro_export]
macro_rules! export_workspace_policy {
    ($factory:expr) => {
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = evaluateWorkspace)]
        pub fn evaluate_workspace(
            config: &str,
            initial_snapshot: &str,
            checkpoint: Option<String>,
            request: &str,
            now_ms: f64,
        ) -> Result<String, wasm_bindgen::JsValue> {
            if !(0.0..=9_007_199_254_740_991.0).contains(&now_ms) || now_ms.fract() != 0.0 {
                return Err(wasm_bindgen::JsValue::from_str("Invalid workspace clock"));
            }
            $crate::wasm::evaluate(
                ($factory)(),
                config,
                initial_snapshot,
                checkpoint.as_deref(),
                request,
                now_ms as u64,
            )
            .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = prepareWorkspaceBlobOutboard, unchecked_return_type = "Promise<Uint8Array>")]
        pub fn prepare_workspace_blob_outboard(descriptor: String, read: wasm_bindgen::JsValue) -> wasm_bindgen::JsValue {
            $crate::wasm::prepare_peer_blob_outboard(descriptor, read)
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = encodeWorkspaceBlobProof)]
        pub fn encode_workspace_blob_proof(descriptor: &str, index: f64, plaintext: &[u8], outboard: &[u8])
            -> Result<Vec<u8>, wasm_bindgen::JsValue> {
            $crate::wasm::encode_peer_blob_proof(descriptor, index, plaintext, outboard)
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = decodeWorkspaceBlobProof)]
        pub fn decode_workspace_blob_proof(descriptor: &str, index: f64, proof: &[u8])
            -> Result<Vec<u8>, wasm_bindgen::JsValue> {
            $crate::wasm::decode_peer_blob_proof(descriptor, index, proof)
        }
    };
}

fn blob_descriptor(descriptor: &str) -> Result<BlobDescriptor, wasm_bindgen::JsValue> {
    serde_json::from_str(descriptor)
        .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

fn blob_index(index: f64) -> Result<u64, wasm_bindgen::JsValue> {
    if !(0.0..=9_007_199_254_740_991.0).contains(&index) || index.fract() != 0.0 {
        return Err(wasm_bindgen::JsValue::from_str("Invalid blob chunk index"));
    }
    Ok(index as u64)
}

pub fn decode_peer_blob_proof(
    descriptor: &str,
    index: f64,
    proof: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsValue> {
    meta_mesh_core::blob::bao::decode_peer_chunk(
        &blob_descriptor(descriptor)?,
        blob_index(index)?,
        proof,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
}

pub fn encode_peer_blob_proof(
    descriptor: &str,
    index: f64,
    plaintext: &[u8],
    outboard: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsValue> {
    meta_mesh_core::blob::bao::encode_peer_chunk(
        &blob_descriptor(descriptor)?,
        blob_index(index)?,
        plaintext,
        outboard,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
}

pub fn prepare_peer_blob_outboard(
    descriptor: String,
    read: wasm_bindgen::JsValue,
) -> wasm_bindgen::JsValue {
    use bao_tree::{BaoTree, io::outboard::PreOrderMemOutboard};
    use wasm_bindgen::{JsCast, JsValue};

    wasm_bindgen_futures::future_to_promise(async move {
        let descriptor = blob_descriptor(&descriptor)?;
        let root = descriptor
            .validate()
            .map_err(|error| JsValue::from_str(&error))?;
        let tree = BaoTree::new(descriptor.size, meta_mesh_core::blob::bao::PEER_BLOCK_SIZE);
        let len = usize::try_from(tree.outboard_size())
            .map_err(|_| JsValue::from_str("Bao outboard is too large"))?;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| JsValue::from_str("Cannot allocate Bao outboard"))?;
        data.resize(len, 0);
        let mut outboard = PreOrderMemOutboard { root, tree, data };
        let read = read.dyn_into::<js_sys::Function>()?;
        let actual = bao_tree::io::fsm::outboard(JsBlobReader(read), tree, &mut outboard)
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        if actual != root {
            return Err(JsValue::from_str("Blob content does not match descriptor"));
        }
        Ok(js_sys::Uint8Array::from(outboard.data.as_slice()).into())
    })
    .into()
}

struct JsBlobReader(js_sys::Function);

impl iroh_io::AsyncStreamReader for JsBlobReader {
    async fn read_bytes(&mut self, len: usize) -> std::io::Result<bytes::Bytes> {
        use wasm_bindgen::{JsCast, JsValue};
        let io = |error: JsValue| {
            std::io::Error::other(
                error
                    .as_string()
                    .unwrap_or_else(|| "Could not read the blob".into()),
            )
        };
        let value = self
            .0
            .call1(&JsValue::NULL, &JsValue::from_f64(len as f64))
            .map_err(io)?;
        let value = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&value))
            .await
            .map_err(io)?;
        let array = value.dyn_into::<js_sys::Uint8Array>().map_err(io)?;
        if array.length() as usize != len {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(bytes::Bytes::from(array.to_vec()))
    }

    async fn read<const N: usize>(&mut self) -> std::io::Result<[u8; N]> {
        let mut output = [0; N];
        output.copy_from_slice(&<Self as iroh_io::AsyncStreamReader>::read_bytes(self, N).await?);
        Ok(output)
    }
}
