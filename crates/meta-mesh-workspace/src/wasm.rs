//! An application exports its own WasmWorkspace backed by its compiled policy.

use automerge::transaction::CommitOptions;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    AppAuthority, Changes, Effect, Event, Participant, PreparedCommand, WorkspaceConfig,
    WorkspaceEngine,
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
    },
    Inspect,
    InspectPublicProjection,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum InitialWorkspace {
    Retained {
        snapshot: meta_mesh_core::WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
    },
    Genesis(meta_mesh_core::WorkspaceWriteAuthorizationSnapshot),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultFrame<S, P> {
    checkpoint: String,
    effects: Vec<Effect>,
    state: S,
    public_projection: Option<P>,
    rejection: Option<String>,
    transfer_allowed: bool,
    peer_endpoints: Vec<String>,
    prepared: Option<PreparedCommand>,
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
    let result = match request {
        Request::Dispatch { event } => engine.dispatch(event, now_ms),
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
        Request::CommitSignedChange { change, proof } => {
            engine.commit_signed_change(change, *proof, now_ms)
        }
        Request::Inspect | Request::InspectPublicProjection => Ok(vec![]),
    };
    let (effects, rejection) = match result {
        Ok(effects) => (effects, None),
        Err(error) => (vec![], Some(error)),
    };
    serde_json::to_string(&ResultFrame {
        checkpoint: String::from_utf8(engine.checkpoint()?).map_err(|error| error.to_string())?,
        effects,
        state: engine.project_state()?,
        public_projection,
        rejection,
        transfer_allowed: engine.transfer_allowed(),
        peer_endpoints: engine.peer_endpoints(now_ms),
        prepared,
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
    };
}
