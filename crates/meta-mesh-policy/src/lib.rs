//! Browser policy WASM. This crate deliberately has no Iroh or WebRTC dependency.

#[cfg(target_family = "wasm")]
#[path = "../../meta-mesh/src/automerge.rs"]
pub mod automerge;
#[cfg(target_family = "wasm")]
#[path = "../../meta-mesh/src/identity.rs"]
pub mod identity;
#[cfg(target_family = "wasm")]
#[path = "../../meta-mesh/src/invitation.rs"]
pub mod invitation;
#[cfg(target_family = "wasm")]
#[path = "../../meta-mesh/src/pairing.rs"]
pub mod pairing;
#[path = "../../meta-mesh/src/runtime.rs"]
pub mod runtime;
#[path = "../../meta-mesh/src/session_lifecycle.rs"]
pub mod session_lifecycle;
#[cfg(target_family = "wasm")]
#[path = "../../meta-mesh/src/state.rs"]
pub mod state;

#[cfg(target_family = "wasm")]
pub use automerge::{WasmAutomergeDeviceSyncFlow, WasmAutomergeSyncEngine};
#[cfg(target_family = "wasm")]
pub use identity::WasmIdentityCrypto;
#[cfg(target_family = "wasm")]
pub use invitation::WasmInvitations;
#[cfg(target_family = "wasm")]
pub use pairing::{
    WasmIngressBudgetProfile, WasmPairingCodec, WasmWorkspaceJoinHandoff,
    WasmWorkspaceJoinHandshake,
};
pub use runtime::{
    WasmGossipLifecycleState, WasmLiveWorkspaceSession, WasmMeshBatchDeliveryFlow,
    WasmMeshHandshakeFlow, WasmMeshLifecycleState, WasmMeshRuntimeState, WasmMeshScopeRuntime,
};
pub use session_lifecycle::WasmMeshSessionLifecycle;
#[cfg(target_family = "wasm")]
pub use state::{
    WasmDeviceRouteCatalog, WasmMeshAuthenticatedSessions, WasmStateCore,
    WasmVerifiedReceivedHistoryBaseline,
};

#[wasm_bindgen::prelude::wasm_bindgen]
pub fn mesh_version() -> String {
    "0.1.0".to_string()
}

/// Check a Bao response against a blob's descriptor and return verified bytes.
#[cfg(target_family = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = decodeBlobChunkProof)]
pub fn decode_blob_chunk_proof(
    descriptor: wasm_bindgen::JsValue,
    index: u64,
    proof: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsError> {
    let descriptor = serde_wasm_bindgen::from_value(descriptor)?;
    meta_mesh_core::blob::bao::decode_chunk(&descriptor, index, proof)
        .map_err(|error| wasm_bindgen::JsError::new(&error))
}

/// Check a decrypted Rusty chunk against the descriptor and Bao outboard.
#[cfg(target_family = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(js_name = verifyBlobOutboardChunk)]
pub fn verify_blob_outboard_chunk(
    descriptor: wasm_bindgen::JsValue,
    index: u64,
    plaintext: &[u8],
    outboard: &[u8],
) -> Result<(), wasm_bindgen::JsError> {
    let descriptor = serde_wasm_bindgen::from_value(descriptor)?;
    meta_mesh_core::blob::bao::verify_outboard_chunk(&descriptor, index, plaintext, outboard)
        .map_err(|error| wasm_bindgen::JsError::new(&error))
}

#[cfg(feature = "workspace-parity")]
meta_mesh_workspace::export_workspace_policy!(
    || meta_mesh_workspace::test_support::TextAuthority::<0>
);
