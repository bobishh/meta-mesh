use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::validate_mesh_capabilities;

const MAX_HANDSHAKE_BYTES: usize = 8 * 1024 * 1024;

/// A signed member route presented to WorkspaceEngine for admission.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshHandshake {
    pub workspace_id: String,
    pub peer: Value,
    pub capabilities: Vec<String>,
}

/// Candidate records supplied by a host's peer store. The host reads storage;
/// the core decides which local advertisement represents this instance.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshHandshakeBundleCandidate {
    pub device_id: String,
    #[serde(default)]
    pub instance_id: Option<String>,
}

pub fn validate_mesh_handshake(
    raw: Value,
    expected_workspace_id: Option<&str>,
) -> Result<MeshHandshake, String> {
    if let Some(claims) = raw.get("breakGlassClaims") {
        if !matches!(claims, Value::Array(items) if items.is_empty()) {
            return Err("Break-glass authority is no longer supported".to_string());
        }
    }
    let encoded = serde_json::to_vec(&raw).map_err(|_| "Invalid mesh handshake".to_string())?;
    if encoded.len() > MAX_HANDSHAKE_BYTES {
        return Err("Mesh handshake exceeds size limit".to_string());
    }
    let handshake: MeshHandshake =
        serde_json::from_value(raw).map_err(|_| "Invalid mesh handshake".to_string())?;
    if handshake.workspace_id.is_empty()
        || expected_workspace_id.is_some_and(|workspace_id| workspace_id != handshake.workspace_id)
        || !handshake.peer.is_object()
    {
        return Err("Invalid mesh handshake".to_string());
    }
    validate_mesh_capabilities(&handshake.capabilities)?;
    Ok(handshake)
}

/// Prefer the exact local device instance, then its legacy instance-less
/// advertisement. Preserve host candidate order for deterministic fallback.
pub fn select_mesh_handshake_bundle(
    candidates: &[MeshHandshakeBundleCandidate],
    local_device_id: &str,
    local_instance_id: &str,
) -> Option<usize> {
    candidates
        .iter()
        .position(|candidate| {
            candidate.device_id == local_device_id
                && candidate.instance_id.as_deref() == Some(local_instance_id)
        })
        .or_else(|| {
            candidates.iter().position(|candidate| {
                candidate.device_id == local_device_id
                    && candidate.instance_id.as_deref().is_none_or(str::is_empty)
            })
        })
}

/// The peer which answered an outbound handshake must be the device selected
/// by the dial plan. Keep this identity comparison in the protocol core so
/// every host rejects a substituted response the same way.
pub fn matches_expected_mesh_peer(expected_device_id: &str, verified_device_id: &str) -> bool {
    expected_device_id == verified_device_id
}

/// A session admission must describe the same verified peer. Admission also
/// binds the signed endpoint to the transport endpoint; hosts must not invent
/// a separate identity policy after Rust has admitted the peer.
pub fn matches_admitted_mesh_peer(
    verified_device_id: &str,
    verified_person_id: &str,
    verified_endpoint: &str,
    admitted_device_id: &str,
    admitted_person_id: &str,
    admitted_endpoint: &str,
) -> bool {
    verified_device_id == admitted_device_id
        && verified_person_id == admitted_person_id
        && verified_endpoint == admitted_endpoint
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        MeshHandshakeBundleCandidate, matches_admitted_mesh_peer, matches_expected_mesh_peer,
        select_mesh_handshake_bundle, validate_mesh_handshake,
    };

    #[test]
    fn validates_bounded_handshake_for_expected_workspace() {
        let handshake = json!({
            "workspaceId": "workspace",
            "peer": { "advertisement": {} },
            "capabilities": ["workspace-engine-v1", "device-revocation-v1"],
        });
        let validated = validate_mesh_handshake(handshake, Some("workspace")).unwrap();
        assert_eq!(validated.workspace_id, "workspace");
    }

    #[test]
    fn ignores_an_empty_obsolete_claim_list_but_rejects_authority_evidence() {
        let base = json!({ "workspaceId": "workspace", "peer": {}, "capabilities": ["workspace-engine-v1", "device-revocation-v1"] });
        let mut empty = base.clone();
        empty["breakGlassClaims"] = json!([]);
        assert!(validate_mesh_handshake(empty, Some("workspace")).is_ok());
        let mut occupied = base;
        occupied["breakGlassClaims"] = json!([{}]);
        assert!(validate_mesh_handshake(occupied, Some("workspace")).is_err());
    }

    #[test]
    fn rejects_wrong_workspace_or_missing_required_capability() {
        let handshake = json!({ "workspaceId": "other", "peer": {}, "capabilities": [] });
        assert!(validate_mesh_handshake(handshake, Some("workspace")).is_err());
        let missing_sync =
            json!({ "workspaceId": "workspace", "peer": {}, "capabilities": ["device-revocation-v1"] });
        assert_eq!(
            validate_mesh_handshake(missing_sync, Some("workspace")).unwrap_err(),
            "Peer does not support WorkspaceEngine; update the app"
        );
    }
    #[test]
    fn rejects_removed_break_glass_evidence() {
        assert!(validate_mesh_handshake(json!({ "workspaceId": "workspace", "peer": {}, "capabilities": ["workspace-engine-v1", "device-revocation-v1"], "breakGlassClaims": [{}] }), Some("workspace")).is_err());
    }

    #[test]
    fn matches_only_the_expected_verified_device() {
        assert!(matches_expected_mesh_peer("device-a", "device-a"));
        assert!(!matches_expected_mesh_peer("device-a", "device-b"));
    }

    #[test]
    fn matches_only_an_admission_bound_to_the_verified_peer() {
        assert!(matches_admitted_mesh_peer(
            "device", "person", "endpoint", "device", "person", "endpoint",
        ));
        assert!(!matches_admitted_mesh_peer(
            "device", "person", "endpoint", "other", "person", "endpoint",
        ));
        assert!(!matches_admitted_mesh_peer(
            "device",
            "person",
            "endpoint",
            "device",
            "person",
            "other-endpoint",
        ));
    }

    #[test]
    fn selects_the_local_device_instance() {
        let candidates = vec![
            MeshHandshakeBundleCandidate {
                device_id: "device".into(),
                instance_id: None,
            },
            MeshHandshakeBundleCandidate {
                device_id: "device".into(),
                instance_id: Some("tab-a".into()),
            },
        ];
        assert_eq!(
            select_mesh_handshake_bundle(&candidates, "device", "tab-a"),
            Some(1)
        );
        assert_eq!(
            select_mesh_handshake_bundle(&candidates, "device", "tab-b"),
            Some(0)
        );
    }
}
