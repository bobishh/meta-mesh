use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    SignedEnvelope, WorkspaceAuthority, WorkspaceRole, WorkspaceWriteAuthorizationSnapshot,
    authorization::{validate_authority, verified_ownership_chain},
    blob::{BlobDescriptor, range::BlobRange},
    member::{VerifiedWorkspaceMember, VerifyWorkspaceMemberOptions},
    validate_mesh_handshake, verify_workspace_member_bundle,
};

struct SessionAuthority {
    current_owner: WorkspaceAuthority,
    historical_owners: Vec<WorkspaceAuthority>,
    revoked_devices: HashSet<(String, String)>,
}

/// Verify a grant against the already-validated ownership lineage and return its actual signer authority.
pub fn verified_workspace_grant_issuer(snapshot: &WorkspaceWriteAuthorizationSnapshot,
    grant: &crate::WorkspaceGrant, person: &str, now_ms: i128) -> Result<(WorkspaceRole, WorkspaceAuthority), String> {
    let authority = session_authority(snapshot, now_ms)?;
    for candidate in std::iter::once(&authority.current_owner).chain(authority.historical_owners.iter()) {
        let identity = crate::PublicIdentity { person_id: candidate.person_id.clone(), public_key: candidate.public_key.clone(), display_name: String::new() };
        if let Ok(role) = crate::verify_workspace_grant(grant, &snapshot.workspace_id, person, &identity, &candidate.certificates) {
            return Ok((role, candidate.clone()));
        }
    }
    Err("Workspace grant issuer is outside verified ownership lineage".into())
}

/// Verify signed controls without requiring their document history to be present yet.
pub fn awaiting_authority_history(
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    now_ms: i128,
) -> Result<bool, String> {
    session_authority(snapshot, now_ms)?;
    let mut document =
        automerge::AutoCommit::load(&snapshot.document).map_err(|error| error.to_string())?;
    for head in crate::authorization::owner_boundary_heads(snapshot)
        .chain(crate::authorization::access_boundary_heads(snapshot))
        .flatten()
    {
        let hash = head
            .parse()
            .map_err(|_| "Invalid authority frontier hash")?;
        if document.get_change_meta_by_hash(&hash).is_none() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Session admission must work while a peer is still missing document heads.
/// Signed authority records decide current access; change admission separately
/// checks their exact Automerge ancestry before accepting writes.
fn session_authority(
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    now_ms: i128,
) -> Result<SessionAuthority, String> {
    if snapshot.workspace_id.is_empty()
        || snapshot.ownership_transfers.len() > 32
        || snapshot.succession_claims.len() > 32
        || snapshot.revocations.len() > 512
        || snapshot.departures.len() > 512
        || snapshot.device_revocations.len() > 512
    {
        return Err("Invalid workspace session authority".into());
    }
    validate_authority(&snapshot.genesis_owner)?;
    validate_authority(&snapshot.expected_current_owner)?;
    let (owner, history, _) = verified_ownership_chain(snapshot, now_ms, &HashSet::new(), false)?;
    let authorities = history
        .iter()
        .chain(std::iter::once(&owner))
        .collect::<Vec<_>>();
    let mut revoked_people = HashSet::new();
    for record in &snapshot.revocations {
        let signer = authorities
            .iter()
            .find(|authority| authority.person_id == record.payload.owner_person_id)
            .ok_or("Workspace revocation has an unknown owner")?;
        crate::authority::verify_workspace_revocation(
            record,
            &snapshot.workspace_id,
            signer,
            now_ms,
        )?;
        revoked_people.insert(record.payload.person_id.clone());
    }
    let (current_owner, historical_owners, _) =
        verified_ownership_chain(snapshot, now_ms, &revoked_people, false)?;
    if current_owner.person_id != snapshot.expected_current_owner.person_id
        || current_owner.public_key != snapshot.expected_current_owner.public_key
    {
        return Err("Workspace ownership chain does not match the expected owner".into());
    }
    let mut revoked_devices = HashSet::new();
    let restored = crate::authority::restored_device_revocations(
        snapshot
            .device_revocations
            .iter()
            .map(|value| (&value.record, &value.signer)),
        &current_owner.person_id,
    )?;
    for evidence in &snapshot.device_revocations {
        validate_authority(&evidence.signer)?;
        let owner_signed = crate::authority::verify_workspace_device_revocation(
            &evidence.record,
            &snapshot.workspace_id,
            &current_owner.person_id,
            &current_owner,
            now_ms,
        )
        .is_ok();
        let subject_signed = !owner_signed
            && crate::authority::verify_workspace_device_revocation(
                &evidence.record,
                &snapshot.workspace_id,
                &current_owner.person_id,
                &evidence.signer,
                now_ms,
            )
            .is_ok();
        if !owner_signed && !subject_signed {
            return Err("Invalid workspace device revocation".into());
        }
        if evidence.record.payload.restores.is_some()
            || restored.contains(&evidence.record.signature)
        {
            continue;
        }
        revoked_devices.insert((
            evidence.record.payload.person_id.clone(),
            evidence.record.payload.device_id.clone(),
        ));
    }
    for evidence in &snapshot.departures {
        validate_authority(&evidence.authority)?;
        crate::authority::verify_workspace_departure(
            &evidence.record,
            &snapshot.workspace_id,
            &evidence.authority,
            now_ms,
        )?;
    }
    Ok(SessionAuthority {
        current_owner,
        historical_owners,
        revoked_devices,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshPeerAdmission {
    pub workspace_id: String,
    pub person_id: String,
    pub device_id: String,
    pub endpoint: String,
    pub instance_id: Option<String>,
    pub role: WorkspaceRole,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceAccessNotice {
    pub revocations: Vec<crate::WorkspaceRevocation>,
    pub device_revocations: Vec<crate::authorization::WorkspaceDeviceRevocationEvidence>,
    pub departures: Vec<crate::authorization::WorkspaceDepartureEvidence>,
}

/// A denied probe can return proof of the caller's own removal without sharing any workspace data.
pub fn mesh_peer_access_notice(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    endpoint: &str,
    now_ms: i128,
) -> Result<Option<WorkspaceAccessNotice>, String> {
    let (authority, peer) = verify_mesh_peer_route(handshake, snapshot, endpoint, now_ms)?;
    let person = &peer.payload.person_id;
    let device = &peer.payload.device_id;
    let epoch = peer
        .grant
        .as_ref()
        .map_or(u64::MAX, |grant| grant.payload.effective_access_epoch());
    let revocations: Vec<_> = snapshot
        .revocations
        .iter()
        .filter(|record| &record.payload.person_id == person && record.payload.epoch >= epoch)
        .cloned()
        .collect();
    let departures: Vec<_> = snapshot
        .departures
        .iter()
        .filter(|record| {
            &record.record.payload.person_id == person
                && record.record.payload.access_epoch >= epoch
        })
        .cloned()
        .collect();
    let device_revocations: Vec<_> = if authority
        .revoked_devices
        .contains(&(person.clone(), device.clone()))
    {
        snapshot
            .device_revocations
            .iter()
            .filter(|evidence| {
                &evidence.record.payload.person_id == person
                    && &evidence.record.payload.device_id == device
            })
            .cloned()
            .collect()
    } else {
        vec![]
    };
    Ok(
        (!revocations.is_empty() || !device_revocations.is_empty() || !departures.is_empty())
            .then_some(WorkspaceAccessNotice {
                revocations,
                device_revocations,
                departures,
            }),
    )
}

#[derive(Default)]
pub struct MeshAuthenticatedSessions {
    peers: BTreeMap<(String, String), (Value, MeshPeerAdmission)>,
}

impl MeshAuthenticatedSessions {
    pub fn admit(
        &mut self,
        handshake: Value,
        snapshot: &WorkspaceWriteAuthorizationSnapshot,
        remote_endpoint: &str,
        now_ms: i128,
    ) -> Result<MeshPeerAdmission, String> {
        let peer = admit_mesh_peer(handshake.clone(), snapshot, remote_endpoint, now_ms)?;
        let key = (snapshot.workspace_id.clone(), remote_endpoint.to_string());
        self.peers.insert(key, (handshake, peer.clone()));
        Ok(peer)
    }

    pub fn peer(&self, workspace_id: &str, remote_endpoint: &str) -> Option<&MeshPeerAdmission> {
        self.peers
            .get(&(workspace_id.to_string(), remote_endpoint.to_string()))
            .map(|(_, peer)| peer)
    }

    /// Recompute every live admission against an updated signed authority
    /// snapshot before the host accepts another document or control frame.
    pub fn refresh(
        &mut self,
        snapshot: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: i128,
    ) -> Result<Vec<String>, String> {
        session_authority(snapshot, now_ms)?;
        let mut evicted = Vec::new();
        for ((workspace_id, endpoint), (handshake, peer)) in &mut self.peers {
            if workspace_id != &snapshot.workspace_id {
                continue;
            }
            match admit_mesh_peer(handshake.clone(), snapshot, endpoint, now_ms) {
                Ok(admitted) => *peer = admitted,
                Err(_) => evicted.push(endpoint.clone()),
            }
        }
        for endpoint in &evicted {
            self.peers
                .remove(&(snapshot.workspace_id.clone(), endpoint.clone()));
        }
        Ok(evicted)
    }

    pub fn remove(&mut self, workspace_id: &str, remote_endpoint: &str) -> bool {
        self.peers
            .remove(&(workspace_id.to_string(), remote_endpoint.to_string()))
            .is_some()
    }

    pub fn clear(&mut self) {
        self.peers.clear();
    }
}

/// Admit a mesh peer only after its signed route, grant, ownership history,
/// revocations, and transport endpoint agree. The caller must decode the
/// credential-bound pairing frame before passing its JSON payload here.
pub fn admit_mesh_peer(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    remote_endpoint: &str,
    now_ms: i128,
) -> Result<MeshPeerAdmission, String> {
    admit_mesh_peer_identity(handshake, snapshot, remote_endpoint, now_ms).map(|(peer, _)| peer)
}

/// A former owner can recover the receipt for the exact accepted transfer.
/// Receipt recovery grants no access to workspace data.
pub fn admit_ownership_receipt_peer(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    remote_endpoint: &str,
    transfer: &crate::WorkspaceOwnershipTransfer,
    now_ms: i128,
) -> Result<MeshPeerAdmission, String> {
    let payload = &transfer.payload;
    if !snapshot.ownership_transfers.contains(transfer)
        || payload.to_owner_person_id != snapshot.expected_current_owner.person_id
    {
        return admit_mesh_peer(handshake, snapshot, remote_endpoint, now_ms);
    }
    let authority = session_authority(snapshot, now_ms)?;
    let previous = authority
        .historical_owners
        .iter()
        .find(|owner| owner.person_id == payload.from_owner_person_id)
        .ok_or("Workspace transfer signer is not a recorded owner")?;
    let handshake = validate_mesh_handshake(handshake, Some(&snapshot.workspace_id))?;
    let verified = verify_workspace_member_bundle(
        handshake.peer,
        VerifyWorkspaceMemberOptions {
            workspace_id: Some(snapshot.workspace_id.clone()),
            owner_person_id: Some(previous.person_id.clone()),
            owner_public_key: Some(previous.public_key.clone()),
            owner_certificates: previous.certificates.clone(),
            ..Default::default()
        },
        now_ms,
    )?;
    let device = verified.payload;
    if device.endpoint != remote_endpoint
        || device.person_id != previous.person_id
        || authority
            .revoked_devices
            .contains(&(device.person_id.clone(), device.device_id.clone()))
        || snapshot.revocations.iter().any(|entry| {
            entry.payload.person_id == device.person_id && entry.payload.epoch >= payload.epoch
        })
        || snapshot.departures.iter().any(|entry| {
            entry.record.payload.person_id == device.person_id
                && entry.record.payload.access_epoch >= payload.epoch
        })
    {
        return Err("Workspace transfer receipt access is revoked".into());
    }
    Ok(MeshPeerAdmission {
        workspace_id: snapshot.workspace_id.clone(),
        person_id: device.person_id,
        device_id: device.device_id,
        endpoint: device.endpoint,
        instance_id: device.instance_id,
        role: verified.role,
    })
}

/// Recover only the receipt for an already admitted exact succession claim.
pub fn admit_succession_receipt_peer(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    remote_endpoint: &str,
    claim: &crate::WorkspaceSuccessionClaim,
    now_ms: i128,
) -> Result<MeshPeerAdmission, String> {
    let payload = &claim.payload;
    if !snapshot.succession_claims.contains(claim) || payload.to_owner_person_id != snapshot.expected_current_owner.person_id {
        return Err("Workspace succession receipt is not admitted".into());
    }
    let authority = session_authority(snapshot, now_ms)?;
    let previous = authority.historical_owners.iter().find(|owner| owner.person_id == payload.from_owner_person_id)
        .ok_or("Workspace succession predecessor is unavailable")?;
    let handshake = validate_mesh_handshake(handshake, Some(&snapshot.workspace_id))?;
    if handshake.peer.get("grant") != Some(&serde_json::to_value(&payload.candidate_grant).map_err(|error| error.to_string())?) {
        return Err("Workspace succession receipt grant differs from claim".into());
    }
    let verified = verify_workspace_member_bundle(handshake.peer, VerifyWorkspaceMemberOptions {
        workspace_id: Some(snapshot.workspace_id.clone()), owner_person_id: Some(previous.person_id.clone()),
        owner_public_key: Some(previous.public_key.clone()), owner_certificates: previous.certificates.clone(),
        ..Default::default()
    }, now_ms)?;
    let device = verified.payload;
    if device.endpoint != remote_endpoint || device.person_id != payload.to_owner_person_id ||
        device.device_id != claim.signer_key_id || authority.revoked_devices.contains(&(device.person_id.clone(), device.device_id.clone())) ||
        snapshot.revocations.iter().any(|entry| entry.payload.person_id == device.person_id && entry.payload.epoch >= payload.epoch) ||
        snapshot.departures.iter().any(|entry| entry.record.payload.person_id == device.person_id && entry.record.payload.access_epoch >= payload.epoch) {
        return Err("Workspace succession receipt access is revoked".into());
    }
    Ok(MeshPeerAdmission { workspace_id: snapshot.workspace_id.clone(), person_id: device.person_id,
        device_id: device.device_id, endpoint: device.endpoint, instance_id: device.instance_id, role: verified.role })
}

pub fn admit_mesh_blob_range(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    remote_endpoint: &str,
    now_ms: i128,
    descriptor: &BlobDescriptor,
    signed: &SignedEnvelope<BlobRange>,
) -> Result<std::ops::Range<u64>, String> {
    let (peer, key) = admit_mesh_peer_identity(handshake, snapshot, remote_endpoint, now_ms)?;
    BlobRange::verify(
        signed,
        descriptor,
        &peer.workspace_id,
        &peer.person_id,
        &peer.device_id,
        &key,
        now_ms,
    )
}

fn admit_mesh_peer_identity(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    remote_endpoint: &str,
    now_ms: i128,
) -> Result<(MeshPeerAdmission, String), String> {
    let (authority, verified) =
        verify_mesh_peer_route(handshake, snapshot, remote_endpoint, now_ms)?;
    if authority.revoked_devices.contains(&(
        verified.payload.person_id.clone(),
        verified.payload.device_id.clone(),
    )) || (verified.role == WorkspaceRole::Owner
        && verified.payload.person_id != authority.current_owner.person_id)
    {
        return Err("Mesh peer access is revoked".into());
    }
    if verified.role != WorkspaceRole::Owner {
        let epoch = verified
            .grant
            .as_ref()
            .ok_or("Missing workspace grant")?
            .payload
            .effective_access_epoch();
        if snapshot.revocations.iter().any(|record| {
            record.payload.person_id == verified.payload.person_id && record.payload.epoch >= epoch
        }) || snapshot.departures.iter().any(|evidence| {
            evidence.record.payload.person_id == verified.payload.person_id
                && evidence.record.payload.access_epoch >= epoch
        }) {
            return Err("Mesh peer access is revoked".into());
        }
    }
    Ok((
        MeshPeerAdmission {
            workspace_id: snapshot.workspace_id.clone(),
            person_id: verified.payload.person_id,
            device_id: verified.payload.device_id,
            endpoint: verified.payload.endpoint,
            instance_id: verified.payload.instance_id,
            role: verified.role,
        },
        verified.device_public_key,
    ))
}

fn verify_mesh_peer_route(
    handshake: Value,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    endpoint: &str,
    now_ms: i128,
) -> Result<(SessionAuthority, VerifiedWorkspaceMember), String> {
    if endpoint.is_empty() {
        return Err("Missing mesh transport endpoint".into());
    }
    let authority = session_authority(snapshot, now_ms)?;
    let handshake = validate_mesh_handshake(handshake, Some(&snapshot.workspace_id))?;
    let verified = verify_workspace_member_bundle(
        handshake.peer,
        VerifyWorkspaceMemberOptions {
            workspace_id: Some(snapshot.workspace_id.clone()),
            owner_person_id: Some(authority.current_owner.person_id.clone()),
            owner_public_key: Some(authority.current_owner.public_key.clone()),
            owner_certificates: authority.current_owner.certificates.clone(),
            owner_history: authority.historical_owners.clone(),
            ..Default::default()
        },
        now_ms,
    )?;
    if verified.payload.endpoint != endpoint {
        return Err("Mesh peer endpoint does not match transport".into());
    }
    Ok((authority, verified))
}

#[cfg(test)]
mod tests {
    use automerge::{AutoCommit, ROOT, transaction::Transactable};
    use serde_json::json;

    use super::*;
    use crate::{
        DEFAULT_SIGNATURE_DOMAIN, DeviceCertificatePayload, PeerAdvertisement,
        PeerAdvertisementPayload, WorkspaceDeviceRevocation, WorkspaceDeviceRevocationEvidence,
        WorkspaceDeviceRevocationPayload, WorkspaceGrant, WorkspaceGrantPayload,
        public_key_from_seed, public_key_id, sign_device_certificate, sign_json_envelope,
    };

    #[test]
    fn workspace_engine_peers_must_support_device_revocations() {
        let request = json!({
            "workspaceId": "board",
            "peer": {},
            "capabilities": ["workspace-engine-v1"]
        });
        let result = validate_mesh_handshake(request, Some("board"));
        assert_eq!(
            result.unwrap_err(),
            "Peer does not support device revocations; update the app"
        );
    }

    fn identity(person_seed: &[u8; 32], device_seed: &[u8; 32]) -> (WorkspaceAuthority, String) {
        let public_key = public_key_from_seed(person_seed).unwrap();
        let person_id = public_key_id(&public_key).unwrap();
        let device_public_key = public_key_from_seed(device_seed).unwrap();
        let device_id = public_key_id(&device_public_key).unwrap();
        let certificate = sign_device_certificate(
            person_seed,
            DeviceCertificatePayload {
                kind: "device-certificate".into(),
                version: 1,
                person_id: person_id.clone(),
                device_id: device_id.clone(),
                device_public_key,
                issuer_certificate_hash: None,
                can_enroll_devices: true,
            },
            &person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        (
            WorkspaceAuthority {
                person_id,
                public_key,
                certificates: vec![certificate],
            },
            device_id,
        )
    }

    fn signed_editor(
        workspace_id: &str,
    ) -> (
        Value,
        WorkspaceWriteAuthorizationSnapshot,
        WorkspaceAuthority,
        String,
    ) {
        let (owner, owner_device_id) = identity(&[1; 32], &[2; 32]);
        let (editor, editor_device_id) = identity(&[3; 32], &[4; 32]);
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "editor".into(),
            workspace_id: workspace_id.into(),
            person_id: editor.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let signed_grant = sign_json_envelope(
            &[2; 32],
            serde_json::to_value(&grant_payload).unwrap(),
            &owner_device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let grant = WorkspaceGrant {
            payload: grant_payload,
            signer_key_id: signed_grant.signer_key_id,
            signature: signed_grant.signature,
        };
        let advertisement_payload = PeerAdvertisementPayload {
            kind: "peer-advertisement".into(),
            version: 1,
            workspace_id: workspace_id.into(),
            person_id: editor.person_id.clone(),
            device_id: editor_device_id.clone(),
            instance_id: Some("slot-1".into()),
            endpoint: "remote-endpoint".into(),
            issued_at: "1970-01-01T00:00:00Z".into(),
            route_sequence: None,
            expires_at: None,
            device_name: None,
            user_agent: None,
        };
        let signed_advertisement = sign_json_envelope(
            &[4; 32],
            serde_json::to_value(&advertisement_payload).unwrap(),
            &editor_device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let advertisement = PeerAdvertisement {
            payload: advertisement_payload,
            signer_key_id: signed_advertisement.signer_key_id,
            signature: signed_advertisement.signature,
        };
        let bundle = json!({ "advertisement": advertisement, "publicKey": editor.public_key,
            "certificates": editor.certificates, "grant": grant });
        let handshake = json!({ "workspaceId": workspace_id, "peer": bundle,
            "capabilities": ["workspace-engine-v1", "device-revocation-v1"] });
        let snapshot = WorkspaceWriteAuthorizationSnapshot {
            workspace_id: workspace_id.into(),
            genesis_owner: owner.clone(),
            genesis_epoch: 1,
            expected_current_owner: owner.clone(),
            document: AutoCommit::new().save(),
            ownership_transfers: vec![],
            succession_claims: vec![],
            revocations: vec![],
            device_revocations: vec![],
            departures: vec![],
        };
        (handshake, snapshot, owner, editor_device_id)
    }

    #[test]
    fn signed_blob_range_is_bound_to_the_admitted_device_and_exact_bytes() {
        use crate::blob::{BlobDescriptor, range::BlobRange};

        let (handshake, snapshot, _, device) = signed_editor("workspace");
        let person = handshake["peer"]["advertisement"]["payload"]["personId"]
            .as_str()
            .unwrap();
        let descriptor =
            BlobDescriptor::from_bytes(b"attachment", "file".into(), "text/plain".into()).unwrap();
        let mut signed = BlobRange::sign(
            &[4; 32],
            "request",
            "workspace",
            person,
            &device,
            &descriptor,
            1..5,
            0,
        )
        .unwrap();
        assert_eq!(
            admit_mesh_blob_range(
                handshake.clone(),
                &snapshot,
                "remote-endpoint",
                0,
                &descriptor,
                &signed
            )
            .unwrap(),
            1..5
        );
        assert!(
            admit_mesh_blob_range(
                handshake.clone(),
                &snapshot,
                "other-endpoint",
                0,
                &descriptor,
                &signed
            )
            .is_err()
        );
        signed.payload.offset = 2;
        assert!(
            admit_mesh_blob_range(
                handshake,
                &snapshot,
                "remote-endpoint",
                0,
                &descriptor,
                &signed
            )
            .is_err()
        );
    }

    #[test]
    fn ordinary_mesh_peer_uses_standing_membership_and_evicts_revoked_automation() {
        let (mut handshake, mut snapshot, owner, _) = signed_editor("workspace");
        let person_id = handshake["peer"]["advertisement"]["payload"]["personId"]
            .as_str()
            .unwrap()
            .to_owned();
        let grant = sign_json_envelope(&[1; 32], json!({
            "kind": "workspace-grant", "version": 1, "grantId": "automation",
            "workspaceId": "workspace", "personId": person_id, "role": "automation", "accessEpoch": 1,
            "automation": {
                "version": 2, "boardId": "board", "fieldIds": ["source"],
                "columns": {"lead": "lead", "interview": "interview", "rejected": "rejected"},
                "membership": {"version": 1, "definitionId": "intake"},
            },
        }), &owner.person_id, DEFAULT_SIGNATURE_DOMAIN).unwrap();
        handshake["peer"]["grant"] = serde_json::to_value(grant).unwrap();
        let mut sessions = MeshAuthenticatedSessions::default();
        assert_eq!(
            sessions
                .admit(handshake.clone(), &snapshot, "remote-endpoint", 0)
                .unwrap()
                .role,
            WorkspaceRole::Automation,
        );

        let revoke = sign_json_envelope(
            &[1; 32],
            json!({
                "kind": "workspace-revocation", "version": 1, "workspaceId": "workspace",
                "ownerPersonId": owner.person_id, "personId": person_id, "epoch": 2,
                "workspaceHeads": ["a".repeat(64)], "revokedAt": "1970-01-01T00:00:00.000Z",
            }),
            &owner.person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        snapshot
            .revocations
            .push(serde_json::from_value(serde_json::to_value(revoke).unwrap()).unwrap());
        assert_eq!(sessions.refresh(&snapshot, 0).unwrap(), ["remote-endpoint"]);
        assert!(
            sessions
                .admit(handshake, &snapshot, "remote-endpoint", 0)
                .is_err()
        );
    }

    #[test]
    fn signed_editor_is_admitted_only_on_its_signed_transport_endpoint() {
        let (handshake, snapshot, _, device_id) = signed_editor("workspace");
        let admitted = admit_mesh_peer(handshake.clone(), &snapshot, "remote-endpoint", 0).unwrap();
        assert_eq!(admitted.device_id, device_id);
        assert_eq!(admitted.role, WorkspaceRole::Editor);
        assert_eq!(admitted.instance_id.as_deref(), Some("slot-1"));
        assert_eq!(
            admit_mesh_peer(handshake.clone(), &snapshot, "other-endpoint", 0).unwrap_err(),
            "Mesh peer endpoint does not match transport"
        );
        let mut no_grant = handshake;
        no_grant["peer"].as_object_mut().unwrap().remove("grant");
        assert!(admit_mesh_peer(no_grant, &snapshot, "remote-endpoint", 0).is_err());
    }

    #[test]
    fn signed_editor_route_reuses_owner_certificates_already_stored_locally() {
        let (mut handshake, mut snapshot, _, _) = signed_editor("workspace");
        let certificates = &mut snapshot.expected_current_owner.certificates;
        certificates
            .extend((5..=20).map(|seed| identity(&[1; 32], &[seed; 32]).0.certificates.remove(0)));
        snapshot.genesis_owner.certificates = certificates.clone();
        handshake["peer"]["ownerCertificates"] = json!(certificates);

        let admitted = admit_mesh_peer(handshake, &snapshot, "remote-endpoint", 0).unwrap();
        assert_eq!(admitted.role, WorkspaceRole::Editor);
    }

    #[test]
    fn signed_editor_route_rejects_owner_certificates_above_the_combined_limit() {
        let (mut handshake, mut snapshot, _, _) = signed_editor("workspace");
        let certificates = &mut snapshot.expected_current_owner.certificates;
        certificates
            .extend((5..=20).map(|seed| identity(&[1; 32], &[seed; 32]).0.certificates.remove(0)));
        snapshot.genesis_owner.certificates = certificates.clone();
        let embedded: Vec<_> = (21..=36)
            .map(|seed| identity(&[1; 32], &[seed; 32]).0.certificates.remove(0))
            .collect();
        handshake["peer"]["ownerCertificates"] = json!(embedded);

        let error = admit_mesh_peer(handshake, &snapshot, "remote-endpoint", 0).unwrap_err();
        assert_eq!(error, "Invalid owner certificate chain");
    }

    #[test]
    fn one_transport_endpoint_keeps_independent_workspace_admissions() {
        let (first, first_snapshot, _, _) = signed_editor("first");
        let (second, second_snapshot, _, _) = signed_editor("second");
        let mut sessions = MeshAuthenticatedSessions::default();
        sessions
            .admit(first, &first_snapshot, "remote-endpoint", 0)
            .unwrap();
        sessions
            .admit(second, &second_snapshot, "remote-endpoint", 0)
            .unwrap();
        assert_eq!(
            sessions
                .peer("first", "remote-endpoint")
                .unwrap()
                .workspace_id,
            "first"
        );
        assert_eq!(
            sessions
                .peer("second", "remote-endpoint")
                .unwrap()
                .workspace_id,
            "second"
        );
        assert!(sessions.refresh(&first_snapshot, 0).unwrap().is_empty());
        assert!(sessions.remove("first", "remote-endpoint"));
        assert!(sessions.peer("first", "remote-endpoint").is_none());
        assert!(sessions.peer("second", "remote-endpoint").is_some());
    }

    #[test]
    fn rejected_replacement_does_not_evict_authenticated_session() {
        let (handshake, snapshot, _, device_id) = signed_editor("workspace");
        let mut sessions = MeshAuthenticatedSessions::default();
        sessions
            .admit(handshake.clone(), &snapshot, "remote-endpoint", 0)
            .unwrap();
        let mut invalid = handshake;
        invalid["peer"].as_object_mut().unwrap().remove("grant");
        assert!(
            sessions
                .admit(invalid, &snapshot, "remote-endpoint", 0)
                .is_err()
        );
        assert_eq!(
            sessions
                .peer("workspace", "remote-endpoint")
                .unwrap()
                .device_id,
            device_id
        );
    }

    #[test]
    fn signed_device_revocation_rejects_editor_before_document_sync() {
        let (handshake, mut snapshot, owner, device_id) = signed_editor("workspace");
        let mut sessions = MeshAuthenticatedSessions::default();
        sessions
            .admit(handshake.clone(), &snapshot, "remote-endpoint", 0)
            .unwrap();
        let mut invalid = snapshot.clone();
        invalid.workspace_id.clear();
        assert!(sessions.refresh(&invalid, 0).is_err());
        assert!(sessions.peer("workspace", "remote-endpoint").is_some());
        let owner_device_id = public_key_id(&public_key_from_seed(&[2; 32]).unwrap()).unwrap();
        let mut document = AutoCommit::new();
        document.put(ROOT, "title", "board").unwrap();
        let workspace_heads = document
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        // The receiving peer has the signed revocation but not its Automerge head yet.
        // It must still deny this device during handshake, without blocking sync.
        let stale_document = AutoCommit::new().save();
        snapshot.document = document.save();
        let payload = WorkspaceDeviceRevocationPayload {
            kind: "workspace-device-revocation".into(),
            version: 1,
            workspace_id: "workspace".into(),
            person_id: handshake["peer"]["advertisement"]["payload"]["personId"]
                .as_str()
                .unwrap()
                .into(),
            device_id,
            workspace_heads,
            revoked_at: "1970-01-01T00:00:00.000Z".into(),
            restores: None,
        };
        let signed = sign_json_envelope(
            &[2; 32],
            serde_json::to_value(&payload).unwrap(),
            &owner_device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        snapshot
            .device_revocations
            .push(WorkspaceDeviceRevocationEvidence {
                record: WorkspaceDeviceRevocation {
                    payload,
                    signer_key_id: signed.signer_key_id,
                    signature: signed.signature,
                },
                signer: owner,
            });
        snapshot.document = stale_document;
        assert!(
            crate::authorization::ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(
                &snapshot, 0
            )
            .is_err()
        );
        assert_eq!(
            admit_mesh_peer(handshake, &snapshot, "remote-endpoint", 0).unwrap_err(),
            "Mesh peer access is revoked"
        );
        assert_eq!(
            sessions.refresh(&snapshot, 0).unwrap(),
            vec!["remote-endpoint"]
        );
        assert!(sessions.peer("workspace", "remote-endpoint").is_none());
    }
}
