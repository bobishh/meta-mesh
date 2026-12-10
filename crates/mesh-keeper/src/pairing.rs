use std::{
    fs,
    io::{self, Write},
    path::Path,
    time::Duration,
};

use iroh::{EndpointAddr, EndpointId, RelayUrl};
use meta_mesh_core::{
    DEFAULT_SIGNATURE_DOMAIN, DeviceCertificatePayload, ScopeAuthoritySnapshot, ScopedInvitation,
    WorkspaceAuthority, WorkspaceGrant, WorkspaceJoinHandshake, WorkspaceJoinInvitation,
    WorkspaceJoinResponse, WorkspaceRole, WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer,
    parse_invitation, public_key_from_seed, public_key_id, sign_device_certificate,
};
use meta_mesh_native::{NativeNode, NativeNodeOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{
    GatewayError, KeeperProvisioning,
    provisioning::{KeeperCredentials, relay_mode},
};

const CAPABILITIES: [&str; 3] = [
    "iroh-gossip-v1",
    "automerge-sync-v1",
    "device-revocation-v1",
];

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingPairing {
    workspace_id: String,
    owner_person_id: String,
    credentials: KeeperCredentials,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Approval {
    authority: WorkspaceWriteAuthorizationSnapshot,
    grant: WorkspaceGrant,
    archive_authority: Option<ScopeAuthoritySnapshot>,
    owner_peer: Value,
}

impl KeeperProvisioning {
    /// Ask the workspace owner to approve this Keeper's public identity. Save
    /// the authenticated approval before acknowledging it over Iroh.
    pub async fn pair_invitation(
        raw: &str,
        directory: &Path,
        relay: Option<&str>,
    ) -> Result<(), GatewayError> {
        let invitation_time = i64::try_from(now_ms())?;
        let ScopedInvitation::WorkspaceJoin(invitation) = parse_invitation(raw, invitation_time)?
        else {
            return Err("Keeper requires a workspace invitation".into());
        };
        if invitation.workspaces.len() != 1 {
            return Err("Keeper accepts one workspace per invitation".into());
        }
        let provisioned = directory.join("provisioning.json");
        let pending_file = directory.join("pairing.json");
        if provisioned.exists() {
            let existing = Self::load(&provisioned)?;
            if existing.authority.workspace_id != invitation.workspace_id
                || existing.authority.expected_current_owner.person_id
                    != invitation.issuer_person_id
            {
                return Err("Keeper provisioning belongs to another workspace".into());
            }
            return remove_pending(&pending_file, directory);
        }
        create_directory(directory)?;
        let pending = PendingPairing::open(&pending_file, &invitation)?;
        let relay: Option<RelayUrl> = relay.map(str::parse).transpose()?;
        let owner: EndpointId = invitation.issuer_endpoint.parse()?;
        let address = match &relay {
            Some(url) => EndpointAddr::new(owner).with_relay_url(url.clone()),
            None => EndpointAddr::new(owner),
        };
        let node = NativeNode::start_workspace(NativeNodeOptions {
            secret: Some(pending.credentials.iroh_secret),
            relay_mode: relay_mode(relay.as_ref()),
            ..Default::default()
        })
        .await?;
        let result = finish_pairing(
            &node,
            &invitation,
            pending.credentials,
            relay,
            address,
            &provisioned,
        )
        .await;
        let shutdown = node.close().await;
        if result.is_ok() {
            remove_pending(&pending_file, directory)?;
        }
        result.and(shutdown)
    }
}

fn remove_pending(path: &Path, directory: &Path) -> Result<(), GatewayError> {
    match fs::remove_file(path) {
        Ok(()) => fs::File::open(directory)?.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

impl PendingPairing {
    fn open(path: &Path, invite: &WorkspaceJoinInvitation) -> Result<Self, GatewayError> {
        let value: Self = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let pending = Self {
                    workspace_id: invite.workspace_id.clone(),
                    owner_person_id: invite.issuer_person_id.clone(),
                    credentials: KeeperCredentials::generate()?,
                };
                save_private(path, &pending)?;
                pending
            }
            Err(error) => return Err(error.into()),
        };
        if value.workspace_id != invite.workspace_id
            || value.owner_person_id != invite.issuer_person_id
        {
            return Err("Keeper pairing directory belongs to another workspace".into());
        }
        Ok(value)
    }
}

impl KeeperCredentials {
    fn generate() -> Result<Self, GatewayError> {
        let root_seed: [u8; 32] = rand::random();
        let public_key = public_key_from_seed(&root_seed)?;
        let person_id = public_key_id(&public_key)?;
        let device_seed: [u8; 32] = rand::random();
        let device_public_key = public_key_from_seed(&device_seed)?;
        let certificate = sign_device_certificate(
            &root_seed,
            DeviceCertificatePayload {
                kind: "device-certificate".into(),
                version: 1,
                person_id: person_id.clone(),
                device_id: public_key_id(&device_public_key)?,
                device_public_key,
                issuer_certificate_hash: None,
                can_enroll_devices: false,
            },
            &person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )?;
        Ok(Self {
            identity: WorkspaceAuthority {
                person_id,
                public_key,
                certificates: vec![certificate],
            },
            device_seed,
            storage_key: rand::random(),
            iroh_secret: rand::random(),
        })
    }
}

async fn finish_pairing(
    node: &NativeNode,
    invitation: &WorkspaceJoinInvitation,
    credentials: KeeperCredentials,
    relay: Option<RelayUrl>,
    address: EndpointAddr,
    path: &Path,
) -> Result<(), GatewayError> {
    let owner_endpoint = address.id.to_string();
    let mut machine = WorkspaceJoinHandshake::guest(&invitation.secret)?;
    let guest_endpoint = node.endpoint_id().to_string();
    let device = public_key_id(&public_key_from_seed(&credentials.device_seed)?)?;
    let bundle = credentials.advertise(
        &invitation.workspace_id,
        &device,
        &guest_endpoint,
        OffsetDateTime::now_utc(),
    )?;
    let request = machine.send_request(&serde_json::to_vec(&json!({
        "invitationId": invitation.invitation_id, "personId": credentials.identity.person_id,
        "displayName": "Keeper", "replica": "keeper", "meshPeers": [bundle],
    }))?)?;
    let connection = node
        .connect_browser(address.clone(), Duration::from_secs(30))
        .await?;
    let result = async {
        let response = connection
            .exchange(&request, Duration::from_secs(600))
            .await?;
        let payload = match machine.receive_response(&response)? {
            WorkspaceJoinResponse::Accepted(payload) => payload,
            WorkspaceJoinResponse::Rejected(reason) => {
                let ack = machine.acknowledge_rejection()?;
                let _ = connection.exchange(&ack, Duration::from_secs(10)).await;
                return Err(reason.into());
            }
        };
        let install = || -> Result<(), GatewayError> {
            let approval: Approval = serde_json::from_slice(&payload)?;
            if approval.authority.workspace_id != invitation.workspace_id
                || approval.authority.expected_current_owner.person_id
                    != invitation.issuer_person_id
                || !approval.authority.document.is_empty()
                || owner_endpoint != invitation.issuer_endpoint
            {
                return Err("Keeper approval does not match the workspace invitation".into());
            }
            let owner = admit_mesh_peer(
                json!({ "workspaceId": invitation.workspace_id,
                "peer": approval.owner_peer, "capabilities": CAPABILITIES }),
                &approval.authority,
                &owner_endpoint,
                now_ms(),
            )?;
            if owner.role != WorkspaceRole::Owner
                || owner.device_id != invitation.issuer_device_id
                || public_key_id(&invitation.issuer_public_key)? != owner.device_id
            {
                return Err("Keeper approval does not match the signed owner route".into());
            }
            let provisioning = KeeperProvisioning::from_invitation(
                approval.authority,
                credentials,
                approval.grant,
                approval.archive_authority,
                relay,
                address,
            );
            let handshake =
                provisioning.handshake(&device, &guest_endpoint, OffsetDateTime::now_utc())?;
            let self_peer = admit_mesh_peer(
                handshake,
                &provisioning.authority,
                &guest_endpoint,
                now_ms(),
            )?;
            if self_peer.role != WorkspaceRole::Visitor || self_peer.device_id != device {
                return Err(
                    "Keeper approval requires a Visitor grant addressed to this device".into(),
                );
            }
            save_private(path, &provisioning)
        };
        if let Err(error) = install() {
            let ack = machine.reject_accepted_response(&error.to_string())?;
            let _ = connection.exchange(&ack, Duration::from_secs(10)).await;
            return Err(error);
        }
        let ack = machine.acknowledge_success(&Sha256::digest(&payload))?;
        connection.exchange(&ack, Duration::from_secs(20)).await?;
        Ok(())
    }
    .await;
    connection.close();
    result
}

fn now_ms() -> i128 {
    OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000
}

fn save_private(path: &Path, value: &impl Serialize) -> Result<(), GatewayError> {
    let parent = path
        .parent()
        .ok_or("Keeper provisioning needs a directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn create_directory(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)
}
