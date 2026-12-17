use std::{path::Path, sync::Arc};

use automerge::AutoCommit;
use iroh::{EndpointAddr, RelayMode, RelayUrl};
use meta_mesh_core::{
    DEFAULT_SIGNATURE_DOMAIN, ScopeAuthoritySnapshot, WorkspaceAuthority, WorkspaceRole,
    WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer, public_key_from_seed, public_key_id,
    sign_json_envelope,
};
use meta_mesh_native::{
    NativeNode, NativeNodeOptions, rusty_workspace::RustyWorkspaceClient,
    workspace::NativeWorkspaceRunner,
};
use meta_mesh_workspace::{AppAuthority, MirrorScope, WorkspaceConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, macros::format_description};

use crate::{GatewayError, Keeper};

/// Credentials issued when an owner provisions a new Keeper replica.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeeperProvisioning {
    pub(crate) authority: WorkspaceWriteAuthorizationSnapshot,
    pub(crate) credentials: KeeperCredentials,
    pub(crate) grant: meta_mesh_core::WorkspaceGrant,
    pub(crate) archive_authority: Option<ScopeAuthoritySnapshot>,
    pub(crate) relay: Option<RelayUrl>,
    rusty: Option<RustyProvisioning>,
    #[serde(default)]
    pub(crate) peers: Vec<EndpointAddr>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RustyProvisioning {
    mirror: MirrorScope,
    origin: String,
    read_token: String,
    write_token: String,
    service_public_key: String,
    policy_revision: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeeperCredentials {
    pub(crate) identity: WorkspaceAuthority,
    pub(crate) device_seed: [u8; 32],
    pub(crate) storage_key: [u8; 32],
    pub(crate) iroh_secret: [u8; 32],
}

impl KeeperProvisioning {
    pub fn load(path: &Path) -> Result<Self, GatewayError> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    }

    pub(crate) fn from_invitation(
        authority: WorkspaceWriteAuthorizationSnapshot,
        credentials: KeeperCredentials,
        grant: meta_mesh_core::WorkspaceGrant,
        archive_authority: Option<ScopeAuthoritySnapshot>,
        relay: Option<RelayUrl>,
        address: EndpointAddr,
    ) -> Self {
        Self {
            authority,
            credentials,
            grant,
            archive_authority,
            relay,
            rusty: None,
            peers: vec![address],
        }
    }

    /// Open an empty replica or reopen its encrypted checkpoint in the same directory.
    pub async fn open<A: AppAuthority>(
        self,
        authority: impl Fn() -> A + Send + Sync + 'static,
        directory: &Path,
    ) -> Result<Keeper<A>, GatewayError>
    where
        A::Error: std::fmt::Display,
    {
        let replica = &self.credentials;
        if replica.identity.person_id == self.authority.expected_current_owner.person_id
            || self.grant.payload.role != WorkspaceRole::Visitor
        {
            return Err("Keeper requires a separate Visitor identity".into());
        }
        let device = public_key_id(&public_key_from_seed(&replica.device_seed)?)?;
        let endpoint = iroh::SecretKey::from_bytes(&replica.iroh_secret).public();
        let now = OffsetDateTime::now_utc();
        let handshake = self.handshake(&device, &endpoint.to_string(), now)?;
        let mut snapshot = self.authority;
        if !snapshot.document.is_empty() {
            return Err("Keeper provisioning requires an empty workspace seed".into());
        }
        snapshot.document = AutoCommit::new().save();
        let peer = admit_mesh_peer(
            handshake.clone(),
            &snapshot,
            &endpoint.to_string(),
            now.unix_timestamp_nanos() / 1_000_000,
        )?;
        if peer.role != WorkspaceRole::Visitor || peer.device_id != device {
            return Err("Keeper provisioning does not authorize this device".into());
        }
        let (mirror, rusty) = match self.rusty {
            Some(access) => {
                let client = RustyWorkspaceClient::new(
                    &access.origin,
                    &access.mirror.scope_id,
                    access.read_token,
                    access.write_token,
                    access.service_public_key,
                    access.policy_revision,
                )?;
                (Some(access.mirror), Some(client))
            }
            None => (None, None),
        };
        let config = WorkspaceConfig {
            local_device: device,
            local_person: replica.identity.person_id.clone(),
            local_access_epoch: self.grant.payload.effective_access_epoch(),
            local_grant: Some(meta_mesh_workspace::grant_binding(&handshake["peer"]["grant"])?),
            mirror,
            archive_authority: self.archive_authority,
        };
        let node = Arc::new(
            NativeNode::start_workspace(NativeNodeOptions {
                secret: Some(replica.iroh_secret),
                relay_mode: relay_mode(self.relay.as_ref()),
                storage_path: Some(directory.join("blobs")),
                accept_unlisted_browser_rpc: true,
                ..Default::default()
            })
            .await?,
        );
        let runner = NativeWorkspaceRunner::open(
            authority,
            snapshot,
            config,
            handshake,
            node,
            rusty,
            &directory.join("workspace"),
            replica.storage_key,
        )?
        .with_peer_blob_signing_key(replica.device_seed)?;
        let mut keeper = Keeper::new(runner);
        keeper.initial_peers = self.peers;
        Ok(keeper)
    }

    pub(crate) fn handshake(
        &self,
        device: &str,
        endpoint: &str,
        now: OffsetDateTime,
    ) -> Result<Value, GatewayError> {
        let mut peer =
            self.credentials
                .advertise(&self.authority.workspace_id, device, endpoint, now)?;
        peer["grant"] = serde_json::to_value(&self.grant)?;
        Ok(json!({
            "workspaceId": self.authority.workspace_id,
            "peer": peer,
            "capabilities": ["workspace-engine-v1", "device-revocation-v1"],
        }))
    }
}

impl KeeperCredentials {
    pub(crate) fn advertise(
        &self,
        workspace: &str,
        device: &str,
        endpoint: &str,
        now: OffsetDateTime,
    ) -> Result<Value, GatewayError> {
        let issued_at = now.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))?;
        let advertisement = sign_json_envelope(
            &self.device_seed,
            json!({
                "kind": "peer-advertisement",
                "version": 1,
                "workspaceId": workspace,
                "personId": self.identity.person_id,
                "deviceId": device,
                "endpoint": endpoint,
                "instanceId": "keeper",
                "deviceName": "Keeper",
                "userAgent": concat!("mesh-keeper/", env!("CARGO_PKG_VERSION")),
                "issuedAt": issued_at,
            }),
            device,
            DEFAULT_SIGNATURE_DOMAIN,
        )?;
        Ok(json!({
            "advertisement": advertisement,
            "publicKey": self.identity.public_key,
            "certificates": self.identity.certificates,
        }))
    }
}

pub(crate) fn relay_mode(relay: Option<&RelayUrl>) -> RelayMode {
    relay
        .map(|url| RelayMode::custom([url.clone()]))
        .unwrap_or(RelayMode::Default)
}
