//! Deterministic fixtures shared by native, Keeper and WASM conformance tests.
use automerge::{
    ActorId, AutoCommit, Change, ROOT, ReadDoc,
    transaction::{CommitOptions, Transactable},
};
use meta_mesh_core::{
    DEFAULT_SIGNATURE_DOMAIN, DeviceCertificatePayload, ScopeAuthoritySnapshot, WorkspaceAuthority,
    WorkspaceWriteAuthorizationSnapshot,
    causal_admission::{AdmissionContent, CausalContentChange},
    public_key_from_seed, public_key_id, sign_device_certificate, sign_json_envelope,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{AppAuthority, MirrorScope, Participant, WorkspaceConfig};

#[cfg(test)]
thread_local! {
    pub(crate) static ADMISSION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
pub struct TextAuthority<const KIND: u8>;

impl<const KIND: u8> TextAuthority<KIND> {
    fn field(&self) -> &'static str {
        if KIND == 0 { "title" } else { "label" }
    }
}

impl<const KIND: u8> AdmissionContent for TextAuthority<KIND> {
    fn rejection(&mut self, mut change: CausalContentChange<'_>) -> Result<Option<String>, String> {
        let (_, after) = change.roots()?;
        use automerge::hydrate::Value::Map;
        let allowed = matches!(after.as_ref(), Map(fields) if fields.len() == 1 && fields.get(self.field()).is_some());
        Ok((!allowed).then(|| "Write outside application scope".into()))
    }
}

impl<const KIND: u8> AppAuthority for TextAuthority<KIND> {
    type Command = String;
    type State = Option<String>;
    type PublicProjection = String;
    type Error = String;

    fn policy_id(&self) -> &'static str {
        if KIND == 0 {
            "fixture-title@1"
        } else {
            "fixture-label@1"
        }
    }

    fn validate_and_encode_command(
        &self,
        admitted: &[u8],
        actor: &ActorId,
        command: &String,
        options: CommitOptions,
    ) -> Result<Change, String> {
        if command.is_empty() {
            return Err("Missing required text".into());
        }
        let mut document = AutoCommit::load(admitted)
            .map_err(|error| error.to_string())?
            .with_actor(actor.clone());
        document
            .put(ROOT, self.field(), command.as_str())
            .map_err(|error| error.to_string())?;
        document.commit_with(options).ok_or("Missing test change")?;
        document
            .get_last_local_change()
            .ok_or("Missing local test change".into())
    }

    fn admission_content(&mut self) -> &mut dyn AdmissionContent {
        #[cfg(test)]
        ADMISSION_CALLS.with(|calls| calls.set(calls.get() + 1));
        self
    }

    fn project_state(&self, bytes: &[u8]) -> Result<Self::State, String> {
        let doc = AutoCommit::load(bytes).map_err(|error| error.to_string())?;
        Ok(doc
            .get(ROOT, self.field())
            .map_err(|error| error.to_string())?
            .and_then(|(value, _)| value.as_str().map(str::to_owned)))
    }
}

pub const WORKSPACE: &str = "workspace";
pub const NOW_MS: u64 = 1_800_000_000_000;

pub fn identity(person_seed: u8, device_byte: u8) -> (Participant, String) {
    let seed = [person_seed; 32];
    let device_seed = [device_byte; 32];
    let public_key = public_key_from_seed(&seed).unwrap();
    let person_id = public_key_id(&public_key).unwrap();
    let device_public_key = public_key_from_seed(&device_seed).unwrap();
    let device_id = public_key_id(&device_public_key).unwrap();
    let cert = sign_device_certificate(
        &seed,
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
        Participant {
            device_seed,
            identity: WorkspaceAuthority {
                person_id,
                public_key,
                certificates: vec![cert],
            },
            grant: None,
            automation_operation: None,
        },
        device_id,
    )
}

pub fn signed<T: DeserializeOwned>(
    seed: &[u8; 32],
    payload: Value,
    signer: &str,
    domain: &str,
) -> T {
    from_value(json!(
        sign_json_envelope(seed, payload, signer, domain).unwrap()
    ))
}

pub fn from_value<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

pub fn snapshot(owner: &Participant) -> WorkspaceWriteAuthorizationSnapshot {
    WorkspaceWriteAuthorizationSnapshot {
        workspace_id: WORKSPACE.into(),
        genesis_owner: owner.identity.clone(),
        genesis_epoch: 1,
        expected_current_owner: owner.identity.clone(),
        document: AutoCommit::new().save(),
        ownership_transfers: vec![],
        succession_claims: vec![],
        revocations: vec![],
        device_revocations: vec![],
        departures: vec![],
    }
}

pub fn workspace_config(participant: &Participant, device: &str, mirror: bool) -> WorkspaceConfig {
    WorkspaceConfig {
        local_device: device.into(),
        local_person: participant.identity.person_id.clone(),
        local_access_epoch: 1,
        local_grant: None,
        mirror: mirror.then(|| MirrorScope {
            scope_id: "rusty".into(),
            key_epoch: 1,
            service_public_key: public_key_from_seed(&[63; 32]).unwrap(),
            policy_revision: 1,
            key: [17; 32],
            history: Default::default(),
        }),
        archive_authority: None,
    }
}

pub fn member(
    owner: &Participant,
    person_seed: u8,
    device_byte: u8,
    role: &str,
) -> (Participant, String) {
    let (mut participant, device) = identity(person_seed, device_byte);
    let mut payload = json!({ "kind": "workspace-grant", "version": 1, "grantId": format!("grant-{person_seed}"),
        "workspaceId": WORKSPACE, "personId": participant.identity.person_id, "role": role, "accessEpoch": 1 });
    if role == "automation" {
        payload["automation"] =
            json!({ "membership": { "version": 1, "definitionId": "fixture-text" } });
    }
    let owner_device = &owner.identity.certificates[0].payload.device_id;
    participant.grant = Some(signed(
        &owner.device_seed,
        payload,
        owner_device,
        DEFAULT_SIGNATURE_DOMAIN,
    ));
    (participant, device)
}

pub fn handshake(participant: &Participant, device: &str, endpoint: &str, tab: &str) -> Value {
    handshake_at(participant, device, endpoint, tab, NOW_MS)
}

pub fn handshake_at(
    participant: &Participant,
    device: &str,
    endpoint: &str,
    tab: &str,
    now: u64,
) -> Value {
    let issued_at = time::OffsetDateTime::from_unix_timestamp((now / 1000) as i64)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let payload = json!({ "kind": "peer-advertisement", "version": 1, "workspaceId": WORKSPACE,
        "personId": participant.identity.person_id, "deviceId": device, "endpoint": endpoint,
        "instanceId": tab, "issuedAt": issued_at });
    let advertisement: Value = signed(
        &participant.device_seed,
        payload,
        device,
        DEFAULT_SIGNATURE_DOMAIN,
    );
    json!({ "workspaceId": WORKSPACE, "peer": { "advertisement": advertisement,
        "publicKey": participant.identity.public_key, "certificates": participant.identity.certificates, "grant": participant.grant },
        "capabilities": ["workspace-engine-v1", "device-revocation-v1"] })
}

pub fn archive_scope(owner: &Participant) -> ScopeAuthoritySnapshot {
    let device = &owner.identity.certificates[0].payload.device_id;
    let genesis: Value = signed(
        &owner.device_seed,
        json!({ "kind":"scope-genesis", "version":1, "scopeId":WORKSPACE,
        "creator":owner.identity, "controlEpoch":1 }),
        device,
        DEFAULT_SIGNATURE_DOMAIN,
    );
    from_value(json!({ "genesis": genesis }))
}

#[cfg(feature = "wasm")]
pub fn parity_input() -> Value {
    let (owner, device) = identity(1, 2);
    let mut peer = crate::WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&owner, &device, true),
        snapshot(&owner),
        NOW_MS,
    )
    .unwrap();
    peer.submit(
        &"from peer".into(),
        &owner,
        CommitOptions::default(),
        NOW_MS,
    )
    .unwrap();
    let peer_frame = peer.state.delivery.journal.values().next().unwrap();
    let object = &peer.state.mirror.outbox.values().next().unwrap().object;
    json!({
        "config": workspace_config(&owner, &device, true),
        "snapshot": snapshot(&owner),
        "steps": [
            {"time":NOW_MS, "request":{"type":"dispatch", "event":{"type":"peerFrame", "endpoint":"peer",
                "handshake":handshake(&owner, &device, "peer", "tab"), "id":peer_frame.id().unwrap(),"frame":peer_frame}}},
            {"time":NOW_MS, "request":{"type":"dispatch", "event":{"type":"mirrorObject", "sequence":1,"object":object}}},
            {"time":NOW_MS, "request":{"type":"submit", "command":"offline", "participant":{
                "deviceSeed":owner.device_seed,"identity":owner.identity}}},
            {"time":NOW_MS, "request":{"type":"dispatch", "event":{"type":"tick"}}},
            {"time":NOW_MS, "request":{"type":"submit", "command":"", "participant":{
                "deviceSeed":owner.device_seed,"identity":owner.identity}}},
            {"time":NOW_MS + 1000, "request":{"type":"dispatch", "event":{"type":"mirrorSnapshot"}}}
        ],
    })
}

#[cfg(feature = "wasm")]
pub fn parity_native() -> Value {
    let input = parity_input();
    let mut previous = None;
    let mut results = vec![];
    for step in input["steps"].as_array().unwrap() {
        let result = crate::wasm::evaluate(
            TextAuthority::<0>,
            &input["config"].to_string(),
            &input["snapshot"].to_string(),
            previous.as_deref(),
            &step["request"].to_string(),
            step["time"].as_u64().unwrap(),
        )
        .unwrap();
        let value: Value = from_value(serde_json::from_str(&result).unwrap());
        previous = Some(value["checkpoint"].as_str().unwrap().to_owned());
        results.push(value);
    }
    json!({"input":input,"results":results})
}
