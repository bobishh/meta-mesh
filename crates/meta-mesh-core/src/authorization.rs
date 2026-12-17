use std::collections::HashSet;

use automerge::{AutoCommit, ChangeHash};
use serde::{Deserialize, Serialize};

use crate::{
    DEFAULT_SIGNATURE_DOMAIN, DeviceCertificate, PublicIdentity, SignedEnvelope,
    WorkspaceAuthority, WorkspaceDeviceRevocation, public_key_id, verify_device_certificate_chain,
    verify_signed_envelope,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceRole {
    Owner,
    Editor,
    Visitor,
    Automation,
}

/// Signed application claims and the protocol fields that bind their authority.
/// Content policy interprets the claims. MetaMesh verifies their signature,
/// lifetime and issuer or workspace membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomationGrantScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<AutomationServiceBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<AutomationMembershipBinding>,
    #[serde(flatten)]
    claims: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationMembershipBinding {
    pub version: u8,
    pub definition_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationServiceBinding {
    pub version: u8,
    pub definition_id: String,
    pub issuer_key_id: String,
}

impl AutomationGrantScope {
    /// Application fields retained in the signed scope object.
    pub fn claims(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.claims
    }

    pub fn is_expired_at(&self, now_ms: i128) -> bool {
        self.expires_at
            .is_some_and(|expiry| i128::from(expiry) <= now_ms)
    }

    fn validate(&self) -> Result<(), String> {
        match (&self.service, &self.membership, self.expires_at) {
            (None, None, Some(_)) => {}
            (Some(service), None, None) if service.valid() => {}
            (None, Some(membership), None)
                if membership.version == 1
                    && valid_automation_definition_id(&membership.definition_id) => {}
            _ => return Err("Invalid automation grant lifetime".to_string()),
        }
        Ok(())
    }
}

impl AutomationServiceBinding {
    fn valid(&self) -> bool {
        let is_id_character = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        self.version == 1
            && valid_automation_definition_id(&self.definition_id)
            && self.issuer_key_id.len() == 43
            && self.issuer_key_id.bytes().all(is_id_character)
    }
}

fn valid_automation_definition_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(bound(deserialize = "Scope: Deserialize<'de>"))]
pub struct ScopedWorkspaceGrantPayload<Scope> {
    pub kind: String,
    pub version: u8,
    pub grant_id: String,
    pub workspace_id: String,
    pub person_id: String,
    pub role: WorkspaceRole,
    // Absence is part of the signed legacy JSON. Do not materialize its
    // effective value before signature verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation: Option<Scope>,
}

impl<Scope> ScopedWorkspaceGrantPayload<Scope> {
    pub fn effective_access_epoch(&self) -> u64 {
        self.access_epoch.unwrap_or(1)
    }
}

pub type WorkspaceGrantPayload = ScopedWorkspaceGrantPayload<AutomationGrantScope>;
pub type WorkspaceGrant<Scope = AutomationGrantScope> =
    SignedEnvelope<ScopedWorkspaceGrantPayload<Scope>>;

pub const AUTOMATION_SERVICE_CREDENTIAL_DOMAIN: &str = "MESH-AUTOMATION-SERVICE/1";
const AUTOMATION_CREDENTIAL_MAX_LIFETIME_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationServiceCredentialPayload {
    pub kind: String,
    pub version: u8,
    pub grant_id: String,
    pub approval_signature: String,
    pub device_id: String,
    pub scope_id: String,
    pub authority_revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<AutomationOperationBinding>,
}

pub type AutomationServiceCredential = SignedEnvelope<AutomationServiceCredentialPayload>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutomationOperationKind {
    WorkspaceChanges,
    ChatMessage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationOperationBinding {
    pub kind: AutomationOperationKind,
    pub signature: String,
}

impl AutomationOperationBinding {
    pub fn is_valid(&self) -> bool {
        self.signature.len() == 86
            && self
                .signature
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomationOperationEvidence {
    pub issuer_public_key: String,
    pub credential: AutomationServiceCredential,
}

#[derive(Clone, Copy)]
pub struct AutomationCredentialBinding<'a> {
    pub workspace_id: &'a str,
    pub person_id: &'a str,
    pub device_id: &'a str,
    pub scope_id: &'a str,
    pub access_epoch: u64,
    pub authority_revision: u64,
}

/// The signed proof a device attaches to a batch of Automerge workspace changes.
///
/// This deliberately contains no local-state assertion such as a claimed role. The
/// receiver derives the role from `WorkspaceWriteAuthorizationContext` after it
/// has verified this signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceChangeAuthorizationPayload {
    pub kind: String,
    pub version: u8,
    pub workspace_id: String,
    pub hashes: Vec<String>,
    pub person_id: String,
    pub device_id: String,
}

pub type WorkspaceChangeAuthorization = SignedEnvelope<WorkspaceChangeAuthorizationPayload>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingWorkspaceChangeAuthorization {
    pub signed: WorkspaceChangeAuthorization,
    pub public_key: String,
    pub certificates: Vec<DeviceCertificate>,
    #[serde(default)]
    pub grant: Option<WorkspaceGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation_operation: Option<AutomationOperationEvidence>,
}

/// A device revocation and the identity that signed it. The evidence is checked
/// while constructing the authorization decision, rather than trusting a host
/// supplied `revoked` or `verified` flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDeviceRevocationEvidence {
    pub record: WorkspaceDeviceRevocation,
    pub signer: WorkspaceAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDepartureEvidence {
    pub record: crate::authority::WorkspaceDeparture,
    pub authority: WorkspaceAuthority,
}

/// Raw, explicit authority evidence for a document. `admit_workspace_change_authorization`
/// verifies this snapshot before it uses it; callers cannot supply a claimed
/// current owner or historical hash set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceWriteAuthorizationSnapshot {
    pub workspace_id: String,
    pub genesis_owner: WorkspaceAuthority,
    pub genesis_epoch: u64,
    pub expected_current_owner: WorkspaceAuthority,
    #[cfg_attr(
        target_family = "wasm",
        serde(deserialize_with = "deserialize_document_bytes")
    )]
    pub document: Vec<u8>,
    #[serde(default)]
    pub ownership_transfers: Vec<crate::WorkspaceOwnershipTransfer>,
    #[serde(default)]
    pub succession_claims: Vec<crate::WorkspaceSuccessionClaim>,
    #[serde(default)]
    pub revocations: Vec<crate::WorkspaceRevocation>,
    #[serde(default)]
    pub device_revocations: Vec<WorkspaceDeviceRevocationEvidence>,
    #[serde(default)]
    pub departures: Vec<WorkspaceDepartureEvidence>,
}

#[cfg(target_family = "wasm")]
fn deserialize_document_bytes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    struct DocumentBytes;

    impl<'de> serde::de::Visitor<'de> for DocumentBytes {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("an Automerge byte buffer")
        }

        fn visit_byte_buf<E: serde::de::Error>(self, bytes: Vec<u8>) -> Result<Self::Value, E> {
            Ok(bytes)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            sequence: A,
        ) -> Result<Self::Value, A::Error> {
            Vec::deserialize(serde::de::value::SeqAccessDeserializer::new(sequence))
        }
    }

    // The browser adapter copies Uint8Array directly and still accepts numeric arrays.
    deserializer.deserialize_byte_buf(DocumentBytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedWorkspaceChange {
    pub hash: String,
    pub role: WorkspaceRole,
}

pub const MAX_WORKSPACE_CHANGE_AUTHORIZATION_HASHES: usize = 256;
pub const MAX_WORKSPACE_DEVICE_REVOCATIONS: usize = 512;

/// Verifies a signed workspace-change authorization against explicit authority
/// state. The returned hashes are restricted to `needed_hashes`; callers must
/// still validate the actual document changes separately.
pub fn admit_workspace_change_authorization(
    incoming: &IncomingWorkspaceChangeAuthorization,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    needed_hashes: &[String],
    now_ms: i128,
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    let context = ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(snapshot, now_ms)?;
    admit_with_context(incoming, &context, needed_hashes)
}

/// Verifies a candidate for product admission, including a scoped visitor.
/// A candidate may be committed only after the product admits the exact change.
pub fn admit_workspace_change_candidate(
    incoming: &IncomingWorkspaceChangeAuthorization,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    needed_hashes: &[String],
    now_ms: i128,
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    let context = ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(snapshot, now_ms)?;
    let needed = needed_hashes.iter().collect();
    admit_with_needed_for_causal(incoming, &context, &needed, true)
}

/// Validates one authority snapshot for the entire batch. No partial result is
/// returned when any proof fails, including on an empty batch with invalid context.
pub fn admit_workspace_change_authorizations(
    incoming: &[IncomingWorkspaceChangeAuthorization],
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    needed_hashes: &[String],
    now_ms: i128,
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    if incoming.len() > 20_000 {
        return Err("Too many workspace change authorizations".to_string());
    }
    let context = ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(snapshot, now_ms)?;
    let mut admitted = Vec::new();
    for record in incoming {
        admitted.extend(admit_with_context(record, &context, needed_hashes)?);
    }
    Ok(admitted)
}

fn admit_with_context(
    incoming: &IncomingWorkspaceChangeAuthorization,
    context: &ValidatedWorkspaceWriteAuthorizationContext,
    needed_hashes: &[String],
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    let needed = needed_hashes
        .iter()
        .collect::<std::collections::HashSet<_>>();
    admit_with_needed(incoming, context, &needed)
}

pub(crate) fn admit_with_needed(
    incoming: &IncomingWorkspaceChangeAuthorization,
    context: &ValidatedWorkspaceWriteAuthorizationContext,
    needed: &std::collections::HashSet<&String>,
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    admit_with_needed_for_causal(incoming, context, needed, false)
}

pub(crate) fn admit_with_needed_for_causal(
    incoming: &IncomingWorkspaceChangeAuthorization,
    context: &ValidatedWorkspaceWriteAuthorizationContext,
    needed: &std::collections::HashSet<&String>,
    allow_visitor_candidate: bool,
) -> Result<Vec<AuthorizedWorkspaceChange>, String> {
    let payload = &incoming.signed.payload;
    if !payload.hashes.iter().any(|hash| needed.contains(hash)) {
        return Err("Workspace change authorization does not cover an incoming change".to_string());
    }
    verify_workspace_change_signature(incoming, &context.workspace_id)?;
    let (role, grant_epoch) = if let Some(grant) = incoming.grant.as_ref().filter(|grant| {
        grant
            .payload
            .automation
            .as_ref()
            .is_some_and(|scope| scope.service.is_some() || scope.membership.is_some())
    }) {
        context.role_for_standing_automation_change(incoming, grant)?
    } else {
        if incoming.automation_operation.is_some() {
            return Err("Operation attestation requires standing service approval".to_string());
        }
        context.role_for(
            &payload.person_id,
            &payload.device_id,
            incoming.grant.as_ref(),
        )?
    };
    if role == WorkspaceRole::Visitor && !allow_visitor_candidate {
        return Err("Visitors cannot write workspace changes".to_string());
    }
    Ok(payload
        .hashes
        .iter()
        .filter(|hash| needed.contains(hash))
        .filter_map(|hash| {
            if !context.revocation_allows(&payload.person_id, grant_epoch, hash)
                || !context.device_revocation_allows(&payload.person_id, &payload.device_id, hash)
                || (role == WorkspaceRole::Owner
                    && payload.person_id != context.current_owner.person_id
                    && !context
                        .historical_hashes
                        .get(&payload.person_id)
                        .is_some_and(|hashes| hashes.contains(hash)))
            {
                None
            } else {
                Some(AuthorizedWorkspaceChange {
                    hash: hash.clone(),
                    role,
                })
            }
        })
        .collect())
}

pub(crate) struct ValidatedWorkspaceWriteAuthorizationContext {
    pub(crate) workspace_id: String,
    pub(crate) current_owner: WorkspaceAuthority,
    now_ms: i128,
    enforce_automation_expiry: bool,
    pub(crate) historical_owners: Vec<WorkspaceAuthority>,
    pub(crate) historical_hashes:
        std::collections::HashMap<String, std::collections::HashSet<String>>,
    revoked_devices:
        std::collections::HashMap<(String, String), Vec<std::collections::HashSet<String>>>,
    revocation_boundaries: std::collections::HashMap<String, Vec<RevocationBoundary>>,
    departure_boundaries: std::collections::HashMap<String, Vec<RevocationBoundary>>,
}

struct RevocationBoundary {
    epoch: u64,
    hashes: std::collections::HashSet<String>,
}

impl ValidatedWorkspaceWriteAuthorizationContext {
    /// Reclassify retained history without trusting author timestamps as a
    /// chronology proof. Automation expiry is checked at access/execution time.
    pub(crate) fn from_snapshot_causal(
        raw: &WorkspaceWriteAuthorizationSnapshot,
    ) -> Result<Self, String> {
        let mut context = Self::from_snapshot(raw, i128::MAX / 2)?;
        context.enforce_automation_expiry = false;
        Ok(context)
    }

    pub(crate) fn from_valid_document_causal(
        raw: &WorkspaceWriteAuthorizationSnapshot,
        document: &mut AutoCommit,
        suffix: &HashSet<ChangeHash>,
        records: &[IncomingWorkspaceChangeAuthorization],
        needed: &HashSet<&String>,
    ) -> Result<Self, String> {
        validate_snapshot_limits(raw)?;
        let graph = project_authority_boundaries(raw, document, suffix, records, needed);
        Self::from_causal_graph(raw, &graph)
    }

    pub(crate) fn from_causal_graph(
        raw: &WorkspaceWriteAuthorizationSnapshot,
        graph: &DocumentGraph,
    ) -> Result<Self, String> {
        let mut context = Self::from_history(raw, i128::MAX / 2, Some(graph))?;
        context.enforce_automation_expiry = false;
        Ok(context)
    }

    pub(crate) fn from_snapshot(
        raw: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: i128,
    ) -> Result<Self, String> {
        if raw.document.is_empty() {
            return Err("Invalid workspace write authority context".into());
        }
        Self::from_history(raw, now_ms, None)
    }

    pub(crate) fn from_history(
        raw: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: i128,
        open_graph: Option<&DocumentGraph>,
    ) -> Result<Self, String> {
        validate_snapshot_limits(raw)?;
        validate_authority(&raw.genesis_owner)?;
        validate_authority(&raw.expected_current_owner)?;
        let loaded;
        let by_hash = match open_graph {
            Some(graph) => graph,
            None => {
                loaded = document_hashes(&raw.document)?;
                &loaded
            }
        };
        let (current_owner, historical_owners, ownership_frontiers) =
            verified_ownership_chain_with_graph(
                raw,
                now_ms,
                &std::collections::HashSet::new(),
                true,
                by_hash,
            )?;
        if current_owner.person_id != raw.expected_current_owner.person_id
            || current_owner.public_key != raw.expected_current_owner.public_key
        {
            return Err("Workspace ownership chain does not match the expected owner".to_string());
        }
        let mut authorities = historical_owners.clone();
        authorities.push(current_owner.clone());
        let revocation_boundaries = verified_revocation_boundaries(
            raw,
            &authorities,
            &current_owner.person_id,
            &ownership_frontiers,
            now_ms,
            by_hash,
        )?;
        // The final pass builds the retained frontiers after checking revocations.
        // Release this history-sized temporary before allocating its replacement.
        drop(ownership_frontiers);
        let revoked_people = revocation_boundaries
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        let (current_owner, historical_owners, historical_hashes) =
            verified_ownership_chain_with_graph(raw, now_ms, &revoked_people, true, by_hash)?;
        let mut revoked_devices = std::collections::HashMap::<
            (String, String),
            Vec<std::collections::HashSet<String>>,
        >::new();
        let restored = crate::authority::restored_device_revocations(
            raw.device_revocations
                .iter()
                .map(|value| (&value.record, &value.signer)),
            &current_owner.person_id,
        )?;
        for evidence in &raw.device_revocations {
            validate_authority(&evidence.signer)?;
            let signed_by_owner = std::iter::once(&current_owner)
                .chain(historical_owners.iter())
                .any(|authority| {
                    authority.person_id == evidence.signer.person_id
                        && authority.public_key == evidence.signer.public_key
                        && owner_control_frontier_allowed(
                            &authority.person_id,
                            &current_owner.person_id,
                            &evidence.record.payload.workspace_heads,
                            &historical_hashes,
                        )
                        && crate::authority::verify_workspace_device_revocation(
                            &evidence.record,
                            &raw.workspace_id,
                            &authority.person_id,
                            &evidence.signer,
                            now_ms,
                        )
                        .is_ok()
                });
            let signed_by_subject = !signed_by_owner
                && crate::authority::verify_workspace_device_revocation(
                    &evidence.record,
                    &raw.workspace_id,
                    &current_owner.person_id,
                    &evidence.signer,
                    now_ms,
                )
                .is_ok();
            if !signed_by_owner && !signed_by_subject {
                return Err("Invalid workspace device revocation".to_string());
            }
            let payload = &evidence.record.payload;
            if payload.restores.is_some() || restored.contains(&evidence.record.signature) {
                continue;
            }
            let hashes = ancestry(&payload.workspace_heads, by_hash)?;
            let key = (payload.person_id.clone(), payload.device_id.clone());
            revoked_devices.entry(key).or_default().push(hashes);
        }
        let departure_boundaries = verified_departure_boundaries(raw, now_ms, by_hash)?;
        Ok(Self {
            workspace_id: raw.workspace_id.clone(),
            current_owner,
            now_ms,
            enforce_automation_expiry: true,
            historical_owners,
            historical_hashes,
            revoked_devices,
            revocation_boundaries,
            departure_boundaries,
        })
    }

    fn role_for_standing_automation_change(
        &self,
        incoming: &IncomingWorkspaceChangeAuthorization,
        grant: &WorkspaceGrant,
    ) -> Result<(WorkspaceRole, Option<u64>), String> {
        let payload = &incoming.signed.payload;
        let scope = grant
            .payload
            .automation
            .as_ref()
            .ok_or("Missing automation scope")?;
        let evidence = match (&scope.service, &incoming.automation_operation) {
            (Some(_), Some(evidence)) => Some(evidence),
            (Some(_), None) => {
                return Err("Standing automation change requires issuer evidence".into());
            }
            (None, Some(_)) => {
                return Err("Operation attestation requires standing service approval".into());
            }
            (None, None) => None,
        };
        if grant.payload.workspace_id != self.workspace_id
            || grant.payload.person_id != payload.person_id
        {
            return Err("Standing automation approval does not match this change".to_string());
        }
        let operation = AutomationOperationBinding {
            kind: AutomationOperationKind::WorkspaceChanges,
            signature: incoming.signed.signature.clone(),
        };
        for authority in std::iter::once(&self.current_owner).chain(&self.historical_owners) {
            if authority.person_id != self.current_owner.person_id
                && !self
                    .historical_hashes
                    .get(&authority.person_id)
                    .is_some_and(|accepted| {
                        payload.hashes.iter().all(|hash| accepted.contains(hash))
                    })
            {
                continue;
            }
            let owner = PublicIdentity {
                person_id: authority.person_id.clone(),
                public_key: authority.public_key.clone(),
                display_name: String::new(),
            };
            let allowed = match evidence {
                Some(evidence) => verify_automation_operation_evidence(
                    grant,
                    evidence,
                    &operation,
                    &payload.device_id,
                    &owner,
                    &authority.certificates,
                )
                .is_ok(),
                None => verify_workspace_grant(
                    grant,
                    &self.workspace_id,
                    &payload.person_id,
                    &owner,
                    &authority.certificates,
                )
                .is_ok_and(|role| role == WorkspaceRole::Automation),
            };
            if allowed {
                return Ok((
                    WorkspaceRole::Automation,
                    Some(grant.payload.effective_access_epoch()),
                ));
            }
        }
        Err(if evidence.is_some() {
            "Standing automation change issuer evidence is invalid"
        } else {
            "Standing automation change is outside its owner authority"
        }
        .to_string())
    }

    fn role_for(
        &self,
        person_id: &str,
        _device_id: &str,
        grant: Option<&WorkspaceGrant>,
    ) -> Result<(WorkspaceRole, Option<u64>), String> {
        if person_id == self.current_owner.person_id {
            return Ok((WorkspaceRole::Owner, None));
        }
        let verified_grant = self
            .current_owner_and_history()
            .into_iter()
            .find_map(|authority| {
                let grant = grant?;
                let role = verify_workspace_grant(
                    grant,
                    &self.workspace_id,
                    person_id,
                    &PublicIdentity {
                        person_id: authority.person_id,
                        public_key: authority.public_key,
                        display_name: String::new(),
                    },
                    &authority.certificates,
                )
                .ok()?;
                Some((role, grant.payload.effective_access_epoch()))
            });
        if let Some((role @ (WorkspaceRole::Editor | WorkspaceRole::Visitor), epoch)) =
            verified_grant
        {
            Ok((role, Some(epoch)))
        } else if let Some((WorkspaceRole::Automation, epoch)) = verified_grant {
            let current_owner_identity = PublicIdentity {
                person_id: self.current_owner.person_id.clone(),
                public_key: self.current_owner.public_key.clone(),
                display_name: String::new(),
            };
            if verify_workspace_grant(
                grant.ok_or_else(|| "Invalid automation grant".to_string())?,
                &self.workspace_id,
                person_id,
                &current_owner_identity,
                &self.current_owner.certificates,
            )? != WorkspaceRole::Automation
            {
                return Err("Invalid automation grant signer".to_string());
            }
            let scope = grant
                .and_then(|grant| grant.payload.automation.as_ref())
                .ok_or_else(|| "Invalid automation grant scope".to_string())?;
            scope.validate()?;
            if self.enforce_automation_expiry && scope.is_expired_at(self.now_ms) {
                return Err("Automation grant has expired".to_string());
            }
            Ok((WorkspaceRole::Automation, Some(epoch)))
        } else if self.historical_hashes.contains_key(person_id) {
            Ok((WorkspaceRole::Owner, None))
        } else {
            Err("Visitors cannot write workspace changes".to_string())
        }
    }

    fn current_owner_and_history(&self) -> Vec<WorkspaceAuthority> {
        let mut authorities = Vec::with_capacity(self.historical_owners.len() + 1);
        authorities.push(self.current_owner.clone());
        authorities.extend(self.historical_owners.clone());
        authorities
    }

    fn revocation_allows(&self, person_id: &str, grant_epoch: Option<u64>, hash: &str) -> bool {
        self.boundaries_allow(self.revocation_boundaries.get(person_id), grant_epoch, hash)
            && self.boundaries_allow(self.departure_boundaries.get(person_id), grant_epoch, hash)
    }

    fn boundaries_allow(
        &self,
        boundaries: Option<&Vec<RevocationBoundary>>,
        grant_epoch: Option<u64>,
        hash: &str,
    ) -> bool {
        boundaries.is_none_or(|boundaries| {
            boundaries.iter().all(|boundary| {
                grant_epoch.is_some_and(|epoch| epoch > boundary.epoch)
                    || boundary.hashes.contains(hash)
            })
        })
    }

    fn device_revocation_allows(&self, person_id: &str, device_id: &str, hash: &str) -> bool {
        self.revoked_devices
            .get(&(person_id.to_string(), device_id.to_string()))
            .is_none_or(|boundaries| boundaries.iter().all(|hashes| hashes.contains(hash)))
    }

    pub(crate) fn device_was_revoked(&self, person_id: &str, device_id: &str) -> bool {
        self.revoked_devices
            .contains_key(&(person_id.to_string(), device_id.to_string()))
    }

    pub(crate) fn person_was_departed(&self, person_id: &str) -> bool {
        self.departure_boundaries.contains_key(person_id)
    }

    pub(crate) fn inside_signed_frontiers(
        &self,
        person_id: &str,
        device_id: &str,
        hash: &str,
    ) -> bool {
        self.revocation_boundaries
            .get(person_id)
            .is_none_or(|boundaries| {
                boundaries
                    .iter()
                    .all(|boundary| boundary.hashes.contains(hash))
            })
            && self
                .departure_boundaries
                .get(person_id)
                .is_none_or(|boundaries| {
                    boundaries
                        .iter()
                        .all(|boundary| boundary.hashes.contains(hash))
                })
            && self
                .revoked_devices
                .get(&(person_id.to_string(), device_id.to_string()))
                .is_none_or(|boundaries| boundaries.iter().all(|frontier| frontier.contains(hash)))
    }

    pub(crate) fn inside_all_signed_frontiers(&self, hash: &str) -> bool {
        self.revocation_boundaries
            .values()
            .flatten()
            .all(|boundary| boundary.hashes.contains(hash))
            && self
                .departure_boundaries
                .values()
                .flatten()
                .all(|boundary| boundary.hashes.contains(hash))
            && self
                .revoked_devices
                .values()
                .flatten()
                .all(|frontier| frontier.contains(hash))
    }
}

pub(crate) fn validate_authority(authority: &WorkspaceAuthority) -> Result<(), String> {
    if authority.person_id.is_empty()
        || authority.public_key.is_empty()
        || public_key_id(&authority.public_key)? != authority.person_id
    {
        return Err("Invalid workspace authority".to_string());
    }
    Ok(())
}

#[derive(Clone)]
enum OwnershipTransition {
    Transfer(crate::WorkspaceOwnershipTransfer),
    Succession(crate::WorkspaceSuccessionClaim),
}

impl OwnershipTransition {
    fn from_owner(&self) -> &str {
        match self {
            Self::Transfer(record) => &record.payload.from_owner_person_id,
            Self::Succession(record) => &record.payload.from_owner_person_id,
        }
    }
    fn epoch(&self) -> u64 {
        match self {
            Self::Transfer(record) => record.payload.epoch,
            Self::Succession(record) => record.payload.epoch,
        }
    }
    fn heads(&self) -> &[String] {
        match self {
            Self::Transfer(record) => &record.payload.workspace_heads,
            Self::Succession(record) => &record.payload.workspace_heads,
        }
    }
    fn next_authority(&self) -> WorkspaceAuthority {
        match self {
            Self::Transfer(record) => WorkspaceAuthority {
                person_id: record.payload.to_owner_person_id.clone(),
                public_key: record.payload.to_owner_public_key.clone(),
                certificates: record.payload.to_owner_certificates.clone(),
            },
            Self::Succession(record) => WorkspaceAuthority {
                person_id: record.payload.to_owner_person_id.clone(),
                public_key: record.payload.to_owner_public_key.clone(),
                certificates: record.payload.to_owner_certificates.clone(),
            },
        }
    }
}

pub(crate) fn verified_ownership_chain(
    raw: &WorkspaceWriteAuthorizationSnapshot,
    now_ms: i128,
    revoked_people: &std::collections::HashSet<String>,
    require_document_heads: bool,
) -> Result<
    (
        WorkspaceAuthority,
        Vec<WorkspaceAuthority>,
        std::collections::HashMap<String, std::collections::HashSet<String>>,
    ),
    String,
> {
    let by_hash = if require_document_heads {
        document_hashes(&raw.document)?
    } else {
        std::collections::HashMap::new()
    };
    verified_ownership_chain_with_graph(
        raw,
        now_ms,
        revoked_people,
        require_document_heads,
        &by_hash,
    )
}

type DocumentGraph = std::collections::HashMap<String, Vec<String>>;

fn validate_snapshot_limits(raw: &WorkspaceWriteAuthorizationSnapshot) -> Result<(), String> {
    if raw.workspace_id.is_empty()
        || raw.ownership_transfers.len() > 32
        || raw.succession_claims.len() > 32
        || raw.revocations.len() > 512
        || raw.departures.len() > 512
        || raw.device_revocations.len() > MAX_WORKSPACE_DEVICE_REVOCATIONS
    {
        return Err("Invalid workspace write authority context".into());
    }
    Ok(())
}

// Keep signed frontier membership only for hashes the causal evaluator can ask about.
pub(crate) fn owner_boundary_heads(
    raw: &WorkspaceWriteAuthorizationSnapshot,
) -> impl Iterator<Item = &Vec<String>> {
    raw.ownership_transfers
        .iter()
        .map(|record| &record.payload.workspace_heads)
        .chain(
            raw.succession_claims
                .iter()
                .map(|record| &record.payload.workspace_heads),
        )
}

pub(crate) fn access_boundary_heads(
    raw: &WorkspaceWriteAuthorizationSnapshot,
) -> impl Iterator<Item = &Vec<String>> {
    raw.revocations
        .iter()
        .map(|record| &record.payload.workspace_heads)
        .chain(
            raw.device_revocations
                .iter()
                .map(|value| &value.record.payload.workspace_heads),
        )
        .chain(
            raw.departures
                .iter()
                .map(|value| &value.record.payload.workspace_heads),
        )
}

fn project_authority_boundaries(
    raw: &WorkspaceWriteAuthorizationSnapshot,
    document: &mut AutoCommit,
    suffix: &HashSet<ChangeHash>,
    records: &[IncomingWorkspaceChangeAuthorization],
    needed: &HashSet<&String>,
) -> DocumentGraph {
    let mut graph = DocumentGraph::new();
    let no_historical_queries = HashSet::new();
    for head in access_boundary_heads(raw)
        .filter(|heads| heads.len() <= crate::authority::MAX_WORKSPACE_HEADS)
        .flatten()
        .collect::<HashSet<_>>()
    {
        project_signed_head(document, head, suffix, &no_historical_queries, &mut graph);
    }
    if raw.ownership_transfers.is_empty() && raw.succession_claims.is_empty() {
        return graph;
    }
    let prior_owner_controls = raw
        .revocations
        .iter()
        .filter(|record| record.payload.owner_person_id != raw.expected_current_owner.person_id)
        .map(|record| &record.payload.workspace_heads)
        .chain(
            raw.device_revocations
                .iter()
                .filter(|value| value.signer.person_id != raw.expected_current_owner.person_id)
                .map(|value| &value.record.payload.workspace_heads),
        )
        .filter(|heads| heads.len() <= crate::authority::MAX_WORKSPACE_HEADS)
        .flatten();
    let attested_hashes = records
        .iter()
        .filter(|record| {
            let hashes = &record.signed.payload.hashes;
            hashes.len() <= MAX_WORKSPACE_CHANGE_AUTHORIZATION_HASHES
                && hashes.iter().any(|hash| needed.contains(hash))
                && record
                    .grant
                    .as_ref()
                    .and_then(|grant| grant.payload.automation.as_ref())
                    .is_some_and(|scope| scope.service.is_some() || scope.membership.is_some())
        })
        .flat_map(|record| &record.signed.payload.hashes);
    let historical_queries = prior_owner_controls
        .chain(attested_hashes)
        .filter_map(|hash| hash.parse::<ChangeHash>().ok())
        .filter(|hash| !suffix.contains(hash) && document.get_change_meta_by_hash(hash).is_some())
        .collect();
    for head in owner_boundary_heads(raw)
        .filter(|heads| heads.len() <= crate::authority::MAX_WORKSPACE_HEADS)
        .flatten()
        .collect::<HashSet<_>>()
    {
        project_signed_head(document, head, suffix, &historical_queries, &mut graph);
    }
    graph
}

fn project_signed_head(
    document: &mut AutoCommit,
    signed_head: &str,
    suffix: &HashSet<ChangeHash>,
    historical_queries: &HashSet<ChangeHash>,
    graph: &mut DocumentGraph,
) {
    let Ok(head) = signed_head.parse::<ChangeHash>() else {
        return;
    };
    if signed_head != head.to_string() {
        return;
    }
    let Some(metadata) = document.get_change_meta_by_hash(&head) else {
        return;
    };
    let head_in_suffix = suffix.contains(&head);
    let mut remaining_historical =
        historical_queries.len() - usize::from(historical_queries.contains(&head));
    let mut reachable = Vec::new();
    if head_in_suffix || remaining_historical > 0 {
        let mut pending = metadata.deps;
        let mut visited = HashSet::from([head]);
        while let Some(hash) = pending.pop() {
            let in_suffix = head_in_suffix && suffix.contains(&hash);
            if (!in_suffix && remaining_historical == 0) || !visited.insert(hash) {
                continue;
            }
            let historical = historical_queries.contains(&hash);
            if in_suffix || historical {
                let key = hash.to_string();
                graph.entry(key.clone()).or_default();
                reachable.push(key);
                remaining_historical -= usize::from(historical);
            }
            if let Some(change) = document.get_change_meta_by_hash(&hash) {
                pending.extend(change.deps);
            }
        }
    }
    graph.insert(signed_head.into(), reachable);
}

fn verified_ownership_chain_with_graph(
    raw: &WorkspaceWriteAuthorizationSnapshot,
    now_ms: i128,
    revoked_people: &std::collections::HashSet<String>,
    require_document_heads: bool,
    by_hash: &DocumentGraph,
) -> Result<
    (
        WorkspaceAuthority,
        Vec<WorkspaceAuthority>,
        std::collections::HashMap<String, std::collections::HashSet<String>>,
    ),
    String,
> {
    let mut transitions = raw
        .ownership_transfers
        .iter()
        .cloned()
        .map(OwnershipTransition::Transfer)
        .chain(
            raw.succession_claims
                .iter()
                .cloned()
                .map(OwnershipTransition::Succession),
        )
        .collect::<Vec<_>>();
    let mut current = raw.genesis_owner.clone();
    let mut epoch = raw.genesis_epoch;
    let mut history = Vec::new();
    let mut historical_hashes = std::collections::HashMap::new();
    while !transitions.is_empty() {
        let next_epoch = transitions
            .iter()
            .filter(|record| record.from_owner() == current.person_id && record.epoch() > epoch)
            .map(OwnershipTransition::epoch)
            .min()
            .ok_or_else(|| "Missing workspace ownership transition".to_string())?;
        let candidates = transitions
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                record.from_owner() == current.person_id && record.epoch() == next_epoch
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if candidates.len() > 1 {
            return Err("Conflicting workspace ownership transitions".to_string());
        }
        let Some(index) = candidates.first().copied() else {
            return Err("Missing workspace ownership transition".to_string());
        };
        let transition = transitions.remove(index);
        match &transition {
            OwnershipTransition::Transfer(record) => {
                crate::authority::verify_workspace_ownership_transfer(
                    record,
                    &raw.workspace_id,
                    &current,
                    epoch,
                    now_ms,
                )?
            }
            OwnershipTransition::Succession(record) => {
                crate::authority::verify_workspace_succession_claim(
                    record,
                    &raw.workspace_id,
                    &current,
                    epoch,
                    revoked_people,
                    now_ms,
                )?
            }
        }
        let allowed = if require_document_heads {
            ancestry(transition.heads(), &by_hash)?
        } else {
            std::collections::HashSet::new()
        };
        historical_hashes
            .entry(current.person_id.clone())
            .or_insert_with(std::collections::HashSet::new)
            .extend(allowed);
        history.push(current);
        current = transition.next_authority();
        epoch = next_epoch;
    }
    Ok((current, history, historical_hashes))
}

fn ancestry(
    heads: &[String],
    by_hash: &std::collections::HashMap<String, Vec<String>>,
) -> Result<std::collections::HashSet<String>, String> {
    let mut allowed = std::collections::HashSet::new();
    let mut pending = heads.to_vec();
    while let Some(hash) = pending.pop() {
        if !allowed.insert(hash.clone()) {
            continue;
        }
        let dependencies = by_hash.get(&hash).ok_or_else(|| {
            "Workspace ownership boundary is missing from the document".to_string()
        })?;
        pending.extend(dependencies.iter().cloned());
    }
    Ok(allowed)
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static DOCUMENT_GRAPH_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static DOCUMENT_GRAPH_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn document_hashes(
    document_bytes: &[u8],
) -> Result<std::collections::HashMap<String, Vec<String>>, String> {
    #[cfg(test)]
    DOCUMENT_GRAPH_LOADS.with(|loads| loads.set(loads.get() + 1));
    let mut document = automerge::AutoCommit::load(document_bytes)
        .map_err(|_| "Invalid workspace authority document".to_string())?;
    Ok(document_graph(&mut document))
}

fn document_graph(document: &mut automerge::AutoCommit) -> DocumentGraph {
    #[cfg(test)]
    DOCUMENT_GRAPH_WALKS.with(|walks| walks.set(walks.get() + 1));
    document
        .get_changes_meta(&[])
        .into_iter()
        .map(|change| {
            (
                change.hash.to_string(),
                change.deps.iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

fn verified_revocation_boundaries(
    raw: &WorkspaceWriteAuthorizationSnapshot,
    authorities: &[WorkspaceAuthority],
    current_owner_id: &str,
    ownership_frontiers: &std::collections::HashMap<String, std::collections::HashSet<String>>,
    now_ms: i128,
    by_hash: &DocumentGraph,
) -> Result<std::collections::HashMap<String, Vec<RevocationBoundary>>, String> {
    let mut boundaries = std::collections::HashMap::<String, Vec<RevocationBoundary>>::new();
    for record in &raw.revocations {
        let authority = authorities
            .iter()
            .find(|authority| authority.person_id == record.payload.owner_person_id)
            .ok_or_else(|| "Workspace revocation has an unknown owner".to_string())?;
        if !owner_control_frontier_allowed(
            &authority.person_id,
            current_owner_id,
            &record.payload.workspace_heads,
            ownership_frontiers,
        ) {
            return Err("Workspace revocation exceeds historical Owner authority".into());
        }
        crate::authority::verify_workspace_revocation(
            record,
            &raw.workspace_id,
            authority,
            now_ms,
        )?;
        let hashes = ancestry(&record.payload.workspace_heads, &by_hash)?;
        boundaries
            .entry(record.payload.person_id.clone())
            .or_default()
            .push(RevocationBoundary {
                epoch: record.payload.epoch,
                hashes,
            });
    }
    Ok(boundaries)
}

fn owner_control_frontier_allowed(
    person_id: &str,
    current_owner_id: &str,
    heads: &[String],
    ownership_frontiers: &std::collections::HashMap<String, std::collections::HashSet<String>>,
) -> bool {
    person_id == current_owner_id
        || ownership_frontiers
            .get(person_id)
            .is_some_and(|allowed| heads.iter().all(|head| allowed.contains(head)))
}

fn verified_departure_boundaries(
    raw: &WorkspaceWriteAuthorizationSnapshot,
    now_ms: i128,
    by_hash: &DocumentGraph,
) -> Result<std::collections::HashMap<String, Vec<RevocationBoundary>>, String> {
    let mut boundaries = std::collections::HashMap::<String, Vec<RevocationBoundary>>::new();
    for evidence in &raw.departures {
        validate_authority(&evidence.authority)?;
        crate::authority::verify_workspace_departure(
            &evidence.record,
            &raw.workspace_id,
            &evidence.authority,
            now_ms,
        )?;
        let hashes = ancestry(&evidence.record.payload.workspace_heads, &by_hash)?;
        let person_id = &evidence.record.payload.person_id;
        let epoch = evidence.record.payload.access_epoch;
        boundaries
            .entry(person_id.clone())
            .or_default()
            .push(RevocationBoundary { epoch, hashes });
    }
    Ok(boundaries)
}

/// Authenticate the author and workspace without admitting the change or its grant.
pub fn verify_workspace_change_signature(
    incoming: &IncomingWorkspaceChangeAuthorization,
    workspace_id: &str,
) -> Result<(), String> {
    let payload = &incoming.signed.payload;
    if payload.kind != "workspace-changes"
        || payload.version != 1
        || payload.workspace_id != workspace_id
        || payload.hashes.is_empty()
        || payload.hashes.len() > MAX_WORKSPACE_CHANGE_AUTHORIZATION_HASHES
        || payload.hashes.iter().any(|hash| hash.is_empty())
    {
        return Err("Invalid workspace change authorization".to_string());
    }
    let identity = PublicIdentity {
        person_id: payload.person_id.clone(),
        public_key: incoming.public_key.clone(),
        display_name: String::new(),
    };
    if public_key_id(&identity.public_key)? != identity.person_id {
        return Err("Invalid workspace change identity".to_string());
    }
    verify_device_signed_envelope(
        &identity,
        &payload.device_id,
        &incoming.certificates,
        &incoming.signed,
        DEFAULT_SIGNATURE_DOMAIN,
    )
}

pub fn verify_device_signed_envelope<T: Serialize>(
    identity: &PublicIdentity,
    device_id: &str,
    certificates: &[DeviceCertificate],
    envelope: &SignedEnvelope<T>,
    domain: &str,
) -> Result<(), String> {
    if envelope.signer_key_id != device_id {
        return Err("Signed envelope device mismatch".to_string());
    }
    let device_public_key = verify_device_certificate_chain(
        identity,
        device_id,
        certificates,
        DEFAULT_SIGNATURE_DOMAIN,
    )?;
    if !verify_signed_envelope(envelope, &device_public_key, domain)? {
        return Err("Invalid signed envelope signature".to_string());
    }
    Ok(())
}

pub fn verify_workspace_grant(
    grant: &WorkspaceGrant,
    workspace_id: &str,
    member_person_id: &str,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
) -> Result<WorkspaceRole, String> {
    let role = verify_owner_issued_workspace_grant(
        grant,
        workspace_id,
        member_person_id,
        owner,
        owner_certificates,
    )?;
    if grant
        .payload
        .automation
        .as_ref()
        .is_some_and(|scope| scope.service.is_some())
    {
        return Err("Standing automation approval requires a service credential".to_string());
    }
    Ok(role)
}

/// Verify owner approval for registration or issuance. Approval alone grants no workspace role.
pub fn verify_automation_service_approval<'a>(
    grant: &'a WorkspaceGrant,
    workspace_id: &str,
    participant_person_id: &str,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
) -> Result<&'a AutomationServiceBinding, String> {
    if verify_owner_issued_workspace_grant(
        grant,
        workspace_id,
        participant_person_id,
        owner,
        owner_certificates,
    )? != WorkspaceRole::Automation
    {
        return Err("Automation approval is required".to_string());
    }
    grant
        .payload
        .automation
        .as_ref()
        .and_then(|scope| scope.service.as_ref())
        .ok_or_else(|| "Standing automation approval is required".to_string())
}

/// Verify the issuer credential against current scope evidence and the exact owner approval.
/// The caller verifies possession of the bound device key at the operation gate.
pub fn verify_automation_service_credential(
    grant: &WorkspaceGrant,
    credential: &AutomationServiceCredential,
    issuer_public_key: &str,
    binding: &AutomationCredentialBinding<'_>,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
    now_ms: u64,
) -> Result<(), String> {
    verify_issued_automation_credential(
        grant,
        credential,
        issuer_public_key,
        binding,
        owner,
        owner_certificates,
        now_ms,
        None,
    )
}

/// Verify a previously attested, exact record. The caller verifies its author signature and causal authority.
pub fn verify_automation_operation_evidence(
    grant: &WorkspaceGrant,
    evidence: &AutomationOperationEvidence,
    operation: &AutomationOperationBinding,
    device_id: &str,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
) -> Result<(), String> {
    if !operation.is_valid() {
        return Err("Invalid automation operation binding".to_string());
    }
    let actual = &evidence.credential.payload;
    verify_issued_automation_credential(
        grant,
        &evidence.credential,
        &evidence.issuer_public_key,
        &AutomationCredentialBinding {
            workspace_id: &grant.payload.workspace_id,
            person_id: &grant.payload.person_id,
            device_id,
            scope_id: &actual.scope_id,
            access_epoch: grant.payload.effective_access_epoch(),
            authority_revision: actual.authority_revision,
        },
        owner,
        owner_certificates,
        actual.issued_at,
        Some(operation),
    )
}

fn verify_issued_automation_credential(
    grant: &WorkspaceGrant,
    credential: &AutomationServiceCredential,
    issuer_public_key: &str,
    binding: &AutomationCredentialBinding<'_>,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
    now_ms: u64,
    operation: Option<&AutomationOperationBinding>,
) -> Result<(), String> {
    let issuer_key_id = public_key_id(issuer_public_key)?;
    if operation.is_none()
        && grant
            .payload
            .automation
            .as_ref()
            .is_some_and(|scope| scope.membership.is_some())
    {
        if verify_workspace_grant(
            grant,
            binding.workspace_id,
            binding.person_id,
            owner,
            owner_certificates,
        )? != WorkspaceRole::Automation
        {
            return Err("Scoped automation membership is required".into());
        }
    } else if verify_automation_service_approval(
        grant,
        binding.workspace_id,
        binding.person_id,
        owner,
        owner_certificates,
    )?
    .issuer_key_id
        != issuer_key_id
    {
        return Err("Automation credential issuer does not match the approval".into());
    }
    let actual = &credential.payload;
    if credential.signer_key_id != issuer_key_id
        || actual.kind != "automation-service-credential"
        || actual.version != 1
        || actual.operation.as_ref() != operation
        || actual.grant_id != grant.payload.grant_id
        || actual.approval_signature != grant.signature
        || binding.access_epoch != grant.payload.effective_access_epoch()
        || binding.device_id.is_empty()
        || actual.device_id != binding.device_id
        || binding.scope_id.is_empty()
        || actual.scope_id != binding.scope_id
        || binding.authority_revision == 0
        || actual.authority_revision != binding.authority_revision
        || actual.issued_at > now_ms
        || actual.expires_at <= now_ms
        || actual.expires_at.saturating_sub(actual.issued_at)
            > AUTOMATION_CREDENTIAL_MAX_LIFETIME_MS
        || !verify_signed_envelope(
            credential,
            issuer_public_key,
            AUTOMATION_SERVICE_CREDENTIAL_DOMAIN,
        )?
    {
        return Err("Invalid or expired automation service credential".to_string());
    }
    Ok(())
}

fn verify_owner_issued_workspace_grant(
    grant: &WorkspaceGrant,
    workspace_id: &str,
    member_person_id: &str,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
) -> Result<WorkspaceRole, String> {
    let payload = &grant.payload;
    verify_workspace_grant_binding(payload, workspace_id, member_person_id)?;
    match (payload.role, payload.automation.as_ref()) {
        (WorkspaceRole::Automation, Some(scope)) => scope.validate()?,
        (WorkspaceRole::Automation, None) | (_, Some(_)) => {
            return Err("Invalid workspace grant role and scope".to_string());
        }
        (_, None) => {}
    }
    verify_workspace_grant_signature(grant, owner, owner_certificates)?;
    Ok(payload.role)
}

/// Verify an owner-signed automation grant before handing its scope to the
/// application policy. The application still decides which actions it allows.
pub fn verify_scoped_workspace_grant<Scope: Serialize>(
    grant: &WorkspaceGrant<Scope>,
    workspace_id: &str,
    member_person_id: &str,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
    validate_scope: impl FnOnce(&Scope) -> Result<(), String>,
) -> Result<(), String> {
    let payload = &grant.payload;
    verify_workspace_grant_binding(payload, workspace_id, member_person_id)?;
    let (WorkspaceRole::Automation, Some(scope)) = (payload.role, &payload.automation) else {
        return Err("Invalid workspace grant role and scope".into());
    };
    verify_workspace_grant_signature(grant, owner, owner_certificates)?;
    validate_scope(scope)
}

fn verify_workspace_grant_binding<Scope>(
    payload: &ScopedWorkspaceGrantPayload<Scope>,
    workspace_id: &str,
    member_person_id: &str,
) -> Result<(), String> {
    if payload.kind != "workspace-grant"
        || payload.version != 1
        || payload.workspace_id != workspace_id
        || payload.person_id != member_person_id
        || payload.grant_id.is_empty()
        || payload.effective_access_epoch() == 0
    {
        return Err("Invalid workspace grant".to_string());
    }
    Ok(())
}

fn verify_workspace_grant_signature<Scope: Serialize>(
    grant: &WorkspaceGrant<Scope>,
    owner: &PublicIdentity,
    owner_certificates: &[DeviceCertificate],
) -> Result<(), String> {
    if owner.person_id != public_key_id(&owner.public_key)? {
        return Err("Invalid workspace owner".to_string());
    }
    // Legacy invitations used the identity root key while labeling the envelope
    // with the active device id. Root verification stays first for wire parity.
    if verify_signed_envelope(grant, &owner.public_key, DEFAULT_SIGNATURE_DOMAIN)? {
        return Ok(());
    }
    let signer_key = verify_device_certificate_chain(
        owner,
        &grant.signer_key_id,
        owner_certificates,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .map_err(|_| "Invalid workspace grant signature".to_string())?;
    if verify_signed_envelope(grant, &signer_key, DEFAULT_SIGNATURE_DOMAIN)? {
        Ok(())
    } else {
        Err("Invalid workspace grant signature".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    mod history_control;
    use crate::{
        DeviceCertificatePayload, certificate_hash, public_key_from_seed, sign_device_certificate,
        sign_json_envelope,
    };

    #[test]
    fn projected_boundaries_match_full_membership_for_queried_old_and_concurrent_changes() {
        use automerge::{ROOT, transaction::Transactable};

        let mut document = AutoCommit::new();
        document.put(ROOT, "board", "created").unwrap();
        let genesis = document.commit().unwrap();
        document.put(ROOT, "board", "retained").unwrap();
        let base = document.commit().unwrap();
        let mut branch = document.fork_at(&[genesis]).unwrap();
        branch.put(ROOT, "board", "concurrent").unwrap();
        let concurrent = branch.commit().unwrap();
        document.put(ROOT, "board", "extended").unwrap();
        let next = document.commit().unwrap();
        document.merge(&mut branch).unwrap();

        let suffix = HashSet::from([concurrent, next]);
        let historical_queries = HashSet::from([genesis, base]);
        let full = document_graph(&mut document);
        let mut projected = DocumentGraph::new();
        for boundary in [genesis, base, concurrent, next] {
            project_signed_head(
                &mut document,
                &boundary.to_string(),
                &suffix,
                &historical_queries,
                &mut projected,
            );
        }
        for boundary in [genesis, base, concurrent, next] {
            let heads = [boundary.to_string()];
            assert_eq!(
                ancestry(&heads, &projected).unwrap(),
                ancestry(&heads, &full).unwrap()
            );
        }
    }

    fn signed_grant(
        seed: &[u8; 32],
        signer_key_id: &str,
        payload: &WorkspaceGrantPayload,
    ) -> WorkspaceGrant {
        let signed = sign_json_envelope(
            seed,
            serde_json::to_value(payload).unwrap(),
            signer_key_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        WorkspaceGrant {
            payload: payload.clone(),
            signer_key_id: signed.signer_key_id,
            signature: signed.signature,
        }
    }

    fn authority(
        seed: [u8; 32],
        device_seed: [u8; 32],
    ) -> (WorkspaceAuthority, [u8; 32], String, Vec<DeviceCertificate>) {
        let public_key = public_key_from_seed(&seed).unwrap();
        let person_id = public_key_id(&public_key).unwrap();
        let device_public_key = public_key_from_seed(&device_seed).unwrap();
        let device_id = public_key_id(&device_public_key).unwrap();
        let certificate = sign_device_certificate(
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
            WorkspaceAuthority {
                person_id,
                public_key,
                certificates: vec![certificate.clone()],
            },
            device_seed,
            device_id,
            vec![certificate],
        )
    }

    fn change_authorization(
        authority: &WorkspaceAuthority,
        device_seed: &[u8; 32],
        device_id: &str,
        certificates: Vec<DeviceCertificate>,
        hashes: Vec<&str>,
    ) -> IncomingWorkspaceChangeAuthorization {
        let payload = WorkspaceChangeAuthorizationPayload {
            kind: "workspace-changes".into(),
            version: 1,
            workspace_id: "workspace".into(),
            hashes: hashes.into_iter().map(str::to_owned).collect(),
            person_id: authority.person_id.clone(),
            device_id: device_id.into(),
        };
        let signed = sign_json_envelope(
            device_seed,
            serde_json::to_value(&payload).unwrap(),
            device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        IncomingWorkspaceChangeAuthorization {
            signed: WorkspaceChangeAuthorization {
                payload,
                signer_key_id: signed.signer_key_id,
                signature: signed.signature,
            },
            public_key: authority.public_key.clone(),
            certificates,
            grant: None,
            automation_operation: None,
        }
    }

    fn snapshot(owner: WorkspaceAuthority) -> WorkspaceWriteAuthorizationSnapshot {
        WorkspaceWriteAuthorizationSnapshot {
            workspace_id: "workspace".into(),
            genesis_owner: owner.clone(),
            genesis_epoch: 1,
            expected_current_owner: owner,
            document: automerge::AutoCommit::new().save(),
            ownership_transfers: vec![],
            succession_claims: vec![],
            revocations: vec![],
            device_revocations: vec![],
            departures: vec![],
        }
    }

    #[test]
    fn given_workspace_access_when_validating_authority_then_loads_document_graph_once() {
        let (owner, _, device_id, _) = authority([121; 32], [122; 32]);
        let input = crate::WorkspaceAccessDecisionInput {
            snapshot: snapshot(owner.clone()),
            identity: owner,
            device_id,
            grant: None,
            departures: vec![],
            legacy_authority_evidence: vec![],
        };
        DOCUMENT_GRAPH_LOADS.with(|loads| loads.set(0));
        assert_eq!(
            crate::decide_workspace_access(&input, 100).unwrap(),
            WorkspaceRole::Owner
        );
        DOCUMENT_GRAPH_LOADS.with(|loads| assert_eq!(loads.get(), 1));
    }

    #[test]
    fn local_access_on_an_open_document_uses_only_its_control_frontiers() {
        let (owner, _, device_id, _) = authority([121; 32], [122; 32]);
        let mut input = crate::WorkspaceAccessDecisionInput {
            snapshot: snapshot(owner.clone()),
            identity: owner,
            device_id,
            grant: None,
            departures: vec![],
            legacy_authority_evidence: vec![],
        };
        input.snapshot.document.clear();
        DOCUMENT_GRAPH_LOADS.with(|loads| loads.set(0));
        assert_eq!(
            crate::decide_open_workspace_access(&input, &Default::default(), 100).unwrap(),
            WorkspaceRole::Owner
        );
        DOCUMENT_GRAPH_LOADS.with(|loads| assert_eq!(loads.get(), 0));
        assert!(crate::decide_workspace_access(&input, 100).is_err());
    }

    fn transfer(
        owner: &WorkspaceAuthority,
        owner_seed: &[u8; 32],
        owner_device_seed: &[u8; 32],
        owner_device_id: &str,
        next: &WorkspaceAuthority,
        heads: Vec<String>,
        epoch: u64,
    ) -> crate::WorkspaceOwnershipTransfer {
        let to_owner = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "next-owner".into(),
            workspace_id: "workspace".into(),
            person_id: next.person_id.clone(),
            role: WorkspaceRole::Owner,
            access_epoch: Some(2),

            automation: None,
        };
        let former_owner = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "former-owner".into(),
            workspace_id: "workspace".into(),
            person_id: owner.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(2),

            automation: None,
        };
        let to_owner_grant = signed_grant(owner_seed, &owner.person_id, &to_owner);
        let former_owner_grant = signed_grant(owner_seed, &owner.person_id, &former_owner);
        assert_eq!(
            verify_workspace_grant(
                &to_owner_grant,
                "workspace",
                &next.person_id,
                &PublicIdentity {
                    person_id: owner.person_id.clone(),
                    public_key: owner.public_key.clone(),
                    display_name: String::new()
                },
                &owner.certificates
            )
            .unwrap(),
            WorkspaceRole::Owner
        );
        assert_eq!(
            verify_workspace_grant(
                &former_owner_grant,
                "workspace",
                &owner.person_id,
                &PublicIdentity {
                    person_id: owner.person_id.clone(),
                    public_key: owner.public_key.clone(),
                    display_name: String::new()
                },
                &owner.certificates
            )
            .unwrap(),
            WorkspaceRole::Editor
        );
        let payload = crate::WorkspaceOwnershipTransferPayload {
            kind: "workspace-ownership-transfer".into(),
            version: 1,
            workspace_id: "workspace".into(),
            from_owner_person_id: owner.person_id.clone(),
            to_owner_person_id: next.person_id.clone(),
            to_owner_public_key: next.public_key.clone(),
            to_owner_certificates: next.certificates.clone(),
            to_owner_grant,
            former_owner_grant,
            workspace_heads: heads,
            epoch,
            transferred_at: "1970-01-01T00:00:00.000Z".into(),
        };
        let signed = sign_json_envelope(
            owner_device_seed,
            serde_json::to_value(&payload).unwrap(),
            owner_device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        crate::WorkspaceOwnershipTransfer {
            payload,
            signer_key_id: signed.signer_key_id,
            signature: signed.signature,
        }
    }

    fn revocation(
        owner: &WorkspaceAuthority,
        owner_seed: &[u8; 32],
        person_id: &str,
        heads: Vec<String>,
        epoch: u64,
    ) -> crate::WorkspaceRevocation {
        let payload = crate::WorkspaceRevocationPayload {
            kind: "workspace-revocation".into(),
            version: 1,
            workspace_id: "workspace".into(),
            owner_person_id: owner.person_id.clone(),
            person_id: person_id.into(),
            epoch,
            workspace_heads: heads,
            revoked_at: "1970-01-01T00:00:00.000Z".into(),
        };
        let signed = sign_json_envelope(
            owner_seed,
            serde_json::to_value(&payload).unwrap(),
            &owner.person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        crate::WorkspaceRevocation {
            payload,
            signer_key_id: signed.signer_key_id,
            signature: signed.signature,
        }
    }

    fn device_revocation(
        owner: &WorkspaceAuthority,
        owner_device_seed: &[u8; 32],
        owner_device_id: &str,
        person_id: &str,
        device_id: &str,
        heads: Vec<String>,
    ) -> WorkspaceDeviceRevocationEvidence {
        let payload = crate::WorkspaceDeviceRevocationPayload {
            kind: "workspace-device-revocation".into(),
            version: 1,
            workspace_id: "workspace".into(),
            person_id: person_id.into(),
            device_id: device_id.into(),
            workspace_heads: heads,
            revoked_at: "1970-01-01T00:00:00.000Z".into(),
            restores: None,
        };
        let signed = sign_json_envelope(
            owner_device_seed,
            serde_json::to_value(&payload).unwrap(),
            owner_device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        WorkspaceDeviceRevocationEvidence {
            record: WorkspaceDeviceRevocation {
                payload,
                signer_key_id: signed.signer_key_id,
                signature: signed.signature,
            },
            signer: owner.clone(),
        }
    }

    fn departure(
        person: &WorkspaceAuthority,
        device_seed: &[u8; 32],
        device_id: &str,
        heads: Vec<String>,
        epoch: u64,
    ) -> WorkspaceDepartureEvidence {
        let payload = crate::authority::WorkspaceDeparturePayload {
            kind: "workspace-departure".into(),
            version: 1,
            workspace_id: "workspace".into(),
            person_id: person.person_id.clone(),
            access_epoch: epoch,
            workspace_heads: heads,
            left_at: "1970-01-01T00:00:00.000Z".into(),
        };
        let signed = sign_json_envelope(
            device_seed,
            serde_json::to_value(&payload).unwrap(),
            device_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        WorkspaceDepartureEvidence {
            record: crate::authority::WorkspaceDeparture {
                payload,
                signer_key_id: signed.signer_key_id,
                signature: signed.signature,
            },
            authority: person.clone(),
        }
    }

    #[test]
    fn batch_admission_rejects_everything_when_one_signature_is_invalid() {
        let (owner, seed, device, certs) = authority([1; 32], [2; 32]);
        let first = change_authorization(&owner, &seed, &device, certs.clone(), vec!["first"]);
        let mut second = change_authorization(&owner, &seed, &device, certs, vec!["second"]);
        let context = snapshot(owner);
        let needed = vec!["first".into(), "second".into()];
        assert_eq!(
            admit_workspace_change_authorizations(
                &[first.clone(), second.clone()],
                &context,
                &needed,
                0
            )
            .unwrap()
            .len(),
            2
        );
        second.signed.payload.hashes = vec!["first".into()];
        assert!(
            admit_workspace_change_authorizations(&[first, second], &context, &needed, 0).is_err()
        );
        let mut invalid_context = context;
        invalid_context.workspace_id.clear();
        assert!(admit_workspace_change_authorizations(&[], &invalid_context, &[], 0).is_err());
    }

    #[test]
    fn admits_a_current_owner_change_authorization() {
        let (owner, device_seed, device_id, certificates) = authority([1; 32], [2; 32]);
        let incoming = change_authorization(
            &owner,
            &device_seed,
            &device_id,
            certificates,
            vec!["current"],
        );
        assert_eq!(
            admit_workspace_change_authorization(
                &incoming,
                &snapshot(owner),
                &["current".into()],
                0
            )
            .unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: "current".into(),
                role: WorkspaceRole::Owner
            }]
        );
    }

    #[test]
    fn admits_an_editor_with_a_current_owner_grant() {
        let (owner, _, _, _) = authority([3; 32], [4; 32]);
        let (editor, device_seed, device_id, certificates) = authority([5; 32], [6; 32]);
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "editor".into(),
            workspace_id: "workspace".into(),
            person_id: editor.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let mut incoming = change_authorization(
            &editor,
            &device_seed,
            &device_id,
            certificates,
            vec!["editor-change"],
        );
        incoming.grant = Some(signed_grant(&[3; 32], &owner.person_id, &grant_payload));
        assert_eq!(
            admit_workspace_change_authorization(
                &incoming,
                &snapshot(owner),
                &["editor-change".into()],
                0
            )
            .unwrap()[0]
                .role,
            WorkspaceRole::Editor
        );
    }

    #[test]
    fn standing_automation_membership_uses_the_same_causal_revocation_as_workspace_members() {
        use automerge::transaction::Transactable;
        let (owner, _, owner_device_id, _) = authority([31; 32], [32; 32]);
        let (executor, device_seed, device_id, certificates) = authority([33; 32], [34; 32]);
        let payload = serde_json::from_value(serde_json::json!({
            "kind": "workspace-grant",
            "version": 1,
            "grantId": "automation-membership",
            "workspaceId": "workspace",
            "personId": executor.person_id,
            "role": "automation",
            "accessEpoch": 1,
            "automation": {
                "version": 2,
                "boardId": "board",
                "columns": {"lead": "lead", "interview": "interview", "rejected": "rejected"},
                "fieldIds": ["source"],
                "membership": {"version": 1, "definitionId": "job-intake"},
            },
        }))
        .unwrap();
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        let before = document.get_heads()[0].to_string();
        document.put(automerge::ROOT, "after", "value").unwrap();
        let after = document.get_heads()[0].to_string();
        let mut incoming = change_authorization(
            &executor,
            &device_seed,
            &device_id,
            certificates,
            vec![&before, &after],
        );
        incoming.grant = Some(signed_grant(&[32; 32], &owner_device_id, &payload));
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        let hashes = [before.clone(), after];
        let year_later = 365 * 24 * 60 * 60 * 1000;
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &hashes, year_later)
                .unwrap()
                .len(),
            2,
        );
        context.revocations.push(revocation(
            &owner,
            &[31; 32],
            &executor.person_id,
            vec![before.clone()],
            2,
        ));
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &hashes, year_later).unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: before,
                role: WorkspaceRole::Automation
            }],
        );
    }

    #[test]
    fn revocation_boundary_keeps_old_history_denies_new_hashes_and_allows_newer_grant() {
        use automerge::transaction::Transactable;
        let (owner, _, _, _) = authority([31; 32], [32; 32]);
        let (editor, device_seed, device_id, certificates) = authority([33; 32], [34; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        document.commit();
        let before = document.get_heads()[0].to_string();
        let heads = document
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        document.put(automerge::ROOT, "after", "value").unwrap();
        document.commit();
        let after = document.get_heads()[0].to_string();

        let make_incoming = |access_epoch| {
            let grant_payload = WorkspaceGrantPayload {
                kind: "workspace-grant".into(),
                version: 1,
                grant_id: format!("editor-{access_epoch}"),
                workspace_id: "workspace".into(),
                person_id: editor.person_id.clone(),
                role: WorkspaceRole::Editor,
                access_epoch: Some(access_epoch),

                automation: None,
            };
            let mut incoming = change_authorization(
                &editor,
                &device_seed,
                &device_id,
                certificates.clone(),
                vec![&before, &after],
            );
            incoming.grant = Some(signed_grant(&[31; 32], &owner.person_id, &grant_payload));
            incoming
        };
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context
            .revocations
            .push(revocation(&owner, &[31; 32], &editor.person_id, heads, 2));

        let stale = admit_workspace_change_authorization(
            &make_incoming(1),
            &context,
            &[before.clone(), after.clone()],
            0,
        )
        .unwrap();
        assert_eq!(
            stale,
            vec![AuthorizedWorkspaceChange {
                hash: before.clone(),
                role: WorkspaceRole::Editor
            }]
        );

        let renewed = admit_workspace_change_authorization(
            &make_incoming(3),
            &context,
            &[before.clone(), after.clone()],
            0,
        )
        .unwrap();
        assert_eq!(
            renewed,
            vec![
                AuthorizedWorkspaceChange {
                    hash: before.clone(),
                    role: WorkspaceRole::Editor
                },
                AuthorizedWorkspaceChange {
                    hash: after.clone(),
                    role: WorkspaceRole::Editor
                },
            ]
        );

        let mut forged = make_incoming(99);
        forged.grant = Some(signed_grant(
            &[99; 32],
            &owner.person_id,
            &forged.grant.unwrap().payload,
        ));
        assert!(admit_workspace_change_authorization(&forged, &context, &[after], 0).is_err());
    }

    #[test]
    fn departure_boundary_preserves_old_history_and_denies_new_changes() {
        use automerge::transaction::Transactable;
        let (owner, _, _, _) = authority([43; 32], [44; 32]);
        let (editor, device_seed, device_id, certificates) = authority([45; 32], [46; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        document.commit();
        let before = document.get_heads()[0].to_string();
        let heads = document
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        document.put(automerge::ROOT, "after", "value").unwrap();
        document.commit();
        let after = document.get_heads()[0].to_string();
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "editor".into(),
            workspace_id: "workspace".into(),
            person_id: editor.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let mut incoming = change_authorization(
            &editor,
            &device_seed,
            &device_id,
            certificates,
            vec![&before, &after],
        );
        incoming.grant = Some(signed_grant(&[43; 32], &owner.person_id, &grant_payload));
        let mut context = snapshot(owner);
        context.document = document.save();
        context
            .departures
            .push(departure(&editor, &device_seed, &device_id, heads, 1));
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &[before.clone(), after], 0)
                .unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: before,
                role: WorkspaceRole::Editor
            }]
        );
    }

    #[test]
    fn device_revocation_preserves_boundary_history_and_denies_later_device_changes() {
        use automerge::transaction::Transactable;
        let (owner, owner_device_seed, owner_device_id, _) = authority([47; 32], [48; 32]);
        let (editor, editor_device_seed, editor_device_id, certificates) =
            authority([49; 32], [50; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        document.commit();
        let before = document.get_heads()[0].to_string();
        let heads = document
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        document.put(automerge::ROOT, "after", "value").unwrap();
        document.commit();
        let after = document.get_heads()[0].to_string();
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "editor".into(),
            workspace_id: "workspace".into(),
            person_id: editor.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let mut incoming = change_authorization(
            &editor,
            &editor_device_seed,
            &editor_device_id,
            certificates,
            vec![&before, &after],
        );
        incoming.grant = Some(signed_grant(&[47; 32], &owner.person_id, &grant_payload));
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context.device_revocations.push(device_revocation(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &editor.person_id,
            &editor_device_id,
            heads,
        ));
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &[before.clone(), after], 0)
                .unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: before,
                role: WorkspaceRole::Editor
            }]
        );
    }

    #[test]
    fn rejects_revocation_boundary_missing_from_document() {
        use automerge::transaction::Transactable;
        let (owner, _, _, _) = authority([35; 32], [36; 32]);
        let (editor, device_seed, device_id, certificates) = authority([37; 32], [38; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        document.commit();
        let hash = document.get_heads()[0].to_string();
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "editor".into(),
            workspace_id: "workspace".into(),
            person_id: editor.person_id.clone(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let mut incoming =
            change_authorization(&editor, &device_seed, &device_id, certificates, vec![&hash]);
        incoming.grant = Some(signed_grant(&[35; 32], &owner.person_id, &grant_payload));
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context.revocations.push(revocation(
            &owner,
            &[35; 32],
            &editor.person_id,
            vec!["missing-head".into()],
            2,
        ));
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &[hash], 0).unwrap_err(),
            "Workspace ownership boundary is missing from the document"
        );
    }

    #[test]
    fn rejects_a_visitor_even_with_a_valid_visitor_grant() {
        let (owner, _, _, _) = authority([7; 32], [8; 32]);
        let (visitor, device_seed, device_id, certificates) = authority([9; 32], [10; 32]);
        let grant_payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "visitor".into(),
            workspace_id: "workspace".into(),
            person_id: visitor.person_id.clone(),
            role: WorkspaceRole::Visitor,
            access_epoch: Some(1),

            automation: None,
        };
        let mut incoming = change_authorization(
            &visitor,
            &device_seed,
            &device_id,
            certificates,
            vec!["visitor-change"],
        );
        incoming.grant = Some(signed_grant(&[7; 32], &owner.person_id, &grant_payload));
        assert_eq!(
            admit_workspace_change_authorization(
                &incoming,
                &snapshot(owner),
                &["visitor-change".into()],
                0
            )
            .unwrap_err(),
            "Visitors cannot write workspace changes"
        );
    }

    #[test]
    fn limits_a_historical_owner_to_its_transfer_boundary() {
        use automerge::transaction::Transactable;
        let (owner, owner_device_seed, owner_device_id, _) = authority([11; 32], [12; 32]);
        let (former, _, _, _) = authority([13; 32], [14; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "before", "value").unwrap();
        document.commit();
        let boundary = document.get_heads()[0].to_string();
        document.put(automerge::ROOT, "after", "value").unwrap();
        document.commit();
        let after = document.get_heads()[0].to_string();
        let incoming = change_authorization(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            owner.certificates.clone(),
            vec![&boundary, &after],
        );
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context.expected_current_owner = former.clone();
        context.ownership_transfers.push(transfer(
            &owner,
            &[11; 32],
            &owner_device_seed,
            &owner_device_id,
            &former,
            vec![boundary.clone()],
            2,
        ));
        assert_eq!(
            admit_workspace_change_authorization(
                &incoming,
                &context,
                &[boundary.clone(), after],
                0
            )
            .unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: boundary,
                role: WorkspaceRole::Owner
            }]
        );
    }

    #[test]
    fn rejects_conflicting_or_missing_ownership_boundaries() {
        use automerge::transaction::Transactable;
        let (owner, owner_device_seed, owner_device_id, _) = authority([17; 32], [18; 32]);
        let (next, _, _, _) = authority([19; 32], [20; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "change", "value").unwrap();
        let head = document.get_heads()[0].to_string();
        let valid = transfer(
            &owner,
            &[17; 32],
            &owner_device_seed,
            &owner_device_id,
            &next,
            vec![head],
            2,
        );
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context.ownership_transfers = vec![valid.clone(), valid];
        let incoming = change_authorization(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            owner.certificates.clone(),
            vec!["change"],
        );
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &["change".into()], 0)
                .unwrap_err(),
            "Conflicting workspace ownership transitions"
        );
        context.ownership_transfers = vec![transfer(
            &owner,
            &[17; 32],
            &owner_device_seed,
            &owner_device_id,
            &next,
            vec!["forged".into()],
            2,
        )];
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &["change".into()], 0)
                .unwrap_err(),
            "Workspace ownership boundary is missing from the document"
        );
    }

    #[test]
    fn admits_a_monotonic_transfer_epoch_after_access_epoch_changes() {
        use automerge::transaction::Transactable;
        let (owner, owner_device_seed, owner_device_id, _) = authority([21; 32], [22; 32]);
        let (next, _, _, _) = authority([23; 32], [24; 32]);
        let mut document = automerge::AutoCommit::new();
        document.put(automerge::ROOT, "change", "value").unwrap();
        document.commit();
        let boundary = document.get_heads()[0].to_string();
        let incoming = change_authorization(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            owner.certificates.clone(),
            vec![&boundary],
        );
        let mut context = snapshot(owner.clone());
        context.document = document.save();
        context.expected_current_owner = next.clone();
        context.ownership_transfers.push(transfer(
            &owner,
            &[21; 32],
            &owner_device_seed,
            &owner_device_id,
            &next,
            vec![boundary.clone()],
            5,
        ));
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &[boundary.clone()], 0)
                .unwrap(),
            vec![AuthorizedWorkspaceChange {
                hash: boundary,
                role: WorkspaceRole::Owner
            }]
        );
    }

    #[test]
    fn verified_transition_selects_signed_owner_after_access_epoch_gap() {
        let (owner, owner_device_seed, owner_device_id, _) = authority([61; 32], [62; 32]);
        let (next, _, _, _) = authority([63; 32], [64; 32]);
        let record = transfer(
            &owner,
            &[61; 32],
            &owner_device_seed,
            &owner_device_id,
            &next,
            vec!["boundary".into()],
            5,
        );
        let records = vec![
            serde_json::json!({"payload": {"fromOwnerPersonId": "other", "epoch": 9}}),
            serde_json::to_value(&record).unwrap(),
        ];
        let plan = crate::next_verified_ownership_transition(
            &records,
            "workspace",
            &owner,
            1,
            &std::collections::HashSet::new(),
            0,
        )
        .unwrap();
        assert!(!plan.conflicted);
        assert_eq!(plan.candidates, vec![record.clone()]);
        assert_eq!(plan.selected, Some(record));
    }

    #[test]
    fn verified_transition_stalls_conflicts_and_rejects_forgery_or_revocation() {
        let (owner, owner_device_seed, owner_device_id, _) = authority([65; 32], [66; 32]);
        let (bob, _, _, _) = authority([67; 32], [68; 32]);
        let (carol, _, _, _) = authority([69; 32], [70; 32]);
        let bob_transfer = transfer(
            &owner,
            &[65; 32],
            &owner_device_seed,
            &owner_device_id,
            &bob,
            vec!["boundary".into()],
            2,
        );
        let carol_transfer = transfer(
            &owner,
            &[65; 32],
            &owner_device_seed,
            &owner_device_id,
            &carol,
            vec!["boundary".into()],
            2,
        );
        let records = vec![
            serde_json::to_value(&carol_transfer).unwrap(),
            serde_json::to_value(&bob_transfer).unwrap(),
        ];
        let plan = crate::next_verified_ownership_transition(
            &records,
            "workspace",
            &owner,
            1,
            &std::collections::HashSet::new(),
            0,
        )
        .unwrap();
        assert!(plan.conflicted);
        assert_eq!(plan.candidates.len(), 2);
        assert!(plan.selected.is_none());

        let mut forged = bob_transfer.clone();
        forged.signature = carol_transfer.signature;
        assert!(
            crate::next_verified_ownership_transition(
                &[serde_json::to_value(forged).unwrap()],
                "workspace",
                &owner,
                1,
                &std::collections::HashSet::new(),
                0
            )
            .is_err()
        );
        assert_eq!(
            crate::next_verified_ownership_transition(
                &[serde_json::to_value(bob_transfer).unwrap()],
                "workspace",
                &owner,
                1,
                &std::collections::HashSet::from([bob.person_id]),
                0
            )
            .unwrap_err(),
            "New owner access is revoked"
        );
    }

    #[test]
    fn rejects_an_absent_authority_context() {
        let (owner, device_seed, device_id, certificates) = authority([15; 32], [16; 32]);
        let incoming = change_authorization(
            &owner,
            &device_seed,
            &device_id,
            certificates,
            vec!["change"],
        );
        let context = WorkspaceWriteAuthorizationSnapshot {
            workspace_id: String::new(),
            genesis_owner: owner.clone(),
            genesis_epoch: 1,
            expected_current_owner: owner,
            document: automerge::AutoCommit::new().save(),
            ownership_transfers: vec![],
            succession_claims: vec![],
            revocations: vec![],
            device_revocations: vec![],
            departures: vec![],
        };
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &["change".into()], 0)
                .unwrap_err(),
            "Invalid workspace write authority context"
        );
    }

    #[test]
    fn rejects_legacy_break_glass_claims_at_the_snapshot_boundary() {
        let (owner, _, _, _) = authority([21; 32], [22; 32]);
        let mut raw = serde_json::to_value(snapshot(owner)).unwrap();
        raw["breakGlassClaims"] = serde_json::json!([]);
        assert!(serde_json::from_value::<WorkspaceWriteAuthorizationSnapshot>(raw).is_err());
    }

    #[test]
    fn rejects_a_chain_that_does_not_match_the_trusted_current_owner() {
        let (owner, device_seed, device_id, certificates) = authority([25; 32], [26; 32]);
        let (other, _, _, _) = authority([27; 32], [28; 32]);
        let incoming = change_authorization(
            &owner,
            &device_seed,
            &device_id,
            certificates,
            vec!["change"],
        );
        let mut context = snapshot(owner);
        context.expected_current_owner = other;
        assert_eq!(
            admit_workspace_change_authorization(&incoming, &context, &["change".into()], 0)
                .unwrap_err(),
            "Workspace ownership chain does not match the expected owner"
        );
    }

    #[test]
    fn owner_root_and_certified_device_can_issue_scoped_grants() {
        let owner_seed = [41; 32];
        let owner_public_key = public_key_from_seed(&owner_seed).unwrap();
        let owner_person_id = public_key_id(&owner_public_key).unwrap();
        let owner = PublicIdentity {
            person_id: owner_person_id.clone(),
            public_key: owner_public_key,
            display_name: "Owner".to_string(),
        };
        let device_seed = [42; 32];
        let device_public_key = public_key_from_seed(&device_seed).unwrap();
        let device_id = public_key_id(&device_public_key).unwrap();
        let certificate = sign_device_certificate(
            &owner_seed,
            DeviceCertificatePayload {
                kind: "device-certificate".to_string(),
                version: 1,
                person_id: owner_person_id.clone(),
                device_id: device_id.clone(),
                device_public_key,
                issuer_certificate_hash: None,
                can_enroll_devices: true,
            },
            &owner_person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        assert!(!certificate_hash(&certificate).unwrap().is_empty());
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".to_string(),
            version: 1,
            grant_id: "grant-1".to_string(),
            workspace_id: "workspace-1".to_string(),
            person_id: "member-1".to_string(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };

        let root_grant = signed_grant(&owner_seed, &owner_person_id, &payload);
        assert_eq!(
            verify_workspace_grant(
                &root_grant,
                "workspace-1",
                "member-1",
                &owner,
                &[certificate.clone()]
            )
            .unwrap(),
            WorkspaceRole::Editor
        );

        let device_grant = signed_grant(&device_seed, &device_id, &payload);
        assert_eq!(
            verify_workspace_grant(
                &device_grant,
                "workspace-1",
                "member-1",
                &owner,
                &[certificate]
            )
            .unwrap(),
            WorkspaceRole::Editor
        );
        assert!(
            verify_workspace_grant(&device_grant, "workspace-other", "member-1", &owner, &[])
                .is_err()
        );
    }

    #[test]
    fn legacy_grant_without_access_epoch_keeps_its_signed_json_shape() {
        let seed = [51; 32];
        let public_key = public_key_from_seed(&seed).unwrap();
        let person_id = public_key_id(&public_key).unwrap();
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "legacy".into(),
            workspace_id: "workspace".into(),
            person_id: "member".into(),
            role: WorkspaceRole::Editor,
            access_epoch: None,

            automation: None,
        };
        let grant = signed_grant(&seed, &person_id, &payload);
        let raw = serde_json::to_value(&grant).unwrap();
        assert!(raw["payload"].get("accessEpoch").is_none());
        let decoded: WorkspaceGrant = serde_json::from_value(raw).unwrap();
        assert_eq!(decoded.payload.effective_access_epoch(), 1);
        assert_eq!(
            serde_json::to_value(&decoded).unwrap()["payload"].get("accessEpoch"),
            None
        );
        assert_eq!(
            verify_workspace_grant(
                &decoded,
                "workspace",
                "member",
                &PublicIdentity {
                    person_id,
                    public_key,
                    display_name: "Owner".into()
                },
                &[]
            )
            .unwrap(),
            WorkspaceRole::Editor
        );
    }

    #[test]
    fn explicit_access_epoch_one_is_not_dropped_from_signed_json() {
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "explicit".into(),
            workspace_id: "workspace".into(),
            person_id: "member".into(),
            role: WorkspaceRole::Editor,
            access_epoch: Some(1),

            automation: None,
        };
        let raw = serde_json::to_value(&payload).unwrap();
        assert_eq!(raw["accessEpoch"], 1);
        let decoded: WorkspaceGrantPayload = serde_json::from_value(raw).unwrap();
        assert_eq!(decoded.access_epoch, Some(1));
        assert_eq!(serde_json::to_value(decoded).unwrap()["accessEpoch"], 1);
    }

    #[test]
    fn owner_signed_automation_scope_can_be_validated_by_an_independent_application() {
        #[derive(Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct InventoryScope {
            dataset_id: String,
            action: String,
        }

        let seed = [91; 32];
        let (owner, _, _, certificates) = authority(seed, [92; 32]);
        let owner = PublicIdentity {
            person_id: owner.person_id,
            public_key: owner.public_key,
            display_name: "Inventory owner".into(),
        };
        let signed = sign_json_envelope(&seed, serde_json::json!({
            "kind": "workspace-grant", "version": 1, "grantId": "inventory-grant",
            "workspaceId": "inventory", "personId": "inventory-participant", "role": "automation",
            "automation": { "datasetId": "warehouse", "action": "verify-stock" },
        }), &owner.person_id, DEFAULT_SIGNATURE_DOMAIN).unwrap();
        let mut grant: WorkspaceGrant<InventoryScope> =
            serde_json::from_value(serde_json::to_value(signed).unwrap()).unwrap();

        let evaluate = |scope: &InventoryScope| {
            if scope.dataset_id == "warehouse" && scope.action == "verify-stock" {
                Ok(())
            } else {
                Err("Inventory action is not allowed".into())
            }
        };
        assert!(
            verify_scoped_workspace_grant(
                &grant,
                "inventory",
                "inventory-participant",
                &owner,
                &certificates,
                evaluate,
            )
            .is_ok()
        );
        assert!(
            verify_scoped_workspace_grant(
                &grant,
                "inventory",
                "inventory-participant",
                &owner,
                &certificates,
                |_| Err("Inventory policy rejected a write scope".into()),
            )
            .is_err()
        );
        assert!(
            verify_scoped_workspace_grant(
                &grant,
                "other-workspace",
                "inventory-participant",
                &owner,
                &certificates,
                evaluate,
            )
            .is_err()
        );
        grant.payload.automation.as_mut().unwrap().action = "delete-stock".into();
        assert!(
            verify_scoped_workspace_grant(
                &grant,
                "inventory",
                "inventory-participant",
                &owner,
                &certificates,
                |_| panic!("Only signed scope data may reach the application policy"),
            )
            .is_err()
        );
    }

    #[test]
    fn default_grant_reader_verifies_and_preserves_opaque_application_claims() {
        let seed = [91; 32];
        let (owner, _, _, certificates) = authority(seed, [92; 32]);
        let owner = PublicIdentity {
            person_id: owner.person_id,
            public_key: owner.public_key,
            display_name: "Inventory owner".into(),
        };
        let signed = sign_json_envelope(
            &seed,
            serde_json::json!({
                "kind": "workspace-grant", "version": 1, "grantId": "inventory-grant",
                "workspaceId": "inventory", "personId": "inventory-participant", "role": "automation",
                "automation": { "datasetId": "warehouse", "action": "verify-stock", "expiresAt": 1_900_000_000_000_u64 },
            }),
            &owner.person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let wire = serde_json::to_value(signed).unwrap();
        let grant: WorkspaceGrant =
            serde_json::from_value(wire.clone()).expect("application claims must deserialize");
        assert_eq!(serde_json::to_value(&grant).unwrap(), wire);
        assert_eq!(
            verify_workspace_grant(
                &grant,
                "inventory",
                "inventory-participant",
                &owner,
                &certificates
            )
            .unwrap(),
            WorkspaceRole::Automation,
        );
        let mut tampered = wire;
        tampered["payload"]["automation"]["action"] = serde_json::json!("delete-stock");
        let tampered: WorkspaceGrant = serde_json::from_value(tampered).unwrap();
        assert!(
            verify_workspace_grant(
                &tampered,
                "inventory",
                "inventory-participant",
                &owner,
                &certificates,
            )
            .is_err()
        );
    }

    #[test]
    fn automation_grants_require_the_correct_role_and_one_lifetime() {
        let (owner, _owner_device_seed, owner_device_id, owner_certificates) =
            authority([91; 32], [92; 32]);
        let scope = AutomationGrantScope {
            expires_at: Some(1_800_000_000_000),
            service: None,
            membership: None,
            claims: serde_json::from_value(serde_json::json!({"datasetId": "warehouse"})).unwrap(),
        };
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "automation-1".into(),
            workspace_id: "workspace".into(),
            person_id: "automation-person".into(),
            role: WorkspaceRole::Automation,
            access_epoch: Some(4),
            automation: Some(scope.clone()),
        };
        let grant = signed_grant(&[91; 32], &owner.person_id, &payload);
        assert_eq!(
            verify_workspace_grant(
                &grant,
                "workspace",
                "automation-person",
                &PublicIdentity {
                    person_id: owner.person_id.clone(),
                    public_key: owner.public_key.clone(),
                    display_name: "Owner".into(),
                },
                &owner_certificates,
            )
            .unwrap(),
            WorkspaceRole::Automation
        );
        assert_eq!(grant.payload.automation.as_ref(), Some(&scope));
        assert!(!owner_device_id.is_empty());

        let mut editor_payload = payload.clone();
        editor_payload.role = WorkspaceRole::Editor;
        let editor_with_scope = signed_grant(&[91; 32], &owner.person_id, &editor_payload);
        assert!(
            verify_workspace_grant(
                &editor_with_scope,
                "workspace",
                "automation-person",
                &PublicIdentity {
                    person_id: owner.person_id.clone(),
                    public_key: owner.public_key.clone(),
                    display_name: "Owner".into(),
                },
                &owner_certificates,
            )
            .is_err()
        );

        let mut invalid_scope = scope;
        invalid_scope.expires_at = None;
        let invalid_payload = WorkspaceGrantPayload {
            automation: Some(invalid_scope),
            ..payload
        };
        let invalid_grant = signed_grant(&[91; 32], &owner.person_id, &invalid_payload);
        assert!(
            verify_workspace_grant(
                &invalid_grant,
                "workspace",
                "automation-person",
                &PublicIdentity {
                    person_id: owner.person_id,
                    public_key: owner.public_key,
                    display_name: "Owner".into(),
                },
                &owner_certificates,
            )
            .is_err()
        );
    }

    #[test]
    fn given_standing_owner_approval_when_verifying_a_credential_then_require_exact_binding_and_freshness()
     {
        let (owner, _, _, certificates) = authority([91; 32], [92; 32]);
        let credential_seed = [56; 32];
        let credential_key = public_key_from_seed(&credential_seed).unwrap();
        let issuer_key_id = public_key_id(&credential_key).unwrap();
        let payload: WorkspaceGrantPayload = serde_json::from_value(serde_json::json!({
            "kind": "workspace-grant",
            "version": 1,
            "grantId": "service-approval",
            "workspaceId": "workspace",
            "personId": "service-person",
            "role": "automation",
            "accessEpoch": 1,
            "automation": {
                "version": 2,
                "boardId": "board",
                "columns": { "lead": "lead", "interview": "interview", "rejected": "rejected" },
                "fieldIds": ["source"],
                "service": { "version": 1, "definitionId": "job-intake", "issuerKeyId": issuer_key_id },
            },
        })).unwrap();
        let grant = signed_grant(&[91; 32], &owner.person_id, &payload);
        let owner = PublicIdentity {
            person_id: owner.person_id,
            public_key: owner.public_key,
            display_name: "Owner".into(),
        };
        let binding = AutomationCredentialBinding {
            workspace_id: "workspace",
            person_id: "service-person",
            device_id: "device",
            scope_id: "scope",
            access_epoch: 1,
            authority_revision: 3,
        };
        let mut credential_payload = AutomationServiceCredentialPayload {
            kind: "automation-service-credential".into(),
            version: 1,
            grant_id: payload.grant_id.clone(),
            approval_signature: grant.signature.clone(),
            device_id: binding.device_id.into(),
            scope_id: binding.scope_id.into(),
            authority_revision: 3,
            issued_at: 1000,
            expires_at: 2000,
            operation: None,
        };
        let sign = |data: &AutomationServiceCredentialPayload| {
            let envelope = sign_json_envelope(
                &credential_seed,
                serde_json::to_value(data).unwrap(),
                &issuer_key_id,
                AUTOMATION_SERVICE_CREDENTIAL_DOMAIN,
            )
            .unwrap();
            serde_json::from_value::<AutomationServiceCredential>(
                serde_json::to_value(envelope).unwrap(),
            )
            .unwrap()
        };
        let credential = sign(&credential_payload);
        let verify = |credential: &AutomationServiceCredential,
                      now,
                      binding: &AutomationCredentialBinding<'_>| {
            verify_automation_service_credential(
                &grant,
                credential,
                &credential_key,
                binding,
                &owner,
                &certificates,
                now,
            )
        };

        assert_eq!(
            verify_workspace_grant(&grant, "workspace", "service-person", &owner, &certificates)
                .unwrap_err(),
            "Standing automation approval requires a service credential",
        );
        assert!(verify(&credential, 1500, &binding).is_ok());
        assert!(verify(&credential, 999, &binding).is_err());
        assert!(verify(&credential, 2000, &binding).is_err());
        assert!(
            verify(
                &credential,
                1500,
                &AutomationCredentialBinding {
                    authority_revision: 4,
                    ..binding
                }
            )
            .is_err()
        );
        credential_payload.device_id = "different-device".into();
        assert!(verify(&sign(&credential_payload), 1500, &binding).is_err());
        credential_payload.device_id = binding.device_id.into();
        credential_payload.expires_at = 600_001;
        assert!(verify(&sign(&credential_payload), 1500, &binding).is_err());
    }

    #[test]
    fn standing_writer_admission_requires_an_issuer_attestation_for_the_exact_change() {
        let (owner, _, _, _) = authority([91; 32], [92; 32]);
        let (participant, seed, device, certificates) = authority([93; 32], [94; 32]);
        let issuer_seed = [95; 32];
        let issuer_public_key = public_key_from_seed(&issuer_seed).unwrap();
        let issuer_key_id = public_key_id(&issuer_public_key).unwrap();
        let grant_payload: WorkspaceGrantPayload = serde_json::from_value(serde_json::json!({
            "kind": "workspace-grant", "version": 1, "grantId": "service-approval",
            "workspaceId": "workspace", "personId": participant.person_id,
            "role": "automation", "accessEpoch": 1,
            "automation": {
                "version": 2, "boardId": "board", "fieldIds": ["company"],
                "columns": { "lead": "lead", "interview": "interview", "rejected": "rejected" },
                "service": { "version": 1, "definitionId": "job-search", "issuerKeyId": issuer_key_id },
            },
        })).unwrap();
        let grant = signed_grant(&[91; 32], &owner.person_id, &grant_payload);
        let context = snapshot(owner);
        let mut first = change_authorization(
            &participant,
            &seed,
            &device,
            certificates.clone(),
            vec!["first"],
        );
        first.grant = Some(grant.clone());
        let needed = vec!["first".to_string()];
        assert!(admit_workspace_change_authorization(&first, &context, &needed, 400_000).is_err());

        let mut payload = AutomationServiceCredentialPayload {
            kind: "automation-service-credential".into(),
            version: 1,
            grant_id: grant_payload.grant_id,
            approval_signature: grant.signature,
            device_id: device.clone(),
            scope_id: "opaque-scope".into(),
            authority_revision: 1,
            issued_at: 1_000,
            expires_at: 5_000,
            operation: None,
        };
        let attest = |payload: &AutomationServiceCredentialPayload| {
            let credential = sign_json_envelope(
                &issuer_seed,
                serde_json::to_value(payload).unwrap(),
                &issuer_key_id,
                AUTOMATION_SERVICE_CREDENTIAL_DOMAIN,
            )
            .unwrap();
            AutomationOperationEvidence {
                issuer_public_key: issuer_public_key.clone(),
                credential: serde_json::from_value(serde_json::to_value(credential).unwrap())
                    .unwrap(),
            }
        };
        first.automation_operation = Some(attest(&payload));
        assert!(admit_workspace_change_authorization(&first, &context, &needed, 400_000).is_err());
        payload.operation = Some(AutomationOperationBinding {
            kind: AutomationOperationKind::WorkspaceChanges,
            signature: first.signed.signature.clone(),
        });
        first.automation_operation = Some(attest(&payload));
        assert_eq!(
            admit_workspace_change_authorization(&first, &context, &needed, 400_000).unwrap()[0]
                .role,
            WorkspaceRole::Automation
        );

        let mut second =
            change_authorization(&participant, &seed, &device, certificates, vec!["second"]);
        second.grant = first.grant.clone();
        second.automation_operation = first.automation_operation;
        assert!(
            admit_workspace_change_authorization(&second, &context, &["second".into()], 400_000)
                .is_err()
        );
    }

    #[test]
    fn automation_candidate_uses_scope_expiry_and_existing_epoch_identity_checks() {
        let (owner, _, _, _) = authority([93; 32], [94; 32]);
        let (automation, _, device_id, _) = authority([95; 32], [96; 32]);
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "automation-current".into(),
            workspace_id: "workspace".into(),
            person_id: automation.person_id.clone(),
            role: WorkspaceRole::Automation,
            access_epoch: Some(7),
            automation: Some(AutomationGrantScope {
                expires_at: Some(101),
                service: None,
                membership: None,
                claims: serde_json::Map::new(),
            }),
        };
        let grant = signed_grant(&[93; 32], &owner.person_id, &payload);
        let context =
            ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(&snapshot(owner), 100)
                .unwrap();
        assert_eq!(
            context
                .role_for(&automation.person_id, &device_id, Some(&grant))
                .unwrap(),
            (WorkspaceRole::Automation, Some(7))
        );
        let expired = ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(
            &snapshot(authority([93; 32], [94; 32]).0),
            101,
        )
        .unwrap();
        assert!(
            expired
                .role_for(&automation.person_id, &device_id, Some(&grant))
                .is_err()
        );
        let historical = ValidatedWorkspaceWriteAuthorizationContext::from_snapshot_causal(
            &snapshot(authority([93; 32], [94; 32]).0),
        )
        .unwrap();
        assert_eq!(
            historical
                .role_for(&automation.person_id, &device_id, Some(&grant))
                .unwrap(),
            (WorkspaceRole::Automation, Some(7)),
            "receiver re-admission keeps historically signed scope valid; access/authoring enforce expiry"
        );
    }

    #[test]
    fn null_access_epoch_is_not_accepted_as_a_valid_grant() {
        let raw = serde_json::json!({"kind":"workspace-grant","version":1,"grantId":"g","workspaceId":"w","personId":"p","role":"editor","accessEpoch":null});
        let payload: WorkspaceGrantPayload = serde_json::from_value(raw).unwrap();
        assert_eq!(payload.effective_access_epoch(), 1);
        // It serializes without the field, so a signature over the hostile null
        // shape cannot validate as a legacy grant.
        assert!(
            serde_json::to_value(payload)
                .unwrap()
                .get("accessEpoch")
                .is_none()
        );
    }
}

#[cfg(test)]
mod automation_lifetime_tests {
    #[test]
    fn standing_automation_approval_has_an_explicit_pinned_issuer() {
        let value = serde_json::json!({
            "version": 2,
            "boardId": "board",
            "columns": { "lead": "lead", "interview": "interview", "rejected": "rejected" },
            "fieldIds": ["source"],
            "service": { "version": 1, "definitionId": "job-intake", "issuerKeyId": "A".repeat(43) },
        });
        let scope: super::AutomationGrantScope = serde_json::from_value(value.clone()).unwrap();
        assert!(scope.validate().is_ok());
        assert_eq!(serde_json::to_value(scope).unwrap(), value);

        let mut ambiguous = value.clone();
        ambiguous["expiresAt"] = serde_json::json!(1900000000000_u64);
        let scope: super::AutomationGrantScope = serde_json::from_value(ambiguous).unwrap();
        assert!(scope.validate().is_err());

        let mut unpinned = value;
        unpinned["service"]["issuerKeyId"] = serde_json::json!("");
        let scope: super::AutomationGrantScope = serde_json::from_value(unpinned).unwrap();
        assert!(scope.validate().is_err());
    }
}
