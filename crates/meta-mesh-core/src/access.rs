use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    AutomationCredentialBinding, AutomationServiceCredential, DEFAULT_SIGNATURE_DOMAIN,
    PublicIdentity, WorkspaceAuthority, WorkspaceGrant, WorkspaceRole,
    WorkspaceWriteAuthorizationSnapshot, authority::WorkspaceDeparture,
    authorization::ValidatedWorkspaceWriteAuthorizationContext, public_key_id,
    verify_automation_service_credential, verify_device_certificate_chain, verify_workspace_grant,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDepartureEvidence {
    pub record: WorkspaceDeparture,
    pub authority: WorkspaceAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceAccessDecisionInput {
    pub snapshot: WorkspaceWriteAuthorizationSnapshot,
    pub identity: WorkspaceAuthority,
    pub device_id: String,
    #[serde(default)]
    pub grant: Option<WorkspaceGrant>,
    #[serde(default)]
    pub departures: Vec<WorkspaceDepartureEvidence>,
    #[serde(default)]
    pub legacy_authority_evidence: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceAutomationServiceAccess {
    pub credential: AutomationServiceCredential,
    pub issuer_public_key: String,
    pub scope_id: String,
}

/// Resolve local workspace access from signed authority records. Invalid authority
/// evidence is an error; an absent or stale membership grant resolves to visitor.
pub fn decide_workspace_access(
    input: &WorkspaceAccessDecisionInput,
    now_ms: i128,
) -> Result<WorkspaceRole, String> {
    decide_workspace_access_with_service(input, None, now_ms)
}

/// Resolve scoped automation use from a current credential and admitted workspace authority.
pub fn decide_workspace_access_with_service(
    input: &WorkspaceAccessDecisionInput,
    service: Option<&WorkspaceAutomationServiceAccess>,
    now_ms: i128,
) -> Result<WorkspaceRole, String> {
    resolve_access(input, service, now_ms, || {
        ValidatedWorkspaceWriteAuthorizationContext::from_snapshot(&input.snapshot, now_ms)
    })
}

/// Local adapter for an already opened Automerge document. The graph must come from
/// that document. Network admission always uses the serialized-document verifier.
pub fn decide_open_workspace_access(
    input: &WorkspaceAccessDecisionInput,
    control_graph: &std::collections::HashMap<String, Vec<String>>,
    now_ms: i128,
) -> Result<WorkspaceRole, String> {
    resolve_access(input, None, now_ms, || {
        ValidatedWorkspaceWriteAuthorizationContext::from_history(
            &input.snapshot,
            now_ms,
            Some(control_graph),
        )
    })
}

fn resolve_access(
    input: &WorkspaceAccessDecisionInput,
    service: Option<&WorkspaceAutomationServiceAccess>,
    now_ms: i128,
    context: impl FnOnce() -> Result<ValidatedWorkspaceWriteAuthorizationContext, String>,
) -> Result<WorkspaceRole, String> {
    if input.identity.person_id.is_empty()
        || input.device_id.is_empty()
        || input.departures.len() > 512
        || input.legacy_authority_evidence.len() > 512
        || public_key_id(&input.identity.public_key)? != input.identity.person_id
    {
        return Err("Invalid workspace access decision input".into());
    }
    if !input.legacy_authority_evidence.is_empty() {
        return Err("Legacy workspace authority is unsupported".into());
    }
    verify_device_certificate_chain(
        &PublicIdentity {
            person_id: input.identity.person_id.clone(),
            public_key: input.identity.public_key.clone(),
            display_name: String::new(),
        },
        &input.device_id,
        &input.identity.certificates,
        DEFAULT_SIGNATURE_DOMAIN,
    )?;
    let context = context()?;
    if context.device_was_revoked(&input.identity.person_id, &input.device_id) {
        return Ok(WorkspaceRole::Visitor);
    }
    if input.identity.person_id == context.current_owner.person_id
        && input.identity.public_key == context.current_owner.public_key
    {
        return Ok(WorkspaceRole::Owner);
    }

    let grant = input.grant.as_ref();
    let grant_epoch = grant
        .map(|value| value.payload.effective_access_epoch())
        .unwrap_or(1);
    for evidence in &input.departures {
        if evidence.record.payload.person_id != input.identity.person_id {
            continue;
        }
        crate::authority::verify_workspace_departure(
            &evidence.record,
            &context.workspace_id,
            &evidence.authority,
            now_ms,
        )?;
        if evidence.record.payload.access_epoch >= grant_epoch {
            return Ok(WorkspaceRole::Visitor);
        }
    }

    for revocation in &input.snapshot.revocations {
        if revocation.payload.person_id == input.identity.person_id
            && revocation.payload.epoch >= grant_epoch
        {
            return Ok(WorkspaceRole::Visitor);
        }
    }

    if let Some((service, grant)) = service.zip(grant) {
        let Some(now) = u64::try_from(now_ms).ok() else {
            return Ok(WorkspaceRole::Visitor);
        };
        let owner = PublicIdentity {
            person_id: context.current_owner.person_id.clone(),
            public_key: context.current_owner.public_key.clone(),
            display_name: String::new(),
        };
        return Ok(
            if verify_automation_service_credential(
                grant,
                &service.credential,
                &service.issuer_public_key,
                &AutomationCredentialBinding {
                    workspace_id: &context.workspace_id,
                    person_id: &input.identity.person_id,
                    device_id: &input.device_id,
                    scope_id: &service.scope_id,
                    access_epoch: grant_epoch,
                    authority_revision: service.credential.payload.authority_revision,
                },
                &owner,
                &context.current_owner.certificates,
                now,
            )
            .is_ok()
            {
                WorkspaceRole::Automation
            } else {
                WorkspaceRole::Visitor
            },
        );
    }

    let authorities =
        std::iter::once(&context.current_owner).chain(context.historical_owners.iter());
    for authority in authorities {
        let identity = PublicIdentity {
            person_id: authority.person_id.clone(),
            public_key: authority.public_key.clone(),
            display_name: String::new(),
        };
        if let Some(role) = grant.and_then(|grant| {
            verify_workspace_grant(
                grant,
                &context.workspace_id,
                &input.identity.person_id,
                &identity,
                &authority.certificates,
            )
            .ok()
        }) {
            return Ok(match role {
                WorkspaceRole::Owner => WorkspaceRole::Visitor,
                WorkspaceRole::Automation
                    if grant
                        .and_then(|grant| grant.payload.automation.as_ref())
                        .is_none_or(|scope| scope.is_expired_at(now_ms)
                            || scope.membership.is_some()
                                && authority.person_id != context.current_owner.person_id) =>
                {
                    WorkspaceRole::Visitor
                }
                other => other,
            });
        }
    }
    Ok(WorkspaceRole::Visitor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AutomationGrantColumns, AutomationGrantScope, DeviceCertificatePayload,
        WorkspaceGrantPayload, public_key_from_seed, sign_device_certificate, sign_json_envelope,
    };

    #[test]
    fn expired_automation_grant_loses_current_access() {
        let owner_public = public_key_from_seed(&[111; 32]).unwrap();
        let owner_person = public_key_id(&owner_public).unwrap();
        let automation_public = public_key_from_seed(&[112; 32]).unwrap();
        let automation_person = public_key_id(&automation_public).unwrap();
        let device_public = public_key_from_seed(&[113; 32]).unwrap();
        let device_id = public_key_id(&device_public).unwrap();
        let certificate = sign_device_certificate(
            &[112; 32],
            DeviceCertificatePayload {
                kind: "device-certificate".into(),
                version: 1,
                person_id: automation_person.clone(),
                device_id: device_id.clone(),
                device_public_key: device_public,
                issuer_certificate_hash: None,
                can_enroll_devices: true,
            },
            &automation_person,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let owner = WorkspaceAuthority {
            person_id: owner_person.clone(),
            public_key: owner_public,
            certificates: vec![],
        };
        let scope = AutomationGrantScope {
            version: 1,
            board_id: "board".into(),
            columns: AutomationGrantColumns {
                applied: None,
                lead: "lead".into(),
                interview: "interview".into(),
                rejected: "rejected".into(),
            },
            field_ids: vec![],
            expires_at: Some(101),
            service: None,
            membership: None,
        };
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "automation".into(),
            workspace_id: "workspace".into(),
            person_id: automation_person.clone(),
            role: WorkspaceRole::Automation,
            access_epoch: Some(1),
            automation: Some(scope),
        };
        let signed = sign_json_envelope(
            &[111; 32],
            serde_json::to_value(&payload).unwrap(),
            &owner_person,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let input = WorkspaceAccessDecisionInput {
            snapshot: WorkspaceWriteAuthorizationSnapshot {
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
            },
            identity: WorkspaceAuthority {
                person_id: automation_person,
                public_key: automation_public,
                certificates: vec![certificate],
            },
            device_id,
            grant: Some(WorkspaceGrant {
                payload,
                signer_key_id: signed.signer_key_id,
                signature: signed.signature,
            }),
            departures: vec![],
            legacy_authority_evidence: vec![],
        };
        assert_eq!(
            decide_workspace_access(&input, 100).unwrap(),
            WorkspaceRole::Automation
        );
        assert_eq!(
            decide_workspace_access(&input, 101).unwrap(),
            WorkspaceRole::Visitor
        );
    }

    #[test]
    fn standing_automation_signed_access_expires_and_is_scope_bound() {
        use crate::{
            AUTOMATION_SERVICE_CREDENTIAL_DOMAIN, AutomationServiceBinding,
            AutomationServiceCredentialPayload,
        };

        let owner_seed = [114; 32];
        let actor_seed = [115; 32];
        let issuer_seed = [116; 32];
        let issuer_public_key = public_key_from_seed(&issuer_seed).unwrap();
        let issuer_key_id = public_key_id(&issuer_public_key).unwrap();
        let owner_public_key = public_key_from_seed(&owner_seed).unwrap();
        let owner_person_id = public_key_id(&owner_public_key).unwrap();
        let actor_public_key = public_key_from_seed(&actor_seed).unwrap();
        let actor_person_id = public_key_id(&actor_public_key).unwrap();
        let device_public_key = public_key_from_seed(&[117; 32]).unwrap();
        let device_id = public_key_id(&device_public_key).unwrap();
        let certificate = sign_device_certificate(
            &actor_seed,
            DeviceCertificatePayload {
                kind: "device-certificate".into(),
                version: 1,
                person_id: actor_person_id.clone(),
                device_id: device_id.clone(),
                device_public_key,
                issuer_certificate_hash: None,
                can_enroll_devices: true,
            },
            &actor_person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let owner = WorkspaceAuthority {
            person_id: owner_person_id.clone(),
            public_key: owner_public_key,
            certificates: vec![],
        };
        let payload = WorkspaceGrantPayload {
            kind: "workspace-grant".into(),
            version: 1,
            grant_id: "automation".into(),
            workspace_id: "workspace".into(),
            person_id: actor_person_id.clone(),
            role: WorkspaceRole::Automation,
            access_epoch: Some(1),
            automation: Some(AutomationGrantScope {
                version: 1,
                board_id: "board".into(),
                columns: AutomationGrantColumns {
                    applied: None,
                    lead: "lead".into(),
                    interview: "interview".into(),
                    rejected: "rejected".into(),
                },
                field_ids: vec![],
                expires_at: None,
                service: Some(AutomationServiceBinding {
                    version: 1,
                    definition_id: "job-search".into(),
                    issuer_key_id: issuer_key_id.clone(),
                }),
                membership: None,
            }),
        };
        let proof = sign_json_envelope(
            &owner_seed,
            serde_json::to_value(&payload).unwrap(),
            &owner_person_id,
            DEFAULT_SIGNATURE_DOMAIN,
        )
        .unwrap();
        let mut live = WorkspaceAutomationServiceAccess {
            issuer_public_key,
            scope_id: "original-scope".into(),
            credential: serde_json::from_value(
                serde_json::to_value(
                    sign_json_envelope(
                        &issuer_seed,
                        serde_json::to_value(AutomationServiceCredentialPayload {
                            kind: "automation-service-credential".into(),
                            version: 1,
                            grant_id: payload.grant_id.clone(),
                            approval_signature: proof.signature.clone(),
                            device_id: device_id.clone(),
                            scope_id: "original-scope".into(),
                            authority_revision: 2,
                            issued_at: 5,
                            expires_at: 105,
                            operation: None,
                        })
                        .unwrap(),
                        &issuer_key_id,
                        AUTOMATION_SERVICE_CREDENTIAL_DOMAIN,
                    )
                    .unwrap(),
                )
                .unwrap(),
            )
            .unwrap(),
        };
        let input = WorkspaceAccessDecisionInput {
            snapshot: WorkspaceWriteAuthorizationSnapshot {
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
            },
            identity: WorkspaceAuthority {
                person_id: actor_person_id,
                public_key: actor_public_key,
                certificates: vec![certificate],
            },
            device_id,
            grant: Some(WorkspaceGrant {
                payload,
                signer_key_id: proof.signer_key_id,
                signature: proof.signature,
            }),
            departures: vec![],
            legacy_authority_evidence: vec![],
        };
        assert_eq!(
            decide_workspace_access(&input, 100).unwrap(),
            WorkspaceRole::Visitor
        );
        assert_eq!(
            decide_workspace_access_with_service(&input, Some(&live), 100).unwrap(),
            WorkspaceRole::Automation
        );
        assert_eq!(
            decide_workspace_access_with_service(&input, Some(&live), 105).unwrap(),
            WorkspaceRole::Visitor
        );
        live.scope_id = "another-scope".into();
        assert_eq!(
            decide_workspace_access_with_service(&input, Some(&live), 100).unwrap(),
            WorkspaceRole::Visitor
        );
    }
}
