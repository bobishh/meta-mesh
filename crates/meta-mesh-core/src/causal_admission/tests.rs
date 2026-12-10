use super::*;

#[path = "tests/incremental_tests.rs"]
mod incremental_tests;

use crate::{
    DEFAULT_SIGNATURE_DOMAIN, DeviceCertificate, DeviceCertificatePayload, WorkspaceAuthority,
    WorkspaceChangeAuthorization, WorkspaceChangeAuthorizationPayload, WorkspaceGrant,
    WorkspaceGrantPayload, WorkspaceRole, WorkspaceWriteAuthorizationSnapshot,
    public_key_from_seed, public_key_id, sign_device_certificate, sign_json_envelope,
};
use automerge::{
    AutoCommit, ObjType, ROOT, ReadDoc,
    transaction::{CommitOptions, Transactable},
};

fn evaluate_fixture(input: CausalAdmissionInput) -> Result<CausalAdmissionPlan, String> {
    evaluate_causal_admission_with_policy(input, |_| Ok(()))
}

fn extend_fixture(
    base_document: &[u8],
    decisions: Vec<CausalAdmissionDecision>,
    input: CausalAdmissionInput,
) -> Result<CausalAdmissionExtension, String> {
    evaluate_extension(
        base_document,
        decisions,
        input,
        &mut ApplicationContent(&mut |_| Ok(())),
    )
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

fn grant(
    owner: &WorkspaceAuthority,
    owner_seed: &[u8; 32],
    editor: &WorkspaceAuthority,
    epoch: u64,
) -> WorkspaceGrant {
    let payload = WorkspaceGrantPayload {
        kind: "workspace-grant".into(),
        version: 1,
        grant_id: format!("editor-{epoch}"),
        workspace_id: "workspace".into(),
        person_id: editor.person_id.clone(),
        role: WorkspaceRole::Editor,
        access_epoch: Some(epoch),

        automation: None,
    };
    let signed = sign_json_envelope(
        owner_seed,
        serde_json::to_value(&payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    WorkspaceGrant {
        payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    }
}

fn visitor_grant(
    owner: &WorkspaceAuthority,
    owner_seed: &[u8; 32],
    visitor: &WorkspaceAuthority,
) -> WorkspaceGrant {
    let payload = WorkspaceGrantPayload {
        kind: "workspace-grant".into(),
        version: 1,
        grant_id: "visitor-profile".into(),
        workspace_id: "workspace".into(),
        person_id: visitor.person_id.clone(),
        role: WorkspaceRole::Visitor,
        access_epoch: Some(1),

        automation: None,
    };
    let signed = sign_json_envelope(
        owner_seed,
        serde_json::to_value(&payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    WorkspaceGrant {
        payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    }
}

fn grant_hash(grant: &WorkspaceGrant) -> String {
    let value = serde_json::to_value(grant).unwrap();
    let canonical = crate::identity::canonicalize_json(&value).unwrap();
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

fn change_proof(
    authority: &WorkspaceAuthority,
    device_seed: &[u8; 32],
    device_id: &str,
    certificates: &[DeviceCertificate],
    hashes: &[String],
    grant: Option<WorkspaceGrant>,
) -> IncomingWorkspaceChangeAuthorization {
    let payload = WorkspaceChangeAuthorizationPayload {
        kind: "workspace-changes".into(),
        version: 1,
        workspace_id: "workspace".into(),
        hashes: hashes.to_vec(),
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
        certificates: certificates.to_vec(),
        grant,
        automation_operation: None,
    }
}

fn change_metadata(grant: &WorkspaceGrant, person_id: &str, device_id: &str) -> String {
    serde_json::json!({
        "kind": "workspace-change-metadata",
        "version": 1,
        "authorityGrantHash": grant_hash(grant),
        "personId": person_id,
        "deviceId": device_id,
        "message": "edit"
    })
    .to_string()
}

#[test]
fn a_workspace_schema_can_define_its_own_field_notes() {
    let owner_seed = [81; 32];
    let (owner, owner_device, owner_id, owner_certificates) = authority(owner_seed, [82; 32]);
    let (editor, editor_device, editor_id, editor_certificates) = authority([83; 32], [84; 32]);
    let editor_grant = grant(&owner, &owner_seed, &editor, 1);
    let mut document = AutoCommit::new();
    let entities = document.put_object(ROOT, "entities", ObjType::Map).unwrap();
    let genesis = document.get_heads()[0].to_string();

    let source = document
        .put_object(&entities, "field-notes", ObjType::Map)
        .unwrap();
    document.put(&source, "location", "Archive room").unwrap();
    document.commit_with(CommitOptions::default().with_message(change_metadata(
        &editor_grant,
        &editor.person_id,
        &editor_id,
    )));
    let write = document.get_heads()[0].to_string();
    let records = vec![
        change_proof(
            &owner,
            &owner_device,
            &owner_id,
            &owner_certificates,
            &[genesis],
            None,
        ),
        change_proof(
            &editor,
            &editor_device,
            &editor_id,
            &editor_certificates,
            std::slice::from_ref(&write),
            Some(editor_grant),
        ),
    ];
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let classify = |plan: CausalAdmissionPlan| {
        plan.decisions
            .into_iter()
            .find(|decision| decision.hash == write)
            .unwrap()
            .status
    };
    let admitted = evaluate_causal_admission_with_policy(input.clone(), |mut change| {
        if change.role == WorkspaceRole::Editor {
            assert_eq!(change.workspace_id, "workspace");
            assert_eq!(change.change().hash().to_string(), write);
            let (before, after) = change.roots()?;
            assert_ne!(before, after);
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        classify(admitted),
        CausalAdmissionStatus::Admitted {
            role: WorkspaceRole::Editor
        }
    );

    let denied = evaluate_causal_admission_with_policy(input.clone(), |change| {
        if change.role == WorkspaceRole::Editor {
            return Err("Field notes are locked".into());
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        classify(denied),
        CausalAdmissionStatus::Quarantined {
            reason: "Field notes are locked".into()
        }
    );

    let signer = crate::history_preparation::HistoryPreparationSigner {
        person_id: input.snapshot.genesis_owner.person_id.clone(),
        device_id: owner_id,
        certificates: owner_certificates,
    };
    let previous_policy = crate::history_preparation::prepare_workspace_history_with_policy(
        input.clone(),
        signer.clone(),
        None,
        "field-notes@1",
        |_| Ok(()),
    )
    .unwrap();
    let prepared = crate::history_preparation::prepare_workspace_history_with_policy(
        input.clone(),
        signer.clone(),
        None,
        "field-notes@2",
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(prepared.admission_policy(), "field-notes@2");
    assert_ne!(
        prepared.admission_revision(),
        previous_policy.admission_revision()
    );
    assert_eq!(
        classify(prepared.admission().clone()),
        CausalAdmissionStatus::Admitted {
            role: WorkspaceRole::Editor
        }
    );
    assert!(
        crate::history_preparation::prepare_workspace_history_with_policy(
            input.clone(),
            signer,
            None,
            "mesh-causal-admission@4",
            |_| Ok(()),
        )
        .is_err()
    );

    let mut unsigned = input;
    unsigned.records.pop();
    let denied = evaluate_causal_admission_with_policy(unsigned, |change| {
        assert_ne!(change.role, WorkspaceRole::Editor);
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        classify(denied),
        CausalAdmissionStatus::Quarantined { .. }
    ));
}

#[test]
fn a_workspace_schema_receives_verified_visitor_identity_for_its_policy() {
    let owner_seed = [81; 32];
    let (owner, owner_device, owner_id, owner_certificates) = authority(owner_seed, [82; 32]);
    let (visitor, visitor_device, visitor_id, visitor_certificates) = authority([83; 32], [84; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "title", "Research notes").unwrap();
    let genesis = document.get_heads()[0].to_string();
    document.put(ROOT, "reviewed", true).unwrap();
    let write = document.get_heads()[0].to_string();
    let records = vec![
        change_proof(
            &owner,
            &owner_device,
            &owner_id,
            &owner_certificates,
            &[genesis],
            None,
        ),
        change_proof(
            &visitor,
            &visitor_device,
            &visitor_id,
            &visitor_certificates,
            std::slice::from_ref(&write),
            Some(visitor_grant(&owner, &owner_seed, &visitor)),
        ),
    ];
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let mut visited = Vec::new();
    let admitted = evaluate_causal_admission_with_policy(input, |change| {
        if change.role == WorkspaceRole::Visitor {
            assert_eq!(change.person_id, visitor.person_id);
            assert_eq!(change.device_id, visitor_id);
            visited.push(change.change().hash().to_string());
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(visited, [write]);
    assert!(admitted.decisions.iter().any(|decision| {
        decision.status
            == CausalAdmissionStatus::Admitted {
                role: WorkspaceRole::Visitor,
            }
    }));
}

fn snapshot(owner: WorkspaceAuthority, document: Vec<u8>) -> WorkspaceWriteAuthorizationSnapshot {
    WorkspaceWriteAuthorizationSnapshot {
        workspace_id: "workspace".into(),
        genesis_owner: owner.clone(),
        genesis_epoch: 1,
        expected_current_owner: owner,
        document,
        ownership_transfers: vec![],
        succession_claims: vec![],
        revocations: vec![],
        device_revocations: vec![],
        departures: vec![],
    }
}

fn document_with_editor_change(
    grant: &WorkspaceGrant,
    editor: &WorkspaceAuthority,
    editor_device_id: &str,
) -> (AutoCommit, String, String) {
    let mut doc = AutoCommit::new();
    doc.put(ROOT, "genesis", "owner").unwrap();
    doc.commit();
    let genesis = doc.get_heads()[0].to_string();
    doc.put(ROOT, "editor", "edit").unwrap();
    doc.commit_with(CommitOptions::default().with_message(change_metadata(
        grant,
        &editor.person_id,
        editor_device_id,
    )));
    let editor_change = doc
        .get_changes(&[])
        .iter()
        .map(|change| change.hash().to_string())
        .find(|hash| hash != &genesis)
        .unwrap();
    (doc, genesis, editor_change)
}

#[test]
fn consecutive_changes_reuse_identical_causal_frontier() {
    let mut doc = AutoCommit::new();
    doc.put(ROOT, "label", "draft").unwrap();
    let basis = doc.get_heads();
    doc.put(ROOT, "label", "review").unwrap();
    doc.commit();
    doc.put(ROOT, "label", "ready").unwrap();
    let mut nodes = doc
        .get_changes(&basis)
        .into_iter()
        .map(|change| ChangeNode {
            hash: change.hash().to_string(),
            dependencies: change.deps().iter().map(ToString::to_string).collect(),
            authority: None,
            change,
        });
    let first = nodes.next().unwrap();
    let second = nodes.next().unwrap();
    CAUSAL_ROOT_READS.with(|reads| reads.set(0));

    let mut causal_roots = CausalRootCache::default();
    let (_, intermediate) = causal_roots.change_views(&mut doc, &first).unwrap();
    let (second_base, _) = causal_roots.change_views(&mut doc, &second).unwrap();

    assert_eq!(intermediate, second_base);
    assert_eq!(CAUSAL_ROOT_READS.with(|reads| reads.get()), 3);
}

#[test]
fn actual_change_metadata_binds_editor_proof_to_signed_grant() {
    let (owner, owner_device_seed, owner_device_id, owner_certs) = authority([11; 32], [12; 32]);
    let (editor, editor_device_seed, editor_device_id, editor_certs) =
        authority([13; 32], [14; 32]);
    let old_grant = grant(&owner, &[11; 32], &editor, 1);
    let (mut doc, genesis, editor_change) =
        document_with_editor_change(&old_grant, &editor, &editor_device_id);
    let records = vec![
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[genesis],
            None,
        ),
        change_proof(
            &editor,
            &editor_device_seed,
            &editor_device_id,
            &editor_certs,
            std::slice::from_ref(&editor_change),
            Some(old_grant.clone()),
        ),
    ];
    let snapshot = snapshot(owner, doc.save());
    let evaluate = |now_ms| {
        evaluate_fixture(CausalAdmissionInput {
            records: records.clone(),
            snapshot: snapshot.clone(),
            pending_change_bytes: vec![],
            now_ms,
        })
        .unwrap()
    };
    let at_epoch = evaluate(0);
    let far_future = evaluate(i128::MAX / 3);
    assert_eq!(at_epoch, far_future);
    assert_eq!(at_epoch.decisions.len(), 2);
    assert!(
        at_epoch
            .decisions
            .iter()
            .all(|entry| matches!(entry.status, CausalAdmissionStatus::Admitted { .. }))
    );
    let projected = AutoCommit::load(&at_epoch.authorized_document).unwrap();
    assert_eq!(
        projected
            .get(ROOT, "editor")
            .unwrap()
            .unwrap()
            .0
            .to_string(),
        "\"edit\""
    );
}

#[test]
fn authorized_projection_bytes_ignore_pending_change_arrival_order() {
    let (owner, device_seed, device_id, certificates) = authority([17; 32], [18; 32]);
    let mut root = AutoCommit::new();
    root.put(ROOT, "root", "value").unwrap();
    root.commit();
    let root_change = root.get_changes(&[]).into_iter().next().unwrap();
    let root_hash = root_change.hash().to_string();
    let mut left = root.fork();
    left.set_actor(automerge::ActorId::from(&b"left-actor"[..]));
    left.put(ROOT, "left", "value").unwrap();
    left.commit();
    let left_change = left.get_changes(&[]).into_iter().last().unwrap();
    let mut right = root.fork();
    right.set_actor(automerge::ActorId::from(&b"right-actor"[..]));
    right.put(ROOT, "right", "value").unwrap();
    right.commit();
    let right_change = right.get_changes(&[]).into_iter().last().unwrap();
    let left_hash = left_change.hash().to_string();
    let right_hash = right_change.hash().to_string();
    let records = vec![
        change_proof(
            &owner,
            &device_seed,
            &device_id,
            &certificates,
            &[root_hash],
            None,
        ),
        change_proof(
            &owner,
            &device_seed,
            &device_id,
            &certificates,
            &[left_hash],
            None,
        ),
        change_proof(
            &owner,
            &device_seed,
            &device_id,
            &certificates,
            &[right_hash],
            None,
        ),
    ];
    let snapshot = snapshot(owner, root.save());
    let evaluate = |pending_change_bytes| {
        evaluate_fixture(CausalAdmissionInput {
            records: records.clone(),
            snapshot: snapshot.clone(),
            pending_change_bytes,
            now_ms: 0,
        })
        .unwrap()
    };
    let forward = evaluate(vec![
        left_change.raw_bytes().to_vec(),
        right_change.raw_bytes().to_vec(),
    ]);
    let reverse = evaluate(vec![
        right_change.raw_bytes().to_vec(),
        left_change.raw_bytes().to_vec(),
    ]);
    assert_eq!(forward.authorized_document, reverse.authorized_document);
}

#[test]
fn regrant_cannot_rebind_existing_editor_change_hash() {
    let (owner, owner_device_seed, owner_device_id, owner_certs) = authority([21; 32], [22; 32]);
    let (editor, editor_device_seed, editor_device_id, editor_certs) =
        authority([23; 32], [24; 32]);
    let old_grant = grant(&owner, &[21; 32], &editor, 1);
    let newer_grant = grant(&owner, &[21; 32], &editor, 3);
    let (mut doc, genesis, editor_change) =
        document_with_editor_change(&old_grant, &editor, &editor_device_id);
    let mut snap = snapshot(owner.clone(), doc.save());
    let revocation_payload = crate::WorkspaceRevocationPayload {
        kind: "workspace-revocation".into(),
        version: 1,
        workspace_id: "workspace".into(),
        owner_person_id: owner.person_id.clone(),
        person_id: editor.person_id.clone(),
        epoch: 2,
        workspace_heads: vec![genesis.clone()],
        revoked_at: "2099-01-01T00:00:00.000Z".into(),
    };
    let signed_revocation = sign_json_envelope(
        &[21; 32],
        serde_json::to_value(&revocation_payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    snap.revocations.push(crate::WorkspaceRevocation {
        payload: revocation_payload,
        signer_key_id: signed_revocation.signer_key_id,
        signature: signed_revocation.signature,
    });
    let records = vec![
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[genesis],
            None,
        ),
        change_proof(
            &editor,
            &editor_device_seed,
            &editor_device_id,
            &editor_certs,
            std::slice::from_ref(&editor_change),
            Some(newer_grant),
        ),
    ];
    let result = evaluate_fixture(CausalAdmissionInput {
        records,
        snapshot: snap,
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap_or_else(|error| panic!("causal validation must ignore receiver clock: {error}"));
    let editor_decision = result
        .decisions
        .iter()
        .find(|entry| entry.hash == editor_change)
        .unwrap();
    assert!(
        matches!(
            &editor_decision.status,
            CausalAdmissionStatus::Quarantined { reason }
                if reason.contains("grant provenance")
        ),
        "new grant must not rebind old editor change"
    );
    let projected = AutoCommit::load(&result.authorized_document).unwrap();
    assert!(projected.get(ROOT, "editor").unwrap().is_none());
}

#[test]
fn owner_proof_cannot_rebind_legacy_editor_change_after_revocation() {
    let (owner, owner_device_seed, owner_device_id, owner_certs) = authority([51; 32], [52; 32]);
    let (editor, _, editor_device_id, _) = authority([53; 32], [54; 32]);
    let mut doc = AutoCommit::new();
    doc.put(ROOT, "genesis", "owner").unwrap();
    doc.commit();
    let genesis = doc.get_heads()[0].to_string();
    doc.put(ROOT, "legacy-editor", "edit").unwrap();
    doc.commit_with(
        CommitOptions::default().with_message(
            serde_json::json!({
                "version": 1,
                "transactionId": "legacy-1",
                "action": "set",
                "entityIds": ["legacy-editor"],
                "personId": editor.person_id,
                "deviceId": editor_device_id
            })
            .to_string(),
        ),
    );
    let editor_hash = doc.get_heads()[0].to_string();
    let mut snapshot = snapshot(owner.clone(), doc.save());
    let revocation_payload = crate::WorkspaceRevocationPayload {
        kind: "workspace-revocation".into(),
        version: 1,
        workspace_id: "workspace".into(),
        owner_person_id: owner.person_id.clone(),
        person_id: editor.person_id.clone(),
        epoch: 2,
        workspace_heads: vec![genesis.clone()],
        revoked_at: "2099-01-01T00:00:00.000Z".into(),
    };
    let signed = sign_json_envelope(
        &[51; 32],
        serde_json::to_value(&revocation_payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    snapshot.revocations.push(crate::WorkspaceRevocation {
        payload: revocation_payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    });
    let records = vec![
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[genesis],
            None,
        ),
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[editor_hash.clone()],
            None,
        ),
    ];
    let result = evaluate_fixture(CausalAdmissionInput {
        records,
        snapshot,
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    let decision = result
        .decisions
        .iter()
        .find(|entry| entry.hash == editor_hash)
        .unwrap();
    assert!(
        matches!(&decision.status, CausalAdmissionStatus::Quarantined { reason }
            if reason.contains("identity metadata")),
        "owner cannot rebind prior editor identity metadata"
    );
}

#[test]
fn owner_proof_cannot_rebind_identityless_legacy_change_outside_frontier() {
    let (owner, owner_device_seed, owner_device_id, owner_certs) = authority([61; 32], [62; 32]);
    let (editor, _, _, _) = authority([63; 32], [64; 32]);
    let mut doc = AutoCommit::new();
    doc.put(ROOT, "genesis", "owner").unwrap();
    doc.commit();
    let genesis = doc.get_heads()[0].to_string();
    doc.put(ROOT, "legacy-editor", "edit").unwrap();
    doc.commit();
    let editor_hash = doc.get_heads()[0].to_string();
    let mut snapshot = snapshot(owner.clone(), doc.save());
    let revocation_payload = crate::WorkspaceRevocationPayload {
        kind: "workspace-revocation".into(),
        version: 1,
        workspace_id: "workspace".into(),
        owner_person_id: owner.person_id.clone(),
        person_id: editor.person_id,
        epoch: 2,
        workspace_heads: vec![genesis.clone()],
        revoked_at: "2099-01-01T00:00:00.000Z".into(),
    };
    let signed = sign_json_envelope(
        &[61; 32],
        serde_json::to_value(&revocation_payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    snapshot.revocations.push(crate::WorkspaceRevocation {
        payload: revocation_payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    });
    let records = vec![
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[genesis],
            None,
        ),
        change_proof(
            &owner,
            &owner_device_seed,
            &owner_device_id,
            &owner_certs,
            &[editor_hash.clone()],
            None,
        ),
    ];
    let result = evaluate_fixture(CausalAdmissionInput {
        records,
        snapshot,
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    let decision = result
        .decisions
        .iter()
        .find(|entry| entry.hash == editor_hash)
        .unwrap();
    assert!(
        matches!(&decision.status, CausalAdmissionStatus::Quarantined { reason }
            if reason.contains("identity metadata")),
        "owner cannot rebind identityless legacy non-genesis change outside frontier"
    );
}

#[test]
fn pending_raw_change_with_missing_dependency_is_retained_pending() {
    let (owner, owner_device_seed, owner_device_id, owner_certs) = authority([31; 32], [32; 32]);
    let mut source = AutoCommit::new();
    source
        .put(ROOT, "parent", "present in source only")
        .unwrap();
    source.commit();
    source.put(ROOT, "value", "child").unwrap();
    source.commit();
    let child = source.get_changes(&[]).into_iter().last().unwrap();
    let child_hash = child.hash().to_string();
    let record = change_proof(
        &owner,
        &owner_device_seed,
        &owner_device_id,
        &owner_certs,
        std::slice::from_ref(&child_hash),
        None,
    );
    let result = evaluate_fixture(CausalAdmissionInput {
        records: vec![record],
        snapshot: snapshot(owner, AutoCommit::new().save()),
        pending_change_bytes: vec![child.raw_bytes().to_vec()],
        now_ms: 0,
    })
    .unwrap();
    assert!(
        matches!(
            &result.decisions[0].status,
            CausalAdmissionStatus::Pending { reason } if reason.contains("dependency is missing")
        ),
        "missing dependency must stay pending"
    );
    let projection = AutoCommit::load(&result.authorized_document).unwrap();
    assert!(projection.get(ROOT, "value").unwrap().is_none());
}

#[test]
fn admitted_order_matches_layer_scan_for_dags_and_rejects_cycles() {
    fn old_layer_scan(
        nodes: &[(String, Vec<String>)],
        included: &HashSet<String>,
    ) -> Result<Vec<String>, ()> {
        let mut remaining = included.clone();
        let mut ordered = Vec::with_capacity(remaining.len());
        while !remaining.is_empty() {
            let mut ready = remaining
                .iter()
                .filter(|hash| {
                    nodes
                        .iter()
                        .find(|(candidate, _)| candidate == *hash)
                        .is_some_and(|(_, dependencies)| {
                            dependencies.iter().all(|dep| !remaining.contains(dep))
                        })
                })
                .cloned()
                .collect::<Vec<_>>();
            ready.sort();
            if ready.is_empty() {
                return Err(());
            }
            for hash in ready {
                remaining.remove(&hash);
                ordered.push(hash);
            }
        }
        Ok(ordered)
    }

    let mut seed = 0x9e37_79b9_u32;
    for fixture in 0..100 {
        let count = 1 + fixture % 40;
        let mut nodes = Vec::with_capacity(count);
        for index in 0..count {
            let hash = format!("hash-{index:03}");
            let mut dependencies = Vec::new();
            for parent in 0..index {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if seed % 7 == 0 {
                    let parent_hash = format!("hash-{parent:03}");
                    dependencies.push(parent_hash.clone());
                    if fixture % 5 == 0 && seed % 2 == 0 {
                        dependencies.push(parent_hash);
                    }
                }
            }
            if fixture % 3 == 0 && index == count - 1 {
                dependencies.push("missing-parent".into());
            }
            nodes.push((hash, dependencies));
        }
        if fixture % 2 == 0 {
            nodes.reverse();
        }
        let included = nodes
            .iter()
            .map(|(hash, _)| hash.clone())
            .collect::<HashSet<_>>();
        let expected = old_layer_scan(&nodes, &included).unwrap();
        let actual = ordered_admitted_hashes(
            nodes
                .iter()
                .map(|(hash, deps)| (hash.as_str(), deps.as_slice())),
            &included,
        )
        .unwrap();
        assert_eq!(
            actual, expected,
            "frontier ordering differs for fixture {fixture}"
        );
    }

    let cyclic = vec![
        ("a".to_string(), vec!["b".to_string()]),
        ("b".to_string(), vec!["a".to_string()]),
    ];
    let included = cyclic
        .iter()
        .map(|(hash, _)| hash.clone())
        .collect::<HashSet<_>>();
    assert!(old_layer_scan(&cyclic, &included).is_err());
    assert_eq!(
        ordered_admitted_hashes(
            cyclic
                .iter()
                .map(|(hash, deps)| (hash.as_str(), deps.as_slice())),
            &included,
        ),
        Err("Authorized workspace change dependencies are cyclic".into())
    );
}

#[test]
fn admitted_order_handles_twenty_thousand_change_chain() {
    let nodes = (0..20_000)
        .map(|index| {
            let hash = format!("hash-{index:05}");
            let dependencies: Vec<String> = (index > 0)
                .then(|| format!("hash-{:05}", index - 1))
                .into_iter()
                .collect();
            (hash, dependencies)
        })
        .collect::<Vec<_>>();
    let included = nodes
        .iter()
        .map(|(hash, _)| hash.clone())
        .collect::<HashSet<_>>();
    let ordered = ordered_admitted_hashes(
        nodes
            .iter()
            .map(|(hash, deps)| (hash.as_str(), deps.as_slice())),
        &included,
    )
    .unwrap();
    assert_eq!(ordered.first().map(String::as_str), Some("hash-00000"));
    assert_eq!(ordered.last().map(String::as_str), Some("hash-19999"));
    assert_eq!(ordered.len(), nodes.len());
}

#[test]
fn app_authority_admits_owner_editor_and_scoped_writes_and_projects_only_admitted_state() {
    use crate::AppAuthority;
    use automerge::{ActorId, Change, hydrate::Value};

    struct Notes;
    impl AdmissionContent for Notes {
        fn rejection(
            &mut self,
            mut change: CausalContentChange<'_>,
        ) -> Result<Option<String>, String> {
            if change.role != WorkspaceRole::Automation {
                return Ok(None);
            }
            let (before, after) = change.roots()?;
            let (Value::Map(before), Value::Map(after)) = (before.as_ref(), after.as_ref()) else {
                return Err("Expected map root".into());
            };
            Ok((before.get("title") != after.get("title"))
                .then(|| "Automation may only edit notes".into()))
        }
    }

    impl AppAuthority for Notes {
        type Command = (&'static str, &'static str);
        type State = (String, String);
        type PublicProjection = ();
        type Error = String;

        fn policy_id(&self) -> &'static str {
            "notes@1"
        }

        fn validate_and_encode_command(
            &self,
            admitted: &[u8],
            actor: &ActorId,
            (key, value): &Self::Command,
            options: CommitOptions,
        ) -> Result<Change, String> {
            if !matches!(*key, "title" | "notes") || value.is_empty() {
                return Err("Invalid note command".into());
            }
            let mut doc = AutoCommit::load(admitted).map_err(|error| error.to_string())?;
            doc.set_actor(actor.clone());
            doc.put(ROOT, *key, *value)
                .map_err(|error| error.to_string())?;
            doc.commit_with(options);
            doc.get_last_local_change()
                .ok_or("Missing note change".into())
        }

        fn admission_content(&mut self) -> &mut dyn AdmissionContent {
            self
        }

        fn project_state(&self, admitted: &[u8]) -> Result<Self::State, String> {
            let doc = AutoCommit::load(admitted).map_err(|error| error.to_string())?;
            let field = |key| {
                doc.get(ROOT, key)
                    .unwrap()
                    .unwrap()
                    .0
                    .as_str()
                    .unwrap()
                    .to_owned()
            };
            Ok((field("title"), field("notes")))
        }
    }

    let owner_seed = [81; 32];
    let (owner, owner_device, owner_id, owner_certs) = authority(owner_seed, [82; 32]);
    let (editor, editor_device, editor_id, editor_certs) = authority([83; 32], [84; 32]);
    let (bot, bot_device, bot_id, bot_certs) = authority([85; 32], [86; 32]);
    let edit_grant = grant(&owner, &owner_seed, &editor, 1);
    let payload: WorkspaceGrantPayload = serde_json::from_value(serde_json::json!({
        "kind": "workspace-grant", "version": 1, "grantId": "notes-bot", "workspaceId": "workspace",
        "personId": bot.person_id, "role": "automation", "accessEpoch": 1,
        "automation": { "membership": { "version": 1, "definitionId": "notes-bot" } }
    }))
    .unwrap();
    let signed = sign_json_envelope(
        &owner_device,
        serde_json::to_value(&payload).unwrap(),
        &owner_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    let bot_grant = WorkspaceGrant {
        payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    };

    let mut notes = Notes;
    let mut doc = AutoCommit::new();
    let mut append = |key, value, actor, options| {
        let bytes = doc.save();
        let change = notes
            .validate_and_encode_command(&bytes, &ActorId::from(actor), &(key, value), options)
            .unwrap();
        let hash = change.hash().to_string();
        doc.apply_changes([change]).unwrap();
        hash
    };
    let genesis = append("title", "Lab", [1], CommitOptions::default());
    let edit = append(
        "notes",
        "Editor notes",
        [2],
        CommitOptions::default().with_message(change_metadata(
            &edit_grant,
            &editor.person_id,
            &editor_id,
        )),
    );
    let bot_meta = || {
        CommitOptions::default().with_message(change_metadata(&bot_grant, &bot.person_id, &bot_id))
    };
    let allowed = append("notes", "Bot notes", [3], bot_meta());
    let denied = append("title", "Changed by bot", [3], bot_meta());
    let records = vec![
        change_proof(
            &owner,
            &owner_device,
            &owner_id,
            &owner_certs,
            &[genesis],
            None,
        ),
        change_proof(
            &editor,
            &editor_device,
            &editor_id,
            &editor_certs,
            &[edit],
            Some(edit_grant),
        ),
        change_proof(
            &bot,
            &bot_device,
            &bot_id,
            &bot_certs,
            &[allowed, denied.clone()],
            Some(bot_grant),
        ),
    ];
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, doc.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let plan = evaluate_causal_history(input, notes.admission_content()).unwrap();
    for role in [
        WorkspaceRole::Owner,
        WorkspaceRole::Editor,
        WorkspaceRole::Automation,
    ] {
        assert!(
            plan.decisions
                .iter()
                .any(|decision| decision.status == CausalAdmissionStatus::Admitted { role })
        );
    }
    assert!(plan.decisions.iter().any(|decision| decision.hash == denied
        && decision.status
            == CausalAdmissionStatus::Quarantined {
                reason: "Automation may only edit notes".into()
            }));
    assert_eq!(notes.policy_versions().current, "notes@1");
    assert_eq!(
        notes.project_state(&plan.authorized_document).unwrap(),
        ("Lab".into(), "Bot notes".into())
    );
    assert_eq!(
        notes.public_projection(&plan.authorized_document).unwrap(),
        None
    );
}
