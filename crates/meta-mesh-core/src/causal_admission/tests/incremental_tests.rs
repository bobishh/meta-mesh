use super::*;

fn owner_metadata(owner: &WorkspaceAuthority, device_id: &str) -> String {
    serde_json::json!({
        "version": 1,
        "personId": owner.person_id,
        "deviceId": device_id,
    }).to_string()
}

#[test]
fn given_admitted_history_when_one_owner_change_arrives_then_only_evaluate_the_extension() {
    let (owner, device_seed, device_id, certificates) = authority([101; 32], [102; 32]);
    let mut document = AutoCommit::new();
    let mut records = Vec::new();
    for value in 0..20 {
        document.put(ROOT, "counter", value).unwrap();
        document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
        records.push(change_proof(&owner, &device_seed, &device_id, &certificates,
            &[document.get_heads()[0].to_string()], None));
    }
    let base_document = document.save();
    let base = evaluate_causal_admission(CausalAdmissionInput {
        records: records.clone(), snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![], now_ms: 0,
    }).unwrap();
    assert!(base.decisions.iter().all(|decision| matches!(decision.status, CausalAdmissionStatus::Admitted { .. })));
    let unchanged = evaluate_causal_admission_extension(&base_document, base.decisions.clone(), CausalAdmissionInput {
        records: records.clone(), snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![], now_ms: 0,
    }).unwrap();
    assert_eq!(unchanged.evaluated_changes, 0);
    assert_eq!(unchanged.plan, base);
    document.put(ROOT, "counter", 20).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(&owner, &device_seed, &device_id, &certificates,
        &[document.get_heads()[0].to_string()], None));
    let input = CausalAdmissionInput {
        records, snapshot: snapshot(owner, document.save()), pending_change_bytes: vec![], now_ms: 0,
    };
    let full = evaluate_causal_admission(input.clone()).unwrap();
    let mut reordered = input.clone();
    reordered.records.rotate_right(1);
    let reordered_full = evaluate_causal_admission(reordered.clone()).unwrap();
    let reordered_extension = evaluate_causal_admission_extension(&base_document, base.decisions.clone(), reordered).unwrap();
    assert_eq!(reordered_extension.plan, reordered_full);
    let mut unsigned = input.clone();
    unsigned.records.pop();
    assert!(evaluate_causal_admission(unsigned.clone()).unwrap().decisions.iter()
        .any(|decision| matches!(decision.status, CausalAdmissionStatus::Quarantined { .. })));
    assert!(evaluate_causal_admission_extension(&base_document, base.decisions.clone(), unsigned)
        .unwrap_err().starts_with("Causal admission extension is not applicable:"));
    let extension = evaluate_causal_admission_extension(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 20);
    assert_eq!(extension.evaluated_changes, 1);
    assert_eq!(extension.plan.decisions, full.decisions);
    assert_eq!(extension.plan.verified_authorizations, full.verified_authorizations);
    assert_eq!(extension.plan.authorized_document, full.authorized_document);
}

#[test]
fn given_a_concurrent_base_fork_when_extending_admission_then_require_full_evaluation() {
    let (owner, device_seed, device_id, certificates) = authority([103; 32], [104; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 0).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    let genesis_heads = document.get_heads();
    let mut records = vec![change_proof(&owner, &device_seed, &device_id, &certificates,
        &[genesis_heads[0].to_string()], None)];
    document.put(ROOT, "counter", 1).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(&owner, &device_seed, &device_id, &certificates,
        &[document.get_heads()[0].to_string()], None));
    let base_document = document.save();
    let base = evaluate_causal_admission(CausalAdmissionInput {
        records: records.clone(), snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![], now_ms: 0,
    }).unwrap();
    let mut branch = document.fork_at(&genesis_heads).unwrap();
    branch.put(ROOT, "counter", 2).unwrap();
    branch.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(&owner, &device_seed, &device_id, &certificates,
        &[branch.get_heads()[0].to_string()], None));
    document.merge(&mut branch).unwrap();
    let result = evaluate_causal_admission_extension(&base_document, base.decisions, CausalAdmissionInput {
        records, snapshot: snapshot(owner, document.save()), pending_change_bytes: vec![], now_ms: 0,
    });
    assert!(result.unwrap_err().starts_with("Causal admission extension is not applicable:"));
}

#[test]
fn given_editor_or_visitor_suffix_when_extending_admission_then_match_full_policy() {
    let (owner, owner_seed, owner_device, owner_certificates) = authority([105; 32], [106; 32]);
    let (editor, editor_seed, editor_device, editor_certificates) = authority([107; 32], [108; 32]);
    let editor_grant = grant(&owner, &[105; 32], &editor, 1);
    let (mut document, genesis, edit) = document_with_editor_change(&editor_grant, &editor, &editor_device);
    let records = vec![
        change_proof(&owner, &owner_seed, &owner_device, &owner_certificates, &[genesis], None),
        change_proof(&editor, &editor_seed, &editor_device, &editor_certificates, &[edit], Some(editor_grant)),
    ];
    compare_extension_from_genesis(owner, &mut document, records);
    let (owner, mut document, records, _) = visitor_avatar_document(false, false, true);
    compare_extension_from_genesis(owner, &mut document, records);
}

fn compare_extension_from_genesis(owner: WorkspaceAuthority, document: &mut AutoCommit,
    records: Vec<IncomingWorkspaceChangeAuthorization>) {
    let root = document.get_changes_meta(&[]).into_iter().find(|change| change.deps.is_empty()).unwrap().hash;
    let mut base_document = document.fork_at(&[root]).unwrap();
    let base_document = base_document.save();
    let base = evaluate_causal_admission(CausalAdmissionInput {
        records: vec![records[0].clone()], snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![], now_ms: 0,
    }).unwrap();
    let input = CausalAdmissionInput {
        records, snapshot: snapshot(owner, document.save()), pending_change_bytes: vec![], now_ms: 0,
    };
    let full = evaluate_causal_admission(input.clone()).unwrap();
    let extension = evaluate_causal_admission_extension(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 1);
    assert_eq!(extension.evaluated_changes, full.decisions.len() - 1);
    assert_eq!(extension.plan, full);
}

#[test]
fn given_incomplete_or_unadmitted_base_when_extending_admission_then_require_full_evaluation() {
    let (owner, seed, device, certificates) = authority([109; 32], [110; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 1).unwrap();
    document.commit();
    let input = CausalAdmissionInput {
        records: vec![change_proof(&owner, &seed, &device, &certificates, &[document.get_heads()[0].to_string()], None)],
        snapshot: snapshot(owner, document.save()), pending_change_bytes: vec![], now_ms: 0,
    };
    let base = evaluate_causal_admission(input.clone()).unwrap();
    for decisions in [vec![], vec![base.decisions[0].clone(), base.decisions[0].clone()],
        vec![CausalAdmissionDecision { hash: base.decisions[0].hash.clone(),
            status: CausalAdmissionStatus::Quarantined { reason: "untrusted".into() } }]] {
        assert!(evaluate_causal_admission_extension(&input.snapshot.document, decisions, input.clone())
            .unwrap_err().starts_with("Causal admission extension is not applicable:"));
    }
}

#[test]
fn given_one_retained_proof_covering_base_and_suffix_when_extended_then_verify_new_coverage() {
    let (owner, seed, device, certificates) = authority([111; 32], [112; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 0).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device)));
    let base_document = document.save();
    document.put(ROOT, "counter", 1).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device)));
    let hashes = document.get_changes_meta(&[]).into_iter().map(|change| change.hash.to_string()).collect::<Vec<_>>();
    let records = vec![change_proof(&owner, &seed, &device, &certificates, &hashes, None)];
    let base = evaluate_causal_admission(CausalAdmissionInput {
        records: records.clone(), snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![], now_ms: 0,
    }).unwrap();
    let input = CausalAdmissionInput {
        records, snapshot: snapshot(owner, document.save()), pending_change_bytes: vec![], now_ms: 0,
    };
    let full = evaluate_causal_admission(input.clone()).unwrap();
    let extension = evaluate_causal_admission_extension(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 1);
    assert_eq!(extension.evaluated_changes, 1);
    assert_eq!(extension.plan, full);
}
