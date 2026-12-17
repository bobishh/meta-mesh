use super::*;

fn evaluate_fixture_frontier(
    frontier: VerifiedAdmissionFrontier,
    input: CausalAdmissionInput,
) -> Result<CausalAdmissionExtension, String> {
    evaluate_from_frontier(frontier, input, &mut ApplicationContent(&mut |_| Ok(())))
}

fn owner_metadata(owner: &WorkspaceAuthority, device_id: &str) -> String {
    serde_json::json!({
        "version": 1,
        "personId": owner.person_id,
        "deviceId": device_id,
    })
    .to_string()
}

#[test]
fn given_admitted_history_when_one_owner_change_arrives_then_only_evaluate_the_extension() {
    let (owner, device_seed, device_id, certificates) = authority([101; 32], [102; 32]);
    let mut document = AutoCommit::new();
    let mut records = Vec::new();
    for value in 0..20 {
        document.put(ROOT, "counter", value).unwrap();
        document
            .commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
        records.push(change_proof(
            &owner,
            &device_seed,
            &device_id,
            &certificates,
            &[document.get_heads()[0].to_string()],
            None,
        ));
    }
    let base_document = document.save();
    crate::authorization::DOCUMENT_GRAPH_LOADS.with(|loads| loads.set(0));
    let base = evaluate_fixture(CausalAdmissionInput {
        records: records.clone(),
        snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    assert!(
        base.decisions
            .iter()
            .all(|decision| matches!(decision.status, CausalAdmissionStatus::Admitted { .. }))
    );
    crate::authorization::DOCUMENT_GRAPH_LOADS.with(|loads| assert_eq!(loads.get(), 0));
    let unchanged = extend_fixture(
        &base_document,
        base.decisions.clone(),
        CausalAdmissionInput {
            records: records.clone(),
            snapshot: snapshot(owner.clone(), base_document.clone()),
            pending_change_bytes: vec![],
            now_ms: 0,
        },
    )
    .unwrap();
    assert_eq!(unchanged.evaluated_changes, 0);
    assert_eq!(unchanged.plan, base);
    document.put(ROOT, "counter", 20).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(
        &owner,
        &device_seed,
        &device_id,
        &certificates,
        &[document.get_heads()[0].to_string()],
        None,
    ));
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let full = evaluate_fixture(input.clone()).unwrap();
    let mut reordered = input.clone();
    reordered.records.rotate_right(1);
    let reordered_full = evaluate_fixture(reordered.clone()).unwrap();
    let reordered_extension =
        extend_fixture(&base_document, base.decisions.clone(), reordered).unwrap();
    assert_eq!(reordered_extension.plan, reordered_full);
    let mut unsigned = input.clone();
    unsigned.records.pop();
    let unsigned_full = evaluate_fixture(unsigned.clone()).unwrap();
    assert!(
        unsigned_full
            .decisions
            .iter()
            .any(|decision| matches!(decision.status, CausalAdmissionStatus::Quarantined { .. }))
    );
    let unsigned_tail = extend_fixture(&base_document, base.decisions.clone(), unsigned).unwrap();
    assert_eq!(unsigned_tail.evaluated_changes, 1);
    assert_eq!(unsigned_tail.plan.decisions, unsigned_full.decisions);
    assert_eq!(
        AutoCommit::load(&unsigned_tail.plan.authorized_document)
            .unwrap()
            .get_heads(),
        AutoCommit::load(&unsigned_full.authorized_document)
            .unwrap()
            .get_heads()
    );
    let extension = extend_fixture(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 20);
    assert_eq!(extension.evaluated_changes, 1);
    assert_eq!(extension.plan.decisions, full.decisions);
    assert_eq!(
        extension.plan.verified_authorizations,
        full.verified_authorizations
    );
    assert_eq!(extension.plan.authorized_document, full.authorized_document);
}

#[test]
fn given_a_concurrent_base_fork_with_unrelated_writes_when_extending_then_reuse_the_admitted_prefix()
 {
    let (owner, device_seed, device_id, certificates) = authority([103; 32], [104; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 0).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    let genesis_heads = document.get_heads();
    let mut records = vec![change_proof(
        &owner,
        &device_seed,
        &device_id,
        &certificates,
        &[genesis_heads[0].to_string()],
        None,
    )];
    document.put(ROOT, "counter", 1).unwrap();
    document.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(
        &owner,
        &device_seed,
        &device_id,
        &certificates,
        &[document.get_heads()[0].to_string()],
        None,
    ));
    let base_document = document.save();
    let base = evaluate_fixture(CausalAdmissionInput {
        records: records.clone(),
        snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    let mut branch = document.fork_at(&genesis_heads).unwrap();
    branch.put(ROOT, "counter", 2).unwrap();
    branch.commit_with(CommitOptions::default().with_message(owner_metadata(&owner, &device_id)));
    records.push(change_proof(
        &owner,
        &device_seed,
        &device_id,
        &certificates,
        &[branch.get_heads()[0].to_string()],
        None,
    ));
    document.merge(&mut branch).unwrap();
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let full = evaluate_fixture(input.clone()).unwrap();
    let extension = extend_fixture(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 2);
    assert_eq!(extension.evaluated_changes, 1);
    assert_eq!(extension.plan, full);
}

#[test]
fn given_incomplete_or_unadmitted_base_when_extending_admission_then_require_full_evaluation() {
    let (owner, seed, device, certificates) = authority([109; 32], [110; 32]);
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 1).unwrap();
    document.commit();
    let input = CausalAdmissionInput {
        records: vec![change_proof(
            &owner,
            &seed,
            &device,
            &certificates,
            &[document.get_heads()[0].to_string()],
            None,
        )],
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let base = evaluate_fixture(input.clone()).unwrap();
    for decisions in [
        vec![],
        vec![base.decisions[0].clone(), base.decisions[0].clone()],
        vec![CausalAdmissionDecision {
            hash: base.decisions[0].hash.clone(),
            status: CausalAdmissionStatus::Quarantined {
                reason: "untrusted".into(),
            },
        }],
    ] {
        assert!(
            extend_fixture(&input.snapshot.document, decisions, input.clone())
                .unwrap_err()
                .starts_with("Causal admission extension is not applicable:")
        );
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
    let hashes = document
        .get_changes_meta(&[])
        .into_iter()
        .map(|change| change.hash.to_string())
        .collect::<Vec<_>>();
    let records = vec![change_proof(
        &owner,
        &seed,
        &device,
        &certificates,
        &hashes,
        None,
    )];
    let base = evaluate_fixture(CausalAdmissionInput {
        records: records.clone(),
        snapshot: snapshot(owner.clone(), base_document.clone()),
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    let input = CausalAdmissionInput {
        records,
        snapshot: snapshot(owner, document.save()),
        pending_change_bytes: vec![],
        now_ms: 0,
    };
    let full = evaluate_fixture(input.clone()).unwrap();
    let extension = extend_fixture(&base_document, base.decisions, input).unwrap();
    assert_eq!(extension.reused_changes, 1);
    assert_eq!(extension.evaluated_changes, 1);
    assert_eq!(extension.plan, full);
}

#[test]
#[ignore = "requires the fresh TLC graph generated by scripts/check-sdk-core.sh"]
fn verified_frontier_work_matches_tla_reuse_and_append() {
    let path = std::env::var("MESH_TLC_ADMISSION_FRONTIER_GRAPH")
        .expect("generate the AdmissionFrontier TLC graph");
    let graph: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let states = graph["states"].as_object().unwrap();
    let cases = graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["action"] == "Decide")
        .filter_map(|edge| {
            let from = &states[edge["from"].as_str().unwrap()];
            let to = &states[edge["to"].as_str().unwrap()];
            let path = to["path"].as_str().unwrap();
            matches!(path, "append" | "reuse").then_some((
                from["prefix"].as_u64().unwrap() as usize,
                from["tail"].as_u64().unwrap() as usize,
                from["branch"] == "independent",
                to["evaluated"].as_u64().unwrap() as usize,
            ))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(cases.len(), 12);
    let (owner, seed, device, certificates) = authority([115; 32], [116; 32]);
    for prefix_size in [200, 200_000] {
        let mut document = AutoCommit::new();
        let mut hashes = Vec::new();
        for value in 0..prefix_size {
            document.put(ROOT, "counter", value as u64).unwrap();
            document.commit_with(
                CommitOptions::default().with_message(owner_metadata(&owner, &device)),
            );
            hashes.push(document.get_heads()[0]);
        }
        let base_document = document.save();
        let records = hashes
            .chunks(100)
            .map(|chunk| {
                change_proof(
                    &owner,
                    &seed,
                    &device,
                    &certificates,
                    &chunk.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    None,
                )
            })
            .collect::<Vec<_>>();
        let base = evaluate_fixture(CausalAdmissionInput {
            records: records.clone(),
            snapshot: snapshot(owner.clone(), base_document.clone()),
            pending_change_bytes: vec![],
            now_ms: 0,
        })
        .unwrap();
        for &(prefix, tail, independent, evaluated) in
            cases.iter().filter(|case| case.0 == prefix_size)
        {
            let mut merged = AutoCommit::load(&base_document).unwrap();
            let mut branch = if independent {
                merged.fork_at(&hashes[..1]).unwrap()
            } else {
                AutoCommit::load(&base_document).unwrap()
            };
            let mut proofs = records.clone();
            for n in 0..tail {
                branch.put(ROOT, "unrelated", n as u64).unwrap();
                branch.commit_with(
                    CommitOptions::default().with_message(owner_metadata(&owner, &device)),
                );
                proofs.push(change_proof(
                    &owner,
                    &seed,
                    &device,
                    &certificates,
                    &[branch.get_heads()[0].to_string()],
                    None,
                ));
            }
            merged.merge(&mut branch).unwrap();
            let input = CausalAdmissionInput {
                records: proofs,
                snapshot: snapshot(owner.clone(), merged.save()),
                pending_change_bytes: vec![],
                now_ms: 0,
            };
            let expected_heads = merged.get_heads();
            let oracle = (prefix == 200).then(|| evaluate_fixture(input.clone()).unwrap());
            let mut tail_input = input;
            tail_input.records.drain(..records.len());
            let extension = evaluate_fixture_frontier(
                VerifiedAdmissionFrontier {
                    heads: vec![hashes.last().unwrap().to_string()],
                    change_count: base.decisions.len(),
                    contains_automation: false,
                },
                tail_input,
            )
            .unwrap();
            assert_eq!(extension.reused_changes, prefix);
            assert_eq!(extension.evaluated_changes, evaluated);
            assert_eq!(extension.plan.decisions.len(), tail);
            let accepted_heads = AutoCommit::load(&extension.plan.authorized_document)
                .unwrap()
                .get_heads();
            assert_eq!(accepted_heads, expected_heads);
            if let Some(oracle) = oracle {
                let mut decisions = [base.decisions.clone(), extension.plan.decisions].concat();
                decisions.sort_by(|left, right| left.hash.cmp(&right.hash));
                assert_eq!(decisions, oracle.decisions);
                assert_eq!(
                    [
                        base.verified_authorizations.clone(),
                        extension.plan.verified_authorizations
                    ]
                    .concat(),
                    oracle.verified_authorizations
                );
            }
        }
    }
    println!(
        "Checked {} TLC frontier transitions against signed Automerge histories",
        cases.len()
    );
}

#[test]
fn given_an_earlier_signed_revocation_when_the_board_syncs_then_check_only_the_suffix() {
    let (owner, owner_seed, owner_device, owner_certs) = authority([113; 32], [114; 32]);
    let (editor, _, _, _) = authority([115; 32], [116; 32]);
    let metadata = serde_json::json!({
        "kind": "workspace-change-metadata",
        "version": 1,
        "personId": owner.person_id,
        "deviceId": owner_device,
    })
    .to_string();
    let mut document = AutoCommit::new();
    document.put(ROOT, "counter", 0).unwrap();
    document.commit_with(CommitOptions::default().with_message(metadata.clone()));
    let payload = crate::WorkspaceRevocationPayload {
        kind: "workspace-revocation".into(),
        version: 1,
        workspace_id: "workspace".into(),
        owner_person_id: owner.person_id.clone(),
        person_id: editor.person_id,
        epoch: 2,
        workspace_heads: vec![document.get_heads()[0].to_string()],
        revoked_at: "2099-01-01T00:00:00.000Z".into(),
    };
    let signed = sign_json_envelope(
        &[113; 32],
        serde_json::to_value(&payload).unwrap(),
        &owner.person_id,
        DEFAULT_SIGNATURE_DOMAIN,
    )
    .unwrap();
    let record = crate::WorkspaceRevocation {
        payload,
        signer_key_id: signed.signer_key_id,
        signature: signed.signature,
    };
    let mut proofs = vec![];
    for value in 0..31 {
        if value > 0 {
            document.put(ROOT, "counter", value).unwrap();
            document.commit_with(CommitOptions::default().with_message(metadata.clone()));
        }
        proofs.push(change_proof(
            &owner,
            &owner_seed,
            &owner_device,
            &owner_certs,
            &[document.get_heads()[0].to_string()],
            None,
        ));
    }
    let base_heads = document.get_heads();
    let mut saved = snapshot(owner.clone(), document.save());
    saved.revocations.push(record);
    let base = evaluate_fixture(CausalAdmissionInput {
        records: proofs.clone(),
        snapshot: saved.clone(),
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    assert!(
        base.decisions
            .iter()
            .all(|decision| matches!(decision.status, CausalAdmissionStatus::Admitted { .. }))
    );
    document.put(ROOT, "counter", 31).unwrap();
    document.commit_with(CommitOptions::default().with_message(metadata.clone()));
    let tail = change_proof(
        &owner,
        &owner_seed,
        &owner_device,
        &owner_certs,
        &[document.get_heads()[0].to_string()],
        None,
    );
    proofs.push(tail.clone());
    saved.document = document.save();
    let expected = evaluate_fixture(CausalAdmissionInput {
        records: proofs,
        snapshot: saved.clone(),
        pending_change_bytes: vec![],
        now_ms: 0,
    })
    .unwrap();
    crate::authorization::DOCUMENT_GRAPH_WALKS.with(|walks| walks.set(0));
    let applied = evaluate_fixture_frontier(
        VerifiedAdmissionFrontier {
            heads: base_heads.iter().map(ToString::to_string).collect(),
            change_count: base.decisions.len(),
            contains_automation: false,
        },
        CausalAdmissionInput {
            records: vec![tail],
            snapshot: saved,
            pending_change_bytes: vec![],
            now_ms: 0,
        },
    )
    .unwrap();
    assert_eq!(applied.evaluated_changes, 1);
    let tip = document.get_heads()[0].to_string();
    assert_eq!(
        applied.plan.decisions,
        expected
            .decisions
            .into_iter()
            .filter(|decision| decision.hash == tip)
            .collect::<Vec<_>>()
    );
    crate::authorization::DOCUMENT_GRAPH_WALKS.with(|walks| assert_eq!(walks.get(), 0));
}
