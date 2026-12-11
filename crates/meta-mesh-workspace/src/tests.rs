use std::collections::{BTreeMap, BTreeSet};

use automerge::transaction::CommitOptions;
use meta_mesh_core::{
    WorkspaceDeviceRevocationEvidence,
    blob::BlobDescriptor,
    causal_admission::CausalAdmissionInput,
    history_baseline::{HISTORY_BASELINE_DOMAIN, HistoryBaselineParent},
    history_capture::{
        HistoryArchiveObjectBinding, HistoryArchiveWriter, HistoryOriginalEvidence,
        capture_workspace_history, history_control_value,
    },
    history_preparation::{HistoryPreparationSigner, prepare_workspace_history_with_policy},
};
use serde_json::json;

use crate::{test_support::*, *};

#[test]
fn a_device_bootstrapped_from_signed_history_can_seed_another_peer() {
    let (writer, device) = identity(1, 2);
    let (reader, reader_device) = member(&writer, 3, 4, "visitor");
    let config = workspace_config(&writer, &device, false);
    let mut origin = WorkspaceEngine::new(
        TextAuthority::<0>,
        config.clone(),
        snapshot(&writer),
        NOW_MS,
    )
    .unwrap();
    origin
        .submit(
            &"retained".into(),
            &writer,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    let replica = &origin.state.replica;
    let joined = WorkspaceEngine::import_signed_history(
        TextAuthority::<0>,
        config,
        replica.snapshot.clone(),
        replica.retained_proofs().to_vec(),
        NOW_MS,
    )
    .unwrap();
    let next = joined
        .peer_batch(
            "reader",
            handshake(&reader, &reader_device, "reader", "tab"),
            None,
            NOW_MS,
        )
        .unwrap()
        .unwrap();
    assert_eq!(next.frame.changes.len(), 1);
    assert_eq!(joined.project_state().unwrap().as_deref(), Some("retained"));
}

#[test]
fn a_batch_admits_reordered_changes_and_ignores_duplicates() {
    let (writer, device) = identity(1, 2);
    let config = workspace_config(&writer, &device, false);
    let snapshot = snapshot(&writer);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config, snapshot.clone(), NOW_MS).unwrap();
    for title in ["first", "second", "third"] {
        origin
            .submit(&title.into(), &writer, CommitOptions::default(), NOW_MS)
            .unwrap();
    }

    let mut frame = origin.state.replica.export().unwrap();
    let last = frame.changes.pop().unwrap();
    frame.changes.splice(..0, [last.clone(), last]);
    let mut receiver = Replica::new(snapshot);
    receiver
        .receive_frames(
            &[frame],
            &mut TextAuthority::<0>,
            &Archive::default(),
            NOW_MS,
        )
        .unwrap();
    let mut received = AutoCommit::load(&receiver.admitted).unwrap();
    let mut expected = AutoCommit::load(origin.admitted_document()).unwrap();

    assert_eq!(received.get_heads(), expected.get_heads());
}

#[test]
fn a_fresh_peer_can_pull_a_durable_batch_only_at_its_signed_endpoint() {
    let (writer, writer_device) = identity(1, 2);
    let (reader, reader_device) = member(&writer, 3, 4, "visitor");
    let mut origin = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&writer, &writer_device, false),
        snapshot(&writer),
        NOW_MS,
    )
    .unwrap();
    origin
        .submit(&"offline".into(), &writer, CommitOptions::default(), NOW_MS)
        .unwrap();
    let peer = handshake(&reader, &reader_device, "reader", "tab");
    assert!(
        origin
            .peer_batch("other", peer.clone(), None, NOW_MS)
            .is_err()
    );
    let before = origin.checkpoint().unwrap();
    let batch = origin
        .peer_batch("reader", peer.clone(), None, NOW_MS)
        .unwrap()
        .unwrap();
    assert_eq!(batch.id, batch.frame.id().unwrap());
    assert!(
        origin
            .peer_batch("reader", peer, Some(&batch.id), NOW_MS)
            .unwrap()
            .is_none()
    );
    assert_eq!(origin.checkpoint().unwrap(), before);
}

#[test]
fn offline_delivery_survives_restart_and_a_durable_ack_covers_both_tab_routes() {
    let (writer, writer_device) = identity(1, 2);
    let (reader, reader_device) = member(&writer, 3, 4, "visitor");
    let snapshot = snapshot(&writer);
    let config = workspace_config(&writer, &writer_device, false);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot.clone(), NOW_MS).unwrap();
    origin
        .submit(&"offline".into(), &writer, CommitOptions::default(), NOW_MS)
        .unwrap();
    assert!(origin.dispatch(Event::Tick, NOW_MS).unwrap().is_empty());

    let mut origin = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &origin.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    for (endpoint, tab) in [("reader-1", "tab-1"), ("reader-2", "tab-2")] {
        origin
            .dispatch(
                Event::PeerRoute {
                    endpoint: endpoint.into(),
                    handshake: handshake(&reader, &reader_device, endpoint, tab),
                },
                NOW_MS,
            )
            .unwrap();
    }
    let effects = origin.dispatch(Event::Tick, NOW_MS).unwrap();
    let [
        Effect::SendPeer {
            device,
            endpoint,
            id,
            frame,
        },
    ] = effects.as_slice()
    else {
        panic!("{effects:?}");
    };
    let mut sink = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&reader, &reader_device, false),
        snapshot,
        NOW_MS,
    )
    .unwrap();
    let incoming = Event::PeerFrame {
        endpoint: "writer".into(),
        handshake: handshake(&writer, &writer_device, "writer", "tab"),
        id: id.clone(),
        frame: frame.clone(),
    };
    assert_eq!(
        sink.dispatch(incoming.clone(), NOW_MS).unwrap(),
        [
            Effect::Invalidate {
                workspace: WORKSPACE.into()
            },
            Effect::AckPeer { id: id.clone() },
        ]
    );
    assert_eq!(
        sink.dispatch(incoming, NOW_MS).unwrap(),
        [Effect::AckPeer { id: id.clone() }]
    );
    origin
        .dispatch(
            Event::PeerAck {
                endpoint: endpoint.clone(),
                device: device.clone(),
                id: id.clone(),
            },
            NOW_MS,
        )
        .unwrap();
    assert!(
        origin
            .dispatch(Event::Tick, NOW_MS + 30_000)
            .unwrap()
            .is_empty()
    );
    assert_eq!(sink.project_state().unwrap().as_deref(), Some("offline"));
}

#[test]
fn retry_preserves_the_prepared_upload_until_rusty_rejects_its_checkpoint() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, true);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    origin.state.mirror.cursor = 3;
    origin
        .submit(&"offline".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let mut document = AutoCommit::load(origin.admitted_document()).unwrap();
    let hashes: Vec<_> = document
        .get_heads()
        .into_iter()
        .map(|hash| hash.to_string())
        .collect();
    origin.state.mirror.cursor = 8;
    let mut origin = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &origin.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    let effects = origin.dispatch(Event::Tick, NOW_MS).unwrap();
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::Inventory { after: 8 },
            Effect::PutObject {
                observed_sequence: 3,
                change_hashes,
                ..
            }
        ] if change_hashes == &hashes
    ));
    let Effect::PutObject { id, object, .. } = &effects[1] else {
        panic!("Expected a pending workspace upload");
    };
    origin
        .dispatch(Event::MirrorWriteRejected { id: id.clone() }, NOW_MS)
        .unwrap();
    assert_eq!(
        origin.dispatch(Event::Tick, NOW_MS).unwrap(),
        [Effect::Inventory { after: 8 }]
    );
    origin
        .dispatch(
            Event::MirrorInventory {
                after: 8,
                entries: vec![],
            },
            NOW_MS,
        )
        .unwrap();
    assert!(
        matches!(origin.dispatch(Event::Tick, NOW_MS).unwrap().as_slice(),
        [Effect::PutObject { id: retry_id, object: retry_object, observed_sequence: 8, change_hashes, .. }]
            if retry_id == id && retry_object == object && change_hashes == &hashes)
    );
}

#[test]
fn empty_rusty_recovery_keeps_durable_cursor_before_a_missing_dependency() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, true);
    let initial = snapshot(&owner);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial.clone(), NOW_MS).unwrap();
    origin
        .submit(&"base".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let first = origin
        .state
        .mirror
        .outbox
        .values()
        .next()
        .unwrap()
        .object
        .clone();
    origin
        .submit(&"tail".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let second = origin
        .state
        .mirror
        .outbox
        .values()
        .find(|value| value.object != first)
        .unwrap()
        .object
        .clone();

    let mut recovered =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial, NOW_MS).unwrap();
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 1,
                object: second,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 0);
    assert_eq!(recovered.project_state().unwrap(), None);
    let mut recovered = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &recovered.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    assert_eq!(recovered.mirror_cursor(), 0);
    assert_eq!(
        recovered.dispatch(Event::Tick, NOW_MS).unwrap(),
        [Effect::Inventory { after: 1 }]
    );
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 2,
                object: first,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 2);
    assert_eq!(recovered.project_state().unwrap().as_deref(), Some("tail"));
}

#[test]
fn mid_sync_revocation_fences_writes_and_both_chunk_directions() {
    let (owner, owner_device) = identity(1, 2);
    let (editor, editor_device) = member(&owner, 3, 4, "editor");
    let config = workspace_config(&editor, &editor_device, true);
    let initial = snapshot(&owner);
    let mut engine =
        WorkspaceEngine::new(TextAuthority::<0>, config, initial.clone(), NOW_MS).unwrap();
    engine
        .submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let mut document = AutoCommit::load(engine.admitted_document()).unwrap();
    let head = document.get_heads()[0].to_string();
    let descriptor =
        BlobDescriptor::from_bytes(b"test", "sample".into(), "text/plain".into()).unwrap();
    engine
        .dispatch(
            Event::QueueBlob {
                descriptor: descriptor.clone(),
            },
            NOW_MS,
        )
        .unwrap();
    let effects = engine.dispatch(Event::Tick, NOW_MS).unwrap();
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::ReadLocalBlob { .. }))
    );

    let mut authority = initial;
    authority
        .device_revocations
        .push(WorkspaceDeviceRevocationEvidence {
            signer: owner.identity.clone(),
            record: signed(
                &owner.device_seed,
                json!({"kind":"workspace-device-revocation","version":1,"workspaceId":WORKSPACE,
            "personId":editor.identity.person_id,"deviceId":editor_device,
            "workspaceHeads":[head],"revokedAt":"2024-01-01T00:00:00.000Z"}),
                &owner_device,
                DEFAULT_SIGNATURE_DOMAIN,
            ),
        });
    engine
        .dispatch(
            Event::Authority {
                snapshot: authority,
            },
            NOW_MS,
        )
        .unwrap();
    assert!(
        engine
            .submit(&"denied".into(), &editor, CommitOptions::default(), NOW_MS)
            .is_err()
    );
    assert!(
        engine
            .dispatch(
                Event::BlobPlaintext {
                    descriptor: descriptor.clone(),
                    index: 0,
                    bytes: b"test".to_vec()
                },
                NOW_MS
            )
            .is_err()
    );
    assert!(
        engine
            .dispatch(
                Event::ReadBlobChunk {
                    descriptor,
                    index: 0
                },
                NOW_MS
            )
            .is_err()
    );
    assert!(
        engine
            .dispatch(Event::Tick, NOW_MS + 30_000)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn owner_attested_peer_archive_recovers_baseline_and_admits_tail_after_restart() {
    #[derive(Default)]
    struct Objects(BTreeMap<String, Vec<u8>>);
    impl HistoryArchiveWriter for Objects {
        fn write(
            &mut self,
            id: &str,
            bytes: &[u8],
            _: &HistoryArchiveObjectBinding,
        ) -> Result<(), String> {
            self.0.insert(id.into(), bytes.to_vec());
            Ok(())
        }
    }

    let (owner, device) = identity(1, 2);
    let mut config = workspace_config(&owner, &device, true);
    let scope = archive_scope(&owner);
    config.archive_authority = Some(scope.clone());
    let initial = snapshot(&owner);
    let mut engine =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial.clone(), NOW_MS).unwrap();
    engine
        .submit(&"first".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let before_archive = engine.checkpoint().unwrap();
    let old_snapshot = engine.state.replica.export().unwrap();
    engine
        .submit(&"original".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    let source = CausalAdmissionInput {
        snapshot: engine.state.replica.snapshot.clone(),
        records: engine.state.replica.export().unwrap().proofs,
        pending_change_bytes: vec![],
        now_ms: NOW_MS.into(),
    };
    let originals = HistoryOriginalEvidence {
        control_json: serde_json::to_vec(&history_control_value(&source.snapshot).unwrap())
            .unwrap(),
        authorization_json: source
            .records
            .iter()
            .map(|record| serde_json::to_vec(record).unwrap())
            .collect(),
    };
    let signer = HistoryPreparationSigner {
        person_id: owner.identity.person_id.clone(),
        device_id: device.clone(),
        certificates: owner.identity.certificates.clone(),
    };
    let prepared = prepare_workspace_history_with_policy(
        source,
        signer,
        None,
        TextAuthority::<0>.policy_id(),
        |_| Ok(()),
    )
    .unwrap();
    let capture = capture_workspace_history(prepared, 1, originals).unwrap();
    let rebase = capture
        .preparation()
        .rebase(1, "test-archive-transition")
        .unwrap();
    let mut objects = Objects::default();
    let proposal = capture
        .propose_peer_history_baseline(
            &rebase,
            HistoryBaselineParent::Initial,
            &scope,
            &mut objects,
        )
        .unwrap();
    let signed: serde_json::Value = signed(
        &owner.device_seed,
        json!(proposal.payload()),
        &device,
        HISTORY_BASELINE_DOMAIN,
    );
    let baseline = HistoryBaseline {
        signed: serde_json::to_vec(&signed).unwrap(),
        document: rebase.document().to_vec(),
        objects: objects.0,
    };
    let mut stale =
        WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &before_archive, NOW_MS)
            .unwrap();
    let line = Event::HistoryLineage {
        baselines: vec![baseline.clone()],
    };
    stale.dispatch(line.clone(), NOW_MS).unwrap();
    assert_eq!(stale.project_state().unwrap().as_deref(), Some("original"));
    assert!(stale.dispatch(line, NOW_MS).unwrap().is_empty());

    let mut divergent =
        WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &before_archive, NOW_MS)
            .unwrap();
    divergent
        .submit(
            &"offline branch".into(),
            &owner,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    assert!(
        divergent
            .dispatch(
                Event::HistoryLineage {
                    baselines: vec![baseline.clone()]
                },
                NOW_MS
            )
            .is_err()
    );
    assert_eq!(
        divergent.project_state().unwrap().as_deref(),
        Some("offline branch")
    );

    let mut recovered =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial, NOW_MS).unwrap();
    let mut incomplete = baseline.clone();
    incomplete.objects.clear();
    assert!(
        recovered
            .dispatch(
                Event::HistoryLineage {
                    baselines: vec![incomplete]
                },
                NOW_MS
            )
            .is_err()
    );
    assert_eq!(recovered.project_state().unwrap(), None);
    recovered
        .dispatch(
            Event::HistoryLineage {
                baselines: vec![baseline],
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        recovered.project_state().unwrap().as_deref(),
        Some("original")
    );
    let baseline = recovered.history_baseline_id().unwrap().to_owned();
    recovered
        .dispatch(
            Event::MirrorSnapshot {
                baseline,
                route: "portable archive route".into(),
            },
            NOW_MS,
        )
        .unwrap();
    let object = recovered
        .state
        .mirror
        .outbox
        .values()
        .find_map(|upload| {
            match recovered
                .scope()
                .unwrap()
                .open(upload.object.clone())
                .unwrap()
            {
                MirrorRecord::Snapshot {
                    archive_route: Some(_),
                    ..
                } => Some(upload.object.clone()),
                _ => None,
            }
        })
        .unwrap();
    recovered.state.mirror.archive_route = None;
    let delivery_before_reread = recovered.state.delivery.journal.clone();
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 1,
                object,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        recovered.state.delivery.journal, delivery_before_reread,
        "rereading a compacted snapshot must not advertise its genesis without the signed baseline"
    );
    let obsolete = recovered
        .scope()
        .unwrap()
        .seal(&MirrorRecord::Snapshot {
            frame: old_snapshot,
            baselines: vec![],
            archive_route: None,
        })
        .unwrap();
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 2,
                object: obsolete,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 2);
    assert_eq!(
        recovered.project_state().unwrap().as_deref(),
        Some("original")
    );
    let mut recovered = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &recovered.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    assert_eq!(
        recovered.state.mirror.archive_route.as_deref(),
        Some("portable archive route")
    );
    recovered
        .submit(
            &"verified tail".into(),
            &owner,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        recovered.project_state().unwrap().as_deref(),
        Some("verified tail")
    );
}

#[test]
fn pairing_only_provisions_selected_and_subsequently_created_workspaces() {
    let (owner, device) = identity(1, 2);
    let mut engine = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&owner, &device, false),
        snapshot(&owner),
        NOW_MS,
    )
    .unwrap();
    for (workspace, created_here) in [("old", true), ("selected", false)] {
        engine
            .dispatch(
                Event::WorkspaceDiscovered {
                    workspace: workspace.into(),
                    created_here,
                },
                NOW_MS,
            )
            .unwrap();
    }
    engine
        .dispatch(
            Event::KeeperPaired {
                keeper: "keeper-identity".into(),
                policy: KeeperPolicy {
                    selected: BTreeSet::from(["selected".into()]),
                    future: true,
                },
            },
            NOW_MS,
        )
        .unwrap();
    engine
        .dispatch(
            Event::WorkspaceDiscovered {
                workspace: "new".into(),
                created_here: true,
            },
            NOW_MS,
        )
        .unwrap();
    let provision: Vec<_> = engine
        .dispatch(Event::Tick, NOW_MS)
        .unwrap()
        .into_iter()
        .filter_map(|effect| match effect {
            Effect::ProvisionKeeper { workspace, .. } => Some(workspace),
            _ => None,
        })
        .collect();
    assert_eq!(provision, ["new", "selected"]);
}

#[test]
fn signed_departure_drains_the_final_snapshot_before_cleanup() {
    let (owner, _) = identity(1, 2);
    let (editor, device) = member(&owner, 3, 4, "editor");
    let config = workspace_config(&editor, &device, true);
    let initial = snapshot(&owner);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial.clone(), NOW_MS).unwrap();
    origin
        .submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
    origin
        .submit(
            &"final edit".into(),
            &editor,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    let mut doc = AutoCommit::load(origin.admitted_document()).unwrap();
    let record = signed(
        &editor.device_seed,
        json!({
            "kind":"workspace-departure","version":1,"workspaceId":WORKSPACE,"personId":editor.identity.person_id,
            "accessEpoch":1,"workspaceHeads":doc.get_heads().iter().map(ToString::to_string).collect::<Vec<_>>(),
            "leftAt":"2024-01-01T00:00:00.000Z",
        }),
        &device,
        DEFAULT_SIGNATURE_DOMAIN,
    );
    assert!(
        origin
            .dispatch(
                Event::BeginDeparture {
                    record,
                    signer: editor.identity.clone()
                },
                NOW_MS
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        origin
            .submit(
                &"late write".into(),
                &editor,
                CommitOptions::default(),
                NOW_MS
            )
            .is_err()
    );
    let mut origin = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config.clone(),
        &origin.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    let final_snapshot = origin
        .state
        .mirror
        .outbox
        .iter()
        .find(|(id, _)| id.starts_with("snapshot-"))
        .map(|(_, upload)| upload.object.clone())
        .unwrap();
    loop {
        let effects = origin.dispatch(Event::Tick, NOW_MS).unwrap();
        let [Effect::PutObject { id, .. }] = effects.as_slice() else {
            panic!("{effects:?}");
        };
        let effects = origin
            .dispatch(Event::MirrorStored { id: id.clone() }, NOW_MS)
            .unwrap();
        if matches!(effects.as_slice(), [Effect::Departed { .. }]) {
            break;
        }
    }
    assert!(matches!(
        origin.dispatch(Event::Tick, NOW_MS).unwrap().as_slice(),
        [Effect::Departed { .. }]
    ));
    let (owner, device) = identity(1, 2);
    let mut recovered = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&owner, &device, true),
        initial,
        NOW_MS,
    )
    .unwrap();
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 9,
                object: final_snapshot,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        recovered.project_state().unwrap().as_deref(),
        Some("final edit")
    );
    assert_eq!(recovered.state.replica.snapshot.departures.len(), 1);
}

#[test]
fn signed_history_import_preserves_offline_changes_and_refuses_incomplete_evidence() {
    let (writer, device) = identity(1, 2);
    let config = workspace_config(&writer, &device, false);
    let mut origin = WorkspaceEngine::new(
        TextAuthority::<0>,
        config.clone(),
        snapshot(&writer),
        NOW_MS,
    )
    .unwrap();
    origin
        .submit(
            &"retained".into(),
            &writer,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    let mut retained = snapshot(&writer);
    retained.document = origin.admitted_document().to_vec();
    let original = retained.document.clone();

    assert!(
        WorkspaceEngine::import_signed_history(
            TextAuthority::<0>,
            config.clone(),
            retained.clone(),
            vec![],
            NOW_MS,
        )
        .is_err()
    );
    let mut proofs = origin.state.replica.export().unwrap().proofs;
    let valid_proof = proofs[0].clone();
    let mut unrelated = valid_proof.clone();
    unrelated.signed.payload.hashes = vec!["a".repeat(64)];
    proofs.push(unrelated);
    let imported = WorkspaceEngine::import_signed_history(
        TextAuthority::<0>,
        config.clone(),
        retained,
        proofs,
        NOW_MS,
    )
    .unwrap();
    assert_eq!(
        imported.state.replica.export().unwrap().proofs,
        vec![valid_proof]
    );
    let mut original = automerge::AutoCommit::load(&original).unwrap();
    let mut saved = automerge::AutoCommit::load(imported.admitted_document()).unwrap();
    assert_eq!(saved.get_heads(), original.get_heads());
    let restarted = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &imported.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    assert_eq!(
        restarted.project_state().unwrap().as_deref(),
        Some("retained")
    );
}
