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
fn retry_keeps_the_inventory_cursor_bound_to_the_prepared_upload() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, true);
    let mut origin =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    origin.state.mirror.cursor = 3;
    origin
        .submit(&"offline".into(), &owner, CommitOptions::default(), NOW_MS)
        .unwrap();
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
                ..
            }
        ]
    ));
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
    let mut config = workspace_config(&owner, &device, false);
    let scope = archive_scope(&owner);
    config.archive_authority = Some(scope.clone());
    let initial = snapshot(&owner);
    let mut engine =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial.clone(), NOW_MS).unwrap();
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

    let mut recovered =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial, NOW_MS).unwrap();
    let mut incomplete = baseline.clone();
    incomplete.objects.clear();
    assert!(
        recovered
            .dispatch(
                Event::HistoryBaseline {
                    baseline: incomplete
                },
                NOW_MS
            )
            .is_err()
    );
    assert_eq!(recovered.project_state().unwrap(), None);
    recovered
        .dispatch(Event::HistoryBaseline { baseline }, NOW_MS)
        .unwrap();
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
