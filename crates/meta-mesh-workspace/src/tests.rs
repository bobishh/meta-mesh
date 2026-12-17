use std::collections::{BTreeMap, BTreeSet};

use automerge::transaction::CommitOptions;
use meta_mesh_core::{
    WorkspaceDeviceRevocationEvidence,
    blob::BlobDescriptor,
    history_baseline::HISTORY_BASELINE_DOMAIN,
    history_capture::{HistoryArchiveObjectBinding, HistoryArchiveWriter},
    history_preparation::HistoryPreparationSigner,
};
use serde_json::json;

use crate::{test_support::*, *};

#[test]
fn same_person_workspace_receipt_survives_retry_and_rejects_changed_device() {
    let (owner, device) = identity(1, 2);
    let (recipient, target) = identity(1, 3);
    let config = workspace_config(&owner, &device, false);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let mut certificates = owner.identity.certificates.clone();
    certificates.extend(recipient.identity.certificates.clone());
    let payload = json!({"kind":"same-person-workspace-attestation","version":1,"intentId":"invite",
        "personId":owner.identity.person_id,"recipientDeviceId":target,"workspaceId":WORKSPACE,
        "recipientPublicKey":recipient.identity.certificates[0].payload.device_public_key,
        "donorDeviceId":device,"authorityViewDigest":"view","role":"owner",
        "ownerPersonId":owner.identity.person_id,"ownerPublicKey":owner.identity.public_key,"accessEpoch":1});
    let approval: serde_json::Value = signed(&owner.device_seed, payload.clone(), &device, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN);
    let identity = meta_mesh_core::PublicIdentity { person_id: owner.identity.person_id.clone(), public_key: owner.identity.public_key.clone(), display_name: "".into() };
    engine.dispatch(Event::RecordSamePersonApproval { approval: approval.clone(), identity: identity.clone(), certificates: certificates.clone(), grant: None }, NOW_MS).unwrap();
    let committed = engine.checkpoint().unwrap();
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &committed, NOW_MS).unwrap();
    assert_eq!(restored.same_person_approvals(NOW_MS).unwrap(), vec![approval.clone()]);
    restored.dispatch(Event::RecordSamePersonApproval { approval, identity: identity.clone(), certificates: certificates.clone(), grant: None }, NOW_MS).unwrap();
    assert_eq!(restored.checkpoint().unwrap(), committed);
    let mut changed = payload;
    changed["recipientDeviceId"] = json!(device);
    let wrong = signed(&owner.device_seed, changed, &device, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN);
    assert!(restored.dispatch(Event::RecordSamePersonApproval { approval: wrong, identity: identity.clone(), certificates: certificates.clone(), grant: None }, NOW_MS).is_err());
    let mut forged = restored.same_person_approvals(NOW_MS).unwrap().remove(0);
    forged["payload"]["workspaceId"] = json!("foreign");
    assert!(restored.dispatch(Event::RecordSamePersonApproval { approval: forged, identity, certificates, grant: None }, NOW_MS).is_err());
    assert_eq!(restored.checkpoint().unwrap(), committed);
}

#[test]
fn same_person_receipt_preserves_member_role_and_rejects_escalation() {
    let (owner, _) = identity(1, 2);
    let (member, device) = member(&owner, 3, 4, "visitor");
    let (recipient, target) = identity(3, 5);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&member, &device, false), snapshot(&owner), NOW_MS).unwrap();
    let mut certificates = member.identity.certificates.clone();
    certificates.extend(recipient.identity.certificates.clone());
    let payload = json!({"kind":"same-person-workspace-attestation","version":1,"intentId":"member-invite",
        "personId":member.identity.person_id,"recipientDeviceId":target,"workspaceId":WORKSPACE,
        "recipientPublicKey":recipient.identity.certificates[0].payload.device_public_key,"donorDeviceId":device,
        "authorityViewDigest":"view","role":"visitor","ownerPersonId":owner.identity.person_id,
        "ownerPublicKey":owner.identity.public_key,"accessEpoch":1});
    let identity = meta_mesh_core::PublicIdentity { person_id: member.identity.person_id.clone(), public_key: member.identity.public_key.clone(), display_name: "".into() };
    let approval = signed(&member.device_seed, payload.clone(), &device, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN);
    engine.dispatch(Event::RecordSamePersonApproval { approval, identity: identity.clone(), certificates: certificates.clone(), grant: member.grant.clone() }, NOW_MS).unwrap();
    let committed = engine.checkpoint().unwrap();
    let mut elevated = payload;
    elevated["intentId"] = json!("elevated");
    elevated["role"] = json!("editor");
    let approval = signed(&member.device_seed, elevated, &device, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN);
    assert!(engine.dispatch(Event::RecordSamePersonApproval { approval, identity, certificates, grant: member.grant.clone() }, NOW_MS).is_err());
    assert_eq!(engine.checkpoint().unwrap(), committed);
}

#[test]
fn owner_adopts_only_authenticated_member_device_receipt_without_granting_rights() {
    let (owner, owner_device) = identity(1, 2);
    let (member, donor) = member(&owner, 3, 4, "editor");
    let (target_identity, target) = identity(3, 5);
    let config = workspace_config(&owner, &owner_device, false);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let peer = handshake(&member, &donor, "member", "tab");
    engine.dispatch(Event::RecordInvitation { invitation_id: "member-join".into(), endpoint: "member".into(), handshake: peer.clone() }, NOW_MS).unwrap();
    let mut certificates = member.identity.certificates.clone();
    certificates.extend(target_identity.identity.certificates.clone());
    let payload = json!({"kind":"same-person-workspace-attestation","version":1,"intentId":"member-device",
        "personId":member.identity.person_id,"recipientDeviceId":target,"workspaceId":WORKSPACE,
        "recipientPublicKey":target_identity.identity.certificates[0].payload.device_public_key,"donorDeviceId":donor,
        "authorityViewDigest":"view","role":"editor","ownerPersonId":owner.identity.person_id,
        "ownerPublicKey":owner.identity.public_key,"accessEpoch":1});
    let approval: Value = signed(&member.device_seed, payload, &donor, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN);
    let identity = meta_mesh_core::PublicIdentity { person_id: member.identity.person_id.clone(), public_key: member.identity.public_key.clone(), display_name: "".into() };
    let event = Event::AdoptSamePersonApproval { approval: approval.clone(), identity: identity.clone(), certificates: certificates.clone(),
        grant: member.grant.clone(), endpoint: "member".into(), handshake: peer.clone() };
    engine.dispatch(event.clone(), NOW_MS).unwrap();
    let committed = engine.checkpoint().unwrap();
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &committed, NOW_MS).unwrap();
    assert_eq!(restored.same_person_approvals(NOW_MS).unwrap(), vec![approval.clone()]);
    restored.dispatch(event, NOW_MS).unwrap();
    assert_eq!(restored.checkpoint().unwrap(), committed);
    assert_eq!(restored.invitation_members().unwrap().len(), 1);
    let (stranger, stranger_device) = crate::test_support::member(&owner, 7, 8, "editor");
    assert!(restored.dispatch(Event::AdoptSamePersonApproval { approval: approval.clone(), identity: identity.clone(), certificates: certificates.clone(),
        grant: stranger.grant.clone(), endpoint: "stranger".into(), handshake: handshake(&stranger, &stranger_device, "stranger", "tab") }, NOW_MS).is_err());
    let mut forged = approval;
    forged["payload"]["workspaceId"] = json!("foreign");
    assert!(restored.dispatch(Event::AdoptSamePersonApproval { approval: forged, identity, certificates,
        grant: member.grant.clone(), endpoint: "member".into(), handshake: peer }, NOW_MS).is_err());
    assert_eq!(restored.checkpoint().unwrap(), committed);
}

#[test]
fn peer_ack_coverage_excludes_changes_after_its_immutable_frame() {
    let (owner, device) = identity(1, 2);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &device, false), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"first".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let (first_id, first_frame) = engine.state.delivery.journal.iter().next().map(|(id, frame)| (id.clone(), frame.clone())).unwrap();
    let original = engine.peer_frame_hashes(&first_id, &first_frame).unwrap();
    engine.submit(&"second".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let (next_id, next_frame) = engine.state.delivery.journal.iter().find(|(id, _)| **id != first_id).unwrap();
    let later = engine.peer_frame_hashes(next_id, next_frame).unwrap();
    assert!(!original.is_empty());
    assert!(later.iter().all(|hash| !original.contains(hash)));
    assert_eq!(engine.peer_frame_hashes(&first_id, &first_frame).unwrap(), original);
    assert!(engine.peer_frame_hashes(&first_id, next_frame).is_err());
}

#[test]
fn automation_write_is_refused_when_sdk_history_pressure_reaches_limit() {
    let (owner, _) = identity(1, 2);
    let (automation, device) = member(&owner, 3, 4, "automation");
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&automation, &device, false), snapshot(&owner), NOW_MS).unwrap();
    for pressure in [
        meta_mesh_core::causal_admission::HistoryPressure { admitted_changes: 512, encoded_bytes: 0 },
        meta_mesh_core::causal_admission::HistoryPressure { admitted_changes: 0, encoded_bytes: 4 * 1024 * 1024 },
    ] {
        engine.state.replica.history_pressure = Some(pressure);
        let before = engine.checkpoint().unwrap();
        let error = engine.submit(&"blocked".into(), &automation, CommitOptions::default(), NOW_MS).unwrap_err();
        assert!(error.contains("Archive older workspace history"));
        assert_eq!(engine.checkpoint().unwrap(), before);
    }
}

#[cfg(feature = "wasm")]
#[test]
fn editor_metadata_matches_separate_reads_of_the_same_checkpoint() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, false);
    let config_json = serde_json::to_string(&config).unwrap();
    let mut engine =
        WorkspaceEngine::new(TextAuthority::<0>, config, snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"first".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let checkpoint = String::from_utf8(engine.checkpoint().unwrap()).unwrap();
    let read = |request| -> serde_json::Value {
        let response = crate::wasm::evaluate(
            TextAuthority::<0>, &config_json, "null", Some(&checkpoint), request, NOW_MS,
        ).unwrap();
        serde_json::from_str(&response).unwrap()
    };
    assert_eq!(read(r#"{"type":"inspectEditor"}"#)["archiveRequired"], false);
    let editor = read(r#"{"type":"inspectEditorEvidence"}"#);
    let combined = read(r#"{"type":"inspectEditorEvidence","includeMetadata":true}"#);
    for field in ["editorDocument", "editorHeads", "editorProofs"] {
        assert_eq!(combined[field], editor[field]);
    }
    for (field, request) in [
        ("authority", r#"{"type":"inspectAuthority"}"#),
        ("historyPressure", r#"{"type":"inspectHistoryPressure"}"#),
        ("departure", r#"{"type":"inspectDeparture"}"#),
    ] {
        assert!(editor.get(field).is_none());
        assert_eq!(combined.get(field), read(request).get(field));
    }
    assert!(combined.get("checkpoint").is_none());
    assert!(combined.get("state").is_none());
}

#[test]
fn history_pressure_tracks_admitted_changes_across_checkpoint_restore() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, false);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"first".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let first = engine.history_pressure().unwrap();
    assert_eq!(first.admitted_changes, 1);
    assert!(first.encoded_bytes > 0);
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &engine.checkpoint().unwrap(), NOW_MS).unwrap();
    assert_eq!(restored.history_pressure().unwrap(), first);
    restored.submit(&"second".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let second = restored.history_pressure().unwrap();
    assert_eq!(second.admitted_changes, 2);
    assert!(second.encoded_bytes > first.encoded_bytes);
}

#[test]
fn restored_projection_and_idle_transport_reuse_admitted_history() {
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
    let checkpoint = origin.checkpoint().unwrap();

    ADMISSION_CALLS.with(|calls| calls.set(0));
    let mut reopened =
        WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &checkpoint, NOW_MS).unwrap();
    assert_eq!(
        reopened.project_state().unwrap().as_deref(),
        Some("retained")
    );
    reopened.dispatch(Event::TickPeers, NOW_MS).unwrap();

    #[cfg(feature = "wasm")]
    {
        let frame = crate::wasm::evaluate(
            TextAuthority::<0>,
            &serde_json::to_string(&config).unwrap(),
            "null",
            Some(std::str::from_utf8(&checkpoint).unwrap()),
            r#"{"type":"inspect","metadataOnly":true}"#,
            NOW_MS,
        )
        .unwrap();
        let frame: Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(frame["transferAllowed"], true);
        assert!(frame.get("checkpoint").is_none());
        assert!(frame.get("state").is_none());
    }

    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
}

#[test]
fn a_joined_route_can_learn_payload_support_without_a_new_advertisement() {
    let (writer, device) = identity(1, 2);
    let (reader, reader_device) = member(&writer, 3, 4, "visitor");
    let mut origin = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&writer, &device, false),
        snapshot(&writer),
        NOW_MS,
    )
    .unwrap();
    let joined = handshake(&reader, &reader_device, "reader", "tab");
    let route = |handshake| Event::PeerRoute {
        endpoint: "reader".into(),
        handshake,
    };
    origin.dispatch(route(joined.clone()), NOW_MS).unwrap();
    assert!(
        origin
            .dispatch(Event::PeerPayloadChanged, NOW_MS)
            .unwrap()
            .is_empty()
    );

    let mut live = joined.clone();
    live["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("workspace-peer-payload-v1"));
    origin.dispatch(route(live), NOW_MS).unwrap();
    origin.dispatch(route(joined), NOW_MS).unwrap();
    let effects = origin.dispatch(Event::PeerPayloadChanged, NOW_MS).unwrap();
    assert!(
        matches!(effects.as_slice(), [Effect::SendPeerPayload { endpoint, .. }] if endpoint == "reader")
    );
}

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
    let archive = Archive::default();
    receiver
        .receive(&frame, &mut TextAuthority::<0>, || Ok(&archive), NOW_MS)
        .unwrap();
    frame.changes.reverse();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    let duplicate = receiver
        .receive(&frame, &mut TextAuthority::<0>, || Ok(&archive), NOW_MS)
        .unwrap();
    assert!(duplicate.plan.is_none());
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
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
        retain_departure_receipt: true,
    };
    assert_eq!(
        sink.dispatch(incoming.clone(), NOW_MS).unwrap(),
        [
            Effect::Invalidate {
                workspace: WORKSPACE.into()
            },
            Effect::AckPeer {
                id: id.clone(),
                authors: BTreeSet::from([(
                    writer.identity.person_id.clone(),
                    writer_device.clone()
                )]),
            },
        ]
    );
    assert_eq!(
        sink.dispatch(incoming, NOW_MS).unwrap(),
        [Effect::AckPeer {
            id: id.clone(),
            authors: BTreeSet::new()
        }]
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
    origin.state.mirror.cursor = 8;
    let mut saved: serde_json::Value =
        serde_json::from_slice(&origin.checkpoint().unwrap()).unwrap();
    let uploads = saved["mirror"]["outbox"].as_object_mut().unwrap();
    for upload in uploads.values_mut() {
        upload["changeHashes"] = serde_json::json!(["previously retained hash"]);
    }
    let mut origin = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &serde_json::to_vec(&saved).unwrap(),
        NOW_MS,
    )
    .unwrap();
    assert!(
        !String::from_utf8(origin.checkpoint().unwrap())
            .unwrap()
            .contains("\"changeHashes\"")
    );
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
        [Effect::PutObject { id: retry_id, object: retry_object, observed_sequence: 8 }]
            if retry_id == id && retry_object == object)
    );
}

#[test]
fn mirror_receipt_coverage_excludes_changes_authored_after_its_queued_object() {
    let (owner, device) = identity(1, 2);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &device, true), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"first".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let first = engine.state.mirror.outbox.keys().next().unwrap().clone();
    let original = engine.mirror_object_hashes(&first).unwrap();
    engine.submit(&"second".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let second = engine.state.mirror.outbox.keys().find(|id| **id != first).unwrap();
    let newer = engine.mirror_object_hashes(second).unwrap();
    assert!(!original.is_empty());
    assert!(newer.iter().all(|hash| !original.contains(hash)));
    assert_eq!(engine.mirror_object_hashes(&first).unwrap(), original);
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
                object: second.clone(),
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
    ADMISSION_CALLS.with(|calls| calls.set(0));
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 2,
                object: second,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 0);
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 3,
                object: first.clone(),
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 3);
    ADMISSION_CALLS.with(|calls| calls.set(0));
    recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 4,
                object: first,
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(recovered.mirror_cursor(), 4);
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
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
    #[cfg(feature = "wasm")]
    {
        let config = serde_json::to_string(&engine.config).unwrap();
        let checkpoint = engine.checkpoint().unwrap();
        let result: Value = serde_json::from_str(
            &crate::wasm::evaluate(
                TextAuthority::<0>,
                &config,
                "null",
                Some(std::str::from_utf8(&checkpoint).unwrap()),
                &json!({ "type": "verifyLocalBlobReference", "descriptor": descriptor })
                    .to_string(),
                NOW_MS,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            result["rejection"],
            "Workspace has no attachment reference inventory"
        );
    }
    engine
        .dispatch(
            Event::QueueBlobs {
                descriptors: vec![descriptor.clone()],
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
    assert!(!engine.transfer_allowed());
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
    struct NoEncryptedObjects;
    impl meta_mesh_core::history_capture::HistoryArchiveEncryptedReader for NoEncryptedObjects {
        fn ensure_current(&mut self) -> Result<(), String> { Ok(()) }
        fn download(&mut self, _: &str) -> Result<meta_mesh_core::history_archive_crypto::EncryptedHistoryArchiveObject, String> {
            Err("Unexpected archive download".into())
        }
    }
    let mut source = engine.state.replica.snapshot.clone();
    source.document.clear();
    let mut source_doc = AutoCommit::load(engine.admitted_document()).unwrap();
    let mut heads: Vec<_> = source_doc.get_heads().iter().map(ToString::to_string).collect();
    heads.sort();
    let rejected_request = HistoryArchiveRequest { snapshot: source, heads, signer: HistoryPreparationSigner {
        person_id: owner.identity.person_id.clone(), device_id: device.clone(), certificates: owner.identity.certificates.clone() },
        previous_baseline_id: None, transition_id: "covered-transition-00000001".into(), entity_map: None };
    let rejected_coverage: crate::archive::HistoryArchiveCoverageRequest = serde_json::from_value(json!({
        "scope": { "scopeId": "scope", "keyEpoch": 1, "key": vec![7; 32] },
        "locator": { "kind": "workspace-history-locator-root", "version": 1,
            "context": { "workspaceId": "wrong-workspace", "historyEpoch": 1, "indexId": "archive-locators" },
            "root": { "objectId": "A".repeat(43), "ciphertextId": "A".repeat(43), "height": 0, "count": 0, "first": null, "last": null } },
        "authority": { "servicePublicKey": "A".repeat(43), "scopeId": "scope", "policyRevision": 1 },
        "dataTransitionId": "covered-transition-00000001", "directoryTransitionId": "directory-transition-0000001",
        "dataReceipt": {}, "directoryReceipt": {} })).unwrap();
    assert!(engine.prepare_covered_history_archive(rejected_request, rejected_coverage, &mut NoEncryptedObjects, NOW_MS)
        .err().unwrap().contains("locator root differs"));
    let capture = |engine: &mut WorkspaceEngine<TextAuthority<0>>, transition: &str| {
        let mut document = AutoCommit::load(engine.admitted_document()).unwrap();
        let mut heads: Vec<_> = document
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        heads.sort_unstable();
        let mut snapshot = engine.state.replica.snapshot.clone();
        snapshot.document.clear();
        let request = HistoryArchiveRequest {
            snapshot,
            heads,
            signer: HistoryPreparationSigner {
                person_id: owner.identity.person_id.clone(),
                device_id: device.clone(),
                certificates: owner.identity.certificates.clone(),
            },
            previous_baseline_id: engine.history_baseline_id().map(str::to_owned),
            transition_id: transition.into(),
            entity_map: None,
        };
        let mut objects = Objects::default();
        let archive = engine
            .prepare_history_archive(request, &mut objects, NOW_MS)
            .unwrap();
        let signed: serde_json::Value = signed(
            &owner.device_seed,
            json!(archive.proposal),
            &device,
            HISTORY_BASELINE_DOMAIN,
        );
        HistoryBaseline {
            signed: serde_json::to_vec(&signed).unwrap(),
            document: archive.document,
            objects: objects.0,
        }
    };
    let baseline = capture(&mut engine, "test-archive-transition");
    // Rusty can echo the last queued delta after its parent has been compacted
    // and the cursor has already advanced past the parent's object.
    let mut echo = WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &engine.checkpoint().unwrap(), NOW_MS).unwrap();
    echo.dispatch(Event::HistoryLineage { baselines: vec![baseline.clone()] }, NOW_MS).unwrap();
    echo.submit(&"already mirrored".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    echo.submit(&"awaiting echo".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let next = capture(&mut echo, "queued-tail-transition");
    let delta = echo.state.mirror.outbox.values().find_map(|upload| {
        let MirrorRecord::Delta { frame } = echo.scope().unwrap().open(upload.object.clone()).unwrap() else { return None };
        let hash = Change::try_from(frame.changes.first()?.as_slice()).unwrap().hash().to_string();
        next.payload().unwrap().source_heads.contains(&hash).then(|| upload.object.clone())
    }).expect("queued archive head");
    echo.dispatch(Event::HistoryLineage { baselines: vec![next] }, NOW_MS).unwrap();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    echo.dispatch(Event::MirrorObject { sequence: 1, object: delta }, NOW_MS).unwrap();
    assert_eq!(echo.mirror_cursor(), 1, "an archived delta must not wait for a compacted parent");
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
    let mut stale =
        WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &before_archive, NOW_MS)
            .unwrap();
    let line = Event::HistoryLineage {
        baselines: vec![baseline.clone()],
    };
    stale.dispatch(line.clone(), NOW_MS).unwrap();
    assert_eq!(stale.project_state().unwrap().as_deref(), Some("original"));
    assert!(stale.verify_history_lineage(&[baseline.clone()]).is_ok());
    assert!(stale.list_archived_entity_changes(&baseline, "missing-item").is_err());
    let mut altered = baseline.clone();
    altered.document.push(0);
    assert!(stale.verify_history_lineage(&[altered]).is_err());

    assert!(stale.dispatch(line, NOW_MS).unwrap().is_empty());
    stale
        .submit(
            &"active tail".into(),
            &owner,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    let (restored, _) = WorkspaceEngine::recover_signed_history(
        TextAuthority::<0>,
        config.clone(),
        stale.state.replica.snapshot.clone(),
        stale.state.replica.retained_proofs().to_vec(),
        vec![baseline.clone()],
        NOW_MS,
    )
    .unwrap();
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    assert_eq!(restored.history_baseline_id(), stale.history_baseline_id());
    assert_eq!(
        restored.project_state().unwrap().as_deref(),
        Some("active tail")
    );
    stale
        .dispatch(
            Event::MirrorSnapshot { baseline: String::new(), route: String::new() },
            NOW_MS,
        )
        .unwrap();
    let mirror = stale.scope().unwrap();
    let snapshot = stale.state.mirror.outbox.values().find_map(|upload| {
        matches!(mirror.open(upload.object.clone()).unwrap(), MirrorRecord::Snapshot { .. })
            .then(|| upload.object.clone())
    }).unwrap();
    let mut mirrored =
        WorkspaceEngine::new(TextAuthority::<0>, config.clone(), initial.clone(), NOW_MS).unwrap();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    #[cfg(feature = "wasm")]
    {
        let config_json = serde_json::to_string(&config).unwrap();
        let checkpoint = mirrored.checkpoint().unwrap();
        let event = Event::MirrorObject {
            sequence: 1,
            object: snapshot,
        };
        let result: Value = serde_json::from_str(
            &crate::wasm::evaluate(
                TextAuthority::<0>,
                &config_json,
                "null",
                Some(std::str::from_utf8(&checkpoint).unwrap()),
                &json!({ "type": "dispatch", "event": event, "includeEditorDocument": true })
                    .to_string(),
                NOW_MS,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            result["historyBaselineId"],
            stale.history_baseline_id().unwrap()
        );
        assert!(result.get("historyLineage").is_none());
        let saved = result["checkpoint"].as_str().unwrap();
        let read: Value = serde_json::from_str(
            &crate::wasm::evaluate(
                TextAuthority::<0>,
                &config_json,
                "null",
                Some(saved),
                r#"{"type":"inspectHistoryLineage"}"#,
                NOW_MS,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(read["historyLineage"], json!([baseline]));
        assert!(read.get("checkpoint").is_none());
        let unavailable: Value = serde_json::from_str(&crate::wasm::evaluate(
            TextAuthority::<0>, &config_json, "null", Some(saved),
            &json!({"type":"listArchivedEntityChanges", "baseline":baseline, "entity":"missing-item"}).to_string(), NOW_MS,
        ).unwrap()).unwrap();
        assert!(unavailable["rejection"].as_str().is_some());
        assert!(unavailable.get("archivedChanges").is_none());
        assert!(unavailable.get("checkpoint").is_none());
        mirrored =
            WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), saved.as_bytes(), NOW_MS)
                .unwrap();
    }
    #[cfg(not(feature = "wasm"))]
    mirrored
        .dispatch(
            Event::MirrorObject {
                sequence: 1,
                object: snapshot,
            },
            NOW_MS,
        )
        .unwrap();
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    assert_eq!(mirrored.history_baseline_id(), stale.history_baseline_id());
    assert_eq!(
        mirrored.project_state().unwrap().as_deref(),
        Some("active tail")
    );

    let child = capture(&mut stale, "second-test-transition");
    let sibling = capture(&mut engine, "unrelated-test-transition");
    let rejected = WorkspaceEngine::recover_signed_history(
        TextAuthority::<0>,
        config.clone(),
        stale.state.replica.snapshot.clone(),
        stale.state.replica.retained_proofs().to_vec(),
        vec![sibling, child.clone()],
        NOW_MS,
    )
    .err()
    .expect("recovery must reject a valid baseline with a different signed parent");
    assert!(rejected.contains("does not extend the verified current state"));
    let suffix = Event::HistoryLineage {
        baselines: vec![child.clone()],
    };
    let prior = stale.checkpoint().unwrap();
    let mut reopened =
        WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &prior, NOW_MS).unwrap();
    reopened.dispatch(suffix.clone(), NOW_MS).unwrap();
    assert_eq!(
        reopened.history_baseline_id(),
        Some(child.payload().unwrap().baseline_id.as_str())
    );
    assert_eq!(
        reopened.project_state().unwrap().as_deref(),
        Some("active tail")
    );
    let admitted = reopened.checkpoint().unwrap();
    assert!(reopened.dispatch(suffix, NOW_MS).unwrap().is_empty());
    assert_eq!(reopened.checkpoint().unwrap(), admitted);
    mirrored
        .dispatch(
            Event::HistoryLineage {
                baselines: vec![baseline.clone(), child],
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(
        mirrored.history_baseline_id(),
        reopened.history_baseline_id()
    );

    // A cold reader with both compact generations can see pre-archive Rusty
    // objects when it enables a mirror after bootstrapping from a peer.
    let obsolete = mirrored
        .scope()
        .unwrap()
        .seal(&MirrorRecord::Snapshot {
            frame: old_snapshot.clone(),
            baselines: vec![],
            blob_coverage: vec![],
            archive_route: None,
        })
        .unwrap();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    mirrored
        .dispatch(
            Event::MirrorObject {
                sequence: 2,
                object: obsolete,
            },
            NOW_MS,
        )
        .unwrap();
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
    assert_eq!(mirrored.mirror_cursor(), 2);
    assert_eq!(
        mirrored.project_state().unwrap().as_deref(),
        Some("active tail")
    );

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
    recovered.transition(
        Event::HistoryLineage { baselines: vec![baseline] },
        NOW_MS,
        Some("portable archive route".into()),
    ).unwrap();
    assert_eq!(recovered.project_state().unwrap().as_deref(), Some("original"));
    assert_eq!(recovered.state.mirror.outbox.len(), 1, "Activation publishes one snapshot with its archive route");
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
    let mut missing_objects = recovered.state.clone();
    missing_objects.baselines[0].objects.clear();
    let mut reopened = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config.clone(),
        &serde_json::to_vec(&missing_objects).unwrap(),
        NOW_MS,
    )
    .unwrap();
    reopened
        .dispatch(
            Event::MirrorObject {
                sequence: 1,
                object: object.clone(),
            },
            NOW_MS,
        )
        .unwrap();
    assert_eq!(reopened.mirror_cursor(), 1);
    assert!(reopened.archive.get().is_none());
    let checkpoint = reopened.checkpoint().unwrap();
    assert!(
        reopened
            .submit(
                &"needs archive".into(),
                &owner,
                CommitOptions::default(),
                NOW_MS
            )
            .is_err()
    );
    assert_eq!(reopened.checkpoint().unwrap(), checkpoint);
    let delivery_before_reread = recovered.state.delivery.journal.clone();
    ADMISSION_CALLS.with(|calls| calls.set(0));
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
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
    let obsolete = recovered
        .scope()
        .unwrap()
        .seal(&MirrorRecord::Snapshot {
            frame: old_snapshot,
            baselines: vec![],
            blob_coverage: vec![],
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
                    signer: editor.identity.clone(),
                    blobs: vec![],
                },
                NOW_MS
            )
            .unwrap()
            .is_empty()
    );
    assert_eq!(origin.departure().unwrap().unwrap()["state"], "pending");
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
        if effects.iter().any(|effect| matches!(effect, Effect::Departed { .. })) {
            assert!(effects.iter().any(|effect| matches!(effect, Effect::AuthorityChanged { local_retired: true, .. })));
            break;
        }
    }
    assert!(origin.dispatch(Event::Tick, NOW_MS).unwrap().iter().any(|effect| matches!(effect, Effect::Departed { .. })));
    assert_eq!(origin.state.replica.snapshot.departures.len(), 1);
    let restored = WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &origin.checkpoint().unwrap(), NOW_MS).unwrap();
    assert_eq!(restored.state.replica.snapshot.departures.len(), 1);
    assert!(restored.state.left);
    assert_eq!(restored.departure().unwrap().unwrap()["state"], "completed");
    let (owner, device) = identity(1, 2);
    let mut recovered = WorkspaceEngine::new(
        TextAuthority::<0>,
        workspace_config(&owner, &device, true),
        initial,
        NOW_MS,
    )
    .unwrap();
    let received = recovered
        .dispatch(
            Event::MirrorObject {
                sequence: 9,
                object: final_snapshot,
            },
            NOW_MS,
        )
        .unwrap();
    assert!(received.iter().any(|effect| matches!(effect, Effect::AuthorityChanged { local_retired: false, .. })));
    assert_eq!(
        recovered.project_state().unwrap().as_deref(),
        Some("final edit")
    );
    assert_eq!(recovered.state.replica.snapshot.departures.len(), 1);
}

#[test]
fn signed_history_merge_admits_once_and_keeps_checkpoint_on_rejection() {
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
        .submit(&"initial".into(), &writer, CommitOptions::default(), NOW_MS)
        .unwrap();
    let mut receiver = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        &origin.checkpoint().unwrap(),
        NOW_MS,
    )
    .unwrap();
    origin
        .submit(
            &"incoming".into(),
            &writer,
            CommitOptions::default(),
            NOW_MS,
        )
        .unwrap();
    let bytes = origin.admitted_document().to_vec();
    let proofs = origin.state.replica.export().unwrap().proofs;

    let checkpoint = receiver.checkpoint().unwrap();
    assert!(
        receiver
            .merge_signed_history(bytes.clone(), vec![], NOW_MS)
            .is_err()
    );
    assert_eq!(receiver.checkpoint().unwrap(), checkpoint);

    ADMISSION_CALLS.with(|calls| calls.set(0));
    assert!(
        !receiver
            .merge_signed_history(bytes.clone(), proofs.clone(), NOW_MS)
            .unwrap()
            .is_empty()
    );
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    assert_eq!(
        receiver.project_state().unwrap().as_deref(),
        Some("incoming")
    );

    let checkpoint = receiver.checkpoint().unwrap();
    assert!(
        receiver
            .merge_signed_history(bytes, proofs, NOW_MS)
            .unwrap()
            .is_empty()
    );
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    assert_eq!(receiver.checkpoint().unwrap(), checkpoint);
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

#[test]
#[cfg(feature = "wasm")]
fn recovery_projects_signed_history_once_and_keeps_quarantined_source() {
    use automerge::{ROOT, transaction::Transactable};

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
    let mut raw = AutoCommit::load(origin.admitted_document()).unwrap();
    raw.put(ROOT, "title", "unsigned").unwrap();
    let rejected = raw.get_heads()[0].to_string();
    let mut source = snapshot(&writer);
    source.document = raw.save();
    let initial = json!({ "snapshot": source, "proofs": origin.state.replica.retained_proofs() });
    let config_json = serde_json::to_string(&config).unwrap();

    ADMISSION_CALLS.with(|calls| calls.set(0));
    let result: Value = serde_json::from_str(
        &crate::wasm::evaluate(
            TextAuthority::<0>,
            &config_json,
            &initial.to_string(),
            None,
            r#"{"type":"recoverEditor"}"#,
            NOW_MS,
        )
        .unwrap(),
    )
    .unwrap();
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
    let saved = WorkspaceEngine::restore(
        TextAuthority::<0>,
        config,
        result["checkpoint"].as_str().unwrap().as_bytes(),
        NOW_MS,
    )
    .unwrap();
    assert_eq!(saved.project_state().unwrap().as_deref(), Some("retained"));
    assert_eq!(saved.state.replica.snapshot.document, source.document);
    let decisions = saved.state.replica.review_decisions.as_ref().unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].hash, rejected);
    assert!(!saved.state.replica.is_fully_admitted().unwrap());
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 1));
}

#[test]
#[cfg(feature = "wasm")]
fn recovery_authority_plan_binds_owner_device_and_workspace() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, false);
    let engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    let checkpoint = engine.checkpoint().unwrap();
    let mut request = json!({"type":"planRecoveryAuthority", "workspaceId":WORKSPACE,
        "identity":{"personId":owner.identity.person_id,"publicKey":owner.identity.public_key,"displayName":""},
        "certificates":owner.identity.certificates,"credential":null});
    let evaluate = |request: &serde_json::Value| crate::wasm::evaluate(TextAuthority::<0>,
        &serde_json::to_string(&config).unwrap(), "null", Some(std::str::from_utf8(&checkpoint).unwrap()),
        &request.to_string(), NOW_MS);
    let result: serde_json::Value = serde_json::from_str(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(result["recoveryAuthority"]["kind"], "local-owner");
    request["workspaceId"] = json!("other");
    let denied: serde_json::Value = serde_json::from_str(&evaluate(&request).unwrap()).unwrap();
    assert!(denied["rejection"].is_string());
    request["workspaceId"] = json!(WORKSPACE);
    request["certificates"] = json!([]);
    assert!(evaluate(&request).is_err());
}

#[test]
#[cfg(feature = "wasm")]
fn recovery_authority_plan_verifies_member_grant() {
    let (owner, _) = identity(1, 2);
    let (member, device) = member(&owner, 3, 4, "editor");
    let config = workspace_config(&member, &device, false);
    let engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    let checkpoint = engine.checkpoint().unwrap();
    let mut request = json!({"type":"planRecoveryAuthority", "workspaceId":WORKSPACE,
        "identity":{"personId":member.identity.person_id,"publicKey":member.identity.public_key,"displayName":""},
        "certificates":member.identity.certificates,"credential":{"workspaceId":WORKSPACE,
            "ownerPersonId":owner.identity.person_id,"ownerPublicKey":owner.identity.public_key,"localGrant":member.grant}});
    let evaluate = |request: &serde_json::Value| crate::wasm::evaluate(TextAuthority::<0>,
        &serde_json::to_string(&config).unwrap(), "null", Some(std::str::from_utf8(&checkpoint).unwrap()),
        &request.to_string(), NOW_MS);
    let result: serde_json::Value = serde_json::from_str(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(result["recoveryAuthority"]["kind"], "member");
    request["credential"]["localGrant"]["payload"]["role"] = json!("owner");
    assert!(evaluate(&request).is_err());
}

#[test]
fn invitation_receipt_survives_restart_and_rejects_a_changed_recipient() {
    let (owner, owner_device) = identity(1, 2);
    let (guest, guest_device) = member(&owner, 3, 4, "editor");
    let (other, other_device) = member(&owner, 5, 6, "visitor");
    let config = workspace_config(&owner, &owner_device, false);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let head = AutoCommit::load(engine.admitted_document()).unwrap().get_heads()[0].to_string();
    let request = Event::RecordInvitation { invitation_id: "invite".into(), endpoint: "guest".into(),
        handshake: handshake(&guest, &guest_device, "guest", "tab") };
    engine.dispatch(request.clone(), NOW_MS).unwrap();
    engine.dispatch(Event::PeerRoute { endpoint: "guest".into(),
        handshake: handshake(&guest, &guest_device, "guest", "tab") }, NOW_MS).unwrap();
    let committed = engine.checkpoint().unwrap();
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &committed, NOW_MS).unwrap();
    assert_eq!(restored.invitation_grant("invite", &guest.identity.person_id, &guest_device, "editor").unwrap(),
        Some(serde_json::to_value(guest.grant.as_ref().unwrap()).unwrap()));
    assert!(restored.invitation_grant("invite", &guest.identity.person_id, &guest_device, "visitor").is_err());
    #[cfg(feature = "wasm")]
    {
        let frame: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&committed).unwrap()),
            &json!({"type":"inspectInvitation", "invitationId":"invite", "person":guest.identity.person_id,
                "device":guest_device, "role":"editor"}).to_string(), NOW_MS).unwrap()).unwrap();
        assert_eq!(frame["invitationGrant"], serde_json::to_value(guest.grant.as_ref().unwrap()).unwrap());
    }
    restored.dispatch(request.clone(), NOW_MS).unwrap();
    assert_eq!(restored.checkpoint().unwrap(), committed);
    assert!(restored.dispatch(Event::RecordInvitation { invitation_id: "different-intent".into(), endpoint: "guest".into(),
        handshake: handshake(&guest, &guest_device, "guest", "tab") }, NOW_MS).is_err());
    assert_eq!(restored.next_invitation_epoch().unwrap(), 2);
    assert_eq!(restored.invitation_members().unwrap().len(), 1);
    #[cfg(feature = "wasm")]
    {
        let frame: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&committed).unwrap()),
            r#"{"type":"inspectInvitationEpoch"}"#, NOW_MS).unwrap()).unwrap();
        assert_eq!(frame["invitationEpoch"], 2);
        assert!(frame.get("checkpoint").is_none());
        let members: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&committed).unwrap()),
            r#"{"type":"inspectInvitationMembers"}"#, NOW_MS).unwrap()).unwrap();
        assert_eq!(members["invitationMembers"][0]["person"], guest.identity.person_id);
        assert!(members.get("checkpoint").is_none());
        let routes: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&committed).unwrap()),
            r#"{"type":"inspectPeerRoutes"}"#, NOW_MS).unwrap()).unwrap();
        assert_eq!(routes["peerRoutes"], json!([handshake(&guest, &guest_device, "guest", "tab")["peer"]]));
        assert!(routes.get("checkpoint").is_none() && routes.get("editorDocument").is_none());
    }
    let mut promoted = guest.clone();
    promoted.grant = Some(signed(&owner.device_seed, json!({ "kind": "workspace-grant", "version": 1,
        "grantId": "grant-new", "workspaceId": WORKSPACE, "personId": guest.identity.person_id,
        "role": "visitor", "accessEpoch": 2 }), &owner_device, DEFAULT_SIGNATURE_DOMAIN));
    restored.dispatch(Event::RecordInvitation { invitation_id: "new-intent".into(), endpoint: "guest".into(),
        handshake: handshake(&promoted, &guest_device, "guest", "tab") }, NOW_MS).unwrap();
    assert!(restored.dispatch(Event::RecordInvitation { invitation_id: "invite".into(), endpoint: "other".into(),
        handshake: handshake(&other, &other_device, "other", "tab") }, NOW_MS).is_err());
    let revocation: meta_mesh_core::WorkspaceRevocation = signed(&owner.device_seed, json!({ "kind": "workspace-revocation", "version": 1,
        "workspaceId": WORKSPACE, "ownerPersonId": owner.identity.person_id, "personId": guest.identity.person_id,
        "epoch": 2, "workspaceHeads": [head], "revokedAt": "2024-01-01T00:00:00.000Z" }),
        &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    let mut next = snapshot(&owner);
    next.revocations.push(revocation);
    restored.dispatch(Event::Authority { snapshot: next }, NOW_MS).unwrap();
    #[cfg(feature = "wasm")]
    {
        let routes: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&restored.checkpoint().unwrap()).unwrap()),
            r#"{"type":"inspectPeerRoutes"}"#, NOW_MS).unwrap()).unwrap();
        assert_eq!(routes["peerRoutes"], json!([]));
    }
    assert!(restored.invitation_members().unwrap().is_empty());
    assert!(restored.invitation_grant("invite", &guest.identity.person_id, &guest_device, "editor").is_err());
    assert!(restored.dispatch(request, NOW_MS).is_err());
    #[cfg(feature = "wasm")]
    {
        let current = restored.checkpoint().unwrap();
        let frame: serde_json::Value = serde_json::from_str(&crate::wasm::evaluate(TextAuthority::<0>,
            &serde_json::to_string(&restored.config).unwrap(), "null", Some(std::str::from_utf8(&current).unwrap()),
            r#"{"type":"inspectAuthority"}"#, NOW_MS).unwrap()).unwrap();
        assert_eq!(frame["authority"]["currentOwner"]["personId"], owner.identity.person_id);
        assert_eq!(frame["authority"]["currentEpoch"], 1);
        assert_eq!(frame["authority"]["revocations"].as_array().unwrap().len(), 1);
        assert!(frame.get("checkpoint").is_none());
    }
}

#[test]
fn revoked_member_adopts_only_signed_current_authority_and_stays_fenced_after_restore() {
    let (owner, owner_device) = identity(1, 2);
    let (guest, guest_device) = member(&owner, 3, 4, "editor");
    let mut config = workspace_config(&owner, &owner_device, false);
    config.local_person = guest.identity.person_id.clone();
    config.local_device = guest_device;
    config.local_access_epoch = 1;
    let owner_config = workspace_config(&owner, &owner_device, false);
    let mut source = WorkspaceEngine::new(TextAuthority::<0>, owner_config, snapshot(&owner), NOW_MS).unwrap();
    source.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let head = AutoCommit::load(source.admitted_document()).unwrap().get_heads()[0].to_string();
    let mut engine = WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &source.checkpoint().unwrap(), NOW_MS).unwrap();
    let revocation: meta_mesh_core::WorkspaceRevocation = signed(&owner.device_seed, json!({ "kind": "workspace-revocation", "version": 1,
        "workspaceId": WORKSPACE, "ownerPersonId": owner.identity.person_id, "personId": guest.identity.person_id,
        "epoch": 2, "workspaceHeads": [head], "revokedAt": "2024-01-01T00:00:00.000Z" }),
        &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    let mut next = snapshot(&owner);
    next.revocations.push(revocation.clone());
    let generation = source.state.delivery.payload_generation();
    source.dispatch(Event::Authority { snapshot: next.clone() }, NOW_MS).unwrap();
    assert_eq!(source.state.delivery.payload_generation(), generation + 1);
    let mut forged = next.clone();
    forged.revocations[0].signature = "forged".into();
    assert!(engine.dispatch(Event::Authority { snapshot: forged }, NOW_MS).is_err());
    engine.dispatch(Event::Authority { snapshot: next }, NOW_MS).unwrap();
    assert!(engine.fenced());
    let checkpoint = engine.checkpoint().unwrap();
    let restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &checkpoint, NOW_MS).unwrap();
    assert!(restored.fenced());
    assert!(!restored.transfer_allowed());
    let credential = json!({ "workspaceId": WORKSPACE, "ownerPersonId": owner.identity.person_id,
        "ownerPublicKey": owner.identity.public_key, "localGrant": guest.grant });
    let identity = meta_mesh_core::PublicIdentity { person_id: guest.identity.person_id.clone(), public_key: guest.identity.public_key.clone(), display_name: String::new() };
    assert!(restored.verified_retired_authority(&identity, &guest.identity.certificates, &credential, NOW_MS).is_ok());
    let mut forged_credential = credential.clone();
    forged_credential["localGrant"]["signature"] = json!("forged");
    assert!(restored.verified_retired_authority(&identity, &guest.identity.certificates, &forged_credential, NOW_MS).is_err());
}

#[test]
fn succession_policy_and_vote_are_verified_and_survive_checkpoint_retry() {
    let (owner, owner_device) = identity(1, 2);
    let (editor, editor_device) = member(&owner, 3, 4, "editor");
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"succession basis".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    engine.dispatch(Event::RecordInvitation { invitation_id: "editor".into(), endpoint: "editor".into(),
        handshake: handshake(&editor, &editor_device, "editor", "tab") }, NOW_MS).unwrap();
    let policy: meta_mesh_core::WorkspaceSuccessionPolicy = signed(&owner.device_seed, json!({
        "kind":"workspace-succession-policy", "version":1, "workspaceId":WORKSPACE,
        "ownerPersonId":owner.identity.person_id, "successorPersonId":editor.identity.person_id,
        "eligibleEditorPersonIds":[editor.identity.person_id], "epoch":1, "updatedAt":"2024-01-01T00:00:00.000Z"
    }), &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    let mut forged = policy.clone();
    forged.signature = "forged".into();
    assert!(engine.dispatch(Event::RecordSuccessionPolicy { policy: forged }, NOW_MS).is_err());
    engine.dispatch(Event::RecordSuccessionPolicy { policy: policy.clone() }, NOW_MS).unwrap();
    let checkpoint = engine.checkpoint().unwrap();
    engine.dispatch(Event::RecordSuccessionPolicy { policy: policy.clone() }, NOW_MS).unwrap();
    assert_eq!(engine.checkpoint().unwrap(), checkpoint);
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), &checkpoint, NOW_MS).unwrap();
    assert_eq!(restored.succession_policy(), Some(&policy));
    let ballot: meta_mesh_core::SignedEnvelope<Value> = signed(&editor.device_seed, json!({
        "kind":"workspace-succession-vote", "version":1, "workspaceId":WORKSPACE,
        "ownerPersonId":owner.identity.person_id, "voterPersonId":editor.identity.person_id,
        "candidatePersonId":editor.identity.person_id, "policySignature":policy.signature,
        "votedAt":"2024-01-01T00:00:00.000Z"
    }), &editor_device, DEFAULT_SIGNATURE_DOMAIN);
    let vote: meta_mesh_core::WorkspaceSuccessionVote = serde_json::from_value(json!({ "signed":ballot,
        "voterPublicKey":editor.identity.public_key, "voterCertificates":editor.identity.certificates,
        "voterGrant":editor.grant })).unwrap();
    let mut forged_vote = vote.clone();
    forged_vote.signed.signature = "forged".into();
    assert!(restored.dispatch(Event::RecordSuccessionVote { vote: forged_vote }, NOW_MS).is_err());
    restored.dispatch(Event::RecordSuccessionVote { vote: vote.clone() }, NOW_MS).unwrap();
    let voted = restored.checkpoint().unwrap();
    restored.dispatch(Event::RecordSuccessionVote { vote: vote.clone() }, NOW_MS).unwrap();
    assert_eq!(restored.checkpoint().unwrap(), voted);
    assert_eq!(restored.succession_votes(), &[vote]);
    let heads: Vec<_> = AutoCommit::load(restored.admitted_document()).unwrap().get_heads().iter().map(ToString::to_string).collect();
    let former_grant: meta_mesh_core::WorkspaceGrant = signed(&[3; 32], json!({
        "kind":"workspace-grant", "version":1, "grantId":"former", "workspaceId":WORKSPACE,
        "personId":owner.identity.person_id, "role":"editor", "accessEpoch":1
    }), &editor.identity.person_id, DEFAULT_SIGNATURE_DOMAIN);
    let claim: meta_mesh_core::WorkspaceSuccessionClaim = signed(&editor.device_seed, json!({
        "kind":"workspace-succession-claim", "version":1, "workspaceId":WORKSPACE,
        "fromOwnerPersonId":owner.identity.person_id, "toOwnerPersonId":editor.identity.person_id,
        "toOwnerPublicKey":editor.identity.public_key, "toOwnerCertificates":editor.identity.certificates,
        "candidateGrant":editor.grant, "formerOwnerGrant":former_grant, "policy":policy,
        "votes":restored.succession_votes(), "workspaceHeads":heads, "epoch":2, "claimedAt":"2024-01-01T00:00:00.000Z"
    }), &editor_device, DEFAULT_SIGNATURE_DOMAIN);
    let mut editor_config = workspace_config(&owner, &owner_device, false);
    editor_config.local_person = editor.identity.person_id.clone(); editor_config.local_device = editor_device.clone();
    assert!(restored.verify_succession_source("owner", handshake(&owner, &owner_device, "owner", "tab"), &claim, &None, NOW_MS).is_err());
    assert!(restored.verify_succession_source("editor", handshake(&editor, &editor_device, "editor", "tab"), &claim, &None, NOW_MS).is_ok());
    let mut claimant = WorkspaceEngine::restore(TextAuthority::<0>, editor_config, &voted, NOW_MS).unwrap();
    claimant.dispatch(Event::PeerRoute { endpoint: "owner".into(), handshake: handshake(&owner, &owner_device, "owner", "tab") }, NOW_MS).unwrap();
    let mut forged_claim = claim.clone(); forged_claim.signature = "forged".into();
    let prior_handshake = handshake(&editor, &editor_device, "editor", "tab");
    assert!(claimant.dispatch(Event::RecordSuccessionClaim { claim: forged_claim, scope_authority_snapshot: None, pre_transition_handshake: prior_handshake.clone() }, NOW_MS).is_err());
    claimant.dispatch(Event::RecordSuccessionClaim { claim: claim.clone(), scope_authority_snapshot: None, pre_transition_handshake: prior_handshake.clone() }, NOW_MS).unwrap();
    let pending = claimant.checkpoint().unwrap();
    claimant.dispatch(Event::RecordSuccessionClaim { claim: claim.clone(), scope_authority_snapshot: None, pre_transition_handshake: prior_handshake.clone() }, NOW_MS).unwrap();
    assert_eq!(claimant.checkpoint().unwrap(), pending);
    let mut next = snapshot(&owner);
    next.expected_current_owner = editor.identity.clone();
    next.succession_claims.push(claim.clone());
    claimant.dispatch(Event::Authority { snapshot: next }, NOW_MS).unwrap();
    assert!(claimant.state.ownership_proposal.as_ref().is_some_and(|proposal| proposal.committed && proposal.pre_transition_handshake.as_ref() == Some(&prior_handshake)));
    assert!(claimant.ensure_writable().is_ok());
    assert_eq!(claimant.succession_delivery_candidates(), vec!["owner"]);
    assert_eq!(claimant.state.replica.snapshot.expected_current_owner.person_id, editor.identity.person_id);
    assert!(claimant.verify_succession_source("editor", handshake(&editor, &editor_device, "editor", "tab"), &claim, &None, NOW_MS).is_ok());
    let restored = claimant.checkpoint().unwrap();
    claimant.dispatch(Event::RecordSuccessionClaim { claim: claim.clone(), scope_authority_snapshot: None, pre_transition_handshake: prior_handshake }, NOW_MS).unwrap();
    assert_eq!(claimant.checkpoint().unwrap(), restored);
    assert!(claimant.dispatch(Event::SuccessionDelivered { signature: claim.signature.clone(), endpoint: "editor".into(),
        handshake: handshake(&editor, &editor_device, "editor", "tab") }, NOW_MS).is_err());
    let mut former = owner.clone(); former.grant = Some(claim.payload.former_owner_grant.clone());
    claimant.dispatch(Event::SuccessionDelivered { signature: claim.signature.clone(), endpoint: "owner".into(),
        handshake: handshake(&former, &owner_device, "owner", "tab") }, NOW_MS).unwrap();
    assert!(claimant.state.ownership_proposal.is_none());
    assert!(claimant.succession_delivery_candidates().is_empty());
}

#[test]
fn succession_quorum_requires_majority_and_retains_admitted_votes() {
    let (owner, owner_device) = identity(1, 2);
    let (first, first_device) = member(&owner, 3, 4, "editor");
    let (second, second_device) = member(&owner, 5, 6, "editor");
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"quorum basis".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let mut eligible = vec![first.identity.person_id.clone(), second.identity.person_id.clone()]; eligible.sort();
    let policy: meta_mesh_core::WorkspaceSuccessionPolicy = signed(&owner.device_seed, json!({
        "kind":"workspace-succession-policy", "version":1, "workspaceId":WORKSPACE, "ownerPersonId":owner.identity.person_id,
        "successorPersonId":null, "eligibleEditorPersonIds":eligible, "epoch":1, "updatedAt":"2024-01-01T00:00:00.000Z"
    }), &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    engine.dispatch(Event::RecordSuccessionPolicy { policy: policy.clone() }, NOW_MS).unwrap();
    let ballot = |voter: &Participant, device: &str| -> meta_mesh_core::WorkspaceSuccessionVote {
        let signed: meta_mesh_core::SignedEnvelope<Value> = signed(&voter.device_seed, json!({
            "kind":"workspace-succession-vote", "version":1, "workspaceId":WORKSPACE,
            "ownerPersonId":owner.identity.person_id, "voterPersonId":voter.identity.person_id,
            "candidatePersonId":first.identity.person_id, "policySignature":policy.signature, "votedAt":"2024-01-01T00:00:00.000Z"
        }), device, DEFAULT_SIGNATURE_DOMAIN);
        serde_json::from_value(json!({ "signed":signed, "voterPublicKey":voter.identity.public_key,
            "voterCertificates":voter.identity.certificates, "voterGrant":voter.grant })).unwrap()
    };
    let votes = vec![ballot(&first, &first_device), ballot(&second, &second_device)];
    let heads: Vec<_> = AutoCommit::load(engine.admitted_document()).unwrap().get_heads().iter().map(ToString::to_string).collect();
    let former_grant: meta_mesh_core::WorkspaceGrant = signed(&[3; 32], json!({ "kind":"workspace-grant", "version":1,
        "grantId":"former", "workspaceId":WORKSPACE, "personId":owner.identity.person_id, "role":"editor", "accessEpoch":1
    }), &first.identity.person_id, DEFAULT_SIGNATURE_DOMAIN);
    let claim = |votes: Vec<meta_mesh_core::WorkspaceSuccessionVote>| -> meta_mesh_core::WorkspaceSuccessionClaim {
        signed(&first.device_seed, json!({ "kind":"workspace-succession-claim", "version":1, "workspaceId":WORKSPACE,
            "fromOwnerPersonId":owner.identity.person_id, "toOwnerPersonId":first.identity.person_id,
            "toOwnerPublicKey":first.identity.public_key, "toOwnerCertificates":first.identity.certificates,
            "candidateGrant":first.grant, "formerOwnerGrant":former_grant, "policy":policy,
            "votes":votes, "workspaceHeads":heads, "epoch":2, "claimedAt":"2024-01-01T00:00:00.000Z"
        }), &first_device, DEFAULT_SIGNATURE_DOMAIN)
    };
    let mut config = workspace_config(&owner, &owner_device, false);
    config.local_person = first.identity.person_id.clone(); config.local_device = first_device.clone();
    let mut claimant = WorkspaceEngine::restore(TextAuthority::<0>, config, &engine.checkpoint().unwrap(), NOW_MS).unwrap();
    claimant.dispatch(Event::RecordSuccessionVote { vote: votes[0].clone() }, NOW_MS).unwrap();
    let prior_handshake = handshake(&first, &first_device, "first", "tab");
    assert!(claimant.dispatch(Event::RecordSuccessionClaim { claim: claim(votes[..1].to_vec()), scope_authority_snapshot: None, pre_transition_handshake: prior_handshake.clone() }, NOW_MS).is_err());
    claimant.dispatch(Event::RecordSuccessionVote { vote: votes[1].clone() }, NOW_MS).unwrap();
    claimant.dispatch(Event::RecordSuccessionClaim { claim: claim(votes), scope_authority_snapshot: None, pre_transition_handshake: prior_handshake }, NOW_MS).unwrap();
    assert!(claimant.state.ownership_proposal.is_some());
}

#[test]
fn retired_grant_from_former_owner_requires_pretransfer_admitted_evidence() {
    let (owner, owner_device) = identity(1, 2);
    let (next_owner, next_device) = identity(5, 6);
    let (guest, guest_device) = member(&owner, 3, 4, "editor");
    let mut source = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), snapshot(&owner), NOW_MS).unwrap();
    source.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let mut config = workspace_config(&owner, &owner_device, false);
    config.local_person = guest.identity.person_id.clone(); config.local_device = guest_device; config.local_access_epoch = 1;
    let mut engine = WorkspaceEngine::restore(TextAuthority::<0>, config, &source.checkpoint().unwrap(), NOW_MS).unwrap();
    engine.submit(&"guest before transfer".into(), &guest, CommitOptions::default(), NOW_MS).unwrap();
    let old_route = handshake(&owner, &owner_device, "owner", "tab");
    engine.dispatch(Event::PeerRoute { endpoint: "owner".into(), handshake: old_route.clone() }, NOW_MS).unwrap();
    assert_eq!(engine.peer_endpoints(NOW_MS), vec!["owner"]);
    let mut owner_view = WorkspaceEngine::restore(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), &engine.checkpoint().unwrap(), NOW_MS).unwrap();
    assert_eq!(owner_view.admitted_member_grants(&guest.identity.person_id, NOW_MS).unwrap(), vec![guest.grant.clone().unwrap()]);
    let head = AutoCommit::load(engine.admitted_document()).unwrap().get_heads()[0].to_string();
    let grant = |person: &str, role: &str, id: &str| -> meta_mesh_core::WorkspaceGrant {
        signed(&[1; 32], json!({ "kind":"workspace-grant", "version":1, "grantId":id, "workspaceId":WORKSPACE,
            "personId":person, "role":role, "accessEpoch":2 }), &owner.identity.person_id, DEFAULT_SIGNATURE_DOMAIN)
    };
    let transfer: meta_mesh_core::WorkspaceOwnershipTransfer = signed(&owner.device_seed, json!({
        "kind":"workspace-ownership-transfer", "version":1, "workspaceId":WORKSPACE,
        "fromOwnerPersonId":owner.identity.person_id, "toOwnerPersonId":next_owner.identity.person_id,
        "toOwnerPublicKey":next_owner.identity.public_key, "toOwnerCertificates":next_owner.identity.certificates,
        "toOwnerGrant":grant(&next_owner.identity.person_id, "owner", "to-owner"),
        "formerOwnerGrant":grant(&owner.identity.person_id, "editor", "former-owner"),
        "workspaceHeads":[head], "epoch":2, "transferredAt":"2024-01-01T00:00:00.000Z" }), &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    owner_view.dispatch(Event::RecordOwnershipProposal { transfer: transfer.clone(), scope_authority_snapshot: None }, NOW_MS).unwrap();
    assert!(owner_view.submit(&"write during transfer".into(), &owner, CommitOptions::default(), NOW_MS).is_err());
    let checkpoint = owner_view.checkpoint().unwrap();
    let mut owner_view = WorkspaceEngine::restore(TextAuthority::<0>, workspace_config(&owner, &owner_device, false), &checkpoint, NOW_MS).unwrap();
    assert_eq!(owner_view.ownership_proposal(), Some(&transfer));
    owner_view.dispatch(Event::RecordOwnershipProposal { transfer: transfer.clone(), scope_authority_snapshot: None }, NOW_MS).unwrap();
    assert_eq!(owner_view.checkpoint().unwrap(), checkpoint);
    let mut conflicting = transfer.clone();
    conflicting.payload.epoch += 1;
    assert!(owner_view.dispatch(Event::RecordOwnershipProposal { transfer: conflicting, scope_authority_snapshot: None }, NOW_MS).is_err());
    let former_owner_grant = transfer.payload.former_owner_grant.clone();
    let mut changed = snapshot(&owner);
    changed.expected_current_owner = next_owner.identity.clone(); changed.ownership_transfers.push(transfer);
    engine.dispatch(Event::Authority { snapshot: changed.clone() }, NOW_MS).unwrap();
    engine.verified_member_grant(&owner.identity.person_id, &former_owner_grant, NOW_MS).unwrap();
    assert!(engine.dispatch(Event::PeerRoute { endpoint: "owner".into(), handshake: old_route }, NOW_MS).is_err());
    let mut former = owner.clone();
    former.grant = Some(former_owner_grant.clone());
    engine.dispatch(Event::PeerRoute { endpoint: "owner".into(), handshake: handshake(&former, &owner_device, "owner", "tab") }, NOW_MS).unwrap();
    assert_eq!(engine.peer_endpoints(NOW_MS), vec!["owner"]);
    let revocation: meta_mesh_core::WorkspaceRevocation = signed(&next_owner.device_seed, json!({ "kind":"workspace-revocation",
        "version":1, "workspaceId":WORKSPACE, "ownerPersonId":next_owner.identity.person_id,
        "personId":guest.identity.person_id, "epoch":3, "workspaceHeads":[head], "revokedAt":"2024-01-01T00:00:00.000Z" }), &next_device, DEFAULT_SIGNATURE_DOMAIN);
    changed.revocations.push(revocation);
    engine.dispatch(Event::Authority { snapshot: changed }, NOW_MS).unwrap();
    let identity = meta_mesh_core::PublicIdentity { person_id: guest.identity.person_id.clone(), public_key: guest.identity.public_key.clone(), display_name: String::new() };
    let mut credential = json!({ "workspaceId":WORKSPACE, "ownerPersonId":next_owner.identity.person_id,
        "ownerPublicKey":next_owner.identity.public_key, "localGrant":guest.grant });
    assert!(engine.verified_retired_authority(&identity, &guest.identity.certificates, &credential, NOW_MS).is_ok());
    credential["localGrant"] = json!(signed::<meta_mesh_core::WorkspaceGrant>(&[1; 32], json!({
        "kind":"workspace-grant", "version":1, "grantId":"unproven-after-transfer", "workspaceId":WORKSPACE,
        "personId":guest.identity.person_id, "role":"editor", "accessEpoch":1 }), &owner.identity.person_id, DEFAULT_SIGNATURE_DOMAIN));
    assert!(engine.verified_retired_authority(&identity, &guest.identity.certificates, &credential, NOW_MS).is_err());
}

#[test]
fn batched_signed_history_reaches_pressure_limit_and_fences_stale_archive() {
    use automerge::{transaction::Transactable, ActorId, ROOT};
    #[derive(Default)]
    struct Objects(BTreeMap<String, Vec<u8>>);
    impl HistoryArchiveWriter for Objects {
        fn write(&mut self, id: &str, bytes: &[u8], _: &HistoryArchiveObjectBinding) -> Result<(), String> {
            self.0.insert(id.into(), bytes.to_vec()); Ok(())
        }
    }
    let (owner, device) = identity(1, 2);
    let mut document = AutoCommit::new();
    document.set_actor(ActorId::from(device.as_bytes()));
    for index in 0..512 {
        document.put(ROOT, "title", format!("item-{index}")).unwrap();
        let metadata = json!({"kind":"workspace-change-metadata","version":1,
            "personId":owner.identity.person_id,"deviceId":device});
        document.commit_with(CommitOptions::default().with_message(metadata.to_string()));
    }
    let hashes: Vec<_> = document.get_changes(&[]).iter().map(|change| change.hash().to_string()).collect();
    assert_eq!(hashes.len(), 512);
    let proofs = hashes.chunks(256).map(|part| {
        let payload = json!({"kind":"workspace-changes","version":1,"workspaceId":WORKSPACE,
            "hashes":part,"personId":owner.identity.person_id,"deviceId":device});
        meta_mesh_core::IncomingWorkspaceChangeAuthorization {
            signed: signed(&owner.device_seed, payload, &device, DEFAULT_SIGNATURE_DOMAIN),
            public_key: owner.identity.public_key.clone(), certificates: owner.identity.certificates.clone(),
            grant: None, automation_operation: None,
        }
    }).collect();
    let mut source = snapshot(&owner);
    source.document = document.save();
    let mut config = workspace_config(&owner, &device, true);
    config.archive_authority = Some(archive_scope(&owner));
    let mut engine = WorkspaceEngine::import_signed_history(TextAuthority::<0>, config.clone(), source, proofs, NOW_MS).unwrap();
    let checkpoint = engine.checkpoint().unwrap();
    ADMISSION_CALLS.with(|calls| calls.set(0));
    for _ in 0..3 {
        let mut reopened = WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &checkpoint, NOW_MS).unwrap();
        assert_eq!(reopened.project_state().unwrap().as_deref(), Some("item-511"));
        reopened.dispatch(Event::TickMirror { send: false }, NOW_MS).unwrap();
    }
    ADMISSION_CALLS.with(|calls| assert_eq!(calls.get(), 0));
    let (editor, editor_device) = member(&owner, 3, 4, "editor");
    let mut editor_config = workspace_config(&editor, &editor_device, true);
    editor_config.archive_authority = config.archive_authority.clone();
    let mut fenced = WorkspaceEngine::restore(TextAuthority::<0>, editor_config, &checkpoint, NOW_MS).unwrap();
    let mut current = AutoCommit::load(fenced.admitted_document()).unwrap();
    let head = current.get_heads()[0].to_string();
    let mut authority = fenced.state.replica.snapshot.clone();
    authority.device_revocations.push(WorkspaceDeviceRevocationEvidence { signer: owner.identity.clone(), record: signed(
        &owner.device_seed, json!({"kind":"workspace-device-revocation","version":1,"workspaceId":WORKSPACE,
            "personId":editor.identity.person_id,"deviceId":editor_device,
            "workspaceHeads":[head],"revokedAt":"2024-01-01T00:00:00.000Z"}), &device, DEFAULT_SIGNATURE_DOMAIN) });
    fenced.dispatch(Event::Authority { snapshot: authority }, NOW_MS).unwrap();
    assert!(!fenced.transfer_allowed());
    assert!(fenced.dispatch(Event::TickMirror { send: true }, NOW_MS).unwrap().is_empty());
    assert!(fenced.submit(&"denied".into(), &editor, CommitOptions::default(), NOW_MS).is_err());
    let pressure = engine.history_pressure().unwrap();
    assert_eq!(pressure.admitted_changes, 512);
    let mut admitted = AutoCommit::load(engine.admitted_document()).unwrap();
    let heads: Vec<String> = admitted.get_heads().iter().map(ToString::to_string).collect();
    let mut archive_snapshot = engine.state.replica.snapshot.clone();
    archive_snapshot.document.clear();
    let request = || HistoryArchiveRequest { snapshot: archive_snapshot.clone(), heads: heads.clone(), signer: HistoryPreparationSigner {
        person_id: owner.identity.person_id.clone(), device_id: device.clone(), certificates: owner.identity.certificates.clone() },
        previous_baseline_id: None, transition_id: "pressure-transition-00001".into(), entity_map: None };
    let mut objects = Objects::default();
    let prepared = engine.prepare_history_archive(request(), &mut objects, NOW_MS).unwrap();
    assert!(!prepared.document.is_empty());
    assert!(!objects.0.is_empty());
    engine.submit(&"concurrent edit".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    assert!(engine.prepare_history_archive(request(), &mut Objects::default(), NOW_MS).is_err());
    assert_eq!(engine.project_state().unwrap().as_deref(), Some("concurrent edit"));
}

#[test]
fn signed_grant_update_is_durable_monotonic_and_rejects_foreign_or_stale_roles() {
    let (owner, owner_device) = identity(1, 2);
    let (visitor, visitor_device) = member(&owner, 3, 4, "visitor");
    let config = workspace_config(&owner, &owner_device, false);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    engine.dispatch(Event::RecordInvitation { invitation_id: "invite".into(), endpoint: "visitor".into(),
        handshake: handshake(&visitor, &visitor_device, "visitor", "tab") }, NOW_MS).unwrap();
    let old = serde_json::to_value(visitor.grant.as_ref().unwrap()).unwrap();
    let mut payload = old["payload"].clone();
    payload["role"] = json!("editor");
    payload["accessEpoch"] = json!(2);
    payload["grantId"] = json!("promoted-grant");
    let promoted: Value = signed(&owner.device_seed, payload.clone(), &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    let event = Event::RecordGrantUpdate { update_id: "promote-1".into(), previous: old.clone(), grant: promoted.clone() };
    engine.dispatch(event.clone(), NOW_MS).unwrap();
    let (generation, confirmed) = engine.grant_update_delivery("promote-1", &visitor_device, NOW_MS).unwrap();
    assert!(!confirmed);
    engine.dispatch(Event::PeerRoute { endpoint: "visitor".into(), handshake: handshake(&visitor, &visitor_device, "visitor", "tab") }, NOW_MS).unwrap();
    engine.dispatch(Event::PeerPayloadAck { endpoint: "visitor".into(), device: visitor_device.clone(), generation }, NOW_MS).unwrap();
    assert!(engine.grant_update_delivery("promote-1", &visitor_device, NOW_MS).unwrap().1);
    assert!(!engine.grant_update_delivery("promote-1", "other-device", NOW_MS).unwrap().1);
    let committed = engine.checkpoint().unwrap();
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &committed, NOW_MS).unwrap();
    assert_eq!(restored.grant_update("promote-1", NOW_MS).unwrap(), Some(promoted.clone()));
    let updates = restored.grant_updates_for_person(&visitor.identity.person_id, NOW_MS).unwrap();
    assert_eq!(updates, vec![json!({"updateId": "promote-1", "previous": old, "grant": promoted})]);
    assert_eq!(restored.admitted_member_grants(&visitor.identity.person_id, NOW_MS).unwrap().len(), 1);
    assert_eq!(restored.next_invitation_epoch().unwrap(), 3);
    restored.dispatch(event, NOW_MS).unwrap();
    assert_eq!(restored.checkpoint().unwrap(), committed);
    let mut foreign_payload = payload.clone();
    foreign_payload["personId"] = json!("another-person");
    foreign_payload["accessEpoch"] = json!(3);
    let foreign: Value = signed(&owner.device_seed, foreign_payload, &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    assert!(restored.dispatch(Event::RecordGrantUpdate { update_id: "foreign".into(), previous: old.clone(), grant: foreign }, NOW_MS).is_err());
    assert!(restored.dispatch(Event::RecordGrantUpdate { update_id: "stale".into(), previous: old, grant: promoted.clone() }, NOW_MS).is_err());
    assert_eq!(restored.checkpoint().unwrap(), committed);
    let mut renewal = payload;
    renewal["accessEpoch"] = json!(3);
    renewal["grantId"] = json!("renewed-grant");
    let renewal: Value = signed(&owner.device_seed, renewal, &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    restored.dispatch(Event::RecordGrantUpdate { update_id: "renew-2".into(), previous: promoted, grant: renewal }, NOW_MS).unwrap();
    let (new_generation, new_confirmed) = restored.grant_update_delivery("renew-2", &visitor_device, NOW_MS).unwrap();
    assert!(new_generation > generation);
    assert!(!new_confirmed);
    assert!(restored.grant_update_delivery("promote-1", &visitor_device, NOW_MS).unwrap().1);
}

#[test]
fn received_grant_update_checks_previous_and_commits_once() {
    let (owner, owner_device) = identity(51, 52);
    let (visitor, visitor_device) = member(&owner, 53, 54, "visitor");
    let previous = serde_json::to_value(visitor.grant.as_ref().unwrap()).unwrap();
    let mut config = workspace_config(&visitor, &visitor_device, false);
    config.local_grant = Some(grant_binding(&previous).unwrap());
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    let mut payload = previous["payload"].clone();
    payload["role"] = json!("editor");
    payload["accessEpoch"] = json!(2);
    payload["grantId"] = json!("updated-receiver-grant");
    let grant: Value = signed(&owner.device_seed, payload, &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    let event = Event::AdoptGrantUpdate { update_id: "update-1".into(), previous: previous.clone(), grant: grant.clone(),
        endpoint: "owner".into(), handshake: handshake(&owner, &owner_device, "owner", "tab") };
    let mut forged_previous = previous.clone();
    forged_previous["signature"] = json!("forged");
    assert!(engine.dispatch(Event::AdoptGrantUpdate { update_id: "forgery".into(), previous: forged_previous, grant: grant.clone(),
        endpoint: "owner".into(), handshake: handshake(&owner, &owner_device, "owner", "tab") }, NOW_MS).is_err());
    let mut wrong_role = grant["payload"].clone();
    wrong_role["role"] = json!("owner");
    let wrong_role: Value = signed(&owner.device_seed, wrong_role, &owner_device, DEFAULT_SIGNATURE_DOMAIN);
    assert!(engine.dispatch(Event::AdoptGrantUpdate { update_id: "wrong-role".into(), previous: previous.clone(), grant: wrong_role,
        endpoint: "owner".into(), handshake: handshake(&owner, &owner_device, "owner", "tab") }, NOW_MS).is_err());
    let effects = engine.dispatch(event.clone(), NOW_MS).unwrap();
    assert!(effects.iter().any(|effect| matches!(effect, Effect::GrantUpdated { .. })));
    let checkpoint = engine.checkpoint().unwrap();
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config, &checkpoint, NOW_MS).unwrap();
    assert!(restored.dispatch(event, NOW_MS).unwrap().iter().any(|effect| matches!(effect, Effect::GrantUpdated { .. })));
    assert_eq!(restored.checkpoint().unwrap(), checkpoint);
    let mut fake = previous.clone();
    fake["signature"] = json!("forged");
    assert!(restored.dispatch(Event::AdoptGrantUpdate { update_id: "other".into(), previous: fake, grant,
        endpoint: "owner".into(), handshake: handshake(&owner, &owner_device, "owner", "tab") }, NOW_MS).is_err());
}

#[test]
fn signed_blob_coverage_requires_every_current_scope_receipt() {
    let (owner, _) = identity(61, 62);
    let mut scope = workspace_config(&owner, "device", true).mirror.unwrap();
    let seed = [63; 32];
    scope.service_public_key = public_key_from_seed(&seed).unwrap();
    scope.policy_revision = 7;
    let service = public_key_id(&scope.service_public_key).unwrap();
    let descriptor = BlobDescriptor::from_bytes(b"bounded remote file", "proof.txt".into(), "text/plain".into()).unwrap();
    let chunk = derive_rusty_blob_chunk(&scope.key, &descriptor, 0).unwrap();
    let payload = json!({"kind":"blind-blob-chunk-storage-receipt", "version":1, "serviceId":service,
        "scopeId":scope.scope_id, "objectId":chunk.object_id, "ciphertextDigest":"A".repeat(43),
        "policyRevision":7, "requestId":"receipt-request"});
    let receipt = sign_json_envelope(&seed, payload.clone(), service.clone(), "RUSTY/2").unwrap();
    let proof = crate::mirror::BlobCoverage { descriptor: descriptor.clone(), key_epoch: scope.key_epoch, receipts: vec![receipt.clone()] };
    scope.verify_blob_coverage(&proof).unwrap();
    let mut forged = proof.clone();
    forged.receipts[0].signature = "forged".into();
    assert!(scope.verify_blob_coverage(&forged).is_err());
    let mut missing = proof.clone(); missing.receipts.clear();
    assert!(scope.verify_blob_coverage(&missing).is_err());
    let mut wrong = payload; wrong["scopeId"] = json!("other-scope");
    let mut foreign = proof.clone(); foreign.receipts[0] = sign_json_envelope(&seed, wrong, service, "RUSTY/2").unwrap();
    assert!(scope.verify_blob_coverage(&foreign).is_err());
    let mut stale = proof; stale.key_epoch += 1;
    assert!(scope.verify_blob_coverage(&stale).is_err());
}

#[test]
fn mirrored_blob_coverage_is_verified_and_retained_without_local_bytes() {
    struct BlobAuthority { inner: TextAuthority<0>, descriptor: BlobDescriptor }
    impl AppAuthority for BlobAuthority {
        type Command = String; type State = Option<String>; type PublicProjection = (); type Error = String;
        fn policy_id(&self) -> &'static str { self.inner.policy_id() }
        fn validate_and_encode_command(&self, bytes: &[u8], actor: &automerge::ActorId, command: &String,
            options: CommitOptions) -> Result<automerge::Change, String> {
            self.inner.validate_and_encode_command(bytes, actor, command, options)
        }
        fn admission_content(&mut self) -> &mut dyn meta_mesh_core::causal_admission::AdmissionContent { self.inner.admission_content() }
        fn project_state(&self, bytes: &[u8]) -> Result<Option<String>, String> { self.inner.project_state(bytes) }
        fn referenced_blobs(&self, _bytes: &[u8]) -> Result<Option<Vec<BlobDescriptor>>, String> { Ok(Some(vec![self.descriptor.clone()])) }
    }
    let (owner, device) = identity(71, 72);
    let config = workspace_config(&owner, &device, true);
    let scope = config.mirror.clone().unwrap();
    let bytes = b"remote-only verified content".to_vec();
    let descriptor = BlobDescriptor::from_bytes(&bytes, "file.txt".into(), "text/plain".into()).unwrap();
    let app = || BlobAuthority { inner: TextAuthority::<0>, descriptor: descriptor.clone() };
    let mut sender = WorkspaceEngine::new(app(), config.clone(), snapshot(&owner), NOW_MS).unwrap();
    sender.submit(&"with attachment".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    sender.dispatch(Event::QueueBlobs { descriptors: vec![descriptor.clone()] }, NOW_MS).unwrap();
    let effects = sender.dispatch(Event::BlobPlaintext { descriptor: descriptor.clone(), index: 0, bytes }, NOW_MS).unwrap();
    let (object_id, ciphertext) = effects.into_iter().find_map(|effect| match effect {
        Effect::PutChunk { object_id, bytes, .. } => Some((object_id, bytes)), _ => None,
    }).unwrap();
    let service = public_key_id(&scope.service_public_key).unwrap();
    let receipt = sign_json_envelope(&[63; 32], json!({"kind":"blind-blob-chunk-storage-receipt", "version":1,
        "serviceId":service, "scopeId":scope.scope_id, "objectId":object_id,
        "ciphertextDigest":BASE64.encode(Sha256::digest(&ciphertext)), "policyRevision":scope.policy_revision,
        "requestId":"verified-request"}), service, "RUSTY/2").unwrap();
    sender.dispatch(Event::BlobStored { blob_id: descriptor.blob_id.clone(), index: 0, object_id, receipt }, NOW_MS).unwrap();
    let object = sender.state.mirror.outbox.values().find_map(|upload| match scope.open(upload.object.clone()).unwrap() {
        MirrorRecord::Snapshot { blob_coverage, .. } if !blob_coverage.is_empty() => Some(upload.object.clone()), _ => None,
    }).unwrap();
    let mut receiver = WorkspaceEngine::new(app(), config.clone(), snapshot(&owner), NOW_MS).unwrap();
    receiver.dispatch(Event::MirrorObject { sequence: 1, object: object.clone() }, NOW_MS).unwrap();
    assert!(receiver.state.mirror.uploaded_blobs.contains(&descriptor.blob_id));
    let restored = WorkspaceEngine::restore(app(), config.clone(), &receiver.checkpoint().unwrap(), NOW_MS).unwrap();
    assert!(restored.state.mirror.uploaded_blobs.contains(&descriptor.blob_id));
    for corrupt in [false, true] {
        let mut record = scope.open(object.clone()).unwrap();
        if let MirrorRecord::Snapshot { blob_coverage, .. } = &mut record {
            if corrupt { blob_coverage[0].receipts[0].signature = "forged".into(); } else { blob_coverage[0].receipts.clear(); }
        } else { panic!("expected coverage snapshot") }
        let mut recipient = WorkspaceEngine::new(app(), config.clone(), snapshot(&owner), NOW_MS).unwrap();
        recipient.dispatch(Event::MirrorObject { sequence: 1, object: scope.seal(&record).unwrap() }, NOW_MS).unwrap();
        assert!(!recipient.state.mirror.uploaded_blobs.contains(&descriptor.blob_id));
    }
}

#[test]
fn pending_mirror_blob_coverage_survives_until_descriptor_admission() {
    struct BlobAuthority { inner: TextAuthority<0>, descriptor: BlobDescriptor }
    impl AppAuthority for BlobAuthority {
        type Command = String; type State = Option<String>; type PublicProjection = (); type Error = String;
        fn policy_id(&self) -> &'static str { self.inner.policy_id() }
        fn validate_and_encode_command(&self, bytes: &[u8], actor: &automerge::ActorId, command: &String, options: CommitOptions) -> Result<automerge::Change, String> {
            self.inner.validate_and_encode_command(bytes, actor, command, options)
        }
        fn admission_content(&mut self) -> &mut dyn meta_mesh_core::causal_admission::AdmissionContent { self.inner.admission_content() }
        fn project_state(&self, bytes: &[u8]) -> Result<Option<String>, String> { self.inner.project_state(bytes) }
        fn referenced_blobs(&self, bytes: &[u8]) -> Result<Option<Vec<BlobDescriptor>>, String> {
            Ok(Some(if self.inner.project_state(bytes)?.as_deref() == Some("tail") { vec![self.descriptor.clone()] } else { vec![] }))
        }
    }
    let (owner, device) = identity(71, 72);
    let config = workspace_config(&owner, &device, true);
    let scope = config.mirror.clone().unwrap();
    let descriptor = BlobDescriptor::from_bytes(b"pending coverage", "file.txt".into(), "text/plain".into()).unwrap();
    let app = || BlobAuthority { inner: TextAuthority::<0>, descriptor: descriptor.clone() };
    let mut origin = WorkspaceEngine::new(app(), config.clone(), snapshot(&owner), NOW_MS).unwrap();
    origin.submit(&"base".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let first = origin.state.mirror.outbox.values().next().unwrap().object.clone();
    origin.submit(&"tail".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let second = origin.state.mirror.outbox.values().find(|value| value.object != first).unwrap().object.clone();
    let frame = match scope.open(second).unwrap() { MirrorRecord::Delta { frame } => frame, _ => panic!("expected delta") };
    let chunk = derive_rusty_blob_chunk(&scope.key, &descriptor, 0).unwrap();
    let service = public_key_id(&scope.service_public_key).unwrap();
    let receipt = sign_json_envelope(&[63; 32], json!({"kind":"blind-blob-chunk-storage-receipt", "version":1,
        "serviceId":service, "scopeId":scope.scope_id, "objectId":chunk.object_id,
        "ciphertextDigest":"A".repeat(43), "policyRevision":scope.policy_revision, "requestId":"pending-request"}),
        service, "RUSTY/2").unwrap();
    let proof = crate::mirror::BlobCoverage { descriptor: descriptor.clone(), key_epoch: scope.key_epoch, receipts: vec![receipt] };
    let object = scope.seal(&MirrorRecord::Snapshot { frame, baselines: vec![], archive_route: None, blob_coverage: vec![proof] }).unwrap();
    let mut receiver = WorkspaceEngine::new(app(), config.clone(), snapshot(&owner), NOW_MS).unwrap();
    receiver.dispatch(Event::MirrorObject { sequence: 1, object }, NOW_MS).unwrap();
    assert!(!receiver.state.mirror.uploaded_blobs.contains(&descriptor.blob_id));
    let mut receiver = WorkspaceEngine::restore(app(), config, &receiver.checkpoint().unwrap(), NOW_MS).unwrap();
    receiver.dispatch(Event::MirrorObject { sequence: 2, object: first }, NOW_MS).unwrap();
    assert_eq!(receiver.mirror_cursor(), 2);
    assert_eq!(receiver.project_state().unwrap().as_deref(), Some("tail"));
    assert!(receiver.state.mirror.uploaded_blobs.contains(&descriptor.blob_id));
}

#[test]
fn mirror_replacement_only_covers_a_drained_owner_cursor_without_mutating_the_outbox() {
    let (owner, device) = identity(1, 2);
    let config = workspace_config(&owner, &device, true);
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, config, snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"initial".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    engine.state.mirror.cursor = 8;
    assert!(engine.mirror_replacement(8).unwrap().is_none());
    engine.state.mirror.outbox.clear();
    assert!(engine.mirror_replacement(7).unwrap().is_none());
    let original = engine.checkpoint().unwrap();
    let sealed = engine.mirror_replacement(8).unwrap().unwrap();
    assert!(matches!(engine.scope().unwrap().open(sealed).unwrap(),
        MirrorRecord::Snapshot { frame, .. } if !frame.changes.is_empty()));
    assert_eq!(engine.checkpoint().unwrap(), original);
    engine.config.local_person = "other".into();
    assert!(engine.mirror_replacement(8).unwrap().is_none());
}

#[test]
#[cfg(feature = "wasm")]
fn a_bound_visitor_can_publish_access_without_obtaining_recovery_write_access() {
    let (owner, _) = identity(1, 2);
    let (guest, device) = member(&owner, 3, 4, "visitor");
    let mut config = workspace_config(&guest, &device, false);
    let grant = json!(guest.grant);
    config.local_grant = Some(grant_binding(&grant).unwrap());
    let engine = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    let checkpoint = engine.checkpoint().unwrap();
    let mut request = json!({"type":"planActiveAuthority", "workspaceId":WORKSPACE,
        "identity":{"personId":guest.identity.person_id,"publicKey":guest.identity.public_key,"displayName":""},
        "certificates":guest.identity.certificates,"credential":{"workspaceId":WORKSPACE,
            "ownerPersonId":owner.identity.person_id,"ownerPublicKey":owner.identity.public_key,"localGrant":grant}});
    let evaluate = |request: &serde_json::Value| crate::wasm::evaluate(TextAuthority::<0>,
        &serde_json::to_string(&config).unwrap(), "null", Some(std::str::from_utf8(&checkpoint).unwrap()),
        &request.to_string(), NOW_MS);
    let result: serde_json::Value = serde_json::from_str(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(result["recoveryAuthority"]["kind"], "member");
    request["type"] = json!("planRecoveryAuthority");
    assert!(evaluate(&request).is_err());
}

#[test]
fn owner_enrollment_clears_the_previous_members_grant_binding() {
    let (owner, _) = identity(1, 2);
    let (guest, device) = member(&owner, 3, 4, "visitor");
    let mut config = workspace_config(&guest, &device, false);
    config.local_grant = Some(grant_binding(&json!(guest.grant)).unwrap());
    let guest = WorkspaceEngine::new(TextAuthority::<0>, config.clone(), snapshot(&owner), NOW_MS).unwrap();
    config.local_person = owner.identity.person_id.clone();
    config.local_grant = None;
    let mut enrolled = WorkspaceEngine::restore(TextAuthority::<0>, config, &guest.checkpoint().unwrap(), NOW_MS).unwrap();
    enrolled.dispatch(Event::Authority { snapshot: snapshot(&owner) }, NOW_MS).unwrap();
    assert!(enrolled.state.local_grant.is_none());
}

#[test]
fn reconnecting_a_revoked_device_binds_the_new_grant_without_losing_admitted_edits() {
    let (owner, signer) = identity(51, 52);
    let (editor, old_device) = member(&owner, 53, 54, "editor");
    let (visitor, device) = member(&owner, 53, 55, "visitor");
    let mut engine = WorkspaceEngine::new(TextAuthority::<0>, workspace_config(&owner, &signer, false),
        snapshot(&owner), NOW_MS).unwrap();
    engine.submit(&"retained".into(), &owner, CommitOptions::default(), NOW_MS).unwrap();
    let mut authority = engine.state.replica.snapshot.clone();
    let head = AutoCommit::load(engine.admitted_document()).unwrap().get_heads()[0].to_string();
    authority.device_revocations.push(WorkspaceDeviceRevocationEvidence { signer: owner.identity.clone(), record: signed(
        &owner.device_seed, json!({"kind":"workspace-device-revocation","version":1,"workspaceId":WORKSPACE,
            "personId":editor.identity.person_id,"deviceId":old_device,
            "workspaceHeads":[head],"revokedAt":"2024-01-01T00:00:00.000Z"}), &signer, DEFAULT_SIGNATURE_DOMAIN) });
    engine.state.local_grant = Some(grant_binding(&json!(editor.grant)).unwrap());
    let saved = engine.checkpoint().unwrap();
    let mut config = workspace_config(&visitor, &device, false);
    config.local_grant = Some(grant_binding(&json!(visitor.grant)).unwrap());
    let mut restored = WorkspaceEngine::restore(TextAuthority::<0>, config.clone(), &saved, NOW_MS).unwrap();
    let event = |previous: &str, grant: Value| serde_json::from_value::<Event>(json!({
        "type":"reconnectDevice", "previousDevice":previous, "grant":grant, "snapshot":authority
    })).unwrap();
    assert!(restored.dispatch(event(&device, json!(visitor.grant)), NOW_MS).is_err());
    let mut forged = json!(visitor.grant);
    forged["signature"] = json!("invalid");
    assert!(restored.dispatch(event(&old_device, forged), NOW_MS).is_err());
    assert_eq!(restored.checkpoint().unwrap(), saved);
    restored.dispatch(event(&old_device, json!(visitor.grant)), NOW_MS).unwrap();
    assert_eq!(restored.state.local_grant, config.local_grant);
    assert_eq!(restored.project_state().unwrap().as_deref(), Some("retained"));
    assert!(restored.transfer_allowed());
    let old = WorkspaceEngine::restore(TextAuthority::<0>, workspace_config(&editor, &old_device, false),
        &restored.checkpoint().unwrap(), NOW_MS).unwrap();
    assert!(!old.transfer_allowed());
}
