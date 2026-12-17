//! An application exports its own WasmWorkspace backed by its compiled policy.

use automerge::{AutoCommit, transaction::CommitOptions};
use meta_mesh_core::{
    SignedEnvelope,
    blob::{BlobDescriptor, range::BlobRange},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    AppAuthority, Changes, Effect, Event, HistoryBaseline, Participant, PeerBatch, PreparedCommand,
    WorkspaceConfig, WorkspaceEngine,
};

/// Identify the signed and pending evidence that a private backup must snapshot.
pub fn recovery_evidence_digest(checkpoint: &str) -> Result<String, String> {
    let state: crate::Checkpoint =
        serde_json::from_str(checkpoint).map_err(|error| error.to_string())?;
    let evidence = serde_json::to_vec(&(
        &state.policy,
        &state.replica,
        &state.baselines,
        &state.delivery.journal,
        &state.departure,
        state.left,
    ))
    .map_err(|error| error.to_string())?;
    Ok(blake3::hash(&evidence).to_hex().to_string())
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request<C> {
    Dispatch {
        event: Event,
        #[serde(default)]
        include_editor_document: bool,
        #[serde(default)]
        metadata_only: bool,
    },
    Submit {
        command: C,
        participant: Box<Participant>,
        message: Option<String>,
    },
    Prepare {
        command: C,
        person: String,
        device: String,
        grant: Option<Box<meta_mesh_core::WorkspaceGrant>>,
        message: Option<String>,
    },
    Commit {
        command: C,
        message: Option<String>,
        frame: Changes,
    },
    CommitSignedChange {
        change: Vec<u8>,
        proof: Box<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        #[serde(default)]
        include_editor_document: bool,
    },
    MergeSignedHistory {
        document: Vec<u8>,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
    },
    Inspect {
        #[serde(default)]
        metadata_only: bool,
    },
    InspectEditor,
    InspectEditorEvidence {
        #[serde(default)]
        include_metadata: bool,
    },
    InspectAuthority,
    InspectMirrorReplacement { sequence: u64 },
    InspectMirrorObject { id: String, object: crate::mirror::BlindObject },
    InspectPeerFrame { id: String, frame: Changes },
    InspectHistoryPressure,
    PlanActiveAuthority {
        workspace_id: String,
        identity: meta_mesh_core::PublicIdentity,
        certificates: Vec<meta_mesh_core::DeviceCertificate>,
        credential: Option<serde_json::Value>,
    },
    PlanRecoveryAuthority {
        workspace_id: String,
        identity: meta_mesh_core::PublicIdentity,
        certificates: Vec<meta_mesh_core::DeviceCertificate>,
        credential: Option<serde_json::Value>,
    },
    PlanRetiredAuthority {
        workspace_id: String,
        identity: meta_mesh_core::PublicIdentity,
        certificates: Vec<meta_mesh_core::DeviceCertificate>,
        credential: serde_json::Value,
    },
    RecoverEditor,
    InspectReviewEvidence,
    ActivateLocalArchive {
        baseline: HistoryBaseline,
        #[serde(default)]
        route: Option<String>,
    },
    InspectHistoryLineage,
    ListArchivedEntityChanges { baseline: HistoryBaseline, entity: String },
    ReadArchivedEntityVersion { baseline: HistoryBaseline, entity: String, hash: String, entity_map: Option<String> },
    VerifyHistoryLineage { baselines: Vec<HistoryBaseline> },
    InspectPublicProjection,
    VerifyArchivedFrontier {
        baseline: String,
        heads: Vec<String>,
    },
    InspectPeerBatch {
        endpoint: String,
        handshake: serde_json::Value,
        after: Option<String>,
    },
    VerifyPeerAccess {
        endpoint: String,
        handshake: serde_json::Value,
    },
    InspectInvitation {
        invitation_id: String,
        person: String,
        device: String,
        role: String,
    },
    InspectInvitationEpoch,
    InspectInvitationMembers,
    InspectPeerRoutes,
    InspectSamePersonApprovals,
    InspectSamePersonProofs,
    InspectDeparture,
    InspectOwnershipProposal,
    InspectSuccession,
    InspectSuccessionDeliveryCandidates,
    InspectAdmittedMemberGrants { person: String },
    InspectGrantUpdates { person: String },
    InspectGrantUpdateDelivery { update_id: String, device: String },
    InspectPeerAccessNotice {
        endpoint: String,
        handshake: serde_json::Value,
    },
    VerifyOwnershipSource {
        endpoint: String,
        handshake: serde_json::Value,
        transfer: Box<meta_mesh_core::WorkspaceOwnershipTransfer>,
    },
    VerifySuccessionSource {
        endpoint: String,
        handshake: serde_json::Value,
        claim: Box<meta_mesh_core::WorkspaceSuccessionClaim>,
        scope_authority_snapshot: Option<meta_mesh_core::ScopeAuthoritySnapshot>,
    },
    VerifyDepartureBlobs {
        endpoint: String,
        handshake: serde_json::Value,
        id: String,
        frame: Changes,
    },
    VerifyPeerBlobRange {
        endpoint: String,
        handshake: serde_json::Value,
        descriptor: BlobDescriptor,
        range: SignedEnvelope<BlobRange>,
    },
    VerifyLocalBlobReference {
        descriptor: BlobDescriptor,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum InitialWorkspace {
    Empty {
        empty: meta_mesh_core::WorkspaceWriteAuthorizationSnapshot,
    },
    Retained {
        snapshot: meta_mesh_core::WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        #[serde(default)]
        baselines: Vec<HistoryBaseline>,
    },
    Genesis(meta_mesh_core::WorkspaceWriteAuthorizationSnapshot),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewEvidence<'a> {
    raw_document: &'a [u8],
    admitted_document: &'a [u8],
    decisions: &'a [meta_mesh_core::causal_admission::CausalAdmissionDecision],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultFrame<'a, S, P> {
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint: Option<String>,
    effects: Vec<Effect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<S>,
    public_projection: Option<P>,
    rejection: Option<String>,
    transfer_allowed: bool,
    peer_endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_routes: Option<Vec<&'a serde_json::Value>>,
    prepared: Option<PreparedCommand>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_document: Option<&'a [u8]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_heads: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    editor_proofs: Option<&'a [meta_mesh_core::IncomingWorkspaceChangeAuthorization]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_decisions: Option<Vec<meta_mesh_core::causal_admission::CausalAdmissionDecision>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_lineage: Option<&'a [HistoryBaseline]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_changes: Option<Vec<meta_mesh_core::history_capture::HistoryCapturedChange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_version: Option<meta_mesh_core::history_capture::VerifiedArchivedEntityVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_evidence: Option<ReviewEvidence<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_pending: Option<bool>,
    history_baseline_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror: Option<MirrorProgress<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_batch: Option<PeerBatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_person: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_access_notice: Option<meta_mesh_core::session_admission::WorkspaceAccessNotice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_grant: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invitation_members: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    same_person_approvals: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    same_person_proofs: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    departure: Option<Option<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ownership_proposal: Option<Option<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    succession: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    succession_delivery_candidates: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admitted_member_grants: Option<Vec<meta_mesh_core::WorkspaceGrant>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_updates: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_update_delivery: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authority: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_replacement: Option<crate::mirror::BlindObject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_hashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_frame_hashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_pressure: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_authority: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    departure_receipt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completed_departure: Option<&'a meta_mesh_core::authority::WorkspaceDeparture>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MirrorProgress<'a> {
    has_pending_reads: bool,
    has_pending_writes: bool,
    has_confirmed_snapshot: bool,
    has_pending_blobs: bool,
    uploaded_blobs: &'a std::collections::BTreeSet<String>,
    queued_blobs: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_route: Option<&'a str>,
}

pub fn evaluate<A>(
    app: A,
    config: &str,
    initial_snapshot: &str,
    checkpoint: Option<&str>,
    request: &str,
    now_ms: u64,
) -> Result<String, String>
where
    A: AppAuthority,
    A::Command: DeserializeOwned,
    A::State: Serialize,
    A::PublicProjection: Serialize,
    A::Error: std::fmt::Display,
{
    let config: WorkspaceConfig =
        serde_json::from_str(config).map_err(|error| error.to_string())?;
    let request: Request<A::Command> =
        serde_json::from_str(request).map_err(|error| error.to_string())?;
    let active_projection = matches!(request, Request::PlanActiveAuthority { .. });
    let inspect_review = matches!(request, Request::InspectReviewEvidence);
    let inspect_history = matches!(request, Request::InspectHistoryLineage);
    let verify_history = matches!(request, Request::VerifyHistoryLineage { .. });
    let inspect_archive = matches!(request, Request::ListArchivedEntityChanges { .. } | Request::ReadArchivedEntityVersion { .. });
    let inspect_editor_evidence = matches!(request, Request::InspectEditorEvidence { .. });
    let editor_metadata = matches!(request, Request::InspectEditorEvidence { include_metadata: true });
    let inspect_authority = editor_metadata || matches!(request, Request::InspectAuthority);
    let inspect_pressure = editor_metadata || matches!(request, Request::InspectHistoryPressure);
    let inspect_peer_routes = matches!(request, Request::InspectPeerRoutes);
    let inspect_departure = editor_metadata || matches!(request, Request::InspectDeparture);
    let recover_editor = matches!(request, Request::RecoverEditor);
    let peer_read = matches!(
        request,
        Request::InspectPeerBatch { .. }
            | Request::VerifyPeerAccess { .. }
            | Request::InspectInvitation { .. }
            | Request::InspectInvitationEpoch
            | Request::InspectInvitationMembers
            | Request::InspectPeerRoutes
            | Request::InspectSamePersonApprovals
            | Request::InspectSamePersonProofs
            | Request::InspectDeparture
            | Request::InspectOwnershipProposal
            | Request::InspectSuccession
            | Request::InspectSuccessionDeliveryCandidates
            | Request::InspectAdmittedMemberGrants { .. }
            | Request::InspectGrantUpdates { .. }
            | Request::InspectGrantUpdateDelivery { .. }
            | Request::InspectPeerAccessNotice { .. }
            | Request::VerifyOwnershipSource { .. }
            | Request::VerifySuccessionSource { .. }
            | Request::VerifyDepartureBlobs { .. }
            | Request::VerifyPeerBlobRange { .. }
    );
    let metadata_read = peer_read || active_projection
        || matches!(request, Request::InspectAuthority | Request::InspectMirrorReplacement { .. } | Request::InspectMirrorObject { .. } | Request::InspectPeerFrame { .. } | Request::InspectHistoryPressure | Request::PlanRecoveryAuthority { .. } | Request::PlanRetiredAuthority { .. })
        || recover_editor
        || inspect_history
        || verify_history
        || inspect_archive
        || inspect_editor_evidence
        || matches!(
            request,
            Request::Inspect {
                metadata_only: true
            } | Request::VerifyLocalBlobReference { .. }
                | Request::InspectReviewEvidence
        );
    let metadata_dispatch = matches!(
        request,
        Request::Dispatch {
            metadata_only: true,
            ..
        }
    );
    let mut recovery_decisions = None;
    let mut engine = match checkpoint {
        Some(_) if recover_editor => {
            return Err("Workspace recovery produces a new checkpoint".into());
        }
        Some(checkpoint) => WorkspaceEngine::restore(app, config, checkpoint.as_bytes(), now_ms)?,
        None if inspect_review => return Err("Workspace review requires a checkpoint".into()),
        None => match serde_json::from_str(initial_snapshot).map_err(|error| error.to_string())? {
            InitialWorkspace::Retained {
                snapshot,
                proofs,
                baselines,
            } if recover_editor => {
                let (engine, decisions) = WorkspaceEngine::recover_signed_history(
                    app, config, snapshot, proofs, baselines, now_ms,
                )?;
                recovery_decisions = Some(decisions);
                engine
            }
            _ if recover_editor => {
                return Err("Workspace recovery requires original signed history".into());
            }
            InitialWorkspace::Empty { mut empty } => {
                empty.document = AutoCommit::new().save();
                WorkspaceEngine::new(app, config, empty, now_ms)?
            }
            InitialWorkspace::Retained {
                snapshot,
                proofs,
                baselines,
            } => {
                if !baselines.is_empty() {
                    return Err("Archived history must be activated or explicitly recovered".into());
                }
                WorkspaceEngine::import_signed_history(app, config, snapshot, proofs, now_ms)?
            }
            InitialWorkspace::Genesis(snapshot) => {
                WorkspaceEngine::new(app, config, snapshot, now_ms)?
            }
        },
    };
    let public_projection = match request {
        Request::InspectPublicProjection => engine.public_projection()?,
        _ => None,
    };
    let mut archived_changes = None;
    let mut archived_version = None;
    let mut prepared = None;
    let mut peer_batch = None;
    let mut peer_device = None;
    let mut peer_person = None;
    let mut peer_access_notice = None;
    let mut invitation_grant = None;
    let mut invitation_epoch = None;
    let mut invitation_members = None;
    let mut same_person_approvals = None;
    let mut same_person_proofs = None;
    let mut departure = None;
    let mut ownership_proposal = None;
    let mut succession = None;
    let mut succession_delivery_candidates = None;
    let mut admitted_member_grants = None;
    let mut grant_updates = None;
    let mut grant_update_delivery = None;
    let mut authority = None;
    let mut mirror_replacement = None;
    let mut mirror_hashes = None;
    let mut peer_frame_hashes = None;
    let mut history_pressure = None;
    let mut recovery_authority = None;
    let mut departure_receipt = None;
    let inspect_editor = matches!(
        request,
        Request::InspectEditor
            | Request::InspectEditorEvidence { .. }
            | Request::RecoverEditor
            | Request::MergeSignedHistory { .. }
            | Request::ActivateLocalArchive { .. }
            | Request::CommitSignedChange {
                include_editor_document: true,
                ..
            }
    );
    let project_dispatch = matches!(
        request,
        Request::Dispatch {
            include_editor_document: true,
            ..
        }
    );
    let require_blob_reference = |referenced: bool| {
        referenced
            .then(Vec::new)
            .ok_or_else(|| "Workspace has no attachment reference inventory".to_owned())
    };
    let result = match request {
        Request::Dispatch { event, .. } => engine.dispatch(event, now_ms),
        Request::InspectInvitation { invitation_id, person, device, role } => engine
            .invitation_grant(&invitation_id, &person, &device, &role)
            .map(|grant| { invitation_grant = grant; Vec::new() }),
        Request::InspectInvitationEpoch => engine.next_invitation_epoch().map(|epoch| { invitation_epoch = Some(epoch); Vec::new() }),
        Request::InspectPeerRoutes => Ok(Vec::new()),
        Request::InspectInvitationMembers => engine.invitation_members().map(|members| { invitation_members = Some(members); Vec::new() }),
        Request::InspectSamePersonApprovals => engine.same_person_approvals(now_ms).map(|approvals| { same_person_approvals = Some(approvals); Vec::new() }),
        Request::InspectSamePersonProofs => engine.same_person_proofs(now_ms).map(|proofs| { same_person_proofs = Some(proofs); Vec::new() }),
        Request::InspectOwnershipProposal => engine.ownership_proposal_value().map(|value| { ownership_proposal = Some(value); Vec::new() }),
        Request::InspectSuccession => engine.succession_summary().map(|summary| {
            succession = Some(serde_json::json!({ "policy": engine.succession_policy(), "votes": engine.succession_votes(), "summary": summary })); Vec::new()
        }),
        Request::InspectSuccessionDeliveryCandidates => { succession_delivery_candidates = Some(engine.succession_delivery_candidates()); Ok(Vec::new()) },
        Request::InspectAdmittedMemberGrants { person } => engine.admitted_member_grants(&person, now_ms)
            .map(|grants| { admitted_member_grants = Some(grants); Vec::new() }),
        Request::InspectGrantUpdates { person } => engine.grant_updates_for_person(&person, now_ms)
            .map(|updates| { grant_updates = Some(updates); Vec::new() }),
        Request::InspectGrantUpdateDelivery { update_id, device } => engine.grant_update_delivery(&update_id, &device, now_ms)
            .map(|(generation, confirmed)| { grant_update_delivery = Some(serde_json::json!({"generation": generation, "confirmed": confirmed})); Vec::new() }),
        Request::InspectMirrorReplacement { sequence } => {
            mirror_replacement = engine.mirror_replacement(sequence)?;
            Ok(Vec::new())
        }
        Request::InspectMirrorObject { id, object } => {
            let queued = engine.state.mirror.outbox.get(&id).ok_or("Workspace mirror object is no longer queued")?;
            if queued.object != object { return Err("Workspace mirror object differs from queued ciphertext".into()); }
            engine.mirror_object_hashes(&id).map(|hashes| { mirror_hashes = Some(hashes); Vec::new() })
        },
        Request::InspectPeerFrame { id, frame } => engine.peer_frame_hashes(&id, &frame).map(|hashes| { peer_frame_hashes = Some(hashes); Vec::new() }),
        Request::PlanRetiredAuthority { workspace_id, identity, certificates, credential } => {
            if workspace_id != engine.workspace_id() { Err("Retired workspace authority scope changed".into()) }
            else { engine.verified_retired_authority(&identity, &certificates, &credential, now_ms).map(|plan| {
                recovery_authority = Some(plan); Vec::new()
            }) }
        },
        Request::PlanActiveAuthority { workspace_id, identity, certificates, credential }
        | Request::PlanRecoveryAuthority { workspace_id, identity, certificates, credential } => {
            if workspace_id != engine.workspace_id() || identity.person_id != engine.config.local_person || !engine.transfer_allowed() {
                Err("Recovery identity or workspace is unavailable".into())
            } else {
                meta_mesh_core::verify_device_certificate_chain(&identity, &engine.config.local_device, &certificates,
                    meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN)?;
                let snapshot = &engine.state.replica.snapshot;
                let current_epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
                    .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
                    .fold(snapshot.genesis_epoch, u64::max);
                let authority = serde_json::json!({ "genesisOwner": snapshot.genesis_owner, "genesisEpoch": snapshot.genesis_epoch,
                    "currentOwner": snapshot.expected_current_owner, "currentEpoch": current_epoch,
                    "ownershipTransfers": snapshot.ownership_transfers, "successionClaims": snapshot.succession_claims,
                    "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures });
                if identity.person_id == snapshot.expected_current_owner.person_id && identity.public_key == snapshot.expected_current_owner.public_key && credential.is_none() {
                    recovery_authority = Some(serde_json::json!({ "kind": "local-owner", "workspaceId": workspace_id,
                        "personId": identity.person_id, "deviceId": engine.config.local_device, "authority": authority }));
                    Ok(Vec::new())
                } else {
                    let credential = credential.ok_or("Recovery member authority requires a verified grant")?;
                    let owner = &snapshot.expected_current_owner;
                    if credential.get("workspaceId").and_then(serde_json::Value::as_str) != Some(workspace_id.as_str()) ||
                        credential.get("ownerPersonId").and_then(serde_json::Value::as_str) != Some(owner.person_id.as_str()) ||
                        credential.get("ownerPublicKey").and_then(serde_json::Value::as_str) != Some(owner.public_key.as_str()) {
                        return Err("Recovery credential does not match checkpoint authority".into());
                    }
                    let grant = credential.get("localGrant").ok_or("Recovery member grant is missing")?;
                    let parsed: meta_mesh_core::WorkspaceGrant = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
                    let role = engine.verified_member_grant(&identity.person_id, &parsed, now_ms)?;
                    let current = serde_json::json!({ "ownerPersonId": owner.person_id, "catalog": { "revocations": snapshot.revocations,
                        "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures } });
                    // A renewed visitor grant may update the live catalog. It never authorizes recovery writes.
                    let bound_visitor = active_projection
                        && role == meta_mesh_core::WorkspaceRole::Visitor
                        && engine.state.local_grant.as_ref() == Some(&crate::grant_binding(grant)?);
                    if (role != meta_mesh_core::WorkspaceRole::Editor && !bound_visitor) ||
                        parsed.payload.effective_access_epoch() != engine.config.local_access_epoch ||
                        meta_mesh_core::is_grant_revoked(&current, &identity.person_id, Some(grant)) ||
                        meta_mesh_core::is_device_revoked(&current, &identity.person_id, &engine.config.local_device) {
                        return Err("Recovery member grant is revoked or lacks write access".into());
                    }
                    recovery_authority = Some(serde_json::json!({ "kind": "member", "workspaceId": workspace_id,
                        "personId": identity.person_id, "deviceId": engine.config.local_device, "grant": grant, "authority": authority }));
                    Ok(Vec::new())
                }
            }
        },
        Request::Submit {
            command,
            participant,
            message,
        } => {
            let options = CommitOptions {
                message,
                time: Some(0),
            };
            engine.submit(&command, &participant, options, now_ms)
        }
        Request::Prepare {
            command,
            person,
            device,
            grant,
            message,
        } => engine
            .prepare_command(
                &command,
                &person,
                &device,
                grant.as_deref(),
                CommitOptions {
                    message,
                    time: Some(0),
                },
            )
            .map(|command| {
                prepared = Some(command);
                vec![]
            }),
        Request::Commit {
            command,
            message,
            frame,
        } => (|| {
            let [proof] = frame.proofs.as_slice() else {
                return Err("Missing local command proof".into());
            };
            let signer = &proof.signed.payload;
            let expected = engine.prepare_command(
                &command,
                &signer.person_id,
                &signer.device_id,
                proof.grant.as_ref(),
                CommitOptions {
                    message,
                    time: Some(0),
                },
            )?;
            if frame.changes != [expected.change] {
                return Err("Signed change differs from the validated command".into());
            }
            engine.commit_local(frame, now_ms)
        })(),
        Request::CommitSignedChange { change, proof, .. } => {
            engine.commit_signed_change(change, *proof, now_ms)
        }
        Request::MergeSignedHistory { document, proofs } => {
            engine.merge_signed_history(document, proofs, now_ms)
        }
        Request::ActivateLocalArchive { baseline, route } => (|| {
            let mut document =
                AutoCommit::load(engine.admitted_document()).map_err(|error| error.to_string())?;
            let mut heads: Vec<_> = document
                .get_heads()
                .iter()
                .map(ToString::to_string)
                .collect();
            heads.sort_unstable();
            let payload = baseline.payload()?;
            if !engine.state.replica.is_fully_admitted()?
                || heads != payload.source_heads
                || engine.history_baseline_id() != payload.previous_baseline_id.as_deref()
            {
                return Err("Workspace history changed during archive capture".into());
            }
            engine.transition(Event::HistoryLineage { baselines: vec![baseline] }, now_ms, route)
        })(),
        Request::VerifyHistoryLineage { baselines } => engine.verify_history_lineage(&baselines).map(|()| vec![]),
        Request::ListArchivedEntityChanges { baseline, entity } => engine.list_archived_entity_changes(&baseline, &entity).map(|entries| {
            archived_changes = Some(entries);
            vec![]
        }),
        Request::ReadArchivedEntityVersion { baseline, entity, hash, entity_map } => engine.read_archived_entity_version(&baseline, &entity, &hash, entity_map.as_deref()).map(|version| {
            archived_version = Some(version);
            vec![]
        }),
        Request::VerifyArchivedFrontier { baseline, heads } => engine
            .verify_archived_frontier(&baseline, &heads)
            .map(|()| vec![]),
        Request::InspectPeerBatch {
            endpoint,
            handshake,
            after,
        } => engine
            .peer_batch(&endpoint, handshake, after.as_deref(), now_ms)
            .map(|batch| {
                peer_batch = batch;
                vec![]
            }),
        Request::VerifyPeerAccess {
            endpoint,
            handshake,
        } => engine
            .verify_peer_access(&endpoint, handshake, now_ms)
            .map(|peer| {
                peer_device = Some(peer.device_id);
                peer_person = Some(peer.person_id);
                vec![]
            }),
        Request::VerifyOwnershipSource {
            endpoint,
            handshake,
            transfer,
        } => engine
            .verify_ownership_source(&endpoint, handshake, &transfer, now_ms)
            .map(|peer| {
                peer_person = Some(peer.person_id);
                vec![]
            }),
        Request::VerifySuccessionSource { endpoint, handshake, claim, scope_authority_snapshot } => engine
            .verify_succession_source(&endpoint, handshake, &claim, &scope_authority_snapshot, now_ms)
            .map(|peer| { peer_person = Some(peer.person_id); vec![] }),
        Request::InspectPeerAccessNotice {
            endpoint,
            handshake,
        } => engine
            .peer_access_notice(&endpoint, handshake, now_ms)
            .map(|notice| {
                peer_access_notice = notice;
                vec![]
            }),
        Request::VerifyDepartureBlobs {
            endpoint,
            handshake,
            id,
            frame,
        } => engine
            .verify_departure_blobs(&endpoint, handshake, &id, &frame, now_ms)
            .map(|saved| {
                departure_receipt = Some(saved);
                vec![]
            }),
        Request::VerifyPeerBlobRange {
            endpoint,
            handshake,
            descriptor,
            range,
        } => engine
            .verify_peer_blob_range(&endpoint, handshake, &descriptor, &range, now_ms)
            .and_then(|(_, referenced)| require_blob_reference(referenced)),
        Request::VerifyLocalBlobReference { descriptor } => {
            if engine.transfer_allowed() {
                engine
                    .verify_blob_reference(&descriptor)
                    .and_then(require_blob_reference)
            } else {
                Err("Workspace transfer access is fenced".into())
            }
        }
        Request::Inspect { .. }
        | Request::InspectEditor
        | Request::InspectEditorEvidence { .. }
        | Request::InspectAuthority
        | Request::InspectHistoryPressure
        | Request::InspectDeparture
        | Request::InspectReviewEvidence
        | Request::RecoverEditor
        | Request::InspectHistoryLineage
        | Request::InspectPublicProjection => Ok(vec![]),
    };
    // A durable host needs a single consistent evidence read before installing a checkpoint.
    let result = result.and_then(|effects| {
        if inspect_authority {
            let snapshot = &engine.state.replica.snapshot;
            let current_epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
                .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
                .fold(snapshot.genesis_epoch, u64::max);
            authority = Some(serde_json::json!({ "genesisOwner": snapshot.genesis_owner, "genesisEpoch": snapshot.genesis_epoch,
                "currentOwner": snapshot.expected_current_owner, "currentEpoch": current_epoch,
                "ownershipTransfers": snapshot.ownership_transfers, "successionClaims": snapshot.succession_claims,
                "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures }));
        }
        if inspect_pressure {
            let pressure = engine.history_pressure()?;
            history_pressure = Some(serde_json::json!({ "baselineId": engine.history_baseline_id(),
                "admittedChanges": pressure.admitted_changes.min(512), "encodedBytes": pressure.encoded_bytes.min(4 * 1024 * 1024) }));
        }
        if inspect_departure {
            departure = Some(engine.departure()?);
        }
        Ok(effects)
    });
    let (effects, rejection) = match result {
        Ok(effects) => (effects, None),
        Err(error) => (vec![], Some(error)),
    };
    let invalidated = effects
        .iter()
        .any(|effect| matches!(effect, Effect::Invalidate { .. } | Effect::Departed { .. } | Effect::AuthorityChanged { .. } | Effect::GrantUpdated { .. }));
    let editor_document =
        (inspect_editor || project_dispatch && invalidated).then(|| engine.admitted_document());
    let editor_heads = editor_document
        .map(|bytes| {
            AutoCommit::load(bytes).map(|mut doc| {
                doc.get_heads()
                    .into_iter()
                    .map(|head| head.to_string())
                    .collect()
            })
        })
        .transpose()
        .map_err(|error| error.to_string())?;
    let checkpoint = (!metadata_read || checkpoint.is_none())
        .then(|| String::from_utf8(engine.checkpoint()?).map_err(|error| error.to_string()))
        .transpose()?;
    let review_evidence = inspect_review
        .then(|| {
            let replica = &engine.state.replica;
            let decisions = match replica.review_decisions.as_deref() {
                Some(decisions) => decisions,
                None if replica.is_fully_admitted()? => &[],
                None => return Err("Workspace review evidence requires recovery".to_owned()),
            };
            Ok(ReviewEvidence {
                raw_document: if decisions.is_empty() {
                    &[]
                } else {
                    &replica.snapshot.document
                },
                admitted_document: if decisions.is_empty() {
                    &[]
                } else {
                    &replica.admitted
                },
                decisions,
            })
        })
        .transpose()?;
    let review_pending = if checkpoint.is_some() || editor_metadata {
        engine
            .state
            .replica
            .review_decisions
            .as_ref()
            .map(|decisions| !decisions.is_empty())
    } else {
        None
    };
    serde_json::to_string(&ResultFrame {
        checkpoint,
        effects,
        state: (!metadata_read && (!metadata_dispatch || invalidated))
            .then(|| engine.project_state())
            .transpose()?,
        public_projection,
        rejection,
        transfer_allowed: engine.transfer_allowed(),
        peer_routes: inspect_peer_routes.then(|| {
            if !engine.transfer_allowed() {
                return Vec::new();
            }
            engine.state.delivery
                .preferred_routes(&engine.state.replica.snapshot, now_ms)
                .map(|(_, route)| &route.handshake["peer"])
                .collect()
        }),
        peer_endpoints: if peer_read
            || inspect_review
            || recover_editor
            || inspect_history
        || verify_history
            || inspect_editor_evidence
        {
            Vec::new()
        } else {
            engine.peer_endpoints(now_ms)
        },
        prepared,
        editor_document,
        editor_heads,
        archive_required: editor_document.and_then(|_| engine.archive_required().ok()),
        editor_proofs: (inspect_editor_evidence || recover_editor).then(|| engine.state.replica.retained_proofs()),
        recovery_decisions,
        history_lineage: inspect_history.then(|| engine.history_lineage()),
        archived_changes,
        archived_version,
        review_evidence,
        review_pending,
        history_baseline_id: engine.history_baseline_id(),
        mirror: engine.config.mirror.as_ref().map(|_| MirrorProgress {
            has_pending_reads: !engine.state.mirror.waiting.is_empty(),
            has_pending_writes: !engine.state.mirror.outbox.is_empty(),
            has_confirmed_snapshot: engine
                .state
                .mirror
                .uploaded
                .iter()
                .any(|id| id.starts_with("snapshot-")),
            has_pending_blobs: !engine.state.mirror.upload_blobs.is_empty(),
            uploaded_blobs: &engine.state.mirror.uploaded_blobs,
            queued_blobs: engine
                .state
                .mirror
                .upload_blobs
                .keys()
                .map(String::as_str)
                .collect(),
            archive_route: engine.state.mirror.archive_route.as_deref(),
        }),
        peer_batch,
        peer_device,
        peer_person,
        peer_access_notice,
        invitation_grant,
        invitation_epoch,
        invitation_members,
        same_person_approvals,
        same_person_proofs,
        departure,
        ownership_proposal,
        succession,
        succession_delivery_candidates,
        admitted_member_grants,
        grant_updates,
        grant_update_delivery,
        authority,
        mirror_replacement,
        mirror_hashes,
        peer_frame_hashes,
        history_pressure,
        recovery_authority,
        departure_receipt,
        completed_departure: engine.completed_departure(),
    })
    .map_err(|error| error.to_string())
}

struct WasmPeerHistoryArchiveWriter {
    sink: js_sys::Function,
    guard: js_sys::Function,
    bytes: usize,
    objects: usize,
}

impl meta_mesh_core::history_capture::HistoryArchiveWriter for WasmPeerHistoryArchiveWriter {
    fn write(
        &mut self,
        object_id: &str,
        bytes: &[u8],
        binding: &meta_mesh_core::history_capture::HistoryArchiveObjectBinding,
    ) -> Result<(), String> {
        let current = self
            .guard
            .call0(&wasm_bindgen::JsValue::NULL)
            .map_err(|_| "History archive writer authority changed")?;
        if !current.is_undefined() {
            return Err("History archive writer guard must return no value".into());
        }
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .ok_or("History archive size overflow")?;
        self.objects = self
            .objects
            .checked_add(1)
            .ok_or("History archive object count overflow")?;
        if self.bytes > (512 * 1024 * 1024) || self.objects > 1_048_576 {
            return Err("History archive exceeds the bounded Native sink limit".into());
        }
        let result = self
            .sink
            .call3(
                &wasm_bindgen::JsValue::NULL,
                &wasm_bindgen::JsValue::from_str(object_id),
                &js_sys::Uint8Array::from(bytes),
                &wasm_bindgen::JsValue::from_str(&serde_json::to_string(binding).map_err(|error| error.to_string())?),
            )
            .map_err(|_| "History archive sink rejected object")?;
        if !result.is_undefined() {
            return Err("History archive sink must accept writes synchronously".into());
        }
        Ok(())
    }
}

pub fn prepare_history_archive<A: AppAuthority>(
    app: A,
    config: &str,
    checkpoint: &str,
    request: &str,
    sink: wasm_bindgen::JsValue,
    guard: wasm_bindgen::JsValue,
    now_ms: u64,
) -> Result<String, String>
where
    A::Error: std::fmt::Display,
{
    use wasm_bindgen::JsCast;
    let config = serde_json::from_str(config).map_err(|error| error.to_string())?;
    let request = serde_json::from_str(request).map_err(|error| error.to_string())?;
    let mut writer = WasmPeerHistoryArchiveWriter {
        sink: sink
            .dyn_into()
            .map_err(|_| "Archive sink is not callable")?,
        guard: guard
            .dyn_into()
            .map_err(|_| "Archive guard is not callable")?,
        bytes: 0,
        objects: 0,
    };
    let mut engine = WorkspaceEngine::restore(app, config, checkpoint.as_bytes(), now_ms)?;
    let result = engine.prepare_history_archive(request, &mut writer, now_ms)?;
    serde_json::to_string(&result).map_err(|error| error.to_string())
}

struct WasmCoveredArchiveReader {
    objects: js_sys::Map,
    guard: js_sys::Function,
    bytes: usize,
    count: usize,
}

impl meta_mesh_core::history_capture::HistoryArchiveEncryptedReader for WasmCoveredArchiveReader {
    fn ensure_current(&mut self) -> Result<(), String> {
        let result = self.guard.call0(&wasm_bindgen::JsValue::NULL).map_err(|_| "Archive authority changed")?;
        if !result.is_undefined() { return Err("Archive guard must return no value".into()); }
        Ok(())
    }
    fn download(&mut self, id: &str) -> Result<meta_mesh_core::history_archive_crypto::EncryptedHistoryArchiveObject, String> {
        self.ensure_current()?;
        let raw = self.objects.get(&wasm_bindgen::JsValue::from_str(id)).as_string().ok_or("Encrypted archive object is unavailable")?;
        self.bytes = self.bytes.checked_add(raw.len()).ok_or("Archive verification size overflow")?;
        self.count += 1;
        if self.bytes > 512 * 1024 * 1024 || self.count > 1_048_576 { return Err("Archive verification exceeds its bound".into()); }
        let value = serde_json::from_str(&raw).map_err(|_| "Invalid encrypted archive object")?;
        self.ensure_current()?;
        Ok(value)
    }
}

pub fn prepare_covered_history_archive<A: AppAuthority>(app: A, config: &str, checkpoint: &str, request: &str,
    coverage: &str, objects: wasm_bindgen::JsValue, guard: wasm_bindgen::JsValue, now_ms: u64) -> Result<String, String>
where A::Error: std::fmt::Display {
    use wasm_bindgen::JsCast;
    let config = serde_json::from_str(config).map_err(|error| error.to_string())?;
    let request = serde_json::from_str(request).map_err(|error| error.to_string())?;
    let coverage = serde_json::from_str(coverage).map_err(|error| error.to_string())?;
    let mut reader = WasmCoveredArchiveReader { objects: objects.dyn_into().map_err(|_| "Archive objects must be a Map")?,
        guard: guard.dyn_into().map_err(|_| "Archive guard is not callable")?, bytes: 0, count: 0 };
    let mut engine = WorkspaceEngine::restore(app, config, checkpoint.as_bytes(), now_ms)?;
    let result = engine.prepare_covered_history_archive(request, coverage, &mut reader, now_ms)?;
    serde_json::to_string(&result).map_err(|error| error.to_string())
}

/// Define the browser entry point in the application's policy cdylib.
/// The factory must return a fresh instance of the same AppAuthority used natively.
#[macro_export]
macro_rules! export_workspace_policy {
    ($factory:expr) => {
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = evaluateWorkspace)]
        pub fn evaluate_workspace(
            config: &str,
            initial_snapshot: &str,
            checkpoint: Option<String>,
            request: &str,
            now_ms: f64,
        ) -> Result<String, wasm_bindgen::JsValue> {
            if !(0.0..=9_007_199_254_740_991.0).contains(&now_ms) || now_ms.fract() != 0.0 {
                return Err(wasm_bindgen::JsValue::from_str("Invalid workspace clock"));
            }
            $crate::wasm::evaluate(
                ($factory)(),
                config,
                initial_snapshot,
                checkpoint.as_deref(),
                request,
                now_ms as u64,
            )
            .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = prepareWorkspaceArchive)]
        pub fn prepare_workspace_archive(
            config: &str, checkpoint: &str, request: &str,
            sink: wasm_bindgen::JsValue, guard: wasm_bindgen::JsValue, now_ms: f64,
        ) -> Result<String, wasm_bindgen::JsValue> {
            if !(0.0..=9_007_199_254_740_991.0).contains(&now_ms) || now_ms.fract() != 0.0 {
                return Err(wasm_bindgen::JsValue::from_str("Invalid workspace clock"));
            }
            $crate::wasm::prepare_history_archive(($factory)(), config, checkpoint, request, sink, guard, now_ms as u64)
                .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = prepareCoveredWorkspaceArchive)]
        pub fn prepare_covered_workspace_archive(
            config: &str, checkpoint: &str, request: &str, coverage: &str,
            objects: wasm_bindgen::JsValue, guard: wasm_bindgen::JsValue, now_ms: f64,
        ) -> Result<String, wasm_bindgen::JsValue> {
            if !(0.0..=9_007_199_254_740_991.0).contains(&now_ms) || now_ms.fract() != 0.0 {
                return Err(wasm_bindgen::JsValue::from_str("Invalid workspace clock"));
            }
            $crate::wasm::prepare_covered_history_archive(($factory)(), config, checkpoint, request, coverage, objects, guard, now_ms as u64)
                .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = prepareWorkspaceBlobOutboard, unchecked_return_type = "Promise<Uint8Array>")]
        pub fn prepare_workspace_blob_outboard(descriptor: String, read: wasm_bindgen::JsValue) -> wasm_bindgen::JsValue {
            $crate::wasm::prepare_peer_blob_outboard(descriptor, read)
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = encodeWorkspaceBlobProof)]
        pub fn encode_workspace_blob_proof(descriptor: &str, index: f64, plaintext: &[u8], outboard: &[u8])
            -> Result<Vec<u8>, wasm_bindgen::JsValue> {
            $crate::wasm::encode_peer_blob_proof(descriptor, index, plaintext, outboard)
        }

        #[wasm_bindgen::prelude::wasm_bindgen(js_name = decodeWorkspaceBlobProof)]
        pub fn decode_workspace_blob_proof(descriptor: &str, index: f64, proof: &[u8])
            -> Result<Vec<u8>, wasm_bindgen::JsValue> {
            $crate::wasm::decode_peer_blob_proof(descriptor, index, proof)
        }
    };
}

fn blob_descriptor(descriptor: &str) -> Result<BlobDescriptor, wasm_bindgen::JsValue> {
    serde_json::from_str(descriptor)
        .map_err(|error| wasm_bindgen::JsValue::from_str(&error.to_string()))
}

fn blob_index(index: f64) -> Result<u64, wasm_bindgen::JsValue> {
    if !(0.0..=9_007_199_254_740_991.0).contains(&index) || index.fract() != 0.0 {
        return Err(wasm_bindgen::JsValue::from_str("Invalid blob chunk index"));
    }
    Ok(index as u64)
}

pub fn decode_peer_blob_proof(
    descriptor: &str,
    index: f64,
    proof: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsValue> {
    meta_mesh_core::blob::bao::decode_peer_chunk(
        &blob_descriptor(descriptor)?,
        blob_index(index)?,
        proof,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
}

pub fn encode_peer_blob_proof(
    descriptor: &str,
    index: f64,
    plaintext: &[u8],
    outboard: &[u8],
) -> Result<Vec<u8>, wasm_bindgen::JsValue> {
    meta_mesh_core::blob::bao::encode_peer_chunk(
        &blob_descriptor(descriptor)?,
        blob_index(index)?,
        plaintext,
        outboard,
    )
    .map_err(|error| wasm_bindgen::JsValue::from_str(&error))
}

pub fn prepare_peer_blob_outboard(
    descriptor: String,
    read: wasm_bindgen::JsValue,
) -> wasm_bindgen::JsValue {
    use bao_tree::{BaoTree, io::outboard::PreOrderMemOutboard};
    use wasm_bindgen::{JsCast, JsValue};

    wasm_bindgen_futures::future_to_promise(async move {
        let descriptor = blob_descriptor(&descriptor)?;
        let root = descriptor
            .validate()
            .map_err(|error| JsValue::from_str(&error))?;
        let tree = BaoTree::new(descriptor.size, meta_mesh_core::blob::bao::PEER_BLOCK_SIZE);
        let len = usize::try_from(tree.outboard_size())
            .map_err(|_| JsValue::from_str("Bao outboard is too large"))?;
        let mut data = Vec::new();
        data.try_reserve_exact(len)
            .map_err(|_| JsValue::from_str("Cannot allocate Bao outboard"))?;
        data.resize(len, 0);
        let mut outboard = PreOrderMemOutboard { root, tree, data };
        let read = read.dyn_into::<js_sys::Function>()?;
        let actual = bao_tree::io::fsm::outboard(JsBlobReader(read), tree, &mut outboard)
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        if actual != root {
            return Err(JsValue::from_str("Blob content does not match descriptor"));
        }
        Ok(js_sys::Uint8Array::from(outboard.data.as_slice()).into())
    })
    .into()
}

struct JsBlobReader(js_sys::Function);

impl iroh_io::AsyncStreamReader for JsBlobReader {
    async fn read_bytes(&mut self, len: usize) -> std::io::Result<bytes::Bytes> {
        use wasm_bindgen::{JsCast, JsValue};
        let io = |error: JsValue| {
            std::io::Error::other(
                error
                    .as_string()
                    .unwrap_or_else(|| "Could not read the blob".into()),
            )
        };
        let value = self
            .0
            .call1(&JsValue::NULL, &JsValue::from_f64(len as f64))
            .map_err(io)?;
        let value = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&value))
            .await
            .map_err(io)?;
        let array = value.dyn_into::<js_sys::Uint8Array>().map_err(io)?;
        if array.length() as usize != len {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(bytes::Bytes::from(array.to_vec()))
    }

    async fn read<const N: usize>(&mut self) -> std::io::Result<[u8; N]> {
        let mut output = [0; N];
        output.copy_from_slice(&<Self as iroh_io::AsyncStreamReader>::read_bytes(self, N).await?);
        Ok(output)
    }
}
