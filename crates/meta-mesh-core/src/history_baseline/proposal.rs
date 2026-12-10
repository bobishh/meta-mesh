use super::*;
use crate::{
    authority::MAX_WORKSPACE_HEADS,
    causal_admission::CausalAdmissionStatus,
    history_archive::{MAX_HISTORY_ARCHIVE_INTEGER, history_archive_object_id},
    history_capture::history_control_value,
};
use automerge::AutoCommit;
use serde_json::Value;

pub(super) fn prepare_owner_attested<'a>(
    basis: &'a VerifiedHistoryBasisArchive<'a>,
    parent: HistoryBaselineParent<'_>,
    scope_authority: &crate::ScopeAuthoritySnapshot,
) -> Result<HistoryBaselineProposal<'a>, String> {
    let mut proposal = prepare(basis, parent)?;
    attest_owner(&mut proposal, scope_authority)?;
    Ok(proposal)
}

pub(super) fn prepare_peer<'a>(
    capture: &'a VerifiedHistoryArchiveCapture,
    rebase: &'a VerifiedHistoryRebase,
    parent: HistoryBaselineParent<'_>,
    scope_authority: &crate::ScopeAuthoritySnapshot,
    writer: &mut impl HistoryArchiveWriter,
) -> Result<HistoryBaselineProposal<'a>, String> {
    let preparation = capture.preparation();
    if rebase.admission_revision() != preparation.admission_revision()
        || rebase.authority_revision() != preparation.authority_digest()
        || rebase.history_epoch() != capture.history_epoch()
        || rebase.signer() != preparation.signer()
    {
        return Err("Native basis and archive do not share exact source and preparation".into());
    }
    let archive = capture.write_catalogue(writer)?;
    let mut proposal = prepare_payload(capture, rebase, parent, archive)?;
    attest_owner(&mut proposal, scope_authority)?;
    Ok(proposal)
}

fn attest_owner(
    proposal: &mut HistoryBaselineProposal<'_>,
    scope_authority: &crate::ScopeAuthoritySnapshot,
) -> Result<(), String> {
    let validated = crate::validate_scope_authority(scope_authority)?;
    let preparation = proposal.capture.preparation();
    let owner = preparation.owner();
    if validated.scope_id != preparation.source().snapshot.workspace_id
        || validated.controller.person_id != owner.person_id
        || validated.controller.public_key != owner.public_key
    {
        return Err("Current scope controller does not match the prepared workspace Owner".into());
    }
    proposal.payload.version = 2;
    proposal.payload.required_reader_capability = HISTORY_BASELINE_CAPABILITY.into();
    proposal.payload.required_writer_capability = HISTORY_BASELINE_CAPABILITY.into();
    proposal.payload.scope_authority = Some(scope_authority.clone());
    proposal.payload.scope_control_epoch = Some(validated.control_epoch);
    proposal.payload.current_control = Some(history_control_value(&preparation.source().snapshot)?);
    refresh_baseline_id(&mut proposal.payload)?;
    let envelope_bound = HistoryBaselineEnvelope {
        signer_key_id: proposal.payload.device_id.clone(),
        payload: proposal.payload.clone(),
        signature: "A".repeat(86),
    };
    if serde_json::to_vec(&envelope_bound)
        .map_err(|_| "Invalid baseline payload encoding")?
        .len()
        > MAX_ATTESTED_HISTORY_BASELINE_BYTES
    {
        return Err("Owner-attested history baseline exceeds preparation limit".into());
    }
    Ok(())
}

fn refresh_baseline_id(payload: &mut HistoryBaselinePayload) -> Result<(), String> {
    payload.baseline_id.clear();
    let mut unsigned =
        serde_json::to_value(&*payload).map_err(|_| "Invalid baseline payload encoding")?;
    unsigned
        .as_object_mut()
        .ok_or("Invalid baseline payload encoding")?
        .remove("baselineId");
    payload.baseline_id =
        history_archive_object_id(crate::canonicalize_json(&unsigned)?.as_bytes());
    Ok(())
}

pub(super) fn prepare<'a>(
    basis: &'a VerifiedHistoryBasisArchive<'a>,
    parent: HistoryBaselineParent<'_>,
) -> Result<HistoryBaselineProposal<'a>, String> {
    let coverage = basis.coverage();
    let mut proposal = prepare_payload(
        basis.capture(),
        basis.rebase(),
        parent,
        coverage.catalogue().clone(),
    )?;
    proposal.payload.locator_root = Some(coverage.locator_root().clone());
    proposal.payload.storage = Some(HistoryBaselineStorage {
        authority: coverage.authority().clone(),
        key_epoch: coverage.key_epoch(),
        key_digest: coverage.key_digest().into(),
        data_transition_id: coverage.data_transition_id().into(),
        directory_transition_id: coverage.directory_transition_id().into(),
        data_receipt: coverage.data_receipt().clone(),
        directory_receipt: coverage.directory_receipt().clone(),
    });
    refresh_baseline_id(&mut proposal.payload)?;
    let envelope_bound = HistoryBaselineEnvelope {
        signer_key_id: proposal.payload.device_id.clone(),
        payload: proposal.payload.clone(),
        signature: "A".repeat(86),
    };
    if serde_json::to_vec(&envelope_bound)
        .map_err(|_| "Invalid baseline payload encoding")?
        .len()
        > MAX_HISTORY_BASELINE_BYTES
    {
        return Err("History baseline envelope exceeds preparation limit".into());
    }
    Ok(proposal)
}

fn prepare_payload<'a>(
    capture: &'a VerifiedHistoryArchiveCapture,
    rebase: &'a VerifiedHistoryRebase,
    parent: HistoryBaselineParent<'_>,
    archive: HistoryArchiveCatalogue,
) -> Result<HistoryBaselineProposal<'a>, String> {
    let preparation = capture.preparation();
    let source = &preparation.source().snapshot;
    let control_epoch = source
        .ownership_transfers
        .iter()
        .map(|record| record.payload.epoch)
        .chain(
            source
                .succession_claims
                .iter()
                .map(|record| record.payload.epoch),
        )
        .chain(std::iter::once(source.genesis_epoch))
        .max()
        .unwrap();
    if control_epoch == 0 || control_epoch > MAX_HISTORY_ARCHIVE_INTEGER {
        return Err("Invalid history baseline control epoch".into());
    }
    let previous_baseline_id = match parent {
        HistoryBaselineParent::Initial => {
            if rebase.history_epoch() != 1 {
                return Err("Initial history baseline must use epoch one".into());
            }
            None
        }
        HistoryBaselineParent::Previous(previous) => {
            let p = &previous.envelope.payload;
            if p.workspace_id != source.workspace_id
                || p.history_epoch.checked_add(1) != Some(rebase.history_epoch())
                || p.control_epoch > control_epoch
                || !preserves_control(&previous.control, &history_control_value(source)?)
                || !preparation.admission().decisions.iter().any(|decision| {
                    decision.hash == p.genesis_hash
                        && matches!(decision.status, CausalAdmissionStatus::Admitted { .. })
                })
            {
                return Err(
                    "History baseline parent, authority or admitted lineage changed".into(),
                );
            }
            Some(p.baseline_id.clone())
        }
    };
    let mut admitted = AutoCommit::load(&preparation.admission().authorized_document)
        .map_err(|_| "Invalid admitted history baseline source")?;
    let mut admitted_heads = admitted
        .get_heads()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    admitted_heads.sort_unstable();
    if preparation.source_heads().len() > MAX_WORKSPACE_HEADS
        || admitted_heads.len() > MAX_WORKSPACE_HEADS
    {
        return Err("History baseline frontier exceeds preparation limit".into());
    }
    let payload = HistoryBaselinePayload {
        kind: "workspace-history-baseline".into(),
        version: 1,
        workspace_id: source.workspace_id.clone(),
        baseline_id: String::new(),
        history_epoch: rebase.history_epoch(),
        control_epoch,
        previous_baseline_id,
        transition_id: rebase.transition_id().into(),
        source_heads: preparation.source_heads().to_vec(),
        admitted_heads,
        admission_policy: preparation.admission_policy().into(),
        admission_revision: preparation.admission_revision().into(),
        authority_revision: preparation.authority_digest().into(),
        person_id: preparation.signer().person_id.clone(),
        device_id: preparation.signer().device_id.clone(),
        certificates: preparation.signer().certificates.clone(),
        state_digest: rebase.state_digest().into(),
        document_digest: rebase.document_digest().into(),
        genesis_hash: rebase.genesis_hash().into(),
        archive,
        locator_root: None,
        storage: None,
        required_reader_capability: HISTORY_BASELINE_LEGACY_CAPABILITY.into(),
        required_writer_capability: HISTORY_BASELINE_LEGACY_CAPABILITY.into(),
        scope_authority: None,
        scope_control_epoch: None,
        current_control: None,
    };
    Ok(HistoryBaselineProposal {
        capture,
        rebase,
        payload,
    })
}

// These values are derived from verified typed snapshots, never arbitrary host JSON.
pub(super) fn preserves_control(previous: &Value, current: &Value) -> bool {
    if previous["workspaceId"] != current["workspaceId"]
        || previous["genesisEpoch"] != current["genesisEpoch"]
        || previous["genesisOwner"]["personId"] != current["genesisOwner"]["personId"]
        || previous["genesisOwner"]["publicKey"] != current["genesisOwner"]["publicKey"]
    {
        return false;
    }
    for name in [
        "ownershipTransfers",
        "successionClaims",
        "revocations",
        "deviceRevocations",
        "departures",
    ] {
        let Some(old) = previous[name].as_array() else {
            return false;
        };
        let Some(new) = current[name].as_array() else {
            return false;
        };
        if !old.iter().all(|record| {
            new.iter().any(|candidate| {
                let authority = match name {
                    "deviceRevocations" => Some("signer"),
                    "departures" => Some("authority"),
                    _ => None,
                };
                if let Some(authority) = authority {
                    record["record"] == candidate["record"]
                        && record[authority]["personId"] == candidate[authority]["personId"]
                        && record[authority]["publicKey"] == candidate[authority]["publicKey"]
                } else {
                    record == candidate
                }
            })
        }) {
            return false;
        }
    }
    true
}
