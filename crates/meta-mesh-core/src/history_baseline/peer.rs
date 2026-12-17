//! Owner authority admission from an authorized encrypted peer channel.
//! Plaintext paths verify signed content, with public storage receipts for encrypted archives.
use super::{
    VerifiedReceivedHistoryBaseline,
    receive::{verify_owner_attested_core, verify_received_receipt},
};
use crate::causal_admission::CausalAdmissionStatus;
use crate::history_capture::{
    HistoryArchiveBytesReference, HistoryArchivePlaintextReader, HistoryCapturedChange,
    source::{BoundedSource, HistoryArchiveSource, PlaintextSource, index_record},
};

pub fn verify_received_owner_attested_peer_history_baseline(
    signed_json: &[u8],
    baseline_document: &[u8],
    trusted_scope_authority: &crate::ScopeAuthoritySnapshot,
    previous: Option<&VerifiedReceivedHistoryBaseline>,
    reader: &mut impl HistoryArchivePlaintextReader,
) -> Result<VerifiedReceivedHistoryBaseline, String> {
    verify_peer_history_baseline(
        signed_json,
        baseline_document,
        trusted_scope_authority,
        previous,
        reader,
        None,
    )
}

/// Verify a peer archive using the application policy ID pinned by the receiver.
pub fn verify_received_owner_attested_peer_history_baseline_with_policy(
    signed_json: &[u8],
    baseline_document: &[u8],
    trusted_scope_authority: &crate::ScopeAuthoritySnapshot,
    previous: Option<&VerifiedReceivedHistoryBaseline>,
    reader: &mut impl HistoryArchivePlaintextReader,
    policy_id: &str,
) -> Result<VerifiedReceivedHistoryBaseline, String> {
    if !super::legacy_admission_policy_supported(policy_id) {
        crate::history_preparation::validate_application_policy_id(policy_id)?;
    }
    verify_peer_history_baseline(
        signed_json,
        baseline_document,
        trusted_scope_authority,
        previous,
        reader,
        Some(policy_id),
    )
}

fn verify_peer_history_baseline(
    signed_json: &[u8],
    baseline_document: &[u8],
    trusted_scope_authority: &crate::ScopeAuthoritySnapshot,
    previous: Option<&VerifiedReceivedHistoryBaseline>,
    reader: &mut impl HistoryArchivePlaintextReader,
    policy_id: Option<&str>,
) -> Result<VerifiedReceivedHistoryBaseline, String> {
    reader.ensure_current()?;
    let received = verify_owner_attested_core(
        signed_json,
        baseline_document,
        trusted_scope_authority,
        previous,
        policy_id,
    )?;
    let payload = &received.envelope().payload;
    if payload.storage.is_some() {
        let (storage, locator) = payload.storage_binding()?;
        // The signed storage receipts do not assert this plaintext's correspondence.
        verify_received_receipt(
            &storage.data_receipt,
            &storage.authority,
            &storage.data_receipt.payload.archive_root_id,
            &storage.data_transition_id,
        )?;
        verify_received_receipt(
            &storage.directory_receipt,
            &storage.authority,
            &locator.root.ciphertext_id,
            &storage.directory_transition_id,
        )?;
    }
    let mut plaintext = PlaintextSource { reader };
    let mut source = BoundedSource::new(&mut plaintext, 64 * 1024 * 1024, 16_384);
    let catalogue = &payload.archive;
    for (key, maximum) in [
        ("control", 64 * 1024 * 1024),
        ("document", 256 * 1024 * 1024),
    ] {
        let raw = index_record(&catalogue.context, &catalogue.root, key, &mut source)?;
        let reference: HistoryArchiveBytesReference =
            serde_json::from_slice(&raw).map_err(|_| "Invalid peer archive source reference")?;
        if reference.kind != "workspace-history-bytes"
            || reference.version != 1
            || reference.byte_length > maximum
            || reference.part_count != reference.byte_length.div_ceil(256 * 1024)
            || reference.root.count != reference.part_count
        {
            return Err("Peer archive source reference exceeds its signed bounds".into());
        }
    }
    verify_frontier_records(
        &received,
        payload.source_heads.iter().chain(
            catalogue
                .source_genesis
                .iter()
                .filter(|hash| !payload.source_heads.contains(hash)),
        ),
        &mut source,
    )?;
    source.ensure_current()?;
    Ok(received)
}

/// Check that the signed archive retains the receiver's current frontier.
/// A compact baseline may cover a device that missed the latest source changes.
pub fn verify_peer_history_frontier(
    basis: &VerifiedReceivedHistoryBaseline,
    heads: &[String],
    reader: &mut impl HistoryArchivePlaintextReader,
) -> Result<(), String> {
    if heads.len() > 256
        || heads
            .iter()
            .any(|head| head.len() != 64 || !head.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err("Workspace archive source frontier is invalid".into());
    }
    reader.ensure_current()?;
    let mut plaintext = PlaintextSource { reader };
    let mut source = BoundedSource::new(&mut plaintext, 64 * 1024 * 1024, 16_384);
    verify_frontier_records(basis, heads.iter(), &mut source)?;
    source.ensure_current()
}

fn verify_frontier_records<'a>(
    basis: &VerifiedReceivedHistoryBaseline,
    heads: impl Iterator<Item = &'a String>,
    source: &mut impl HistoryArchiveSource,
) -> Result<(), String> {
    let payload = &basis.envelope().payload;
    let catalogue = &payload.archive;
    for hash in heads {
        let raw = index_record(
            &catalogue.context,
            &catalogue.root,
            &format!("change/{hash}"),
            source,
        )?;
        let record: HistoryCapturedChange =
            serde_json::from_slice(&raw).map_err(|_| "Invalid peer source frontier record")?;
        if record.kind != "workspace-history-archive-record"
            || record.version != 1
            || record.hash != *hash
            || record.workspace_id != payload.workspace_id
            || record.history_epoch != payload.history_epoch
            || record.admission_revision != catalogue.admission_revision
            || record.authority_revision != catalogue.authority_revision
            || record.capture_revision != catalogue.capture_revision
            || record.admission_policy != payload.admission_policy
            || catalogue.source_genesis.as_ref() == Some(hash)
                && (record.dependency_count != 0
                    || !matches!(record.observation, CausalAdmissionStatus::Admitted { .. }))
        {
            return Err("Peer archive does not cover the signed original source frontier".into());
        }
    }
    Ok(())
}
