use std::collections::BTreeMap;

use meta_mesh_core::{
    ScopeAuthoritySnapshot,
    history_baseline::{
        VerifiedReceivedHistoryBaseline,
        verify_received_owner_attested_peer_history_baseline_with_policy,
    },
    history_capture::HistoryArchivePlaintextReader,
};
use serde::{Deserialize, Serialize};

/// Bytes read from an archive source. Core verifies the signed lineage,
/// compact document and referenced plaintext before activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryBaseline {
    pub signed: Vec<u8>,
    pub document: Vec<u8>,
    pub objects: BTreeMap<String, Vec<u8>>,
}

struct ArchiveReader<'a>(&'a BTreeMap<String, Vec<u8>>);

impl HistoryArchivePlaintextReader for ArchiveReader<'_> {
    fn ensure_current(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn read(&mut self, object_id: &str) -> Result<Vec<u8>, String> {
        self.0
            .get(object_id)
            .cloned()
            .ok_or_else(|| format!("History archive object unavailable: {object_id}"))
    }
}

#[derive(Default)]
pub(crate) struct Archive(Option<VerifiedReceivedHistoryBaseline>);

impl Archive {
    pub(crate) fn restore(
        packages: &[HistoryBaseline],
        trust: Option<&ScopeAuthoritySnapshot>,
        policy: &'static str,
    ) -> Result<Self, String> {
        let mut archive = Self::default();
        for package in packages {
            let scope = trust.ok_or("History baseline requires a pinned scope authority")?;
            archive.0 = Some(
                verify_received_owner_attested_peer_history_baseline_with_policy(
                    &package.signed,
                    &package.document,
                    scope,
                    archive.0.as_ref(),
                    &mut ArchiveReader(&package.objects),
                    policy,
                )?,
            );
        }
        Ok(archive)
    }

    pub(crate) fn verified(&self) -> Option<&VerifiedReceivedHistoryBaseline> {
        self.0.as_ref()
    }
}
