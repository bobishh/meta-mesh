use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    ScopeAuthoritySnapshot,
    history_baseline::{
        VerifiedReceivedHistoryBaseline, verify_peer_history_frontier,
        verify_received_owner_attested_peer_history_baseline_with_policy,
    },
    history_capture::HistoryArchivePlaintextReader,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

/// Bytes read from an archive source. Core verifies the signed lineage,
/// compact document and referenced plaintext before activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryBaseline {
    #[serde(with = "encoded_bytes")]
    pub signed: Vec<u8>,
    #[serde(with = "encoded_bytes")]
    pub document: Vec<u8>,
    #[serde(with = "encoded_objects")]
    pub objects: BTreeMap<String, Vec<u8>>,
}

mod encoded_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        BASE64
            .decode(String::deserialize(deserializer)?)
            .map_err(D::Error::custom)
    }
}

mod encoded_objects {
    use super::*;

    pub fn serialize<S: Serializer>(
        objects: &BTreeMap<String, Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        objects
            .iter()
            .map(|(id, bytes)| (id, BASE64.encode(bytes)))
            .collect::<BTreeMap<_, _>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        BTreeMap::<String, String>::deserialize(deserializer)?
            .into_iter()
            .map(|(id, bytes)| {
                BASE64
                    .decode(bytes)
                    .map(|decoded| (id, decoded))
                    .map_err(D::Error::custom)
            })
            .collect()
    }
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

    pub(crate) fn verify_frontier(
        &self,
        heads: &[String],
        package: &HistoryBaseline,
    ) -> Result<(), String> {
        let basis = self.verified().ok_or("History baseline is unavailable")?;
        verify_peer_history_frontier(basis, heads, &mut ArchiveReader(&package.objects))
    }
}
