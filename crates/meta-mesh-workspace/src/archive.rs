use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    ScopeAuthoritySnapshot, WorkspaceWriteAuthorizationSnapshot, canonicalize_json,
    causal_admission::CausalAdmissionInput,
    history_baseline::{
        HistoryBaselineParent, HistoryBaselinePayload, VerifiedReceivedHistoryBaseline,
        verify_peer_history_frontier,
        verify_received_owner_attested_peer_history_baseline_with_policy,
    },
    history_capture::{
        HistoryArchiveEncryptedReader, HistoryArchivePlaintextReader, HistoryArchiveWriter, HistoryOriginalEvidence, VerifiedHistoryArchiveCapture,
        capture_workspace_history, history_control_value,
    },
    history_archive_crypto::HistoryArchiveEncryptionScope,
    history_archive_coverage::{HistoryArchiveCoverageAuthority, HistoryArchiveCoverageProof},
    history_locator::HistoryArchiveLocatorRoot,
    history_preparation::{HistoryPreparationSigner, prepare_workspace_history_with_content},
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

pub(crate) struct BaselineIdentity {
    pub(crate) id: String,
    pub(crate) genesis_hash: String,
}

impl From<&HistoryBaselinePayload> for BaselineIdentity {
    fn from(payload: &HistoryBaselinePayload) -> Self {
        Self {
            id: payload.baseline_id.clone(),
            genesis_hash: payload.genesis_hash.clone(),
        }
    }
}

impl HistoryBaseline {
    pub(crate) fn payload(&self) -> Result<HistoryBaselinePayload, String> {
        let envelope: meta_mesh_core::history_baseline::HistoryBaselineEnvelope =
            serde_json::from_slice(&self.signed).map_err(|error| error.to_string())?;
        Ok(envelope.payload)
    }

    /// The local checkpoint already contains a verified baseline. Read its
    /// identity without opening archive objects or replaying the lineage.
    pub(crate) fn persisted_identity(
        &self,
        workspace: &str,
        trust: &ScopeAuthoritySnapshot,
    ) -> Result<BaselineIdentity, String> {
        let payload = self.payload()?;
        let genesis = &payload
            .scope_authority
            .as_ref()
            .ok_or("Persisted history baseline has no scope authority")?
            .genesis
            .payload;
        let pinned = &trust.genesis.payload;
        if payload.workspace_id != workspace
            || genesis.scope_id != workspace
            || pinned.scope_id != workspace
            || genesis.creator.person_id != pinned.creator.person_id
            || genesis.creator.public_key != pinned.creator.public_key
        {
            return Err("Workspace archive is outside the pinned scope".into());
        }
        Ok((&payload).into())
    }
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
    pub(crate) fn identity(&self) -> Option<BaselineIdentity> {
        self.verified()
            .map(|basis| (&basis.envelope().payload).into())
    }

    pub(crate) fn restore(
        packages: &[HistoryBaseline],
        trust: Option<&ScopeAuthoritySnapshot>,
        policy: &'static str,
    ) -> Result<Self, String> {
        let mut archive = Self::default();
        archive.extend(packages, trust, policy)?;
        Ok(archive)
    }

    pub(crate) fn extend(
        &mut self,
        packages: &[HistoryBaseline],
        trust: Option<&ScopeAuthoritySnapshot>,
        policy: &'static str,
    ) -> Result<(), String> {
        for package in packages {
            *self = self.append(package, trust, policy)?;
        }
        Ok(())
    }

    pub(crate) fn append(
        &self,
        package: &HistoryBaseline,
        trust: Option<&ScopeAuthoritySnapshot>,
        policy: &'static str,
    ) -> Result<Self, String> {
        let scope = trust.ok_or("History baseline requires a pinned scope authority")?;
        let verified = verify_received_owner_attested_peer_history_baseline_with_policy(
            &package.signed,
            &package.document,
            scope,
            self.verified(),
            &mut ArchiveReader(&package.objects),
            policy,
        )?;
        Ok(Self(Some(verified)))
    }

    pub(crate) fn verified(&self) -> Option<&VerifiedReceivedHistoryBaseline> {
        self.0.as_ref()
    }

    pub(crate) fn list_entity_changes(
        &self, package: &HistoryBaseline, entity: &str,
    ) -> Result<Vec<meta_mesh_core::history_capture::HistoryCapturedChange>, String> {
        let basis = self.verified().ok_or("History baseline is unavailable")?;
        meta_mesh_core::history_capture::list_archived_peer_entity_changes(basis, entity, &mut ArchiveReader(&package.objects))
    }

    pub(crate) fn read_entity_version(
        &self, package: &HistoryBaseline, entity: &str, hash: &str, entity_map: Option<&str>,
    ) -> Result<meta_mesh_core::history_capture::VerifiedArchivedEntityVersion, String> {
        let basis = self.verified().ok_or("History baseline is unavailable")?;
        meta_mesh_core::history_capture::read_archived_peer_entity_version(
            basis, entity, hash, &mut ArchiveReader(&package.objects), entity_map,
        )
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryArchiveRequest {
    pub snapshot: WorkspaceWriteAuthorizationSnapshot,
    pub signer: HistoryPreparationSigner,
    pub heads: Vec<String>,
    pub previous_baseline_id: Option<String>,
    pub transition_id: String,
    pub entity_map: Option<String>,
}

#[derive(Serialize)]
pub struct PreparedHistoryArchive {
    pub proposal: HistoryBaselinePayload,
    #[serde(with = "encoded_bytes")]
    pub document: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryArchiveCoverageRequest {
    pub scope: HistoryArchiveStorageScope,
    pub locator: HistoryArchiveLocatorRoot,
    pub authority: HistoryArchiveCoverageAuthority,
    pub data_transition_id: String,
    pub directory_transition_id: String,
    pub data_receipt: serde_json::Value,
    pub directory_receipt: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryArchiveStorageScope {
    pub scope_id: String,
    pub key_epoch: u64,
    pub key: Vec<u8>,
}

impl<A: crate::AppAuthority> crate::WorkspaceEngine<A>
where
    A::Error: std::fmt::Display,
{
    /// Prepare an owner-attested archive from the same signed graph used for delivery.
    pub fn prepare_history_archive(
        &mut self,
        request: HistoryArchiveRequest,
        writer: &mut impl HistoryArchiveWriter,
        now_ms: u64,
    ) -> Result<PreparedHistoryArchive, String> {
        let (capture, transition_id) = self.capture_history_archive(request, now_ms)?;
        let rebase = capture.preparation().rebase(capture.history_epoch(), &transition_id)?;
        let previous = Self::load_archive(&self.archive, &self.state, &self.config, self.app.policy_id())?.verified();
        let parent = previous.map(VerifiedReceivedHistoryBaseline::proposal_parent);
        let parent = parent.as_ref().map_or(HistoryBaselineParent::Initial, HistoryBaselineParent::Previous);
        let scope = self.config.archive_authority.as_ref().ok_or("Archive requires its signed scope authority")?;
        let proposal = capture.propose_peer_history_baseline(&rebase, parent, scope, writer)?;
        Ok(PreparedHistoryArchive { proposal: proposal.payload().clone(), document: rebase.document().to_vec() })
    }

    /// Bind an exact encrypted locator and service receipts to the captured history before signing.
    pub fn prepare_covered_history_archive(
        &mut self, request: HistoryArchiveRequest, coverage: HistoryArchiveCoverageRequest,
        reader: &mut impl HistoryArchiveEncryptedReader, now_ms: u64,
    ) -> Result<PreparedHistoryArchive, String> {
        let (capture, transition_id) = self.capture_history_archive(request, now_ms)?;
        if transition_id != coverage.data_transition_id { return Err("Archive coverage transition changed".into()); }
        let scope = HistoryArchiveEncryptionScope { scope_id: coverage.scope.scope_id, key_epoch: coverage.scope.key_epoch,
            key: coverage.scope.key.try_into().map_err(|_| "Invalid archive encryption key")? };
        let storage = capture.verify_storage_directory(&scope, &coverage.locator, reader)?;
        let data_receipt = serde_json::to_vec(&coverage.data_receipt).map_err(|error| error.to_string())?;
        let directory_receipt = serde_json::to_vec(&coverage.directory_receipt).map_err(|error| error.to_string())?;
        let verified = storage.verify_coverage(&coverage.authority, HistoryArchiveCoverageProof {
            data_transition_id: &coverage.data_transition_id, directory_transition_id: &coverage.directory_transition_id,
            data_receipt: &data_receipt, directory_receipt: &directory_receipt,
        })?;
        let rebase = capture.preparation().rebase(capture.history_epoch(), &transition_id)?;
        let basis = capture.bind_rebase(&rebase, &verified)?;
        let previous = Self::load_archive(&self.archive, &self.state, &self.config, self.app.policy_id())?.verified();
        let parent = previous.map(VerifiedReceivedHistoryBaseline::proposal_parent);
        let parent = parent.as_ref().map_or(HistoryBaselineParent::Initial, HistoryBaselineParent::Previous);
        let scope = self.config.archive_authority.as_ref().ok_or("Archive requires its signed scope authority")?;
        let proposal = basis.propose_owner_attested_baseline(parent, scope)?;
        Ok(PreparedHistoryArchive { proposal: proposal.payload().clone(), document: rebase.document().to_vec() })
    }

    fn capture_history_archive(&mut self, request: HistoryArchiveRequest, now_ms: u64)
        -> Result<(VerifiedHistoryArchiveCapture, String), String> {
        self.ensure_writable()?;
        if !self.state.replica.is_fully_admitted()? {
            return Err("Workspace history has unresolved or unadmitted changes".into());
        }
        let HistoryArchiveRequest {
            mut snapshot,
            signer,
            heads,
            previous_baseline_id,
            transition_id,
            entity_map,
        } = request;
        if snapshot.workspace_id != self.workspace_id()
            || self.history_baseline_id() != previous_baseline_id.as_deref()
        {
            return Err("Workspace archive source or previous baseline changed".into());
        }
        if self.config.archive_authority.is_none() { return Err("Archive requires its signed scope authority".into()); }
        let basis = Self::load_archive(
            &self.archive,
            &self.state,
            &self.config,
            self.app.policy_id(),
        )?
        .verified();
        let epoch = basis.map_or(1, |basis| basis.envelope().payload.history_epoch + 1);
        snapshot
            .document
            .clone_from(&self.state.replica.snapshot.document);
        let source = CausalAdmissionInput {
            snapshot,
            records: self.state.replica.retained_proofs().to_vec(),
            pending_change_bytes: vec![],
            now_ms: now_ms.into(),
        };
        let originals = HistoryOriginalEvidence {
            control_json: canonicalize_json(&history_control_value(&source.snapshot)?)?
                .into_bytes(),
            authorization_json: source
                .records
                .iter()
                .map(|record| {
                    let value = serde_json::to_value(record).map_err(|error| error.to_string())?;
                    Ok(canonicalize_json(&value)?.into_bytes())
                })
                .collect::<Result<_, String>>()?,
        };
        let prepared = prepare_workspace_history_with_content(
            source,
            signer,
            basis,
            self.app.policy_versions(),
            self.app.admission_content(),
        )?;
        if prepared.source_heads() != heads.as_slice() {
            return Err("The board changed during history preparation. Try again.".into());
        }
        let capture = capture_workspace_history(prepared, epoch, originals)?
            .with_legacy_entity_map(entity_map)?;
        Ok((capture, transition_id))
    }
}
