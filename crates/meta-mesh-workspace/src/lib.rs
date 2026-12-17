//! Durable workspace replication. The host checkpoints successful transitions
//! before performing their effects and supplies authenticated transport endpoints.

mod archive;
mod catalog;
mod mirror;
mod member_evidence;
mod pairing;
mod replica;
#[cfg(feature = "wasm")]
pub mod wasm;

use std::{collections::{BTreeMap, BTreeSet}, ops::Bound, sync::OnceLock};

use automerge::{ActorId, AutoCommit, Change, ChangeHash, transaction::CommitOptions};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    DEFAULT_SIGNATURE_DOMAIN, WorkspaceAuthority, WorkspaceChangeAuthorizationPayload,
    WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer,
    authority::{WorkspaceDeparture, verify_workspace_departure},
    authorization::admit_workspace_change_candidate,
    blob::{
        BLOB_CHUNK_BYTES, BlobDescriptor, derive_rusty_blob_chunk, encrypt_blob_chunk,
        range::BlobRange,
    },
    causal_admission::{CausalAdmissionDecision, CausalAdmissionPlan, CausalAdmissionStatus},
    public_key_from_seed, public_key_id, sign_json_envelope,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use archive::{HistoryArchiveRequest, HistoryBaseline, PreparedHistoryArchive};
pub use meta_mesh_core::AppAuthority;
pub use mirror::{BlindObject, MirrorScope};
pub use pairing::KeeperPolicy;
pub use replica::Changes;

use archive::{Archive, BaselineIdentity};
use catalog::Delivery;
use mirror::{BlobUpload, Mirror, MirrorRecord, MirrorUpload};
use pairing::KeeperPairing;
use replica::Replica;

const POLL_MS: u64 = 10_000;
const MAX_ARCHIVE_ROUTE_BYTES: usize = 256 * 1024;

/// Trusted workspace configuration from joining or creating the workspace.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub local_device: String,
    pub local_person: String,
    pub local_access_epoch: u64,
    pub local_grant: Option<LocalGrantBinding>,
    pub mirror: Option<MirrorScope>,
    pub archive_authority: Option<meta_mesh_core::ScopeAuthoritySnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalGrantBinding { pub hash: String, pub role: meta_mesh_core::WorkspaceRole, pub epoch: u64 }

/// Derive checkpoint provenance from a signed grant after peer admission.
pub fn grant_binding(value: &Value) -> Result<LocalGrantBinding, String> {
    let grant: meta_mesh_core::WorkspaceGrant = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
    let canonical = meta_mesh_core::identity::canonicalize_json(value)?;
    Ok(LocalGrantBinding { hash: BASE64.encode(Sha256::digest(canonical.as_bytes())), role: grant.payload.role, epoch: grant.payload.effective_access_epoch() })
}

#[derive(Clone, Serialize, Deserialize)]
struct Checkpoint {
    policy: String,
    replica: Replica,
    delivery: Delivery,
    mirror: Mirror,
    pending_mirror: BTreeSet<String>,
    baselines: Vec<HistoryBaseline>,
    departure: Option<(String, WorkspaceDeparture)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    departure_receipts: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    invitation_receipts: BTreeMap<String, InvitationReceipt>,
    grant_updates: BTreeMap<String, GrantUpdate>,
    grant_update_generations: BTreeMap<String, u64>,
    grant_update_acks: BTreeMap<String, BTreeSet<String>>,
    local_grant: Option<LocalGrantBinding>,
    adopted_grant_updates: BTreeMap<String, GrantUpdate>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    same_person_approvals: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    same_person_evidence: BTreeMap<String, SamePersonEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ownership_proposal: Option<OwnershipProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    succession_policy: Option<meta_mesh_core::WorkspaceSuccessionPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    succession_votes: Vec<meta_mesh_core::WorkspaceSuccessionVote>,
    left: bool,
    keeper: KeeperPairing,
    catalog: BTreeSet<String>,
    recovery: BTreeSet<String>,
    chunk_at: u64,
    poll_at: u64,
    upload_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InvitationReceipt {
    person: String,
    device: String,
    grant: Value,
    issuer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantUpdate { previous: Value, grant: Value }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SamePersonEvidence {
    identity: meta_mesh_core::PublicIdentity,
    certificates: Vec<meta_mesh_core::DeviceCertificate>,
    grant: Option<meta_mesh_core::WorkspaceGrant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnershipProposal {
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer: Option<meta_mesh_core::WorkspaceOwnershipTransfer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim: Option<meta_mesh_core::WorkspaceSuccessionClaim>,
    scope_authority_snapshot: Option<meta_mesh_core::ScopeAuthoritySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pre_transition_handshake: Option<Value>,
    #[serde(default)]
    committed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Event {
    Tick,
    TickPeers,
    TickMirror {
        send: bool,
    },
    RecordGrantUpdate { update_id: String, previous: Value, grant: Value },
    AdoptGrantUpdate { update_id: String, previous: Value, grant: Value, endpoint: String, handshake: Value },
    RecordInvitation {
        invitation_id: String,
        endpoint: String,
        handshake: Value,
    },
    RecordSamePersonApproval {
        approval: Value,
        identity: meta_mesh_core::PublicIdentity,
        certificates: Vec<meta_mesh_core::DeviceCertificate>,
        grant: Option<meta_mesh_core::WorkspaceGrant>,
    },
    AdoptSamePersonApproval {
        approval: Value,
        identity: meta_mesh_core::PublicIdentity,
        certificates: Vec<meta_mesh_core::DeviceCertificate>,
        grant: Option<meta_mesh_core::WorkspaceGrant>,
        endpoint: String,
        handshake: Value,
    },
    RecordOwnershipProposal {
        transfer: meta_mesh_core::WorkspaceOwnershipTransfer,
        scope_authority_snapshot: Option<meta_mesh_core::ScopeAuthoritySnapshot>,
    },
    RecordSuccessionPolicy { policy: meta_mesh_core::WorkspaceSuccessionPolicy },
    RecordSuccessionVote { vote: meta_mesh_core::WorkspaceSuccessionVote },
    RecordSuccessionClaim { claim: meta_mesh_core::WorkspaceSuccessionClaim, scope_authority_snapshot: Option<meta_mesh_core::ScopeAuthoritySnapshot>, pre_transition_handshake: Value },
    SuccessionDelivered { signature: String, endpoint: String, handshake: Value },
    PeerRoute {
        endpoint: String,
        handshake: Value,
    },
    ForgetPeerRoutes {
        device: Option<String>,
    },
    PeerFrame {
        endpoint: String,
        handshake: Value,
        id: String,
        frame: Changes,
        #[serde(default)]
        retain_departure_receipt: bool,
    },
    PeerAck {
        endpoint: String,
        device: String,
        id: String,
    },
    PeerPayloadChanged,
    PeerPayloadAck {
        endpoint: String,
        device: String,
        generation: u64,
    },
    FlushPeer {
        endpoint: String,
    },
    MirrorSnapshot {
        /// Opaque application archive route for the current verified baseline.
        #[serde(default)]
        route: String,
        #[serde(default)]
        baseline: String,
    },
    MirrorDetached,
    MirrorRekey {
        previous_epoch: u64,
        send: bool,
    },
    MirrorStored {
        id: String,
    },
    MirrorWriteRejected {
        id: String,
    },
    MirrorInventory {
        after: u64,
        entries: Vec<InventoryEntry>,
    },
    MirrorObject {
        sequence: u64,
        object: BlindObject,
    },
    QueueBlobs {
        descriptors: Vec<BlobDescriptor>,
    },
    BlobPlaintext {
        descriptor: BlobDescriptor,
        index: u64,
        bytes: Vec<u8>,
    },
    BlobStored {
        blob_id: String,
        index: u64,
        object_id: String,
        receipt: meta_mesh_core::identity::SignedEnvelope<Value>,
    },
    Authority {
        snapshot: WorkspaceWriteAuthorizationSnapshot,
    },
    ReconnectDevice {
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        previous_device: String,
        grant: Value,
    },
    BeginDeparture {
        record: WorkspaceDeparture,
        signer: WorkspaceAuthority,
        #[serde(default)]
        blobs: Vec<BlobDescriptor>,
    },
    HistoryLineage {
        baselines: Vec<HistoryBaseline>,
    },
    KeeperPaired {
        keeper: String,
        policy: KeeperPolicy,
    },
    WorkspaceDiscovered {
        workspace: String,
        created_here: bool,
    },
    WorkspaceRecovered {
        workspace: String,
    },
    KeeperProvisioned {
        keeper: String,
        workspace: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InventoryEntry {
    pub object_id: String,
    pub sequence: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerBatch {
    pub id: String,
    pub frame: Changes,
}

/// Completion events for storage and network effects must come from the host.
/// A peer payload can enter only through PeerFrame or PeerAck.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Effect {
    Invalidate {
        workspace: String,
    },
    SendPeer {
        device: String,
        endpoint: String,
        id: String,
        frame: Changes,
    },
    SendPeerPayload {
        device: String,
        person: String,
        endpoint: String,
        generation: u64,
    },
    AckPeer {
        id: String,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        authors: BTreeSet<(String, String)>,
    },
    Inventory {
        after: u64,
    },
    GetObject {
        sequence: u64,
        object_id: String,
    },
    PutObject {
        id: String,
        object: BlindObject,
        observed_sequence: u64,
    },
    ReadLocalBlob {
        descriptor: BlobDescriptor,
        index: u64,
        offset: u64,
        length: usize,
    },
    PutChunk {
        descriptor: BlobDescriptor,
        index: u64,
        object_id: String,
        bytes: Vec<u8>,
    },
    Departed {
        record: WorkspaceDeparture,
        signer: meta_mesh_core::WorkspaceAuthority,
    },
    GrantUpdated { previous: Value, grant: Value },
    AuthorityChanged {
        before: WorkspaceWriteAuthorizationSnapshot,
        after: WorkspaceWriteAuthorizationSnapshot,
        local_retired: bool,
    },
    RecoverWorkspace {
        workspace: String,
    },
    ProvisionKeeper {
        keeper: String,
        workspace: String,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedCommand {
    pub change: Vec<u8>,
    pub payload: WorkspaceChangeAuthorizationPayload,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Participant {
    pub device_seed: [u8; 32],
    pub identity: WorkspaceAuthority,
    pub grant: Option<meta_mesh_core::WorkspaceGrant>,
    pub automation_operation: Option<meta_mesh_core::AutomationOperationEvidence>,
}

/// A policy instance is local to this engine. Its admission implementation must
/// produce the same result on replay, including after any rejected transition.
pub struct WorkspaceEngine<A: AppAuthority> {
    app: A,
    config: WorkspaceConfig,
    state: Checkpoint,
    archive: OnceLock<Result<Archive, String>>,
    baseline: Option<BaselineIdentity>,
}

impl<A: AppAuthority> WorkspaceEngine<A>
where
    A::Error: std::fmt::Display,
{
    pub fn new(
        app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
    ) -> Result<Self, String> {
        Self::initialize(app, config, Replica::new(snapshot), None, vec![], now_ms)
            .map(|(engine, _)| engine)
    }

    /// Initialize from complete signed history retained by an existing replica.
    /// The caller checkpoints the verified result before switching storage or transport.
    pub fn import_signed_history(
        app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        now_ms: u64,
    ) -> Result<Self, String> {
        let (engine, _) = Self::initialize(
            app,
            config,
            Replica::new(snapshot),
            Some(proofs),
            vec![],
            now_ms,
        )?;
        if !engine.state.replica.is_fully_admitted()?
            || engine
                .state
                .replica
                .review_decisions
                .as_ref()
                .is_some_and(|decisions| !decisions.is_empty())
        {
            return Err("Workspace import requires fully admitted signed history".into());
        }
        Ok(engine)
    }

    /// Recover the editable frontier under current authority while preserving the original evidence.
    pub fn recover_signed_history(
        app: A,
        config: WorkspaceConfig,
        snapshot: WorkspaceWriteAuthorizationSnapshot,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        baselines: Vec<HistoryBaseline>,
        now_ms: u64,
    ) -> Result<(Self, Vec<CausalAdmissionDecision>), String> {
        let (engine, decisions) = Self::initialize(
            app,
            config,
            Replica::new(snapshot),
            Some(proofs),
            baselines,
            now_ms,
        )?;
        if !decisions
            .iter()
            .any(|decision| matches!(decision.status, CausalAdmissionStatus::Admitted { .. }))
        {
            return Err("Recovery has no admitted workspace genesis".into());
        }
        Ok((engine, decisions))
    }

    fn initialize(
        mut app: A,
        config: WorkspaceConfig,
        mut replica: Replica,
        proofs: Option<Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>>,
        baselines: Vec<HistoryBaseline>,
        now_ms: u64,
    ) -> Result<(Self, Vec<CausalAdmissionDecision>), String> {
        if let Some(scope) = &config.mirror {
            scope.validate()?;
        }
        let archive = Archive::restore(
            &baselines,
            config.archive_authority.as_ref(),
            app.policy_id(),
        )?;
        let baseline = archive.identity();
        let from_signed_history = proofs.is_some();
        let decisions = if let Some(proofs) = proofs {
            replica.admit_signed_history(proofs, &mut app, &archive, now_ms)?
        } else {
            replica.evaluate(&mut app, &archive, now_ms)?.decisions
        };
        let mut state = Checkpoint {
            policy: app.policy_id().into(),
            replica,
            delivery: Delivery::default(),
            mirror: Mirror::default(),
            pending_mirror: BTreeSet::new(),
            baselines,
            departure: None,
            departure_receipts: BTreeSet::new(),
            invitation_receipts: BTreeMap::new(),
            grant_updates: BTreeMap::new(),
            grant_update_generations: BTreeMap::new(),
            grant_update_acks: BTreeMap::new(),
            local_grant: config.local_grant.clone(),
            adopted_grant_updates: BTreeMap::new(),
            same_person_approvals: BTreeMap::new(),
            same_person_evidence: BTreeMap::new(),
            ownership_proposal: None,
            succession_policy: None,
            succession_votes: vec![],
            left: false,
            keeper: KeeperPairing::default(),
            catalog: BTreeSet::new(),
            recovery: BTreeSet::new(),
            poll_at: 0,
            upload_at: 0,
            chunk_at: 0,
        };
        if let Some(basis) = archive.verified() {
            state.remember_archived_frontiers(&basis.envelope().payload.genesis_hash)?;
            state.record(
                Changes {
                    baselines: state.baselines.clone(),
                    ..Changes::default()
                },
                None,
            )?;
        }
        if from_signed_history {
            for frame in state.replica.signed_frames(|_| true)? {
                state.record(frame, None)?;
            }
        }
        Ok((
            Self {
                app,
                config,
                state,
                archive: OnceLock::from(Ok(archive)),
                baseline,
            },
            decisions,
        ))
    }

    /// Merge a signed document received in an approved device bootstrap while
    /// retaining this device's pending batches, receipts and mirror cursor.
    pub fn merge_signed_history(
        &mut self,
        document: Vec<u8>,
        proofs: Vec<meta_mesh_core::IncomingWorkspaceChangeAuthorization>,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        self.ensure_writable()?;
        let mut source = AutoCommit::load(&document).map_err(|error| error.to_string())?;
        let mut previous =
            AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
        let heads = source.get_heads();
        if heads
            .iter()
            .all(|hash| previous.get_change_by_hash(hash).is_some())
        {
            return Ok(vec![]);
        }
        let changes = source
            .get_changes(&[])
            .into_iter()
            .filter(|change| previous.get_change_by_hash(&change.hash()).is_none())
            .map(|change| change.raw_bytes().to_vec())
            .collect();
        let received = Changes {
            changes,
            proofs,
            ..Changes::default()
        };
        let archive = Self::load_archive(
            &self.archive,
            &self.state,
            &self.config,
            self.app.policy_id(),
        )?;
        let mut next = self.state.clone();
        let plan = next.replica.receive_signed_history(
            received,
            &heads,
            &mut self.app,
            archive,
            now_ms,
        )?;
        for frame in next.replica.signed_frames(|change| {
            let hash = change.hash();
            previous.get_change_by_hash(&hash).is_none()
                && source.get_change_by_hash(&hash).is_some()
        })? {
            next.record(frame, None)?;
        }
        next.resolve_admission(&plan, self.config.mirror.as_ref(), &self.app)?;
        self.state = next;
        Ok(vec![self.invalidation()])
    }

    /// Resume trusted local storage produced by this engine after admission.
    /// New history and authority changes re-enter admission through transitions.
    pub fn restore(
        app: A,
        config: WorkspaceConfig,
        checkpoint: &[u8],
        _now_ms: u64,
    ) -> Result<Self, String> {
        if let Some(scope) = &config.mirror {
            scope.validate()?;
        }
        let state: Checkpoint =
            serde_json::from_slice(checkpoint).map_err(|error| error.to_string())?;
        if state.policy != app.policy_id() {
            return Err("Workspace checkpoint policy mismatch".into());
        }
        let baseline = state
            .baselines
            .last()
            .map(|baseline| {
                let trust = config
                    .archive_authority
                    .as_ref()
                    .ok_or("History baseline requires a pinned scope authority")?;
                baseline.persisted_identity(&state.replica.snapshot.workspace_id, trust)
            })
            .transpose()?;
        Ok(Self {
            app,
            config,
            state,
            archive: OnceLock::new(),
            baseline,
        })
    }

    fn load_archive<'a>(
        archive: &'a OnceLock<Result<Archive, String>>,
        state: &Checkpoint,
        config: &WorkspaceConfig,
        policy: &'static str,
    ) -> Result<&'a Archive, String> {
        archive
            .get_or_init(|| {
                // Earlier lineage links were admitted before this trusted checkpoint was written.
                Archive::restore(state.baselines.last().map(std::slice::from_ref).unwrap_or_default(),
                    config.archive_authority.as_ref(), policy)
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn checkpoint(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&self.state).map_err(|error| error.to_string())
    }

    pub fn admitted_document(&self) -> &[u8] {
        &self.state.replica.admitted
    }

    pub fn project_state(&self) -> Result<A::State, String> {
        self.app
            .project_state(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    pub fn history_pressure(&self) -> Result<meta_mesh_core::causal_admission::HistoryPressure, String> {
        self.state.replica.history_pressure.ok_or_else(|| "Workspace history pressure is unavailable".into())
    }

    fn archive_required(&self) -> Result<bool, String> {
        let pressure = self.history_pressure()?;
        Ok(pressure.admitted_changes >= 512 || pressure.encoded_bytes >= 4 * 1024 * 1024)
    }

    /// Identify only changes contained in this exact queued encrypted object.
    pub fn mirror_object_hashes(&self, id: &str) -> Result<Vec<String>, String> {
        let scope = self.config.mirror.as_ref().ok_or("Workspace has no mirror scope")?;
        let upload = self.state.mirror.outbox.get(id).ok_or("Workspace mirror object is no longer queued")?;
        let frame = match scope.open(upload.object.clone())? {
            MirrorRecord::Delta { frame } | MirrorRecord::Snapshot { frame, .. } => frame,
        };
        frame.changes.iter().map(|bytes| Change::try_from(bytes.as_slice())
            .map(|change| change.hash().to_string()).map_err(|error| error.to_string())).collect()
    }

    /// Identify only changes in the exact retained peer journal frame.
    pub fn peer_frame_hashes(&self, id: &str, frame: &Changes) -> Result<Vec<String>, String> {
        let saved = self.state.delivery.journal.get(id).ok_or("Workspace peer frame is no longer retained")?;
        if saved != frame || frame.id()? != id { return Err("Workspace peer frame differs from the retained journal".into()); }
        frame.changes.iter().map(|bytes| Change::try_from(bytes.as_slice())
            .map(|change| change.hash().to_string()).map_err(|error| error.to_string())).collect()
    }

    pub fn public_projection(&self) -> Result<Option<A::PublicProjection>, String> {
        self.app
            .public_projection(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    fn prune_blob_coverage(&self, next: &mut Checkpoint) -> Result<(), String> {
        if next.mirror.blob_coverage.is_empty() { return Ok(()); }
        let files = self.app.referenced_blobs(&next.replica.admitted).map_err(|error| error.to_string())?.unwrap_or_default();
        next.mirror.blob_coverage.retain(|_, proof| files.contains(&proof.descriptor));
        next.mirror.uploaded_blobs.retain(|id| files.iter().any(|file| &file.blob_id == id));
        Ok(())
    }

    pub fn referenced_blobs(&self) -> Result<Option<Vec<BlobDescriptor>>, String> {
        self.app
            .referenced_blobs(self.admitted_document())
            .map_err(|error| error.to_string())
    }

    /// False means the application has no reference inventory.
    pub fn verify_blob_reference(&self, descriptor: &BlobDescriptor) -> Result<bool, String> {
        let Some(files) = self.referenced_blobs()? else {
            return Ok(false);
        };
        if !files.iter().any(|file| file == descriptor) {
            return Err("Blob is not referenced by this workspace".into());
        }
        Ok(true)
    }

    pub fn history_lineage(&self) -> &[HistoryBaseline] {
        &self.state.baselines
    }

    /// Match original archive evidence against the lineage already admitted by this checkpoint.
    pub fn verify_history_lineage(&self, candidates: &[HistoryBaseline]) -> Result<(), String> {
        if candidates.is_empty() || candidates.len() > self.state.baselines.len() {
            return Err("Workspace archive lineage is unavailable".into());
        }
        let mut next = 0;
        for candidate in candidates {
            let Some(offset) = self.state.baselines[next..].iter().position(|saved| saved.signed == candidate.signed) else {
                return Err("Workspace archive is not in the admitted lineage".into());
            };
            next += offset;
            let saved = &self.state.baselines[next];
            if saved.document != candidate.document || saved.objects.iter().any(|(id, bytes)| candidate.objects.get(id) != Some(bytes)) {
                return Err("Workspace archive differs from admitted evidence".into());
            }
            next += 1;
        }
        Ok(())
    }

    fn archive_for_query(&self, candidate: &HistoryBaseline) -> Result<Archive, String> {
        if !self.transfer_allowed() {
            return Err("Workspace archive access is fenced".into());
        }
        self.verify_history_lineage(std::slice::from_ref(candidate))?;
        let index = self.state.baselines.iter().position(|saved| saved.signed == candidate.signed)
            .ok_or("Workspace archive is not in the admitted lineage")?;
        let mut lineage = self.state.baselines[..index].to_vec();
        lineage.push(candidate.clone());
        Archive::restore(&lineage, self.config.archive_authority.as_ref(), self.app.policy_id())
    }

    /// Read signed catalogue entries for one entity from an admitted archive.
    pub fn list_archived_entity_changes(&self, candidate: &HistoryBaseline, entity: &str)
        -> Result<Vec<meta_mesh_core::history_capture::HistoryCapturedChange>, String> {
        self.archive_for_query(candidate)?.list_entity_changes(candidate, entity)
    }

    /// Reconstruct and verify one original entity version from an admitted archive.
    pub fn read_archived_entity_version(&self, candidate: &HistoryBaseline, entity: &str, hash: &str, entity_map: Option<&str>)
        -> Result<meta_mesh_core::history_capture::VerifiedArchivedEntityVersion, String> {
        self.archive_for_query(candidate)?.read_entity_version(candidate, entity, hash, entity_map)
    }

    pub fn history_baseline_id(&self) -> Option<&str> {
        self.baseline.as_ref().map(|baseline| baseline.id.as_str())
    }

    pub fn verify_archived_frontier(&self, baseline: &str, heads: &[String]) -> Result<(), String> {
        if self.history_baseline_id() != Some(baseline) {
            return Err("Workspace archive is not the requested baseline".into());
        }
        let proof = self
            .state
            .baselines
            .last()
            .ok_or("Workspace archive proof is unavailable")?;
        Self::load_archive(
            &self.archive,
            &self.state,
            &self.config,
            self.app.policy_id(),
        )?
        .verify_frontier(heads, proof)
    }

    pub fn workspace_id(&self) -> &str {
        &self.state.replica.snapshot.workspace_id
    }

    /// Return the signed, non-secret device/workspace bindings committed by this replica.
    pub fn same_person_approvals(&self, now_ms: u64) -> Result<Vec<Value>, String> {
        Ok(self.same_person_proofs(now_ms)?.into_iter().map(|proof| proof["approval"].clone()).collect())
    }

    /// Return public proof material only; a receipt never grants workspace access.
    pub fn same_person_proofs(&self, now_ms: u64) -> Result<Vec<Value>, String> {
        if !self.transfer_allowed() { return Err("Workspace transfer access is fenced".into()); }
        let snapshot = &self.state.replica.snapshot;
        let credential = serde_json::json!({"ownerPersonId":snapshot.expected_current_owner.person_id,
            "catalog":{"revocations":snapshot.revocations,"deviceRevocations":snapshot.device_revocations,"departures":snapshot.departures}});
        let mut proofs = Vec::new();
        for (id, approval) in &self.state.same_person_approvals {
            let evidence = self.state.same_person_evidence.get(id).ok_or("Same-person receipt proof is unavailable")?;
            let person = approval.pointer("/payload/personId").and_then(Value::as_str).ok_or("Invalid same-person receipt")?;
            let donor = approval.pointer("/payload/donorDeviceId").and_then(Value::as_str).ok_or("Invalid same-person receipt")?;
            let target = approval.pointer("/payload/recipientDeviceId").and_then(Value::as_str).ok_or("Invalid same-person receipt")?;
            if meta_mesh_core::is_device_revoked(&credential, person, target) ||
                meta_mesh_core::is_grant_revoked(&credential, person, evidence.grant.as_ref().map(serde_json::to_value).transpose().map_err(|error| error.to_string())?.as_ref()) { continue; }
            if self.validate_same_person_approval(approval, &evidence.identity, &evidence.certificates, evidence.grant.as_ref(), person, donor, now_ms)? != *id {
                return Err("Same-person receipt identity mismatch".into());
            }
            proofs.push(serde_json::json!({"approval":approval,"identity":evidence.identity,"certificates":evidence.certificates,"grant":evidence.grant}));
        }
        Ok(proofs)
    }

    fn validate_same_person_approval(&self, approval: &Value, identity: &meta_mesh_core::PublicIdentity,
        certificates: &[meta_mesh_core::DeviceCertificate], grant: Option<&meta_mesh_core::WorkspaceGrant>,
        person: &str, donor: &str, now_ms: u64) -> Result<String, String> {
        let envelope: meta_mesh_core::SignedEnvelope<Value> = serde_json::from_value(approval.clone()).map_err(|_| "Invalid same-person attestation")?;
        let payload = envelope.payload.as_object().ok_or("Invalid same-person attestation")?;
        let fields = ["kind", "version", "intentId", "personId", "workspaceId", "recipientDeviceId", "recipientPublicKey",
            "donorDeviceId", "authorityViewDigest", "role", "ownerPersonId", "ownerPublicKey", "accessEpoch"];
        if payload.len() != fields.len() || fields.iter().any(|key| !payload.contains_key(*key)) {
            return Err("Invalid same-person attestation fields".into());
        }
        let text = |key: &str| payload.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("Invalid same-person attestation field");
        let intent = text("intentId")?;
        let target = text("recipientDeviceId")?;
        let snapshot = &self.state.replica.snapshot;
        if intent.len() > 256 || text("kind")? != "same-person-workspace-attestation" || payload.get("version").and_then(Value::as_u64) != Some(1) ||
            text("workspaceId")? != self.workspace_id() || text("personId")? != person ||
            identity.person_id != person || text("donorDeviceId")? != donor ||
            target == donor || text("authorityViewDigest")?.len() > 128 ||
            text("ownerPersonId")? != snapshot.expected_current_owner.person_id ||
            text("ownerPublicKey")? != snapshot.expected_current_owner.public_key ||
            payload.get("accessEpoch").and_then(Value::as_u64).is_none() {
            return Err("Same-person attestation does not match the current workspace".into());
        }
        meta_mesh_core::verify_device_signed_envelope(identity, donor, certificates, &envelope, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN)?;
        let recipient_key = meta_mesh_core::verify_device_certificate_chain(identity, target, certificates, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN)?;
        if recipient_key != text("recipientPublicKey")? { return Err("Same-person recipient key differs from its certificate".into()); }
        let credential = serde_json::json!({"ownerPersonId":snapshot.expected_current_owner.person_id,
            "catalog":{"revocations":snapshot.revocations,"deviceRevocations":snapshot.device_revocations,"departures":snapshot.departures}});
        if meta_mesh_core::is_device_revoked(&credential, &identity.person_id, target) {
            return Err("Same-person recipient access is revoked".into());
        }
        let role = text("role")?;
        if identity.person_id == snapshot.expected_current_owner.person_id {
            if identity.public_key != snapshot.expected_current_owner.public_key || role != "owner" || grant.is_some() ||
                payload.get("accessEpoch").and_then(Value::as_u64) != Some(self.config.local_access_epoch) {
                return Err("Invalid owner workspace attestation".into());
            }
        } else {
            let grant = grant.ok_or("Workspace member grant is required")?;
            self.verified_member_grant(&identity.person_id, grant, now_ms)?;
            if serde_json::to_value(&grant.payload.role).ok().and_then(|value| value.as_str().map(str::to_owned)).as_deref() != Some(role) ||
                payload.get("accessEpoch").and_then(Value::as_u64) != Some(grant.payload.effective_access_epoch()) ||
                (person == self.config.local_person && grant.payload.effective_access_epoch() != self.config.local_access_epoch) ||
                meta_mesh_core::is_grant_revoked(&credential, &identity.person_id, Some(&serde_json::to_value(grant).map_err(|error| error.to_string())?)) {
                return Err("Same-person workspace grant is no longer current".into());
            }
        }
        Ok(intent.to_owned())
    }

    /// Return the exact committed grant only to the same invitation recipient.
    pub fn invitation_grant(&self, invitation_id: &str, person: &str, device: &str, role: &str) -> Result<Option<Value>, String> {
        if self.fenced() || self.state.left || self.config.local_person != self.state.replica.snapshot.expected_current_owner.person_id {
            return Err("Workspace invitation requires the current owner".into());
        }
        let Some(receipt) = self.state.invitation_receipts.get(invitation_id) else { return Ok(None) };
        if receipt.person != person || receipt.device != device || receipt.grant.pointer("/payload/role").and_then(Value::as_str) != Some(role) {
            return Err("Workspace invitation conflicts with its receipt".into());
        }
        let snapshot = &self.state.replica.snapshot;
        let credential = serde_json::json!({ "ownerPersonId": snapshot.expected_current_owner.person_id,
            "catalog": { "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations,
                "departures": snapshot.departures } });
        if meta_mesh_core::is_grant_revoked(&credential, person, Some(&receipt.grant)) ||
            meta_mesh_core::is_device_revoked(&credential, person, device) {
            return Err("Workspace invitation access revoked".into());
        }
        Ok(Some(receipt.grant.clone()))
    }

    /// Derive the next generation only from signed controls and admitted checkpoint evidence.
    pub fn next_invitation_epoch(&self) -> Result<u64, String> {
        if self.fenced() || self.state.left || self.config.local_person != self.state.replica.snapshot.expected_current_owner.person_id {
            return Err("Workspace invitation requires the current owner".into());
        }
        let snapshot = &self.state.replica.snapshot;
        let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
            .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
            .fold(snapshot.genesis_epoch, u64::max);
        let credential = serde_json::json!({ "epoch": epoch,
            "catalog": { "revocations": snapshot.revocations, "departures": snapshot.departures } });
        let mut grants: Vec<Value> = self.state.invitation_receipts.values().map(|receipt| receipt.grant.clone()).collect();
        grants.extend(self.state.grant_updates.values().map(|update| update.grant.clone()));
        for proof in self.state.replica.retained_proofs() {
            if let Some(grant) = &proof.grant { grants.push(serde_json::to_value(grant).map_err(|error| error.to_string())?); }
        }
        meta_mesh_core::next_access_epoch(Some(&credential), &grants)
    }

    /// Return the exact signed update only while its recipient remains admitted.
    pub fn grant_update(&self, update_id: &str, now_ms: u64) -> Result<Option<Value>, String> {
        let Some(update) = self.state.grant_updates.get(update_id) else { return Ok(None) };
        let grant: meta_mesh_core::WorkspaceGrant = serde_json::from_value(update.grant.clone()).map_err(|error| error.to_string())?;
        self.verified_member_grant(&grant.payload.person_id, &grant, now_ms)?;
        let snapshot = &self.state.replica.snapshot;
        let credential = serde_json::json!({ "ownerPersonId": snapshot.expected_current_owner.person_id,
            "catalog": { "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures } });
        if meta_mesh_core::is_grant_revoked(&credential, &grant.payload.person_id, Some(&update.grant)) {
            return Err("Workspace grant update was revoked".into());
        }
        Ok(Some(update.grant.clone()))
    }

    /// Read whether a particular device durably acknowledged this exact intent generation.
    pub fn grant_update_delivery(&self, update_id: &str, device: &str, now_ms: u64) -> Result<(u64, bool), String> {
        if self.fenced() || self.state.left || self.config.local_person != self.state.replica.snapshot.expected_current_owner.person_id || device.is_empty() {
            return Err("Workspace grant delivery requires the current owner and a device".into());
        }
        self.grant_update(update_id, now_ms)?.ok_or("Workspace grant update is unavailable")?;
        let generation = *self.state.grant_update_generations.get(update_id).ok_or("Workspace grant update is unavailable")?;
        Ok((generation, self.state.grant_update_acks.get(update_id).is_some_and(|devices| devices.contains(device))))
    }

    /// Read signed grant updates for an admitted recipient in generation order.
    pub fn grant_updates_for_person(&self, person: &str, now_ms: u64) -> Result<Vec<Value>, String> {
        self.admitted_member_grants(person, now_ms)?;
        let mut updates = Vec::new();
        for (id, update) in &self.state.grant_updates {
            let grant: meta_mesh_core::WorkspaceGrant = serde_json::from_value(update.grant.clone()).map_err(|error| error.to_string())?;
            if grant.payload.person_id != person { continue; }
            self.grant_update(id, now_ms)?;
            updates.push((grant.payload.effective_access_epoch(), serde_json::json!({"updateId": id, "previous": update.previous, "grant": update.grant})));
        }
        updates.sort_by_key(|entry| entry.0);
        Ok(updates.into_iter().map(|entry| entry.1).collect())
    }

    /// List current signed invitation grants without consulting the transport catalog.
    pub fn invitation_members(&self) -> Result<Vec<Value>, String> {
        if self.fenced() || self.state.left || self.config.local_person != self.state.replica.snapshot.expected_current_owner.person_id {
            return Err("Workspace invitation requires the current owner".into());
        }
        let mut members = BTreeMap::<(&str, &str), (u64, Value)>::new();
        for (id, receipt) in &self.state.invitation_receipts {
            let Some(role) = receipt.grant.pointer("/payload/role").and_then(Value::as_str) else { continue };
            if self.invitation_grant(id, &receipt.person, &receipt.device, role).is_err() { continue; }
            let epoch = receipt.grant.pointer("/payload/accessEpoch").and_then(Value::as_u64).unwrap_or(1);
            let key = (receipt.person.as_str(), receipt.device.as_str());
            if members.get(&key).is_none_or(|(current, _)| epoch > *current) {
                members.insert(key, (epoch, serde_json::json!({ "person": receipt.person, "device": receipt.device, "grant": receipt.grant })));
            }
        }
        Ok(members.into_values().map(|(_, member)| member).collect())
    }

    pub fn ownership_proposal(&self) -> Option<&meta_mesh_core::WorkspaceOwnershipTransfer> {
        self.state.ownership_proposal.as_ref().and_then(|proposal| proposal.transfer.as_ref())
    }

    pub fn succession_policy(&self) -> Option<&meta_mesh_core::WorkspaceSuccessionPolicy> {
        self.state.succession_policy.as_ref()
    }

    pub fn succession_votes(&self) -> &[meta_mesh_core::WorkspaceSuccessionVote] {
        &self.state.succession_votes
    }

    pub fn succession_delivery_candidates(&self) -> Vec<String> {
        let Some(proposal) = self.state.ownership_proposal.as_ref().filter(|proposal| proposal.committed) else { return vec![] };
        let Some(claim) = proposal.claim.as_ref().filter(|claim| self.state.replica.snapshot.succession_claims.contains(claim)) else { return vec![] };
        self.state.delivery.succession_candidates(&claim.payload.from_owner_person_id)
    }

    pub fn succession_summary(&self) -> Result<Option<meta_mesh_core::SuccessionSummary>, String> {
        let snapshot = &self.state.replica.snapshot;
        let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
            .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch)).fold(snapshot.genesis_epoch, u64::max);
        let policy = self.state.succession_policy.as_ref().map(serde_json::to_value).transpose().map_err(|error| error.to_string())?;
        let votes: Vec<Value> = self.state.succession_votes.iter().map(serde_json::to_value).collect::<Result<_, _>>().map_err(|error| error.to_string())?;
        let claims: Vec<Value> = snapshot.succession_claims.iter().map(serde_json::to_value).collect::<Result<_, _>>().map_err(|error| error.to_string())?;
        let transfers: Vec<Value> = snapshot.ownership_transfers.iter().map(serde_json::to_value).collect::<Result<_, _>>().map_err(|error| error.to_string())?;
        let revocations: Vec<Value> = snapshot.revocations.iter().map(serde_json::to_value).collect::<Result<_, _>>().map_err(|error| error.to_string())?;
        meta_mesh_core::summarize_succession(policy.as_ref(), &claims, &votes, &transfers, &revocations, epoch)
    }

    pub fn ownership_proposal_value(&self) -> Result<Option<Value>, String> {
        self.state.ownership_proposal.as_ref().map(serde_json::to_value).transpose().map_err(|error| error.to_string())
    }

    /// Validate the local retired identity and signed grant against the already-admitted authority.
    pub fn verified_member_grant(&self, person: &str, grant: &meta_mesh_core::WorkspaceGrant, now_ms: u64) -> Result<meta_mesh_core::WorkspaceRole, String> {
        let snapshot = &self.state.replica.snapshot;
        let (role, issuer) = meta_mesh_core::session_admission::verified_workspace_grant_issuer(snapshot, grant, person, now_ms.into())?;
        if issuer.person_id != snapshot.expected_current_owner.person_id || issuer.public_key != snapshot.expected_current_owner.public_key {
            let raw = serde_json::to_value(grant).map_err(|error| error.to_string())?;
            let receipt = self.state.invitation_receipts.values().any(|entry| entry.person == person &&
                entry.issuer == issuer.person_id && entry.grant == raw);
            let transfer_grant = snapshot.ownership_transfers.iter().any(|transfer| {
                transfer.payload.from_owner_person_id == person && transfer.payload.former_owner_grant == *grant
            });
            let mut document = AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
            let proof = self.state.replica.retained_proofs().iter().any(|proof| {
                proof.grant.as_ref() == Some(grant) && proof.signed.payload.person_id == person &&
                meta_mesh_core::admit_workspace_change_authorization(proof, snapshot, &proof.signed.payload.hashes, now_ms.into())
                    .is_ok_and(|admitted| admitted.iter().any(|entry| entry.hash.parse::<ChangeHash>().ok()
                        .is_some_and(|hash| document.get_change_meta_by_hash(&hash).is_some())))
            });
            if !receipt && !proof && !transfer_grant { return Err("Historical workspace grant has no admitted pre-transfer evidence".into()); }
        }
        Ok(role)
    }

    pub fn verified_retired_authority(&self, identity: &meta_mesh_core::PublicIdentity,
        certificates: &[meta_mesh_core::DeviceCertificate], credential: &Value, now_ms: u64) -> Result<Value, String> {
        let snapshot = &self.state.replica.snapshot;
        if !self.fenced() || identity.person_id != self.config.local_person ||
            credential.get("workspaceId").and_then(Value::as_str) != Some(self.workspace_id()) ||
            credential.get("ownerPersonId").and_then(Value::as_str) != Some(&snapshot.expected_current_owner.person_id) ||
            credential.get("ownerPublicKey").and_then(Value::as_str) != Some(&snapshot.expected_current_owner.public_key) {
            return Err("Retired workspace identity or authority does not match".into());
        }
        meta_mesh_core::verify_device_certificate_chain(identity, &self.config.local_device, certificates, meta_mesh_core::DEFAULT_SIGNATURE_DOMAIN)?;
        let grant = credential.get("localGrant").ok_or("Retired workspace grant is missing")?;
        let parsed: meta_mesh_core::WorkspaceGrant = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
        self.verified_member_grant(&identity.person_id, &parsed, now_ms)?;
        if parsed.payload.effective_access_epoch() != self.config.local_access_epoch { return Err("Retired workspace grant generation changed".into()); }
        let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
            .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch)).fold(snapshot.genesis_epoch, u64::max);
        Ok(serde_json::json!({ "kind": "retired-member", "workspaceId": self.workspace_id(), "personId": identity.person_id,
            "deviceId": self.config.local_device, "grant": grant, "authority": { "genesisOwner": snapshot.genesis_owner,
                "genesisEpoch": snapshot.genesis_epoch, "currentOwner": snapshot.expected_current_owner, "currentEpoch": epoch,
                "ownershipTransfers": snapshot.ownership_transfers, "successionClaims": snapshot.succession_claims,
                "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures } }))
    }
    /// Seal only the fully admitted prefix observed by this owner. Rusty
    /// atomically checks the same sequence before replacing any objects.
    pub fn mirror_replacement(&self, sequence: u64) -> Result<Option<BlindObject>, String> {
        let state = &self.state;
        let mirror = &state.mirror;
        if !self.transfer_allowed()
            || state.departure.is_some()
            || self.config.local_person != state.replica.snapshot.expected_current_owner.person_id
            || sequence != mirror.cursor
            || !mirror.waiting.is_empty()
            || !mirror.outbox.is_empty()
            || !state.pending_mirror.is_empty()
            || state.replica.review_decisions.as_ref().is_some_and(|items| !items.is_empty())
            || !state.replica.is_fully_admitted()?
        {
            return Ok(None);
        }
        state.seal_snapshot_frame(self.scope()?, state.replica.export()?).map(Some)
    }

    pub fn mirror_cursor(&self) -> u64 {
        self.state.mirror.cursor
    }
    /// Recheck the transport's signed membership before serving workspace data.
    fn validate_succession_proposal(&self, claim: &meta_mesh_core::WorkspaceSuccessionClaim,
        scope_authority_snapshot: &Option<meta_mesh_core::ScopeAuthoritySnapshot>, now_ms: u64) -> Result<(), String> {
        let workspace = self.workspace_id().to_owned();
        let snapshot = &self.state.replica.snapshot;
        let payload = &claim.payload;
        if self.state.succession_policy.as_ref() != Some(&payload.policy) ||
            payload.votes.iter().any(|vote| !self.state.succession_votes.contains(vote)) {
            return Err("Workspace succession claim has unadmitted evidence".into());
        }
        let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
            .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
            .fold(snapshot.genesis_epoch, u64::max);
        self.verified_member_grant(&payload.to_owner_person_id, &payload.candidate_grant, now_ms)?;
        if snapshot.device_revocations.iter().any(|entry| entry.record.payload.person_id == payload.to_owner_person_id &&
            entry.record.payload.device_id == claim.signer_key_id) { return Err("Workspace succession claimant device is revoked".into()); }
        let credential = serde_json::json!({ "ownerPersonId": snapshot.expected_current_owner.person_id,
            "catalog": { "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations,
                "departures": snapshot.departures } });
        let candidate_grant = serde_json::to_value(&payload.candidate_grant).map_err(|error| error.to_string())?;
        if meta_mesh_core::is_grant_revoked(&credential, &payload.to_owner_person_id, Some(&candidate_grant)) {
            return Err("Workspace succession claimant is revoked".into());
        }
        for vote in &payload.votes {
            let grant = serde_json::to_value(&vote.voter_grant).map_err(|error| error.to_string())?;
            if meta_mesh_core::is_grant_revoked(&credential, &vote.signed.payload.voter_person_id, Some(&grant)) ||
                snapshot.device_revocations.iter().any(|entry| entry.record.payload.person_id == vote.signed.payload.voter_person_id &&
                    entry.record.payload.device_id == vote.signed.signer_key_id) {
                return Err("Workspace succession vote was revoked".into());
            }
        }
        meta_mesh_core::verify_workspace_succession_claim(&claim, &workspace, &snapshot.expected_current_owner,
            epoch, &std::collections::HashSet::new(), now_ms.into())?;
        let mut doc = AutoCommit::load(&self.state.replica.admitted).map_err(|error| error.to_string())?;
        let heads: BTreeSet<_> = doc.get_heads().into_iter().map(|head| head.to_string()).collect();
        let proposed: BTreeSet<_> = payload.workspace_heads.iter().cloned().collect();
        if heads.is_empty() || heads != proposed || proposed.len() != payload.workspace_heads.len() {
            return Err("Workspace succession claim does not cover the current frontier".into());
        }
        match (&self.config.archive_authority, scope_authority_snapshot) {
            (Some(current), Some(incoming)) => {
                let merged = meta_mesh_core::merge_scope_authority_snapshots_at(Some(current), incoming, now_ms.into())?;
                let scope = meta_mesh_core::validate_scope_authority_at(&merged, now_ms.into())?;
                if merged != *incoming || scope.scope_id != workspace || scope.controller.person_id != payload.to_owner_person_id ||
                    scope.controller.public_key != payload.to_owner_public_key { return Err("Workspace succession claim has invalid scope authority".into()); }
            }
            (None, None) => {}
            _ => return Err("Workspace succession claim is missing scope authority".into()),
        }
        Ok(())
    }

    pub fn verify_peer_access(
        &self,
        endpoint: &str,
        handshake: Value,
        now_ms: u64,
    ) -> Result<meta_mesh_core::session_admission::MeshPeerAdmission, String> {
        if !self.transfer_allowed() {
            return Err("Workspace transfer access is fenced".into());
        }
        admit_mesh_peer(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            now_ms.into(),
        )
    }

    pub fn verify_succession_source(&self, endpoint: &str, handshake: Value,
        claim: &meta_mesh_core::WorkspaceSuccessionClaim,
        scope_authority_snapshot: &Option<meta_mesh_core::ScopeAuthoritySnapshot>, now_ms: u64)
        -> Result<meta_mesh_core::session_admission::MeshPeerAdmission, String> {
        if self.state.replica.snapshot.succession_claims.contains(claim) {
            if &self.config.archive_authority != scope_authority_snapshot {
                return Err("Workspace succession receipt scope changed".into());
            }
            return meta_mesh_core::session_admission::admit_succession_receipt_peer(handshake,
                &self.state.replica.snapshot, endpoint, claim, now_ms.into());
        }
        let peer = self.verify_peer_access(endpoint, handshake, now_ms)?;
        if peer.person_id != claim.payload.to_owner_person_id || peer.device_id != claim.signer_key_id {
            return Err("Workspace succession source does not match claim signer".into());
        }
        self.validate_succession_proposal(claim, scope_authority_snapshot, now_ms)?;
        Ok(peer)
    }

    pub fn verify_ownership_source(
        &self,
        endpoint: &str,
        handshake: Value,
        transfer: &meta_mesh_core::WorkspaceOwnershipTransfer,
        now_ms: u64,
    ) -> Result<meta_mesh_core::session_admission::MeshPeerAdmission, String> {
        if !self.transfer_allowed()
            || transfer.payload.to_owner_person_id != self.config.local_person
        {
            return Err("Workspace transfer access is fenced".into());
        }
        meta_mesh_core::session_admission::admit_ownership_receipt_peer(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            transfer,
            now_ms.into(),
        )
    }

    pub fn peer_access_notice(
        &self,
        endpoint: &str,
        handshake: Value,
        now_ms: u64,
    ) -> Result<Option<meta_mesh_core::session_admission::WorkspaceAccessNotice>, String> {
        if !self.transfer_allowed() {
            return Err("Workspace transfer access is fenced".into());
        }
        meta_mesh_core::session_admission::mesh_peer_access_notice(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            now_ms.into(),
        )
    }

    pub fn verify_peer_blob_range(
        &self,
        endpoint: &str,
        handshake: Value,
        descriptor: &BlobDescriptor,
        signed: &meta_mesh_core::SignedEnvelope<BlobRange>,
        now_ms: u64,
    ) -> Result<(std::ops::Range<u64>, bool), String> {
        if !self.transfer_allowed() {
            return Err("Workspace transfer access is fenced".into());
        }
        let range = meta_mesh_core::session_admission::admit_mesh_blob_range(
            handshake,
            &self.state.replica.snapshot,
            endpoint,
            now_ms.into(),
            descriptor,
            signed,
        )?;
        Ok((range, self.verify_blob_reference(descriptor)?))
    }

    /// Read one retained delivery batch without scheduling a send or advancing a receipt.
    pub fn peer_batch(
        &self,
        endpoint: &str,
        handshake: Value,
        after: Option<&str>,
        now_ms: u64,
    ) -> Result<Option<PeerBatch>, String> {
        self.verify_peer_access(endpoint, handshake, now_ms)?;
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        Ok(self
            .state
            .delivery
            .journal
            .range::<str, _>((start, Bound::Unbounded))
            .next()
            .map(|(id, frame)| PeerBatch {
                id: id.clone(),
                frame: frame.clone(),
            }))
    }

    pub fn peer_endpoints(&self, now_ms: u64) -> Vec<String> {
        self.state
            .delivery
            .preferred_routes(&self.state.replica.snapshot, now_ms)
            .map(|(_, route)| route.endpoint.clone())
            .collect()
    }

    pub fn transfer_allowed(&self) -> bool {
        !self.state.left && !self.fenced()
    }

    pub fn completed_departure(&self) -> Option<&WorkspaceDeparture> {
        self.state
            .departure
            .as_ref()
            .filter(|_| self.state.left)
            .map(|(_, record)| record)
    }

    /// Read the exact signed departure retained with its durable delivery frame.
    pub fn departure(&self) -> Result<Option<Value>, String> {
        let Some((id, record)) = &self.state.departure else { return Ok(None) };
        let evidence = self.state.delivery.journal.get(id).and_then(|frame| frame.departure.as_ref())
            .ok_or("Workspace departure evidence is unavailable")?;
        if evidence.record != *record { return Err("Workspace departure evidence changed".into()); }
        Ok(Some(serde_json::json!({ "state": if self.state.left { "completed" } else { "pending" },
            "record": record, "signer": evidence.authority })))
    }

    pub fn prepare_command(
        &self,
        command: &A::Command,
        person: &str,
        device: &str,
        grant: Option<&meta_mesh_core::WorkspaceGrant>,
        mut options: CommitOptions,
    ) -> Result<PreparedCommand, String> {
        self.ensure_writable()?;
        let mut metadata = match options.message.take() {
            Some(message) => serde_json::from_str::<Value>(&message)
                .ok()
                .and_then(|value| value.as_object().cloned())
                .unwrap_or_else(|| {
                    serde_json::Map::from_iter([("message".into(), Value::String(message))])
                }),
            None => serde_json::Map::new(),
        };
        metadata.insert("kind".into(), "workspace-change-metadata".into());
        metadata.insert("version".into(), 1.into());
        metadata.insert("personId".into(), person.into());
        metadata.insert("deviceId".into(), device.into());
        if let Some(grant) = grant {
            let value = serde_json::to_value(grant).map_err(|error| error.to_string())?;
            let canonical = meta_mesh_core::identity::canonicalize_json(&value)?;
            metadata.insert(
                "authorityGrantHash".into(),
                BASE64.encode(Sha256::digest(canonical.as_bytes())).into(),
            );
        } else {
            metadata.remove("authorityGrantHash");
        }
        options.message = Some(Value::Object(metadata).to_string());
        options.time.get_or_insert(0);
        let change = self
            .app
            .validate_and_encode_command(
                self.admitted_document(),
                &ActorId::from(device.as_bytes()),
                command,
                options,
            )
            .map_err(|error| error.to_string())?;
        let payload = WorkspaceChangeAuthorizationPayload {
            kind: "workspace-changes".into(),
            version: 1,
            workspace_id: self.workspace_id().into(),
            hashes: vec![change.hash().to_string()],
            person_id: person.into(),
            device_id: device.into(),
        };
        Ok(PreparedCommand {
            change: change.raw_bytes().to_vec(),
            payload,
        })
    }

    pub fn submit(
        &mut self,
        command: &A::Command,
        participant: &Participant,
        options: CommitOptions,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        let device = public_key_id(&public_key_from_seed(&participant.device_seed)?)?;
        let prepared = self.prepare_command(
            command,
            &participant.identity.person_id,
            &device,
            participant.grant.as_ref(),
            options,
        )?;
        let signed = sign_json_envelope(
            &participant.device_seed,
            serde_json::to_value(prepared.payload).map_err(|error| error.to_string())?,
            &device,
            DEFAULT_SIGNATURE_DOMAIN,
        )?;
        self.commit_local(
            Changes {
                changes: vec![prepared.change],
                proofs: vec![meta_mesh_core::IncomingWorkspaceChangeAuthorization {
                    signed: serde_json::from_value(
                        serde_json::to_value(signed).map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?,
                    public_key: participant.identity.public_key.clone(),
                    certificates: participant.identity.certificates.clone(),
                    grant: participant.grant.clone(),
                    automation_operation: participant.automation_operation.clone(),
                }],
                ..Changes::default()
            },
            now_ms,
        )
    }

    /// Admit an application-authored change against the current local workspace.
    pub fn commit_signed_change(
        &mut self,
        change: Vec<u8>,
        proof: meta_mesh_core::IncomingWorkspaceChangeAuthorization,
        now_ms: u64,
    ) -> Result<Vec<Effect>, String> {
        let signer = &proof.signed.payload;
        if signer.person_id != self.config.local_person
            || signer.device_id != self.config.local_device
        {
            return Err("Signed local change belongs to another device".into());
        }
        self.commit_local(
            Changes {
                changes: vec![change],
                proofs: vec![proof],
                ..Changes::default()
            },
            now_ms,
        )
    }

    fn commit_local(&mut self, frame: Changes, now_ms: u64) -> Result<Vec<Effect>, String> {
        self.ensure_writable()?;
        let ([bytes], [proof]) = (frame.changes.as_slice(), frame.proofs.as_slice()) else {
            return Err("Local commit requires one signed change".into());
        };
        if proof.grant.as_ref().is_some_and(|grant| grant.payload.role == meta_mesh_core::WorkspaceRole::Automation)
            && self.archive_required()? {
            return Err("Archive older workspace history before automation writes".into());
        }
        let change = Change::try_from(bytes.as_slice()).map_err(|error| error.to_string())?;
        let mut base =
            AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
        if proof.signed.payload.hashes != [change.hash().to_string()]
            || base
                .get_heads()
                .iter()
                .any(|head| !change.deps().contains(head))
            || base.get_change_by_hash(&change.hash()).is_some()
        {
            return Err("Local command no longer extends the admitted workspace".into());
        }
        let mut next = self.state.clone();
        let archive = Self::load_archive(
            &self.archive,
            &self.state,
            &self.config,
            self.app.policy_id(),
        )?;
        let plan = next
            .replica
            .receive(&frame, &mut self.app, || Ok(archive), now_ms)?
            .plan
            .ok_or("Local workspace command was not admitted")?;
        if admit_workspace_change_candidate(
            proof,
            &next.replica.snapshot,
            &proof.signed.payload.hashes,
            now_ms.into(),
        )?
        .is_empty()
        {
            return Err("Participant does not have current write authority".into());
        }

        if !plan.decisions.iter().any(|decision| {
            decision.hash == change.hash().to_string()
                && matches!(decision.status, CausalAdmissionStatus::Admitted { .. })
        }) {
            return Err("Local workspace command was not admitted".into());
        }
        next.record(frame, self.config.mirror.as_ref())?;
        next.resolve_admission(&plan, self.config.mirror.as_ref(), &self.app)?;
        self.state = next;
        Ok(vec![self.invalidation()])
    }

    fn reconnected_grant(&self, next: &Checkpoint, previous: &str, grant: &Value) -> Result<LocalGrantBinding, String> {
        let snapshot = &next.replica.snapshot;
        let person = &self.config.local_person;
        if self.fenced_at(next) || !snapshot.device_revocations.iter().any(|entry| {
            entry.record.payload.device_id == previous && entry.record.payload.person_id == *person
        }) {
            return Err("Workspace device replacement requires a revoked predecessor and an active device".into());
        }
        let owner = &snapshot.expected_current_owner;
        let identity = meta_mesh_core::PublicIdentity { person_id: owner.person_id.clone(),
            public_key: owner.public_key.clone(), display_name: String::new() };
        let parsed = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
        meta_mesh_core::verify_workspace_grant(&parsed, self.workspace_id(), person, &identity, &owner.certificates)?;
        let binding = grant_binding(grant)?;
        if binding.epoch != self.config.local_access_epoch || self.config.local_grant.as_ref() != Some(&binding)
            || !matches!(binding.role, meta_mesh_core::WorkspaceRole::Visitor | meta_mesh_core::WorkspaceRole::Editor) {
            return Err("Workspace device replacement grant mismatch".into());
        }
        Ok(binding)
    }

    pub fn dispatch(&mut self, event: Event, now_ms: u64) -> Result<Vec<Effect>, String> {
        self.transition(event, now_ms, None)
    }

    fn transition(&mut self, event: Event, now_ms: u64, archive_route: Option<String>) -> Result<Vec<Effect>, String> {
        let mut before_authority = self.state.replica.snapshot.clone();
        before_authority.document.clear();
        let mut next = self.state.clone();
        let mut effects = vec![];
        let workspace = self.workspace_id().to_owned();
        let policy_id = self.app.policy_id();
        let load_checkpoint_archive =
            || Self::load_archive(&self.archive, &self.state, &self.config, policy_id);
        let renewal = match &event {
            Event::ReconnectDevice { previous_device, grant, .. } => Some((previous_device.clone(), grant.clone())),
            _ => None,
        };
        let resume_departed = matches!(event, Event::Authority { .. })
            && next.departure.as_ref().is_some_and(|(_, record)| {
                self.config.local_access_epoch > record.payload.access_epoch
            });
        if resume_departed {
            next.departure = None;
            next.left = false;
        } else if self.state.left {
            return if let (
                Event::Tick | Event::TickPeers | Event::TickMirror { .. },
                Some((id, record)),
            ) = (event, &next.departure)
            {
                let evidence = next.delivery.journal.get(id).and_then(|frame| frame.departure.as_ref())
                    .ok_or("Workspace departure evidence is unavailable")?;
                Ok(vec![Effect::Departed {
                    record: record.clone(),
                    signer: evidence.authority.clone(),
                }])
            } else {
                Err("Workspace has departed".into())
            };
        }
        // Authority can still move a fenced replica forward. Tick becomes inert
        // while fenced, and every other completion is rejected.
        if self.fenced() && !matches!(event, Event::Authority { .. }) {
            return if matches!(
                event,
                Event::Tick | Event::TickPeers | Event::TickMirror { .. }
            ) {
                Ok(vec![])
            } else {
                Err("Workspace device access is revoked".into())
            };
        }
        let mut archive = None;
        match event {
            Event::RecordSuccessionPolicy { policy } => {
                self.ensure_writable()?;
                let snapshot = &next.replica.snapshot;
                let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
                    .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
                    .fold(snapshot.genesis_epoch, u64::max);
                meta_mesh_core::verify_workspace_succession_policy(&policy, &workspace, &snapshot.expected_current_owner, now_ms.into())?;
                if policy.payload.epoch != epoch { return Err("Workspace succession policy authority changed".into()); }
                if let Some(current) = &next.succession_policy {
                    if current == &policy { return Ok(vec![]); }
                    if policy.payload.updated_at <= current.payload.updated_at { return Err("Workspace succession policy is stale".into()); }
                }
                next.succession_policy = Some(policy);
                next.succession_votes.clear();
                next.delivery.changed_payload();
            }
            Event::RecordSuccessionVote { vote } => {
                self.ensure_writable()?;
                let policy = next.succession_policy.as_ref().ok_or("Workspace succession policy is unavailable")?;
                let snapshot = &next.replica.snapshot;
                let voter = &vote.signed.payload.voter_person_id;
                let credential = serde_json::json!({ "ownerPersonId": snapshot.expected_current_owner.person_id,
                    "catalog": { "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations,
                        "departures": snapshot.departures } });
                let grant = serde_json::to_value(&vote.voter_grant).map_err(|error| error.to_string())?;
                if meta_mesh_core::is_grant_revoked(&credential, voter, Some(&grant)) || snapshot.device_revocations.iter().any(|entry|
                    entry.record.payload.person_id == *voter && entry.record.payload.device_id == vote.signed.signer_key_id) {
                    return Err("Workspace succession voter is revoked".into());
                }
                meta_mesh_core::verify_workspace_succession_vote(&vote, policy, &vote.signed.payload.candidate_person_id,
                    &snapshot.expected_current_owner, &std::collections::HashSet::new(), now_ms.into())?;
                if next.succession_votes.iter().any(|existing| existing == &vote) { return Ok(vec![]); }
                if next.succession_votes.iter().any(|existing| existing.signed.payload.voter_person_id == *voter) {
                    return Err("Workspace succession voter already voted".into());
                }
                next.succession_votes.push(vote);
                next.delivery.changed_payload();
            }
            Event::RecordSuccessionClaim { claim, scope_authority_snapshot, pre_transition_handshake } => {
                let proposal = OwnershipProposal { transfer: None, claim: Some(claim.clone()), scope_authority_snapshot,
                    pre_transition_handshake: Some(pre_transition_handshake.clone()), committed: false };
                if let Some(previous) = &next.ownership_proposal {
                    if previous.claim != proposal.claim || previous.scope_authority_snapshot != proposal.scope_authority_snapshot ||
                        previous.pre_transition_handshake != proposal.pre_transition_handshake {
                        return Err("Workspace ownership proposal conflicts with pending intent".into());
                    }
                } else {
                    self.ensure_writable()?;
                    if claim.payload.to_owner_person_id != self.config.local_person { return Err("Workspace succession claimant is not local".into()); }
                    self.validate_succession_proposal(&claim, &proposal.scope_authority_snapshot, now_ms)?;
                    let endpoint = pre_transition_handshake.pointer("/peer/advertisement/payload/endpoint").and_then(Value::as_str)
                        .ok_or("Workspace succession route is unavailable")?;
                    let peer = admit_mesh_peer(pre_transition_handshake.clone(), &next.replica.snapshot, endpoint, now_ms.into())?;
                    if peer.person_id != self.config.local_person || peer.device_id != self.config.local_device || peer.device_id != claim.signer_key_id {
                        return Err("Workspace succession route does not match claim signer".into());
                    }
                    next.ownership_proposal = Some(proposal);
                }
            }
            Event::SuccessionDelivered { signature, endpoint, handshake } => {
                let proposal = next.ownership_proposal.as_ref().ok_or("Workspace succession intent is unavailable")?;
                let claim = proposal.claim.as_ref().filter(|claim| proposal.committed && claim.signature == signature)
                    .ok_or("Workspace succession receipt differs from intent")?;
                let peer = admit_mesh_peer(handshake, &next.replica.snapshot, &endpoint, now_ms.into())?;
                if peer.person_id != claim.payload.from_owner_person_id { return Err("Workspace succession receipt is from another person".into()); }
                next.ownership_proposal = None;
            }
            Event::RecordOwnershipProposal { transfer, scope_authority_snapshot } => {
                let proposal = OwnershipProposal { transfer: Some(transfer.clone()), claim: None, scope_authority_snapshot,
                    pre_transition_handshake: None, committed: false };
                if let Some(previous) = &next.ownership_proposal {
                    if previous != &proposal { return Err("Workspace ownership proposal conflicts with pending intent".into()); }
                } else {
                    self.ensure_writable()?;
                    let snapshot = &next.replica.snapshot;
                    if self.config.local_person != snapshot.expected_current_owner.person_id {
                        return Err("Workspace ownership transfer requires current owner".into());
                    }
                    let epoch = snapshot.ownership_transfers.iter().map(|record| record.payload.epoch)
                        .chain(snapshot.succession_claims.iter().map(|record| record.payload.epoch))
                        .fold(snapshot.genesis_epoch, u64::max);
                    meta_mesh_core::verify_workspace_ownership_transfer(&transfer, &workspace,
                        &snapshot.expected_current_owner, epoch, now_ms.into())?;
                    let mut doc = AutoCommit::load(&next.replica.admitted).map_err(|error| error.to_string())?;
                    let heads: BTreeSet<_> = doc.get_heads().into_iter().map(|head| head.to_string()).collect();
                    let proposed: BTreeSet<_> = transfer.payload.workspace_heads.iter().cloned().collect();
                    if heads.is_empty() || heads != proposed || proposed.len() != transfer.payload.workspace_heads.len() {
                        return Err("Workspace ownership proposal does not cover the current frontier".into());
                    }
                    match (&self.config.archive_authority, &proposal.scope_authority_snapshot) {
                        (Some(current), Some(incoming)) => {
                            let merged = meta_mesh_core::merge_scope_authority_snapshots_at(Some(current), incoming, now_ms.into())?;
                            let scope = meta_mesh_core::validate_scope_authority_at(&merged, now_ms.into())?;
                            if merged != *incoming || scope.scope_id != workspace ||
                                scope.controller.person_id != transfer.payload.to_owner_person_id ||
                                scope.controller.public_key != transfer.payload.to_owner_public_key {
                                return Err("Workspace ownership proposal has invalid scope authority".into());
                            }
                        }
                        (None, None) => {}
                        _ => return Err("Workspace ownership proposal is missing scope authority".into()),
                    }
                    next.ownership_proposal = Some(proposal);
                }
            }
            Event::RecordSamePersonApproval { approval, identity, certificates, grant } => {
                let intent = self.validate_same_person_approval(&approval, &identity, &certificates, grant.as_ref(),
                    &self.config.local_person, &self.config.local_device, now_ms)?;
                let evidence = SamePersonEvidence { identity, certificates, grant };
                if let Some(previous) = next.same_person_approvals.get(&intent) {
                    if previous != &approval { return Err("Same-person enrollment conflicts with its receipt".into()); }
                    if next.same_person_evidence.get(&intent).is_some_and(|old| old != &evidence) {
                        return Err("Same-person enrollment conflicts with its proof".into());
                    }
                } else {
                    next.same_person_approvals.insert(intent.clone(), approval);
                    next.delivery.changed_payload();
                    effects.extend(next.delivery.schedule_payloads(&next.replica.snapshot, now_ms));
                }
                next.same_person_evidence.insert(intent, evidence);
            }
            Event::AdoptSamePersonApproval { approval, identity, certificates, grant, endpoint, handshake } => {
                if self.config.local_person != next.replica.snapshot.expected_current_owner.person_id {
                    return Err("Only the current workspace owner can retain member device evidence".into());
                }
                let admitted = self.verify_peer_access(&endpoint, handshake.clone(), now_ms)?;
                let supplied = grant.as_ref().map(serde_json::to_value).transpose().map_err(|error| error.to_string())?;
                let claimed = handshake.pointer("/peer/grant").filter(|value| !value.is_null()).cloned();
                let role = serde_json::to_value(&admitted.role).map_err(|error| error.to_string())?;
                if supplied != claimed || approval.pointer("/payload/role") != Some(&role) {
                    return Err("Same-person evidence differs from the admitted peer".into());
                }
                let intent = self.validate_same_person_approval(&approval, &identity, &certificates, grant.as_ref(),
                    &admitted.person_id, &admitted.device_id, now_ms)?;
                let evidence = SamePersonEvidence { identity, certificates, grant };
                if let Some(previous) = next.same_person_approvals.get(&intent) {
                    if previous != &approval || next.same_person_evidence.get(&intent).is_some_and(|old| old != &evidence) {
                        return Err("Same-person enrollment conflicts with its receipt".into());
                    }
                } else { next.same_person_approvals.insert(intent.clone(), approval); }
                next.same_person_evidence.insert(intent, evidence);
            }
            Event::Tick => {
                next.schedule_peers(now_ms, &mut effects);
                if self.config.mirror.is_some() {
                    next.schedule_mirror(now_ms, &mut effects, true, false);
                }
            }
            Event::TickPeers => next.schedule_peers(now_ms, &mut effects),
            Event::TickMirror { send } => {
                self.scope()?;
                next.schedule_mirror(now_ms, &mut effects, send, true);
            }
            Event::AdoptGrantUpdate { update_id, previous, grant, endpoint, handshake } => {
                self.ensure_writable()?;
                if update_id.is_empty() || update_id.len() > 256 { return Err("Workspace grant update identifier is invalid".into()); }
                let peer = self.verify_peer_access(&endpoint, handshake, now_ms)?;
                let owner = &next.replica.snapshot.expected_current_owner;
                if peer.person_id != owner.person_id { return Err("Workspace grant update requires the current owner".into()); }
                if let Some(existing) = next.adopted_grant_updates.get(&update_id) {
                    if existing.previous != previous || existing.grant != grant { return Err("Workspace grant update conflicts with its receipt".into()); }
                    if next.local_grant.as_ref() == Some(&grant_binding(&grant)?) {
                        effects.push(Effect::GrantUpdated { previous, grant });
                    }
                } else {
                    let old: meta_mesh_core::WorkspaceGrant = serde_json::from_value(previous.clone()).map_err(|error| error.to_string())?;
                    let new: meta_mesh_core::WorkspaceGrant = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
                    if next.local_grant.as_ref() != Some(&grant_binding(&previous)?) || old.payload.person_id != self.config.local_person ||
                        new.payload.person_id != self.config.local_person || old.payload.workspace_id != workspace || new.payload.workspace_id != workspace {
                        return Err("Workspace grant update basis differs".into());
                    }
                    let identity = meta_mesh_core::PublicIdentity { person_id: owner.person_id.clone(), public_key: owner.public_key.clone(), display_name: String::new() };
                    meta_mesh_core::verify_workspace_grant(&new, &workspace, &self.config.local_person, &identity, &owner.certificates)?;
                    self.verified_member_grant(&self.config.local_person, &new, now_ms)?;
                    let credential = serde_json::json!({ "ownerPersonId": owner.person_id,
                        "catalog": { "revocations": next.replica.snapshot.revocations, "deviceRevocations": next.replica.snapshot.device_revocations,
                            "departures": next.replica.snapshot.departures } });
                    if meta_mesh_core::is_grant_revoked(&credential, &self.config.local_person, Some(&grant)) {
                        return Err("Workspace grant update was revoked".into());
                    }
                    if new.payload.effective_access_epoch() <= old.payload.effective_access_epoch() ||
                        !(new.payload.role == old.payload.role || old.payload.role == meta_mesh_core::WorkspaceRole::Visitor && new.payload.role == meta_mesh_core::WorkspaceRole::Editor) {
                        return Err("Workspace grant update role or generation is invalid".into());
                    }
                    next.local_grant = Some(grant_binding(&grant)?);
                    next.adopted_grant_updates.insert(update_id, GrantUpdate { previous: previous.clone(), grant: grant.clone() });
                    effects.push(Effect::GrantUpdated { previous, grant });
                }
            }
            Event::RecordGrantUpdate { update_id, previous, grant } => {
                self.ensure_writable()?;
                if update_id.is_empty() || update_id.len() > 256 || self.config.local_person != next.replica.snapshot.expected_current_owner.person_id {
                    return Err("Workspace grant update requires the current owner".into());
                }
                if let Some(existing) = next.grant_updates.get(&update_id) {
                    if existing.previous != previous || existing.grant != grant { return Err("Workspace grant update conflicts with its receipt".into()); }
                } else {
                    let old: meta_mesh_core::WorkspaceGrant = serde_json::from_value(previous.clone()).map_err(|error| error.to_string())?;
                    let new: meta_mesh_core::WorkspaceGrant = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
                    if old.payload.person_id != new.payload.person_id || old.payload.workspace_id != workspace || new.payload.workspace_id != workspace {
                        return Err("Workspace grant update recipient differs".into());
                    }
                    let mut admitted = self.admitted_member_grants(&old.payload.person_id, now_ms)?;
                    for (id, update) in &self.state.grant_updates {
                        let issued: meta_mesh_core::WorkspaceGrant = serde_json::from_value(update.grant.clone()).map_err(|error| error.to_string())?;
                        if issued.payload.person_id == old.payload.person_id {
                            self.grant_update(id, now_ms)?;
                            admitted.push(issued);
                        }
                    }
                    let epoch = admitted.iter().map(|value| value.payload.effective_access_epoch()).max()
                        .ok_or("Workspace member has no current admitted grant")?;
                    if old.payload.effective_access_epoch() != epoch ||
                        admitted.iter().any(|value| value.payload.effective_access_epoch() == epoch && value != &old) {
                        return Err("Workspace grant update basis is stale or ambiguous".into());
                    }
                    let current_owner = &next.replica.snapshot.expected_current_owner;
                    let identity = meta_mesh_core::PublicIdentity { person_id: current_owner.person_id.clone(), public_key: current_owner.public_key.clone(), display_name: String::new() };
                    meta_mesh_core::verify_workspace_grant(&new, &workspace, &new.payload.person_id, &identity, &current_owner.certificates)?;
                    if new.payload.effective_access_epoch() != self.next_invitation_epoch()? ||
                        !(new.payload.role == old.payload.role || old.payload.role == meta_mesh_core::WorkspaceRole::Visitor && new.payload.role == meta_mesh_core::WorkspaceRole::Editor) {
                        return Err("Workspace grant update role or generation is invalid".into());
                    }
                    next.delivery.changed_payload();
                    next.grant_update_generations.insert(update_id.clone(), next.delivery.payload_generation());
                    next.grant_updates.insert(update_id, GrantUpdate { previous, grant });
                    effects.extend(next.delivery.schedule_payloads(&next.replica.snapshot, now_ms));
                }
            }
            Event::RecordInvitation { invitation_id, endpoint, handshake } => {
                if invitation_id.is_empty() || invitation_id.len() > 256 ||
                    self.config.local_person != next.replica.snapshot.expected_current_owner.person_id {
                    return Err("Workspace invitation requires the current owner".into());
                }
                let admitted = self.verify_peer_access(&endpoint, handshake.clone(), now_ms)?;
                let grant = handshake.pointer("/peer/grant").filter(|value| !value.is_null())
                    .ok_or("Workspace invitation requires a signed grant")?.clone();
                if let Some(existing) = next.invitation_receipts.get(&invitation_id) {
                    if existing.person != admitted.person_id || existing.device != admitted.device_id || existing.grant != grant { return Err("Workspace invitation conflicts with its receipt".into()); }
                } else {
                    let current_owner = &next.replica.snapshot.expected_current_owner;
                    let owner_identity = meta_mesh_core::PublicIdentity { person_id: current_owner.person_id.clone(), public_key: current_owner.public_key.clone(), display_name: String::new() };
                    let parsed: meta_mesh_core::WorkspaceGrant = serde_json::from_value(grant.clone()).map_err(|error| error.to_string())?;
                    meta_mesh_core::verify_workspace_grant(&parsed, &workspace, &admitted.person_id, &owner_identity, &current_owner.certificates)?;
                    let receipt = InvitationReceipt { person: admitted.person_id, device: admitted.device_id, grant, issuer: current_owner.person_id.clone() };
                    let epoch = receipt.grant.pointer("/payload/accessEpoch").and_then(Value::as_u64).unwrap_or(1);
                    let previous_receipt = next.invitation_receipts.values().filter(|previous| previous.person == receipt.person)
                        .map(|previous| previous.grant.pointer("/payload/accessEpoch").and_then(Value::as_u64).unwrap_or(1)).max().unwrap_or(0);
                    let previous_proof = next.replica.retained_proofs().iter().filter_map(|proof| proof.grant.as_ref())
                        .filter(|grant| grant.payload.person_id == receipt.person)
                        .map(|grant| grant.payload.effective_access_epoch()).max().unwrap_or(0);
                    if epoch <= previous_receipt.max(previous_proof) { return Err("Workspace invitation access generation is stale".into()); }
                    next.invitation_receipts.insert(invitation_id, receipt);
                }
            }
            Event::PeerRoute {
                endpoint,
                handshake,
            } => {
                next.delivery.route(
                    endpoint,
                    handshake,
                    &next.replica.snapshot,
                    now_ms,
                    &self.config.local_device,
                )?;
            }
            Event::ForgetPeerRoutes { device } => {
                next.delivery.forget_routes(device.as_deref());
            }
            Event::PeerFrame {
                endpoint,
                handshake,
                id,
                frame,
                retain_departure_receipt,
            } => {
                self.ensure_writable()?;
                if id != frame.id()? {
                    return Err("Workspace batch ID mismatch".into());
                }
                if self.verify_departure_receipt(
                    &endpoint,
                    handshake.clone(),
                    &id,
                    &frame,
                    now_ms,
                )? {
                    return Ok(vec![Effect::AckPeer {
                        id,
                        authors: BTreeSet::new(),
                    }]);
                }
                if frame.departure.is_none() && !frame.departure_blobs.is_empty() {
                    return Err("Attachment delivery requires a workspace departure".into());
                }
                let device_id = next.delivery.route(
                    endpoint,
                    handshake,
                    &next.replica.snapshot,
                    now_ms,
                    &self.config.local_device,
                )?;
                let mut authors = BTreeSet::new();
                if !next.delivery.journal.contains_key(&id) {
                    let before = next.replica.admitted.clone();
                    archive = self.activate_lineage(&mut next, &frame.baselines)?;
                    let active_archive =
                        || archive.as_ref().map_or_else(load_checkpoint_archive, Ok);
                    let mut received =
                        next.replica
                            .receive(&frame, &mut self.app, active_archive, now_ms)?;
                    for proof in &frame.proofs {
                        let writer = &proof.signed.payload;
                        if writer
                            .hashes
                            .iter()
                            .any(|hash| received.new_hashes.contains(hash))
                        {
                            authors.insert((writer.person_id.clone(), writer.device_id.clone()));
                        }
                    }
                    if self.receive_departure(&mut next, frame.departure.as_ref(), now_ms)? {
                        received.plan = Some(next.replica.evaluate(
                            &mut self.app,
                            active_archive()?,
                            now_ms,
                        )?);
                    }
                    let mut mirror = self.config.mirror.as_ref();
                    if mirror.is_some() {
                        let decisions = received
                            .plan
                            .as_ref()
                            .map(|plan| plan.decisions.as_slice())
                            .or(next.replica.review_decisions.as_deref())
                            .unwrap_or_default();
                        let mut waiting = false;
                        let mut rejected = false;
                        for hash in &received.hashes {
                            match decisions
                                .iter()
                                .find(|decision| decision.hash == *hash)
                                .map(|decision| &decision.status)
                            {
                                Some(CausalAdmissionStatus::Admitted { .. }) => (),
                                Some(CausalAdmissionStatus::Quarantined { .. }) => rejected = true,
                                Some(CausalAdmissionStatus::Pending { .. }) => waiting = true,
                                // With unchanged evidence the checkpoint stores only exceptions to admission.
                                None => waiting |= received.plan.is_some(),
                            }
                        }
                        if waiting && !rejected {
                            next.pending_mirror.insert(id.clone());
                        }
                        if waiting || rejected {
                            mirror = None;
                        }
                    }
                    next.record(frame, mirror)?;
                    if let Some(plan) = received.plan {
                        next.resolve_admission(&plan, self.config.mirror.as_ref(), &self.app)?;
                    }
                    if before != next.replica.admitted {
                        effects.push(self.invalidation());
                    }
                }
                if retain_departure_receipt
                    && next
                        .delivery
                        .journal
                        .get(&id)
                        .is_some_and(|frame| frame.departure.is_some())
                {
                    next.departure_receipts.insert(id.clone());
                }
                next.delivery.confirm(&device_id, &id);
                effects.push(Effect::AckPeer { id, authors });
            }
            Event::PeerAck {
                endpoint,
                device,
                id,
            } => {
                let route = next
                    .delivery
                    .routes
                    .get(&device)
                    .and_then(|routes| routes.values().find(|route| route.endpoint == endpoint))
                    .ok_or("ACK has no admitted route")?;
                let peer = admit_mesh_peer(
                    route.handshake.clone(),
                    &next.replica.snapshot,
                    &endpoint,
                    now_ms.into(),
                )?;
                if !next.departure.as_ref().is_some_and(|(pending, _)| {
                    pending == &id && peer.person_id == self.config.local_person
                }) {
                    next.delivery.confirm(&device, &id);
                }
            }
            Event::FlushPeer { endpoint } => {
                let (device, _) = next
                    .delivery
                    .preferred_routes(&next.replica.snapshot, now_ms)
                    .find(|(_, route)| route.endpoint == endpoint)
                    .ok_or("Workspace peer route is no longer admitted")?;
                effects.extend(next.delivery.next_send(device, &endpoint));
            }
            Event::PeerPayloadChanged => {
                self.ensure_writable()?;
                next.delivery.changed_payload();
                effects.extend(
                    next.delivery
                        .schedule_payloads(&next.replica.snapshot, now_ms),
                );
            }
            Event::PeerPayloadAck {
                endpoint,
                device,
                generation,
            } => {
                let route = next
                    .delivery
                    .routes
                    .get(&device)
                    .and_then(|routes| routes.values().find(|route| route.endpoint == endpoint))
                    .ok_or("Payload receipt has no admitted route")?;
                let peer = admit_mesh_peer(
                    route.handshake.clone(),
                    &next.replica.snapshot,
                    &endpoint,
                    now_ms.into(),
                )?;
                if generation <= next.delivery.payload_generation() {
                    for (id, update) in &next.grant_updates {
                        if next.grant_update_generations.get(id).is_some_and(|value| *value <= generation) &&
                            update.grant.pointer("/payload/personId").and_then(Value::as_str) == Some(&peer.person_id) {
                            next.grant_update_acks.entry(id.clone()).or_default().insert(device.clone());
                        }
                    }
                }
                next.delivery.confirm_payload(&device, generation);
            }
            Event::MirrorSnapshot { baseline, route } => {
                if !route.is_empty() {
                    if self.history_baseline_id() != Some(&baseline)
                        || route.len() > MAX_ARCHIVE_ROUTE_BYTES
                    {
                        return Err("Invalid workspace mirror archive route".into());
                    }
                    next.mirror.archive_route = Some(route);
                }
                self.prune_blob_coverage(&mut next)?;
                next.queue_snapshot(self.scope()?)?;
            }
            Event::MirrorDetached => {
                if self.config.mirror.is_some() {
                    return Err("Workspace mirror scope remains configured".into());
                }
                next.mirror = Mirror::default();
                next.pending_mirror.clear();
                next.poll_at = 0;
                next.upload_at = 0;
                next.chunk_at = 0;
            }
            Event::MirrorRekey {
                previous_epoch,
                send,
            } => {
                let mirror = self.scope()?;
                if mirror.key_epoch <= previous_epoch
                    || !mirror.history.contains_key(&previous_epoch)
                {
                    return Err("Workspace mirror rotation must retain its prior epoch".into());
                }
                next.mirror.outbox.clear();
                next.mirror.in_flight_upload = None;
                next.mirror.uploaded.clear();
                next.mirror.uploaded_blobs.clear();
                next.mirror.blob_coverage.clear();
                next.mirror.waiting_blob_coverage.clear();
                for upload in next.mirror.upload_blobs.values_mut() {
                    upload.next = 0;
                    upload.pending_digest = None;
                    upload.receipts.clear();
                }
                next.poll_at = 0;
                next.upload_at = 0;
                next.chunk_at = 0;
                if send {
                    next.queue_snapshot(mirror)?;
                }
            }
            Event::MirrorStored { id } => {
                if next.mirror.outbox.remove(&id).is_some() {
                    if next.mirror.in_flight_upload.as_deref() == Some(id.as_str()) {
                        next.mirror.in_flight_upload = None;
                    }
                    next.mirror.uploaded.insert(id);
                    next.upload_at = 0;
                }
            }
            Event::MirrorWriteRejected { id } => {
                self.scope()?;
                if let Some(upload) = next.mirror.outbox.get_mut(&id) {
                    upload.refresh_required = true;
                    next.poll_at = 0;
                    next.upload_at = 0;
                }
            }
            Event::MirrorInventory { after, entries } => {
                self.scope()?;
                if after == next.mirror.scan_after() {
                    let mut previous = after;
                    if entries.len() > 128 {
                        return Err("Invalid Rusty inventory size".into());
                    }
                    for entry in &entries {
                        if entry.sequence <= previous || !valid_object_id(&entry.object_id) {
                            return Err("Invalid Rusty inventory entry".into());
                        }
                        previous = entry.sequence;
                    }
                    if let Some(entry) = entries.into_iter().next() {
                        effects.push(Effect::GetObject {
                            sequence: entry.sequence,
                            object_id: entry.object_id,
                        });
                    } else if next.mirror.waiting.is_empty() {
                        for upload in next.mirror.outbox.values_mut() {
                            if upload.refresh_required
                                && next.mirror.cursor > upload.observed_sequence
                            {
                                upload.observed_sequence = next.mirror.cursor;
                                upload.refresh_required = false;
                            }
                        }
                    }
                }
            }
            Event::MirrorObject { sequence, object } => {
                self.ensure_writable()?;
                if sequence <= next.mirror.scan_after() {
                    return Ok(effects);
                }
                let (mut frame, baselines, route, coverage) = match self.scope()?.open(object)? {
                    MirrorRecord::Delta { frame } => (frame, vec![], None, vec![]),
                    MirrorRecord::Snapshot { frame, baselines, archive_route, blob_coverage } => (frame, baselines, archive_route, blob_coverage),
                };
                let lineage = if baselines.is_empty() {
                    &frame.baselines
                } else {
                    &baselines
                };
                let carries_history = !lineage.is_empty();
                archive = self.activate_lineage(&mut next, lineage)?;
                if let Some(route) = route
                    && route.len() <= MAX_ARCHIVE_ROUTE_BYTES
                    && !baselines.is_empty()
                    && baselines.len() == next.baselines.len()
                {
                    next.mirror.archive_route = Some(route);
                }
                let active_archive = || archive.as_ref().map_or_else(load_checkpoint_archive, Ok);
                let had_changes = !frame.changes.is_empty();
                let genesis_hash = archive
                    .as_ref()
                    .and_then(Archive::verified)
                    .map(|basis| &basis.envelope().payload.genesis_hash)
                    .or_else(|| {
                        self.baseline
                            .as_ref()
                            .map(|baseline| &baseline.genesis_hash)
                    });
                if let Some(genesis_hash) = genesis_hash {
                    frame.id()?;
                    let active = next
                        .baselines
                        .last()
                        .ok_or("Workspace archive proof is unavailable")?;
                    next.replica.exclude_superseded_mirror_changes(
                        &mut frame,
                        &mut next.mirror.superseded,
                        |hash| {
                            let hash = hash.to_string();
                            Ok(&hash != genesis_hash
                                && active_archive()?.verify_frontier(&[hash], active).is_ok())
                        },
                    )?;
                }
                let before = next.replica.admitted.clone();
                let mut received =
                    next.replica
                        .receive(&frame, &mut self.app, active_archive, now_ms)?;
                if self.receive_departure(&mut next, frame.departure.as_ref(), now_ms)? {
                    received.plan = Some(next.replica.evaluate(
                        &mut self.app,
                        active_archive()?,
                        now_ms,
                    )?);
                }
                next.mirror.waiting.insert(sequence, received.hashes);
                if let Some(plan) = received.plan {
                    next.resolve_admission(&plan, self.config.mirror.as_ref(), &self.app)?;
                } else {
                    next.mirror
                        .resolve(next.replica.review_decisions.as_deref().unwrap_or_default());
                }
                if !coverage.is_empty() {
                  if let Some(files) = self.app.referenced_blobs(&next.replica.admitted).map_err(|error| error.to_string())? {
                    next.mirror.blob_coverage.retain(|_, proof| files.contains(&proof.descriptor));
                    next.mirror.uploaded_blobs.retain(|id| files.iter().any(|file| &file.blob_id == id));
                    for proof in coverage {
                        if self.scope()?.verify_blob_coverage(&proof).is_err() { continue; }
                        if files.contains(&proof.descriptor) {
                            next.mirror.uploaded_blobs.insert(proof.descriptor.blob_id.clone());
                            next.mirror.blob_coverage.insert(proof.descriptor.blob_id.clone(), proof);
                        } else if next.mirror.waiting.contains_key(&sequence) {
                            next.mirror.waiting_blob_coverage.entry(sequence).or_default().push(proof);
                        }
                    }
                    if serde_json::to_vec(&next.mirror.waiting_blob_coverage).map_err(|error| error.to_string())?.len() > 16 * 1024 * 1024 {
                        return Err("Pending mirror blob coverage exceeds limit".into());
                    }
                  }
                }
                let mut frame = frame;
                if carries_history {
                    frame.baselines.clone_from(&next.baselines);
                }
                if !had_changes || !frame.changes.is_empty() || frame.departure.is_some() {
                    next.delivery.journal.entry(frame.id()?).or_insert(frame);
                }
                next.poll_at = 0;
                if archive.is_some() || before != next.replica.admitted {
                    effects.push(self.invalidation());
                }
            }
            Event::QueueBlobs { descriptors } => {
                self.ensure_writable()?;
                self.scope()?;
                for descriptor in descriptors {
                    descriptor.validate()?;
                    if !next.mirror.uploaded_blobs.contains(&descriptor.blob_id) {
                        next.mirror
                            .upload_blobs
                            .entry(descriptor.blob_id.clone())
                            .or_insert(BlobUpload {
                                descriptor,
                                next: 0,
                                pending_digest: None,
                                receipts: Vec::new(),
                            });
                    }
                }
            }
            Event::BlobPlaintext {
                descriptor,
                index,
                bytes,
            } => {
                let scope = self.scope()?;
                if next
                    .mirror
                    .upload_blobs
                    .get(&descriptor.blob_id)
                    .is_some_and(|job| job.next == index && job.descriptor == descriptor)
                {
                    let chunk = derive_rusty_blob_chunk(&scope.key, &descriptor, index)?;
                    let bytes = encrypt_blob_chunk(&chunk, &bytes)?;
                    if let Some(upload) = next.mirror.upload_blobs.get_mut(&descriptor.blob_id) {
                        upload.pending_digest = Some(BASE64.encode(Sha256::digest(&bytes)));
                    }
                    effects.push(Effect::PutChunk {
                        descriptor,
                        index,
                        object_id: chunk.object_id,
                        bytes,
                    });
                }
            }
            Event::BlobStored {
                blob_id,
                index,
                object_id,
                receipt,
            } => {
                let scope = self.scope()?;
                if let Some(job) = next.mirror.upload_blobs.get(&blob_id) {
                    if derive_rusty_blob_chunk(&scope.key, &job.descriptor, index)?.object_id != object_id ||
                        receipt.payload.get("ciphertextDigest").and_then(Value::as_str) != job.pending_digest.as_deref() {
                        return Err("Rusty blob completion does not match scheduled chunk".into());
                    }
                    scope.verify_blob_receipt(&job.descriptor, index, &receipt)?;
                    if let Some(proof) = next.mirror.chunk_stored(&blob_id, index, receipt, scope.key_epoch) {
                        if self.verify_blob_reference(&proof.descriptor)? {
                            if let Some(files) = self.app.referenced_blobs(&next.replica.admitted).map_err(|error| error.to_string())? {
                                next.mirror.blob_coverage.retain(|_, entry| files.contains(&entry.descriptor));
                                next.mirror.uploaded_blobs.retain(|id| files.iter().any(|file| &file.blob_id == id));
                            }
                            next.queue_snapshot(scope)?;
                        } else {
                            next.mirror.blob_coverage.remove(&blob_id);
                            next.mirror.uploaded_blobs.remove(&blob_id);
                        }
                    }
                    next.chunk_at = 0;
                }
            }
            Event::Authority { mut snapshot } | Event::ReconnectDevice { mut snapshot, .. } => {
                let old = &next.replica.snapshot;
                if snapshot.workspace_id != workspace
                    || snapshot.genesis_owner.person_id != old.genesis_owner.person_id
                    || snapshot.genesis_owner.public_key != old.genesis_owner.public_key
                    || snapshot.genesis_epoch != old.genesis_epoch
                    || !preserves(&old.ownership_transfers, &snapshot.ownership_transfers)
                    || !preserves(&old.succession_claims, &snapshot.succession_claims)
                    || !preserves(&old.revocations, &snapshot.revocations)
                    || !preserves(&old.device_revocations, &snapshot.device_revocations)
                    || !preserves(&old.departures, &snapshot.departures)
                {
                    return Err("Workspace authority regressed or changed genesis".into());
                }
                retain_authority_certificates(&mut snapshot.genesis_owner, &old.genesis_owner);
                retain_authority_certificates(
                    &mut snapshot.expected_current_owner,
                    &old.expected_current_owner,
                );
                snapshot.document.clone_from(&old.document);
                if snapshot.expected_current_owner.person_id != old.expected_current_owner.person_id ||
                    snapshot.expected_current_owner.public_key != old.expected_current_owner.public_key {
                    next.succession_policy = None;
                    next.succession_votes.clear();
                }
                if snapshot.expected_current_owner.person_id == self.config.local_person {
                    next.local_grant = None;
                }
                next.replica.snapshot = snapshot;
                if next.ownership_proposal.as_ref().is_some_and(|proposal| proposal.transfer.as_ref().is_some_and(|record| next.replica.snapshot.ownership_transfers.contains(record))) {
                    next.ownership_proposal = None;
                }
                if let Some(proposal) = &mut next.ownership_proposal {
                    if proposal.claim.as_ref().is_some_and(|record| next.replica.snapshot.succession_claims.contains(record)) { proposal.committed = true; }
                }
                let active_archive = load_checkpoint_archive()?;
                let plan = next
                    .replica
                    .evaluate(&mut self.app, active_archive, now_ms)?;
                if let Some((previous, grant)) = renewal {
                    next.local_grant = Some(self.reconnected_grant(&next, &previous, &grant)?);
                }
                next.resolve_admission(&plan, self.config.mirror.as_ref(), &self.app)?;
                effects.push(self.invalidation());
            }
            Event::BeginDeparture {
                record,
                signer,
                blobs,
            } => {
                if next
                    .departure
                    .as_ref()
                    .is_some_and(|(_, saved)| *saved == record)
                {
                    return Ok(vec![]);
                }
                self.ensure_writable()?;
                if signer.person_id != self.config.local_person
                    || signer.person_id == next.replica.snapshot.expected_current_owner.person_id
                    || record.payload.access_epoch != self.config.local_access_epoch
                {
                    return Err("Departure does not cover local membership".into());
                }
                verify_workspace_departure(&record, &workspace, &signer, now_ms.into())?;
                departure_frontier(&next.replica.admitted, &record)?;
                let evidence = meta_mesh_core::authorization::WorkspaceDepartureEvidence {
                    record: record.clone(),
                    authority: signer,
                };
                for descriptor in &blobs {
                    self.verify_blob_reference(descriptor)?;
                    if self.config.mirror.is_some()
                        && !next.mirror.uploaded_blobs.contains(&descriptor.blob_id)
                    {
                        next.mirror
                            .upload_blobs
                            .entry(descriptor.blob_id.clone())
                            .or_insert_with(|| BlobUpload {
                                descriptor: descriptor.clone(),
                                next: 0,
                                pending_digest: None,
                                receipts: Vec::new(),
                            });
                    }
                }
                let mut frame = next.replica.export()?;
                frame.baselines.clone_from(&next.baselines);
                frame.departure = Some(evidence);
                frame.departure_blobs = blobs;
                let id = frame.id()?;
                if let Some(scope) = &self.config.mirror {
                    let mut snapshot = frame.clone();
                    snapshot.departure_blobs.clear();
                    next.queue_snapshot_frame(scope, snapshot)?;
                }
                next.delivery.journal.insert(id.clone(), frame);
                next.departure = Some((id, record));
            }
            Event::HistoryLineage { baselines } => {
                self.ensure_writable()?;
                archive = self.activate_lineage(&mut next, &baselines)?;
                if let Some(active_archive) = &archive {
                    next.replica
                        .evaluate(&mut self.app, active_archive, now_ms)?;
                    let mut frame = next.replica.export()?;
                    frame.baselines.clone_from(&next.baselines);
                    next.record(frame, None)?;
                    if let Some(scope) = &self.config.mirror {
                        if let Some(route) = archive_route {
                            if route.is_empty() || route.len() > MAX_ARCHIVE_ROUTE_BYTES {
                                return Err("Invalid workspace mirror archive route".into());
                            }
                            next.mirror.archive_route = Some(route);
                        }
                        self.prune_blob_coverage(&mut next)?;
                        next.queue_snapshot(scope)?;
                    }
                    effects.push(self.invalidation());
                }
            }
            Event::KeeperPaired { keeper, policy } => {
                next.keeper.policies.insert(keeper, policy);
            }
            Event::WorkspaceDiscovered {
                workspace,
                created_here,
            } => {
                if next.catalog.insert(workspace.clone()) {
                    if created_here {
                        next.keeper.created(&workspace);
                    }
                    next.recovery.insert(workspace.clone());
                    effects.push(Effect::RecoverWorkspace { workspace });
                }
            }
            Event::WorkspaceRecovered { workspace } => {
                next.recovery.remove(&workspace);
            }
            Event::KeeperProvisioned { keeper, workspace } => {
                next.keeper.provisioned(keeper, workspace)
            }
        }
        if let Some((id, record)) = next.departure.as_ref().filter(|_| !next.left) {
            let delivered = next.delivery.has_confirmation(id)
                || self.config.mirror.is_some()
                    && next.mirror.outbox.is_empty()
                    && next.mirror.upload_blobs.is_empty();
            if delivered {
                let evidence = next.delivery.journal.get(id).and_then(|frame| frame.departure.as_ref())
                    .ok_or("Workspace departure evidence is unavailable")?.clone();
                if evidence.record != *record { return Err("Workspace departure evidence changed".into()); }
                if !next.replica.snapshot.departures.contains(&evidence) {
                    next.replica.snapshot.departures.push(evidence.clone());
                }
                effects.push(Effect::Departed {
                    record: record.clone(),
                    signer: evidence.authority,
                });
                next.left = true;
            }
        }
        let mut after_authority = next.replica.snapshot.clone();
        after_authority.document.clear();
        if before_authority != after_authority {
            next.delivery.changed_payload();
            let credential = serde_json::json!({ "ownerPersonId": after_authority.expected_current_owner.person_id,
                "catalog": { "revocations": after_authority.revocations, "deviceRevocations": after_authority.device_revocations,
                    "departures": after_authority.departures } });
            let prior_votes = next.succession_votes.len();
            next.succession_votes.retain(|vote| {
                serde_json::to_value(&vote.voter_grant).is_ok_and(|grant|
                    !meta_mesh_core::is_grant_revoked(&credential, &vote.signed.payload.voter_person_id, Some(&grant))) &&
                    !after_authority.device_revocations.iter().any(|entry| entry.record.payload.person_id == vote.signed.payload.voter_person_id &&
                        entry.record.payload.device_id == vote.signed.signer_key_id)
            });
            if next.succession_votes.len() != prior_votes { next.delivery.changed_payload(); }
            effects.push(Effect::AuthorityChanged { before: before_authority, after: after_authority,
                local_retired: next.left || self.fenced_at(&next) });
        }
        self.state = next;
        if let Some(archive) = archive {
            self.baseline = archive.identity();
            self.archive = OnceLock::from(Ok(archive));
        }
        Ok(effects)
    }

    /// Validate attachments before a host fetches them. True means the exact
    /// batch already has a durable receipt and the host can skip file I/O.
    pub fn verify_departure_blobs(
        &self,
        endpoint: &str,
        handshake: Value,
        id: &str,
        frame: &Changes,
        now_ms: u64,
    ) -> Result<bool, String> {
        if self.verify_departure_receipt(endpoint, handshake.clone(), id, frame, now_ms)? {
            return Ok(true);
        }
        self.verify_peer_access(endpoint, handshake, now_ms)?;
        let departure = frame
            .departure
            .as_ref()
            .ok_or("Attachment delivery requires a workspace departure")?;
        if id != frame.id()? {
            return Err("Workspace batch ID mismatch".into());
        }
        verify_workspace_departure(
            &departure.record,
            self.workspace_id(),
            &departure.authority,
            now_ms.into(),
        )?;
        let (mut document, heads) =
            departure_frontier(self.admitted_document(), &departure.record)?;
        if document.get_heads() != heads {
            document = document
                .fork_at(&heads)
                .map_err(|error| error.to_string())?;
        }
        let files = self
            .app
            .referenced_blobs(&document.save())
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if frame.departure_blobs.len() > files.len()
            || frame
                .departure_blobs
                .iter()
                .any(|file| !files.contains(file))
        {
            return Err("Departure file is not referenced by the final document".into());
        }
        Ok(false)
    }

    fn verify_departure_receipt(
        &self,
        endpoint: &str,
        handshake: Value,
        id: &str,
        frame: &Changes,
        now_ms: u64,
    ) -> Result<bool, String> {
        let Some(departure) = &frame.departure else {
            return Ok(false);
        };
        let current = &self.state.replica.snapshot;
        if !self.state.departure_receipts.contains(id)
            || id != frame.id()?
            || !current.departures.contains(departure)
        {
            return Ok(false);
        }
        let mut before_departure = current.clone();
        before_departure
            .departures
            .retain(|entry| entry != departure);
        // Only replay the receipt for these exact retained bytes. All other revocations still apply.
        admit_mesh_peer(handshake, &before_departure, endpoint, now_ms.into())?;
        Ok(true)
    }

    fn receive_departure(
        &self,
        next: &mut Checkpoint,
        departure: Option<&meta_mesh_core::authorization::WorkspaceDepartureEvidence>,
        now_ms: u64,
    ) -> Result<bool, String> {
        let Some(departure) = departure else {
            return Ok(false);
        };
        let snapshot = &mut next.replica.snapshot;
        verify_workspace_departure(
            &departure.record,
            &snapshot.workspace_id,
            &departure.authority,
            now_ms.into(),
        )?;
        if departure.authority.person_id == snapshot.expected_current_owner.person_id {
            return Err("Workspace owner must transfer control before departing".into());
        }
        departure_frontier(&next.replica.admitted, &departure.record)?;
        if snapshot.departures.contains(departure) {
            return Ok(false);
        }
        snapshot.departures.push(departure.clone());
        Ok(true)
    }

    fn activate_lineage(
        &self,
        next: &mut Checkpoint,
        supplied: &[HistoryBaseline],
    ) -> Result<Option<Archive>, String> {
        let Some(first) = supplied.first() else {
            return Ok(None);
        };
        let conflict = || "History baseline lineage conflicts with local history".to_owned();
        let mut retained = next.baselines.as_slice();
        if retained
            .first()
            .is_some_and(|root| root.signed != first.signed)
        {
            let parent = first.payload()?.previous_baseline_id.ok_or_else(conflict)?;
            let parent_index = if self.history_baseline_id() == Some(parent.as_str()) {
                retained.len() - 1
            } else {
                retained
                    .iter()
                    .rposition(|baseline| {
                        baseline
                            .payload()
                            .is_ok_and(|payload| payload.baseline_id == parent)
                    })
                    .ok_or_else(conflict)?
            };
            retained = &retained[parent_index + 1..];
        }
        let count = supplied.len().min(retained.len());
        if supplied[..count]
            .iter()
            .zip(retained)
            .any(|(offered, current)| {
                offered.signed != current.signed || offered.document != current.document
            })
        {
            return Err(conflict());
        }
        let additional = &supplied[count..];
        if additional.is_empty() {
            return Ok(None);
        }
        self.activate(next, additional).map(Some)
    }

    fn activate(
        &self,
        next: &mut Checkpoint,
        additional: &[HistoryBaseline],
    ) -> Result<Archive, String> {
        next.baselines.extend_from_slice(additional);
        next.mirror.archive_route = None;
        let trust = self.config.archive_authority.as_ref();
        let policy = self.app.policy_id();
        let previous = Self::load_archive(&self.archive, &self.state, &self.config, policy)?;
        let mut archive = previous.append(&additional[0], trust, policy)?;
        let mut current =
            AutoCommit::load(&next.replica.admitted).map_err(|error| error.to_string())?;
        let heads: BTreeSet<_> = current
            .get_heads()
            .iter()
            .map(ToString::to_string)
            .collect();
        let source: BTreeSet<_> = archive
            .verified()
            .expect("baseline was supplied")
            .envelope()
            .payload
            .source_heads
            .iter()
            .cloned()
            .collect();
        let earlier: Vec<_> = heads.difference(&source).cloned().collect();
        if !earlier.is_empty() {
            archive
                .verify_frontier(&earlier, &additional[0])
                .map_err(|error| {
                    format!("History baseline does not cover the local frontier: {error}")
                })?;
        }
        archive.extend(&additional[1..], trust, policy)?;
        let basis = archive.verified().expect("baseline was supplied");
        let current_genesis = &basis.envelope().payload.genesis_hash;
        if additional[0].payload()?.archive.source_genesis.is_none() {
            next.mirror.superseded.extend(
                current
                    .get_changes(&[])
                    .iter()
                    .filter(|change| {
                        change.deps().is_empty() && change.hash().to_string() != *current_genesis
                    })
                    .map(Change::hash),
            );
        }
        next.remember_archived_frontiers(current_genesis)?;
        let mut snapshot = next.replica.snapshot.clone();
        snapshot.document = basis.document().to_vec();
        next.replica = Replica::new(snapshot);
        next.delivery.reset_history();
        next.pending_mirror.clear();
        Ok(archive)
    }

    fn scope(&self) -> Result<&MirrorScope, String> {
        self.config
            .mirror
            .as_ref()
            .ok_or_else(|| "Workspace has no Rusty mirror".into())
    }

    fn invalidation(&self) -> Effect {
        Effect::Invalidate {
            workspace: self.workspace_id().into(),
        }
    }

    fn ensure_writable(&self) -> Result<(), String> {
        if self.state.left || self.state.departure.is_some() || self.state.ownership_proposal.as_ref().is_some_and(|proposal| !proposal.committed) || self.fenced() {
            return Err("Workspace is fenced for writes".into());
        }
        Ok(())
    }

    fn fenced(&self) -> bool {
        self.fenced_at(&self.state)
    }

    fn fenced_at(&self, state: &Checkpoint) -> bool {
        let snapshot = &state.replica.snapshot;
        snapshot.device_revocations.iter().any(|entry| {
            entry.record.payload.device_id == self.config.local_device
                && entry.record.payload.person_id == self.config.local_person
        }) || snapshot.revocations.iter().any(|entry| {
            entry.payload.person_id == self.config.local_person
                && entry.payload.epoch >= self.config.local_access_epoch
        }) || snapshot.departures.iter().any(|entry| {
            entry.record.payload.person_id == self.config.local_person
                && entry.record.payload.access_epoch >= self.config.local_access_epoch
        })
    }
}

fn departure_frontier(
    bytes: &[u8],
    departure: &WorkspaceDeparture,
) -> Result<(AutoCommit, Vec<ChangeHash>), String> {
    let mut document = AutoCommit::load(bytes).map_err(|error| error.to_string())?;
    let heads = departure
        .payload
        .workspace_heads
        .iter()
        .map(|head| {
            head.parse()
                .ok()
                .filter(|hash| document.get_change_meta_by_hash(hash).is_some())
                .ok_or_else(|| "Departure snapshot is missing an admitted frontier".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((document, heads))
}

fn preserves<T: PartialEq>(current: &[T], incoming: &[T]) -> bool {
    current.iter().all(|record| incoming.contains(record))
}

fn retain_authority_certificates(current: &mut WorkspaceAuthority, prior: &WorkspaceAuthority) {
    if current.person_id == prior.person_id && current.public_key == prior.public_key {
        for certificate in &prior.certificates {
            if !current.certificates.contains(certificate) {
                current.certificates.push(certificate.clone());
            }
        }
    }
}

fn valid_object_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

impl Checkpoint {
    fn remember_archived_frontiers(&mut self, current_genesis: &str) -> Result<(), String> {
        for package in &self.baselines {
            let baseline = package.payload()?;
            // The signed source heads can return alone after Rusty has already
            // advanced past their parents. They are part of the archive too.
            let roots = [Some(baseline.genesis_hash), baseline.archive.source_genesis];
            for hash in roots.into_iter().flatten().chain(baseline.source_heads) {
                if hash != current_genesis {
                    self.mirror.superseded.insert(
                        hash.parse().map_err(|_| "Invalid archived history frontier")?,
                    );
                }
            }
        }
        Ok(())
    }

    fn resolve_admission<A: AppAuthority>(
        &mut self,
        plan: &CausalAdmissionPlan,
        scope: Option<&MirrorScope>,
        app: &A,
    ) -> Result<(), String> where A::Error: std::fmt::Display {
        self.mirror.resolve(&plan.decisions);
        if !self.mirror.waiting_blob_coverage.is_empty() {
            if let (Some(scope), Some(files)) = (scope, app.referenced_blobs(&self.replica.admitted).map_err(|error| error.to_string())?) {
                let pending = std::mem::take(&mut self.mirror.waiting_blob_coverage);
                for (sequence, proofs) in pending {
                    for proof in proofs {
                        if files.contains(&proof.descriptor) && scope.verify_blob_coverage(&proof).is_ok() {
                            self.mirror.uploaded_blobs.insert(proof.descriptor.blob_id.clone());
                            self.mirror.blob_coverage.insert(proof.descriptor.blob_id.clone(), proof);
                        } else if self.mirror.waiting.contains_key(&sequence) {
                            self.mirror.waiting_blob_coverage.entry(sequence).or_default().push(proof);
                        }
                    }
                }
            }
            self.mirror.waiting_blob_coverage.retain(|sequence, _| self.mirror.waiting.contains_key(sequence));
        }
        let Some(scope) = scope else {
            return Ok(());
        };
        for id in self.pending_mirror.clone() {
            let frame = &self.delivery.journal[&id];
            let mut ready = true;
            let mut quarantined = false;
            for bytes in &frame.changes {
                let hash = Change::try_from(bytes.as_slice())
                    .map_err(|error| error.to_string())?
                    .hash()
                    .to_string();
                match plan
                    .decisions
                    .iter()
                    .find(|decision| decision.hash == hash)
                    .map(|decision| &decision.status)
                {
                    Some(CausalAdmissionStatus::Admitted { .. }) => (),
                    Some(CausalAdmissionStatus::Quarantined { .. }) => {
                        quarantined = true;
                        ready = false;
                    }
                    _ => ready = false,
                }
            }
            if ready {
                self.record(frame.clone(), Some(scope))?;
            }
            if ready || quarantined {
                self.pending_mirror.remove(&id);
            }
        }
        Ok(())
    }

    fn record(&mut self, frame: Changes, scope: Option<&MirrorScope>) -> Result<(), String> {
        let id = frame.id()?;
        if let Some(scope) = scope {
            if !self.mirror.uploaded.contains(&id) && !self.mirror.outbox.contains_key(&id) {
                self.mirror.outbox.insert(
                    id.clone(),
                    MirrorUpload {
                        object: scope.seal(&MirrorRecord::Delta {
                            frame: frame.clone(),
                        })?,
                        observed_sequence: self.mirror.cursor,
                        refresh_required: false,
                    },
                );
            }
        }
        self.delivery.journal.entry(id).or_insert(frame);
        Ok(())
    }

    fn queue_snapshot(&mut self, scope: &MirrorScope) -> Result<(), String> {
        self.queue_snapshot_frame(scope, self.replica.export()?)
    }

    fn queue_snapshot_frame(&mut self, scope: &MirrorScope, frame: Changes) -> Result<(), String> {
        let object = self.seal_snapshot_frame(scope, frame)?;
        let id = format!("snapshot-{}", object.nonce);
        if !self.mirror.uploaded.contains(&id) {
            self.mirror.outbox.insert(
                id,
                MirrorUpload {
                    object,
                    observed_sequence: self.mirror.cursor,
                    refresh_required: false,
                },
            );
        }
        Ok(())
    }

    fn seal_snapshot_frame(
        &self,
        scope: &MirrorScope,
        mut frame: Changes,
    ) -> Result<BlindObject, String> {
        frame.baselines.clear();
        scope.seal(&MirrorRecord::Snapshot {
            frame,
            baselines: self.baselines.clone(),
            blob_coverage: self.mirror.blob_coverage.values().cloned().collect(),
            archive_route: self.mirror.archive_route.clone(),
        })
    }

    fn schedule_peers(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        effects.extend(self.delivery.schedule(&self.replica.snapshot, now_ms));
        if self.departure.is_none() {
            effects.extend(
                self.delivery
                    .schedule_payloads(&self.replica.snapshot, now_ms),
            );
        }
        effects.extend(
            self.recovery
                .iter()
                .map(|workspace| Effect::RecoverWorkspace {
                    workspace: workspace.clone(),
                }),
        );
        for workspace in &self.catalog {
            for keeper in self.keeper.pending(workspace) {
                effects.push(Effect::ProvisionKeeper {
                    keeper: keeper.clone(),
                    workspace: workspace.clone(),
                });
            }
        }
    }

    fn schedule_mirror(&mut self, now_ms: u64, effects: &mut Vec<Effect>, send: bool, poll: bool) {
        if self.departure.is_none() && (poll || now_ms >= self.poll_at) {
            if !poll {
                self.poll_at = now_ms.saturating_add(POLL_MS);
            }
            effects.push(Effect::Inventory {
                after: self.mirror.scan_after(),
            });
        }
        if !send {
            return;
        }
        let next_upload = self
            .mirror
            .in_flight_upload
            .as_ref()
            .and_then(|id| self.mirror.outbox.get_key_value(id))
            .or_else(|| self.mirror.outbox.first_key_value());
        if (poll || now_ms >= self.upload_at)
            && let Some((id, upload)) = next_upload
            && !upload.refresh_required
        {
            self.mirror.in_flight_upload = Some(id.clone());
            self.upload_at = now_ms.saturating_add(POLL_MS);
            effects.push(Effect::PutObject {
                id: id.clone(),
                object: upload.object.clone(),
                observed_sequence: upload.observed_sequence,
            });
        }
        if now_ms >= self.chunk_at
            && let Some(job) = self.mirror.upload_blobs.values().next()
        {
            self.chunk_at = now_ms.saturating_add(POLL_MS);
            let index = job.next;
            effects.push(Effect::ReadLocalBlob {
                descriptor: job.descriptor.clone(),
                index,
                offset: index * BLOB_CHUNK_BYTES as u64,
                length: meta_mesh_core::blob::chunk_plaintext_len(job.descriptor.size, index)
                    .expect("queued chunk exists"),
            });
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
