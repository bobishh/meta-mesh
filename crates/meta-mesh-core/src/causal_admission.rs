use std::{
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

use automerge::{AutoCommit, Automerge, Change, ROOT, ReadDoc, hydrate::Value as HydratedValue};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    IncomingWorkspaceChangeAuthorization, WorkspaceRole, WorkspaceWriteAuthorizationSnapshot,
};

/// Full raw Automerge history and its signed write proofs.
///
/// `snapshot.document` must contain the raw union of changes. The evaluator reads
/// hashes and dependencies from those signed Automerge changes; it does not trust
/// a host-provided graph or known-hash list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CausalAdmissionInput {
    pub records: Vec<IncomingWorkspaceChangeAuthorization>,
    pub snapshot: WorkspaceWriteAuthorizationSnapshot,
    /// Automerge Change bytes not yet integrated into `snapshot.document`.
    /// Parseable changes with missing dependencies stay visible as pending.
    #[serde(default)]
    pub pending_change_bytes: Vec<Vec<u8>>,
    /// Legacy receiver-time metadata. Historical causal admission does not use
    /// author timestamps to prove when an automation change was created.
    pub now_ms: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CausalAdmissionPlan {
    pub decisions: Vec<CausalAdmissionDecision>,
    /// Signed proof records verified against this complete history and authority
    /// snapshot. Host can persist these as projection metadata.
    pub verified_authorizations: Vec<IncomingWorkspaceChangeAuthorization>,
    /// Valid Automerge save containing only admitted changes and their admitted
    /// dependency closure. Raw signed history remains host-owned evidence.
    pub authorized_document: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CausalAdmissionDecision {
    pub hash: String,
    pub status: CausalAdmissionStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CausalAdmissionExtension {
    pub plan: CausalAdmissionPlan,
    pub reused_changes: usize,
    pub evaluated_changes: usize,
}

struct AdmittedPrefix {
    heads: Vec<automerge::ChangeHash>,
    change_count: usize,
    contains_automation: bool,
    decisions: Vec<CausalAdmissionDecision>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedAdmissionFrontier {
    pub heads: Vec<String>,
    pub change_count: usize,
    pub contains_automation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum CausalAdmissionStatus {
    Admitted { role: WorkspaceRole },
    Quarantined { reason: String },
    Pending { reason: String },
}

#[derive(Debug, Clone)]
pub struct ChangeNode {
    change: Change,
    hash: String,
    dependencies: Vec<String>,
    authority: Option<ChangeAuthorityMetadata>,
}

impl ChangeNode {
    pub fn change(&self) -> &Change {
        &self.change
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeAuthorityMetadata {
    #[serde(default)]
    kind: Option<String>,
    version: u8,
    #[serde(default)]
    authority_grant_hash: Option<String>,
    #[serde(default)]
    person_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    transaction_id: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    entity_ids: Option<Vec<String>>,
}

const MAX_CAUSAL_ADMISSION_BYTES: usize = 256 * 1024 * 1024;

/// A verified signed write and its causal views. Dependency admission is
/// complete when this value reaches the policy's `rejection` callback.
pub struct CausalContentChange<'a> {
    pub workspace_id: &'a str,
    pub role: WorkspaceRole,
    pub person_id: &'a str,
    pub device_id: &'a str,
    node: &'a ChangeNode,
    raw: &'a mut Option<AutoCommit>,
    document: &'a [u8],
    root_cache: &'a mut CausalRootCache,
}

impl CausalContentChange<'_> {
    pub fn change(&self) -> &Change {
        &self.node.change
    }

    pub fn hash(&self) -> &str {
        &self.node.hash
    }

    /// Read the raw history. Only `roots` isolates the change's causal view.
    pub fn document_and_change(&mut self) -> Result<(&Automerge, &Change), String> {
        Ok((
            admission_document(self.raw, self.document)?.document(),
            self.node.change(),
        ))
    }

    /// Roots at this change's dependencies and result, excluding other branches.
    pub fn roots(&mut self) -> Result<(Rc<HydratedValue>, Rc<HydratedValue>), String> {
        self.root_cache
            .change_views(admission_document(self.raw, self.document)?, self.node)
            .map_err(str::to_string)
    }
}

pub(crate) type WorkspaceContentPolicy<'a> =
    dyn FnMut(CausalContentChange<'_>) -> Result<(), String> + 'a;

/// Application content rules. Use a fresh policy instance for each evaluation.
/// The evaluator owns signatures, causal closure and final projection construction.
pub trait AdmissionContent {
    /// Refuse a retained suffix if applying it could change the prefix's admission.
    fn check_suffix(
        &mut self,
        _raw: &AutoCommit,
        _changes: &[Change],
        _contains_automation: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn observe_suffix(
        &mut self,
        _raw: &Automerge,
        _nodes: &[ChangeNode],
        _linear: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Restrict a particular verified proof before the evaluator selects the writer.
    fn check_signer(
        &mut self,
        _change: CausalContentChange<'_>,
        _record: &IncomingWorkspaceChangeAuthorization,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Restrict a verified write after dependency admission. An error aborts evaluation.
    fn rejection(&mut self, change: CausalContentChange<'_>) -> Result<Option<String>, String>;

    fn reconcile_history(
        &mut self,
        _raw: Option<&Automerge>,
        _quarantine: &mut CausalQuarantine<'_>,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Request a projection for conflict checks even when all writes passed individually.
    fn needs_projection(&self) -> bool {
        false
    }

    fn reconcile_projection(
        &self,
        _authorized: &AutoCommit,
        _quarantine: &mut CausalQuarantine<'_>,
    ) {
    }
}

/// Exclusions apply only to the changes being evaluated. The verified compact
/// root and any retained prefix cannot be reclassified through this view.
pub struct CausalQuarantine<'a> {
    statuses: &'a mut HashMap<String, CausalAdmissionStatus>,
    changes: &'a HashMap<&'a str, &'a ChangeNode>,
    basis_hash: Option<&'a str>,
}

impl CausalQuarantine<'_> {
    pub fn is_admitted(&self, hash: &str) -> bool {
        matches!(
            self.statuses.get(hash),
            Some(CausalAdmissionStatus::Admitted { .. })
        )
    }

    pub fn exclude(&mut self, hash: &str, reason: String) -> bool {
        if Some(hash) == self.basis_hash || !self.changes.contains_key(hash) {
            return false;
        }
        let Some(status) = self.statuses.get_mut(hash) else {
            return false;
        };
        *status = CausalAdmissionStatus::Quarantined { reason };
        true
    }
}

pub(crate) struct ApplicationContent<'a>(pub(crate) &'a mut WorkspaceContentPolicy<'a>);

impl AdmissionContent for ApplicationContent<'_> {
    fn rejection(&mut self, change: CausalContentChange<'_>) -> Result<Option<String>, String> {
        let role = change.role;
        let allowed = role == WorkspaceRole::Owner
            || matches!(role, WorkspaceRole::Editor | WorkspaceRole::Visitor)
                && !change.node.dependencies.is_empty();
        Ok(if allowed {
            (self.0)(change).err()
        } else {
            Some("Role cannot write this workspace change".into())
        })
    }
}

/// Admit workspace membership writes under application-owned content rules.
/// Signatures, grant binding, revocation and causality are always checked by
/// MetaMesh. Scoped Automation writes require a separate policy.
///
/// ```
/// use meta_mesh_core::causal_admission::{
///     CausalAdmissionInput, CausalAdmissionPlan, evaluate_causal_admission_with_policy,
/// };
///
/// fn evaluate(input: CausalAdmissionInput) -> Result<CausalAdmissionPlan, String> {
///     evaluate_causal_admission_with_policy(input, |mut change| {
///         let (_, after) = change.roots()?;
///         match after.as_ref() {
///             automerge::hydrate::Value::Map(map) if map.get("title").is_some() => Ok(()),
///             _ => Err("A notebook requires a title".into()),
///         }
///     })
/// }
/// ```
pub fn evaluate_causal_admission_with_policy(
    input: CausalAdmissionInput,
    mut policy: impl FnMut(CausalContentChange<'_>) -> Result<(), String>,
) -> Result<CausalAdmissionPlan, String> {
    evaluate_causal_history(input, &mut ApplicationContent(&mut policy))
}

/// Evaluate the signed history under application content rules.
pub fn evaluate_causal_history(
    input: CausalAdmissionInput,
    policy: &mut dyn AdmissionContent,
) -> Result<CausalAdmissionPlan, String> {
    evaluate_causal_admission_inner(input, None, None, policy)
}

/// Evaluate a suffix using the host's locally retained admission decisions.
pub fn evaluate_extension(
    base_document: &[u8],
    decisions: Vec<CausalAdmissionDecision>,
    input: CausalAdmissionInput,
    content: &mut dyn AdmissionContent,
) -> Result<CausalAdmissionExtension, String> {
    if base_document.len() > MAX_CAUSAL_ADMISSION_BYTES || !input.pending_change_bytes.is_empty() {
        return Err(extension_not_applicable(
            "base or pending evidence is unsupported",
        ));
    }
    let mut base = AutoCommit::load(base_document)
        .map_err(|_| extension_not_applicable("admitted base document is invalid"))?;
    let heads = base.get_heads();
    let hashes = base
        .get_changes_meta(&[])
        .into_iter()
        .map(|change| change.hash.to_string())
        .collect::<HashSet<_>>();
    let classified = decisions
        .iter()
        .map(|decision| decision.hash.clone())
        .collect::<HashSet<_>>();
    if heads.is_empty()
        || hashes != classified
        || classified.len() != decisions.len()
        || decisions
            .iter()
            .any(|decision| !matches!(decision.status, CausalAdmissionStatus::Admitted { .. }))
    {
        return Err(extension_not_applicable(
            "base classification must exactly cover admitted history",
        ));
    }
    drop(base);
    let reused_changes = decisions.len();
    let contains_automation = decisions.iter().any(|decision| {
        matches!(
            decision.status,
            CausalAdmissionStatus::Admitted {
                role: WorkspaceRole::Automation
            }
        )
    });
    let plan = evaluate_causal_admission_inner(
        input,
        None,
        Some(AdmittedPrefix {
            heads,
            decisions,
            change_count: reused_changes,
            contains_automation,
        }),
        content,
    )?;
    Ok(CausalAdmissionExtension {
        evaluated_changes: plan.decisions.len() - reused_changes,
        reused_changes,
        plan,
    })
}

/// Evaluate a suffix using a locally verified frontier supplied by the host.
pub fn evaluate_from_frontier(
    frontier: VerifiedAdmissionFrontier,
    input: CausalAdmissionInput,
    content: &mut dyn AdmissionContent,
) -> Result<CausalAdmissionExtension, String> {
    if frontier.heads.is_empty()
        || frontier.heads.len() > 1024
        || frontier.change_count == 0
        || !input.pending_change_bytes.is_empty()
    {
        return Err(extension_not_applicable("invalid retained frontier"));
    }
    let heads = frontier
        .heads
        .iter()
        .map(|hash| {
            hash.parse::<automerge::ChangeHash>()
                .map_err(|_| extension_not_applicable("invalid retained frontier head"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut distinct_heads = heads.clone();
    distinct_heads.sort_unstable();
    distinct_heads.dedup();
    if distinct_heads.len() != heads.len() {
        return Err(extension_not_applicable("duplicate retained frontier head"));
    }
    let reused_changes = frontier.change_count;
    let plan = evaluate_causal_admission_inner(
        input,
        None,
        Some(AdmittedPrefix {
            heads,
            change_count: reused_changes,
            contains_automation: frontier.contains_automation,
            decisions: Vec::new(),
        }),
        content,
    )?;
    Ok(CausalAdmissionExtension {
        evaluated_changes: plan.decisions.len(),
        reused_changes,
        plan,
    })
}

pub fn extension_not_applicable(reason: &str) -> String {
    format!("Causal admission extension is not applicable: {reason}")
}

/// Verify one local Automation change extending the host's exact admitted base,
/// then apply the application's content restriction.
pub fn evaluate_authored_automation_change(
    base_document: &[u8],
    input: CausalAdmissionInput,
    validate_content: impl FnOnce(
        CausalContentChange<'_>,
        &IncomingWorkspaceChangeAuthorization,
    ) -> Result<(), String>,
) -> Result<crate::AuthorizedWorkspaceChange, String> {
    if input.records.len() != 1
        || !input.pending_change_bytes.is_empty()
        || base_document.len() > MAX_CAUSAL_ADMISSION_BYTES
        || input.snapshot.document.len() > MAX_CAUSAL_ADMISSION_BYTES
    {
        return Err("Authored Automation admission requires one signed change".into());
    }
    let mut base =
        AutoCommit::load(base_document).map_err(|_| "Invalid admitted Automation base document")?;
    let heads = base.get_heads();
    if heads.is_empty() {
        return Err("Authored Automation change requires an admitted base".into());
    }
    let mut raw = AutoCommit::load(&input.snapshot.document)
        .map_err(|_| "Invalid authored Automation document")?;
    if heads
        .iter()
        .any(|hash| raw.get_change_meta_by_hash(hash).is_none())
    {
        return Err("Authored Automation change does not extend its base".into());
    }
    let changes = raw.get_changes(&heads);
    if changes.len() != 1 {
        return Err("Authored Automation admission requires exactly one new change".into());
    }
    let change = changes
        .into_iter()
        .next()
        .ok_or("Missing authored Automation change")?;
    // Automerge can also include the author's previous change, even when an
    // admitted head already descends from it. Exactly one change is new here.
    let dependencies: BTreeSet<_> = change.deps().iter().copied().collect();
    if heads.iter().any(|hash| !dependencies.contains(hash)) {
        return Err("Authored Automation change must extend every admitted head".into());
    }
    let node = ChangeNode {
        hash: change.hash().to_string(),
        dependencies: change.deps().iter().map(ToString::to_string).collect(),
        authority: parse_change_authority_metadata(change.message()),
        change,
    };
    let record = &input.records[0];
    if record.signed.payload.hashes != [node.hash.clone()]
        || !metadata_identity_matches(record, &node)
        || !automation_provenance_matches(record, &node)
    {
        return Err(
            "Authored Automation change provenance does not match its authorization".into(),
        );
    }
    let context =
        crate::authorization::ValidatedWorkspaceWriteAuthorizationContext::from_snapshot_causal(
            &input.snapshot,
        )?;
    let needed = HashSet::from([&node.hash]);
    let proofs =
        crate::authorization::admit_with_needed_for_causal(record, &context, &needed, false)?;
    let proof = proofs
        .into_iter()
        .next()
        .ok_or("Missing authored Automation proof")?;
    if proof.role != WorkspaceRole::Automation {
        return Err("Authored Automation change requires Automation authority".into());
    }
    validate_content(
        CausalContentChange {
            workspace_id: &input.snapshot.workspace_id,
            role: proof.role,
            person_id: &record.signed.payload.person_id,
            device_id: &record.signed.payload.device_id,
            node: &node,
            raw: &mut Some(raw),
            document: &input.snapshot.document,
            root_cache: &mut CausalRootCache::default(),
        },
        record,
    )?;
    Ok(proof)
}

/// The basis hash comes from an opaque verified history receiver.
pub(crate) fn evaluate_tail(
    input: CausalAdmissionInput,
    trusted_basis_hash: &str,
    content: &mut dyn AdmissionContent,
) -> Result<CausalAdmissionPlan, String> {
    if trusted_basis_hash.is_empty() {
        return Err("History basis admission requires a verified basis hash".into());
    }
    evaluate_causal_admission_inner(input, Some(trusted_basis_hash), None, content)
}

/// Bound the evidence a replica may retain even while recovering an authority frontier.
pub fn validate_evidence_limits(input: &CausalAdmissionInput) -> Result<(), String> {
    if input.records.len() > 20_000 {
        return Err("Too many workspace change authorizations".into());
    }
    if input.snapshot.document.len() > MAX_CAUSAL_ADMISSION_BYTES {
        return Err("Workspace causal evidence exceeds size limit".into());
    }
    let pending_bytes = input
        .pending_change_bytes
        .iter()
        .try_fold(0usize, |total, change| total.checked_add(change.len()))
        .ok_or_else(|| "Workspace causal evidence exceeds size limit".to_string())?;
    if input.snapshot.document.len().saturating_add(pending_bytes) > MAX_CAUSAL_ADMISSION_BYTES {
        return Err("Workspace causal evidence exceeds size limit".into());
    }
    let record_bytes = input.records.iter().try_fold(0usize, |total, record| {
        let bytes = serde_json::to_vec(record).ok()?.len();
        total.checked_add(bytes)
    });
    if record_bytes.is_none_or(|bytes| bytes > 64 * 1024 * 1024) {
        return Err("Workspace causal authorization evidence exceeds size limit".into());
    }
    Ok(())
}

fn evaluate_causal_admission_inner(
    input: CausalAdmissionInput,
    trusted_basis_hash: Option<&str>,
    prefix: Option<AdmittedPrefix>,
    content: &mut dyn AdmissionContent,
) -> Result<CausalAdmissionPlan, String> {
    validate_evidence_limits(&input)?;
    let mut raw = AutoCommit::load(&input.snapshot.document)
        .map_err(|_| "Invalid workspace authority document".to_string())?;
    if let Some(prefix) = &prefix {
        if prefix
            .heads
            .iter()
            .any(|head| raw.get_change_meta_by_hash(head).is_none())
        {
            return Err(extension_not_applicable(
                "new document does not retain its admitted base",
            ));
        }
    }
    let mut changes = raw.get_changes(
        prefix
            .as_ref()
            .map_or(&[], |prefix| prefix.heads.as_slice()),
    );
    if let Some(prefix) = &prefix {
        content.check_suffix(&raw, &changes, prefix.contains_automation)?;
    }
    // Dependencies of materialized changes outside this suffix are in the
    // admitted prefix. Keep only those references needed by the tail.
    let suffix_hashes = prefix
        .as_ref()
        .map(|_| changes.iter().map(Change::hash).collect::<HashSet<_>>());
    let inherited_dependencies = if let Some(suffix_hashes) = suffix_hashes.as_ref().filter(|_| {
        prefix
            .as_ref()
            .is_some_and(|prefix| prefix.decisions.is_empty())
    }) {
        changes
            .iter()
            .flat_map(Change::deps)
            .filter(|hash| {
                !suffix_hashes.contains(hash) && raw.get_change_meta_by_hash(hash).is_some()
            })
            .map(ToString::to_string)
            .collect::<HashSet<_>>()
    } else {
        HashSet::new()
    };
    // Full import can release the document before verifying historical controls.
    // A retained frontier can reuse it when applying the tail.
    let mut raw = prefix.as_ref().map(|_| raw);
    let mut seen = changes
        .iter()
        .map(|change| change.hash().to_string())
        .collect::<HashSet<_>>();
    let has_pending_bytes = !input.pending_change_bytes.is_empty();
    for bytes in input.pending_change_bytes {
        let change = Change::from_bytes(bytes)
            .map_err(|_| "Invalid pending Automerge change".to_string())?;
        if seen.insert(change.hash().to_string()) {
            changes.push(change);
        }
    }
    if changes
        .len()
        .saturating_add(prefix.as_ref().map_or(0, |prefix| prefix.change_count))
        > 1_000_000
    {
        return Err("Workspace change history exceeds size limit".into());
    }
    let nodes = changes
        .into_iter()
        .map(|change| {
            let hash = change.hash().to_string();
            let dependencies = change.deps().iter().map(ToString::to_string).collect();
            let authority = parse_change_authority_metadata(change.message());
            ChangeNode {
                change,
                hash,
                dependencies,
                authority,
            }
        })
        .collect::<Vec<_>>();
    let by_hash = nodes
        .iter()
        .map(|node| (node.hash.as_str(), node))
        .collect::<HashMap<_, _>>();
    let base_statuses = prefix
        .as_ref()
        .map(|prefix| {
            prefix
                .decisions
                .iter()
                .map(|decision| (decision.hash.clone(), decision.status.clone()))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();
    if let Some(prefix) = &prefix {
        let linear = suffix_linearly_extends_base(&nodes, &by_hash, &prefix.heads)?;
        content.observe_suffix(
            admission_document(&mut raw, &input.snapshot.document)?.document(),
            &nodes,
            linear,
        )?;
    }
    let all_hashes = nodes
        .iter()
        .map(|node| node.hash.clone())
        .collect::<Vec<_>>();
    let _receiver_clock_metadata = input.now_ms;
    let needed = all_hashes
        .iter()
        .filter(|hash| Some(hash.as_str()) != trusted_basis_hash)
        .collect::<HashSet<_>>();
    let context = if let (Some(document), Some(suffix_hashes)) =
        (raw.as_mut(), suffix_hashes.as_ref())
    {
        crate::authorization::ValidatedWorkspaceWriteAuthorizationContext::from_valid_document_causal(
            &input.snapshot, document, suffix_hashes, &input.records, &needed)?
    } else {
        crate::authorization::ValidatedWorkspaceWriteAuthorizationContext::from_snapshot_causal(
            &input.snapshot,
        )?
    };
    let mut writers = HashMap::new();
    let mut provenance_errors = HashMap::<String, String>::new();
    let mut verified_authorizations = Vec::new();
    let mut causal_roots = CausalRootCache::default();

    for record in &input.records {
        let covered = record
            .signed
            .payload
            .hashes
            .iter()
            .filter(|hash| {
                by_hash.contains_key(hash.as_str()) && Some(hash.as_str()) != trusted_basis_hash
            })
            .cloned()
            .collect::<Vec<_>>();
        if covered.is_empty() {
            if record
                .signed
                .payload
                .hashes
                .iter()
                .any(|hash| base_statuses.contains_key(hash))
            {
                verified_authorizations.push(record.clone());
            }
            continue;
        }
        let admitted =
            crate::authorization::admit_with_needed_for_causal(record, &context, &needed, true)?;
        verified_authorizations.push(record.clone());
        for proof in admitted {
            let node = by_hash[proof.hash.as_str()];
            let identityless_legacy_owner_rebind = proof.role == WorkspaceRole::Owner
                && node.dependencies.len() > 0
                && node.authority.as_ref().is_none_or(|metadata| {
                    metadata.person_id.is_none() && metadata.device_id.is_none()
                })
                && !context.inside_all_signed_frontiers(&node.hash);
            if !metadata_identity_matches(record, node) || identityless_legacy_owner_rebind {
                provenance_errors.insert(
                    proof.hash,
                    "Change identity metadata does not match its signed authorization".into(),
                );
                continue;
            }
            if proof.role == WorkspaceRole::Editor
                && !editor_provenance_matches(record, node, &input.snapshot, &context)
            {
                provenance_errors.insert(
                    proof.hash,
                    "Editor change grant provenance does not match its signed change metadata"
                        .into(),
                );
                continue;
            }
            if proof.role == WorkspaceRole::Automation
                && !automation_provenance_matches(record, node)
            {
                provenance_errors.insert(
                    proof.hash,
                    "Automation grant provenance does not match its signed change metadata".into(),
                );
                continue;
            }
            let author = &record.signed.payload;
            if let Err(reason) = content.check_signer(
                CausalContentChange {
                    workspace_id: &input.snapshot.workspace_id,
                    role: proof.role,
                    person_id: &author.person_id,
                    device_id: &author.device_id,
                    node,
                    raw: &mut raw,
                    document: &input.snapshot.document,
                    root_cache: &mut causal_roots,
                },
                record,
            ) {
                provenance_errors.insert(proof.hash, reason);
                continue;
            }
            // Owner evidence wins when multiple proofs cover the same change.
            if !matches!(
                writers.get(node.hash.as_str()),
                Some((WorkspaceRole::Owner, _))
            ) {
                writers.insert(node.hash.as_str(), (proof.role, author));
            }
        }
    }

    if let Some(basis_hash) = trusted_basis_hash {
        let basis = nodes
            .iter()
            .find(|node| node.hash == basis_hash)
            .ok_or("Verified history basis is absent from the admitted document")?;
        if !basis.dependencies.is_empty()
            || nodes
                .iter()
                .filter(|node| node.dependencies.is_empty())
                .count()
                != 1
        {
            return Err(
                "History basis must be the single root of the compact active history".into(),
            );
        }
    }
    let mut statuses = nodes
        .iter()
        .map(|node| {
            (
                node.hash.clone(),
                if Some(node.hash.as_str()) == trusted_basis_hash {
                    CausalAdmissionStatus::Admitted {
                        role: WorkspaceRole::Owner,
                    }
                } else {
                    CausalAdmissionStatus::Pending {
                        reason: "Change dependencies are unresolved".into(),
                    }
                },
            )
        })
        .collect::<HashMap<_, _>>();
    statuses.extend(base_statuses);
    // Resolve repeatedly; serialized arrival order cannot decide whether a
    // dependency was classified before its child.
    loop {
        let mut changed = false;
        for node in &nodes {
            if !matches!(
                statuses.get(&node.hash),
                Some(CausalAdmissionStatus::Pending { reason })
                    if reason == "Change dependencies are unresolved"
            ) {
                continue;
            }
            if node.dependencies.iter().any(|dependency| {
                !by_hash.contains_key(dependency.as_str())
                    && !statuses.contains_key(dependency)
                    && !inherited_dependencies.contains(dependency)
            }) {
                statuses.insert(
                    node.hash.clone(),
                    CausalAdmissionStatus::Pending {
                        reason: "Change dependency is missing".into(),
                    },
                );
                changed = true;
            } else if node.dependencies.iter().any(|dependency| {
                matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Quarantined { .. })
                ) || matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Pending { reason })
                        if reason != "Change dependencies are unresolved"
                )
            }) {
                statuses.insert(
                    node.hash.clone(),
                    CausalAdmissionStatus::Pending {
                        reason: "Change depends on a change outside the authorized projection"
                            .into(),
                    },
                );
                changed = true;
            } else if node.dependencies.iter().any(|dependency| {
                matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Pending { reason })
                        if reason == "Change dependencies are unresolved"
                )
            }) {
                continue;
            } else if node.dependencies.iter().all(|dependency| {
                matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Admitted { .. })
                ) || inherited_dependencies.contains(dependency)
            }) {
                let own_status = if let Some(&(role, author)) = writers.get(node.hash.as_str()) {
                    let rejection = content.rejection(CausalContentChange {
                        workspace_id: &input.snapshot.workspace_id,
                        role,
                        person_id: &author.person_id,
                        device_id: &author.device_id,
                        node,
                        raw: &mut raw,
                        document: &input.snapshot.document,
                        root_cache: &mut causal_roots,
                    })?;
                    match rejection {
                        Some(reason) => CausalAdmissionStatus::Quarantined { reason },
                        None => CausalAdmissionStatus::Admitted { role },
                    }
                } else if let Some(reason) = provenance_errors.get(&node.hash) {
                    CausalAdmissionStatus::Quarantined {
                        reason: reason.clone(),
                    }
                } else {
                    CausalAdmissionStatus::Quarantined {
                        reason: "No verified signed authorization covers this change".into(),
                    }
                };
                statuses.insert(node.hash.clone(), own_status);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for status in statuses.values_mut() {
        if matches!(
            status,
            CausalAdmissionStatus::Pending { reason }
                if reason == "Change dependencies are unresolved"
        ) {
            *status = CausalAdmissionStatus::Pending {
                reason: "Change dependency chain is unresolved".into(),
            };
        }
    }

    content.reconcile_history(
        raw.as_mut().map(AutoCommit::document),
        &mut CausalQuarantine {
            statuses: &mut statuses,
            changes: &by_hash,
            basis_hash: trusted_basis_hash,
        },
    )?;

    // Scoped checks need history, but projection construction does not.
    drop(raw);
    // A verified snapshot already contains the exact authorized projection.
    // Replay is required only for excluded/pending changes or move conflicts.
    if !has_pending_bytes
        && statuses
            .values()
            .all(|status| matches!(status, CausalAdmissionStatus::Admitted { .. }))
        && !content.needs_projection()
    {
        return Ok(admission_plan(
            statuses,
            verified_authorizations,
            input.snapshot.document,
        ));
    }
    let mut authorized = if !has_pending_bytes
        && statuses
            .values()
            .all(|status| matches!(status, CausalAdmissionStatus::Admitted { .. }))
    {
        AutoCommit::load(&input.snapshot.document)
            .map_err(|_| "Invalid workspace authority document".to_string())?
    } else {
        build_authorized_projection(&nodes, &statuses, &input.snapshot.document, prefix.as_ref())?
    };
    content.reconcile_projection(
        &authorized,
        &mut CausalQuarantine {
            statuses: &mut statuses,
            changes: &by_hash,
            basis_hash: trusted_basis_hash,
        },
    );
    loop {
        let mut changed = false;
        for node in &nodes {
            if !matches!(
                statuses.get(&node.hash),
                Some(CausalAdmissionStatus::Admitted { .. })
            ) {
                continue;
            }
            if node.dependencies.iter().any(|dependency| {
                matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Quarantined { .. })
                ) || matches!(
                    statuses.get(dependency),
                    Some(CausalAdmissionStatus::Pending { .. })
                )
            }) {
                statuses.insert(
                    node.hash.clone(),
                    CausalAdmissionStatus::Pending {
                        reason: "Change depends on a change outside the authorized projection"
                            .into(),
                    },
                );
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    if statuses
        .values()
        .any(|status| !matches!(status, CausalAdmissionStatus::Admitted { .. }))
    {
        authorized = build_authorized_projection(
            &nodes,
            &statuses,
            &input.snapshot.document,
            prefix.as_ref(),
        )?;
    }

    Ok(admission_plan(
        statuses,
        verified_authorizations,
        authorized.save(),
    ))
}

fn admission_plan(
    statuses: HashMap<String, CausalAdmissionStatus>,
    verified_authorizations: Vec<IncomingWorkspaceChangeAuthorization>,
    authorized_document: Vec<u8>,
) -> CausalAdmissionPlan {
    CausalAdmissionPlan {
        decisions: {
            let mut decisions = statuses
                .into_iter()
                .map(|(hash, status)| CausalAdmissionDecision { hash, status })
                .collect::<Vec<_>>();
            decisions.sort_by(|left, right| left.hash.cmp(&right.hash));
            decisions
        },
        verified_authorizations,
        authorized_document,
    }
}

fn suffix_linearly_extends_base(
    nodes: &[ChangeNode],
    by_hash: &HashMap<&str, &ChangeNode>,
    base_heads: &[automerge::ChangeHash],
) -> Result<bool, String> {
    let included = nodes
        .iter()
        .map(|node| node.hash.clone())
        .collect::<HashSet<_>>();
    let ordered = ordered_admitted_hashes(
        nodes
            .iter()
            .map(|node| (node.hash.as_str(), node.dependencies.as_slice())),
        &included,
    )
    .map_err(|_| extension_not_applicable("new changes do not form an admitted suffix"))?;
    let mut frontier = base_heads
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    for hash in ordered {
        let node = by_hash[hash.as_str()];
        if frontier
            .iter()
            .any(|head| !node.dependencies.contains(head))
        {
            return Ok(false);
        }
        frontier = vec![hash];
    }
    Ok(true)
}

/// Orders admitted changes in deterministic dependency layers. Building each
/// frontier by rescanning all remaining changes is quadratic for long histories.
fn ordered_admitted_hashes<'a>(
    nodes: impl IntoIterator<Item = (&'a str, &'a [String])>,
    admitted: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let mut indegrees = HashMap::<String, usize>::with_capacity(admitted.len());
    let mut children = HashMap::<String, Vec<String>>::with_capacity(admitted.len());
    for (hash, dependencies) in nodes {
        if !admitted.contains(hash) {
            continue;
        }
        let mut unique_dependencies = HashSet::new();
        for dependency in dependencies {
            if admitted.contains(dependency) && unique_dependencies.insert(dependency.clone()) {
                children
                    .entry(dependency.clone())
                    .or_default()
                    .push(hash.to_string());
            }
        }
        indegrees.insert(hash.to_string(), unique_dependencies.len());
    }

    let mut frontier = indegrees
        .iter()
        .filter_map(|(hash, degree)| (*degree == 0).then_some(hash.clone()))
        .collect::<BTreeSet<_>>();
    let mut ordered = Vec::with_capacity(admitted.len());
    while !frontier.is_empty() {
        let current = std::mem::take(&mut frontier);
        let mut next = BTreeSet::new();
        for hash in current {
            ordered.push(hash.clone());
            for child in children.get(&hash).into_iter().flatten() {
                let degree = indegrees.get_mut(child).expect("child has an indegree");
                *degree -= 1;
                if *degree == 0 {
                    next.insert(child.clone());
                }
            }
        }
        frontier = next;
    }

    if ordered.len() != admitted.len() {
        return Err("Authorized workspace change dependencies are cyclic".into());
    }
    Ok(ordered)
}

fn build_authorized_projection(
    nodes: &[ChangeNode],
    statuses: &HashMap<String, CausalAdmissionStatus>,
    document: &[u8],
    prefix: Option<&AdmittedPrefix>,
) -> Result<AutoCommit, String> {
    let remaining = nodes
        .iter()
        .filter(|node| {
            matches!(
                statuses.get(&node.hash),
                Some(CausalAdmissionStatus::Admitted { .. })
            )
        })
        .map(|node| node.hash.clone())
        .collect::<HashSet<_>>();
    let node_by_hash = nodes
        .iter()
        .map(|node| (node.hash.as_str(), node))
        .collect::<HashMap<_, _>>();
    let ordered_hashes = ordered_admitted_hashes(
        nodes
            .iter()
            .map(|node| (node.hash.as_str(), node.dependencies.as_slice())),
        &remaining,
    )?;
    let ordered_changes = ordered_hashes
        .iter()
        .map(|hash| node_by_hash[hash.as_str()].change.clone())
        .collect::<Vec<_>>();
    let mut authorized = if let Some(prefix) = prefix {
        AutoCommit::load(document)
            .map_err(|_| "Invalid workspace authority document")?
            .fork_at(&prefix.heads)
            .map_err(|_| extension_not_applicable("cannot restore admitted frontier"))?
    } else {
        AutoCommit::new()
    };
    authorized
        .apply_changes(ordered_changes)
        .map_err(|_| "Unable to rebuild authorized workspace projection".to_string())?;
    Ok(authorized)
}

fn admission_document<'a>(
    document: &'a mut Option<AutoCommit>,
    bytes: &[u8],
) -> Result<&'a mut AutoCommit, String> {
    if document.is_none() {
        *document = Some(
            AutoCommit::load(bytes)
                .map_err(|_| "Invalid workspace authority document".to_string())?,
        );
    }
    Ok(document.as_mut().expect("loaded admission document"))
}

#[cfg(test)]
thread_local! {
    static CAUSAL_ROOT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

type CausalRootViews = (Rc<HydratedValue>, Rc<HydratedValue>);

/// Retain one immutable historical view within this admission. A linear
/// successor can reuse exactly the parent's result as its dependency view.
#[derive(Default)]
struct CausalRootCache {
    last: Option<(automerge::ChangeHash, Rc<HydratedValue>)>,
}

impl CausalRootCache {
    fn change_views(
        &mut self,
        raw: &mut AutoCommit,
        node: &ChangeNode,
    ) -> Result<CausalRootViews, &'static str> {
        let dependencies = node.change.deps();
        if dependencies
            .iter()
            .any(|hash| raw.get_change_meta_by_hash(hash).is_none())
        {
            return Err("dependency view unavailable");
        }
        let before = match &self.last {
            Some((hash, root)) if dependencies == [*hash] => Rc::clone(root),
            _ => Rc::new(
                read_causal_root(raw, Some(dependencies))
                    .map_err(|_| "dependency root unavailable")?,
            ),
        };
        let hash = node.change.hash();
        let after = if raw.get_change_meta_by_hash(&hash).is_some() {
            let root = Rc::new(
                read_causal_root(raw, Some(&[hash])).map_err(|_| "result root unavailable")?,
            );
            self.last = Some((hash, Rc::clone(&root)));
            root
        } else {
            // A pending change is not in the retained raw history.
            let mut after = raw
                .fork_at(dependencies)
                .map_err(|_| "dependency view unavailable")?;
            after
                .apply_changes(vec![node.change.clone()])
                .map_err(|_| "change could not be replayed")?;
            Rc::new(read_causal_root(&after, None).map_err(|_| "result root unavailable")?)
        };
        Ok((before, after))
    }
}

fn read_causal_root(
    doc: &AutoCommit,
    heads: Option<&[automerge::ChangeHash]>,
) -> Result<HydratedValue, automerge::AutomergeError> {
    #[cfg(test)]
    CAUSAL_ROOT_READS.with(|reads| reads.set(reads.get() + 1));
    doc.hydrate(&ROOT, heads)
}

fn parse_change_authority_metadata(message: Option<&str>) -> Option<ChangeAuthorityMetadata> {
    let value = serde_json::from_str::<serde_json::Value>(message?).ok()?;
    let metadata = serde_json::from_value::<ChangeAuthorityMetadata>(value).ok()?;
    let recognized = metadata.kind.as_deref() == Some("workspace-change-metadata")
        || metadata.transaction_id.is_some()
        || metadata.action.is_some()
        || metadata.entity_ids.is_some();
    (recognized && metadata.version == 1).then_some(metadata)
}

fn metadata_identity_matches(
    record: &IncomingWorkspaceChangeAuthorization,
    node: &ChangeNode,
) -> bool {
    node.authority.as_ref().is_none_or(|metadata| {
        match (metadata.person_id.as_deref(), metadata.device_id.as_deref()) {
            (Some(person_id), Some(device_id)) => {
                person_id == record.signed.payload.person_id
                    && device_id == record.signed.payload.device_id
            }
            (None, None) => true,
            _ => false,
        }
    })
}

fn editor_provenance_matches(
    record: &IncomingWorkspaceChangeAuthorization,
    node: &ChangeNode,
    snapshot: &WorkspaceWriteAuthorizationSnapshot,
    context: &crate::authorization::ValidatedWorkspaceWriteAuthorizationContext,
) -> bool {
    let Some(grant) = record.grant.as_ref() else {
        return false;
    };
    let metadata = node.authority.as_ref();
    let has_immutable_binding = metadata
        .and_then(|metadata| metadata.authority_grant_hash.as_deref())
        .is_some();
    if !has_immutable_binding {
        // Version 1 history predates immutable grant binding. Keep it only when
        // the actual signed frontiers prove the change was already present and
        // no signed boundary makes the attached grant a newer regrant.
        let epoch = grant.payload.effective_access_epoch();
        let has_newer_boundary = snapshot
            .revocations
            .iter()
            .filter(|boundary| boundary.payload.person_id == record.signed.payload.person_id)
            .any(|boundary| epoch > boundary.payload.epoch)
            || snapshot
                .departures
                .iter()
                .filter(|boundary| {
                    boundary.record.payload.person_id == record.signed.payload.person_id
                })
                .any(|boundary| epoch > boundary.record.payload.access_epoch);
        return !has_newer_boundary
            && context.inside_signed_frontiers(
                &record.signed.payload.person_id,
                &record.signed.payload.device_id,
                &node.hash,
            );
    }
    let Some(metadata) = metadata else {
        return false;
    };
    let Ok(value) = serde_json::to_value(grant) else {
        return false;
    };
    let Ok(canonical) = crate::identity::canonicalize_json(&value) else {
        return false;
    };
    let grant_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    metadata.authority_grant_hash.as_deref() == Some(grant_hash.as_str())
        && metadata.person_id.as_deref() == Some(record.signed.payload.person_id.as_str())
        && metadata.device_id.as_deref() == Some(record.signed.payload.device_id.as_str())
}

fn automation_provenance_matches(
    record: &IncomingWorkspaceChangeAuthorization,
    node: &ChangeNode,
) -> bool {
    let Some(grant) = record.grant.as_ref() else {
        return false;
    };
    let Some(metadata) = node.authority.as_ref() else {
        return false;
    };
    let Ok(value) = serde_json::to_value(grant) else {
        return false;
    };
    let Ok(canonical) = crate::identity::canonicalize_json(&value) else {
        return false;
    };
    let grant_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    metadata.authority_grant_hash.as_deref() == Some(grant_hash.as_str())
        && metadata.person_id.as_deref() == Some(record.signed.payload.person_id.as_str())
        && metadata.device_id.as_deref() == Some(record.signed.payload.device_id.as_str())
}

#[cfg(test)]
mod tests;
