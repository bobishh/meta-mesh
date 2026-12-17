use std::collections::{BTreeMap, BTreeSet};

use automerge::{AutoCommit, Change, ChangeHash};
use meta_mesh_core::{
    IncomingWorkspaceChangeAuthorization, WorkspaceWriteAuthorizationSnapshot,
    authorization::verify_workspace_change_signature,
    causal_admission::{
        CausalAdmissionDecision, CausalAdmissionInput, CausalAdmissionPlan, CausalAdmissionStatus,
        evaluate_causal_history, validate_evidence_limits,
    },
};
use serde::{Deserialize, Serialize};

use crate::{AppAuthority, archive::Archive};

const MAX_FRAME_BYTES: usize = 12 * 1024 * 1024;
const MAX_BOOTSTRAP_FRAME_CHANGES: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Changes {
    pub changes: Vec<Vec<u8>>,
    pub proofs: Vec<IncomingWorkspaceChangeAuthorization>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baselines: Vec<crate::HistoryBaseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departure: Option<meta_mesh_core::authorization::WorkspaceDepartureEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub departure_blobs: Vec<meta_mesh_core::blob::BlobDescriptor>,
}

impl Changes {
    pub fn id(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err("Workspace frame exceeds size limit".into());
        }
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Replica {
    pub(crate) snapshot: WorkspaceWriteAuthorizationSnapshot,
    proofs: Vec<IncomingWorkspaceChangeAuthorization>,
    pending: Vec<Vec<u8>>,
    pub(crate) admitted: Vec<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) history_pressure: Option<meta_mesh_core::causal_admission::HistoryPressure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) review_decisions: Option<Vec<CausalAdmissionDecision>>,
    #[serde(default)]
    awaiting_authority_history: bool,
}

pub(crate) struct ReceivedChanges {
    pub(crate) plan: Option<CausalAdmissionPlan>,
    pub(crate) hashes: BTreeSet<String>,
    pub(crate) new_hashes: BTreeSet<String>,
}

impl Replica {
    pub(crate) fn retained_proofs(&self) -> &[IncomingWorkspaceChangeAuthorization] {
        &self.proofs
    }

    pub(crate) fn is_fully_admitted(&self) -> Result<bool, String> {
        if self.awaiting_authority_history || !self.pending.is_empty() {
            return Ok(false);
        }
        let mut raw =
            AutoCommit::load(&self.snapshot.document).map_err(|error| error.to_string())?;
        let mut admitted = AutoCommit::load(&self.admitted).map_err(|error| error.to_string())?;
        Ok(raw.get_heads() == admitted.get_heads())
    }

    pub(crate) fn new(snapshot: WorkspaceWriteAuthorizationSnapshot) -> Self {
        Self {
            snapshot,
            proofs: vec![],
            pending: vec![],
            admitted: AutoCommit::new().save(),
            history_pressure: None,
            review_decisions: None,
            awaiting_authority_history: true,
        }
    }

    pub(crate) fn admit_signed_history<A: AppAuthority>(
        &mut self,
        proofs: Vec<IncomingWorkspaceChangeAuthorization>,
        app: &mut A,
        archive: &Archive,
        now_ms: u64,
    ) -> Result<Vec<meta_mesh_core::causal_admission::CausalAdmissionDecision>, String> {
        self.proofs = proofs;
        let plan = self.evaluate(app, archive, now_ms)?;
        self.proofs = plan.verified_authorizations;
        Ok(plan.decisions)
    }

    pub(crate) fn signed_frames(
        &self,
        mut include: impl FnMut(&Change) -> bool,
    ) -> Result<Vec<Changes>, String> {
        let mut document = AutoCommit::load(&self.admitted).map_err(|error| error.to_string())?;
        let mut proofs_by_hash = BTreeMap::<_, Vec<_>>::new();
        for (index, proof) in self.proofs.iter().enumerate() {
            for hash in &proof.signed.payload.hashes {
                proofs_by_hash.entry(hash.as_str()).or_default().push(index);
            }
        }
        let changes = document
            .get_changes(&[])
            .into_iter()
            .filter(|change| include(change))
            .filter_map(|change| {
                let indexes = proofs_by_hash.get(change.hash().to_string().as_str())?;
                Some((change, indexes.as_slice()))
            })
            .collect::<Vec<_>>();
        let mut frames = Vec::new();
        for batch in changes.chunks(MAX_BOOTSTRAP_FRAME_CHANGES) {
            self.push_signed_frames(batch, &mut frames)?;
        }
        Ok(frames)
    }

    fn push_signed_frames(
        &self,
        batch: &[(Change, &[usize])],
        frames: &mut Vec<Changes>,
    ) -> Result<(), String> {
        let indexes = batch
            .iter()
            .flat_map(|(_, indexes)| *indexes)
            .copied()
            .collect::<BTreeSet<_>>();
        let frame = Changes {
            changes: batch
                .iter()
                .map(|(change, _)| change.raw_bytes().to_vec())
                .collect(),
            proofs: indexes
                .into_iter()
                .map(|index| self.proofs[index].clone())
                .collect(),
            ..Changes::default()
        };
        match frame.id() {
            Ok(_) => frames.push(frame),
            Err(_) if batch.len() > 1 => {
                let (left, right) = batch.split_at(batch.len() / 2);
                self.push_signed_frames(left, frames)?;
                self.push_signed_frames(right, frames)?;
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    pub(crate) fn export(&self) -> Result<Changes, String> {
        let mut document = AutoCommit::load(&self.admitted).map_err(|error| error.to_string())?;
        let changes = document
            .get_changes(&[])
            .iter()
            .map(|change| change.raw_bytes().to_vec())
            .collect();
        Ok(Changes {
            changes,
            proofs: self.proofs.clone(),
            ..Changes::default()
        })
    }

    pub(crate) fn receive<'a, A: AppAuthority>(
        &mut self,
        frame: &Changes,
        app: &mut A,
        archive: impl FnOnce() -> Result<&'a Archive, String>,
        now_ms: u64,
    ) -> Result<ReceivedChanges, String> {
        frame.id()?;
        self.admit_changes(frame, app, archive, now_ms)
    }

    pub(crate) fn receive_signed_history<A: AppAuthority>(
        &mut self,
        history: Changes,
        heads: &[ChangeHash],
        app: &mut A,
        archive: &Archive,
        now_ms: u64,
    ) -> Result<CausalAdmissionPlan, String> {
        let retained = self.proofs.len();
        let received = self.admit_changes(&history, app, || Ok(archive), now_ms)?;
        let mut admitted = AutoCommit::load(&self.admitted).map_err(|error| error.to_string())?;
        if heads
            .iter()
            .any(|head| admitted.get_change_by_hash(head).is_none())
        {
            return Err("Workspace import requires fully admitted signed history".into());
        }
        let plan = received
            .plan
            .ok_or("Workspace import has no newly admitted history")?;
        let mut verified = BTreeMap::<_, Vec<_>>::new();
        for proof in &plan.verified_authorizations {
            verified
                .entry(&proof.signed.signature)
                .or_default()
                .push(proof);
        }
        let additional = self.proofs.split_off(retained);
        self.proofs.extend(additional.into_iter().filter(|proof| {
            verified
                .get(&proof.signed.signature)
                .is_some_and(|records| records.contains(&proof))
        }));
        Ok(plan)
    }

    pub(crate) fn exclude_superseded_mirror_changes(
        &mut self,
        frame: &mut Changes,
        superseded: &mut BTreeSet<ChangeHash>,
        mut archived_root: impl FnMut(ChangeHash) -> Result<bool, String>,
    ) -> Result<(), String> {
        let pending = decode_changes(&self.pending)?;
        let incoming = decode_changes(&frame.changes)?;
        let mut children = BTreeMap::<_, Vec<_>>::new();
        let mut rejected = Vec::new();
        for change in pending.iter().chain(&incoming) {
            let hash = change.hash();
            if change.deps().iter().any(|dep| superseded.contains(dep))
                || (change.deps().is_empty() && !superseded.contains(&hash) && archived_root(hash)?)
            {
                rejected.push(hash);
            }
            for dep in change.deps() {
                children.entry(*dep).or_default().push(hash);
            }
        }
        // A hash commits to its dependencies. Once a change is rooted outside
        // the compact history, receiving more bytes cannot make it a valid tail.
        while let Some(hash) = rejected.pop() {
            if superseded.insert(hash) {
                if superseded.len() > 1_000_000 {
                    return Err("Workspace mirror superseded history exceeds size limit".into());
                }
                rejected.extend(children.remove(&hash).into_iter().flatten());
            }
        }
        let pending_count = self.pending.len();
        retain_current_changes(&mut self.pending, pending, superseded);
        if self.pending.len() != pending_count {
            self.review_decisions = None;
        }
        retain_current_changes(&mut frame.changes, incoming, superseded);
        Ok(())
    }

    fn admit_changes<'a, A: AppAuthority>(
        &mut self,
        frame: &Changes,
        app: &mut A,
        archive: impl FnOnce() -> Result<&'a Archive, String>,
        now_ms: u64,
    ) -> Result<ReceivedChanges, String> {
        let mut raw =
            AutoCommit::load(&self.snapshot.document).map_err(|error| error.to_string())?;
        let pending = decode_changes(&self.pending)?;
        let pending_hashes = pending.iter().map(Change::hash).collect::<BTreeSet<_>>();
        let mut staged = BTreeMap::new();
        let mut received = BTreeSet::new();
        let mut new_hashes = BTreeSet::new();
        let mut batch = Vec::new();
        for bytes in &frame.changes {
            let change = Change::try_from(bytes.as_slice()).map_err(|error| error.to_string())?;
            let hash = change.hash().to_string();
            if !received.insert(hash.clone())
                || pending_hashes.contains(&change.hash())
                || raw.get_change_meta_by_hash(&change.hash()).is_some()
            {
                continue;
            }
            let ready = change.deps().iter().all(|dep| {
                let encoded = dep.to_string();
                new_hashes.contains(&encoded) && !staged.contains_key(&encoded)
                    || raw.get_change_by_hash(dep).is_some()
            });
            new_hashes.insert(hash.clone());
            if ready {
                batch.push(change);
            } else {
                staged.insert(hash, change);
            }
        }
        let mut proofs = BTreeMap::<_, Vec<_>>::new();
        for proof in &self.proofs {
            proofs
                .entry(&proof.signed.signature)
                .or_default()
                .push(proof);
        }
        let mut additional_proofs = Vec::new();
        for proof in &frame.proofs {
            if proof
                .grant
                .as_ref()
                .is_some_and(|grant| grant.payload.role == meta_mesh_core::WorkspaceRole::Visitor)
                && proof.signed.payload.person_id != self.snapshot.expected_current_owner.person_id
                && !app.allows_visitor_changes()
            {
                return Err("Replica access cannot authorize product changes".into());
            }
            if proof
                .signed
                .payload
                .hashes
                .iter()
                .any(|hash| received.contains(hash))
            {
                let matching = proofs.entry(&proof.signed.signature).or_default();
                if matching.contains(&proof) {
                    continue;
                }
                if self.awaiting_authority_history {
                    verify_workspace_change_signature(proof, &self.snapshot.workspace_id)?;
                }
                matching.push(proof);
                additional_proofs.push(proof.clone());
            }
        }
        if new_hashes.is_empty()
            && additional_proofs.is_empty()
            && self.review_decisions.is_some()
            && !self.awaiting_authority_history
        {
            return Ok(ReceivedChanges {
                plan: None,
                hashes: received,
                new_hashes,
            });
        }
        // Applying the causal prefix as a batch lets Automerge share insertion work.
        raw.apply_changes(batch)
            .map_err(|error| error.to_string())?;
        for change in pending {
            if raw.get_change_by_hash(&change.hash()).is_none() {
                staged.insert(change.hash().to_string(), change);
            }
        }
        // Automerge retains an internal queue. Checkpoint unresolved changes explicitly.
        loop {
            let ready: Vec<_> = staged
                .extract_if(.., |_, change| {
                    change
                        .deps()
                        .iter()
                        .all(|hash| raw.get_change_by_hash(hash).is_some())
                })
                .map(|(_, change)| change)
                .collect();
            if ready.is_empty() {
                break;
            }
            raw.apply_changes(ready)
                .map_err(|error| error.to_string())?;
        }
        self.snapshot.document = raw.save();
        self.pending = staged
            .values()
            .map(|change| change.raw_bytes().to_vec())
            .collect();
        self.proofs.extend(additional_proofs);
        let plan = self.evaluate(app, archive()?, now_ms)?;
        let decisions: BTreeMap<_, _> = plan
            .decisions
            .iter()
            .map(|decision| (decision.hash.as_str(), &decision.status))
            .collect();
        for hash in &new_hashes {
            let has_proof = || {
                self.proofs
                    .iter()
                    .any(|proof| proof.signed.payload.hashes.contains(&hash))
            };
            match decisions.get(hash.as_str()).copied() {
                Some(CausalAdmissionStatus::Admitted { .. }) => (),
                Some(CausalAdmissionStatus::Pending { .. }) if has_proof() => (),
                None if self.awaiting_authority_history && has_proof() => (),
                Some(CausalAdmissionStatus::Quarantined { reason }) => return Err(reason.clone()),
                _ => return Err("Workspace change has no admissible write proof".into()),
            }
        }
        Ok(ReceivedChanges {
            plan: Some(plan),
            hashes: received,
            new_hashes,
        })
    }

    pub(crate) fn evaluate<A: AppAuthority>(
        &mut self,
        app: &mut A,
        archive: &Archive,
        now_ms: u64,
    ) -> Result<CausalAdmissionPlan, String> {
        let input = CausalAdmissionInput {
            records: self.proofs.clone(),
            snapshot: self.snapshot.clone(),
            pending_change_bytes: self.pending.clone(),
            now_ms: now_ms.into(),
        };
        // A newly joined replica may have the signed ledger before the journal
        // reaches its control boundaries. Hold evidence without projecting it.
        if self.awaiting_authority_history
            && archive.verified().is_none()
            && meta_mesh_core::session_admission::awaiting_authority_history(
                &self.snapshot,
                now_ms.into(),
            )?
        {
            validate_evidence_limits(&input)?;
            self.review_decisions = Some(vec![]);
            return Ok(CausalAdmissionPlan {
                decisions: vec![],
                verified_authorizations: vec![],
                authorized_document: self.admitted.clone(),
                history_pressure: None,
            });
        }
        let plan = if let Some(basis) = archive.verified() {
            let policy_id = app.policy_id();
            basis.admit_tail_with_content(
                input,
                meta_mesh_core::history_preparation::HistoryPolicyVersions {
                    current: policy_id,
                    compatible: &[],
                },
                app.admission_content(),
            )?
        } else {
            evaluate_causal_history(input, app.admission_content())?
        };
        self.awaiting_authority_history = false;
        self.review_decisions = Some(
            plan.decisions
                .iter()
                .filter(|decision| {
                    !matches!(decision.status, CausalAdmissionStatus::Admitted { .. })
                })
                .cloned()
                .collect(),
        );
        self.admitted.clone_from(&plan.authorized_document);
        self.history_pressure = plan.history_pressure;
        Ok(plan)
    }
}

fn decode_changes(bytes: &[Vec<u8>]) -> Result<Vec<Change>, String> {
    bytes
        .iter()
        .map(|bytes| Change::try_from(bytes.as_slice()).map_err(|error| error.to_string()))
        .collect()
}

fn retain_current_changes(
    bytes: &mut Vec<Vec<u8>>,
    changes: Vec<Change>,
    superseded: &BTreeSet<ChangeHash>,
) {
    let mut changes = changes.into_iter();
    bytes.retain(|_| {
        changes
            .next()
            .is_some_and(|change| !superseded.contains(&change.hash()))
    });
}
