use std::collections::{BTreeMap, BTreeSet};

use automerge::{AutoCommit, Change};
use meta_mesh_core::{
    IncomingWorkspaceChangeAuthorization, WorkspaceWriteAuthorizationSnapshot,
    authorization::verify_workspace_change_signature,
    causal_admission::{
        CausalAdmissionInput, CausalAdmissionPlan, CausalAdmissionStatus, evaluate_causal_history,
        validate_evidence_limits,
    },
};
use serde::{Deserialize, Serialize};

use crate::{AppAuthority, archive::Archive};

const MAX_FRAME_BYTES: usize = 12 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Changes {
    pub changes: Vec<Vec<u8>>,
    pub proofs: Vec<IncomingWorkspaceChangeAuthorization>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baselines: Vec<crate::HistoryBaseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departure: Option<meta_mesh_core::authorization::WorkspaceDepartureEvidence>,
}

impl Changes {
    pub fn id(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err("Workspace frame exceeds size limit".into());
        }
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }

    pub(crate) fn change_hashes(&self) -> Result<Vec<String>, String> {
        self.changes
            .iter()
            .map(|bytes| {
                Change::try_from(bytes.as_slice())
                    .map(|change| change.hash().to_string())
                    .map_err(|error| error.to_string())
            })
            .collect()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Replica {
    pub(crate) snapshot: WorkspaceWriteAuthorizationSnapshot,
    proofs: Vec<IncomingWorkspaceChangeAuthorization>,
    pending: Vec<Vec<u8>>,
    pub(crate) admitted: Vec<u8>,
    #[serde(default)]
    awaiting_authority_history: bool,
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
            awaiting_authority_history: true,
        }
    }

    pub(crate) fn import_signed_history<A: AppAuthority>(
        &mut self,
        proofs: Vec<IncomingWorkspaceChangeAuthorization>,
        app: &mut A,
        archive: &Archive,
        now_ms: u64,
    ) -> Result<(), String> {
        let mut source =
            AutoCommit::load(&self.snapshot.document).map_err(|error| error.to_string())?;
        self.proofs = proofs;
        let plan = self.evaluate(app, archive, now_ms)?;
        let mut admitted =
            AutoCommit::load(&plan.authorized_document).map_err(|error| error.to_string())?;
        if source.get_heads() != admitted.get_heads()
            || plan
                .decisions
                .iter()
                .any(|decision| !matches!(decision.status, CausalAdmissionStatus::Admitted { .. }))
        {
            return Err("Workspace import requires fully admitted signed history".into());
        }
        self.proofs = plan.verified_authorizations;
        Ok(())
    }

    pub(crate) fn signed_frames(&self) -> Result<Vec<Changes>, String> {
        let mut document = AutoCommit::load(&self.admitted).map_err(|error| error.to_string())?;
        let mut proofs_by_hash = BTreeMap::<_, Vec<_>>::new();
        for proof in &self.proofs {
            for hash in &proof.signed.payload.hashes {
                proofs_by_hash.entry(hash.as_str()).or_default().push(proof);
            }
        }
        Ok(document
            .get_changes(&[])
            .iter()
            .filter_map(|change| {
                let hash = change.hash().to_string();
                let proofs = proofs_by_hash.get(hash.as_str())?;
                Some(Changes {
                    changes: vec![change.raw_bytes().to_vec()],
                    proofs: proofs.iter().copied().cloned().collect(),
                    ..Changes::default()
                })
            })
            .collect())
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
            baselines: vec![],
            departure: None,
        })
    }

    pub(crate) fn receive<A: AppAuthority>(
        &mut self,
        frame: &Changes,
        app: &mut A,
        archive: &Archive,
        now_ms: u64,
    ) -> Result<(CausalAdmissionPlan, BTreeSet<String>), String> {
        frame.id()?;
        let mut raw =
            AutoCommit::load(&self.snapshot.document).map_err(|error| error.to_string())?;
        let mut staged = BTreeMap::new();
        let mut received = BTreeSet::new();
        let mut new_hashes = BTreeSet::new();
        for bytes in &frame.changes {
            let change = Change::try_from(bytes.as_slice()).map_err(|error| error.to_string())?;
            let hash = change.hash().to_string();
            received.insert(hash.clone());
            if raw.get_change_by_hash(&change.hash()).is_none() {
                new_hashes.insert(hash.clone());
                staged.insert(hash, change);
            }
        }
        for bytes in &self.pending {
            let change = Change::try_from(bytes.as_slice()).map_err(|error| error.to_string())?;
            staged.insert(change.hash().to_string(), change);
        }
        // Automerge retains an internal queue. Keep unresolved changes explicitly so
        // checkpointing an incomplete frame never depends on that queue's format.
        loop {
            let ready: Vec<_> = staged
                .iter()
                .filter(|(_, change)| {
                    change
                        .deps()
                        .iter()
                        .all(|hash| raw.get_change_by_hash(hash).is_some())
                })
                .map(|(hash, _)| hash.clone())
                .collect();
            if ready.is_empty() {
                break;
            }
            for hash in ready {
                raw.apply_changes([staged.remove(&hash).expect("ready change exists")])
                    .map_err(|error| error.to_string())?;
            }
        }
        let mut proofs = self.proofs.clone();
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
                && !proofs.contains(proof)
            {
                if self.awaiting_authority_history {
                    verify_workspace_change_signature(proof, &self.snapshot.workspace_id)?;
                }
                proofs.push(proof.clone());
            }
        }
        self.snapshot.document = raw.save();
        self.pending = staged
            .values()
            .map(|change| change.raw_bytes().to_vec())
            .collect();
        self.proofs = proofs;
        let plan = self.evaluate(app, archive, now_ms)?;
        for hash in new_hashes {
            let has_proof = || {
                self.proofs
                    .iter()
                    .any(|proof| proof.signed.payload.hashes.contains(&hash))
            };
            match plan
                .decisions
                .iter()
                .find(|decision| decision.hash == hash)
                .map(|decision| &decision.status)
            {
                Some(CausalAdmissionStatus::Admitted { .. }) => (),
                Some(CausalAdmissionStatus::Pending { .. }) if has_proof() => (),
                None if self.awaiting_authority_history && has_proof() => (),
                Some(CausalAdmissionStatus::Quarantined { reason }) => return Err(reason.clone()),
                _ => return Err("Workspace change has no admissible write proof".into()),
            }
        }
        Ok((plan, received))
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
            return Ok(CausalAdmissionPlan {
                decisions: vec![],
                verified_authorizations: vec![],
                authorized_document: self.admitted.clone(),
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
        self.admitted.clone_from(&plan.authorized_document);
        Ok(plan)
    }
}
