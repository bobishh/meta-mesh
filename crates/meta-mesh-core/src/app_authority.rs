//! Product-owned commands, admission rules, and projections.
use crate::{
    blob::BlobDescriptor, causal_admission::AdmissionContent,
    history_preparation::HistoryPolicyVersions,
};

pub trait AppAuthority {
    type Command;
    type State;
    type PublicProjection;
    type Error;

    fn policy_id(&self) -> &'static str;

    fn policy_versions(&self) -> HistoryPolicyVersions<'static> {
        HistoryPolicyVersions {
            current: self.policy_id(),
            compatible: &[],
        }
    }

    /// Validate against the admitted document and encode a canonical Automerge
    /// change. The caller supplies the actor and signs the resulting change.
    fn validate_and_encode_command(
        &self,
        admitted_document: &[u8],
        actor: &automerge::ActorId,
        command: &Self::Command,
        options: automerge::transaction::CommitOptions,
    ) -> Result<automerge::Change, Self::Error>;

    /// Pass to `evaluate_causal_history` for full policy evaluation, including
    /// scoped writers. The evaluator may update policy state during a replay.
    fn admission_content(&mut self) -> &mut dyn AdmissionContent;

    /// Products with visitor-authored changes must restrict them in admission.
    fn allows_visitor_changes(&self) -> bool {
        false
    }

    fn project_state(&self, admitted_document: &[u8]) -> Result<Self::State, Self::Error>;

    /// Products that store file references declare their inventory from the admitted document.
    fn referenced_blobs(
        &self,
        _admitted_document: &[u8],
    ) -> Result<Option<Vec<BlobDescriptor>>, Self::Error> {
        Ok(None)
    }

    fn public_projection(
        &self,
        _admitted_document: &[u8],
    ) -> Result<Option<Self::PublicProjection>, Self::Error> {
        Ok(None)
    }
}
