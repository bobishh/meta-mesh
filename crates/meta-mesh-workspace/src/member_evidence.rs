use std::collections::BTreeMap;
use automerge::{AutoCommit, ChangeHash};
use serde_json::json;
use crate::{AppAuthority, WorkspaceEngine};

impl<A: AppAuthority> WorkspaceEngine<A> where A::Error: std::fmt::Display {
    /// Read active grants backed by SDK receipts or admitted signed changes.
    pub fn admitted_member_grants(&self, person: &str, now_ms: u64) -> Result<Vec<meta_mesh_core::WorkspaceGrant>, String> {
        if person.is_empty() || self.fenced() || self.state.left || self.config.local_person != self.state.replica.snapshot.expected_current_owner.person_id {
            return Err("Workspace membership evidence requires the current owner".into());
        }
        let snapshot = &self.state.replica.snapshot;
        let credential = json!({ "ownerPersonId": snapshot.expected_current_owner.person_id,
            "catalog": { "revocations": snapshot.revocations, "deviceRevocations": snapshot.device_revocations, "departures": snapshot.departures } });
        let mut document = AutoCommit::load(self.admitted_document()).map_err(|error| error.to_string())?;
        let mut grants = BTreeMap::new();
        for (id, receipt) in &self.state.invitation_receipts {
            if receipt.person != person { continue; }
            let Some(role) = receipt.grant.pointer("/payload/role").and_then(serde_json::Value::as_str) else { continue };
            if self.invitation_grant(id, person, &receipt.device, role).is_err() { continue; }
            let grant: meta_mesh_core::WorkspaceGrant = serde_json::from_value(receipt.grant.clone()).map_err(|error| error.to_string())?;
            self.verified_member_grant(person, &grant, now_ms)?;
            grants.insert(grant.signature.clone(), grant);
        }
        for proof in self.state.replica.retained_proofs() {
            let Some(grant) = proof.grant.as_ref().filter(|grant| grant.payload.person_id == person) else { continue };
            let admitted = meta_mesh_core::admit_workspace_change_authorization(proof, snapshot, &proof.signed.payload.hashes, now_ms.into())
                .unwrap_or_default();
            if !admitted.iter().any(|entry| entry.hash.parse::<ChangeHash>().ok().is_some_and(|hash| document.get_change_meta_by_hash(&hash).is_some())) { continue; }
            let raw = serde_json::to_value(grant).map_err(|error| error.to_string())?;
            if meta_mesh_core::is_grant_revoked(&credential, person, Some(&raw)) || self.verified_member_grant(person, grant, now_ms).is_err() { continue; }
            grants.insert(grant.signature.clone(), grant.clone());
        }
        Ok(grants.into_values().collect())
    }
}
