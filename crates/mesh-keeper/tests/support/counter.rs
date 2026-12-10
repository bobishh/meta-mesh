use automerge::{
    ActorId, AutoCommit, Change, ROOT, ReadDoc,
    transaction::{CommitOptions, Transactable},
};
use meta_mesh_core::causal_admission::{AdmissionContent, CausalContentChange};
use meta_mesh_workspace::AppAuthority;

pub struct CounterAuthority;

impl AppAuthority for CounterAuthority {
    type Command = u64;
    type State = u64;
    type PublicProjection = u64;
    type Error = String;

    fn policy_id(&self) -> &'static str {
        "fixture-counter@1"
    }

    fn validate_and_encode_command(
        &self,
        admitted: &[u8],
        actor: &ActorId,
        increment: &u64,
        options: CommitOptions,
    ) -> Result<Change, String> {
        if *increment == 0 {
            return Err("Counter increment must be positive".into());
        }
        let mut document = AutoCommit::load(admitted)
            .map_err(|error| error.to_string())?
            .with_actor(actor.clone());
        let next = self
            .project_state(admitted)?
            .checked_add(*increment)
            .ok_or("Counter overflow")?;
        document
            .put(ROOT, "count", next)
            .map_err(|error| error.to_string())?;
        document
            .commit_with(options)
            .ok_or("Missing counter change")?;
        document
            .get_last_local_change()
            .ok_or("Missing counter change".into())
    }

    fn admission_content(&mut self) -> &mut dyn AdmissionContent {
        self
    }

    fn project_state(&self, bytes: &[u8]) -> Result<u64, String> {
        let doc = AutoCommit::load(bytes).map_err(|error| error.to_string())?;
        Ok(doc
            .get(ROOT, "count")
            .map_err(|error| error.to_string())?
            .and_then(|(value, _)| value.as_u64())
            .unwrap_or_default())
    }
}

impl AdmissionContent for CounterAuthority {
    fn rejection(&mut self, mut change: CausalContentChange<'_>) -> Result<Option<String>, String> {
        let (_, after) = change.roots()?;
        use automerge::hydrate::Value::Map;
        let allowed = matches!(after.as_ref(), Map(fields) if fields.len() == 1 && fields.get("count").is_some());
        Ok((!allowed).then(|| "Counter grant can only change count".into()))
    }
}
