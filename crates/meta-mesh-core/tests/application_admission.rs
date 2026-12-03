use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use meta_mesh_core::causal_admission::{
    AdmissionContent, CausalAdmissionInput, CausalAdmissionStatus, CausalContentChange,
    CausalQuarantine, evaluate_causal_history,
};
use serde_json::{Value, json};

struct WorkspaceRules {
    protected_change: String,
    inspected: bool,
}

impl AdmissionContent for WorkspaceRules {
    fn rejection(&mut self, mut change: CausalContentChange<'_>) -> Result<Option<String>, String> {
        if change.hash() == self.protected_change {
            let (_, after) = change.roots()?;
            assert!(matches!(after.as_ref(), automerge::hydrate::Value::Map(_)));
            self.inspected = true;
        }
        Ok(None)
    }

    fn reconcile_history(
        &mut self,
        _: Option<&automerge::Automerge>,
        quarantine: &mut CausalQuarantine<'_>,
    ) -> Result<(), String> {
        assert!(self.inspected);
        assert!(quarantine.is_admitted(&self.protected_change));
        assert!(!quarantine.exclude("unknown-change", "Unknown".into()));
        assert!(quarantine.exclude(&self.protected_change, "Workspace field is locked".into()));
        Ok(())
    }
}

#[test]
fn an_external_policy_can_exclude_a_signed_change_without_creating_decisions() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/mesh-replication/fixtures/history-capture-v1.json"
    ))
    .unwrap();
    let original = &fixture["originals"];
    let decode = |value: &Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
    let mut snapshot: Value = serde_json::from_slice(&decode(&original["control"])).unwrap();
    snapshot["document"] = json!(decode(&original["document"]));
    let records = original["authorizations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| serde_json::from_slice::<Value>(&decode(record)).unwrap())
        .collect::<Vec<_>>();
    let input: CausalAdmissionInput = serde_json::from_value(json!({
        "snapshot": snapshot, "records": records, "nowMs": 0,
        "pendingChangeBytes": original["pending"].as_array().unwrap().iter().map(decode).collect::<Vec<_>>(),
    })).unwrap();
    let protected_change = fixture["expected"]["admittedHash"]
        .as_str()
        .unwrap()
        .to_string();
    let plan = evaluate_causal_history(
        input,
        &mut WorkspaceRules {
            protected_change: protected_change.clone(),
            inspected: false,
        },
    )
    .unwrap();
    assert_eq!(
        plan.decisions.len(),
        fixture["catalogue"]["changeCount"].as_u64().unwrap() as usize
    );
    assert!(
        plan.decisions
            .iter()
            .any(|entry| entry.hash == protected_change
                && entry.status
                    == CausalAdmissionStatus::Quarantined {
                        reason: "Workspace field is locked".into()
                    })
    );
}
