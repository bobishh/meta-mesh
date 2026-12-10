use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Installed by the owner after authenticating the Keeper pairing identity.
/// Provisioning asks for replica access only. Participant grants use a separate
/// authority path and are never produced by this policy.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeeperPolicy {
    pub selected: BTreeSet<String>,
    pub future: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct KeeperPairing {
    pub(crate) policies: BTreeMap<String, KeeperPolicy>,
    active: BTreeSet<(String, String)>,
    future_workspaces: BTreeSet<(String, String)>,
}

impl KeeperPairing {
    pub(crate) fn created(&mut self, workspace: &str) {
        for (keeper, policy) in &self.policies {
            if policy.future {
                self.future_workspaces
                    .insert((keeper.clone(), workspace.into()));
            }
        }
    }

    pub(crate) fn selected(&self, keeper: &str, workspace: &str) -> bool {
        self.policies.get(keeper).is_some_and(|policy| {
            policy.selected.contains(workspace)
                || policy.future
                    && self
                        .future_workspaces
                        .contains(&(keeper.into(), workspace.into()))
        })
    }

    pub(crate) fn pending<'a>(&'a self, workspace: &'a str) -> impl Iterator<Item = &'a String> {
        self.policies.keys().filter(move |keeper| {
            self.selected(keeper, workspace)
                && !self.active.contains(&((*keeper).clone(), workspace.into()))
        })
    }

    pub(crate) fn provisioned(&mut self, keeper: String, workspace: String) {
        if self.selected(&keeper, &workspace) {
            self.active.insert((keeper, workspace));
        }
    }
}
