use std::collections::{BTreeMap, BTreeSet};

use meta_mesh_core::{WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Changes, Effect};

const RETRY_MS: u64 = 10_000;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Route {
    pub(crate) endpoint: String,
    pub(crate) handshake: Value,
    sequence: u64,
    expires_at: Option<i64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Delivery {
    pub(crate) routes: BTreeMap<String, BTreeMap<String, Route>>,
    pub(crate) journal: BTreeMap<String, Changes>,
    confirmed: BTreeMap<String, BTreeSet<String>>,
    retry_at: BTreeMap<String, u64>,
}

impl Delivery {
    pub(crate) fn reset_history(&mut self) {
        self.journal.clear();
        self.confirmed.clear();
        self.retry_at.clear();
    }

    pub(crate) fn route(
        &mut self,
        endpoint: String,
        handshake: Value,
        snapshot: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
        local_device: &str,
    ) -> Result<(), String> {
        let peer = admit_mesh_peer(handshake.clone(), snapshot, &endpoint, now_ms.into())?;
        if peer.device_id == local_device {
            return Ok(());
        }
        let advertisement = &handshake["peer"]["advertisement"]["payload"];
        let sequence = advertisement["routeSequence"].as_u64().unwrap_or_default();
        let expires_at = advertisement["expiresAt"]
            .as_str()
            .and_then(|expiry| {
                time::OffsetDateTime::parse(expiry, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .map(|expiry| (expiry.unix_timestamp_nanos() / 1_000_000) as i64);
        let routes = self.routes.entry(peer.device_id.clone()).or_default();
        let key = peer.instance_id.unwrap_or_else(|| endpoint.clone());
        if routes
            .get(&key)
            .is_some_and(|route| (route.sequence, &route.endpoint) >= (sequence, &endpoint))
        {
            return Ok(());
        }
        routes.insert(
            key,
            Route {
                endpoint,
                handshake,
                sequence,
                expires_at,
            },
        );
        self.retry_at.remove(&peer.device_id);
        Ok(())
    }

    pub(crate) fn confirm(&mut self, device: &str, id: &str) {
        if self.journal.contains_key(id)
            && self
                .confirmed
                .entry(device.into())
                .or_default()
                .insert(id.into())
        {
            self.retry_at.remove(device);
        }
    }

    pub(crate) fn preferred_routes<'a>(
        &'a self,
        snapshot: &'a WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
    ) -> impl Iterator<Item = (&'a String, &'a Route)> {
        self.routes.iter().filter_map(move |(device, routes)| {
            routes
                .values()
                .filter(|route| {
                    admit_mesh_peer(
                        route.handshake.clone(),
                        snapshot,
                        &route.endpoint,
                        now_ms.into(),
                    )
                    .is_ok()
                })
                .max_by_key(|route| {
                    (
                        route
                            .expires_at
                            .is_none_or(|expires| i128::from(expires) > i128::from(now_ms)),
                        route.sequence,
                        route.expires_at,
                        &route.endpoint,
                    )
                })
                .map(|route| (device, route))
        })
    }

    pub(crate) fn schedule(
        &mut self,
        snapshot: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
    ) -> Vec<Effect> {
        let mut effects = vec![];
        let routes: Vec<_> = self
            .preferred_routes(snapshot, now_ms)
            .map(|(device, route)| (device.clone(), route.endpoint.clone()))
            .collect();
        for (device, endpoint) in routes {
            if self
                .retry_at
                .get(&device)
                .is_some_and(|deadline| *deadline > now_ms)
            {
                continue;
            }
            if let Some(effect) = self.next_send(&device, &endpoint) {
                self.retry_at
                    .insert(device, now_ms.saturating_add(RETRY_MS));
                effects.push(effect);
            }
        }
        effects
    }

    pub(crate) fn next_send(&self, device: &str, endpoint: &str) -> Option<Effect> {
        let confirmed = self.confirmed.get(device);
        let (id, frame) = self
            .journal
            .iter()
            .find(|(id, _)| !confirmed.is_some_and(|acks| acks.contains(*id)))?;
        Some(Effect::SendPeer {
            device: device.into(),
            endpoint: endpoint.into(),
            id: id.clone(),
            frame: frame.clone(),
        })
    }

    pub(crate) fn has_confirmation(&self, id: &str) -> bool {
        self.confirmed.values().any(|ids| ids.contains(id))
    }
}
