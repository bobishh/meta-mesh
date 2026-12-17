use std::collections::{BTreeMap, BTreeSet};

use meta_mesh_core::{WorkspaceWriteAuthorizationSnapshot, admit_mesh_peer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Changes, Effect};

const RETRY_MS: u64 = 10_000;
const PAYLOAD_CAPABILITY: &str = "workspace-peer-payload-v1";

fn supports_payload(handshake: &Value) -> bool {
    handshake["capabilities"]
        .as_array()
        .is_some_and(|capabilities| {
            capabilities
                .iter()
                .any(|value| value.as_str() == Some(PAYLOAD_CAPABILITY))
        })
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<PeerPayload>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PeerPayload {
    generation: u64,
    confirmed: BTreeMap<String, u64>,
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
    ) -> Result<String, String> {
        let peer = admit_mesh_peer(handshake.clone(), snapshot, &endpoint, now_ms.into())?;
        if peer.device_id == local_device {
            return Ok(peer.device_id);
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
        if let Some(route) = routes.get_mut(&key) {
            let previous = (route.sequence, &route.endpoint);
            let candidate = (sequence, &endpoint);
            let refresh_retired_bundle = previous == candidate
                && route.handshake["peer"]["advertisement"]["payload"]["personId"].as_str() == Some(peer.person_id.as_str())
                && admit_mesh_peer(route.handshake.clone(), snapshot, &route.endpoint, now_ms.into()).is_err();
            if previous >= candidate && !refresh_retired_bundle {
                // Pairing can learn the route before the live peer can receive payloads.
                if previous == candidate
                    && supports_payload(&handshake)
                    && !supports_payload(&route.handshake)
                {
                    let capability = Value::String(PAYLOAD_CAPABILITY.into());
                    let capabilities = &mut route.handshake["capabilities"];
                    if let Some(values) = capabilities.as_array_mut() {
                        values.push(capability);
                    } else {
                        *capabilities = Value::Array(vec![capability]);
                    }
                    if let Some(payload) = &mut self.payload {
                        payload.retry_at.remove(&peer.device_id);
                    }
                }
                return Ok(peer.device_id);
            }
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
        if let Some(payload) = &mut self.payload {
            payload.retry_at.remove(&peer.device_id);
        }
        Ok(peer.device_id)
    }

    pub(crate) fn forget_routes(&mut self, device: Option<&str>) {
        if let Some(device) = device {
            self.routes.remove(device);
        } else {
            self.routes.clear();
        }
    }

    /// Retained signed routes are discovery candidates, not an access decision.
    pub(crate) fn succession_candidates(&self, person: &str) -> Vec<String> {
        self.routes.values().flat_map(|routes| routes.values()).filter(|route|
            route.handshake.pointer("/peer/advertisement/payload/personId").and_then(Value::as_str) == Some(person))
            .map(|route| route.endpoint.clone()).collect::<BTreeSet<_>>().into_iter().collect()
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
        let mut unconfirmed = self
            .journal
            .iter()
            .filter(|(id, _)| !confirmed.is_some_and(|acks| acks.contains(*id)));
        // A recipient keeps attachments against the admitted final frontier before confirming departure.
        let (id, frame) = unconfirmed
            .clone()
            .find(|(_, frame)| frame.departure.is_none())
            .or_else(|| unconfirmed.next())?;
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

    pub(crate) fn changed_payload(&mut self) {
        let payload = self.payload.get_or_insert_with(Default::default);
        payload.generation = payload.generation.saturating_add(1);
        payload.retry_at.clear();
    }

    pub(crate) fn payload_generation(&self) -> u64 { self.payload.as_ref().map_or(0, |payload| payload.generation) }

    pub(crate) fn confirm_payload(&mut self, device: &str, generation: u64) {
        if let Some(payload) = &mut self.payload {
            if generation > payload.generation {
                return;
            }
            let confirmed = payload.confirmed.entry(device.into()).or_default();
            *confirmed = (*confirmed).max(generation);
            if generation < payload.generation {
                payload.retry_at.remove(device);
            }
        }
    }

    pub(crate) fn schedule_payloads(
        &mut self,
        snapshot: &WorkspaceWriteAuthorizationSnapshot,
        now_ms: u64,
    ) -> Vec<Effect> {
        let Some(payload) = &self.payload else {
            return vec![];
        };
        let mut effects = vec![];
        for (device, route) in self.preferred_routes(snapshot, now_ms) {
            if payload.confirmed.get(device).copied().unwrap_or_default() >= payload.generation
                || payload
                    .retry_at
                    .get(device)
                    .is_some_and(|time| *time > now_ms)
                || !supports_payload(&route.handshake)
            {
                continue;
            }
            let Some(person) =
                route.handshake["peer"]["advertisement"]["payload"]["personId"].as_str()
            else {
                continue;
            };
            effects.push(Effect::SendPeerPayload {
                device: device.clone(),
                person: person.to_owned(),
                endpoint: route.endpoint.clone(),
                generation: payload.generation,
            });
        }
        if let Some(payload) = &mut self.payload {
            for effect in &effects {
                if let Effect::SendPeerPayload { device, .. } = effect {
                    payload
                        .retry_at
                        .insert(device.clone(), now_ms.saturating_add(RETRY_MS));
                }
            }
        }
        effects
    }
}
