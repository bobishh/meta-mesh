use meta_mesh_core::{DialMode, MeshBatchDeliveryFlow, MeshLifecycleState, RelayDialPolicy};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct WasmMeshBatchDeliveryFlow {
    inner: MeshBatchDeliveryFlow,
}

#[wasm_bindgen]
impl WasmMeshBatchDeliveryFlow {
    #[wasm_bindgen(constructor)]
    pub fn new(
        target_device_id: &str,
        route_ids: JsValue,
        fallback_delay_ms: f64,
        retry_delays_ms: JsValue,
    ) -> Result<Self, JsValue> {
        let route_ids: Vec<String> = from_value(route_ids)?;
        let retry_delays_ms: Vec<f64> = from_value(retry_delays_ms)?;
        Ok(Self {
            inner: MeshBatchDeliveryFlow::new(
                target_device_id.to_string(),
                route_ids,
                fallback_delay_ms,
                retry_delays_ms,
            )
            .map_err(js_error)?,
        })
    }

    pub fn start(&mut self) -> Result<JsValue, JsValue> {
        to_value(&self.inner.start().map_err(js_error)?)
    }

    #[wasm_bindgen(js_name = routeResult)]
    pub fn route_result(
        &mut self,
        round: u32,
        route_index: u32,
        accepted: bool,
        failure: &str,
    ) -> Result<JsValue, JsValue> {
        to_value(
            &self
                .inner
                .route_result(round, route_index, accepted, failure.to_string()),
        )
    }

    #[wasm_bindgen(js_name = fallbackElapsed)]
    pub fn fallback_elapsed(&mut self, round: u32) -> Result<JsValue, JsValue> {
        to_value(&self.inner.fallback_elapsed(round))
    }

    #[wasm_bindgen(js_name = retryElapsed)]
    pub fn retry_elapsed(&mut self, round: u32) -> Result<JsValue, JsValue> {
        to_value(&self.inner.retry_elapsed(round))
    }

    pub fn abort(&mut self) -> Result<JsValue, JsValue> {
        to_value(&self.inner.abort())
    }
}

#[wasm_bindgen]
pub struct WasmMeshLifecycleState {
    inner: MeshLifecycleState,
}

#[wasm_bindgen]
impl WasmMeshLifecycleState {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: MeshLifecycleState::default(),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn stopped(&self) -> bool {
        self.inner.stopped()
    }

    #[wasm_bindgen(getter, js_name = externallyPaused)]
    pub fn externally_paused(&self) -> bool {
        self.inner.externally_paused()
    }

    #[wasm_bindgen(getter)]
    pub fn disposed(&self) -> bool {
        self.inner.disposed()
    }

    #[wasm_bindgen(js_name = beginStart)]
    pub fn begin_start(&mut self) -> bool {
        self.inner.begin_start()
    }

    #[wasm_bindgen(js_name = canContinueStart)]
    pub fn can_continue_start(&self) -> bool {
        self.inner.can_continue_start()
    }

    #[wasm_bindgen(js_name = completeStart)]
    pub fn complete_start(&mut self) -> bool {
        self.inner.complete_start()
    }

    #[wasm_bindgen(js_name = cancelStart)]
    pub fn cancel_start(&mut self) {
        self.inner.cancel_start();
    }

    pub fn stop(&mut self) -> bool {
        self.inner.stop()
    }
    #[wasm_bindgen(js_name = finishStop)]
    pub fn finish_stop(&mut self) {
        self.inner.finish_stop();
    }
    pub fn pause(&mut self) {
        self.inner.pause();
    }
    pub fn resume(&mut self) -> bool {
        self.inner.resume()
    }
    pub fn dispose(&mut self) {
        self.inner.dispose();
    }
}

#[wasm_bindgen]
pub struct WasmRelayDialPolicy {
    relay_policy: RelayDialPolicy,
}

#[wasm_bindgen]
impl WasmRelayDialPolicy {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            relay_policy: RelayDialPolicy::default(),
        }
    }

    #[wasm_bindgen(js_name = planDial)]
    pub fn plan_dial(
        &mut self,
        peer_key: &str,
        relay_available: bool,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        to_value(&self.relay_policy.plan(
            peer_key,
            relay_available,
            unsigned_integer(now_ms, "Invalid dial timestamp")?,
        ))
    }

    #[wasm_bindgen(js_name = recordNetworkFailure)]
    pub fn record_network_failure(&mut self, peer_key: String, now_ms: f64) -> Result<(), JsValue> {
        self.relay_policy.record_network_failure(
            peer_key,
            unsigned_integer(now_ms, "Invalid dial timestamp")?,
        );
        Ok(())
    }

    #[wasm_bindgen(js_name = recordDialSuccess)]
    pub fn record_dial_success(
        &mut self,
        peer_key: &str,
        mode: &str,
        now_ms: f64,
    ) -> Result<(), JsValue> {
        let mode = match mode {
            "direct" => DialMode::Direct,
            "relay" => DialMode::Relay,
            _ => return Err(js_error("Invalid dial mode")),
        };
        self.relay_policy.record_success(
            peer_key,
            mode,
            unsigned_integer(now_ms, "Invalid dial timestamp")?,
        );
        Ok(())
    }
}

impl Default for WasmRelayDialPolicy {
    fn default() -> Self {
        Self::new()
    }
}

fn from_value<T: serde::de::DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(js_error)
}

fn to_value(value: &impl Serialize) -> Result<JsValue, JsValue> {
    value
        .serialize(
            &serde_wasm_bindgen::Serializer::new()
                .serialize_maps_as_objects(true)
                .serialize_missing_as_null(true),
        )
        .map_err(js_error)
}

fn unsigned_integer(value: f64, message: &str) -> Result<u64, JsValue> {
    if value.is_finite() && value.fract() == 0.0 && value >= 0.0 && value <= u64::MAX as f64 {
        Ok(value as u64)
    } else {
        Err(js_error(message))
    }
}

fn js_error(error: impl ToString) -> JsValue {
    JsError::new(&error.to_string()).into()
}
