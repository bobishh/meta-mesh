use bytes::Bytes;
use iroh::EndpointAddr;
use iroh_blobs::{BlobFormat, Hash, ticket::BlobTicket};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, RwLock},
};
use wasm_bindgen::prelude::*;

pub use meta_mesh_core::blob::BlobDescriptor;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedTicket {
    pub hash: String,
    pub node: String,
}

#[derive(Debug, Default, Clone)]
pub struct BlobEngine {
    storage: Arc<RwLock<HashMap<Hash, Bytes>>>,
}

impl BlobEngine {
    pub fn new() -> Self {
        Self {
            storage: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn hash_for_data(data: &[u8]) -> Hash {
        Hash::new(data)
    }

    pub fn create_blob(
        &self,
        data: &[u8],
        name: &str,
        media_type: &str,
    ) -> Result<BlobDescriptor, String> {
        let descriptor = BlobDescriptor::from_bytes(data, name.to_owned(), media_type.to_owned())?;
        let hash = Hash::from(descriptor.validate()?);
        self.storage
            .write()
            .map_err(|error| error.to_string())?
            .insert(hash, Bytes::copy_from_slice(data));
        Ok(descriptor)
    }

    pub fn create_ticket(hash: &str, endpoint: &str) -> Result<String, String> {
        let node = iroh::EndpointId::from_str(endpoint).map_err(|error| error.to_string())?;
        Ok(BlobTicket::new(
            EndpointAddr::new(node),
            Self::parse_hash(hash)?,
            BlobFormat::Raw,
        )
        .to_string())
    }

    pub fn put_blob(&self, hash_str: &str, data: &[u8]) -> Result<(), String> {
        let expected_hash = Self::parse_hash(hash_str)?;
        let actual_hash = Self::hash_for_data(data);
        if actual_hash != expected_hash {
            return Err("Data does not match expected Blake3 hash".to_string());
        }
        let mut store = self.storage.write().map_err(|e| e.to_string())?;
        store.insert(expected_hash, Bytes::copy_from_slice(data));
        Ok(())
    }

    pub fn get_blob(&self, hash_str: &str) -> Result<Option<Vec<u8>>, String> {
        let hash = Self::parse_hash(hash_str)?;
        let store = self.storage.read().map_err(|e| e.to_string())?;
        Ok(store.get(&hash).map(|bytes| bytes.to_vec()))
    }

    pub fn has_blob(&self, hash_str: &str) -> bool {
        if let Ok(hash) = Self::parse_hash(hash_str) {
            if let Ok(store) = self.storage.read() {
                return store.contains_key(&hash);
            }
        }
        false
    }

    pub fn verify_blob(&self, hash_str: &str, data: &[u8]) -> Result<bool, String> {
        let expected_hash = Self::parse_hash(hash_str)?;
        let actual_hash = Self::hash_for_data(data);
        Ok(actual_hash == expected_hash)
    }

    pub fn parse_ticket(ticket_str: &str) -> Result<ParsedTicket, String> {
        if let Ok(ticket) = BlobTicket::from_str(ticket_str) {
            return Ok(ParsedTicket {
                hash: ticket.hash().to_hex().to_string(),
                node: ticket.addr().id.to_string(),
            });
        }
        if let Some(rest) = ticket_str.strip_prefix("iroh-blob:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() >= 2 {
                return Ok(ParsedTicket {
                    node: parts[0].to_string(),
                    hash: parts[1].to_string(),
                });
            }
        }
        Err("Invalid blob ticket format".to_string())
    }

    fn parse_hash(input: &str) -> Result<Hash, String> {
        let clean = input.strip_prefix("blake3:").unwrap_or(input);
        Hash::from_str(clean).map_err(|e| format!("Invalid hash: {}", e))
    }
}

// WASM bindings
#[wasm_bindgen]
pub struct WasmBlobEngine {
    inner: BlobEngine,
}

#[wasm_bindgen]
impl WasmBlobEngine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: BlobEngine::new(),
        }
    }

    #[wasm_bindgen(js_name = createBlob)]
    pub fn create_blob(
        &self,
        data: &[u8],
        name: &str,
        media_type: &str,
    ) -> Result<JsValue, JsValue> {
        let desc = self
            .inner
            .create_blob(data, name, media_type)
            .map_err(|e| JsError::new(&e))?;
        serde_wasm_bindgen::to_value(&desc).map_err(|e| JsError::new(&e.to_string()).into())
    }

    #[wasm_bindgen(js_name = putBlob)]
    pub fn put_blob(&self, hash: &str, data: &[u8]) -> Result<(), JsValue> {
        self.inner
            .put_blob(hash, data)
            .map_err(|e| JsError::new(&e).into())
    }

    #[wasm_bindgen(js_name = getBlob)]
    pub fn get_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, JsValue> {
        self.inner
            .get_blob(hash)
            .map_err(|e| JsError::new(&e).into())
    }

    #[wasm_bindgen(js_name = hasBlob)]
    pub fn has_blob(&self, hash: &str) -> bool {
        self.inner.has_blob(hash)
    }

    #[wasm_bindgen(js_name = verifyBlob)]
    pub fn verify_blob(&self, hash: &str, data: &[u8]) -> Result<bool, JsValue> {
        self.inner
            .verify_blob(hash, data)
            .map_err(|e| JsError::new(&e).into())
    }

    #[wasm_bindgen(js_name = createTicket)]
    pub fn create_ticket(&self, hash: &str, endpoint: &str) -> Result<String, JsValue> {
        BlobEngine::create_ticket(hash, endpoint).map_err(|error| JsError::new(&error).into())
    }

    #[wasm_bindgen(js_name = parseTicket)]
    pub fn parse_ticket(ticket: &str) -> Result<JsValue, JsValue> {
        let parsed = BlobEngine::parse_ticket(ticket).map_err(|e| JsError::new(&e))?;
        serde_wasm_bindgen::to_value(&parsed).map_err(|e| JsError::new(&e.to_string()).into())
    }
}
