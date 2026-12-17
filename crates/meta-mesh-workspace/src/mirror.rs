use std::collections::{BTreeMap, BTreeSet};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    blob::{BlobDescriptor, chunk_count},
    causal_admission::{CausalAdmissionDecision, CausalAdmissionStatus},
};
use serde::{Deserialize, Serialize};

use crate::{Changes, HistoryBaseline};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorScope {
    pub scope_id: String,
    pub key_epoch: u64,
    pub service_public_key: String,
    pub policy_revision: u64,
    pub key: [u8; 32],
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub history: BTreeMap<u64, Vec<[u8; 32]>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlindObject {
    pub version: u8,
    pub scope_id: String,
    pub key_epoch: u64,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BlobCoverage {
    pub descriptor: BlobDescriptor,
    pub key_epoch: u64,
    pub receipts: Vec<meta_mesh_core::identity::SignedEnvelope<serde_json::Value>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum MirrorRecord {
    Delta {
        frame: Changes,
    },
    Snapshot {
        frame: Changes,
        baselines: Vec<HistoryBaseline>,
        blob_coverage: Vec<BlobCoverage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        archive_route: Option<String>,
    },
}

impl MirrorScope {
    pub(crate) fn verify_blob_receipt(&self, descriptor: &BlobDescriptor, index: u64,
        receipt: &meta_mesh_core::identity::SignedEnvelope<serde_json::Value>) -> Result<(), String> {
        let service = meta_mesh_core::public_key_id(&self.service_public_key)?;
        let payload = &receipt.payload;
        let object = meta_mesh_core::blob::derive_rusty_blob_chunk(&self.key, descriptor, index)?.object_id;
        let digest = payload.get("ciphertextDigest").and_then(serde_json::Value::as_str).ok_or("Rusty chunk digest missing")?;
        let request = payload.get("requestId").and_then(serde_json::Value::as_str).ok_or("Rusty chunk request missing")?;
        if payload.as_object().map_or(0, |value| value.len()) != 8 || payload.get("kind").and_then(serde_json::Value::as_str) != Some("blind-blob-chunk-storage-receipt") ||
            payload.get("version").and_then(serde_json::Value::as_u64) != Some(1) ||
            payload.get("serviceId").and_then(serde_json::Value::as_str) != Some(service.as_str()) || receipt.signer_key_id != service ||
            payload.get("scopeId").and_then(serde_json::Value::as_str) != Some(self.scope_id.as_str()) ||
            payload.get("objectId").and_then(serde_json::Value::as_str) != Some(object.as_str()) ||
            payload.get("policyRevision").and_then(serde_json::Value::as_u64).is_none_or(|revision| revision > self.policy_revision) ||
            BASE64.decode(digest).map_or(true, |value| value.len() != 32) || request.is_empty() || request.len() > 128 ||
            !meta_mesh_core::identity::verify_signed_envelope(receipt, &self.service_public_key, "RUSTY/2")? {
            return Err("Rusty blob coverage receipt is invalid".into());
        }
        Ok(())
    }

    pub(crate) fn verify_blob_coverage(&self, coverage: &BlobCoverage) -> Result<(), String> {
        coverage.descriptor.validate()?;
        let count = chunk_count(coverage.descriptor.size);
        if coverage.key_epoch != self.key_epoch || count > 16_384 || coverage.receipts.len() != count as usize {
            return Err("Rusty blob coverage is incomplete or has a different key epoch".into());
        }
        for (index, receipt) in coverage.receipts.iter().enumerate() {
            self.verify_blob_receipt(&coverage.descriptor, index as u64, receipt)?;
        }
        Ok(())
    }

    pub fn blob_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        std::iter::once(&self.key).chain(self.history.values().rev().flatten())
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        meta_mesh_core::public_key_id(&self.service_public_key)?;
        if self.key_epoch == 0
            || self.key_epoch > 9_007_199_254_740_991
            || self.scope_id.is_empty()
            || self.scope_id.len() > 128
            || !self
                .scope_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            || self.history.len() > 256
            || self.history.iter().any(|(epoch, keys)| {
                *epoch == 0 || *epoch >= self.key_epoch || keys.is_empty() || keys.len() > 32
            })
        {
            return Err("Invalid workspace mirror scope".into());
        }
        Ok(())
    }

    fn key(&self, epoch: u64, key: &[u8; 32]) -> [u8; 32] {
        let binding = format!("{}\0{}", self.scope_id, epoch);
        *blake3::keyed_hash(
            key,
            format!("meta-mesh/workspace-mirror/key/v1\0{binding}").as_bytes(),
        )
        .as_bytes()
    }

    fn binding(&self, epoch: u64) -> String {
        format!("RUSTY/2/object\0{}\0{}", self.scope_id, epoch)
    }

    pub(crate) fn seal(&self, record: &MirrorRecord) -> Result<BlindObject, String> {
        let bytes = serde_json::to_vec(record).map_err(|error| error.to_string())?;
        if bytes.len() > 16 * 1024 * 1024 - 16 {
            return Err("Workspace mirror record exceeds Rusty object limit".into());
        }
        let key = self.key(self.key_epoch, &self.key);
        let nonce_key = blake3::derive_key("meta-mesh/workspace-mirror/nonce/v1", &key);
        let hash = blake3::keyed_hash(&nonce_key, &bytes);
        let nonce = &hash.as_bytes()[..12];
        let ciphertext = Aes256Gcm::new((&key).into())
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &bytes,
                    aad: self.binding(self.key_epoch).as_bytes(),
                },
            )
            .map_err(|_| "Cannot encrypt workspace mirror object")?;
        Ok(BlindObject {
            version: 1,
            scope_id: self.scope_id.clone(),
            key_epoch: self.key_epoch,
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ciphertext),
        })
    }

    pub(crate) fn open(&self, object: BlindObject) -> Result<MirrorRecord, String> {
        if object.version != 1
            || object.scope_id != self.scope_id
            || object.ciphertext.len() > (16_usize * 1024 * 1024).div_ceil(3) * 4
        {
            return Err("Wrong workspace mirror object scope or size".into());
        }
        let nonce = BASE64
            .decode(&object.nonce)
            .map_err(|_| "Invalid workspace object nonce")?;
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| "Invalid workspace object nonce")?;
        let ciphertext = BASE64
            .decode(&object.ciphertext)
            .map_err(|_| "Invalid workspace ciphertext")?;
        let keys = if object.key_epoch == self.key_epoch {
            std::slice::from_ref(&self.key)
        } else {
            self.history
                .get(&object.key_epoch)
                .map(Vec::as_slice)
                .ok_or("Workspace mirror key epoch is unavailable")?
        };
        let binding = self.binding(object.key_epoch);
        let bytes = keys
            .iter()
            .find_map(|key| {
                Aes256Gcm::new((&self.key(object.key_epoch, key)).into())
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ciphertext,
                            aad: binding.as_bytes(),
                        },
                    )
                    .ok()
            })
            .ok_or("Invalid workspace mirror authentication tag")?;
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Mirror {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) archive_route: Option<String>,
    pub(crate) cursor: u64,
    pub(crate) outbox: BTreeMap<String, MirrorUpload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) in_flight_upload: Option<String>,
    pub(crate) uploaded: BTreeSet<String>,
    pub(crate) waiting: BTreeMap<u64, BTreeSet<String>>,
    pub(crate) waiting_blob_coverage: BTreeMap<u64, Vec<BlobCoverage>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) superseded: BTreeSet<automerge::ChangeHash>,
    pub(crate) upload_blobs: BTreeMap<String, BlobUpload>,
    #[serde(default)]
    pub(crate) uploaded_blobs: BTreeSet<String>,
    pub(crate) blob_coverage: BTreeMap<String, BlobCoverage>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MirrorUpload {
    #[serde(flatten)]
    pub(crate) object: BlindObject,
    #[serde(default)]
    pub(crate) observed_sequence: u64,
    #[serde(default)]
    pub(crate) refresh_required: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct BlobUpload {
    pub(crate) descriptor: BlobDescriptor,
    pub(crate) next: u64,
    pub(crate) pending_digest: Option<String>,
    pub(crate) receipts: Vec<meta_mesh_core::identity::SignedEnvelope<serde_json::Value>>,
}

impl Mirror {
    pub(crate) fn scan_after(&self) -> u64 {
        self.waiting
            .last_key_value()
            .map_or(self.cursor, |(sequence, _)| *sequence)
    }

    pub(crate) fn resolve(&mut self, decisions: &[CausalAdmissionDecision]) {
        let pending: BTreeSet<_> = decisions
            .iter()
            .filter(|decision| matches!(decision.status, CausalAdmissionStatus::Pending { .. }))
            .map(|decision| &decision.hash)
            .collect();
        for hashes in self.waiting.values_mut() {
            hashes.retain(|hash| pending.contains(hash));
        }
        while let Some((sequence, hashes)) = self.waiting.first_key_value() {
            if !hashes.is_empty() {
                break;
            }
            self.cursor = *sequence;
            self.waiting.pop_first();
        }
    }

    pub(crate) fn chunk_stored(&mut self, blob_id: &str, index: u64,
        receipt: meta_mesh_core::identity::SignedEnvelope<serde_json::Value>, key_epoch: u64) -> Option<BlobCoverage> {
        let upload = self.upload_blobs.get_mut(blob_id)?;
        if index != upload.next { return None; }
        upload.receipts.push(receipt);
        upload.pending_digest = None;
        upload.next += 1;
        if upload.next != chunk_count(upload.descriptor.size) { return None; }
        let upload = self.upload_blobs.remove(blob_id)?;
        let coverage = BlobCoverage { descriptor: upload.descriptor, key_epoch, receipts: upload.receipts };
        self.uploaded_blobs.insert(blob_id.to_owned());
        self.blob_coverage.insert(blob_id.to_owned(), coverage.clone());
        Some(coverage)
    }
}
