//! Shared BLAKE3 blob descriptors and deterministic Rusty chunk encryption.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub mod bao;
pub mod range;

pub const BLOB_CHUNK_BYTES: usize = 262_144;
const CHUNK_BYTES: u64 = BLOB_CHUNK_BYTES as u64;
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlobDescriptor {
    pub blob_id: String,
    pub size: u64,
    pub name: String,
    pub media_type: String,
}

impl BlobDescriptor {
    pub fn from_bytes(bytes: &[u8], name: String, media_type: String) -> Result<Self, String> {
        let descriptor = Self {
            blob_id: format!("blake3:{}", blake3::hash(bytes).to_hex()),
            size: bytes.len() as u64,
            name,
            media_type,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn validate(&self) -> Result<blake3::Hash, String> {
        if self.size == 0 || self.name.is_empty() || self.media_type.is_empty() {
            return Err("Invalid blob descriptor".into());
        }
        parse_blob_id(&self.blob_id)
    }
}

pub fn parse_blob_id(blob_id: &str) -> Result<blake3::Hash, String> {
    let hex = blob_id.strip_prefix("blake3:").ok_or("Invalid blob ID")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("Invalid blob ID".into());
    }
    blake3::Hash::from_hex(hex).map_err(|error| error.to_string())
}

pub fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_BYTES)
}

pub fn chunk_index(offset: u64) -> u64 {
    offset / CHUNK_BYTES
}

pub fn offset_in_chunk(offset: u64) -> usize {
    (offset % CHUNK_BYTES) as usize
}

pub fn chunk_plaintext_len(size: u64, index: u64) -> Option<usize> {
    let start = index.checked_mul(CHUNK_BYTES)?;
    (start < size).then(|| (size - start).min(CHUNK_BYTES) as usize)
}

/// HKDF-SHA256 with an omitted salt and a 32-byte output. Object IDs encode
/// that output as unpadded base64url. The GCM tag follows the ciphertext.
pub struct RustyBlobChunk {
    pub object_id: String,
    pub chunk_key: [u8; 32],
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub plaintext_len: usize,
}

fn derive(scope_key: &[u8; 32], info: &[&[u8]]) -> [u8; 32] {
    let mut output = [0; 32];
    Hkdf::<Sha256>::new(None, scope_key)
        .expand_multi_info(info, &mut output)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    output
}

pub fn derive_rusty_blob_chunk(
    scope_key: &[u8; 32],
    descriptor: &BlobDescriptor,
    index: u64,
) -> Result<RustyBlobChunk, String> {
    descriptor.validate()?;
    let plaintext_len =
        chunk_plaintext_len(descriptor.size, index).ok_or("Invalid blob chunk index")?;
    let blob_id = descriptor.blob_id.as_bytes();
    let index = index.to_be_bytes();
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&index);
    let aad = [
        blob_id,
        &index,
        &(plaintext_len as u64).to_be_bytes(),
        &descriptor.size.to_be_bytes(),
    ]
    .concat();
    Ok(RustyBlobChunk {
        object_id: URL_SAFE_NO_PAD
            .encode(derive(scope_key, &[b"mesh-blob-id/v1", blob_id, &index])),
        chunk_key: derive(scope_key, &[b"mesh-blob-key/v1", blob_id]),
        nonce,
        aad,
        plaintext_len,
    })
}

pub fn derive_bao_object_id(scope_key: &[u8; 32], blob_id: &str) -> Result<String, String> {
    parse_blob_id(blob_id)?;
    Ok(URL_SAFE_NO_PAD.encode(derive(
        scope_key,
        &[b"mesh-blob-bao/v1", blob_id.as_bytes()],
    )))
}

/// The caller must supply bytes from a blob already verified against its ID.
pub fn encrypt_blob_chunk(chunk: &RustyBlobChunk, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.len() != chunk.plaintext_len {
        return Err("Invalid blob chunk length".into());
    }
    Aes256Gcm::new((&chunk.chunk_key).into())
        .encrypt(
            Nonce::from_slice(&chunk.nonce),
            Payload {
                msg: plaintext,
                aad: &chunk.aad,
            },
        )
        .map_err(|_| "Blob chunk encryption failed".into())
}

pub fn decrypt_blob_chunk(chunk: &RustyBlobChunk, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.len() != chunk.plaintext_len + TAG_BYTES {
        return Err("Invalid blob ciphertext length".into());
    }
    Aes256Gcm::new((&chunk.chunk_key).into())
        .decrypt(
            Nonce::from_slice(&chunk.nonce),
            Payload {
                msg: ciphertext,
                aad: &chunk.aad,
            },
        )
        .map_err(|_| "Blob chunk authentication failed".into())
}

#[cfg(test)]
mod tests;
