//! A signed request binds one workspace peer to one contiguous blob range.

use std::ops::Range;

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{BLOB_CHUNK_BYTES, BlobDescriptor};
use crate::{SignedEnvelope, sign_json_envelope, verify_signed_envelope};

const DOMAIN: &str = "MESH-BLOB/1";
const CLOCK_SKEW_MS: i128 = 5 * 60 * 1000;
pub const MAX_PROOF_BYTES: usize = BLOB_CHUNK_BYTES + 8 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlobRange {
    kind: String,
    version: u8,
    request_id: String,
    scope_id: String,
    blob_id: String,
    requester_person_id: String,
    requester_device_id: String,
    pub offset: u64,
    length: u64,
    created_at: String,
}

impl BlobRange {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        seed: &[u8; 32],
        id: &str,
        workspace: &str,
        person: &str,
        device: &str,
        descriptor: &BlobDescriptor,
        range: Range<u64>,
        now_ms: u64,
    ) -> Result<SignedEnvelope<Self>, String> {
        let length = range
            .end
            .checked_sub(range.start)
            .filter(|length| *length > 0)
            .filter(|_| range.end <= descriptor.size)
            .ok_or("Invalid blob range")?;
        descriptor.validate()?;
        let created_at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(now_ms) * 1_000_000)
            .map_err(|error| error.to_string())?
            .format(&Rfc3339)
            .map_err(|error| error.to_string())?;
        let payload = Self {
            kind: "blob-range-request".into(),
            version: 1,
            request_id: id.into(),
            scope_id: workspace.into(),
            blob_id: descriptor.blob_id.clone(),
            requester_person_id: person.into(),
            requester_device_id: device.into(),
            offset: range.start,
            length,
            created_at,
        };
        let signed = sign_json_envelope(
            seed,
            serde_json::to_value(&payload).map_err(|error| error.to_string())?,
            device,
            DOMAIN,
        )?;
        Ok(SignedEnvelope {
            payload,
            signer_key_id: signed.signer_key_id,
            signature: signed.signature,
        })
    }

    pub(crate) fn verify(
        signed: &SignedEnvelope<Self>,
        descriptor: &BlobDescriptor,
        workspace: &str,
        person: &str,
        device: &str,
        device_key: &str,
        now_ms: i128,
    ) -> Result<Range<u64>, String> {
        descriptor.validate()?;
        let payload = &signed.payload;
        let end = payload
            .offset
            .checked_add(payload.length)
            .filter(|end| *end <= descriptor.size)
            .ok_or("Invalid blob range")?;
        if payload.kind != "blob-range-request"
            || payload.version != 1
            || payload.request_id.is_empty()
            || payload.request_id.len() > 64
            || payload.scope_id != workspace
            || payload.blob_id != descriptor.blob_id
            || payload.requester_person_id != person
            || payload.requester_device_id != device
            || signed.signer_key_id != device
            || payload.length == 0
        {
            return Err(
                "Blob range does not match the admitted workspace peer or descriptor".into(),
            );
        }
        let created_at = OffsetDateTime::parse(&payload.created_at, &Rfc3339)
            .map_err(|_| "Invalid blob range timestamp")?
            .unix_timestamp_nanos()
            / 1_000_000;
        if (now_ms - created_at).abs() > CLOCK_SKEW_MS
            || !verify_signed_envelope(signed, device_key, DOMAIN)?
        {
            return Err("Invalid or expired blob range signature".into());
        }
        Ok(payload.offset..end)
    }
}

pub fn encode_proof_frame(mut proof: Vec<u8>) -> Result<Vec<u8>, String> {
    if proof.is_empty() || proof.len() > MAX_PROOF_BYTES {
        return Err("Invalid Bao proof frame length".into());
    }
    let length = proof.len() as u32;
    proof.splice(..0, length.to_be_bytes());
    Ok(proof)
}
