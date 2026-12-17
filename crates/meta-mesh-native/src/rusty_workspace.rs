use std::{fmt, io, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use meta_mesh_core::{
    SignedEnvelope, blob::BLOB_CHUNK_BYTES, identity::canonicalize_json, public_key_id,
    verify_signed_envelope,
};
use meta_mesh_workspace::{BlindObject, InventoryEntry};
use reqwest::{Client, Method, Request, Response, StatusCode, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::node::BoxError;

const DOMAIN: &str = "RUSTY/2";
const MAX_CHUNK_BYTES: usize = BLOB_CHUNK_BYTES + 16;

#[derive(Debug)]
pub(crate) struct RustyCheckpointRequired;

impl fmt::Display for RustyCheckpointRequired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Refresh the admitted Rusty checkpoint before retrying the upload")
    }
}

impl std::error::Error for RustyCheckpointRequired {}

/// Add identity-bound request proof headers when the scope requires them.
/// The request already contains the exact bearer, path, query and body.
type Authorize = dyn Fn(&mut Request) -> Result<(), BoxError> + Send + Sync;

pub struct RustyWorkspaceClient {
    client: Client,
    scope: Url,
    read_token: String,
    write_token: String,
    service_key: String,
    policy_revision: u64,
    authorize: Option<Arc<Authorize>>,
}

impl RustyWorkspaceClient {
    pub fn new(
        origin: &str,
        scope: &str,
        read_token: String,
        write_token: String,
        service_key: String,
        policy_revision: u64,
    ) -> Result<Self, BoxError> {
        let origin = Url::parse(origin)?;
        let loopback = matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if (origin.scheme() != "https" && !(origin.scheme() == "http" && loopback))
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || scope.is_empty()
            || scope.len() > 128
            || !scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Err("Invalid Rusty scope origin or ID".into());
        }
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30));
        let client = if loopback { client.no_proxy() } else { client };
        Ok(Self {
            client: client.build()?,
            scope: origin.join(&format!("v2/scopes/{scope}/"))?,
            read_token,
            write_token,
            service_key,
            policy_revision,
            authorize: None,
        })
    }

    pub fn with_identity_proof(
        mut self,
        authorize: impl Fn(&mut Request) -> Result<(), BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.authorize = Some(Arc::new(authorize));
        self
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, Vec<u8>, &str)>,
    ) -> Result<Response, BoxError> {
        let token = if method == Method::PUT {
            &self.write_token
        } else {
            &self.read_token
        };
        let mut builder = self
            .client
            .request(method, self.scope.join(path)?)
            .bearer_auth(token);
        if let Some((content_type, bytes, challenge)) = body {
            builder = builder
                .header("Content-Type", content_type)
                .header("X-Rusty-Request-Id", challenge)
                .body(bytes);
        }
        let mut request = builder.build()?;
        if let Some(authorize) = &self.authorize {
            authorize(&mut request)?;
        }
        Ok(self.client.execute(request).await?)
    }

    pub async fn put_chunk(
        &self,
        id: &str,
        ciphertext: &[u8],
    ) -> Result<SignedEnvelope<Value>, BoxError> {
        validate_id(id)?;
        if !(17..=MAX_CHUNK_BYTES).contains(&ciphertext.len()) {
            return Err("Invalid Rusty chunk size".into());
        }
        let request_id = BASE64.encode(rand::random::<[u8; 24]>());
        let response = self
            .request(
                Method::PUT,
                &format!("blob-chunks/{id}"),
                Some(("application/octet-stream", ciphertext.to_vec(), &request_id)),
            )
            .await?;
        let receipt: SignedEnvelope<Value> =
            serde_json::from_slice(&body(response, 16_384).await?)?;
        let service = public_key_id(&self.service_key)?;
        let expected = json!({"kind":"blind-blob-chunk-storage-receipt", "version":1, "serviceId":service,
            "scopeId":self.scope_id(), "objectId":id, "ciphertextDigest":digest(ciphertext),
            "policyRevision": self.policy_revision, "requestId":request_id});
        self.verify_receipt(&receipt, expected, &service)?;
        Ok(receipt)
    }

    pub async fn get_chunk(&self, id: &str) -> Result<Option<Vec<u8>>, BoxError> {
        validate_id(id)?;
        let response = self
            .request(Method::GET, &format!("blob-chunks/{id}"), None)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let bytes = body(response, MAX_CHUNK_BYTES).await?;
        if bytes.len() < 17 {
            return Err("Invalid Rusty chunk size".into());
        }
        Ok(Some(bytes))
    }

    pub async fn put_object(
        &self,
        object: &BlindObject,
        observed_sequence: u64,
    ) -> Result<(), BoxError> {
        let canonical = canonicalize_json(&serde_json::to_value(object)?)?;
        let id = digest(canonical.as_bytes());
        let request_id = id.clone();
        let response = self
            .request(
                Method::PUT,
                &format!("objects/{id}?observedSequence={observed_sequence}"),
                Some(("application/json", canonical.into_bytes(), &request_id)),
            )
            .await?;
        if response.status() == StatusCode::CONFLICT {
            let detail: Value = serde_json::from_slice(&bounded_body(response, 16_384).await?)?;
            if detail.get("code").and_then(Value::as_str) == Some("checkpoint_generation_required")
            {
                return Err(RustyCheckpointRequired.into());
            }
            return Err("Rusty returned an object upload conflict".into());
        }
        let receipt: SignedEnvelope<Value> =
            serde_json::from_slice(&body(response, 16_384).await?)?;
        let service = public_key_id(&self.service_key)?;
        let sequence = receipt.payload["sequence"]
            .as_u64()
            .filter(|sequence| *sequence > 0)
            .ok_or("Invalid Rusty receipt sequence")?;
        let expected = json!({"kind":"blind-storage-receipt", "version":2, "serviceId":service,
            "scopeId":self.scope_id(), "objectId":id, "keyEpoch":object.key_epoch, "sequence":sequence,
            "policyRevision":self.policy_revision, "requestId":request_id});
        self.verify_receipt(&receipt, expected, &service)
    }

    pub async fn get_object(&self, id: &str) -> Result<BlindObject, BoxError> {
        validate_id(id)?;
        let response = self
            .request(Method::GET, &format!("objects/{id}"), None)
            .await?;
        let object: BlindObject = serde_json::from_slice(&body(response, 32 * 1024 * 1024).await?)?;
        if object.scope_id != self.scope_id()
            || digest(canonicalize_json(&serde_json::to_value(&object)?)?.as_bytes()) != id
        {
            return Err("Rusty workspace object integrity failure".into());
        }
        Ok(object)
    }

    pub async fn inventory(&self, after: u64) -> Result<Vec<InventoryEntry>, BoxError> {
        #[derive(Deserialize)]
        struct Inventory {
            objects: Vec<InventoryEntry>,
            cursor: u64,
        }
        let response = self
            .request(Method::GET, &format!("objects?after={after}"), None)
            .await?;
        let inventory: Inventory = serde_json::from_slice(&body(response, 65_536).await?)?;
        if inventory.cursor
            != inventory
                .objects
                .last()
                .map_or(after, |entry| entry.sequence)
        {
            return Err("Invalid Rusty inventory cursor".into());
        }
        Ok(inventory.objects)
    }

    fn scope_id(&self) -> &str {
        self.scope
            .path()
            .split('/')
            .nth(3)
            .expect("constructed Rusty scope URL")
    }

    fn verify_receipt(
        &self,
        receipt: &SignedEnvelope<Value>,
        expected: Value,
        service: &str,
    ) -> Result<(), BoxError> {
        if receipt.signer_key_id != service
            || receipt.payload != expected
            || !verify_signed_envelope(receipt, &self.service_key, DOMAIN)?
        {
            return Err("Rusty receipt does not cover this upload".into());
        }
        Ok(())
    }
}

async fn body(response: Response, limit: usize) -> Result<Vec<u8>, BoxError> {
    if !response.status().is_success() {
        return Err(io::Error::other(format!("Rusty returned HTTP {}", response.status())).into());
    }
    bounded_body(response, limit).await
}

async fn bounded_body(mut response: Response, limit: usize) -> Result<Vec<u8>, BoxError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err("Rusty response exceeds limit".into());
    }
    let mut bytes = vec![];
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit - bytes.len() {
            return Err("Rusty response exceeds limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    BASE64.encode(Sha256::digest(bytes))
}

fn validate_id(id: &str) -> Result<(), BoxError> {
    if id.len() != 43 || !BASE64.decode(id).is_ok_and(|bytes| bytes.len() == 32) {
        return Err("Invalid Rusty object ID".into());
    }
    Ok(())
}
