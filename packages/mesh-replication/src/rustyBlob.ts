import { canonicalRustyJson, decodeBlindBytes, fetchRusty, readRustyJson, rustyHash, rustyObjectId,
  rustyOrigin, rustyProducerHeaders, type BlindObject, type RustyFetch, type RustyReplicaAccess } from "./rustyReplica"

const MAX_BLOB_CIPHERTEXT_BYTES = 1_048_592
const MAX_BLOB_RESPONSE_BYTES = 2 * 1024 * 1024
const encoder = new TextEncoder()

export type RustyBlobReceipt = {
  payload: { kind: "blind-blob-storage-receipt"; version: 1; serviceId: string; scopeId: string; keyEpoch: number;
    objectId: string; policyRevision: number; requestId: string }
  signerKeyId: string
  signature: string
}

const exactRecord = (value: unknown, keys: readonly string[]): value is Record<string, unknown> => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false
  const ownKeys = Object.keys(value)
  return ownKeys.length === keys.length && keys.every(key => Object.hasOwn(value, key))
}

function validateAccess(access: RustyReplicaAccess): RustyReplicaAccess {
  const value = structuredClone(access)
  if (!value || !/^[-A-Za-z0-9_]{1,128}$/.test(value.scopeId) || !Number.isSafeInteger(value.policyRevision) || value.policyRevision < 0 ||
    typeof value.servicePublicKey !== "string" || typeof value.readToken !== "string" || typeof value.writeToken !== "string") {
    throw new Error("Invalid Rusty blob access")
  }
  value.origin = rustyOrigin(value.origin)
  return value
}

function validateObject(value: unknown, scopeId: string): BlindObject {
  if (!exactRecord(value, ["version", "scopeId", "keyEpoch", "nonce", "ciphertext"]) || value.version !== 1 || value.scopeId !== scopeId ||
    !Number.isSafeInteger(value.keyEpoch) || (value.keyEpoch as number) < 1 || typeof value.nonce !== "string" || typeof value.ciphertext !== "string") {
    throw new Error("Invalid encrypted blob object")
  }
  const nonce = decodeBlindBytes(value.nonce)
  const ciphertext = decodeBlindBytes(value.ciphertext)
  if (nonce.length !== 12 || ciphertext.length < 16 || ciphertext.length > MAX_BLOB_CIPHERTEXT_BYTES) {
    throw new Error("Invalid encrypted blob object")
  }
  return value as BlindObject
}

function validateRequestId(requestId: string): void {
  if (typeof requestId !== "string" || !/^[A-Za-z0-9_-]{20,64}$/.test(requestId)) throw new Error("Invalid Rusty blob request ID")
}

function parseReceipt(value: unknown): RustyBlobReceipt {
  if (!exactRecord(value, ["payload", "signerKeyId", "signature"]) || typeof value.signerKeyId !== "string" || typeof value.signature !== "string" ||
    !exactRecord(value.payload, ["kind", "version", "serviceId", "scopeId", "keyEpoch", "objectId", "policyRevision", "requestId"])) {
    throw new Error("Invalid Rusty blob receipt")
  }
  const payload = value.payload
  if (payload.kind !== "blind-blob-storage-receipt" || payload.version !== 1 || typeof payload.serviceId !== "string" ||
    typeof payload.scopeId !== "string" || !Number.isSafeInteger(payload.keyEpoch) || typeof payload.objectId !== "string" ||
    !Number.isSafeInteger(payload.policyRevision) || typeof payload.requestId !== "string") throw new Error("Invalid Rusty blob receipt")
  return value as unknown as RustyBlobReceipt
}

/** Verify a durable acknowledgement for exactly this immutable ciphertext and request. */
export async function verifyRustyBlobReceipt(input: RustyBlobReceipt, accessInput: RustyReplicaAccess, objectInput: BlindObject,
  requestIdInput: string): Promise<void> {
  const receipt = structuredClone(input)
  const access = validateAccess(accessInput)
  const object = validateObject(structuredClone(objectInput), access.scopeId)
  const requestId = requestIdInput
  validateRequestId(requestId)
  const validReceipt = parseReceipt(receipt)
  const payload = validReceipt.payload
  const serviceId = await rustyHash(decodeBlindBytes(access.servicePublicKey))
  const objectId = await rustyObjectId(object)
  if (payload.serviceId !== serviceId || validReceipt.signerKeyId !== serviceId || payload.scopeId !== access.scopeId ||
    payload.keyEpoch !== object.keyEpoch || payload.objectId !== objectId || payload.requestId !== requestId ||
    !Number.isSafeInteger(payload.policyRevision) || payload.policyRevision !== access.policyRevision ||
    !/^[A-Za-z0-9_-]{43}$/.test(payload.objectId) || !/^[A-Za-z0-9_-]{43}$/.test(payload.serviceId)) {
    throw new Error("Rusty blob receipt does not cover this encrypted blob")
  }
  const publicKey = await crypto.subtle.importKey("raw", decodeBlindBytes(access.servicePublicKey), "Ed25519", false, ["verify"])
  const message = encoder.encode(`RUSTY/2/${payload.kind}\0${canonicalRustyJson(payload)}`)
  if (!await crypto.subtle.verify("Ed25519", publicKey, decodeBlindBytes(validReceipt.signature), message)) {
    throw new Error("Rusty blob receipt signature invalid")
  }
}

/** Upload an opaque blob object and return only after verifying the service's signed durability receipt. */
export async function uploadRustyBlob(accessInput: RustyReplicaAccess, objectInput: BlindObject, requestIdInput: string,
  fetcher: RustyFetch = fetch): Promise<RustyBlobReceipt> {
  const access = validateAccess(accessInput)
  const object = validateObject(structuredClone(objectInput), access.scopeId)
  const requestId = requestIdInput
  validateRequestId(requestId)
  const objectId = await rustyObjectId(object)
  const receipt = await readRustyJson(await fetchRusty(`${access.origin}/v2/scopes/${access.scopeId}/blobs/${objectId}?writerVersion=2`, {
    method: "PUT", signal: AbortSignal.timeout(30000), headers: { ...rustyProducerHeaders(access), Authorization: `Bearer ${access.writeToken}`,
      "Content-Type": "application/json", "X-Rusty-Request-Id": requestId }, body: JSON.stringify(object),
  }, fetcher), 16384)
  const parsed = parseReceipt(receipt)
  await verifyRustyBlobReceipt(parsed, access, object, requestId)
  return parsed
}

/** Download an opaque ciphertext object; reject namespace, schema, encoding and digest mismatches. */
export async function downloadRustyBlob(accessInput: RustyReplicaAccess, idInput: string, fetcher: RustyFetch = fetch): Promise<BlindObject> {
  const access = validateAccess(accessInput)
  const id = idInput
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(id)) throw new Error("Invalid encrypted blob ID")
  const value = await readRustyJson(await fetchRusty(`${access.origin}/v2/scopes/${access.scopeId}/blobs/${id}`, {
    signal: AbortSignal.timeout(30000), headers: { ...rustyProducerHeaders(access), Authorization: `Bearer ${access.readToken}` },
  }, fetcher), MAX_BLOB_RESPONSE_BYTES)
  const object = validateObject(value, access.scopeId)
  if (await rustyObjectId(object) !== id) throw new Error("Rusty blob integrity failure")
  return object
}
