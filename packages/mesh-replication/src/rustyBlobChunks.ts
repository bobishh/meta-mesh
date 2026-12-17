import { canonicalRustyJson, decodeBlindBytes, encodeBlindBytes, fetchRusty, readRustyBytes, readRustyJson,
  rustyHash, rustyOrigin, rustyProducerHeaders, type RustyFetch, type RustyReplicaAccess } from "./rustyReplica"

const MAX_CIPHERTEXT_BYTES = 262_144 + 16
const encoder = new TextEncoder()

function chunkUrl(access: RustyReplicaAccess, id: string): string {
  if (!/^[-A-Za-z0-9_]{1,128}$/.test(access.scopeId) || !/^[-A-Za-z0-9_]{43}$/.test(id) ||
      decodeBlindBytes(id).length !== 32) throw new Error("Invalid Rusty blob chunk scope or ID")
  return `${rustyOrigin(access.origin)}/v2/scopes/${access.scopeId}/blob-chunks/${id}`
}

export async function putRustyBlobChunk(access: RustyReplicaAccess, id: string, input: Uint8Array,
  fetcher: RustyFetch = fetch): Promise<{ payload: unknown; signature: string; signerKeyId: string }> {
  const bytes = new Uint8Array(input)
  if (bytes.length < 17 || bytes.length > MAX_CIPHERTEXT_BYTES) throw new Error("Invalid Rusty blob chunk size")
  const requestId = encodeBlindBytes(crypto.getRandomValues(new Uint8Array(24)))
  const receipt = await readRustyJson(await fetchRusty(chunkUrl(access, id), {
    method: "PUT", signal: AbortSignal.timeout(30000), body: bytes,
    headers: { ...rustyProducerHeaders(access), Authorization: `Bearer ${access.writeToken}`,
      "Content-Type": "application/octet-stream", "X-Rusty-Request-Id": requestId },
  }, fetcher), 16384) as { payload: unknown; signature: string; signerKeyId: string }
  const keyBytes = decodeBlindBytes(access.servicePublicKey)
  const serviceId = await rustyHash(keyBytes)
  const kind = "blind-blob-chunk-storage-receipt"
  const expected = canonicalRustyJson({ kind, version: 1, serviceId, scopeId: access.scopeId, objectId: id,
    ciphertextDigest: await rustyHash(bytes), policyRevision: access.policyRevision, requestId })
  if (!receipt || receipt.signerKeyId !== serviceId || canonicalRustyJson(receipt.payload) !== expected ||
      typeof receipt.signature !== "string") throw new Error("Rusty blob chunk receipt does not cover this upload")
  const key = await crypto.subtle.importKey("raw", keyBytes, "Ed25519", false, ["verify"])
  if (!await crypto.subtle.verify("Ed25519", key, decodeBlindBytes(receipt.signature),
    encoder.encode(`RUSTY/2/${kind}\0${expected}`))) throw new Error("Invalid Rusty blob chunk receipt signature")
  return receipt
}

export async function getRustyBlobChunk(access: RustyReplicaAccess, id: string,
  fetcher: RustyFetch = fetch): Promise<Uint8Array | undefined> {
  const response = await fetchRusty(chunkUrl(access, id), {
    signal: AbortSignal.timeout(30000), cache: "no-store",
    headers: { ...rustyProducerHeaders(access), Authorization: `Bearer ${access.readToken}` },
  }, fetcher)
  if (response.status === 404) {
    await response.body?.cancel()
    return undefined
  }
  if (!response.ok) await readRustyJson(response, 16384)
  const bytes = await readRustyBytes(response, MAX_CIPHERTEXT_BYTES)
  if (bytes.length < 17) throw new Error("Invalid Rusty blob chunk size")
  return bytes
}
