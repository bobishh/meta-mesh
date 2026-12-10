import { hkdf } from "@noble/hashes/hkdf.js"
import { sha256 } from "@noble/hashes/sha2.js"
import { concatBytes } from "@noble/hashes/utils.js"
import { toBase64Url } from "../../mesh-identity/src/index"
import { chunkPlaintextLen, isValidBlobId, validateBlobDescriptor, type BlobDescriptor } from "./descriptor"

const encoder = new TextEncoder()

function u64(value: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(8)
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value))
  return bytes
}

// HKDF-SHA256 with an omitted salt and 32-byte output. IDs use unpadded base64url.
function derive(scopeKey: Uint8Array, label: string, blobId: string, suffix = new Uint8Array()) {
  if (scopeKey.length !== 32) throw new Error("Invalid blob scope key")
  return hkdf(sha256, scopeKey, undefined, concatBytes(encoder.encode(label + blobId), suffix), 32)
}

export function deriveRustyBlobChunk(scopeKey: Uint8Array, descriptor: BlobDescriptor, index: number) {
  const { blobId, size } = validateBlobDescriptor(descriptor)
  const plaintextLen = chunkPlaintextLen(size, index)
  const position = u64(index)
  return {
    objectId: toBase64Url(derive(scopeKey, "mesh-blob-id/v1", blobId, position)),
    chunkKey: derive(scopeKey, "mesh-blob-key/v1", blobId),
    nonce: concatBytes(new Uint8Array(4), position),
    aad: concatBytes(encoder.encode(blobId), position, u64(plaintextLen), u64(size)),
    plaintextLen,
  }
}

export function deriveBaoObjectId(scopeKey: Uint8Array, blobId: string): string {
  if (!isValidBlobId(blobId)) throw new Error("Invalid blob ID")
  return toBase64Url(derive(scopeKey, "mesh-blob-bao/v1", blobId))
}

type RustyBlobChunk = ReturnType<typeof deriveRustyBlobChunk>

async function crypt(operation: "encrypt" | "decrypt", chunk: RustyBlobChunk, bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const algorithm = { name: "AES-GCM", iv: Uint8Array.from(chunk.nonce), additionalData: Uint8Array.from(chunk.aad) }
  const input = Uint8Array.from(bytes)
  const key = await crypto.subtle.importKey("raw", Uint8Array.from(chunk.chunkKey), "AES-GCM", false, [operation])
  return new Uint8Array(await crypto.subtle[operation](algorithm, key, input))
}

/** Encrypt only bytes from a blob already verified against its ID. */
export function encryptBlobChunk(chunk: RustyBlobChunk, plaintext: Uint8Array) {
  if (plaintext.length !== chunk.plaintextLen) throw new Error("Invalid blob chunk length")
  return crypt("encrypt", chunk, plaintext)
}

export function decryptBlobChunk(chunk: RustyBlobChunk, ciphertext: Uint8Array) {
  if (ciphertext.length !== chunk.plaintextLen + 16) throw new Error("Invalid blob ciphertext length")
  return crypt("decrypt", chunk, ciphertext)
}
