import { blake3 } from "@noble/hashes/blake3.js"
import { bytesToHex } from "@noble/hashes/utils.js"
import {
  BLOB_CHUNK_BYTES,
  createBlobDescriptorFromId,
  validateBlobDescriptor,
  type BlobDescriptor,
} from "./descriptor"

export type BlobByteSource = AsyncIterable<Uint8Array>

/** Warm lazy local storage while online so the first offline import needs no new module fetch. */
export async function preloadBlobStreamStorage(): Promise<void> {
  await import("./streamStore")
}

export function createBlobStreamVerifier(descriptor: BlobDescriptor): {
  update(bytes: Uint8Array): void
  finish(): void
} {
  const captured = { ...validateBlobDescriptor(descriptor) }
  const hash = blake3.create()
  let size = 0
  let finished = false

  return {
    update(bytes) {
      if (finished) throw new Error("Blob verifier is finished")
      if (!(bytes instanceof Uint8Array) || bytes.byteLength < 1 || bytes.byteLength > BLOB_CHUNK_BYTES) {
        throw new Error("Invalid blob chunk")
      }
      if (size + bytes.byteLength > captured.size) {
        throw new Error("Blob exceeds declared size")
      }
      hash.update(bytes)
      size += bytes.byteLength
    },
    finish() {
      if (finished) throw new Error("Blob verifier is finished")
      finished = true
      if (size !== captured.size) throw new Error("Blob size mismatch")
      if (`blake3:${bytesToHex(hash.digest())}` !== captured.blobId) throw new Error("Blob digest mismatch")
    },
  }
}

export async function* chunkBlobSource(source: BlobByteSource): AsyncGenerator<Uint8Array> {
  let buffer = new Uint8Array(BLOB_CHUNK_BYTES)
  let used = 0

  for await (const input of source) {
    if (!(input instanceof Uint8Array) || input.byteLength < 1) {
      throw new Error("Invalid source chunk")
    }

    let offset = 0
    while (offset < input.byteLength) {
      const count = Math.min(buffer.byteLength - used, input.byteLength - offset)
      buffer.set(input.subarray(offset, offset + count), used)
      used += count
      offset += count
      if (used === buffer.byteLength) {
        const full = buffer
        buffer = new Uint8Array(BLOB_CHUNK_BYTES)
        used = 0
        yield full
      }
    }
  }

  if (used > 0) {
    yield buffer.slice(0, used)
  }
}

export async function createBlobStreamDescriptor(
  source: BlobByteSource,
  size: number,
  name: string,
  mediaType: string,
): Promise<BlobDescriptor> {
  if (!Number.isSafeInteger(size) || size < 1) {
    throw new Error("Invalid blob size")
  }
  const hash = blake3.create()
  let total = 0
  for await (const chunk of chunkBlobSource(source)) {
    total += chunk.byteLength
    if (total > size) throw new Error("Blob source exceeds declared size")
    hash.update(chunk)
  }
  if (total !== size) throw new Error("Blob source size mismatch")
  const blobId = `blake3:${bytesToHex(hash.digest())}`
  return createBlobDescriptorFromId(blobId, size, name, mediaType)
}
