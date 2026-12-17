import { blake3 } from "@noble/hashes/blake3.js"
import { bytesToHex } from "@noble/hashes/utils.js"
import type { MeshStore } from "../../mesh-browser-store/src/index"
import type { BlobByteSource } from "./stream"
import type { BlobStreamWriteOptions } from "./streamStore"
import type { BlobStorage } from "./reader"
import { BLOB_CHUNK_BYTES, normalizeName, normalizeMediaType, validateBlobDescriptor,
  createBlobDescriptorFromId, type BlobDescriptor } from "./descriptor"

export { BLOB_CHUNK_BYTES, isValidBlobId, validateBlobDescriptor, createBlobDescriptorFromId,
  computeBlobChunkPlan, type BlobDescriptor } from "./descriptor"
export type { BlobReader, BlobStorage } from "./reader"
export { OpfsBlobCache, OpfsBlobStore } from "./opfsCache"
export { RustyBlobReader, RustyBlobStore, RustyBlobUnavailableError, type RustyBlobObjects } from "./rustyReader"
export { deriveRustyBlobChunk, deriveBaoObjectId, encryptBlobChunk, decryptBlobChunk } from "./rustyChunk"
export * from "./rangeTransfer"

export const MAX_ATTACHMENTS = 4

type MaybePromise<T> = T | Promise<T>

export interface BlobEngineInterface {
  createBlob(data: Uint8Array, name: string, mediaType: string): MaybePromise<BlobDescriptor>
  putBlob(hash: string, data: Uint8Array): MaybePromise<void>
  getBlob(hash: string): MaybePromise<Uint8Array | undefined>
  hasBlob(hash: string): MaybePromise<boolean>
  verifyBlob(hash: string, data: Uint8Array): MaybePromise<boolean>
  fetchBlob?(ticket: string): MaybePromise<Uint8Array>
}

export async function blobIdFor(bytes: Uint8Array): Promise<string> {
  return `blake3:${blake3HashFor(bytes)}`
}

export function blake3HashFor(bytes: Uint8Array): string {
  return bytesToHex(blake3(bytes))
}

export async function createBlobDescriptor(bytes: Uint8Array, name: string, mediaType: string): Promise<BlobDescriptor> {
  return createBlobDescriptorFromId(await blobIdFor(bytes), bytes.byteLength, name, mediaType)
}

export async function createIrohBlobDescriptor(
  engine: BlobEngineInterface,
  bytes: Uint8Array,
  name: string,
  mediaType: string,
): Promise<BlobDescriptor> {
  if (!bytes.length) throw new Error("Blob is empty")
  return validateBlobDescriptor(await engine.createBlob(bytes, normalizeName(name), normalizeMediaType(mediaType)))
}

export async function verifyBlobBytes(descriptor: BlobDescriptor, bytes: Uint8Array, engine?: BlobEngineInterface): Promise<Uint8Array> {
  validateBlobDescriptor(descriptor)
  const hash = descriptor.blobId.slice(7)
  const valid = bytes.length === descriptor.size &&
    (engine ? await engine.verifyBlob(hash, bytes) : blake3HashFor(bytes) === hash)
  if (!valid) throw new Error("Blob content does not match descriptor")
  return bytes
}

export class MeshBlobStore implements BlobStorage {
  constructor(
    private readonly store: MeshStore,
    private readonly storeName = "blobs",
    private readonly engine?: BlobEngineInterface,
  ) {}

  async putStream(descriptor: BlobDescriptor, source: BlobByteSource, options?: BlobStreamWriteOptions): Promise<void> {
    const captured = { ...validateBlobDescriptor(descriptor) }
    const ensureCurrent = options?.ensureCurrent
    return (await import("./streamStore")).putBlobStream(this.store, this.storeName, captured, source, { ensureCurrent })
  }

  async getStream(descriptor: BlobDescriptor): Promise<BlobByteSource | undefined> {
    const captured = { ...validateBlobDescriptor(descriptor) }
    return (await import("./streamStore")).readBlobStream(this.store, this.storeName, captured)
  }

  async put(descriptor: BlobDescriptor, bytes: Uint8Array): Promise<void> {
    await verifyBlobBytes(descriptor, bytes, this.engine)
    if (this.engine) await this.engine.putBlob(descriptor.blobId.slice(7), bytes)
    await this.store.put(this.storeName, descriptor.blobId, bytes)
  }

  async putUnsafe(blobId: string, bytes: Uint8Array): Promise<void> {
    await this.store.put(this.storeName, blobId, bytes)
  }

  async get(blobId: string): Promise<Uint8Array | undefined> {
    const streamed = await (await import("./streamStore")).collectStoredBlob(this.store, this.storeName, blobId)
    if (streamed) return streamed
    if (this.engine) {
      const hash = blobId.slice(7)
      const fromEngine = await this.engine.getBlob(hash)
      if (fromEngine) return fromEngine
    }
    return this.store.get<Uint8Array>(this.storeName, blobId)
  }

  async getVerified(descriptor: BlobDescriptor): Promise<Uint8Array | undefined> {
    const bytes = await this.get(descriptor.blobId)
    return bytes ? verifyBlobBytes(descriptor, bytes, this.engine) : undefined
  }

  async readRange(descriptor: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource | undefined> {
    const captured = { ...validateBlobDescriptor(descriptor) }
    const source = await (await import("./streamStore")).readBlobRange(this.store, this.storeName, captured, offset, length)
    if (source || !this.engine) return source
    const bytes = await this.engine.getBlob(captured.blobId.slice(7))
    if (!bytes) return undefined
    await verifyBlobBytes(captured, bytes, this.engine)
    return (async function* () {
      const end = offset + length
      for (; offset < end; offset += BLOB_CHUNK_BYTES) yield bytes.slice(offset, Math.min(end, offset + BLOB_CHUNK_BYTES))
    })()
  }

  async has(descriptor: BlobDescriptor): Promise<boolean> {
    validateBlobDescriptor(descriptor)
    if (this.engine && await this.engine.hasBlob(descriptor.blobId.slice(7))) return true
    return Boolean(await this.getVerified(descriptor))
  }
}

export { rustyBlobChunkObjects } from "./rustyHttp"
