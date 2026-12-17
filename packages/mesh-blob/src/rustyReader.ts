import { BLOB_CHUNK_BYTES, computeBlobChunkPlan, validateBlobDescriptor, type BlobDescriptor } from "./descriptor"
import type { BlobReader, BlobStorage } from "./reader"
import { decryptBlobChunk, deriveRustyBlobChunk, encryptBlobChunk } from "./rustyChunk"
import { chunkBlobSource, type BlobByteSource } from "./stream"

/** The object backend resolves the deterministic ID inside the caller's Rusty scope and key epoch. */
export class RustyBlobUnavailableError extends Error {
  readonly status = 404

  constructor() {
    super("Rusty blob chunk unavailable")
    this.name = "RustyBlobUnavailableError"
  }
}

export class RustyBlobReader implements BlobReader {
  private readonly scopeKeys: readonly Uint8Array[]

  constructor(
    scopeKey: Uint8Array | readonly Uint8Array[],
    private readonly getObject: (id: string) => Promise<Uint8Array | undefined>,
    // Optional Bao check against the root even when other members know the scope key.
    private readonly verifyChunk?: (descriptor: BlobDescriptor, index: number, bytes: Uint8Array) => void | Promise<void>,
  ) {
    this.scopeKeys = (scopeKey instanceof Uint8Array ? [scopeKey] : scopeKey).map(key => key.slice())
  }

  async readRange(input: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const { scopeKeys, getObject, verifyChunk } = this
    return (async function* () {
      let candidates = scopeKeys
      for (let index = plan.firstChunk; index < plan.endChunk; index++) {
        let bytes: Uint8Array | undefined
        for (const key of candidates) {
          const chunk = deriveRustyBlobChunk(key, descriptor, index)
          const ciphertext = await getObject(chunk.objectId)
          if (!ciphertext) continue
          bytes = await decryptBlobChunk(chunk, ciphertext)
          if (candidates[0] !== key) candidates = [key, ...candidates.filter(candidate => candidate !== key)]
          break
        }
        if (!bytes) throw new RustyBlobUnavailableError()
        await verifyChunk?.(descriptor, index, bytes)
        const start = index * BLOB_CHUNK_BYTES
        yield bytes.subarray(Math.max(0, offset - start), Math.min(bytes.length, plan.end - start))
      }
    })()
  }
}

export type RustyBlobObjects = {
  getObject(id: string): Promise<Uint8Array | undefined>
  putObject(id: string, ciphertext: Uint8Array): Promise<void>
}

/** The backend must support caller-derived IDs in its scope and key epoch. */
export class RustyBlobStore implements BlobStorage {
  private readonly scopeKey: Uint8Array
  private readonly reader: RustyBlobReader

  constructor(scopeKey: Uint8Array, private readonly objects: RustyBlobObjects, private readonly staging: BlobStorage,
    verifyChunk?: ConstructorParameters<typeof RustyBlobReader>[2]) {
    this.scopeKey = scopeKey.slice()
    this.reader = new RustyBlobReader(scopeKey, id => objects.getObject(id), verifyChunk)
  }

  readRange(descriptor: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource> {
    return this.reader.readRange(descriptor, offset, length)
  }

  async putStream(input: BlobDescriptor, source: BlobByteSource): Promise<void> {
    const descriptor = { ...validateBlobDescriptor(input) }
    // Establish the ID before using any deterministic GCM nonce. Staging
    // verifies the entire source and serves integrity-checked bytes by range.
    await this.staging.putStream(descriptor, source)
    const verified = await this.staging.readRange(descriptor, 0, descriptor.size)
    if (!verified) throw new Error("Verified blob is unavailable for Rusty upload")
    let index = 0
    for await (const plaintext of chunkBlobSource(verified)) {
      const chunk = deriveRustyBlobChunk(this.scopeKey, descriptor, index++)
      await this.objects.putObject(chunk.objectId, await encryptBlobChunk(chunk, plaintext))
    }
    if (index !== Math.ceil(descriptor.size / BLOB_CHUNK_BYTES)) throw new Error("Truncated blob upload source")
  }
}
