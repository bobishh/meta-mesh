import { blake3 } from "@noble/hashes/blake3.js"
import { bytesToHex } from "@noble/hashes/utils.js"
import { BLOB_CHUNK_BYTES, chunkPlaintextLen, computeBlobChunkPlan, validateBlobDescriptor, type BlobDescriptor } from "./descriptor"
import type { BlobStorage } from "./reader"
import { chunkBlobSource, createBlobStreamVerifier, type BlobByteSource } from "./stream"
import type { BlobStreamWriteOptions } from "./streamStore"

const DIGEST_BYTES = 32
const FILE_PREFIX = "mesh-blob-"
type CacheFile = { lastUsed: number; bytes: number }

export type OpfsBlobRoot = Pick<FileSystemDirectoryHandle, "getFileHandle" | "removeEntry"> & {
  keys(): AsyncIterable<string>
}

/** Local files remain available across reloads and are independent of remote cache eviction. */
export class OpfsBlobStore implements BlobStorage {
  constructor(private readonly root: Pick<OpfsBlobRoot, "getFileHandle">) {}

  static async open(): Promise<OpfsBlobStore> {
    const origin = await navigator.storage.getDirectory()
    return new OpfsBlobStore(await origin.getDirectoryHandle("mesh-blobs", { create: true }))
  }

  async putStream(input: BlobDescriptor, source: BlobByteSource, options?: BlobStreamWriteOptions): Promise<void> {
    const descriptor = { ...validateBlobDescriptor(input) }
    await writeBlobFile(this.root, fileName(descriptor), descriptor, source, options?.ensureCurrent)
  }

  async readRange(input: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource | undefined> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const file = await readBlobFile(this.root, fileName(descriptor))
    if (!file?.size) return undefined
    return readBlobFileRange(file, descriptor, offset, plan)
  }
}

/** Give each cache its own OPFS directory. Writes become visible only after close. */
export class OpfsBlobCache implements BlobStorage {
  private queue = Promise.resolve()
  private entries?: Map<string, CacheFile>
  private clock = 0

  constructor(private readonly root: OpfsBlobRoot, private readonly maxBytes: number) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError("Invalid OPFS cache capacity")
  }

  static async open(maxBytes: number): Promise<OpfsBlobCache> {
    const origin = await navigator.storage.getDirectory()
    const root = await origin.getDirectoryHandle("mesh-blob-cache", { create: true })
    return new OpfsBlobCache(root as FileSystemDirectoryHandle & OpfsBlobRoot, maxBytes)
  }

  static fits(size: number, capacity: number): boolean {
    return storedSize(size) <= capacity
  }

  private exclusive<T>(run: () => Promise<T>): Promise<T> {
    const result = this.queue.then(run)
    this.queue = result.then(() => undefined, () => undefined)
    return result
  }

  private async files(): Promise<Map<string, CacheFile>> {
    if (this.entries) return this.entries
    const entries = new Map<string, CacheFile>()
    const ordered = []
    for await (const name of this.root.keys()) {
      if (!/^mesh-blob-[0-9a-f]{64}$/.test(name)) continue
      const file = await readBlobFile(this.root, name)
      if (!file?.size) continue
      ordered.push({ name, time: file.lastModified, bytes: file.size })
    }
    for (const { name, bytes } of ordered.sort((a, b) => a.time - b.time)) {
      entries.set(name, { lastUsed: ++this.clock, bytes })
    }
    await this.evict(entries, this.maxBytes)
    this.entries = entries
    return entries
  }

  private async evict(entries: Map<string, CacheFile>, capacity: number, keep?: string): Promise<void> {
    let used = Array.from(entries.values()).reduce((size, entry) => size + entry.bytes, 0)
    const oldest = [...entries].sort((a, b) => a[1].lastUsed - b[1].lastUsed)
    for (const [name, entry] of oldest) {
      if (used <= capacity) break
      if (name === keep) continue
      await this.root.removeEntry(name).catch(error => { if (!isMissingFile(error)) throw error })
      entries.delete(name)
      used -= entry.bytes
    }
  }

  async putStream(input: BlobDescriptor, source: BlobByteSource, options?: BlobStreamWriteOptions): Promise<void> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const name = fileName(descriptor)
    const bytes = storedSize(descriptor.size)
    if (bytes > this.maxBytes) throw new Error("Blob exceeds OPFS cache capacity")
    await this.exclusive(async () => {
      const entries = await this.files()
      const previous = entries.get(name)
      await writeBlobFile(this.root, name, descriptor, source, options?.ensureCurrent,
        () => this.evict(entries, this.maxBytes - bytes + (previous?.bytes ?? 0), name))
      entries.set(name, { lastUsed: ++this.clock, bytes })
    })
  }

  async readRange(input: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource | undefined> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const name = fileName(descriptor)
    const opened = await this.exclusive(async () => {
      const entries = await this.files()
      const entry = entries.get(name)
      const file = await readBlobFile(this.root, name)
      if (!file?.size) {
        entries.delete(name)
        return undefined
      }
      if (!entry) {
        const added = { lastUsed: ++this.clock, bytes: file.size }
        entries.set(name, added)
        return { file, entry: added }
      }
      entry.lastUsed = ++this.clock
      return { file, entry }
    })
    if (!opened) return undefined
    const { file, entry } = opened
    const invalidate = () => this.exclusive(async () => {
      const entries = await this.files()
      if (entries.get(name) !== entry) return
      await this.root.removeEntry(name).catch(error => { if (!isMissingFile(error)) throw error })
      entries.delete(name)
    })
    return (async function* () {
      try {
        yield* readBlobFileRange(file, descriptor, offset, plan)
      } catch (error) {
        await invalidate()
        throw error
      }
    })()
  }
}

function fileName(descriptor: BlobDescriptor): string {
  return FILE_PREFIX + descriptor.blobId.slice(7)
}

function isMissingFile(error: unknown): boolean {
  return error instanceof DOMException && error.name === "NotFoundError"
}

async function readBlobFile(root: Pick<OpfsBlobRoot, "getFileHandle">, name: string): Promise<File | undefined> {
  try {
    return await (await root.getFileHandle(name)).getFile()
  } catch (error) {
    if (!isMissingFile(error)) throw error
  }
}

async function writeBlobFile(root: Pick<OpfsBlobRoot, "getFileHandle">, name: string, descriptor: BlobDescriptor,
  source: BlobByteSource, ensureCurrent?: () => void, reserve?: () => Promise<void>): Promise<void> {
  ensureCurrent?.()
  const verifier = createBlobStreamVerifier(descriptor)
  const file = await root.getFileHandle(name, { create: true })
  const writer = await file.createWritable()
  try {
    for await (const part of chunkBlobSource(source)) {
      ensureCurrent?.()
      verifier.update(part)
      await writer.write(Uint8Array.from(part))
      await writer.write(Uint8Array.from(blake3(part)))
    }
    verifier.finish()
    await reserve?.()
    ensureCurrent?.()
    await writer.close()
  } catch (error) {
    await writer.abort().catch(() => undefined)
    throw error
  }
}

async function* readBlobFileRange(file: File, descriptor: BlobDescriptor, offset: number,
  plan: ReturnType<typeof computeBlobChunkPlan>): AsyncGenerator<Uint8Array> {
  if (file.size !== storedSize(descriptor.size)) throw new Error("Invalid OPFS blob size")
  for (let index = plan.firstChunk; index < plan.endChunk; index++) {
    const start = index * BLOB_CHUNK_BYTES
    const diskOffset = index * (BLOB_CHUNK_BYTES + DIGEST_BYTES)
    const size = chunkPlaintextLen(descriptor.size, index)
    const record = new Uint8Array(await file.slice(diskOffset, diskOffset + size + DIGEST_BYTES).arrayBuffer())
    const bytes = record.subarray(0, size)
    if (bytesToHex(blake3(bytes)) !== bytesToHex(record.subarray(size))) throw new Error("OPFS blob chunk digest mismatch")
    yield bytes.subarray(Math.max(0, offset - start), Math.min(size, plan.end - start))
  }
}

function storedSize(size: number): number {
  return size + DIGEST_BYTES * Math.ceil(size / BLOB_CHUNK_BYTES)
}
