import { blake3 } from "@noble/hashes/blake3.js"
import { bytesToHex } from "@noble/hashes/utils.js"
import { BLOB_CHUNK_BYTES, chunkPlaintextLen, computeBlobChunkPlan, validateBlobDescriptor, type BlobDescriptor } from "./descriptor"
import type { BlobStorage } from "./reader"
import { chunkBlobSource, createBlobStreamVerifier, type BlobByteSource } from "./stream"

const DIGEST_BYTES = 32
const FILE_PREFIX = "mesh-blob-"
type CacheFile = { lastUsed: number; bytes: number }

export type OpfsBlobRoot = Pick<FileSystemDirectoryHandle, "getFileHandle" | "removeEntry"> & {
  keys(): AsyncIterable<string>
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
      const file = await (await this.root.getFileHandle(name)).getFile()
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
      await this.root.removeEntry(name)
      entries.delete(name)
      used -= entry.bytes
    }
  }

  async putStream(input: BlobDescriptor, source: BlobByteSource): Promise<void> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const name = FILE_PREFIX + descriptor.blobId.slice(7)
    const bytes = storedSize(descriptor.size)
    if (bytes > this.maxBytes) throw new Error("Blob exceeds OPFS cache capacity")
    await this.exclusive(async () => {
      const entries = await this.files()
      const previous = entries.get(name)
      const verifier = createBlobStreamVerifier(descriptor)
      const handle = await this.root.getFileHandle(name, { create: true })
      let writer: FileSystemWritableFileStream | undefined
      try {
        writer = await handle.createWritable()
        for await (const part of chunkBlobSource(source)) {
          verifier.update(part)
          await writer.write(Uint8Array.from(part))
          await writer.write(Uint8Array.from(blake3(part)))
        }
        verifier.finish()
        await this.evict(entries, this.maxBytes - bytes + (previous?.bytes ?? 0), name)
        await writer.close()
        entries.set(name, { lastUsed: ++this.clock, bytes })
      } catch (error) {
        await writer?.abort().catch(() => undefined)
        if (!previous) await this.root.removeEntry(name).catch(() => undefined)
        throw error
      }
    })
  }

  async readRange(input: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource | undefined> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const name = FILE_PREFIX + descriptor.blobId.slice(7)
    const opened = await this.exclusive(async () => {
      const entries = await this.files()
      const entry = entries.get(name)
      if (!entry) return undefined
      const file = await (await this.root.getFileHandle(name)).getFile()
      entry.lastUsed = ++this.clock
      return { file, entry }
    })
    if (!opened) return undefined
    const { file, entry } = opened
    const invalidate = () => this.exclusive(async () => {
      const entries = await this.files()
      if (entries.get(name) !== entry) return
      await this.root.removeEntry(name)
      entries.delete(name)
    })
    return (async function* () {
      if (file.size !== storedSize(descriptor.size)) {
        await invalidate()
        throw new Error("Invalid OPFS blob size")
      }
      for (let index = plan.firstChunk; index < plan.endChunk; index++) {
        const start = index * BLOB_CHUNK_BYTES
        const diskOffset = index * (BLOB_CHUNK_BYTES + DIGEST_BYTES)
        const size = chunkPlaintextLen(descriptor.size, index)
        const record = new Uint8Array(await file.slice(diskOffset, diskOffset + size + DIGEST_BYTES).arrayBuffer())
        const bytes = record.subarray(0, size)
        if (bytesToHex(blake3(bytes)) !== bytesToHex(record.subarray(size))) {
          await invalidate()
          throw new Error("OPFS blob chunk digest mismatch")
        }
        yield bytes.subarray(Math.max(0, offset - start), Math.min(size, plan.end - start))
      }
    })()
  }
}

function storedSize(size: number): number {
  return size + DIGEST_BYTES * Math.ceil(size / BLOB_CHUNK_BYTES)
}
