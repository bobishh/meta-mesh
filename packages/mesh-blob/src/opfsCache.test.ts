import { expect, it } from "vitest"
import { BLOB_CHUNK_BYTES, OpfsBlobCache, OpfsBlobStore, createBlobDescriptor } from "./index"
import type { OpfsBlobRoot } from "./opfsCache"

function fixture() {
  const files = new Map<string, File>()
  const root = {
    async *keys() { yield* files.keys() },
    async removeEntry(name: string) { files.delete(name) },
    async getFileHandle(name: string, options?: { create?: boolean }) {
      if (!files.has(name)) {
        if (!options?.create) throw new DOMException("Missing file", "NotFoundError")
        files.set(name, new File([], name))
      }
      return {
        async getFile() { return files.get(name)! },
        async createWritable() {
          const parts: Uint8Array<ArrayBuffer>[] = []
          return {
            async write(bytes: Uint8Array<ArrayBuffer>) { parts.push(bytes.slice()) },
            async close() { files.set(name, new File(parts, name)) },
            async abort() { parts.length = 0 },
          }
        },
      }
    },
  } as unknown as OpfsBlobRoot
  return { files, root }
}

it("keeps locally authored files across reopen and leaves interrupted writes unpublished", async () => {
  const { root } = fixture()
  const store = new OpfsBlobStore(root)
  const bytes = new Uint8Array(BLOB_CHUNK_BYTES + 3).fill(5)
  const descriptor = await createBlobDescriptor(bytes, "local", "application/octet-stream")
  const source = async function* () { yield bytes }
  const cancelled = () => {
    let remaining = 2
    return { ensureCurrent() { if (remaining-- === 0) throw new Error("Workspace closed") } }
  }
  await expect(store.putStream(descriptor, source(), cancelled())).rejects.toThrow("Workspace closed")
  expect(await new OpfsBlobStore(root).readRange(descriptor, 0, 0)).toBeUndefined()

  await store.putStream(descriptor, source())
  await expect(store.putStream(descriptor, source(), cancelled())).rejects.toThrow("Workspace closed")
  const reopened = new OpfsBlobStore(root)
  const suffix = await reopened.readRange(descriptor, BLOB_CHUNK_BYTES - 1, 4)
  const received = []
  for await (const part of suffix!) received.push(...part)
  expect(received).toEqual([5, 5, 5, 5])
})

it("evicts the least recently used entry and checks range integrity before yielding", async () => {
  const { files, root } = fixture()
  const capacity = (BLOB_CHUNK_BYTES + 3 + 64) * 2
  const cache = new OpfsBlobCache(root, capacity)
  const descriptors = []
  for (const byte of [1, 2, 3]) {
    const bytes = new Uint8Array(BLOB_CHUNK_BYTES + 3).fill(byte)
    const descriptor = await createBlobDescriptor(bytes, "cache", "application/octet-stream")
    descriptors.push(descriptor)
    await cache.putStream(descriptor, (async function* () { yield bytes })())
    if (byte === 2) {
      const first = await cache.readRange(descriptors[0], BLOB_CHUNK_BYTES - 2, 4)
      const parts = []
      for await (const part of first!) parts.push(...part)
      expect(parts).toEqual([1, 1, 1, 1])
    }
  }
  expect(files.size).toBe(2)
  expect(await cache.readRange(descriptors[1], 0, 1)).toBeUndefined()
  expect(await new OpfsBlobCache(root, capacity).readRange(descriptors[2], 0, 1)).toBeDefined()

  const name = "mesh-blob-" + descriptors[0].blobId.slice(7)
  const file = files.get(name)!
  const changed = new Uint8Array(await file.arrayBuffer())
  changed[0] ^= 1
  files.set(name, new File([changed], name))
  const corrupt = await cache.readRange(descriptors[0], 0, 1)
  await expect(corrupt![Symbol.asyncIterator]().next()).rejects.toThrow("digest mismatch")
  expect(files.has(name)).toBe(false)
})
