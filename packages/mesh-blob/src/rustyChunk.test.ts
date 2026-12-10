import { MemoryMeshStore } from "@meta-uber/mesh-browser-store"
import { MeshBlobStore, RustyBlobStore } from "./index"
import { expect, it } from "vitest"
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js"
import {
  BLOB_CHUNK_BYTES, RustyBlobReader, computeBlobChunkPlan, createBlobDescriptor,
  decryptBlobChunk, deriveBaoObjectId, deriveRustyBlobChunk, encryptBlobChunk,
} from "./index"
import vector from "./blobVector.json"

it("matches the Rust HKDF and AES-GCM vector and rejects tamper, swap and truncation", async () => {
  const key = new Uint8Array(32).fill(7)
  const plaintext = new TextEncoder().encode("mesh!")
  const bytes = new Uint8Array(BLOB_CHUNK_BYTES + plaintext.length)
  bytes.set(plaintext, BLOB_CHUNK_BYTES)
  const descriptor = await createBlobDescriptor(bytes, "sample", "text/plain")
  expect(descriptor.blobId).toBe(vector.blobId)
  const chunk = deriveRustyBlobChunk(key, descriptor, 1)
  expect(chunk.objectId).toBe(vector.objectId)
  expect(bytesToHex(chunk.chunkKey)).toBe(vector.chunkKeyHex)
  expect(bytesToHex(chunk.nonce)).toBe(vector.nonceHex)
  expect(deriveBaoObjectId(key, descriptor.blobId)).toBe(vector.baoId)
  expect(bytesToHex(await encryptBlobChunk(chunk, plaintext))).toBe(vector.ciphertextHex)
  const ciphertext = hexToBytes(vector.ciphertextHex)
  await expect(decryptBlobChunk(chunk, ciphertext)).resolves.toEqual(plaintext)
  expect(() => decryptBlobChunk(chunk, ciphertext.subarray(1))).toThrow(/length/)
  ciphertext[0] ^= 1
  await expect(decryptBlobChunk(chunk, ciphertext)).rejects.toThrow()

  const sameSize = await createBlobDescriptor(new Uint8Array(BLOB_CHUNK_BYTES * 2), "swap", "text/plain")
  const first = deriveRustyBlobChunk(key, sameSize, 0)
  const second = deriveRustyBlobChunk(key, sameSize, 1)
  await expect(decryptBlobChunk(second, await encryptBlobChunk(first, new Uint8Array(BLOB_CHUNK_BYTES)))).rejects.toThrow()
})

it("seeks directly to two encrypted chunks of a 200 MiB descriptor", async () => {
  const size = 200 * 1024 * 1024
  const offset = 100 * 1024 * 1024
  const length = 2 * BLOB_CHUNK_BYTES
  const key = new Uint8Array(32)
  const descriptor = { blobId: vector.blobId, size, name: "test", mediaType: "video/mp4" }
  expect(computeBlobChunkPlan(size, offset, length)).toEqual({ firstChunk: 400, endChunk: 402, offsetInChunk: 0, end: offset + length })
  const objects = new Map<string, Uint8Array>()
  for (const index of [400, 401]) {
    const chunk = deriveRustyBlobChunk(key, descriptor, index)
    objects.set(chunk.objectId, await encryptBlobChunk(chunk, new Uint8Array(BLOB_CHUNK_BYTES).fill(index % 251)))
  }
  const fetched: string[] = []
  const reader = new RustyBlobReader(key, async id => { fetched.push(id); return objects.get(id) })
  let index = 400
  for await (const bytes of await reader.readRange(descriptor, offset, length)) {
    expect(bytes.length).toBe(BLOB_CHUNK_BYTES)
    expect(bytes[0]).toBe(index++ % 251)
  }
  expect(fetched).toEqual([...objects.keys()])
})

it("uploads immutable Rusty chunks only after verifying the source ID", async () => {
  const key = new Uint8Array(32).fill(13)
  const plaintext = new Uint8Array(BLOB_CHUNK_BYTES + 19).fill(72)
  const descriptor = await createBlobDescriptor(plaintext, "photo", "image/jpeg")
  const staging = new MeshBlobStore(new MemoryMeshStore())
  const objects = new Map<string, Uint8Array>()
  const store = new RustyBlobStore(key, {
    async getObject(id) { return objects.get(id) },
    async putObject(id, ciphertext) { objects.set(id, ciphertext) },
  }, staging)
  await expect(store.putStream(descriptor, (async function* () { yield new Uint8Array(plaintext.length) })()))
    .rejects.toThrow("digest mismatch")
  expect(objects.size).toBe(0)
  await store.putStream(descriptor, (async function* () { yield plaintext })())
  expect([...objects.keys()]).toEqual([0, 1].map(i => deriveRustyBlobChunk(key, descriptor, i).objectId))
  const range = await store.readRange(descriptor, BLOB_CHUNK_BYTES - 2, 4)
  const result = []
  for await (const part of range) result.push(...part)
  expect(result).toEqual([72, 72, 72, 72])
})
