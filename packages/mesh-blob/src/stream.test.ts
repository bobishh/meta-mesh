import { BLOB_CHUNK_BYTES, createBlobDescriptor } from "./index"
import { chunkBlobSource, createBlobStreamDescriptor, createBlobStreamVerifier, type BlobByteSource } from "./stream"
import { describe, expect, it } from "vitest"

async function* chunks(...values: Uint8Array[]): AsyncGenerator<Uint8Array> {
  yield* values
}

function bytes(length: number, value = 7): Uint8Array {
  return new Uint8Array(length).fill(value)
}

async function collect(source: AsyncIterable<Uint8Array>): Promise<Uint8Array[]> {
  const result: Uint8Array[] = []
  for await (const chunk of source) result.push(chunk)
  return result
}

describe("streaming blob helpers", () => {
  it("verifies BLAKE3 incrementally and rejects uppercase IDs", async () => {
    const value = bytes(BLOB_CHUNK_BYTES + 19)
    const descriptor = await createBlobDescriptor(value, "payload.bin", "application/octet-stream")
    const verifier = createBlobStreamVerifier(descriptor)
    verifier.update(value.slice(0, 13))
    verifier.update(value.slice(13, BLOB_CHUNK_BYTES))
    verifier.update(value.slice(BLOB_CHUNK_BYTES))
    expect(() => verifier.finish()).not.toThrow()
    expect(() => createBlobStreamVerifier({ ...descriptor, blobId: "blake3:" + descriptor.blobId.slice(7).toUpperCase() })).toThrow()
  })

  it("rejects wrong bytes, size, invalid chunks, and use after finish", async () => {
    const descriptor = await createBlobDescriptor(bytes(3), "x", "text/plain")
    const mismatch = createBlobStreamVerifier(descriptor)
    mismatch.update(bytes(3, 8))
    expect(() => mismatch.finish()).toThrow()

    const short = createBlobStreamVerifier(descriptor)
    short.update(bytes(2))
    expect(() => short.finish()).toThrow()

    const long = createBlobStreamVerifier(descriptor)
    expect(() => long.update(bytes(BLOB_CHUNK_BYTES + 1))).toThrow()
    expect(() => long.update(new Uint8Array())).toThrow()
    expect(() => long.update([1] as unknown as Uint8Array)).toThrow()

    const finished = createBlobStreamVerifier(descriptor)
    finished.update(bytes(3))
    finished.finish()
    expect(() => finished.update(bytes(1))).toThrow()
    expect(() => finished.finish()).toThrow()
  })

  it("captures descriptor fields and releases the source on an early consumer return", async () => {
    const value = bytes(4)
    const descriptor = await createBlobDescriptor(value, "x", "text/plain")
    const verifier = createBlobStreamVerifier(descriptor)
    descriptor.blobId = "blake3:" + "a".repeat(64)
    verifier.update(value)
    expect(() => verifier.finish()).not.toThrow()

    let closed = false
    const source: BlobByteSource = {
      async *[Symbol.asyncIterator]() {
        try {
          yield bytes(BLOB_CHUNK_BYTES)
          yield bytes(1)
        } finally {
          closed = true
        }
      },
    }
    const iterator = chunkBlobSource(source)
    await iterator.next()
    await iterator.return(undefined)
    expect(closed).toBe(true)
  })

  it("rechunks irregular inputs into detached canonical chunks", async () => {
    const source = chunks(bytes(100_000, 1), bytes(200_000, 2), bytes(200_000, 3), bytes(100_000, 3))
    const result = await collect(chunkBlobSource(source))
    expect(result.map(chunk => chunk.byteLength)).toEqual([BLOB_CHUNK_BYTES, BLOB_CHUNK_BYTES, 75_712])
    expect(result[0].slice(0, 100_000).every(value => value === 1)).toBe(true)
    expect(result[0].slice(100_000).every(value => value === 2)).toBe(true)
    expect(result[1].slice(0, 37_856).every(value => value === 2)).toBe(true)
    expect(result[1].slice(37_856).every(value => value === 3)).toBe(true)
    expect(result[0].buffer).not.toBe(result[1].buffer)
  })

  it("closes iterators that yield an invalid chunk", async () => {
    let closed = false
    const source: BlobByteSource = {
      async *[Symbol.asyncIterator]() {
        try {
          yield bytes(BLOB_CHUNK_BYTES)
          yield new Uint8Array()
        } finally {
          closed = true
        }
      },
    }
    await expect(collect(chunkBlobSource(source))).rejects.toThrow()
    expect(closed).toBe(true)
  })

  it("streams a descriptor with the same normalization and exact size checks", async () => {
    const input = chunks(bytes(4))
    const descriptor = await createBlobStreamDescriptor(input, 4, "  report\n.txt  ", "TEXT/PLAIN")
    expect(descriptor.name).toBe("report.txt")
    expect(descriptor.mediaType).toBe("text/plain")
    expect(descriptor.size).toBe(4)

    await expect(createBlobStreamDescriptor(chunks(bytes(3)), 4, "x", "text/plain")).rejects.toThrow()
    await expect(createBlobStreamDescriptor(chunks(bytes(5)), 4, "x", "text/plain")).rejects.toThrow()
    await expect(createBlobStreamDescriptor(chunks(), 1, "x", "text/plain")).rejects.toThrow()
  })
})
