import { expect, it } from "vitest"
import { BLOB_CHUNK_BYTES, createBlobDescriptor, encodeBlobProofFrame, readBlobProofFrame } from "@meta-uber/mesh-blob"
import { MeshNetworkError, type MeshStream } from "@meta-uber/mesh-transport"
import { receiveWorkspaceBlobRange } from "./workspaceBlobTransfer"

it("Treats EOF inside a proof as a dropped stream and rejects an invalid length", async () => {
  const parts = [Uint8Array.of(0, 0, 0, 2), Uint8Array.of(1)]
  await expect(readBlobProofFrame(async () => parts.shift() ?? new Uint8Array())).rejects.toBeInstanceOf(MeshNetworkError)
  await expect(readBlobProofFrame(async () => Uint8Array.of(0, 0, 0, 0))).rejects.toThrow("Invalid Bao proof frame length")
})

it("keeps frames bounded and stops before yielding a chunk received after access changes", async () => {
  const first = new Uint8Array(BLOB_CHUNK_BYTES).fill(1)
  const last = Uint8Array.of(2, 3, 4)
  const source = new Uint8Array(first.length + last.length)
  source.set(first)
  source.set(last, first.length)
  const descriptor = await createBlobDescriptor(source, "attachment", "application/octet-stream")
  const frames = [encodeBlobProofFrame(first), encodeBlobProofFrame(last)]
  let allowed = true
  const stream: MeshStream = {
    send: async () => {}, read: async () => { throw new Error("Unbounded read") }, closeSend: async () => {},
    readSome: async limit => {
      const frame = frames[0]
      if (!frame) return new Uint8Array()
      const result = frame.slice(0, Math.min(16384, limit))
      if (result.byteLength === frame.byteLength) {
        frames.shift()
        if (!frames.length) allowed = false
      } else frames[0] = frame.subarray(result.byteLength)
      return result
    },
  }
  const received = receiveWorkspaceBlobRange(stream, descriptor, BLOB_CHUNK_BYTES - 1, 4,
    (_index, proof) => proof, async () => { if (!allowed) throw new Error("Access revoked") })[Symbol.asyncIterator]()
  expect((await received.next()).value).toEqual(Uint8Array.of(1))
  await expect(received.next()).rejects.toThrow("Access revoked")
})
