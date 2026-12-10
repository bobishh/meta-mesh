import { BLOB_CHUNK_BYTES, computeBlobChunkPlan, encodeBlobProofFrame, readBlobProofFrame,
  type BlobDescriptor, type BlobReader, type BlobRequest, type BlobRequestSigner } from "@meta-uber/mesh-blob"
import type { BlobByteSource } from "@meta-uber/mesh-blob/stream"
import type { MeshConnection, MeshStream } from "@meta-uber/mesh-transport"

export type WorkspaceBlobProofPolicy = {
  prepareWorkspaceBlobOutboard(descriptor: string, read: (length: number) => Promise<Uint8Array>): Promise<Uint8Array>
  encodeWorkspaceBlobProof(descriptor: string, index: number, plaintext: Uint8Array, outboard: Uint8Array): Uint8Array
  decodeWorkspaceBlobProof(descriptor: string, index: number, proof: Uint8Array): Uint8Array
}

export type WorkspacePeerBlobAccess = {
  proofs: WorkspaceBlobProofPolicy
  connect?(endpoint: string): Promise<MeshConnection>
  resolve(blobId: string): Promise<BlobDescriptor | undefined>
  signing(descriptor: BlobDescriptor): Promise<BlobRequestSigner>
}

export type PeerBlobRange = { descriptor: BlobDescriptor; range: BlobRequest }
type EnsureCurrent = () => Promise<void>

export async function* receiveWorkspaceBlobRange(stream: MeshStream, descriptor: BlobDescriptor, offset: number, length: number,
  verify: (index: number, proof: Uint8Array) => Uint8Array, ensureCurrent: EnsureCurrent): BlobByteSource {
  if (!stream.readSome) throw new Error("Incremental blob reads unavailable")
  const read = (maximum: number) => stream.readSome!(maximum)
  const plan = computeBlobChunkPlan(descriptor.size, offset, length)
  for (let index = plan.firstChunk; index < plan.endChunk; index++) {
    await ensureCurrent()
    const proof = await readBlobProofFrame(read)
    if (index + 1 === plan.endChunk && (await read(1)).byteLength) throw new Error("Trailing Bao stream bytes")
    await ensureCurrent()
    const start = index * BLOB_CHUNK_BYTES
    const bytes = verify(index, proof)
    if (bytes.length !== Math.min(BLOB_CHUNK_BYTES, descriptor.size - start)) throw new Error("Invalid Bao plaintext length")
    yield bytes.subarray(Math.max(0, offset - start), Math.min(bytes.length, plan.end - start))
  }
}

/** Read the outboard from verified local bytes without assembling the original file in memory. */
export async function prepareWorkspaceBlobOutboard(descriptor: BlobDescriptor, files: BlobReader, proofs: WorkspaceBlobProofPolicy,
  ensureCurrent: EnsureCurrent): Promise<Uint8Array> {
  const source = await files.readRange(descriptor, 0, descriptor.size)
  if (!source) throw new Error("Local blob is unavailable")
  const reader = source[Symbol.asyncIterator]()
  let pending: Uint8Array = new Uint8Array(0)
  try {
    return await proofs.prepareWorkspaceBlobOutboard(JSON.stringify(descriptor), async length => {
      await ensureCurrent()
      const bytes = new Uint8Array(length)
      let written = 0
      while (written < length) {
        if (!pending.byteLength) {
          const part = await reader.next()
          if (part.done || !part.value.byteLength) throw new Error("Incomplete local blob")
          pending = part.value
        }
        const take = Math.min(length - written, pending.byteLength)
        bytes.set(pending.subarray(0, take), written)
        written += take
        pending = pending.subarray(take)
      }
      return bytes
    })
  } finally {
    await reader.return?.()
  }
}

export async function sendWorkspaceBlobRange(stream: MeshStream, request: PeerBlobRange, files: BlobReader, proofs: WorkspaceBlobProofPolicy,
  outboard: Uint8Array, ensureCurrent: EnsureCurrent): Promise<void> {
  const { descriptor, range: { payload } } = request
  const plan = computeBlobChunkPlan(descriptor.size, payload.offset, payload.length)
  const value = JSON.stringify(descriptor)
  for (let index = plan.firstChunk; index < plan.endChunk; index++) {
    await ensureCurrent()
    const offset = index * BLOB_CHUNK_BYTES
    const length = Math.min(descriptor.size - offset, BLOB_CHUNK_BYTES)
    const source = await files.readRange(descriptor, offset, length)
    if (!source) throw new Error("Local blob is unavailable")
    const bytes = new Uint8Array(length)
    let written = 0
    for await (const part of source) {
      bytes.set(part, written)
      written += part.byteLength
    }
    if (written !== length) throw new Error("Incomplete local blob range")
    const proof = proofs.encodeWorkspaceBlobProof(value, index, bytes, outboard)
    await ensureCurrent()
    await stream.send(encodeBlobProofFrame(proof))
  }
  await stream.closeSend()
}
