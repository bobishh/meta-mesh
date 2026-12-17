import { decodePairingFrame, encodePairingFrame } from "@meta-uber/mesh-pairing"
import { MeshNetworkError, type MeshConnection, type MeshStream } from "@meta-uber/mesh-transport"
import {
  signEnvelope, verifyDeviceCertificateChain, verifyEnvelope,
  type DeviceCertificate, type LocalProfile, type PublicIdentity, type SignedEnvelope,
} from "../../mesh-identity/src/index"
import { BLOB_CHUNK_BYTES, isValidBlobId, validateBlobDescriptor, validateBlobRange, type BlobDescriptor } from "./descriptor"
import { createBlobStreamVerifier, type BlobByteSource } from "./stream"
import type { BlobReader, BlobStorage } from "./reader"

export const BLOB_SIGNATURE_DOMAIN = "MESH-BLOB/1"
export const BLOB_REQUEST_FRAME = "mesh-blob-request-v1"
const MAX_TIMER_DELAY_MS = 2_147_483_647
const MAX_HEADER_BYTES = 1024
const WINDOW_CHUNKS = 4
const MAX_PROOF_BYTES = BLOB_CHUNK_BYTES + 8 * 1024
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })

export type BlobRequestPayload = {
  kind: "blob-range-request"
  version: 1
  requestId: string
  scopeId: string
  blobId: string
  requesterPersonId: string
  requesterDeviceId: string
  offset: number
  length: number
  createdAt: string
}

export type BlobRequest = SignedEnvelope<BlobRequestPayload>
export type BlobRequestSigner = {
  readonly personId: string
  readonly deviceId: string
  sign(payload: BlobRequestPayload): Promise<BlobRequest>
}

export type RangeRequest = BlobRequest

export type RequestBlobOptions = {
  /** Verified application signer; detached SDK callers retain the legacy key-based constructor. */
  signing?: BlobRequestSigner
  /** Abort pending stream I/O without closing the owning mesh connection. */
  signal?: AbortSignal
  /** Revalidate caller-owned authority at each chunk boundary and after pending I/O. */
  ensureCurrent?: () => void | Promise<void>
  /** Absolute deadline in epoch milliseconds for the complete transfer. */
  deadlineAt?: number
}


export async function createBlobRequest(
  profile: LocalProfile,
  scopeId: string,
  blobId: string,
  offset: number,
  length = BLOB_CHUNK_BYTES,
  now = Date.now(),
  signing?: BlobRequestSigner,
): Promise<BlobRequest> {
  const captured = structuredClone(profile)
  if (signing && (signing.personId !== captured.identity.personId || signing.deviceId !== captured.device.deviceId)) {
    throw new Error("Blob signer device does not match its profile")
  }
  return signBlobRange(signing ?? {
    personId: captured.identity.personId, deviceId: captured.device.deviceId,
    sign: payload => signEnvelope(captured.privateKeys.devicePrivateKey, payload, captured.device.deviceId, BLOB_SIGNATURE_DOMAIN),
  }, scopeId, blobId, offset, length, now)
}

export function signBlobRange(signing: BlobRequestSigner, scopeId: string, blobId: string,
  offset: number, length: number, now = Date.now()): Promise<BlobRequest> {
  if (!scopeId || !isValidBlobId(blobId) ||
    !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 1 || length > Number.MAX_SAFE_INTEGER - offset) {
    throw new Error("Invalid blob request")
  }
  const payload: BlobRequestPayload = {
    kind: "blob-range-request", version: 1, requestId: crypto.randomUUID(), scopeId, blobId,
    requesterPersonId: signing.personId, requesterDeviceId: signing.deviceId,
    offset, length, createdAt: new Date(now).toISOString(),
  }
  return signing.sign(payload)
}

export async function verifyBlobRequest(
  request: BlobRequest,
  identity: PublicIdentity,
  certificates: DeviceCertificate[],
  scopeId: string,
  now = Date.now(),
): Promise<BlobRequest> {
  const payload = request?.payload
  if (!payload || payload.kind !== "blob-range-request" || payload.version !== 1 ||
    payload.scopeId !== scopeId || payload.requesterPersonId !== identity.personId ||
    payload.requesterDeviceId !== request.signerKeyId || !payload.requestId ||
    !isValidBlobId(payload.blobId) ||
    !Number.isSafeInteger(payload.offset) || payload.offset < 0 ||
    !Number.isSafeInteger(payload.length) || payload.length < 1 || payload.length > Number.MAX_SAFE_INTEGER - payload.offset) {
    throw new Error("Invalid blob request")
  }
  const timestamp = Date.parse(payload.createdAt)
  if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > 5 * 60 * 1000) throw new Error("Expired blob request")
  const key = await verifyDeviceCertificateChain(identity, payload.requesterDeviceId, certificates)
  if (!await verifyEnvelope(request, key, BLOB_SIGNATURE_DOMAIN)) throw new Error("Invalid blob request signature")
  return request
}

type CapturedBlobRequestOptions = {
  signal?: AbortSignal
  ensureCurrent?: RequestBlobOptions["ensureCurrent"]
  deadlineAt?: number
}

async function ensureBlobCurrent(options: CapturedBlobRequestOptions): Promise<void> {
  if (options.signal?.aborted) throw blobAbortError(options.signal)
  if (options.deadlineAt !== undefined && Date.now() >= options.deadlineAt) throw new Error("Blob transfer deadline exceeded")
  if (options.ensureCurrent) await awaitBlobOperation(() => options.ensureCurrent!(), options)
  if (options.signal?.aborted) throw blobAbortError(options.signal)
  if (options.deadlineAt !== undefined && Date.now() >= options.deadlineAt) throw new Error("Blob transfer deadline exceeded")
}

function awaitBlobOperation<T>(
  operation: () => Promise<T> | T,
  options: CapturedBlobRequestOptions,
  onLate?: (value: T) => void,
): Promise<T> {
  const { signal, deadlineAt } = options
  if (signal?.aborted) return Promise.reject(blobAbortError(signal))
  if (deadlineAt !== undefined && Date.now() >= deadlineAt) {
    return Promise.reject(new Error("Blob transfer deadline exceeded"))
  }
  const pending = Promise.resolve().then(() => {
    if (signal?.aborted) throw blobAbortError(signal)
    if (deadlineAt !== undefined && Date.now() >= deadlineAt) throw new Error("Blob transfer deadline exceeded")
    return operation()
  })
  if (!signal && deadlineAt === undefined) return pending
  return new Promise<T>((resolve, reject) => {
    let settled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer)
      signal?.removeEventListener("abort", onAbort)
    }
    const finish = (complete: () => void) => {
      if (settled) return
      settled = true
      cleanup()
      complete()
    }
    const onAbort = () => finish(() => reject(blobAbortError(signal!)))
    signal?.addEventListener("abort", onAbort, { once: true })
    if (signal?.aborted) onAbort()
    if (!settled && deadlineAt !== undefined) {
      const scheduleDeadlineCheck = () => {
        const remaining = deadlineAt - Date.now()
        if (remaining <= 0) finish(() => reject(new Error("Blob transfer deadline exceeded")))
        else timer = setTimeout(scheduleDeadlineCheck, Math.min(remaining, MAX_TIMER_DELAY_MS))
      }
      scheduleDeadlineCheck()
    }
    pending.then(value => {
      if (settled) { onLate?.(value); return }
      finish(() => resolve(value))
    }, error => finish(() => reject(error)))
  })
}

function blobAbortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("Blob transfer aborted")
}

function releaseBlobStream(stream: MeshStream, closeSend: boolean): void {
  try {
    if (stream.reset) { void Promise.resolve(stream.reset()).catch(() => undefined); return }
    if (closeSend) void Promise.resolve(stream.closeSend()).catch(() => undefined)
  }
  catch { /* Best-effort stream cleanup must preserve the transfer error. */ }
}


type RangeHeader = {
  requestId: string
  offset: number
  length: number
  error?: string
}

function encodeChunk(header: RangeHeader, bytes: Uint8Array = new Uint8Array()): Uint8Array {
  const json = encoder.encode(JSON.stringify(header))
  const frame = new Uint8Array(4 + json.length + bytes.length)
  new DataView(frame.buffer).setUint32(0, json.length)
  frame.set(json, 4)
  frame.set(bytes, 4 + json.length)
  return frame
}

async function readExactly(read: NonNullable<MeshStream["readSome"]>, length: number): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = new Uint8Array(length)
  let received = 0
  while (received < length) {
    const part = await read(length - received)
    if (!part.length) throw new MeshNetworkError("Truncated blob frame: stream closed before the frame was complete")
    if (part.length > length - received) throw new Error("Oversized blob frame")
    bytes.set(part, received)
    received += part.length
  }
  return bytes
}

export function encodeBlobProofFrame(proof: Uint8Array): Uint8Array {
  if (!proof.byteLength || proof.byteLength > MAX_PROOF_BYTES) throw new Error("Invalid Bao proof frame length")
  const frame = new Uint8Array(4 + proof.byteLength)
  new DataView(frame.buffer).setUint32(0, proof.byteLength)
  frame.set(proof, 4)
  return frame
}

export async function readBlobProofFrame(read: NonNullable<MeshStream["readSome"]>): Promise<Uint8Array> {
  const prefix = await readExactly(read, 4)
  const length = new DataView(prefix.buffer).getUint32(0)
  if (!length || length > MAX_PROOF_BYTES) throw new Error("Invalid Bao proof frame length")
  return readExactly(read, length)
}

type RangeReadOptions = RequestBlobOptions & {
  /** Check against trusted chunk hashes or Bao proofs before yielding a range. */
  verifyChunk(offset: number, bytes: Uint8Array): void | Promise<void>
}

export function requestBlobRange(
  connection: Pick<MeshConnection, "openStream">,
  secret: string,
  profile: LocalProfile,
  scopeId: string,
  descriptor: BlobDescriptor,
  offset: number,
  length: number,
  options: RangeReadOptions,
): BlobByteSource {
  if (typeof options?.verifyChunk !== "function") throw new Error("Blob range verification is required")
  return receiveBlobRange(connection, secret, profile, scopeId, descriptor, offset, length, options)
}

export async function downloadBlobToStore(
  connection: Pick<MeshConnection, "openStream">,
  secret: string,
  profile: LocalProfile,
  scopeId: string,
  input: BlobDescriptor,
  store: Pick<BlobStorage, "putStream">,
  options: RequestBlobOptions = {},
): Promise<void> {
  const descriptor = { ...validateBlobDescriptor(input) }
  await store.putStream(descriptor, receiveBlobRange(connection, secret, profile, scopeId, descriptor, 0, descriptor.size, options))
}

async function* receiveBlobRange(
  connection: Pick<MeshConnection, "openStream">,
  secret: string,
  profile: LocalProfile,
  scopeId: string,
  input: BlobDescriptor,
  offset: number,
  length: number,
  options: RequestBlobOptions & { verifyChunk?: (offset: number, bytes: Uint8Array) => void | Promise<void> } = {},
): BlobByteSource {
  const descriptor = { ...validateBlobDescriptor(input) }
  const captured = { ...options }
  validateBlobRange(descriptor.size, offset, length)
  if (!length) return
  if (captured.deadlineAt !== undefined && (!Number.isSafeInteger(captured.deadlineAt) || captured.deadlineAt < 0)) {
    throw new Error("Invalid blob transfer deadline")
  }
  await ensureBlobCurrent(captured)
  const request = await awaitBlobOperation(() =>
    createBlobRequest(profile, scopeId, descriptor.blobId, offset, length, Date.now(), captured.signing), captured)
  await ensureBlobCurrent(captured)
  const stream = await awaitBlobOperation(() => connection.openStream(), captured, late => releaseBlobStream(late, true))
  let sendClosed = false
  let complete = false
  try {
    if (!stream.readSome) throw new Error("Incremental blob stream reads are unavailable")
    const read = (maximum: number) => awaitBlobOperation(() => stream.readSome!(maximum), captured)
    await ensureBlobCurrent(captured)
    await awaitBlobOperation(() => stream.send(encodePairingFrame(BLOB_REQUEST_FRAME, secret,
      encoder.encode(JSON.stringify(request)))), captured)
    await awaitBlobOperation(() => stream.closeSend(), captured)
    sendClosed = true
    let received = 0
    while (received < length) {
      await ensureBlobCurrent(captured)
      const prefix = await readExactly(read, 4)
      const headerLength = new DataView(prefix.buffer).getUint32(0)
      if (!headerLength || headerLength > MAX_HEADER_BYTES) throw new Error("Invalid blob frame header length")
      const header: RangeHeader = JSON.parse(decoder.decode(await readExactly(read, headerLength)))
      if (header?.requestId !== request.payload.requestId || header.offset !== offset + received) {
        throw new Error("Unexpected blob frame")
      }
      if (typeof header.error === "string") throw new Error(header.error)
      if (!Number.isSafeInteger(header.length) || header.length < 1 ||
        header.length > Math.min(BLOB_CHUNK_BYTES, length - received)) throw new Error("Invalid blob payload length")
      const bytes = await readExactly(read, header.length)
      await ensureBlobCurrent(captured)
      if (captured.verifyChunk) await awaitBlobOperation(() => captured.verifyChunk!(header.offset, bytes), captured)
      await ensureBlobCurrent(captured)
      received += bytes.length
      yield bytes
    }
    await ensureBlobCurrent(captured)
    if ((await read(1)).length) throw new Error("Trailing blob stream bytes")
    await ensureBlobCurrent(captured)
    complete = true
  } finally {
    if (!complete) releaseBlobStream(stream, !sendClosed)
  }
}

export async function requestBlob(
  connection: Pick<MeshConnection, "openStream">,
  secret: string,
  profile: LocalProfile,
  scopeId: string,
  input: BlobDescriptor,
  options: RequestBlobOptions = {},
): Promise<Uint8Array> {
  const descriptor = { ...validateBlobDescriptor(input) }
  const verifier = createBlobStreamVerifier(descriptor)
  const bytes = new Uint8Array(descriptor.size)
  let offset = 0
  for await (const chunk of receiveBlobRange(connection, secret, profile, scopeId, descriptor, 0, descriptor.size, options)) {
    verifier.update(chunk)
    bytes.set(chunk, offset)
    offset += chunk.length
  }
  verifier.finish()
  return bytes
}

export async function respondToBlobRequest(
  stream: Pick<MeshStream, "send" | "closeSend" | "reset">,
  frame: Uint8Array,
  options: {
    secret: string
    scopeId: string
    identity: PublicIdentity
    certificates: DeviceCertificate[]
    descriptor(blobId: string): Promise<BlobDescriptor | undefined>
    reader: BlobReader
    ensureCurrent(request: RangeRequest): void | Promise<void>
  },
): Promise<void> {
  let request: RangeRequest | undefined
  let position = 0
  let revoked = false
  try {
    const signed: RangeRequest = JSON.parse(decoder.decode(decodePairingFrame(frame, BLOB_REQUEST_FRAME, options.secret)))
    await verifyBlobRequest(signed, options.identity, options.certificates, options.scopeId)
    request = signed
    const { blobId, offset, length, requestId } = request.payload
    position = offset
    const ensureCurrent = async () => {
      try { await options.ensureCurrent(signed) }
      catch (error) { revoked = true; throw error }
    }
    await ensureCurrent()
    const descriptor = await options.descriptor(blobId)
    if (!descriptor || descriptor.blobId !== blobId) throw new Error("Blob is not referenced by this workspace")
    validateBlobDescriptor(descriptor)
    validateBlobRange(descriptor.size, offset, length)
    const source = await options.reader.readRange(descriptor, offset, length)
    if (!source) throw new Error("Blob is not available on this peer")

    // Pipeline at most four reads without calling the iterator concurrently.
    // Recheck authority before each write, even for chunks prefetched earlier.
    const iterator = source[Symbol.asyncIterator]()
    const window: Promise<IteratorResult<Uint8Array>>[] = []
    const enqueue = () => {
      const next = Promise.resolve(window.at(-1)).then(async last => {
        if (last?.done) return last
        const part = await iterator.next()
        if (part.done) return part
        if (!part.value.length || part.value.length > BLOB_CHUNK_BYTES) throw new Error("Invalid blob range source")
        return { done: false as const, value: part.value.slice() }
      })
      void next.catch(() => undefined)
      window.push(next)
    }
    try {
      for (let i = 0; i < WINDOW_CHUNKS; i++) enqueue()
      while (position < offset + length) {
        await ensureCurrent()
        const part = await window.shift()!
        if (part.done || !part.value.length || part.value.length > BLOB_CHUNK_BYTES ||
          part.value.length > offset + length - position) throw new Error("Invalid blob range source")
        await ensureCurrent()
        await stream.send(encodeChunk({ requestId, offset: position, length: part.value.length }, part.value))
        position += part.value.length
        enqueue()
      }
      if (!(await window[0]).done) throw new Error("Trailing bytes in blob range source")
    } finally {
      // Cancel queued reads without delaying stream shutdown on a stalled source.
      if (iterator.return) void Promise.resolve(iterator.return()).catch(() => undefined)
    }
  } catch (error) {
    if (revoked) {
      if (stream.reset) { await stream.reset(); return }
    } else if (request) {
      const message = (error instanceof Error ? error.message : String(error)).slice(0, 240)
      await stream.send(encodeChunk({ requestId: request.payload.requestId, offset: position, length: 0, error: message }))
    }
  } finally {
    if (!revoked || !stream.reset) await stream.closeSend()
  }
}
