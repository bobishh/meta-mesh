import { createBlobStreamDescriptor } from "./stream"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { BrowserIdentityStore } from "../../mesh-identity/src/index"
import { installPairingCodec } from "../../mesh-pairing/src/index"
import { createBlobDescriptor, requestBlob, requestBlobRange, respondToBlobRequest, BLOB_CHUNK_BYTES, type BlobDescriptor, type BlobReader } from "./index"

async function settlesWithin(promise: Promise<unknown>, milliseconds: number): Promise<boolean> {
  return Promise.race([
    promise.then(() => true, () => true),
    new Promise<boolean>(resolve => setTimeout(() => resolve(false), milliseconds)),
  ])
}

const emptyStream = { async read() { return new Uint8Array() }, async readSome() { return new Uint8Array() },
  async closeSend() {}, async send() {} }

describe("mesh blob transfer", () => {
  let alice: Awaited<ReturnType<BrowserIdentityStore["bootstrap"]>>
  let restoreCodec: (() => void) | undefined

  beforeEach(async () => {
    restoreCodec = installPairingCodec({
      encode(type, secret, bytes) {
        const header = new TextEncoder().encode(`${JSON.stringify({ type, version: "0.0.1", secret })}\n`)
        const frame = new Uint8Array(header.byteLength + bytes.byteLength)
        frame.set(header)
        frame.set(bytes, header.byteLength)
        return frame
      },
      inspect(frame) {
        const separator = frame.indexOf(10)
        return JSON.parse(new TextDecoder().decode(frame.slice(0, separator)))
      },
      decode(frame, expectedType, expectedSecret) {
        const separator = frame.indexOf(10)
        const header = JSON.parse(new TextDecoder().decode(frame.slice(0, separator)))
        if (header.type !== expectedType || header.secret !== expectedSecret) throw new Error("Pairing authorization failed")
        return frame.slice(separator + 1)
      },
    })
    alice = await new BrowserIdentityStore({ storageKey: crypto.randomUUID() }).bootstrap("Alice")
  })

  afterEach(() => restoreCodec?.())

  it("Given openStream never resolves, when the caller aborts, then settle promptly without closing the connection", async () => {
    const bytes = new TextEncoder().encode("abort during open")
    const descriptor = await createBlobDescriptor(bytes, "abort.txt", "text/plain")
    let release!: (stream: typeof emptyStream) => void
    const opened = new Promise<typeof emptyStream>(resolve => { release = resolve })
    const expected = emptyStream
    const stream = { ...expected, send: vi.fn(expected.send), closeSend: vi.fn(expected.closeSend) }
    const controller = new AbortController()
    const connection = { openStream: vi.fn(() => opened), close: vi.fn() }
    const pending = requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor,
      { signal: controller.signal })
    await vi.waitFor(() => expect(connection.openStream).toHaveBeenCalledOnce())
    controller.abort(new Error("caller stopped"))

    const prompt = await settlesWithin(pending, 50)
    release(stream)
    await expect(pending).rejects.toThrow(/abort|stopped/i)
    await vi.waitFor(() => expect(stream.closeSend).toHaveBeenCalledOnce())
    expect(prompt).toBe(true)
    expect(stream.send).not.toHaveBeenCalled()
    expect(stream.closeSend).toHaveBeenCalledOnce()
    expect(connection.close).not.toHaveBeenCalled()
  })

  it("Given a pending read after send half-close, when authority aborts, then reset that stream and settle its underlying read without closing the connection", async () => {
    const descriptor = await createBlobDescriptor(new Uint8Array([1]), "reset.bin", "application/octet-stream")
    let rejectRead!: (error: Error) => void
    let readSettled = false
    const read = new Promise<Uint8Array>((_resolve, reject) => { rejectRead = reject }).finally(() => { readSettled = true })
    const stream = { ...emptyStream, send: vi.fn(async () => {}), closeSend: vi.fn(async () => {}), readSome: vi.fn(() => read),
      reset: vi.fn(async () => { rejectRead(new Error("Stream reset")) }) }
    const connection = { openStream: vi.fn(async () => stream), close: vi.fn() }
    const controller = new AbortController()
    const pending = requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor, { signal: controller.signal })
    await vi.waitFor(() => expect(stream.readSome).toHaveBeenCalledOnce())
    controller.abort(new Error("Device authority changed"))
    await expect(pending).rejects.toThrow("Device authority changed")
    await vi.waitFor(() => expect(stream.reset).toHaveBeenCalledOnce())
    expect(readSettled).toBe(true)
    expect(stream.closeSend).toHaveBeenCalledOnce()
    expect(connection.close).not.toHaveBeenCalled()
  })

  it("Given a stream opens after cancellation, when its late handle arrives, then reset it without sending a request or closing the connection", async () => {
    const bytes = new Uint8Array([1])
    const descriptor = await createBlobDescriptor(bytes, "late-reset.bin", "application/octet-stream")
    const expected = emptyStream
    const stream = { ...expected, send: vi.fn(expected.send), closeSend: vi.fn(expected.closeSend), reset: vi.fn(async () => {}) }
    let release!: (value: typeof stream) => void
    const opening = new Promise<typeof stream>(resolve => { release = resolve })
    const connection = { openStream: vi.fn(() => opening), close: vi.fn() }
    const controller = new AbortController()
    const pending = requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor, { signal: controller.signal })
    await vi.waitFor(() => expect(connection.openStream).toHaveBeenCalledOnce())
    controller.abort(new Error("Session replaced"))
    await expect(pending).rejects.toThrow("Session replaced")
    release(stream)
    await vi.waitFor(() => expect(stream.reset).toHaveBeenCalledOnce())
    expect(stream.send).not.toHaveBeenCalled()
    expect(stream.closeSend).not.toHaveBeenCalled()
    expect(connection.close).not.toHaveBeenCalled()
  })

  it("Given stream reset itself rejects, when aborting a pending read, then preserve the caller's reason", async () => {
    const descriptor = await createBlobDescriptor(new Uint8Array([1]), "reset-failure.bin", "application/octet-stream")
    const stream = { ...emptyStream, send: async () => {}, closeSend: async () => {}, readSome: vi.fn(() => new Promise<Uint8Array>(() => {})),
      reset: vi.fn(async () => { throw new Error("Reset failed") }) }
    const controller = new AbortController()
    const pending = requestBlob({ openStream: async () => stream }, "workspace-secret", alice, "workspace-1", descriptor, { signal: controller.signal })
    await vi.waitFor(() => expect(stream.readSome).toHaveBeenCalledOnce())
    controller.abort(new Error("Caller stopped"))
    await expect(pending).rejects.toThrow("Caller stopped")
    expect(stream.reset).toHaveBeenCalledOnce()
  })

  it("Given an already aborted signal, when requesting a blob, then do not open a stream", async () => {
    const descriptor = await createBlobDescriptor(new Uint8Array([1]), "stopped.bin", "application/octet-stream")
    const controller = new AbortController()
    controller.abort(new Error("caller stopped"))
    const connection = { openStream: vi.fn() }

    await expect(requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor,
      { signal: controller.signal })).rejects.toThrow(/caller stopped/i)
    expect(connection.openStream).not.toHaveBeenCalled()
  })

  it("Given cancellation while send is pending, when best-effort stream close throws, then preserve cancellation reason", async () => {
    const descriptor = await createBlobDescriptor(new Uint8Array([1]), "send-abort.bin", "application/octet-stream")
    let beginSend!: () => void
    const sendStarted = new Promise<void>(resolve => { beginSend = resolve })
    const pendingSend = new Promise<void>(() => {})
    const stream = {
      ...emptyStream, send: vi.fn(() => { beginSend(); return pendingSend }),
      closeSend: vi.fn(() => { throw new Error("stream close failed") }),
      async readSome() { throw new Error("unused") },
    }
    const controller = new AbortController()
    const connection = { openStream: async () => stream }
    const pending = requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor,
      { signal: controller.signal })
    await sendStarted
    controller.abort(new Error("caller stopped"))

    await expect(pending).rejects.toThrow(/caller stopped/i)
    expect(stream.closeSend).toHaveBeenCalledOnce()
  })

  it("Given openStream exceeds its absolute deadline, when no stream arrives, then reject the transfer", async () => {
    const descriptor = await createBlobDescriptor(new Uint8Array([1]), "deadline.bin", "application/octet-stream")
    const never = new Promise<never>(() => {})
    const connection = { openStream: vi.fn(() => never) }

    await expect(requestBlob(connection, "workspace-secret", alice, "workspace-1", descriptor,
      { deadlineAt: Date.now() + 25 })).rejects.toThrow(/deadline/i)
  })

  function connect(descriptor: BlobDescriptor, reader: BlobReader, transfer: {
    disconnectAfter?: number; revokeAfter?: number; tamper?: boolean
  } = {}) {
    const secret = "workspace-secret"
    let sent = 0
    let revoked = false
    const reset = vi.fn(async () => { revoked = true })
    const openStream = vi.fn(async () => {
      let request!: Uint8Array
      let buffer = new Uint8Array(0) as Uint8Array
      let closed = false
      let available = Promise.withResolvers<void>()
      let drained = Promise.withResolvers<void>()
      const serving = {
        send: async (bytes: Uint8Array) => {
          if (transfer.disconnectAfter === sent) throw new Error("transport disconnected")
          const headerLength = new DataView(bytes.buffer).getUint32(0)
          if (transfer.tamper && sent === 0) bytes[headerLength + 4] ^= 1
          buffer = bytes
          sent++
          available.resolve()
          await drained.promise
          if (transfer.revokeAfter === sent) revoked = true
        },
        closeSend: async () => { closed = true; available.resolve() },
        reset: async () => { await reset(); closed = true; available.resolve(); drained.resolve() },
      }
      return {
        ...emptyStream,
        send: async (frame: Uint8Array) => { request = frame },
        closeSend: async () => {
          void respondToBlobRequest(serving, request, {
            secret, scopeId: "workspace", identity: alice.identity, certificates: [alice.certificate],
            descriptor: async () => descriptor, reader,
            ensureCurrent: () => { if (revoked) throw new Error("revoked") },
          }).catch(() => serving.closeSend())
        },
        readSome: async (maximum: number) => {
          while (!buffer.length && !closed) await available.promise
          const part = buffer.subarray(0, Math.min(maximum, 32_771))
          buffer = buffer.subarray(part.length)
          if (!buffer.length && !closed) {
            available = Promise.withResolvers<void>()
            drained.resolve()
            drained = Promise.withResolvers<void>()
          }
          return part
        },
        reset: serving.reset,
      }
    })
    return { connection: { openStream }, reset, secret, sent: () => sent }
  }

  it("uses one signed request and reassembles fragmented binary frames, rejecting tampered bytes", async () => {
    const bytes = new Uint8Array(BLOB_CHUNK_BYTES * 2 + 19).fill(37)
    const descriptor = await createBlobDescriptor(bytes, "video", "video/mp4")
    const reader: BlobReader = { readRange: async () => (async function* () {
      for (let offset = 0; offset < bytes.length; offset += BLOB_CHUNK_BYTES) yield bytes.subarray(offset, offset + BLOB_CHUNK_BYTES)
    })() }
    const peer = connect(descriptor, reader)
    await expect(requestBlob(peer.connection, peer.secret, alice, "workspace", descriptor)).resolves.toEqual(bytes)
    expect(peer.connection.openStream).toHaveBeenCalledOnce()
    expect(peer.sent()).toBe(3)
    const bad = connect(descriptor, reader, { tamper: true })
    await expect(requestBlob(bad.connection, bad.secret, alice, "workspace", descriptor)).rejects.toThrow("digest")
  })

  it("seeks beyond 50 MiB and resumes at the first missing byte after disconnect", async () => {
    const size = 64 * 1024 * 1024 + 19
    function* pattern(start: number, length: number) {
      for (let end = start + length; start < end; start += BLOB_CHUNK_BYTES) {
        const part = new Uint8Array(Math.min(BLOB_CHUNK_BYTES, end - start))
        for (let index = 0; index < part.length; index++) part[index] = (start + index) % 251
        yield part
      }
    }
    const source = async function* (offset: number, length: number) { yield* pattern(offset, length) }
    const descriptor = await createBlobStreamDescriptor(source(0, size), size, "video", "video/mp4")
    const reader: BlobReader = { readRange: async (_, start, length) => source(start, length) }
    const broken = connect(descriptor, reader, { disconnectAfter: 2 })
    const offset = 50 * 1024 * 1024 + 31
    const length = 6 * BLOB_CHUNK_BYTES + 71
    let received = 0
    const consume = async (peer: ReturnType<typeof connect>) => {
      for await (const part of requestBlobRange(peer.connection, peer.secret, alice, "workspace", descriptor,
        offset + received, length - received, {
          verifyChunk(start, bytes) {
            expect(bytes.every((value, index) => value === (start + index) % 251)).toBe(true)
          },
        })) {
        received += part.length
      }
    }
    await expect(consume(broken)).rejects.toThrow(/truncated/i)
    expect(received).toBe(2 * BLOB_CHUNK_BYTES)
    const resumed = connect(descriptor, reader)
    await consume(resumed)
    expect(received).toBe(length)
    expect(resumed.connection.openStream).toHaveBeenCalledOnce()
  }, 30_000)

  it("closes a live stream at the next boundary after revocation", async () => {
    const size = 7 * BLOB_CHUNK_BYTES
    const descriptor = await createBlobDescriptor(new Uint8Array(size), "video", "video/mp4")
    const reader: BlobReader = { readRange: async () => (async function* () {
      for (let i = 0; i < 7; i++) yield new Uint8Array(BLOB_CHUNK_BYTES)
    })() }
    const peer = connect(descriptor, reader, { revokeAfter: 1 })
    await expect(requestBlob(peer.connection, peer.secret, alice, "workspace", descriptor)).rejects.toThrow(/truncated/i)
    expect(peer.sent()).toBe(1)
    expect(peer.reset).toHaveBeenCalled()
  })

})
