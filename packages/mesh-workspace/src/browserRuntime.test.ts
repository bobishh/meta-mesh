import { expect, it, vi } from "vitest"
import { BLOB_CHUNK_BYTES, encodeBlobProofFrame } from "@meta-uber/mesh-blob"
import { BrowserWorkspaceRuntime, probeWorkspacePeer, type WorkspaceCheckpointStore, type WorkspacePayloadPeer, type SendWorkspacePayload } from "./browserRuntime"
import type { MeshConnection } from "@meta-uber/mesh-transport"

it("Given a stalled presence probe, when its deadline resets the stream, a journal ACK from the same peer can use the shared budget", async () => {
  vi.useFakeTimers()
  try {
    const { meshNetworkConnection } = await import("@meta-uber/mesh-transport")
    const profile = { maxHeaderBytes: () => 1024, maxFrameBytes: () => 1024, maxPayloadBytes: () => 1024,
      maxLogicalTransferBytes: () => 1024, maxTransferPages: () => 1, maxTransferDeadlineMs: () => 60_000,
      maxInFlightBytesPerConnection: () => 1024, maxConcurrentFramesPerConnection: () => 1 }
    const peer = crypto.randomUUID()
    const connection = (read: () => Promise<Uint8Array>) => ({ remoteEndpointId: peer,
      async openStream() { return { read, readPairingFrame: read, async send() {}, async closeSend() {}, async reset() {} } },
      async acceptStream() { throw new Error("Unused") }, async close() {} })
    const blocked = meshNetworkConnection(connection(() => new Promise(() => {})), profile)
    const healthy = meshNetworkConnection(connection(async () => new TextEncoder().encode('{"ack":"journal"}')), profile)
    const probe = probeWorkspacePeer(blocked, { workspaceId: "board" }).catch(error => error)
    for (let i = 0; i < 12; i++) await Promise.resolve()
    const journal = (await healthy.openStream()).readRaw!()
    await vi.advanceTimersByTimeAsync(5_000)
    expect(await probe).toMatchObject({ message: "Workspace presence probe timed out" })
    expect(new TextDecoder().decode(await journal)).toBe('{"ack":"journal"}')
    await Promise.all([blocked.close(), healthy.close()])
  } finally { vi.useRealTimers() }
})

it("Reports the committed Rusty inventory result without reopening the checkpoint", async () => {
  let checkpoint = { revision: 1, bytes: "initial" }
  const requests: string[] = []
  const fetch = vi.fn(async () => Response.json({ objects: [], cursor: 12, hasMore: false, objectCount: 8, maxSequence: 12 }))
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: {
      async read() { return checkpoint },
      async compareAndSet(revision, bytes) {
        if (revision !== checkpoint.revision) return false
        checkpoint = { revision: checkpoint.revision + 1, bytes }
        return true
      },
    },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    rusty: { access: { origin: "https://rusty.example", scopeId: "scope", readToken: "reader",
      writeToken: "writer", servicePublicKey: "service", policyRevision: 1 }, fetch },
    policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
      const request = JSON.parse(json)
      const operation = request.event?.type ?? request.type
      requests.push(operation)
      if (operation === "tickMirror") {
        return JSON.stringify({ checkpoint: "scheduled", effects: [{ type: "inventory", after: 12 }] })
      }
      if (operation === "inspect") return JSON.stringify({ transferAllowed: true })
      expect(request.event).toEqual({ type: "mirrorInventory", after: 12, entries: [] })
      return JSON.stringify({ checkpoint: "checked", effects: [], historyBaselineId: "baseline",
        mirror: { hasPendingReads: false, hasPendingWrites: false, hasPendingBlobs: false, archiveRoute: "route", uploadedBlobs: ["saved"] } })
    } },
  })

  await expect(runtime.syncMirror(false)).resolves.toMatchObject({
    checked: true, complete: true, archive: { baselineId: "baseline", route: "route" },
    inventory: { objectCount: 8, maxSequence: 12 }, downloaded: false, confirmedBlobs: new Set(["saved"]),
  })
  expect(requests).toEqual(["tickMirror", "inspect", "mirrorInventory"])
  expect(checkpoint.bytes).toBe("checked")
  expect(fetch).toHaveBeenCalledOnce()
})

it("Given an archive request on an authenticated route, when membership changes while reading, then the server sends no archive bytes", async () => {
  const request = Uint8Array.of(1, 2, 3)
  const output = Uint8Array.of(4, 5, 6)
  const handshake = { workspaceId: "workspace", peer: { signed: "packet" } }
  let allowed = true
  let revision = 1
  let now = 0
  const read = vi.fn(async () => ({ bytes: "{}", revision }))
  const send = vi.fn(async (_bytes: Uint8Array) => {})
  const reset = vi.fn(async () => {})
  const archive = vi.fn(async (device: string, frame: Uint8Array, stream: { send(bytes: Uint8Array): Promise<void> }, guard: () => Promise<void>) => {
    expect(device).toBe("verified-device")
    expect(frame).toEqual(request)
    await guard()
    await stream.send(output)
  })
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => handshake,
    connect: async () => { throw new Error("Unexpected outgoing connection") },
    storage: { read, readRevision: async () => revision, async compareAndSet() { throw new Error("Archive reads must not write") } },
    clock: () => now,
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
      expect(JSON.parse(json)).toEqual({ type: "verifyPeerAccess", endpoint: "verified-endpoint", handshake })
      if (revision === 1) revision++
      return JSON.stringify(allowed ? { peerDevice: "verified-device" } : { rejection: "Workspace access revoked" })
    } },
    servePeerArchive: archive,
  })
  const message = new TextEncoder().encode(JSON.stringify({ protocol: "meta-mesh-workspace/1", handshake, archive: [...request] }))
  const connection: MeshConnection = {
    remoteEndpointId: "verified-endpoint",
    async acceptStream() { return { send, reset, async read() { return message }, async readRaw() { return message }, async closeSend() {} } },
    async openStream() { throw new Error("Unexpected outgoing stream") },
    async close() {},
  }

  await runtime.receivePeer(connection)
  expect(send).toHaveBeenCalledExactlyOnceWith(output)
  expect(read).toHaveBeenCalledTimes(2)
  send.mockClear()

  archive.mockImplementationOnce(async (_device, _frame, stream) => {
    allowed = false
    revision++
    await stream.send(output)
  })
  await expect(runtime.receivePeer(connection)).rejects.toThrow("Workspace access revoked")
  expect(send).not.toHaveBeenCalled()
  expect(reset).toHaveBeenCalledOnce()

  allowed = true
  archive.mockImplementationOnce(async (_device, _frame, stream) => {
    now += 1_000
    allowed = false
    await stream.send(output)
  })
  await expect(runtime.receivePeer(connection)).rejects.toThrow("Workspace access revoked")
  expect(send).not.toHaveBeenCalled()
})

it("Given successive archive objects from one peer, when reading them, then use separate streams on one connection", async () => {
  const send = vi.fn(async (_bytes: Uint8Array) => {})
  const openStream = vi.fn(async () => ({ send, async closeSend() {}, async read() { return Uint8Array.of(7) } }))
  const close = vi.fn(async () => {})
  const read = vi.fn(async () => ({ bytes: "{}", revision: 1 }))
  const connectArchive = vi.fn(async (endpoint: string): Promise<MeshConnection> => ({
    remoteEndpointId: endpoint, openStream, close,
    async acceptStream() { throw new Error("Unexpected archive input") },
  }))
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({ workspaceId: "workspace" }),
    connect: async () => { throw new Error("Unexpected journal connection") }, connectArchive,
    storage: { read, readRevision: async () => 1, async compareAndSet() { throw new Error("Archive reads must not write") } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace: () => JSON.stringify({ transferAllowed: true, peerEndpoints: ["verified-endpoint"] }) },
  })
  try {
    for (const identifier of [1, 2]) {
      await expect(runtime.readPeerArchive(async (open, guard) => {
        const stream = await open()
        await guard()
        await stream.send(Uint8Array.of(identifier))
        return stream.read()
      }, async () => {})).resolves.toEqual(Uint8Array.of(7))
    }
    expect(connectArchive).toHaveBeenCalledExactlyOnceWith("verified-endpoint")
    expect(openStream).toHaveBeenCalledTimes(2)
    expect(send.mock.calls.map(([bytes]) => JSON.parse(new TextDecoder().decode(bytes)).archive)).toEqual([[1], [2]])
    expect(read).toHaveBeenCalledTimes(2)
  } finally { runtime.stop() }
  await vi.waitFor(() => expect(close).toHaveBeenCalledOnce())
})

it("Given one offline peer, when the browser ticks, then a reachable peer can confirm successive batches", async () => {
  const offline = Promise.withResolvers<never>()
  const disconnect = new Error("Offline")
  const report = vi.fn()
  const ackReadLimits: number[] = []
  let checkpoint: Awaited<ReturnType<WorkspaceCheckpointStore["read"]>>
  const send = (device: string, id: string) => ({ type: "sendPeer", endpoint: device, device, id, frame: {} })
  const connect = vi.fn(async (endpoint: string) => {
    if (endpoint === "offline") return offline.promise
    return {
      remoteEndpointId: endpoint,
      async acceptStream() { throw new Error("Unexpected incoming stream") },
      async openStream() {
        let id = ""
        return {
          async send(bytes: Uint8Array) { id = JSON.parse(new TextDecoder().decode(bytes)).id },
          async closeSend() {},
          async read() { return new Uint8Array() },
          async readRaw(maximumBytes = Infinity) {
            ackReadLimits.push(maximumBytes)
            return new TextEncoder().encode(JSON.stringify({ ack: id }))
          },
        }
      },
      async close() {},
    }
  })
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, connect, handshake: () => ({}), onError: report,
    storage: {
      async read() { return checkpoint },
      async compareAndSet(expected, bytes) {
        if (expected !== (checkpoint?.revision ?? 0)) return false
        checkpoint = { revision: Number(expected) + 1, bytes }
        return true
      },
    },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace(_config, _snapshot, previous, request) {
      const { event } = JSON.parse(request)
      const acknowledged: string[] = JSON.parse(previous ?? "[]")
      const effects = []
      if (event?.type === "tickPeers") {
        effects.push(send("offline", "offline-batch"))
        const next = ["first", "second"].find(id => !acknowledged.includes(id))
        if (next) effects.push(send("reachable", next))
      }
      if (event?.type === "peerAck") acknowledged.push(event.id)
      return JSON.stringify({ checkpoint: JSON.stringify(acknowledged), effects, transferAllowed: true,
        peerEndpoints: ["offline", "reachable"] })
    } },
  })
  const first = runtime.dispatch({ type: "tickPeers" }, { project: false })
  try {
    await vi.waitFor(() => expect(checkpoint?.bytes).toBe('["first"]'), { timeout: 250 })
    await runtime.dispatch({ type: "tickPeers" }, { project: false })
    await vi.waitFor(() => expect(checkpoint?.bytes).toBe('["first","second"]'))
    expect(connect.mock.calls.filter(([endpoint]) => endpoint === "offline")).toHaveLength(1)
    expect(ackReadLimits).toEqual([4 * 1024, 4 * 1024])
  } finally { offline.reject(disconnect); await first }
  await vi.waitFor(() => expect(report).toHaveBeenCalledWith(disconnect))
})

it("Given an offline neighbor and a verified sending peer, when receiving a file from that peer, then only dial its endpoint", async () => {
  const descriptor = { blobId: `blake3:${"a".repeat(64)}`, size: 1, mediaType: "text/plain", name: "pending.txt" }
  const connect = vi.fn(async (_endpoint: string): Promise<never> => { throw new Error("Source unavailable") })
  let referenced = true
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, connect, handshake: () => ({}),
    storage: { async read() { return undefined }, async compareAndSet() { return false } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace: (_config, _snapshot, _previous, json) => {
      if (JSON.parse(json).type === "verifyLocalBlobReference" && !referenced) {
        return JSON.stringify({ rejection: "Blob is not referenced by this workspace" })
      }
      return JSON.stringify({ transferAllowed: true, peerEndpoints: ["offline", "sender"] })
    } },
    peerBlobs: {
      connect,
      proofs: {} as NonNullable<ConstructorParameters<typeof BrowserWorkspaceRuntime>[0]["peerBlobs"]>["proofs"],
      signing: async () => ({
        personId: "member", deviceId: "device",
        sign: async payload => ({ payload, signerKeyId: "device", signature: "test" }),
      }),
    },
  })

  const readFrom = async (endpoint: string) => {
    for await (const bytes of runtime.readPeerBlobRange(descriptor, 0, 1, undefined, endpoint)) return bytes
  }
  await expect(readFrom("sender")).rejects.toThrow("No authorized peer")
  expect(connect.mock.calls).toEqual([["sender"]])
  connect.mockClear()
  await expect(readFrom("unknown")).rejects.toThrow("No authorized peer")
  expect(connect).not.toHaveBeenCalled()
  referenced = false
  await expect(readFrom("sender")).rejects.toThrow("Blob is not referenced by this workspace")
  expect(connect).not.toHaveBeenCalled()
})

it("Reuses the authorized file and route across chunks until the workspace revision changes", async () => {
  const descriptor = { blobId: `blake3:${"a".repeat(64)}`, size: 2 * BLOB_CHUNK_BYTES + 1,
    mediaType: "application/octet-stream", name: "attachment" }
  const chunk = encodeBlobProofFrame(Uint8Array.of(7))
  const frames = [chunk, chunk, chunk]
  let revision = 1
  const read = vi.fn(async () => ({ bytes: "checkpoint", revision }))
  const evaluateWorkspace = vi.fn((_config, _snapshot, _previous, json) => {
    expect(JSON.parse(json)).toEqual({ type: "verifyLocalBlobReference", descriptor })
    return JSON.stringify({ transferAllowed: true, peerEndpoints: revision === 1 ? ["sender"] : [] })
  })
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}), clock: () => 1,
    policy: { evaluateWorkspace },
    storage: { read, readRevision: async () => revision, async compareAndSet() { throw new Error("Blob reads must not write") } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    connect: async endpoint => ({
      remoteEndpointId: endpoint,
      async acceptStream() { throw new Error("Unexpected incoming stream") },
      async openStream() {
        return { async send() {}, async closeSend() {}, async read() { throw new Error("Unexpected unbounded read") },
          async readSome(limit) {
            const frame = frames[0]
            if (!frame) return new Uint8Array()
            if (limit >= frame.byteLength) return frames.shift()!
            frames[0] = frame.subarray(limit)
            return frame.subarray(0, limit)
          } }
      },
      async close() {},
    }),
    peerBlobs: {
      proofs: {
        async prepareWorkspaceBlobOutboard() { throw new Error("Unexpected outboard preparation") },
        encodeWorkspaceBlobProof() { throw new Error("Unexpected proof encoding") },
        decodeWorkspaceBlobProof(_descriptor, index) {
          return new Uint8Array(index < 2 ? BLOB_CHUNK_BYTES : 1)
        },
      },
      signing: async () => ({ personId: "member", deviceId: "device",
        sign: async payload => ({ payload, signerKeyId: "device", signature: "test" }) }),
    },
  })
  const source = runtime.readPeerBlobRange(descriptor, 0, descriptor.size)[Symbol.asyncIterator]()
  expect((await source.next()).value).toHaveLength(BLOB_CHUNK_BYTES)
  expect((await source.next()).value).toHaveLength(BLOB_CHUNK_BYTES)
  expect(evaluateWorkspace).toHaveBeenCalledOnce()
  expect(read).toHaveBeenCalledOnce()
  revision++
  await expect(source.next()).rejects.toThrow("No authorized peer")
  expect(evaluateWorkspace).toHaveBeenCalledTimes(2)
  expect(read).toHaveBeenCalledTimes(2)
  expect(frames).toEqual([chunk])
})

it("Fences unrelated departure files and acknowledges an admitted batch only after durable storage", async () => {
  const file = { blobId: `blake3:${"a".repeat(64)}`, size: 3, mediaType: "text/plain", name: "pending.txt" }
  const saved = Promise.withResolvers<void>()
  const putStream = vi.fn(() => saved.promise)
  let allowed = false
  let acknowledged = false
  let revision = 1
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}), clock: () => 1,
    connect: async () => { throw new Error("Unexpected outgoing connection") },
    storage: {
      async read() { return { bytes: "checkpoint", revision } },
      async readRevision() { return revision },
      async compareAndSet() { revision++; return true },
    },
    blobs: { putStream, async readRange() { return undefined } },
    policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
      const request = JSON.parse(json)
      if (request.type === "verifyDepartureBlobs") {
        expect(request.frame.departureBlobs).toEqual([file])
        return JSON.stringify(allowed ? { departureReceipt: false } : { rejection: "File is not referenced" })
      }
      if (request.type === "verifyPeerAccess") return JSON.stringify({ peerDevice: "device", peerPerson: "member" })
      const effects = request.event.type === "peerFrame" ? [{ type: "ackPeer", id: "departure" }] : []
      return JSON.stringify({ checkpoint: "checkpoint", effects })
    } },
  })
  const request = new TextEncoder().encode(JSON.stringify({
    protocol: "meta-mesh-workspace/1", handshake: { workspaceId: "workspace" },
    id: "departure", frame: { departure: {}, departureBlobs: [file] },
  }))
  const peer: MeshConnection = {
    remoteEndpointId: "sender",
    async acceptStream() {
      return { async send() { acknowledged = true }, async closeSend() {}, async read() { return request }, async readRaw() { return request } }
    },
    async openStream() { throw new Error("Unexpected outgoing stream") },
    async close() {},
  }
  await expect(runtime.receivePeer(peer)).rejects.toThrow("File is not referenced")
  expect(putStream).not.toHaveBeenCalled()
  expect(acknowledged).toBe(false)
  allowed = true
  const transfer = runtime.receivePeer(peer)
  await vi.waitFor(() => expect(putStream).toHaveBeenCalledOnce())
  expect(acknowledged).toBe(false)
  saved.resolve()
  await transfer
  expect(acknowledged).toBe(true)
})

it("Given a push waiting for its durable acknowledgement, when the peer stalls, then release the stream for retry", async () => {
  const pending = Promise.withResolvers<never>()
  const reset = vi.fn(async () => {})
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    storage: { async read() { return undefined }, async compareAndSet() { return true } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    connect: async endpoint => ({
      remoteEndpointId: endpoint,
      async acceptStream() { throw new Error("Unexpected incoming stream") },
      async openStream() {
        return { async send() {}, async closeSend() {}, async read() { return new Uint8Array() },
          readRaw: () => pending.promise, reset }
      },
      async close() {},
    }),
    policy: { evaluateWorkspace: () => JSON.stringify({ checkpoint: "", state: null, transferAllowed: true,
      peerEndpoints: ["peer"], effects: [{ type: "sendPeer", endpoint: "peer", device: "peer", id: "batch", frame: {} }] }) },
  })

  vi.useFakeTimers()
  try {
    const result = runtime.flushPeer("peer").catch(error => error)
    const settled = vi.fn()
    void result.then(settled)
    await vi.advanceTimersByTimeAsync(8_000)
    expect(settled).toHaveBeenCalledWith(expect.objectContaining({ message: "Workspace journal acknowledgement timed out" }))
    expect(reset).toHaveBeenCalledOnce()
  } finally {
    pending.reject(new Error("Closed stalled stream"))
    vi.useRealTimers()
  }
})

it("Given two mirror triggers for one workspace, when the first Rusty request is pending, then the second waits without blocking another workspace", async () => {
  const blocked = Promise.withResolvers<Response>()
  const firstFetch = vi.fn().mockImplementationOnce(() => blocked.promise).mockImplementation(async () => Response.json({ objects: [], cursor: 0, hasMore: false }))
  const otherFetch = vi.fn(async () => Response.json({ objects: [], cursor: 0, hasMore: false }))
  const make = (workspace: string, fetch: typeof firstFetch) => {
    let checkpoint = { revision: 1, bytes: "initial" }
    return new BrowserWorkspaceRuntime({ workspace, config: {}, initialSnapshot: {}, handshake: () => ({}),
      connect: async () => { throw new Error("Unexpected peer connection") },
      storage: { async read() { return checkpoint }, async compareAndSet(revision, bytes) {
        if (revision !== checkpoint.revision) return false
        checkpoint = { revision: checkpoint.revision + 1, bytes }; return true
      } },
      blobs: { async putStream() {}, async readRange() { return undefined } },
      rusty: { access: { origin: "https://rusty.example", scopeId: "scope", readToken: "r", writeToken: "w", servicePublicKey: "s", policyRevision: 1 }, fetch },
      policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
        const request = JSON.parse(json), type = request.event?.type ?? request.type
        if (type === "tickMirror") return JSON.stringify({ checkpoint: "scheduled", effects: [{ type: "inventory", after: 0 }] })
        if (type === "inspect") return JSON.stringify({ transferAllowed: true })
        return JSON.stringify({ checkpoint: "checked", effects: [], mirror: { hasPendingReads: false, hasPendingWrites: false, hasPendingBlobs: false } })
      } },
    })
  }
  const first = make("one", firstFetch), second = make("one", firstFetch), other = make("two", otherFetch)
  const left = first.syncMirror(false), right = second.syncMirror(false)
  await vi.waitFor(() => expect(firstFetch).toHaveBeenCalledOnce())
  await expect(other.syncMirror(false)).resolves.toMatchObject({ complete: true })
  expect(firstFetch).toHaveBeenCalledOnce()
  blocked.resolve(Response.json({ objects: [], cursor: 0, hasMore: false }))
  await Promise.all([left, right])
})

it("Given a departure receipt, when storage cannot atomically publish authority, then reject before checkpoint CAS", async () => {
  const compareAndSet = vi.fn(async () => true)
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: { async read() { return { revision: 1, bytes: "before" } }, compareAndSet },
    blobs: { async readRange() { return undefined }, async putStream() {} },
    policy: { evaluateWorkspace() { return JSON.stringify({ checkpoint: "left", effects: [{ type: "authorityChanged", before: {}, after: {}, localRetired: true }] }) } },
  })
  await expect(runtime.dispatch({ type: "peerAck" }, { project: false })).rejects.toThrow(/authority.*atomic/i)
  expect(compareAndSet).not.toHaveBeenCalled()
})

it("Given a verified departure receipt, when the checkpoint advances, then publish its signed authority in the same CAS", async () => {
  const record = { signature: "signed" }, signer = { personId: "member", publicKey: "key", certificates: [] }
  const before = { departures: [] }, after = { departures: [{ record, authority: signer }] }
  const compareAndSet = vi.fn(async () => true)
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: { supportsAuthorityCommit: true, async read() { return { revision: 1, bytes: "before" } }, compareAndSet },
    blobs: { async readRange() { return undefined }, async putStream() {} },
    policy: { evaluateWorkspace() { return JSON.stringify({ checkpoint: "left", effects: [{ type: "departed", record, signer }, { type: "authorityChanged", before, after, localRetired: true }] }) } },
  })
  await runtime.dispatch({ type: "peerAck" }, { project: false })
  expect(compareAndSet).toHaveBeenCalledWith(1, "left", undefined, undefined, undefined, undefined, { before, after, localRetired: true })
})

it("Given a failed departure CAS, when receipt delivery retries, then retain the checkpoint until signed authority commits", async () => {
  const record = { signature: "signed" }, signer = { personId: "member", publicKey: "key", certificates: [] }
  const before = { departures: [] }, after = { departures: [{ record, authority: signer }] }
  let checkpoint = { revision: 1, bytes: "pending" }, authority: unknown, fail = true
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: { supportsAuthorityCommit: true, async read() { return checkpoint }, async compareAndSet(revision, bytes, _projection, _review, _receipt, _ack, departure) {
      if (fail) { fail = false; throw new Error("storage interrupted") }
      if (revision !== checkpoint.revision) return false
      checkpoint = { revision: checkpoint.revision + 1, bytes }; authority = departure; return true
    } },
    blobs: { async readRange() { return undefined }, async putStream() {} },
    policy: { evaluateWorkspace() { return JSON.stringify({ checkpoint: "left", effects: [{ type: "departed", record, signer }, { type: "authorityChanged", before, after, localRetired: true }] }) } },
  })
  await expect(runtime.dispatch({ type: "peerAck" }, { project: false })).rejects.toThrow("storage interrupted")
  expect(checkpoint.bytes).toBe("pending")
  expect(authority).toBeUndefined()
  await runtime.dispatch({ type: "peerAck" }, { project: false })
  expect(checkpoint.bytes).toBe("left")
  expect(authority).toEqual({ before, after, localRetired: true })
})

it("Given an SDK-admitted peer departure, when its checkpoint advances, then publish signed authority in the same CAS before ACK", async () => {
  const record = { signature: "signed" }, signer = { personId: "member", publicKey: "key", certificates: [] }
  const before = { departures: [] }, after = { departures: [{ record, authority: signer }] }
  const compareAndSet = vi.fn(async () => true)
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: { supportsAuthorityCommit: true, async read() { return { revision: 1, bytes: "before" } }, compareAndSet },
    blobs: { async readRange() { return undefined }, async putStream() {} },
    policy: { evaluateWorkspace() { return JSON.stringify({ checkpoint: "next", effects: [{ type: "ackPeer", id: "batch" }, { type: "authorityChanged", before, after, localRetired: false }] }) } },
  })
  await runtime.dispatch({ type: "peerFrame", frame: { departure: { record, authority: signer } } }, { project: false })
  expect(compareAndSet).toHaveBeenCalledWith(1, "next", undefined, undefined, undefined, undefined,
    { before, after, localRetired: false })
})

it("Given an admitted payload route without a host peer projection, when sending, then probe and pass its verified member", async () => {
  const member = { advertisement: { payload: { personId: "person", deviceId: "device" } }, publicKey: "public", grant: { payload: {} } }
  const handshake = { workspaceId: "workspace", peer: member }
  const observed = vi.fn<(peer: WorkspacePayloadPeer, send: SendWorkspacePayload) => Promise<void>>(async () => {})
  let checkpoint = { revision: 1, bytes: "initial" }
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: { localPerson: "owner" }, initialSnapshot: {}, handshake: () => ({}),
    storage: { async read() { return checkpoint }, async compareAndSet(_revision, bytes) { checkpoint = { revision: checkpoint.revision + 1, bytes }; return true } },
    blobs: { async readRange() { return undefined }, async putStream() {} },
    connect: async endpoint => ({ remoteEndpointId: endpoint, async acceptStream() { throw new Error("Unexpected input") },
      async openStream() {
        let payload = false
        return { async send(bytes) { payload = "payload" in JSON.parse(new TextDecoder().decode(bytes)) }, async closeSend() {},
          async read() { throw new Error("Unexpected pairing frame") }, async readRaw() { return new TextEncoder().encode(JSON.stringify(payload ? { ack: 1 } : { handshake })) }, async reset() {} }
      },
      async close() {} }),
    sendPeerPayload: observed,
    policy: { evaluateWorkspace(_config, _snapshot, _previous, request) {
      const input = JSON.parse(request)
      if (input.type === "verifyPeerAccess") return JSON.stringify({ peerDevice: "device", peerPerson: "person", effects: [], transferAllowed: true, peerEndpoints: ["endpoint"] })
      if (input.type === "inspectAuthority") return JSON.stringify({ authority: { currentOwner: { personId: "owner" } } })
      if (input.type === "inspectGrantUpdates") return JSON.stringify({ grantUpdates: [] })
      if (input.type === "inspectSuccession") return JSON.stringify({ succession: { policy: null, votes: [], summary: null } })
      return JSON.stringify({ checkpoint: "next", effects: input.event?.type === "start" ? [{ type: "sendPeerPayload", endpoint: "endpoint", device: "device", person: "person", generation: 1 }] : [], transferAllowed: true, peerEndpoints: ["endpoint"] })
    } },
  })
  await runtime.dispatch({ type: "start" }, { project: false })
  expect(observed).toHaveBeenCalledOnce()
  expect(observed.mock.calls[0]![0]).toEqual({ person: "person", device: "device", member })
})

it("Given an authenticated peer ACK, when its callback runs, then the exact frame coverage was already committed with the checkpoint", async () => {
  const frame = { changes: [[1]], proofs: [] }, hash = "a".repeat(64)
  let checkpoint = { revision: 1, bytes: "initial" }
  let durable: unknown
  const observed = vi.fn(async () => { expect(durable).toEqual({ device: "device", endpoint: "endpoint", frameId: "frame", coveredHashes: [hash] }) })
  const runtime = new BrowserWorkspaceRuntime({ workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    storage: { async read() { return checkpoint }, async compareAndSet(_revision, bytes, _projection, _review, _receipt, ack) {
      checkpoint = { revision: checkpoint.revision + 1, bytes }; if (ack) durable = ack; return true
    } },
    blobs: { async readRange() { return undefined }, async putStream() {} }, onPeerAck: observed,
    connect: async endpoint => ({ remoteEndpointId: endpoint, async acceptStream() { throw new Error("Unexpected input") },
      async openStream() { return { async send() {}, async closeSend() {}, async read() { throw new Error("Unexpected pairing frame") }, async readRaw() { return new TextEncoder().encode('{"ack":"frame"}') }, async reset() {} } }, async close() {} }),
    policy: { evaluateWorkspace(_config, _snapshot, _previous, request) {
      const input = JSON.parse(request)
      if (input.type === "inspectPeerFrame") { expect(input.frame).toEqual(frame); return JSON.stringify({ peerFrameHashes: [hash] }) }
      if (input.type === "inspect") return JSON.stringify({ transferAllowed: true, peerEndpoints: ["endpoint"] })
      return JSON.stringify({ checkpoint: "next", effects: input.event?.type === "start" ? [{ type: "sendPeer", endpoint: "endpoint", device: "device", id: "frame", frame }] : [], transferAllowed: true, peerEndpoints: ["endpoint"] })
    } },
  })
  await runtime.dispatch({ type: "start" }, { project: false })
  expect(observed).toHaveBeenCalledOnce()
})

it("Given a guarded outbox drain and no ready object, when the engine schedules inventory, then do no unrelated network I/O", async () => {
  const fetch = vi.fn(async () => { throw new Error("Drain must not poll") })
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("Unexpected peer connection") },
    storage: { async read() { return { revision: 1, bytes: "initial" } }, async compareAndSet() { return true } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    rusty: { access: { origin: "https://rusty.example", scopeId: "scope", readToken: "reader",
      writeToken: "writer", servicePublicKey: "service", policyRevision: 1 }, fetch },
    policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
      expect(JSON.parse(json).event).toEqual({ type: "tickMirror", send: true })
      return JSON.stringify({ checkpoint: "initial", effects: [{ type: "inventory", after: 12 }], mirror: { hasPendingWrites: false } })
    } },
  })
  await runtime.drainMirrorUpload()
  expect(fetch).not.toHaveBeenCalled()
})

it("notifies invalidation-only hosts across tabs without reading a checkpoint or projecting a board", async () => {
  const channel = new BroadcastChannel(crypto.randomUUID())
  const read = vi.fn(async () => ({ bytes: "{}", revision: 1 }))
  const onInvalidate = vi.fn()
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, handshake: () => ({}), channel, onInvalidate,
    connect: async () => { throw new Error("Unexpected connection") },
    storage: { read, async compareAndSet() { return true } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace() { return JSON.stringify({ checkpoint: "{}", effects: [], state: {} }) } },
  })
  vi.stubGlobal("navigator", { onLine: false })
  try {
    runtime.start()
    channel.dispatchEvent(new MessageEvent("message", { data: { workspace: "workspace" } }))
    await Promise.resolve()
    expect(read).not.toHaveBeenCalled()
    expect(onInvalidate).toHaveBeenCalledOnce()
    runtime.stop()
    channel.dispatchEvent(new MessageEvent("message"))
    expect(onInvalidate).toHaveBeenCalledOnce()
  } finally {
    runtime.stop()
    channel.close()
    vi.unstubAllGlobals()
  }
})
