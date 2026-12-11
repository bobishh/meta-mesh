import { expect, it, vi } from "vitest"
import { BrowserWorkspaceRuntime, type WorkspaceCheckpointStore } from "./browserRuntime"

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
  const first = runtime.dispatch({ type: "tickPeers" })
  try {
    await vi.waitFor(() => expect(checkpoint?.bytes).toBe('["first"]'), { timeout: 250 })
    await runtime.dispatch({ type: "tickPeers" })
    await vi.waitFor(() => expect(checkpoint?.bytes).toBe('["first","second"]'))
    expect(connect.mock.calls.filter(([endpoint]) => endpoint === "offline")).toHaveLength(1)
    expect(ackReadLimits).toEqual([4 * 1024, 4 * 1024])
  } finally { offline.reject(disconnect); await first }
  await vi.waitFor(() => expect(report).toHaveBeenCalledWith(disconnect))
})

it("Given an offline neighbor and a verified sending peer, when receiving a file from that peer, then only dial its endpoint", async () => {
  const descriptor = { blobId: `blake3:${"a".repeat(64)}`, size: 1, mediaType: "text/plain", name: "pending.txt" }
  const connect = vi.fn(async (_endpoint: string): Promise<never> => { throw new Error("Source unavailable") })
  const runtime = new BrowserWorkspaceRuntime({
    workspace: "workspace", config: {}, initialSnapshot: {}, connect, handshake: () => ({}),
    storage: { async read() { return undefined }, async compareAndSet() { return false } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    policy: { evaluateWorkspace: () => JSON.stringify({ transferAllowed: true, peerEndpoints: ["offline", "sender"] }) },
    peerBlobs: {
      connect,
      resolve: async () => descriptor,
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
