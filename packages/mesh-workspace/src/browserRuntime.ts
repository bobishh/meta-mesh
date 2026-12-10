import { computeBlobChunkPlan, OpfsBlobCache, BLOB_CHUNK_BYTES, validateBlobDescriptor,
  type BlobDescriptor, type BlobStorage } from "@meta-uber/mesh-blob"
import { encodeBlindBytes, downloadRustyObject, getRustyBlobChunk, inventoryRustyObjects, putRustyBlobChunk, uploadRustyObject,
  type BlindObject, type RustyFetch, type RustyReplicaAccess } from "@meta-uber/mesh-replication"
import type { BlobByteSource } from "@meta-uber/mesh-blob/stream"
import type { MeshConnection, MeshStream } from "@meta-uber/mesh-transport"
import type { WorkspaceRecordSigner } from "./signing"
import type { WorkspaceGrant } from "./index"

const protocol = "meta-mesh-workspace/1"
const maxFrameBytes = 16 * 1024 * 1024
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })

type Checkpoint = { revision: number; bytes: string }
export interface WorkspaceCheckpointStore {
  read(): Promise<Checkpoint | undefined>
  compareAndSet(revision: number, bytes: string): Promise<boolean>
}

/** The object store is created by the application's IndexedDB migration. */
export class IndexedDbWorkspaceCheckpoints implements WorkspaceCheckpointStore {
  constructor(private readonly db: IDBDatabase, private readonly store: string, private readonly workspace: string) {}

  read(): Promise<Checkpoint | undefined> {
    return new Promise((resolve, reject) => {
      const request = this.db.transaction(this.store).objectStore(this.store).get(this.workspace)
      request.onerror = () => reject(request.error)
      request.onsuccess = () => resolve(request.result)
    })
  }

  compareAndSet(revision: number, bytes: string): Promise<boolean> {
    return new Promise((resolve, reject) => {
      const tx = this.db.transaction(this.store, "readwrite", { durability: "strict" })
      const store = tx.objectStore(this.store)
      const request = store.get(this.workspace)
      let matched = false
      tx.oncomplete = () => resolve(matched)
      tx.onabort = () => reject(tx.error ?? new Error("Workspace checkpoint transaction aborted"))
      request.onsuccess = () => {
        const previous: Checkpoint | undefined = request.result
        matched = (previous?.revision ?? 0) === revision
        if (matched && previous?.bytes !== bytes) store.put({ revision: revision + 1, bytes }, this.workspace)
      }
    })
  }
}

type ChangePayload = { kind: "workspace-changes"; version: 1; workspaceId: string; hashes: string[]; personId: string; deviceId: string }
type PreparedCommand = { change: number[]; payload: ChangePayload }
type Effect =
  | { type: "invalidate"; workspace: string }
  | { type: "sendPeer"; endpoint: string; device: string; id: string; frame: unknown }
  | { type: "ackPeer"; id: string }
  | { type: "inventory"; after: number }
  | { type: "getObject"; sequence: number; objectId: string }
  | { type: "putObject"; id: string; object: BlindObject; observedSequence: number }
  | { type: "readLocalBlob"; descriptor: BlobDescriptor; index: number; offset: number; length: number }
  | { type: "putChunk"; descriptor: BlobDescriptor; index: number; objectId: string; bytes: number[] }
  | { type: "getChunk"; descriptor: BlobDescriptor; index: number; objectId: string }
  | { type: "verifiedChunk"; descriptor: BlobDescriptor; index: number; bytes: number[] }
  | { type: "recoverWorkspace"; workspace: string }
  | { type: "provisionKeeper"; keeper: string; workspace: string }
  | { type: "departed"; record: unknown }

export type WorkspaceEvent = { type: string } & Record<string, unknown>
type HostEffect = Extract<Effect, { type: "recoverWorkspace" | "provisionKeeper" | "departed" }>
type WorkspaceResult<S, P> = { checkpoint: string; effects: Effect[]; state: S; publicProjection: P | null;
  rejection: string | null; transferAllowed: boolean; peerEndpoints: string[]; prepared: PreparedCommand | null }

export type WorkspacePolicy = {
  evaluateWorkspace(config: string, initialSnapshot: string, checkpoint: string | undefined, request: string, now: number): string
}

export type BrowserWorkspaceOptions<S> = {
  workspace: string
  policy: WorkspacePolicy
  config: unknown
  initialSnapshot: unknown
  initialProofs?: readonly unknown[]
  storage: WorkspaceCheckpointStore
  blobs: BlobStorage
  connect: (endpoint: string) => Promise<MeshConnection>
  handshake: () => unknown
  rusty?: { access: RustyReplicaAccess; fetch?: RustyFetch }
  clock?: () => number
  channel?: BroadcastChannel
  onProjection?: (state: S) => void
  onEffect?: (effect: HostEffect) => Promise<WorkspaceEvent | undefined>
  onError?: (error: unknown) => void
}

export class BrowserWorkspaceRuntime<S, P = never> {
  private readonly config: string
  private readonly initial: string
  private timer?: ReturnType<typeof setInterval>
  private channel?: BroadcastChannel
  private polling = false

  constructor(private readonly options: BrowserWorkspaceOptions<S>) {
    this.config = JSON.stringify(options.config)
    this.initial = JSON.stringify(options.initialProofs === undefined
      ? options.initialSnapshot
      : { snapshot: options.initialSnapshot, proofs: options.initialProofs })
  }

  static async withOpfs<S, P = never>(options: Omit<BrowserWorkspaceOptions<S>, "blobs">, cacheBytes: number) {
    return new BrowserWorkspaceRuntime<S, P>({ ...options, blobs: await OpfsBlobCache.open(cacheBytes) })
  }

  start(): void {
    if (this.timer !== undefined) return
    this.channel = this.options.channel ?? new BroadcastChannel(`meta-mesh-workspace:${this.options.workspace}`)
    this.channel.addEventListener("message", this.refresh)
    globalThis.document?.addEventListener("visibilitychange", this.poll)
    this.timer = setInterval(this.poll, 1000)
    this.poll()
  }

  stop(): void {
    if (this.timer === undefined) return
    clearInterval(this.timer)
    this.timer = undefined
    globalThis.document?.removeEventListener("visibilitychange", this.poll)
    this.channel?.removeEventListener("message", this.refresh)
    if (!this.options.channel) this.channel?.close()
    this.channel = undefined
  }

  async projection(): Promise<S> { return (await this.inspect()).state }

  async publicProjection(): Promise<P | null> {
    return this.evaluate(await this.options.storage.read(), { type: "inspectPublicProjection" }).publicProjection
  }

  async dispatch(event: WorkspaceEvent): Promise<S> {
    const result = await this.transition(() => ({ type: "dispatch", event }))
    await this.drive(result)
    return result.state
  }

  async submit<C>(command: C, signer: WorkspaceRecordSigner, grant?: WorkspaceGrant, message?: string,
    automationOperation?: unknown): Promise<S> {
    const result = await this.transition(async previous => {
      const { prepared } = this.evaluate(previous, { type: "prepare", command, person: signer.personId,
        device: signer.deviceId, grant, message })
      if (!prepared) throw new Error("Workspace policy did not prepare a command")
      const signed = await signer.sign(prepared.payload)
      return { type: "commit", command, message, frame: { changes: [prepared.change], proofs: [{
        signed, publicKey: signer.publicKey, certificates: signer.certificates, grant, automationOperation,
      }] } }
    })
    await this.drive(result)
    return result.state
  }

  async commitSignedChange(change: Uint8Array, proof: unknown): Promise<S> {
    const request = { type: "commitSignedChange", change: Array.from(change), proof: structuredClone(proof) }
    const result = await this.transition(() => request)
    await this.drive(result)
    return result.state
  }

  /** Serve one authenticated transport stream. Register another stream via the connection listener. */
  async receivePeer(connection: MeshConnection): Promise<void> {
    if (!connection.remoteEndpointId) throw new Error("Workspace connection has no authenticated endpoint")
    const stream = await connection.acceptStream()
    try {
      const request = await this.readFrame(stream) as { protocol: string; handshake: unknown; id: string; frame: unknown }
      if (request.protocol !== protocol) throw new Error("Unexpected workspace RPC protocol")
      const result = await this.transition(() => ({ type: "dispatch", event: { type: "peerFrame",
        endpoint: connection.remoteEndpointId, handshake: request.handshake, id: request.id, frame: request.frame } }))
      const ack = result.effects.find(effect => effect.type === "ackPeer")
      if (!ack) throw new Error("Workspace RPC did not produce a durable ACK")
      await stream.send(encoder.encode(JSON.stringify({ ack: ack.id })))
      await stream.closeSend()
      await this.drive(result)
    } catch (error) {
      await stream.reset?.()
      throw error
    }
  }

  async storeBlob(descriptor: BlobDescriptor, source: BlobByteSource): Promise<void> {
    await this.ensureCurrent()
    await this.options.blobs.putStream(descriptor, source)
    if (this.options.rusty) await this.dispatch({ type: "queueBlob", descriptor })
  }

  readBlobRange(input: BlobDescriptor, offset: number, length: number): AsyncIterable<Uint8Array> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const runtime = this
    return (async function* () {
      await runtime.ensureCurrent()
      const local = await runtime.options.blobs.readRange(descriptor, offset, length)
      if (local) {
        for await (const bytes of local) {
          await runtime.ensureCurrent()
          yield bytes
        }
        return
      }
      for (let index = plan.firstChunk; index < plan.endChunk; index++) {
        const request = await runtime.transition(() => ({ type: "dispatch", event: { type: "readBlobChunk", descriptor, index } }))
        const effect = request.effects.find(effect => effect.type === "getChunk")
        if (!effect) throw new Error("Missing Rusty range download effect")
        const event = await runtime.perform(effect)
        const result = await runtime.transition(() => ({ type: "dispatch", event }))
        const verified = result.effects.find(effect => effect.type === "verifiedChunk")
        if (!verified) throw new Error("Missing verified Rusty chunk")
        const start = index * BLOB_CHUNK_BYTES
        yield Uint8Array.from(verified.bytes.slice(Math.max(0, offset - start), plan.end - start))
      }
    })()
  }

  private evaluate(previous: Checkpoint | undefined, request: unknown): WorkspaceResult<S, P> {
    const result: WorkspaceResult<S, P> = JSON.parse(this.options.policy.evaluateWorkspace(this.config, this.initial,
      previous?.bytes, JSON.stringify(request), this.options.clock?.() ?? Date.now()))
    if (result.rejection) throw new Error(result.rejection)
    return result
  }

  private async transition(request: (previous: Checkpoint | undefined) => unknown | Promise<unknown>): Promise<WorkspaceResult<S, P>> {
    for (;;) {
      const previous = await this.options.storage.read()
      const result = this.evaluate(previous, await request(previous))
      if (await this.options.storage.compareAndSet(previous?.revision ?? 0, result.checkpoint)) return result
    }
  }

  private async inspect(): Promise<WorkspaceResult<S, P>> {
    return this.evaluate(await this.options.storage.read(), { type: "inspect" })
  }

  private async ensureCurrent(endpoint?: string): Promise<void> {
    const current = await this.inspect()
    if (!current.transferAllowed || endpoint && !current.peerEndpoints.includes(endpoint)) {
      throw new Error("Workspace transfer access is fenced")
    }
  }

  private readonly refresh = () => {
    void this.projection().then(state => this.options.onProjection?.(state)).catch(error => this.options.onError?.(error))
  }

  private readonly poll = () => {
    if (this.polling || globalThis.document?.visibilityState === "hidden") return
    this.polling = true
    void this.dispatch({ type: "tick" }).catch(error => this.options.onError?.(error)).finally(() => { this.polling = false })
  }

  private async drive(initial: WorkspaceResult<S, P>): Promise<void> {
    const pending = initial.effects.map(effect => ({ effect, state: initial.state }))
    while (pending.length) {
      const { effect, state } = pending.shift()!
      try {
        if (effect.type === "invalidate") {
          this.channel?.postMessage({ workspace: effect.workspace })
          this.options.onProjection?.(state)
          continue
        }
        const event = await this.perform(effect)
        if (!event) continue
        const result = await this.transition(() => ({ type: "dispatch", event }))
        pending.push(...result.effects.map(effect => ({ effect, state: result.state })))
      } catch (error) { this.options.onError?.(error) }
    }
  }

  private async perform(effect: Effect): Promise<WorkspaceEvent | undefined> {
    switch (effect.type) {
      case "invalidate": case "ackPeer": case "verifiedChunk": return
      case "recoverWorkspace": case "provisionKeeper": case "departed": return this.options.onEffect?.(effect)
    }
    await this.ensureCurrent()
    switch (effect.type) {
      case "sendPeer": {
        const connection = await this.options.connect(effect.endpoint)
        await this.ensureCurrent(effect.endpoint)
        if (connection.remoteEndpointId !== effect.endpoint) throw new Error("Workspace peer endpoint mismatch")
        const stream = await connection.openStream()
        try {
          await stream.send(encoder.encode(JSON.stringify({ protocol, handshake: this.options.handshake(), id: effect.id, frame: effect.frame })))
          await stream.closeSend()
          const { ack } = await this.readFrame(stream) as { ack: string }
          if (ack !== effect.id) throw new Error("Workspace ACK does not match batch")
          return { type: "peerAck", device: effect.device, endpoint: effect.endpoint, id: effect.id }
        } catch (error) {
          await stream.reset?.()
          throw error
        }
      }
      case "readLocalBlob": {
        const source = await this.options.blobs.readRange(effect.descriptor, effect.offset, effect.length)
        if (!source) throw new Error("Local verified blob unavailable")
        const bytes = []
        for await (const part of source) {
          for (const byte of part) bytes.push(byte)
          if (bytes.length > effect.length) throw new Error("Local blob range exceeds its bound")
        }
        return { type: "blobPlaintext", descriptor: effect.descriptor, index: effect.index, bytes }
      }
    }
    if (!this.options.rusty) throw new Error("Rusty workspace client unavailable")
    const { access, fetch: fetcher } = this.options.rusty
    switch (effect.type) {
      case "inventory": return { type: "mirrorInventory", after: effect.after,
        entries: (await inventoryRustyObjects(access, effect.after, fetcher)).objects }
      case "getObject": return { type: "mirrorObject", sequence: effect.sequence,
        object: await downloadRustyObject(access, effect.objectId, fetcher) }
      case "putObject":
        await uploadRustyObject(access, effect.object, encodeBlindBytes(crypto.getRandomValues(new Uint8Array(24))), effect.observedSequence, fetcher)
        return { type: "mirrorStored", id: effect.id }
      case "putChunk":
        await putRustyBlobChunk(access, effect.objectId, Uint8Array.from(effect.bytes), fetcher)
        return { type: "blobStored", blobId: effect.descriptor.blobId, index: effect.index, objectId: effect.objectId }
      case "getChunk": {
        const ciphertext = await getRustyBlobChunk(access, effect.objectId, fetcher)
        if (!ciphertext) throw new Error("Rusty blob chunk unavailable")
        return { type: "blobCiphertext", descriptor: effect.descriptor, index: effect.index, bytes: Array.from(ciphertext) }
      }
    }
  }

  private async readFrame(stream: MeshStream): Promise<unknown> {
    if (!stream.readRaw) throw new Error("Workspace RPC requires bounded raw streams")
    return JSON.parse(decoder.decode(await stream.readRaw(maxFrameBytes)))
  }
}
