import { computeBlobChunkPlan, OpfsBlobCache, BLOB_CHUNK_BYTES, signBlobRange, validateBlobDescriptor,
  type BlobDescriptor, type BlobStorage } from "@meta-uber/mesh-blob"
import { downloadRustyObject, getRustyBlobChunk, inventoryRustyObjects, putRustyBlobChunk, RustyResponseError, rustyObjectId, uploadRustyObject,
  verifyRustyStorageReceipt, type BlindObject, type RustyFetch, type RustyReplicaAccess, type RustyStorageReceipt } from "@meta-uber/mesh-replication"
import type { BlobByteSource } from "@meta-uber/mesh-blob/stream"
import { isMeshNetworkFailure, type MeshConnection, type MeshStream } from "@meta-uber/mesh-transport"
import type { WorkspaceRecordSigner } from "./signing"
import type { WorkspaceGrant } from "./index"
import { prepareWorkspaceBlobOutboard, receiveWorkspaceBlobRange, sendWorkspaceBlobRange,
  type PeerBlobRange, type WorkspacePeerBlobAccess } from "./workspaceBlobTransfer"
export type { WorkspacePeerBlobAccess } from "./workspaceBlobTransfer"

const protocol = "meta-mesh-workspace/1"
const maxFrameBytes = 16 * 1024 * 1024
const maxPeerAckBytes = 4 * 1024
const peerAckTimeoutMs = 8_000
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })
const peerPrefix = encoder.encode(`{"protocol":"${protocol}"`)

type Checkpoint = { revision: number | string; bytes: string; configuration?: string }
export type WorkspaceHistoryBaseline = { signed: string; document: string; objects: Record<string, string> }
export type WorkspaceCheckpointProjection = { bytes: Uint8Array; heads: string[]; state: unknown;
  historyLineage?: WorkspaceHistoryBaseline[] }
export interface WorkspaceCheckpointStore {
  read(): Promise<Checkpoint | undefined>
  /** Replace the checkpoint only while its captured durable revision is current. */
  compareAndSet(revision: Checkpoint["revision"], bytes: string, projection?: WorkspaceCheckpointProjection): Promise<boolean>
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

  compareAndSet(revision: Checkpoint["revision"], bytes: string): Promise<boolean> {
    return new Promise((resolve, reject) => {
      const tx = this.db.transaction(this.store, "readwrite", { durability: "strict" })
      const store = tx.objectStore(this.store)
      const request = store.get(this.workspace)
      let matched = false
      tx.oncomplete = () => resolve(matched)
      tx.onabort = () => reject(tx.error ?? new Error("Workspace checkpoint transaction aborted"))
      request.onsuccess = () => {
        const previous: { revision: number; bytes: string } | undefined = request.result
        matched = (previous?.revision ?? 0) === revision
        if (matched && previous?.bytes !== bytes) store.put({ revision: (previous?.revision ?? 0) + 1, bytes }, this.workspace)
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
  | { type: "putObject"; id: string; object: BlindObject; observedSequence: number; changeHashes: string[] }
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
  rejection: string | null; transferAllowed: boolean; peerEndpoints: string[]; prepared: PreparedCommand | null; editorDocument?: number[]; editorHeads?: string[];
  editorProofs?: unknown[]; historyLineage?: WorkspaceHistoryBaseline[];
  historyBaselineId?: string | null;
  mirror?: { hasPendingReads: boolean; hasPendingWrites: boolean; hasPendingBlobs: boolean;
    uploadedBlobs?: string[]; archiveRoute?: string } | null; peerBatch?: PeerBatch }

type PeerBatch = { id: string; frame: unknown }
type PeerRequest = { protocol: string; handshake: { workspaceId: string } } & (PeerBatch | { after: string | null } | PeerBlobRange)
type PeerPullResponse = { handshake: unknown; batch: PeerBatch | null }
type PeerStreamFrame = { stream: MeshStream; frame: Uint8Array }

/** Classify the first stream on hosts that also accept enrollment frames. */
export async function readWorkspacePeerOrPairing(connection: MeshConnection): Promise<PeerStreamFrame & { workspacePeer: boolean }> {
  const stream = await connection.acceptStream()
  if (!stream.readPairingOrRawPrefix) throw new Error("Bounded workspace ingress is unavailable")
  const frame = await stream.readPairingOrRawPrefix(peerPrefix, maxFrameBytes)
  return { stream, frame, workspacePeer: peerPrefix.every((byte, index) => frame[index] === byte) }
}

export type WorkspacePolicy = {
  evaluateWorkspace(config: string, initialSnapshot: string, checkpoint: string | undefined, request: string, now: number): string | Promise<string>
}

type RustyWorkspaceMirror = {
  access: RustyReplicaAccess
  fetch?: RustyFetch
  objects?: {
    inventory: typeof inventoryRustyObjects
    download: typeof downloadRustyObject
    upload: typeof uploadRustyObject
  }
  /** Called after verifying the signed receipt and before clearing the durable outbox. */
  storeReceipt?: (delivery: { receipt: RustyStorageReceipt; object: BlindObject; requestId: string;
    changeHashes: readonly string[] }) => Promise<void>
}

export type BrowserWorkspaceOptions<S> = {
  workspace: string
  policy: WorkspacePolicy
  config: unknown
  initialSnapshot: unknown
  initialProofs?: readonly unknown[]
  storage: WorkspaceCheckpointStore
  blobs: BlobStorage
  peerBlobs?: WorkspacePeerBlobAccess
  connect: (endpoint: string) => Promise<MeshConnection>
  handshake: () => unknown
  rusty?: RustyWorkspaceMirror
  pollPeersOnly?: boolean
  projectEditor?: boolean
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
  private readonly scheduledPeerSends = new Set<string>()
  private readonly blobOutboards = new Map<string, Uint8Array>()
  private activeBlobTransfers = 0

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

  async editableDocument(): Promise<Uint8Array> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectEditor" })
    if (!result.editorDocument) throw new Error("Workspace policy did not provide the editable document")
    return Uint8Array.from(result.editorDocument)
  }

  async editableEvidence(): Promise<{ document: Uint8Array; proofs: unknown[]; historyBaselineId?: string }> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectEditorEvidence" })
    if (!result.editorDocument || !result.editorProofs) throw new Error("Workspace policy did not provide editable evidence")
    return { document: Uint8Array.from(result.editorDocument), proofs: result.editorProofs,
      historyBaselineId: result.historyBaselineId ?? undefined }
  }

  async historyLineage(): Promise<WorkspaceHistoryBaseline[]> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectHistoryLineage" })
    if (!result.historyLineage) throw new Error("Workspace policy did not provide the archive lineage")
    return result.historyLineage
  }

  async verifyArchivedFrontier(baseline: string, heads: readonly string[]): Promise<void> {
    await this.evaluate(await this.options.storage.read(), { type: "verifyArchivedFrontier", baseline, heads })
  }

  async publicProjection(): Promise<P | null> {
    return (await this.evaluate(await this.options.storage.read(), { type: "inspectPublicProjection" })).publicProjection
  }

  async dispatch(event: WorkspaceEvent): Promise<S> {
    const result = await this.transition(() => ({ type: "dispatch", event }))
    if (event.type === "tickPeers") {
      result.effects = result.effects.filter(effect => {
        if (effect.type !== "sendPeer") return true
        this.startScheduledPeerSend(result, effect)
        return false
      })
    }
    await this.drive(result)
    return result.state
  }

  private startScheduledPeerSend(result: WorkspaceResult<S, P>, effect: Extract<Effect, { type: "sendPeer" }>) {
    // Let polling continue while a device is offline. Its next batch still
    // waits for a new tick after this attempt records its durable ACK or fails.
    if (this.scheduledPeerSends.has(effect.device)) return
    this.scheduledPeerSends.add(effect.device)
    void this.drive({ ...result, effects: [effect] })
      .finally(() => { this.scheduledPeerSends.delete(effect.device) })
      .catch(() => {})
  }

  /** One bounded pass over the configured Rusty scope. */
  async syncMirror(send = true) {
    let checked = false
    let complete = false
    let archive: { baselineId: string; route: string } | undefined
    const unavailableBlobs = new Set<string>()
    for (let batch = 0; batch < 16; batch++) {
      const scheduled = await this.transition(() => ({ type: "dispatch", event: { type: "tickMirror", send } }))
      const completed = await this.drive(scheduled, true, unavailableBlobs)
      const { mirror: status, historyBaselineId } = await this.inspect()
      archive = historyBaselineId && status?.archiveRoute ? { baselineId: historyBaselineId, route: status.archiveRoute } : undefined
      if (!status || !completed.length) break
      const empty = completed.some(event => event.type === "mirrorInventory" && Array.isArray(event.entries) && !event.entries.length)
      checked = empty && !status.hasPendingReads
      complete = checked && (!send || !status.hasPendingWrites)
      if (complete && (!send || !status.hasPendingBlobs || unavailableBlobs.size)) break
      if (empty && completed.length === 1) break
    }
    return { checked, complete, unavailableBlobs, archive }
  }

  async confirmedMirrorBlobs(): Promise<ReadonlySet<string>> {
    return new Set((await this.inspect()).mirror?.uploadedBlobs)
  }

  async submit<C>(command: C, signer: WorkspaceRecordSigner, grant?: WorkspaceGrant, message?: string,
    automationOperation?: unknown): Promise<S> {
    const result = await this.transition(async previous => {
      const { prepared } = await this.evaluate(previous, { type: "prepare", command, person: signer.personId,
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

  /** Fetch retained batches over the signed route, including when the local journal is empty. */
  async pullPeer(endpoint: string): Promise<void> {
    await this.ensureCurrent(endpoint)
    const connection = await this.options.connect(endpoint)
    if (connection.remoteEndpointId !== endpoint) throw new Error("Workspace peer endpoint mismatch")
    let after: string | null = null
    for (;;) {
      await this.ensureCurrent(endpoint)
      const { batch, handshake }: PeerPullResponse = await this.peerRequest(connection, { after })
      if (batch === null) {
        await this.dispatch({ type: "peerRoute", endpoint, handshake })
        return
      }
      if (typeof batch?.id !== "string" || after !== null && batch.id <= after) {
        throw new Error("Workspace peer cursor did not advance")
      }
      await this.dispatch({ type: "peerFrame", endpoint, handshake, id: batch.id, frame: batch.frame })
      after = batch.id
    }
  }

  /** Drain this peer's outbox. Success requires each batch's durable remote ACK. */
  async flushPeer(endpoint: string): Promise<void> {
    for (;;) {
      const next = await this.transition(() => ({ type: "dispatch", event: { type: "flushPeer", endpoint } }))
      if (!next.effects.length) return
      await this.drive(next, true)
    }
  }

  /** Serve one authenticated transport stream. Register another stream via the connection listener. */
  async receivePeer(connection: MeshConnection): Promise<void> {
    return BrowserWorkspaceRuntime.receiveRoutedPeer(connection, workspace => workspace === this.options.workspace ? this : undefined)
  }

  /** Read the routing key once. The selected engine admits the signed peer against the authenticated endpoint. */
  static async receiveRoutedPeer<S, P>(connection: MeshConnection,
    findWorkspace: (workspace: string) => BrowserWorkspaceRuntime<S, P> | undefined | Promise<BrowserWorkspaceRuntime<S, P> | undefined>,
    initial?: PeerStreamFrame): Promise<void> {
    if (!connection.remoteEndpointId) throw new Error("Workspace connection has no authenticated endpoint")
    const stream = initial?.stream ?? await connection.acceptStream()
    try {
      const request = (initial ? JSON.parse(decoder.decode(initial.frame)) : await readFrame(stream)) as PeerRequest
      const workspace = request?.handshake?.workspaceId
      if (request?.protocol !== protocol || typeof workspace !== "string" || !workspace) {
        throw new Error("Unexpected workspace RPC protocol")
      }
      const runtime = await findWorkspace(workspace)
      if (runtime?.options.workspace !== workspace) throw new Error("Workspace is unavailable on this peer")
      if ("range" in request) {
        await runtime.servePeerBlobRange(connection.remoteEndpointId, request.handshake, request, stream)
        return
      }
      if ("after" in request) {
        if (request.after !== null && typeof request.after !== "string") throw new Error("Invalid workspace peer cursor")
        if (request.after === null) {
          await runtime.dispatch({ type: "peerRoute", endpoint: connection.remoteEndpointId, handshake: request.handshake })
        }
        const { peerBatch } = await runtime.evaluate(await runtime.options.storage.read(), { type: "inspectPeerBatch",
          endpoint: connection.remoteEndpointId, handshake: request.handshake, after: request.after })
        await stream.send(encoder.encode(JSON.stringify({ handshake: runtime.options.handshake(), batch: peerBatch ?? null })))
        await stream.closeSend()
        return
      }
      const result = await runtime.transition(() => ({ type: "dispatch", event: { type: "peerFrame",
        endpoint: connection.remoteEndpointId, handshake: request.handshake, id: request.id, frame: request.frame } }))
      const ack = result.effects.find(effect => effect.type === "ackPeer")
      if (!ack) throw new Error("Workspace RPC did not produce a durable ACK")
      await stream.send(encoder.encode(JSON.stringify({ ack: ack.id })))
      await stream.closeSend()
      await runtime.drive(result)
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

  private async servePeerBlobRange(endpoint: string, handshake: unknown, wire: PeerBlobRange, stream: MeshStream): Promise<void> {
    const access = this.options.peerBlobs
    if (!access || this.activeBlobTransfers >= 4) throw new Error("Workspace blob service is unavailable")
    const descriptor = { ...validateBlobDescriptor(wire.descriptor) }
    const range = structuredClone(wire.range)
    let revision: Checkpoint["revision"] | undefined
    let checkedAt = -Infinity
    const ensureCurrent = async () => {
      const current = await this.options.storage.read()
      const now = this.options.clock?.() ?? Date.now()
      if (current?.revision === revision && now - checkedAt < 1_000) return
      await this.evaluate(current, { type: "verifyPeerBlobRange", endpoint, handshake, descriptor, range })
      const reference = await access.resolve(descriptor.blobId)
      if (reference?.blobId !== descriptor.blobId || reference.size !== descriptor.size) {
        throw new Error("Blob is not referenced by this workspace")
      }
      if ((await this.options.storage.read())?.revision !== current?.revision) throw new Error("Workspace changed during blob authorization")
      revision = current?.revision
      checkedAt = now
    }
    this.activeBlobTransfers++
    try {
      await ensureCurrent()
      const outboard = this.blobOutboards.get(descriptor.blobId) ??
        await prepareWorkspaceBlobOutboard(descriptor, this.options.blobs, access.proofs, ensureCurrent)
      this.blobOutboards.delete(descriptor.blobId)
      this.blobOutboards.set(descriptor.blobId, outboard)
      if (this.blobOutboards.size > 4) this.blobOutboards.delete(this.blobOutboards.keys().next().value!)
      await sendWorkspaceBlobRange(stream, { descriptor, range }, this.options.blobs, access.proofs, outboard, ensureCurrent)
    } finally {
      this.activeBlobTransfers--
    }
  }

  async *readPeerBlobRange(input: BlobDescriptor, offset: number, length: number,
    ensureCallerCurrent: () => void | Promise<void> = () => {}, sourceEndpoint?: string): BlobByteSource {
    const access = this.options.peerBlobs
    const descriptor = { ...validateBlobDescriptor(input) }
    const { end } = computeBlobChunkPlan(descriptor.size, offset, length)
    if (!length) return
    if (!access) throw new Error("Workspace peer blob access is unavailable")
    const value = JSON.stringify(descriptor)
    const failures: unknown[] = []
    let cursor = offset
    const endpoints = (await this.inspect()).peerEndpoints.filter(endpoint => sourceEndpoint === undefined || endpoint === sourceEndpoint)
    const retried = new Set<string>()
    for (const endpoint of endpoints) {
      const ensureCurrent = async () => {
        await ensureCallerCurrent()
        await this.ensureCurrent(endpoint)
      }
      let stream: MeshStream | undefined
      let dedicatedConnection: MeshConnection | undefined
      let ended = false
      try {
        await ensureCurrent()
        const reference = await access.resolve(descriptor.blobId)
        if (reference?.blobId !== descriptor.blobId || reference.size !== descriptor.size) throw new Error("Blob is not referenced by this workspace")
        const signer = await access.signing(descriptor)
        const range = await signBlobRange(signer, this.options.workspace, descriptor.blobId, cursor, end - cursor, this.options.clock?.())
        await ensureCurrent()
        const connection = await (access.connect ? access.connect(endpoint) : this.options.connect(endpoint))
        if (access.connect) dedicatedConnection = connection
        if (connection.remoteEndpointId !== endpoint) throw new Error("Workspace peer endpoint mismatch")
        stream = await connection.openStream()
        await stream.send(encoder.encode(JSON.stringify({ protocol, handshake: this.options.handshake(), descriptor, range })))
        await stream.closeSend()
        for await (const bytes of receiveWorkspaceBlobRange(stream, descriptor, cursor, end - cursor,
          (index, proof) => access.proofs.decodeWorkspaceBlobProof(value, index, proof), ensureCurrent)) {
          cursor += bytes.byteLength
          yield bytes
        }
        ended = true
        return
      } catch (error) {
        await ensureCallerCurrent()
        failures.push(error)
        if (isMeshNetworkFailure(error) && !retried.has(endpoint)) {
          retried.add(endpoint)
          endpoints.push(endpoint)
        }
      } finally {
        if (!ended) await stream?.reset?.().catch(() => undefined)
        await dedicatedConnection?.close().catch(() => undefined)
      }
    }
    throw new AggregateError(failures, "No authorized peer supplied the requested blob range")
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
      let cursor = offset
      try {
        if (!length) return
        if (!runtime.options.rusty) throw new Error("Workspace has no Rusty mirror")
        for (let index = plan.firstChunk; index < plan.endChunk; index++) {
          const request = await runtime.transition(() => ({ type: "dispatch", event: { type: "readBlobChunk", descriptor, index } }))
          const effect = request.effects.find(effect => effect.type === "getChunk")
          if (!effect) throw new Error("Missing Rusty range download effect")
          const event = await runtime.perform(effect)
          const result = await runtime.transition(() => ({ type: "dispatch", event }))
          const verified = result.effects.find(effect => effect.type === "verifiedChunk")
          if (!verified) throw new Error("Missing verified Rusty chunk")
          const start = index * BLOB_CHUNK_BYTES
          const bytes = Uint8Array.from(verified.bytes.slice(Math.max(0, cursor - start), plan.end - start))
          await runtime.ensureCurrent()
          cursor += bytes.byteLength
          yield bytes
        }
      } catch (error) {
        if (!runtime.options.peerBlobs) throw error
        yield* runtime.readPeerBlobRange(descriptor, cursor, plan.end - cursor)
      }
    })()
  }

  private async evaluate(previous: Checkpoint | undefined, request: unknown): Promise<WorkspaceResult<S, P>> {
    const result: WorkspaceResult<S, P> = JSON.parse(await this.options.policy.evaluateWorkspace(previous?.configuration ?? this.config, this.initial,
      previous?.bytes, JSON.stringify(request), this.options.clock?.() ?? Date.now()))
    if (result.rejection) throw new Error(result.rejection)
    return result
  }

  private async transition(request: (previous: Checkpoint | undefined) =>
    ({ type: string } & Record<string, unknown>) | Promise<{ type: string } & Record<string, unknown>>): Promise<WorkspaceResult<S, P>> {
    for (;;) {
      const previous = await this.options.storage.read()
      const next = await request(previous)
      const result = await this.evaluate(previous, this.options.projectEditor && next.type === "dispatch"
        ? { ...next, includeEditorDocument: true } : next)
      const projection = result.editorDocument && result.editorHeads
        ? { bytes: Uint8Array.from(result.editorDocument), heads: result.editorHeads, state: result.state,
          historyLineage: result.historyLineage }
        : undefined
      if (await this.options.storage.compareAndSet(previous?.revision ?? 0, result.checkpoint, projection)) return result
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
    void this.dispatch({ type: this.options.pollPeersOnly ? "tickPeers" : "tick" })
      .catch(error => this.options.onError?.(error)).finally(() => { this.polling = false })
  }

  private async drive(initial: WorkspaceResult<S, P>, strict = false,
    unavailableBlobs?: Set<string>): Promise<WorkspaceEvent[]> {
    const completed: WorkspaceEvent[] = []
    const pending = initial.effects.map(effect => ({ effect, state: initial.state }))
    while (pending.length) {
      const { effect, state } = pending.shift()!
      const upload = effect.type === "readLocalBlob" || effect.type === "putChunk" ? effect.descriptor.blobId : undefined
      if (upload && unavailableBlobs?.has(upload)) continue
      try {
        if (effect.type === "invalidate") {
          this.channel?.postMessage({ workspace: effect.workspace })
          this.options.onProjection?.(state)
          continue
        }
        const event = await this.perform(effect)
        if (!event) continue
        const result = await this.transition(() => ({ type: "dispatch", event }))
        completed.push(event)
        pending.push(...result.effects.map(effect => ({ effect, state: result.state })))
      } catch (error) {
        if (upload && unavailableBlobs) unavailableBlobs.add(upload)
        else if (strict) throw error
        else this.options.onError?.(error)
      }
    }
    return completed
  }

  private async peerRequest<T>(connection: MeshConnection, request: PeerBatch | { after: string | null }): Promise<T> {
    const stream = await connection.openStream()
    try {
      await stream.send(encoder.encode(JSON.stringify({ protocol, handshake: this.options.handshake(), ...request })))
      await stream.closeSend()
      // Pushes return only the durable batch ID. A full-size ACK reservation
      // can block an incoming batch on the same endpoint's ingress budget.
      return await ("id" in request ? readPeerAcknowledgement(stream) : readFrame(stream)) as T
    } catch (error) {
      await stream.reset?.()
      throw error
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
        const { ack } = await this.peerRequest<{ ack: string }>(connection, { id: effect.id, frame: effect.frame })
        if (ack !== effect.id) throw new Error("Workspace ACK does not match batch")
        return { type: "peerAck", device: effect.device, endpoint: effect.endpoint, id: effect.id }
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
    const { access, fetch: fetcher, objects, storeReceipt } = this.options.rusty
    switch (effect.type) {
      case "inventory": return { type: "mirrorInventory", after: effect.after,
        entries: (await (objects?.inventory ?? inventoryRustyObjects)(access, effect.after, fetcher)).objects }
      case "getObject": return { type: "mirrorObject", sequence: effect.sequence,
        object: await (objects?.download ?? downloadRustyObject)(access, effect.objectId, fetcher) }
      case "putObject": {
        const requestId = await rustyObjectId(effect.object)
        let receipt: RustyStorageReceipt
        try {
          receipt = await (objects?.upload ?? uploadRustyObject)(access, effect.object, requestId, effect.observedSequence, fetcher)
        } catch (error) {
          if (error instanceof RustyResponseError && error.status === 409 && error.code === "checkpoint_generation_required") {
            return { type: "mirrorWriteRejected", id: effect.id }
          }
          throw error
        }
        if (objects) await verifyRustyStorageReceipt(receipt, access, effect.object, requestId)
        await storeReceipt?.({ receipt, object: effect.object, requestId, changeHashes: effect.changeHashes })
        return { type: "mirrorStored", id: effect.id }
      }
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

}

async function readFrame(stream: MeshStream, maximumBytes = maxFrameBytes): Promise<unknown> {
  if (!stream.readRaw) throw new Error("Workspace RPC requires bounded raw streams")
  return JSON.parse(decoder.decode(await stream.readRaw(maximumBytes)))
}

async function readPeerAcknowledgement(stream: MeshStream): Promise<unknown> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("Workspace journal acknowledgement timed out")), peerAckTimeoutMs)
  })
  try { return await Promise.race([readFrame(stream, maxPeerAckBytes), deadline]) }
  finally { clearTimeout(timer) }
}
