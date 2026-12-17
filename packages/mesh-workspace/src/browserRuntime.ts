import { canonicalizeJson } from "@meta-uber/mesh-identity"
import { computeBlobChunkPlan, OpfsBlobCache, RustyBlobReader, BLOB_CHUNK_BYTES, signBlobRange, validateBlobDescriptor,
  type BlobDescriptor, type BlobStorage } from "@meta-uber/mesh-blob"
import { downloadRustyObject, getRustyBlobChunk, inventoryRustyObjects, putRustyBlobChunk, RustyResponseError, uploadRustyObject,
  type BlindObject, type RustyFetch, type RustyReplicaAccess, type RustyStorageReceipt } from "@meta-uber/mesh-replication"
import type { BlobByteSource } from "@meta-uber/mesh-blob/stream"
import { isMeshNetworkFailure, MeshNetworkError, type MeshConnection, type MeshStream } from "@meta-uber/mesh-transport"
import type { WorkspaceRecordSigner } from "./signing"
import { verifyWorkspaceMemberBundle, verifyWorkspaceDeparture, type WorkspaceDeparture, type WorkspaceAuthority } from "./index"
import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"
import type { WorkspaceGrant, WorkspaceMemberBundle, WorkspaceOwnershipTransfer, WorkspaceSuccessionClaim, WorkspaceSuccessionPolicy, WorkspaceSuccessionVote } from "./index"
import { prepareWorkspaceBlobOutboard, receiveWorkspaceBlobRange, sendWorkspaceBlobRange,
  type PeerBlobRange, type WorkspacePeerBlobAccess } from "./workspaceBlobTransfer"
export type { WorkspacePeerBlobAccess } from "./workspaceBlobTransfer"

import { workspaceArchiveAddresses, fetchArchivedEntityEvidence, type WorkspaceArchiveRead } from "./archiveQueries"
import { readSamePersonReceiptPlan, verifyPortableSamePersonProof, verifyStoredSamePersonReceipt,
  type SamePersonReceiptPlan } from "./samePersonReceipt"
const protocol = "meta-mesh-workspace/1"
export const workspacePeerCapabilities = ["workspace-engine-v1", "device-revocation-v1"] as const
export const workspacePayloadCapability = "workspace-peer-payload-v1"
const maxFrameBytes = 16 * 1024 * 1024
const maxPeerAckBytes = 4 * 1024
const maxArchiveRequestBytes = 5 * 1024
const peerAckTimeoutMs = 8_000
const peerProbeIntervalMs = 10_000
const probeTimeoutMs = 5_000
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })
const peerPrefix = encoder.encode(`{"protocol":"${protocol}"`)

type Checkpoint = { revision: number | string; bytes: string; configuration?: string; authorityFingerprint?: string }
export type VerifiedMirrorReceipt = { receipt: RustyStorageReceipt; object: BlindObject; requestId: string; coveredHashes: string[] }
export type VerifiedPeerAck = { device: string; endpoint: string; frameId: string; coveredHashes: string[] }
export type WorkspaceHistoryBaseline = { signed: string; document: string; objects: Record<string, string> }
export type WorkspaceArchivedChange = { hash: string; historyEpoch: number; observation: { type: "admitted" | "pending" | "quarantined" };
  metadata?: { time: number; actor: string; action: string; entityIds: string[]; personId?: string | null; deviceId?: string | null; message?: string | null; imported?: boolean } }
export type WorkspaceCheckpointProjection = { bytes: Uint8Array; heads: string[]; state: unknown;
  historyBaselineId?: string; archiveRequired?: boolean }
export type WorkspaceAuthorityCommit = { before?: unknown; after?: unknown; localRetired?: boolean; grantUpdate?: { previous: WorkspaceGrant; grant: WorkspaceGrant } }
export type WorkspaceSuccessionSummary = { successorPersonId: string | null; eligibleEditorPersonIds: string[];
  votes: Array<{ voterPersonId: string; candidatePersonId: string }>; quorum: number; conflicted: boolean }
export interface WorkspaceCheckpointStore {
  /** Store commits signed departure authority and the checkpoint in one durable revision. */
  supportsAuthorityCommit?: true
  read(): Promise<Checkpoint | undefined>
  /** Read the durable revision without materializing the checkpoint. */
  readRevision?(): Promise<Checkpoint["revision"] | undefined>
  /** Changes when the admitted references or effective authority change. */
  readBlobAccessRevision?(): Promise<string | undefined>
  /** Replace the checkpoint only while its captured durable revision is current. */
  compareAndSet(revision: Checkpoint["revision"], bytes: string, projection?: WorkspaceCheckpointProjection,
    reviewPending?: boolean, receipt?: VerifiedMirrorReceipt, peerAck?: VerifiedPeerAck, authority?: WorkspaceAuthorityCommit): Promise<boolean>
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
  | { type: "sendPeerPayload"; endpoint: string; device: string; person: string; generation: number }
  | { type: "ackPeer"; id: string; authors?: [personId: string, deviceId: string][] }
  | { type: "inventory"; after: number }
  | { type: "getObject"; sequence: number; objectId: string }
  | { type: "putObject"; id: string; object: BlindObject; observedSequence: number }
  | { type: "readLocalBlob"; descriptor: BlobDescriptor; index: number; offset: number; length: number }
  | { type: "putChunk"; descriptor: BlobDescriptor; index: number; objectId: string; bytes: number[] }
  | { type: "recoverWorkspace"; workspace: string }
  | { type: "provisionKeeper"; keeper: string; workspace: string }
  | { type: "departed"; record: import("./index").WorkspaceDeparture["record"]; signer: import("./index").WorkspaceDeparture["authority"] }
  | { type: "authorityChanged"; before: unknown; after: unknown; localRetired: boolean }
  | { type: "grantUpdated"; previous: WorkspaceGrant; grant: WorkspaceGrant }

export type WorkspaceEvent = { type: string } & Record<string, unknown>
type HostEffect = Extract<Effect, { type: "recoverWorkspace" | "provisionKeeper" | "departed" }>
type WorkspaceResult<S, P> = { checkpoint?: string; effects: Effect[]; state?: S; publicProjection: P | null;
  rejection: string | null; transferAllowed: boolean; peerEndpoints: string[]; peerRoutes?: WorkspaceMemberBundle[]; prepared: PreparedCommand | null; editorDocument?: number[]; editorHeads?: string[];
  mirrorHashes?: string[];
  mirrorReplacement?: BlindObject;
  peerFrameHashes?: string[];
  archiveRequired?: boolean;
  historyPressure?: { baselineId: string | null; admittedChanges: number; encodedBytes: number };
  editorProofs?: unknown[]; historyLineage?: WorkspaceHistoryBaseline[]; archivedChanges?: WorkspaceArchivedChange[];
  archivedVersion?: { workspaceId: string; entityId: string; changeHash: string; baselineId: string; historyEpoch: number;
    observation: { type: "admitted" | "pending" | "quarantined" }; document: number[] }; reviewPending?: boolean;
  historyBaselineId?: string | null;
  departureReceipt?: boolean; completedDeparture?: unknown;
  departure?: null | { state: "pending" | "completed"; record: import("./index").WorkspaceDeparture["record"]; signer: import("./index").WorkspaceAuthority };
  ownershipProposal?: WorkspaceOwnershipExchange | WorkspaceSuccessionExchange | null;
  mirror?: { hasPendingReads: boolean; hasPendingWrites: boolean; hasPendingBlobs: boolean;
    uploadedBlobs?: string[]; queuedBlobs?: string[]; archiveRoute?: string } | null;
  peerBatch?: PeerBatch; peerDevice?: string; peerPerson?: string; peerAccessNotice?: unknown; invitationGrant?: unknown; invitationEpoch?: number;
  invitationMembers?: Array<{ person: string; device: string; grant: WorkspaceGrant }>; admittedMemberGrants?: WorkspaceGrant[]; grantUpdates?: Array<{ updateId: string; previous: WorkspaceGrant; grant: WorkspaceGrant }>; grantUpdateDelivery?: { generation: number; confirmed: boolean }; succession?: { policy: WorkspaceSuccessionPolicy | null; votes: WorkspaceSuccessionVote[]; summary: WorkspaceSuccessionSummary | null };
  samePersonApprovals?: unknown[];
  samePersonProofs?: unknown[];
  successionDeliveryCandidates?: string[];
  authority?: import("./keeperInvitation").KeeperInvitationAuthority }

type PeerBatch = { id: string; frame: unknown }
type OutgoingPeerRequest = PeerBatch | { after: string | null } | { readPayload: true } |
  { payload: unknown; generation: number } | { ownership: WorkspaceOwnershipExchange | WorkspaceSuccessionExchange }
export type WorkspaceOwnershipExchange = { transfer: WorkspaceOwnershipTransfer; scopeAuthoritySnapshot?: unknown }
export type WorkspaceSuccessionExchange = { claim: WorkspaceSuccessionClaim; scopeAuthoritySnapshot?: unknown;
  preTransitionHandshake?: unknown; committed?: boolean }
export type WorkspacePayloadPeer = { device: string; person: string; member?: WorkspaceMemberBundle }
export type SendWorkspacePayload = (payload: unknown, ensureCurrent?: () => Promise<void>) => Promise<void>
type PeerRequest = { protocol: string; handshake: { workspaceId: string; peer?: unknown } } &
  (PeerBatch | { after: string | null } | PeerBlobRange | { archive: unknown } |
   { ownership: WorkspaceOwnershipExchange | WorkspaceSuccessionExchange } | { payload: unknown; generation: number } | { readPayload: true } | { probe: true })
type PeerPullResponse = { handshake: unknown; batch: PeerBatch | null }
type PeerProbeResponse = { handshake: unknown; notice?: unknown }
export type WorkspaceDepartureLookup = (workspace: string) => Promise<{
  credential: { workspaceId: string; ownerPersonId: string; ownerPublicKey: string; ownerCertificates: WorkspaceAuthority["certificates"]; catalog?: unknown }
  peer: WorkspaceMemberBundle; departure: WorkspaceDeparture
} | undefined>

/** A deleted journal can answer presence requests only with its signed retirement. */
async function departureProbe(workspaceId: string, remoteEndpoint: string, handshake: { peer?: unknown }, lookup: WorkspaceDepartureLookup) {
  const saved = await lookup(workspaceId)
  if (!saved || saved.credential.workspaceId !== workspaceId) throw new Error("Workspace is unavailable on this peer")
  const { credential, peer } = saved
  const remote = await verifyWorkspaceMemberBundle(handshake.peer, credential)
  const { personId, deviceId, endpoint } = remote.advertisement.payload
  const state = meshRustRuntime().state
  if (endpoint !== remoteEndpoint || state.isDeviceRevoked(credential, personId, deviceId) ||
      state.isGrantRevoked(credential, personId, remote.grant ?? null) ||
      state.hasLeftWorkspace(credential, personId, remote.grant ?? null)) throw new Error("Workspace probe access denied")
  const { record, authority: signer } = verifyWorkspaceDeparture(saved.departure, workspaceId)
  if (peer.advertisement.payload.personId !== record.payload.personId || (peer.grant?.payload.accessEpoch ?? 1) !== record.payload.accessEpoch) {
    throw new Error("Workspace departure does not match local membership")
  }
  return { handshake: { workspaceId, peer, capabilities: workspacePeerCapabilities },
    notice: { revocations: [], deviceRevocations: [], departures: [{ record, signer }] } }
}

type PeerStreamFrame = { stream: MeshStream; frame: Uint8Array }

/** Classify the first stream on hosts that also accept enrollment frames. */
export async function readWorkspacePeerOrPairing(connection: MeshConnection): Promise<PeerStreamFrame & { workspacePeer: boolean }> {
  const stream = await connection.acceptStream()
  if (!stream.readPairingOrRawPrefix) throw new Error("Bounded workspace ingress is unavailable")
  const frame = await stream.readPairingOrRawPrefix(peerPrefix, maxFrameBytes)
  return { stream, frame, workspacePeer: peerPrefix.every((byte, index) => frame[index] === byte) }
}

export async function probeWorkspacePeer(connection: MeshConnection, handshake: unknown): Promise<PeerProbeResponse> {
  let stream: MeshStream | undefined
  let expired = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const operation = (async () => {
    stream = await connection.openStream()
    if (expired) { await stream.reset?.(); throw new MeshNetworkError("Workspace presence probe expired") }
    await stream.send(encoder.encode(JSON.stringify({ protocol, handshake, probe: true })))
    await stream.closeSend()
    const response = await readFrame(stream) as PeerProbeResponse | null
    if (!response?.handshake) throw new Error("Workspace presence response has no signed route")
    return response
  })()
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { expired = true; reject(new MeshNetworkError("Workspace presence probe timed out")) }, probeTimeoutMs)
  })
  try { return await Promise.race([operation, deadline]) }
  finally { clearTimeout(timer); await stream?.reset?.().catch(() => undefined) }
}

export type WorkspacePolicy = {
  recoveryDigest?(checkpoint: string): string
  evaluateWorkspace(config: string, initialSnapshot: string, checkpoint: string | undefined, request: string, now: number): string | Promise<string>
}

type RustyWorkspaceMirror = {
  access: RustyReplicaAccess
  replacePrefix?(object: BlindObject, sequence: number, ensureCurrent: () => Promise<void>): Promise<void>
  fetch?: RustyFetch
}

type MirrorRead = {
  inventory?: { objectCount: number; maxSequence: number }
  downloaded: boolean
  onDownload?: () => void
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
  connectArchive?: (endpoint: string) => Promise<MeshConnection>
  servePeerArchive?: (device: string, request: Uint8Array, stream: MeshStream, ensureCurrent: () => Promise<void>) => Promise<void>
  onPeerDeparture?: (evidence: unknown) => Promise<void>
  onPeerOwnership?: (source: string, proposal: WorkspaceOwnershipExchange, ensureCurrent: () => Promise<void>) => Promise<void>
  onPeerSuccession?: (source: string, proposal: WorkspaceSuccessionExchange, ensureCurrent: () => Promise<void>) => Promise<void>
  readPeerPayload?: (peer: WorkspacePayloadPeer) => Promise<unknown[]>
  sendPeerPayload?: (peer: WorkspacePayloadPeer, send: SendWorkspacePayload) => Promise<void>
  receivePeerPayload?: (peer: WorkspacePayloadPeer, payload: unknown, ensureCurrent: () => Promise<void>) => Promise<void>
  authorizePeerAuthors?: (authors: readonly [personId: string, deviceId: string][]) => Promise<void>
  onPeerContact?: (peer: WorkspacePayloadPeer) => void
  onPresenceChecked?: () => void
  onPeerAccessNotice?: (notice: unknown) => Promise<void>
  onGrantUpdated?: (update: { previous: WorkspaceGrant; grant: WorkspaceGrant }) => Promise<void>
  onSuccessionChanged?: (summary: WorkspaceSuccessionSummary | null) => void
  connect: (endpoint: string) => Promise<MeshConnection>
  /** Scope outgoing journal requests when the host dials on demand. */
  withPeerConnection?: <T>(endpoint: string, request: (connection: MeshConnection) => Promise<T>) => Promise<T>
  handshake: () => unknown
  rusty?: RustyWorkspaceMirror
  pollPeersOnly?: boolean
  projectEditor?: boolean
  clock?: () => number
  channel?: BroadcastChannel
  /** Notify hosts that read their own durable projection after a change. */
  onInvalidate?: () => void
  onProjection?: (state: S) => void
  onEffect?: (effect: HostEffect) => Promise<WorkspaceEvent | undefined>
  onMirrorReceipt?: (receipt: VerifiedMirrorReceipt) => Promise<void>
  onPeerAck?: (ack: VerifiedPeerAck) => Promise<void>
  onError?: (error: unknown) => void
}

const mirrorPasses = new Map<string, Promise<unknown>>()

async function withMirrorPass<T>(workspace: string, operation: () => Promise<T>): Promise<T> {
  const previous = mirrorPasses.get(workspace)
  const run = (previous ? previous.catch(() => undefined) : Promise.resolve()).then(async () => {
    const locks = globalThis.navigator?.locks
    return locks ? locks.request(`meta-mesh-mirror:${workspace}`, operation) : operation()
  })
  mirrorPasses.set(workspace, run)
  try { return await run }
  finally { if (mirrorPasses.get(workspace) === run) mirrorPasses.delete(workspace) }
}

export class BrowserWorkspaceRuntime<S, P = never> {
  private readonly config: string
  private readonly initial: string
  private timer?: ReturnType<typeof setInterval>
  private channel?: BroadcastChannel
  private polling = false
  private probing = false
  private nextProbe = 0
  private readonly scheduledPeerSends = new Set<string>()
  private successionDelivery?: { retry: () => Promise<boolean>; next: number; running: boolean }
  private readonly blobOutboards = new Map<string, Uint8Array>()
  private readonly archiveConnections = new Map<string, { connection: Promise<MeshConnection>; idle?: ReturnType<typeof setTimeout> }>()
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
    globalThis.addEventListener?.("online", this.poll)
    this.timer = setInterval(this.poll, 1000)
    this.poll()
  }

  stop(): void {
    for (const endpoint of this.archiveConnections.keys()) this.closeArchiveConnection(endpoint)
    if (this.timer === undefined) return
    clearInterval(this.timer)
    this.timer = undefined
    globalThis.document?.removeEventListener("visibilitychange", this.poll)
    globalThis.removeEventListener?.("online", this.poll)
    this.channel?.removeEventListener("message", this.refresh)
    if (!this.options.channel) this.channel?.close()
    this.channel = undefined
  }

  async projection(): Promise<S> { return this.workspaceProjection(await this.inspect(true)) }

  async invitationGrant(invitationId: string, person: string, device: string, role: "editor" | "visitor"): Promise<unknown | undefined> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectInvitation", invitationId, person, device, role })
    return result.invitationGrant ?? undefined
  }

  async nextInvitationEpoch(): Promise<number> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectInvitationEpoch" })
    if (!Number.isSafeInteger(result.invitationEpoch) || !result.invitationEpoch || result.invitationEpoch < 1) {
      throw new Error("Workspace policy did not provide an invitation generation")
    }
    return result.invitationEpoch
  }

  async invitationMembers() {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectInvitationMembers" })
    if (!Array.isArray(result.invitationMembers)) throw new Error("Workspace policy did not provide invitation members")
    return result.invitationMembers
  }

  async admittedMemberGrants(person: string): Promise<WorkspaceGrant[]> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectAdmittedMemberGrants", person })
    if (!Array.isArray(result.admittedMemberGrants)) throw new Error("Workspace policy did not provide admitted membership evidence")
    return result.admittedMemberGrants
  }

  async grantUpdates(person: string): Promise<Array<{ updateId: string; previous: WorkspaceGrant; grant: WorkspaceGrant }>> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectGrantUpdates", person })
    if (!Array.isArray(result.grantUpdates)) throw new Error("Workspace policy did not provide grant updates")
    return result.grantUpdates
  }

  async grantUpdateDelivery(updateId: string, device: string): Promise<{ generation: number; confirmed: boolean }> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectGrantUpdateDelivery", updateId, device })
    if (!result.grantUpdateDelivery || !Number.isSafeInteger(result.grantUpdateDelivery.generation) ||
        result.grantUpdateDelivery.generation < 1 || typeof result.grantUpdateDelivery.confirmed !== "boolean") {
      throw new Error("Workspace policy did not provide grant delivery status")
    }
    return result.grantUpdateDelivery
  }

  async recordGrantUpdate(updateId: string, previous: WorkspaceGrant, grant: WorkspaceGrant): Promise<void> {
    await this.dispatch({ type: "recordGrantUpdate", updateId, previous, grant }, { project: false })
  }

  async currentAuthority(): Promise<import("./keeperInvitation").KeeperInvitationAuthority> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectAuthority" })
    if (!result.authority) throw new Error("Workspace policy did not provide admitted authority")
    return result.authority
  }

  async succession(): Promise<{ policy: WorkspaceSuccessionPolicy | null; votes: WorkspaceSuccessionVote[]; summary: WorkspaceSuccessionSummary | null }> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectSuccession" })
    if (!result.succession || !Array.isArray(result.succession.votes)) throw new Error("Workspace succession evidence is unavailable")
    return result.succession
  }

  async recordSuccessionPolicy(policy: WorkspaceSuccessionPolicy): Promise<void> {
    await this.dispatch({ type: "recordSuccessionPolicy", policy }, { project: false })
    this.options.onSuccessionChanged?.((await this.succession()).summary)
  }

  async recordSuccessionVote(vote: WorkspaceSuccessionVote): Promise<void> {
    await this.dispatch({ type: "recordSuccessionVote", vote }, { project: false })
    this.options.onSuccessionChanged?.((await this.succession()).summary)
  }

  async recordInvitation(invitationId: string, endpoint: string, handshake: unknown): Promise<void> {
    await this.dispatch({ type: "recordInvitation", invitationId, endpoint, handshake }, { project: false })
  }

  async recordSamePersonApproval(plan: SamePersonReceiptPlan): Promise<void> {
    await this.dispatch({ type: "recordSamePersonApproval", ...readSamePersonReceiptPlan(plan) }, { project: false })
  }

  async departure() {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectDeparture" })
    if (result.departure === undefined) throw new Error("Workspace policy did not provide departure state")
    return result.departure
  }

  async ownershipProposal(): Promise<WorkspaceOwnershipExchange | null> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectOwnershipProposal" })
    if (result.ownershipProposal === undefined) throw new Error("Workspace ownership proposal status is unavailable")
    if (result.ownershipProposal && !("transfer" in result.ownershipProposal)) throw new Error("Workspace succession claim is pending")
    return result.ownershipProposal
  }

  async successionProposal(): Promise<WorkspaceSuccessionExchange | null> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectOwnershipProposal" })
    if (result.ownershipProposal === undefined) throw new Error("Workspace ownership proposal status is unavailable")
    if (result.ownershipProposal && !("claim" in result.ownershipProposal)) throw new Error("Workspace ownership transfer is pending")
    return result.ownershipProposal
  }

  async successionDeliveryCandidates(): Promise<string[]> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectSuccessionDeliveryCandidates" })
    if (!Array.isArray(result.successionDeliveryCandidates) || result.successionDeliveryCandidates.some(endpoint => typeof endpoint !== "string" || !endpoint)) {
      throw new Error("Workspace succession delivery candidates are unavailable")
    }
    return result.successionDeliveryCandidates
  }

  async recordSuccessionClaim(proposal: WorkspaceSuccessionExchange): Promise<void> {
    await this.dispatch({ type: "recordSuccessionClaim", claim: proposal.claim, scopeAuthoritySnapshot: proposal.scopeAuthoritySnapshot ?? null,
      preTransitionHandshake: this.options.handshake() }, { project: false })
  }

  async recordOwnershipProposal(proposal: WorkspaceOwnershipExchange): Promise<void> {
    await this.dispatch({ type: "recordOwnershipProposal", transfer: proposal.transfer,
      scopeAuthoritySnapshot: proposal.scopeAuthoritySnapshot ?? null }, { project: false })
  }

  async samePersonApprovals(authority: import("@meta-uber/mesh-identity").IdentityAuthorityView, assertCurrent: () => void) {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectSamePersonApprovals" })
    if (!Array.isArray(result.samePersonApprovals)) throw new Error("Workspace policy did not provide same-person receipts")
    const own = result.samePersonApprovals.filter(receipt =>
      (receipt as { payload?: { personId?: unknown } } | null)?.payload?.personId === authority.personId)
    return Promise.all(own.map(receipt => verifyStoredSamePersonReceipt(receipt, authority, assertCurrent)))
  }

  /** Historical bindings are evidence for device removal, never workspace grants. */
  async samePersonMemberProofs(personId: string) {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectSamePersonProofs" })
    if (!Array.isArray(result.samePersonProofs)) throw new Error("Workspace policy did not provide same-person proofs")
    const proofs = await Promise.all(result.samePersonProofs.map(verifyPortableSamePersonProof))
    return proofs.filter(proof => proof.identity.personId === personId && proof.approval.payload.workspaceId === this.options.workspace)
  }

  async editableDocument(): Promise<Uint8Array> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectEditor" })
    if (!result.editorDocument) throw new Error("Workspace policy did not provide the editable document")
    return Uint8Array.from(result.editorDocument)
  }

  async admittedAuthority(): Promise<unknown> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectAuthority" })
    if (!result.authority) throw new Error("Workspace policy did not provide admitted authority")
    return result.authority
  }

  async historyPressure() {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectHistoryPressure" })
    const value = result.historyPressure
    if (!value || !(value.baselineId === null || typeof value.baselineId === "string") ||
        !Number.isSafeInteger(value.admittedChanges) || value.admittedChanges < 0 || value.admittedChanges > 512 ||
        !Number.isSafeInteger(value.encodedBytes) || value.encodedBytes < 0 || value.encodedBytes > 4 * 1024 * 1024) {
      throw new Error("Workspace policy did not provide history pressure")
    }
    return { ...value, archiveRequired: value.admittedChanges >= 512 || value.encodedBytes >= 4 * 1024 * 1024 }
  }

  async editableEvidence(): Promise<{ document: Uint8Array; heads: string[]; proofs: unknown[]; historyBaselineId?: string }> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectEditorEvidence" })
    if (!result.editorDocument || !result.editorHeads || !result.editorProofs) throw new Error("Workspace policy did not provide editable evidence")
    return { document: Uint8Array.from(result.editorDocument), heads: result.editorHeads, proofs: result.editorProofs,
      historyBaselineId: result.historyBaselineId ?? undefined }
  }

  async historyLineage(): Promise<WorkspaceHistoryBaseline[]> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectHistoryLineage" })
    if (!result.historyLineage) throw new Error("Workspace policy did not provide the archive lineage")
    return result.historyLineage
  }

  /** Fence raw archive reads to the current checkpoint and identity. */
  async archiveReadGuard(): Promise<() => Promise<void>> {
    const checkpoint = await this.options.storage.read()
    if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
    return this.fenceArchive(checkpoint)
  }

  private async fenceArchive(checkpoint: Checkpoint, ensureCallerCurrent?: () => Promise<void>) {
    const { recoveryDigest } = this.options.policy
    if (!(await this.evaluate(checkpoint, { type: "inspect", metadataOnly: true })).transferAllowed) throw new Error("Workspace archive access is fenced")
    const { storage } = this.options
    let admitted = checkpoint.revision, digest: string | undefined
    const ensure = async () => {
      await ensureCallerCurrent?.()
      const revision = storage.readRevision ? await storage.readRevision() : (await storage.read())?.revision
      if (revision === admitted) return
      // Recovery can span a transport-only commit. Never accept a changed
      // baseline, policy, document, departure, external authority or identity.
      const changed = new Error("Workspace authority changed during archive read")
      if (!recoveryDigest || !checkpoint.authorityFingerprint) throw changed
      const current = await storage.read()
      if (!current || current.configuration !== checkpoint.configuration || current.authorityFingerprint !== checkpoint.authorityFingerprint) throw changed
      try {
        digest ??= recoveryDigest(checkpoint.bytes)
        if (digest !== recoveryDigest(current.bytes)) throw changed
      } catch { throw changed }
      if (!(await this.evaluate(current, { type: "inspect", metadataOnly: true })).transferAllowed ||
          (storage.readRevision ? await storage.readRevision() : (await storage.read())?.revision) !== current.revision) throw changed
      admitted = current.revision
    }
    await ensure()
    return ensure
  }

  /** Discover the active locator from the same admitted checkpoint that owns its baseline. */
  async activeArchive() {
    const checkpoint = await this.options.storage.read()
    if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
    const status = await this.evaluate(checkpoint, { type: "inspect", metadataOnly: true })
    if (!status.transferAllowed) throw new Error("Workspace archive access is fenced")
    const route = status.mirror?.archiveRoute
    if (!route) return undefined
    const lineage = await this.evaluate(checkpoint, { type: "inspectHistoryLineage" })
    const baseline = lineage.historyLineage?.at(-1)
    if (!baseline || !status.historyBaselineId) throw new Error("Workspace archive lineage is unavailable")
    await this.evaluate(checkpoint, { type: "verifyHistoryLineage", baselines: [baseline] })
    const decoded = workspaceArchiveAddresses(lineage.historyLineage!, route)
    if (decoded.route.baselineId !== status.historyBaselineId) throw new Error("Workspace archive route changed")
    const current = await this.options.storage.read()
    if (!current || current.revision !== checkpoint.revision) throw new Error("Workspace authority changed during archive discovery")
    return { baseline, ...decoded }
  }

  async verifyHistoryLineage(baselines: readonly WorkspaceHistoryBaseline[]): Promise<void> {
    await this.evaluate(await this.options.storage.read(), { type: "verifyHistoryLineage", baselines })
  }

  /** Fetch only indexed evidence, then let WorkspaceEngine verify the signed catalogue and current authority. */
  async archivedEntityChanges(baseline: WorkspaceHistoryBaseline, entity: string, read: WorkspaceArchiveRead,
    ensureCallerCurrent: () => Promise<void>): Promise<WorkspaceArchivedChange[]> {
    const checkpoint = await this.options.storage.read()
    if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
    const guard = await this.fenceArchive(checkpoint, ensureCallerCurrent)
    await this.evaluate(checkpoint, { type: "verifyHistoryLineage", baselines: [baseline] })
    const evidence = await fetchArchivedEntityEvidence(baseline, entity, read, guard)
    await guard()
    const result = await this.evaluate(checkpoint, { type: "listArchivedEntityChanges", baseline: evidence, entity })
    await guard()
    if (!result.archivedChanges) throw new Error("Workspace policy did not provide archived history")
    return result.archivedChanges
  }

  async archivedEntityVersion(baseline: WorkspaceHistoryBaseline, entity: string, hash: string, read: WorkspaceArchiveRead,
    ensureCallerCurrent: () => Promise<void>, entityMap?: string) {
    const checkpoint = await this.options.storage.read()
    if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
    const guard = await this.fenceArchive(checkpoint, ensureCallerCurrent)
    await this.evaluate(checkpoint, { type: "verifyHistoryLineage", baselines: [baseline] })
    const evidence = await fetchArchivedEntityEvidence(baseline, entity, read, guard, hash)
    await guard()
    const result = await this.evaluate(checkpoint, { type: "readArchivedEntityVersion", baseline: evidence, entity, hash, entityMap: entityMap ?? null })
    await guard()
    if (!result.archivedVersion) throw new Error("Workspace policy did not provide the archived version")
    return result.archivedVersion
  }

  async completedDeparture(): Promise<unknown> {
    return (await this.inspect()).completedDeparture
  }

  /** Return one admitted signed advertisement per device for invitation and transport selection. */
  async peerRoutes(): Promise<WorkspaceMemberBundle[]> {
    const result = await this.evaluate(await this.options.storage.read(), { type: "inspectPeerRoutes" })
    if (!Array.isArray(result.peerRoutes)) throw new Error("Workspace policy did not provide signed peer routes")
    return result.peerRoutes
  }

  async peerEndpoints(): Promise<string[]> {
    const result = await this.inspect()
    return result.transferAllowed ? result.peerEndpoints : []
  }

  async verifyArchivedFrontier(baseline: string, heads: readonly string[]): Promise<void> {
    await this.evaluate(await this.options.storage.read(), { type: "verifyArchivedFrontier", baseline, heads })
  }

  async publicProjection(): Promise<P | null> {
    return (await this.evaluate(await this.options.storage.read(), { type: "inspectPublicProjection" })).publicProjection
  }

  async dispatch(event: WorkspaceEvent): Promise<S>
  async dispatch(event: WorkspaceEvent, options: { project: false }): Promise<void>
  async dispatch(event: WorkspaceEvent, options?: { project: false }): Promise<S | void> {
    const project = options === undefined
    if (event.type === "tickPeers" && globalThis.navigator?.onLine === false) return project ? this.projection() : undefined
    const result = await this.dispatchEvent(event, !project)
    if (project) return this.workspaceProjection(result)
  }

  private async dispatchEvent(event: WorkspaceEvent, metadataOnly = true) {
    // Tabs can discover the same signed catalog together. Serialize route
    // admission only, releasing the lock before driving any network effect.
    const transition = () => this.transition(() => ({ type: "dispatch", event, metadataOnly }))
    const locks = event.type === "peerRoute" && globalThis.navigator?.locks
    const result: WorkspaceResult<S, P> = locks ? await locks.request(`meta-mesh-route:${this.options.workspace}`, transition) : await transition()
    if (event.type === "tickPeers" || event.type === "peerPayloadChanged") {
      result.effects = result.effects.filter(effect => {
        if (effect.type !== "sendPeer" && effect.type !== "sendPeerPayload") return true
        this.startScheduledPeerSend(result, effect)
        return false
      })
    }
    await this.drive(result)
    return result
  }

  private startScheduledPeerSend(result: WorkspaceResult<S, P>, effect: Extract<Effect, { type: "sendPeer" | "sendPeerPayload" }>) {
    // Let polling continue while a device is offline. Its next batch still
    // waits for a new tick after this attempt records its durable ACK or fails.
    const key = `${effect.type}:${effect.device}`
    if (globalThis.navigator?.onLine === false || this.scheduledPeerSends.has(key)) return
    this.scheduledPeerSends.add(key)
    void this.drive({ ...result, effects: [effect] })
      .finally(() => { this.scheduledPeerSends.delete(key) })
      .catch(() => {})
  }

  /** Retry one queued object under the caller's guard, without polling or capturing a new snapshot. */
  async drainMirrorUpload(): Promise<void> {
    await withMirrorPass(this.options.workspace, async () => {
      const scheduled = await this.transition(() => ({ type: "dispatch", metadataOnly: true, event: { type: "tickMirror", send: true } }))
      const effects = scheduled.effects.filter(effect => effect.type === "putObject")
      if (!effects.length && !scheduled.mirror?.hasPendingWrites) return
      const { completed } = await this.drive({ ...scheduled, effects }, true)
      if (!completed.some(event => event.type === "mirrorStored")) throw new Error("Mirror upload requires a fresh inventory")
    })
  }

  /** One bounded pass over the configured Rusty scope. */
  async syncMirror(send = true, references: readonly BlobDescriptor[] = [], onDownload?: () => void) {
    return withMirrorPass(this.options.workspace, () => this.syncMirrorPass(send, references, onDownload))
  }

  private async syncMirrorPass(send: boolean, references: readonly BlobDescriptor[], onDownload?: () => void) {
    if (send && references.length) await this.queueLocalMirrorBlobs(references)
    let checked = false
    let complete = false
    let missingArchive: string | undefined
    let archive: { baselineId: string; route: string } | undefined
    let uploadedBlobs: string[] | undefined
    const read: MirrorRead = { downloaded: false, onDownload }
    const unavailableBlobs = new Set<string>()
    for (let batch = 0; batch < 16; batch++) {
      const scheduled = await this.transition(() => ({ type: "dispatch", metadataOnly: true, event: { type: "tickMirror", send } }))
      const { completed, latest } = await this.drive(scheduled, true, unavailableBlobs, read)
      const { mirror: status, historyBaselineId } = latest
      archive = historyBaselineId && status?.archiveRoute ? { baselineId: historyBaselineId, route: status.archiveRoute } : undefined
      missingArchive = !archive && historyBaselineId || undefined
      uploadedBlobs = status?.uploadedBlobs
      if (!status || !completed.length) break
      const empty = completed.some(event => event.type === "mirrorInventory" && Array.isArray(event.entries) && !event.entries.length)
      checked = empty && !status.hasPendingReads
      complete = checked && (!send || !status.hasPendingWrites)
      if (complete && (!send || !status.hasPendingBlobs || unavailableBlobs.size)) break
      // An empty page can release an upload deferred by a checkpoint fence.
      // Schedule it once more only when this inventory advanced the checkpoint.
      if (empty && completed.length === 1 && (!send || !status.hasPendingWrites || latest.checkpoint === scheduled.checkpoint)) break
    }
    if (complete && send && read.inventory && read.inventory.objectCount >= 8) {
      await this.replaceMirrorPrefix(read.inventory.maxSequence)
    }
    return { checked, complete, unavailableBlobs, archive, missingArchive, inventory: read.inventory, downloaded: read.downloaded,
      confirmedBlobs: uploadedBlobs && new Set(uploadedBlobs) }
  }

  private async replaceMirrorPrefix(sequence: number) {
    const replace = this.options.rusty?.replacePrefix
    if (!replace) return
    const { storage } = this.options
    const current = await storage.read()
    if (!current) return
    const { mirrorReplacement } = await this.evaluate(current, { type: "inspectMirrorReplacement", sequence })
    if (!mirrorReplacement) return
    const ensureCurrent = async () => {
      const revision = storage.readRevision ? await storage.readRevision() : (await storage.read())?.revision
      if (revision !== current.revision) throw new Error("Workspace changed during mirror replacement")
    }
    try { await replace(mirrorReplacement, sequence, ensureCurrent) }
    catch (error) {
      // A newer inventory wins. The next sync must read it before sealing again.
      if (!(error instanceof RustyResponseError && error.status === 409 && error.code === "checkpoint_conflict")) throw error
    }
  }

  async confirmedMirrorBlobs(): Promise<ReadonlySet<string>> {
    return new Set((await this.inspect()).mirror?.uploadedBlobs)
  }

  private async queueLocalMirrorBlobs(references: readonly BlobDescriptor[]): Promise<void> {
    const { mirror } = await this.inspect()
    if (!mirror) return
    const known = new Set([...(mirror.uploadedBlobs ?? []), ...(mirror.queuedBlobs ?? [])])
    const descriptors: BlobDescriptor[] = []
    for (const reference of references) {
      const descriptor = { ...validateBlobDescriptor(reference) }
      if (known.has(descriptor.blobId)) continue
      if (await this.options.blobs.readRange(descriptor, 0, 0)) {
        known.add(descriptor.blobId)
        descriptors.push(descriptor)
      }
    }
    if (descriptors.length) await this.dispatchEvent({ type: "queueBlobs", descriptors })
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
    return this.workspaceProjection(result)
  }

  async commitSignedChange(change: Uint8Array, proof: unknown): Promise<S> {
    const request = { type: "commitSignedChange", change: Array.from(change), proof: structuredClone(proof) }
    const result = await this.transition(() => request)
    await this.drive(result)
    return this.workspaceProjection(result)
  }

  /** Fetch retained batches over the signed route, including when the local journal is empty. */
  async pullPeer(endpoint: string): Promise<void> {
    let after: string | null = null
    for (;;) {
      await this.ensureCurrent(endpoint)
      const { batch, handshake }: PeerPullResponse = await this.withPeerConnection(endpoint, connection =>
        this.peerRequest(connection, { after }))
      if (batch === null) {
        await this.dispatchEvent({ type: "peerRoute", endpoint, handshake })
        return
      }
      if (typeof batch?.id !== "string" || after !== null && batch.id <= after) {
        throw new Error("Workspace peer cursor did not advance")
      }
      await this.dispatchEvent({ type: "peerFrame", endpoint, handshake, id: batch.id, frame: batch.frame })
      after = batch.id
    }
  }

  /** Drain this peer's outbox. Success requires each batch's durable remote ACK. */
  async flushPeer(endpoint: string): Promise<void> {
    for (;;) {
      const next = await this.transition(() => ({ type: "dispatch", event: { type: "flushPeer", endpoint } }))
      if (!next.effects.length) return
      const { latest } = await this.drive(next, true)
      if (latest.effects.some(effect => effect.type === "departed")) return
    }
  }

  async pullPeerPayload(endpoint: string): Promise<void> {
    const receive = this.options.receivePeerPayload
    await this.ensureCurrent(endpoint)
    const response = await this.withPeerConnection(endpoint, connection =>
      this.peerRequest<{ handshake: unknown; payloads: unknown[] }>(connection, { readPayload: true }))
    if (!Array.isArray(response.payloads)) throw new Error("Invalid workspace peer payload response")
    const { peer, ensureCurrent } = await this.peerPayloadAuthorization(endpoint, response.handshake)
    for (const payload of response.payloads) {
      await ensureCurrent()
      if (!await this.receiveSamePersonPayload(endpoint, response.handshake, peer, payload, ensureCurrent) &&
          !await this.receiveGrantUpdate(endpoint, response.handshake, payload, ensureCurrent) &&
          !await this.receiveAuthorityPayload(peer, payload, ensureCurrent) &&
          !await this.receiveSuccessionPayload(payload, ensureCurrent)) {
        if (!receive) throw new Error("Workspace peer payload receiver is unavailable")
        await receive(peer, payload, ensureCurrent)
      }
    }
    await ensureCurrent()
  }

  async sendPeerPayload(endpoint: string, payload: unknown, generation = 1, check?: () => Promise<void>): Promise<void> {
    await this.ensureCurrent(endpoint)
    const receipt = await this.withPeerConnection(endpoint, connection => this.peerRequest<{ ack?: number } | null>(
      connection, { payload, generation }, async () => {
        await this.ensureCurrent(endpoint)
        await check?.()
      }))
    if (receipt?.ack !== generation) throw new Error("Workspace payload receipt does not match the publication")
  }

  /** Serve one authenticated transport stream. Register another stream via the connection listener. */
  async receivePeer(connection: MeshConnection): Promise<void> {
    return BrowserWorkspaceRuntime.receiveRoutedPeer(connection, workspace => workspace === this.options.workspace ? this : undefined)
  }

  /** Read the routing key once. The selected engine admits the signed peer against the authenticated endpoint. */
  static async receiveRoutedPeer<S, P>(connection: MeshConnection,
    findWorkspace: (workspace: string) => BrowserWorkspaceRuntime<S, P> | undefined | Promise<BrowserWorkspaceRuntime<S, P> | undefined>,
    initial?: PeerStreamFrame, findDeparture?: WorkspaceDepartureLookup): Promise<void> {
    if (!connection.remoteEndpointId) throw new Error("Workspace connection has no authenticated endpoint")
    const stream = initial?.stream ?? await connection.acceptStream()
    try {
      const request = (initial ? JSON.parse(decoder.decode(initial.frame)) : await readFrame(stream)) as PeerRequest
      const workspace = request?.handshake?.workspaceId
      if (request?.protocol !== protocol || typeof workspace !== "string" || !workspace) {
        throw new Error("Unexpected workspace RPC protocol")
      }
      const runtime = await findWorkspace(workspace)
      if (!runtime && findDeparture && "probe" in request && request.probe === true) {
        const response = await departureProbe(workspace, connection.remoteEndpointId, request.handshake, findDeparture)
        await stream.send(encoder.encode(JSON.stringify(response)))
        await stream.closeSend()
        return
      }
      if (runtime?.options.workspace !== workspace) throw new Error("Workspace is unavailable on this peer")
      if ("archive" in request) {
        await runtime.servePeerArchive(connection.remoteEndpointId, request.handshake, request.archive, stream)
        return
      }
      if ("ownership" in request) {
        await runtime.receiveOwnership(connection.remoteEndpointId, request.handshake, request.ownership, stream)
        return
      }
      if ("payload" in request) {
        await runtime.receivePayload(connection.remoteEndpointId, request, stream)
        return
      }
      if ("readPayload" in request) {
        if (request.readPayload !== true) throw new Error("Invalid workspace payload request")
        await runtime.servePayload(connection.remoteEndpointId, request.handshake, stream)
        return
      }
      if ("probe" in request) {
        if (request.probe !== true) throw new Error("Invalid workspace presence probe")
        const response = await runtime.probeResponse(connection.remoteEndpointId, request.handshake)
        await stream.send(encoder.encode(JSON.stringify(response)))
        await stream.closeSend()
        return
      }
      if ("range" in request) {
        await runtime.servePeerBlobRange(connection.remoteEndpointId, request.handshake, request, stream)
        return
      }
      if ("after" in request) {
        if (request.after !== null && typeof request.after !== "string") throw new Error("Invalid workspace peer cursor")
        if (request.after === null) {
          await runtime.dispatchEvent({ type: "peerRoute", endpoint: connection.remoteEndpointId, handshake: request.handshake })
        }
        const { peerBatch } = await runtime.evaluate(await runtime.options.storage.read(), { type: "inspectPeerBatch",
          endpoint: connection.remoteEndpointId, handshake: request.handshake, after: request.after })
        await stream.send(encoder.encode(JSON.stringify({ handshake: runtime.options.handshake(), batch: peerBatch ?? null })))
        await stream.closeSend()
        return
      }
      await runtime.retainDepartureBlobs(connection.remoteEndpointId, request)
      const result = await runtime.transition(() => ({ type: "dispatch", event: { type: "peerFrame",
        endpoint: connection.remoteEndpointId, handshake: request.handshake, id: request.id, frame: request.frame, retainDepartureReceipt: true } }))
      const ack = result.effects.find(effect => effect.type === "ackPeer")
      if (!ack) throw new Error("Workspace RPC did not produce a durable ACK")
      const departure = (request.frame as { departure?: unknown })?.departure
      if (departure) await runtime.options.onPeerDeparture?.(departure)
      await stream.send(encoder.encode(JSON.stringify({ ack: ack.id })))
      await stream.closeSend()
      await runtime.drive(result)
    } catch (error) {
      await stream.reset?.()
      throw error
    }
  }

  private async probeResponse(endpoint: string, handshake: unknown): Promise<PeerProbeResponse> {
    const current = await this.options.storage.read()
    try {
      const peer = await this.verifyPeerAccess(endpoint, handshake, current)
      await this.dispatch({ type: "peerRoute", endpoint, handshake }, { project: false })
      this.options.onPeerContact?.(peer)
      return { handshake: this.options.handshake() }
    } catch (error) {
      const { peerAccessNotice } = await this.evaluate(current, { type: "inspectPeerAccessNotice", endpoint, handshake })
      if (!peerAccessNotice) throw error
      return { handshake: this.options.handshake(), notice: peerAccessNotice }
    }
  }

  private async probeRoutes() {
    const endpoints = await this.peerEndpoints()
    const results = await Promise.allSettled(endpoints.map(async endpoint => {
      const remote = await this.withPeerConnection(endpoint, connection => probeWorkspacePeer(connection, this.options.handshake()), true)
      const peer = await this.verifyPeerAccess(endpoint, remote.handshake)
      if (remote.notice) await this.options.onPeerAccessNotice?.(remote.notice)
      else this.options.onPeerContact?.(peer)
    }))
    for (const result of results) if (result.status === "rejected") this.options.onError?.(result.reason)
  }

  /** Authenticate the currently reachable peer against the admitted checkpoint. */
  async probePeer(endpoint: string): Promise<WorkspacePayloadPeer> {
    await this.ensureCurrent(endpoint)
    const remote = await this.withPeerConnection(endpoint, connection => probeWorkspacePeer(connection, this.options.handshake()), true)
    if (remote.notice) throw new Error("Workspace peer access is retired")
    return this.verifyPeerAccess(endpoint, remote.handshake)
  }

  /** Replace the local signed membership after the host commits verified authority. */
  updateLocalPeer(peer: WorkspaceMemberBundle): void {
    const current = this.options.handshake() as { workspaceId?: unknown; peer?: unknown; capabilities?: unknown }
    if (!current || current.workspaceId !== this.options.workspace || !peer?.advertisement) throw new Error("Workspace local route is invalid")
    const next = structuredClone({ ...current, peer })
    this.options.handshake = () => structuredClone(next)
  }

  /** Check a retained signed route without updating it or replaying changes. */
  verifyPeerRoute(endpoint: string, peer: unknown): Promise<WorkspacePayloadPeer> {
    return this.verifyPeerAccess(endpoint, { workspaceId: this.options.workspace, peer, capabilities: workspacePeerCapabilities })
  }

  private async verifyPeerAccess(endpoint: string, handshake: unknown, current?: Checkpoint): Promise<WorkspacePayloadPeer> {
    const { peerDevice, peerPerson } = await this.evaluate(current ?? await this.options.storage.read(), { type: "verifyPeerAccess", endpoint, handshake })
    if (!peerDevice || !peerPerson) throw new Error("Workspace payload has no admitted peer")
    const member = (handshake as { peer?: WorkspaceMemberBundle } | null)?.peer
    if (!member || member.advertisement?.payload.deviceId !== peerDevice || member.advertisement.payload.personId !== peerPerson) {
      throw new Error("Workspace payload has no verified member bundle")
    }
    return { device: peerDevice, person: peerPerson, member: structuredClone(member) }
  }

  private async peerPayloadAuthorization(endpoint: string, handshake: unknown) {
    const peer = await this.verifyPeerAccess(endpoint, handshake)
    const ensureCurrent = async () => {
      const current = await this.verifyPeerAccess(endpoint, handshake)
      if (current.device !== peer.device || current.person !== peer.person) throw new Error("Workspace payload sender changed")
    }
    return { peer, ensureCurrent }
  }

  private async servePayload(endpoint: string, handshake: unknown, stream: MeshStream) {
    const read = this.options.readPeerPayload
    const { peer, ensureCurrent } = await this.peerPayloadAuthorization(endpoint, handshake)
    const payloads = [...await this.samePersonPayloads(peer, ensureCurrent), ...await this.grantUpdatePayloads(peer, ensureCurrent),
      ...await this.authorityPayloads(ensureCurrent), ...await this.successionPayloads(ensureCurrent), ...(read ? await read(peer) : [])]
    const bytes = encoder.encode(JSON.stringify({ handshake: this.options.handshake(), payloads }))
    if (bytes.length > maxFrameBytes) throw new Error("Workspace peer payload exceeds its size limit")
    await ensureCurrent()
    await stream.send(bytes)
    await stream.closeSend()
  }

  private async receivePayload(endpoint: string, request: { handshake: unknown; payload: unknown; generation: number }, stream: MeshStream) {
    const receive = this.options.receivePeerPayload
    if (!Number.isSafeInteger(request.generation) || request.generation < 1) throw new Error("Invalid workspace peer payload")
    const { peer, ensureCurrent } = await this.peerPayloadAuthorization(endpoint, request.handshake)
    if (!await this.receiveSamePersonPayload(endpoint, request.handshake, peer, request.payload, ensureCurrent) &&
        !await this.receiveGrantUpdate(endpoint, request.handshake, request.payload, ensureCurrent) &&
        !await this.receiveAuthorityPayload(peer, request.payload, ensureCurrent) &&
        !await this.receiveSuccessionPayload(request.payload, ensureCurrent)) {
      if (!receive) throw new Error("Workspace peer payload receiver is unavailable")
      await receive(peer, request.payload, ensureCurrent)
    }
    await ensureCurrent()
    await stream.send(encoder.encode(JSON.stringify({ ack: request.generation })))
    await stream.closeSend()
  }

  private async authorityPayloads(ensureCurrent: () => Promise<void>): Promise<unknown[]> {
    return this.withStableAuthority(ensureCurrent, null, "delivery", async (_checkpoint, authority) =>
      [{ type: "workspace-authority", authority }])
  }

  private async withStableAuthority<T>(ensureCurrent: () => Promise<void>, extra: unknown, purpose: string,
    read: (checkpoint: Checkpoint, authority: NonNullable<WorkspaceResult<S, P>["authority"]>, configuration: string) => Promise<T>): Promise<T> {
    let binding: string | undefined
    for (let attempt = 0; attempt < 6; attempt++) {
      const checkpoint = await this.options.storage.read()
      if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
      const configuration = checkpoint.configuration ?? this.config
      const inspected = await this.evaluate(checkpoint, { type: "inspectAuthority" })
      if (!inspected.authority) throw new Error(`Workspace authority is unavailable during ${purpose}`)
      const currentBinding = canonicalizeJson([configuration, inspected.authority, extra])
      if (binding !== undefined && binding !== currentBinding) throw new Error(`Workspace authority changed during ${purpose}`)
      binding = currentBinding
      const result = await read(checkpoint, inspected.authority, configuration)
      await ensureCurrent()
      if ((await this.options.storage.read())?.revision === checkpoint.revision) return result
    }
    throw new Error(`Workspace changed repeatedly during ${purpose}`)
  }

  private async receiveAuthorityPayload(peer: WorkspacePayloadPeer, payload: unknown, ensureCurrent: () => Promise<void>): Promise<boolean> {
    if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
        (payload as { type?: unknown }).type !== "workspace-authority") return false
    const value = payload as { type: string; authority?: import("./keeperInvitation").KeeperInvitationAuthority }
    if (Object.keys(value).sort().join() !== "authority,type" || !value.authority) throw new Error("Invalid workspace authority payload")
    await ensureCurrent()
    const current = await this.currentAuthority()
    if (!peer.person || value.authority.currentOwner.personId !== current.currentOwner.personId ||
        value.authority.currentOwner.publicKey !== current.currentOwner.publicKey) throw new Error("Workspace authority source changed")
    if (canonicalizeJson(current) !== canonicalizeJson(value.authority)) {
      const { currentOwner, currentEpoch: _epoch, ...evidence } = value.authority
      await this.dispatch({ type: "authority", snapshot: { ...evidence, workspaceId: this.options.workspace,
        expectedCurrentOwner: currentOwner, document: [] } }, { project: false })
    }
    await ensureCurrent()
    return true
  }

  private async successionPayloads(ensureCurrent: () => Promise<void>): Promise<unknown[]> {
    const checkpoint = await this.options.storage.read()
    const result = await this.evaluate(checkpoint, { type: "inspectSuccession" })
    if (!result.succession || !Array.isArray(result.succession.votes)) throw new Error("Workspace succession evidence is unavailable")
    await ensureCurrent()
    if ((await this.options.storage.read())?.revision !== checkpoint?.revision) throw new Error("Workspace authority changed during succession delivery")
    return result.succession.policy ? [{ type: "workspace-succession", policy: result.succession.policy, votes: result.succession.votes }] : []
  }

  private async receiveSuccessionPayload(payload: unknown, ensureCurrent: () => Promise<void>): Promise<boolean> {
    if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
        (payload as { type?: unknown }).type !== "workspace-succession") return false
    const value = payload as { type: string; policy?: WorkspaceSuccessionPolicy; votes?: WorkspaceSuccessionVote[] }
    if (Object.keys(value).sort().join() !== "policy,type,votes" || !value.policy || !Array.isArray(value.votes) || value.votes.length > 256) {
      throw new Error("Invalid workspace succession payload")
    }
    await ensureCurrent()
    const current = await this.succession()
    if (!current.policy || current.policy.signature === value.policy.signature ||
        value.policy.payload.updatedAt > current.policy.payload.updatedAt) {
      await this.recordSuccessionPolicy(value.policy)
      for (const vote of value.votes) {
        if (vote.signed.payload.policySignature !== value.policy.signature) throw new Error("Workspace succession vote has another policy")
        await ensureCurrent()
        await this.recordSuccessionVote(vote)
      }
    } else throw new Error("Workspace succession policy is stale")
    await ensureCurrent()
    return true
  }

  private async grantUpdatePayloads(peer: WorkspacePayloadPeer, ensureCurrent: () => Promise<void>): Promise<unknown[]> {
    const accepted = peer.member?.grant
    const acceptedGrant = accepted && canonicalizeJson(accepted)
    return this.withStableAuthority(ensureCurrent, acceptedGrant ?? null, "grant delivery", async (checkpoint, authority, configurationJson) => {
      const configuration = JSON.parse(configurationJson) as { localPerson?: unknown }
      if (configuration.localPerson !== authority.currentOwner.personId || peer.person === configuration.localPerson) return []
      const result = await this.evaluate(checkpoint, { type: "inspectGrantUpdates", person: peer.person })
      if (!Array.isArray(result.grantUpdates)) throw new Error("Workspace policy did not provide grant updates")
      if (!result.grantUpdates.length) return []
      if (!acceptedGrant) throw new Error("Workspace peer has no verified grant")
      const start = result.grantUpdates.findIndex(update => canonicalizeJson(update.previous) === acceptedGrant)
      if (start < 0) {
        if (canonicalizeJson(result.grantUpdates.at(-1)!.grant) === acceptedGrant) return []
        throw new Error("Workspace peer grant does not match the update chain")
      }
      return result.grantUpdates.slice(start).map(update => ({ type: "workspace-grant-update", ...update }))
    })
  }

  private async receiveGrantUpdate(endpoint: string, handshake: unknown, payload: unknown, ensureCurrent: () => Promise<void>): Promise<boolean> {
    if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
        (payload as { type?: unknown }).type !== "workspace-grant-update") return false
    const value = payload as { type: string; updateId?: unknown; previous?: unknown; grant?: unknown }
    if (Object.keys(value).sort().join() !== "grant,previous,type,updateId" || typeof value.updateId !== "string") {
      throw new Error("Invalid workspace grant update")
    }
    await ensureCurrent()
    await this.dispatch({ type: "adoptGrantUpdate", updateId: value.updateId, previous: value.previous, grant: value.grant, endpoint, handshake }, { project: false })
    if (!this.options.onGrantUpdated) throw new Error("Workspace grant update handler is unavailable")
    await this.options.onGrantUpdated({ previous: value.previous as WorkspaceGrant, grant: value.grant as WorkspaceGrant })
    await ensureCurrent()
    return true
  }

  private async samePersonPayloads(peer: WorkspacePayloadPeer, ensureCurrent: () => Promise<void>): Promise<unknown[]> {
    const checkpoint = await this.options.storage.read()
    if (!checkpoint) throw new Error("Workspace checkpoint is unavailable")
    const authority = await this.evaluate(checkpoint, { type: "inspectAuthority" })
    if (peer.person !== authority.authority?.currentOwner.personId) return []
    const configuration = JSON.parse(checkpoint.configuration ?? this.config) as { localPerson?: unknown; localDevice?: unknown }
    const result = await this.evaluate(checkpoint, { type: "inspectSamePersonProofs" })
    if (!Array.isArray(result.samePersonProofs)) throw new Error("Workspace policy did not provide same-person proofs")
    const proofs = await Promise.all(result.samePersonProofs.map(verifyPortableSamePersonProof))
    await ensureCurrent()
    if ((await this.options.storage.read())?.revision !== checkpoint.revision) throw new Error("Workspace authority changed during proof delivery")
    return proofs.filter(proof => proof.approval.payload.personId === configuration.localPerson &&
      proof.approval.payload.donorDeviceId === configuration.localDevice)
      .map(proof => ({ type: "workspace-same-person-receipt", proof }))
  }

  private async receiveSamePersonPayload(endpoint: string, handshake: unknown, peer: WorkspacePayloadPeer,
    payload: unknown, ensureCurrent: () => Promise<void>): Promise<boolean> {
    if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
        (payload as { type?: unknown }).type !== "workspace-same-person-receipt") return false
    if (Object.keys(payload).sort().join() !== "proof,type") throw new Error("Invalid same-person receipt payload")
    const proof = await verifyPortableSamePersonProof((payload as { proof: unknown }).proof)
    if (proof.approval.payload.workspaceId !== this.options.workspace || proof.identity.personId !== peer.person ||
        proof.approval.payload.donorDeviceId !== peer.device) throw new Error("Same-person proof does not match the authenticated peer")
    await ensureCurrent()
    await this.dispatch({ type: "adoptSamePersonApproval", ...proof, endpoint, handshake }, { project: false })
    await ensureCurrent()
    return true
  }

  private async receiveOwnership(endpoint: string, handshake: unknown, ownership: WorkspaceOwnershipExchange | WorkspaceSuccessionExchange, stream: MeshStream) {
    const succession = "claim" in ownership
    const signature = succession ? ownership.claim?.signature : ownership.transfer?.signature
    if (typeof signature !== "string" || !(succession ? this.options.onPeerSuccession : this.options.onPeerOwnership)) throw new Error("Invalid workspace ownership request")
    const authorize = async () => {
      const current = await this.options.storage.read()
      const request = succession ? { type: "verifySuccessionSource", endpoint, handshake, claim: ownership.claim,
        scopeAuthoritySnapshot: ownership.scopeAuthoritySnapshot ?? null } : { type: "verifyOwnershipSource", endpoint, handshake, transfer: ownership.transfer }
      const { peerPerson } = await this.evaluate(current, request)
      if (!peerPerson || (await this.options.storage.read())?.revision !== current?.revision) throw new Error("Workspace ownership authority changed")
      return peerPerson
    }
    const person = await authorize()
    const ensureCurrent = async () => {
      if (await authorize() !== person) throw new Error("Workspace ownership source changed")
    }
    if (succession) await this.options.onPeerSuccession!(person, ownership, ensureCurrent)
    else await this.options.onPeerOwnership!(person, ownership, ensureCurrent)
    await stream.send(encoder.encode(JSON.stringify({ ack: signature, handshake: this.options.handshake() })))
    await stream.closeSend()
  }

  async deliverOwnership(endpoint: string, value: WorkspaceOwnershipExchange): Promise<{ handshake: unknown }> {
    const ownership = structuredClone(value)
    await this.flushPeer(endpoint)
    await this.ensureCurrent(endpoint)
    const receipt = await this.withPeerConnection(endpoint, connection => this.peerRequest<{ ack?: string; handshake?: unknown } | null>(connection, { ownership }))
    if (receipt?.ack !== ownership.transfer.signature || !receipt.handshake) throw new Error("Workspace ownership receipt differs from the signed proposal")
    return { handshake: receipt.handshake }
  }

  async deliverSuccession(endpoint: string, value: WorkspaceSuccessionExchange): Promise<{ handshake: unknown }> {
    const ownership = structuredClone(value)
    await this.flushPeer(endpoint)
    await this.ensureCurrent(endpoint)
    const receipt = await this.withPeerConnection(endpoint, connection => this.peerRequest<{ ack?: string; handshake?: unknown } | null>(connection, { ownership }))
    if (receipt?.ack !== ownership.claim.signature || !receipt.handshake) throw new Error("Workspace succession receipt differs from the signed claim")
    return { handshake: receipt.handshake }
  }

  /** A retained endpoint is discovery only; both signed peers are checked before the intent is acknowledged. */
  async deliverPendingSuccession(endpoint: string): Promise<void> {
    await this.ensureCurrent()
    const pending = await this.successionProposal()
    if (!pending?.committed || !pending.preTransitionHandshake) throw new Error("Workspace succession delivery is unavailable")
    const signature = pending.claim.signature
    const receipt = await this.withPeerConnection(endpoint, connection => this.peerRequest<{ ack?: string; handshake?: unknown } | null>(
      connection, { ownership: { claim: pending.claim, scopeAuthoritySnapshot: pending.scopeAuthoritySnapshot } }, async () => {
        const current = await this.successionProposal()
        if (!current?.committed || current.claim.signature !== signature ||
            canonicalizeJson(current.preTransitionHandshake) !== canonicalizeJson(pending.preTransitionHandshake)) {
          throw new Error("Workspace succession intent changed")
        }
      }, pending.preTransitionHandshake))
    if (receipt?.ack !== signature || !receipt.handshake) throw new Error("Workspace succession receipt differs from the signed claim")
    await this.dispatch({ type: "peerRoute", endpoint, handshake: receipt.handshake }, { project: false })
    await this.dispatch({ type: "successionDelivered", signature, endpoint, handshake: receipt.handshake }, { project: false })
  }

  /** Reuse the workspace scheduler only while a durable succession delivery is pending. */
  scheduleSuccessionDelivery(retry: () => Promise<boolean>): void {
    this.successionDelivery = { retry, next: 0, running: false }
  }

  private async retainDepartureBlobs(endpoint: string, request: PeerBatch & { handshake: unknown }): Promise<void> {
    const frame = request.frame as { departure?: unknown; departureBlobs?: BlobDescriptor[] } | null
    const blobs = frame?.departureBlobs
    if (blobs === undefined || Array.isArray(blobs) && blobs.length === 0) return
    if (!frame?.departure || !Array.isArray(blobs)) throw new Error("Workspace departure attachments are unavailable")
    const { id, handshake } = request
    const current = await this.options.storage.read()
    const { departureReceipt } = await this.evaluate(current, { type: "verifyDepartureBlobs", endpoint, handshake, id, frame })
    if (departureReceipt) return
    const guard = this.guardPeerTransfer(checkpoint => this.evaluate(checkpoint, { type: "verifyPeerAccess", endpoint, handshake }))
    await this.dispatchEvent({ type: "peerRoute", endpoint, handshake })
    for (const descriptor of blobs) {
      await guard()
      if (await this.options.blobs.readRange(descriptor, 0, descriptor.size)) continue
      await this.options.blobs.putStream(descriptor,
        this.readPeerBlobRange(descriptor, 0, descriptor.size, async () => { await guard() }, endpoint))
    }
    await guard()
  }

  private async servePeerArchive(endpoint: string, handshake: unknown, archive: unknown, stream: MeshStream): Promise<void> {
    const serve = this.options.servePeerArchive
    if (!serve || !Array.isArray(archive) || !archive.length || archive.length > maxArchiveRequestBytes ||
        archive.some(byte => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
      throw new Error("Invalid workspace archive request")
    }
    const authorize = this.guardPeerTransfer(async checkpoint => {
      const { peerDevice } = await this.evaluate(checkpoint, { type: "verifyPeerAccess", endpoint, handshake })
      if (!peerDevice) throw new Error("Workspace archive peer is unavailable")
      return peerDevice
    })
    const device = await authorize()
    const ensureCurrent = async () => {
      if (await authorize() !== device) throw new Error("Workspace archive peer changed")
    }
    await serve(device, Uint8Array.from(archive), {
      ...stream,
      async send(bytes) { await ensureCurrent(); await stream.send(bytes) },
    }, ensureCurrent)
  }

  async readPeerArchive<T>(read: (openStream: () => Promise<MeshStream>, ensureCurrent: () => Promise<void>) => Promise<T | undefined>,
    ensureCallerCurrent: () => Promise<void>): Promise<T | undefined> {
    await ensureCallerCurrent()
    const authorize = this.guardPeerTransfer(checkpoint => this.evaluate(checkpoint, { type: "inspect", metadataOnly: true }))
    const current = await authorize()
    if (!current.transferAllowed) throw new Error("Workspace transfer access is fenced")
    for (const endpoint of current.peerEndpoints) {
      const guard = async () => {
        await ensureCallerCurrent()
        const latest = await authorize()
        if (!latest.transferAllowed) throw new Error("Workspace transfer access is fenced")
        if (!latest.peerEndpoints.includes(endpoint)) throw new MeshNetworkError("Workspace archive route changed")
      }
      try {
        await guard()
        const value = await read(async () => {
          const stream = await this.openArchiveStream(endpoint)
          return { ...stream, send: async frame => {
            if (!frame.length || frame.length > maxArchiveRequestBytes) throw new Error("Invalid workspace archive request")
            await guard()
            return stream.send(encoder.encode(JSON.stringify({ protocol, handshake: this.options.handshake(), archive: Array.from(frame) })))
          } }
        }, guard)
        await guard()
        if (value !== undefined) return value
      } catch (error) {
        this.closeArchiveConnection(endpoint)
        await ensureCallerCurrent()
        await this.ensureCurrent()
        if (!isMeshNetworkFailure(error)) throw error
      }
    }
    return undefined
  }

  private closeArchiveConnection(endpoint: string) {
    const active = this.archiveConnections.get(endpoint)
    if (!active) return
    this.archiveConnections.delete(endpoint)
    clearTimeout(active.idle)
    void active.connection.then(connection => connection.close()).catch(() => undefined)
  }

  private async openArchiveStream(endpoint: string): Promise<MeshStream> {
    const dial = this.options.connectArchive
    if (!dial) {
      const connection = await this.options.connect(endpoint)
      if (connection.remoteEndpointId !== endpoint) throw new Error("Workspace peer endpoint mismatch")
      return connection.openStream()
    }
    const cached = this.archiveConnections.get(endpoint)
    if (cached) this.archiveConnections.delete(endpoint)
    if (this.archiveConnections.size >= 4) this.closeArchiveConnection(this.archiveConnections.keys().next().value!)
    const active = cached ?? { connection: dial(endpoint), idle: undefined }
    clearTimeout(active.idle)
    active.idle = setTimeout(() => this.closeArchiveConnection(endpoint), 30_000)
    this.archiveConnections.set(endpoint, active)
    try {
      const connection = await active.connection
      if (connection.remoteEndpointId !== endpoint) throw new Error("Workspace peer endpoint mismatch")
      return await connection.openStream()
    } catch (error) {
      if (this.archiveConnections.get(endpoint) === active) this.closeArchiveConnection(endpoint)
      throw error
    }
  }

  async storeBlob(descriptor: BlobDescriptor, source: BlobByteSource): Promise<void> {
    await this.ensureCurrent()
    await this.options.blobs.putStream(descriptor, source)
    if (this.options.rusty) await this.dispatchEvent({ type: "queueBlobs", descriptors: [descriptor] })
  }

  private async servePeerBlobRange(endpoint: string, handshake: unknown, wire: PeerBlobRange, stream: MeshStream): Promise<void> {
    const access = this.options.peerBlobs
    if (!access || this.activeBlobTransfers >= 4) throw new Error("Workspace blob service is unavailable")
    const descriptor = { ...validateBlobDescriptor(wire.descriptor) }
    const range = structuredClone(wire.range)
    const ensureCurrent = this.guardPeerTransfer(async checkpoint => {
      await this.evaluate(checkpoint, { type: "verifyPeerBlobRange", endpoint, handshake, descriptor, range })
    })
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
    const authorize = this.guardPeerTransfer(checkpoint =>
      this.evaluate(checkpoint, { type: "verifyLocalBlobReference", descriptor }))
    const value = JSON.stringify(descriptor)
    const failures: unknown[] = []
    let cursor = offset
    await ensureCallerCurrent()
    const { peerEndpoints } = await authorize()
    const endpoints = peerEndpoints.filter(endpoint => sourceEndpoint === undefined || endpoint === sourceEndpoint)
    const retried = new Set<string>()
    for (const endpoint of endpoints) {
      const ensureCurrent = async () => {
        await ensureCallerCurrent()
        const current = await authorize()
        if (!current.transferAllowed || !current.peerEndpoints.includes(endpoint)) throw new Error("Workspace transfer access is fenced")
      }
      let stream: MeshStream | undefined
      let dedicatedConnection: MeshConnection | undefined
      let ended = false
      try {
        await ensureCurrent()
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

  readBlobRange(input: BlobDescriptor, offset: number, length: number, options?: { source: "mirror" }): AsyncIterable<Uint8Array> {
    const descriptor = { ...validateBlobDescriptor(input) }
    const plan = computeBlobChunkPlan(descriptor.size, offset, length)
    const runtime = this
    return (async function* () {
      const authorize = runtime.guardBlobRead(descriptor)
      const configuration = await authorize()
      const local = options?.source === "mirror" ? undefined : await runtime.options.blobs.readRange(descriptor, offset, length)
      if (local) {
        for await (const bytes of local) {
          await authorize()
          yield bytes
        }
        return
      }
      let cursor = offset
      try {
        if (!length) return
        const rusty = runtime.options.rusty
        if (!rusty) throw new Error("Workspace has no Rusty mirror")
        const { mirror } = JSON.parse(configuration ?? runtime.config) as {
          mirror?: { key: number[]; history?: Record<string, number[][]> }
        }
        if (!mirror) throw new Error("Workspace has no Rusty mirror key")
        const keys = [mirror.key, ...Object.values(mirror.history ?? {}).reverse().flat()].map(key => Uint8Array.from(key))
        const reader = new RustyBlobReader(keys, id => getRustyBlobChunk(rusty.access, id, rusty.fetch))
        for await (const bytes of await reader.readRange(descriptor, offset, length)) {
          await authorize()
          cursor += bytes.byteLength
          yield bytes
        }
      } catch (error) {
        if (options?.source === "mirror" || !runtime.options.peerBlobs) throw error
        yield* runtime.readPeerBlobRange(descriptor, cursor, plan.end - cursor)
      }
    })()
  }

  private guardPeerTransfer<T>(verify: (checkpoint: Checkpoint | undefined) => Promise<T>) {
    const { storage } = this.options
    const readRevision = () => storage.readRevision ? storage.readRevision() : storage.read().then(checkpoint => checkpoint?.revision)
    let verified: { revision: Checkpoint["revision"]; at: number; value: T } | undefined
    return async () => {
      for (let attempt = 0; attempt < 8; attempt++) {
        const now = this.options.clock?.() ?? Date.now()
        const age = verified ? now - verified.at : Infinity
        if (verified && age >= 0 && age < 1_000 && await readRevision() === verified.revision) return verified.value
        const checkpoint = await storage.read()
        const value = await verify(checkpoint)
        if (await readRevision() !== checkpoint?.revision) continue
        verified = checkpoint && { revision: checkpoint.revision, at: now, value }
        return value
      }
      throw new MeshNetworkError("Workspace changed during peer authorization")
    }
  }

  private guardBlobRead(descriptor: BlobDescriptor) {
    const { storage } = this.options
    let configuration: string | undefined
    let checkpointRevision: Checkpoint["revision"] | undefined
    let authorizedRevision: string | undefined
    return async () => {
      for (let attempt = 0; attempt < 6; attempt++) {
        const revision = await storage.readBlobAccessRevision?.()
        if (revision !== undefined && revision === authorizedRevision) return configuration
        const checkpoint = await storage.read()
        if (!storage.readBlobAccessRevision && checkpoint && checkpoint.revision === checkpointRevision) return configuration
        const result = await this.evaluate(checkpoint, { type: "verifyLocalBlobReference", descriptor })
        if (!result.transferAllowed) throw new Error("Workspace transfer access is fenced")
        if (await storage.readBlobAccessRevision?.() !== revision) continue
        configuration = checkpoint?.configuration
        checkpointRevision = checkpoint?.revision
        authorizedRevision = revision
        return configuration
      }
      throw new Error("Workspace attachment access changed during the read")
    }
  }

  private async evaluate(previous: Checkpoint | undefined, request: unknown): Promise<WorkspaceResult<S, P>> {
    const result: WorkspaceResult<S, P> = JSON.parse(await this.options.policy.evaluateWorkspace(previous?.configuration ?? this.config, this.initial,
      previous?.bytes, JSON.stringify(request), this.options.clock?.() ?? Date.now()))
    if (result.rejection) throw new Error(result.rejection)
    return result
  }

  private async transition(request: (previous: Checkpoint | undefined) =>
    ({ type: string } & Record<string, unknown>) | Promise<{ type: string } & Record<string, unknown>>,
    receipt?: VerifiedMirrorReceipt, peerAck?: VerifiedPeerAck): Promise<WorkspaceResult<S, P>> {
    for (;;) {
      const previous = await this.options.storage.read()
      const next = await request(previous)
      const routeOnly = next.type === "dispatch" && (next.event as WorkspaceEvent).type === "peerRoute"
      const result = await this.evaluate(previous, this.options.projectEditor && next.type === "dispatch" && !routeOnly
        ? { ...next, includeEditorDocument: true } : next)
      if (result.checkpoint === undefined) throw new Error("Workspace transition did not provide a checkpoint")
      const projection = result.editorDocument && result.editorHeads
        ? { bytes: Uint8Array.from(result.editorDocument), heads: result.editorHeads, state: this.workspaceProjection(result),
          archiveRequired: result.archiveRequired, historyBaselineId: result.historyBaselineId ?? undefined }
        : undefined
      const peerAckEffect = result.effects.find(effect => effect.type === "ackPeer")
      if (peerAckEffect?.authors?.length) await this.options.authorizePeerAuthors?.(peerAckEffect.authors)
      const authorityEffect = result.effects.find(effect => effect.type === "authorityChanged")
      const grantEffect = result.effects.find(effect => effect.type === "grantUpdated")
      if (grantEffect && !this.options.onGrantUpdated) throw new Error("Workspace grant update handler is unavailable")
      const authority: WorkspaceAuthorityCommit | undefined = authorityEffect || grantEffect ? {
        ...(authorityEffect ? { before: authorityEffect.before, after: authorityEffect.after, localRetired: authorityEffect.localRetired } : {}),
        ...(grantEffect ? { grantUpdate: { previous: grantEffect.previous, grant: grantEffect.grant } } : {}),
      } : undefined
      if (authority && !this.options.storage.supportsAuthorityCommit) throw new Error("Workspace authority change requires atomic authority storage")
      if (await this.options.storage.compareAndSet(previous?.revision ?? 0, result.checkpoint, projection, result.reviewPending, receipt, peerAck, authority)) return result
    }
  }

  private async inspect(project = false): Promise<WorkspaceResult<S, P>> {
    return this.evaluate(await this.options.storage.read(), { type: "inspect", metadataOnly: !project })
  }

  private workspaceProjection(result: WorkspaceResult<S, P>): S {
    if (result.state === undefined) throw new Error("Workspace policy did not provide a projection")
    return result.state
  }

  private async ensureCurrent(endpoint?: string): Promise<void> {
    const current = await this.inspect()
    if (!current.transferAllowed || endpoint && !current.peerEndpoints.includes(endpoint)) {
      throw new Error("Workspace transfer access is fenced")
    }
  }

  private readonly refresh = () => {
    const { onInvalidate, onProjection, onError } = this.options
    onInvalidate?.()
    if (onProjection) void this.projection().then(onProjection).catch(error => onError?.(error))
  }

  private readonly poll = () => {
    if (this.polling || globalThis.navigator?.onLine === false || globalThis.document?.visibilityState === "hidden") return
    const now = this.options.clock?.() ?? Date.now()
    const succession = this.successionDelivery
    if (succession && !succession.running && now >= succession.next) {
      succession.running = true
      succession.next = now + peerProbeIntervalMs
      void succession.retry().then(done => {
        if (done && this.successionDelivery === succession) this.successionDelivery = undefined
      }).catch(error => this.options.onError?.(error)).finally(() => { succession.running = false })
    }
    if (this.options.onPeerContact && !this.probing && now >= this.nextProbe) {
      this.probing = true
      this.nextProbe = now + peerProbeIntervalMs
      void this.probeRoutes().catch(error => this.options.onError?.(error)).finally(() => {
        this.probing = false
        this.options.onPresenceChecked?.()
      })
    }
    this.polling = true
    void this.dispatchEvent({ type: this.options.pollPeersOnly ? "tickPeers" : "tick" })
      .catch(error => this.options.onError?.(error)).finally(() => { this.polling = false })
  }

  private async drive(initial: WorkspaceResult<S, P>, strict = false, unavailableBlobs?: Set<string>, mirrorRead?: MirrorRead) {
    const completed: WorkspaceEvent[] = []
    let latest = initial
    const pending = initial.effects.map(effect => ({ effect, state: initial.state }))
    while (pending.length) {
      const { effect, state } = pending.shift()!
      const upload = effect.type === "readLocalBlob" || effect.type === "putChunk" ? effect.descriptor.blobId : undefined
      if (upload && unavailableBlobs?.has(upload)) continue
      try {
        if (effect.type === "invalidate") {
          this.channel?.postMessage({ workspace: effect.workspace })
          this.options.onInvalidate?.()
          if (state !== undefined) this.options.onProjection?.(state)
          continue
        }
        let receipt: VerifiedMirrorReceipt | undefined
        let peerAck: VerifiedPeerAck | undefined
        let coveredHashes: string[] = []
        if (effect.type === "putObject" && this.options.onMirrorReceipt) {
          const inspected = await this.evaluate(await this.options.storage.read(), { type: "inspectMirrorObject", id: effect.id, object: effect.object })
          if (!inspected.mirrorHashes || inspected.mirrorHashes.some(hash => !/^[a-f0-9]{64}$/.test(hash))) throw new Error("Workspace mirror object coverage is unavailable")
          coveredHashes = inspected.mirrorHashes
        }
        if (effect.type === "sendPeer" && this.options.onPeerAck) {
          const inspected = await this.evaluate(await this.options.storage.read(), { type: "inspectPeerFrame", id: effect.id, frame: effect.frame })
          if (!inspected.peerFrameHashes || inspected.peerFrameHashes.some(hash => !/^[a-f0-9]{64}$/.test(hash))) throw new Error("Workspace peer frame coverage is unavailable")
          coveredHashes = inspected.peerFrameHashes
        }
        const event = await this.perform(effect, mirrorRead, value => { receipt = { ...value, coveredHashes } },
          value => { peerAck = { ...value, coveredHashes } })
        if (!event) continue
        const result = await this.transition(() => ({ type: "dispatch", event, metadataOnly: true }), receipt, peerAck)
        if (receipt) await this.options.onMirrorReceipt?.(receipt)
        if (peerAck) await this.options.onPeerAck?.(peerAck)
        latest = result
        completed.push(event)
        pending.push(...result.effects.map(effect => ({ effect, state: result.state })))
      } catch (error) {
        if (upload && unavailableBlobs) unavailableBlobs.add(upload)
        else if (strict) throw error
        else this.options.onError?.(error)
      }
    }
    return { completed, latest }
  }

  private async withPeerConnection<T>(endpoint: string, request: (connection: MeshConnection) => Promise<T>, close = false): Promise<T> {
    const run = (connection: MeshConnection) => {
      if (connection.remoteEndpointId !== endpoint) throw new Error("Workspace peer endpoint mismatch")
      return request(connection)
    }
    if (this.options.withPeerConnection) return this.options.withPeerConnection(endpoint, run)
    const connection = await this.options.connect(endpoint)
    try { return await run(connection) }
    finally { if (close) await connection.close().catch(() => undefined) }
  }

  private async peerRequest<T>(connection: MeshConnection, request: OutgoingPeerRequest, beforeSend?: () => Promise<void>, handshake?: unknown): Promise<T> {
    const stream = await connection.openStream()
    try {
      await beforeSend?.()
      const bytes = encoder.encode(JSON.stringify({ protocol, handshake: handshake ?? this.options.handshake(), ...request }))
      if ("payload" in request && bytes.length > maxFrameBytes) throw new Error("Workspace peer payload exceeds its size limit")
      await stream.send(bytes)
      await stream.closeSend()
      if ("after" in request || "readPayload" in request) return await readFrame(stream) as T
      const timeout = "id" in request ? peerAcknowledgementTimeout(request.frame) : "ownership" in request ? 12_000 : peerAckTimeoutMs
      return await readPeerAcknowledgement(stream, timeout) as T
    } catch (error) {
      await stream.reset?.().catch(() => undefined)
      throw error
    }
  }

  private async perform(effect: Effect, mirrorRead?: MirrorRead,
    captureReceipt?: (receipt: Omit<VerifiedMirrorReceipt, "coveredHashes">) => void,
    capturePeerAck?: (ack: Omit<VerifiedPeerAck, "coveredHashes">) => void): Promise<WorkspaceEvent | undefined> {
    switch (effect.type) {
      case "invalidate": case "ackPeer": case "authorityChanged": return
      case "grantUpdated": await this.options.onGrantUpdated?.({ previous: effect.previous, grant: effect.grant }); return
      case "recoverWorkspace": case "provisionKeeper": case "departed": return this.options.onEffect?.(effect)
    }
    await this.ensureCurrent()
    switch (effect.type) {
      case "sendPeer": {
        const { ack } = await this.withPeerConnection(effect.endpoint, connection =>
          this.peerRequest<{ ack: string }>(connection, { id: effect.id, frame: effect.frame }, () => this.ensureCurrent(effect.endpoint)))
        if (ack !== effect.id) throw new Error("Workspace ACK does not match batch")
        capturePeerAck?.({ device: effect.device, endpoint: effect.endpoint, frameId: effect.id })
        return { type: "peerAck", device: effect.device, endpoint: effect.endpoint, id: effect.id }
      }
      case "sendPeerPayload": {
        const send = this.options.sendPeerPayload
        const { endpoint, device, person, generation } = effect
        const remote = await this.withPeerConnection(endpoint, connection => probeWorkspacePeer(connection, this.options.handshake()))
        const verified = await this.peerPayloadAuthorization(endpoint, remote.handshake)
        if (verified.peer.device !== device || verified.peer.person !== person) throw new Error("Workspace payload peer changed")
        for (const payload of await this.samePersonPayloads(verified.peer, verified.ensureCurrent)) {
          await this.sendPeerPayload(endpoint, payload, generation, verified.ensureCurrent)
        }
        for (const payload of await this.grantUpdatePayloads(verified.peer, verified.ensureCurrent)) {
          await this.sendPeerPayload(endpoint, payload, generation, verified.ensureCurrent)
        }
        for (const payload of await this.authorityPayloads(verified.ensureCurrent)) {
          await this.sendPeerPayload(endpoint, payload, generation, verified.ensureCurrent)
        }
        for (const payload of await this.successionPayloads(verified.ensureCurrent)) {
          await this.sendPeerPayload(endpoint, payload, generation, verified.ensureCurrent)
        }
        await send?.(verified.peer, (payload, ensureCurrent) => this.sendPeerPayload(endpoint, payload, generation, async () => {
          await verified.ensureCurrent()
          await ensureCurrent?.()
        }))
        return { type: "peerPayloadAck", endpoint, device, generation }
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
      case "inventory": {
        const inventory = await inventoryRustyObjects(access, effect.after, fetcher)
        if (mirrorRead && inventory.objectCount !== undefined && inventory.maxSequence !== undefined) {
          mirrorRead.inventory = { objectCount: inventory.objectCount, maxSequence: inventory.maxSequence }
        }
        return { type: "mirrorInventory", after: effect.after, entries: inventory.objects }
      }
      case "getObject":
        if (mirrorRead) {
          mirrorRead.downloaded = true
          mirrorRead.onDownload?.()
        }
        return { type: "mirrorObject", sequence: effect.sequence, object: await downloadRustyObject(access, effect.objectId, fetcher) }
      case "putObject": {
        try {
          const receipt = await uploadRustyObject(access, effect.object, undefined, effect.observedSequence, fetcher)
          captureReceipt?.({ receipt, object: effect.object, requestId: receipt.payload.requestId })
        } catch (error) {
          if (error instanceof RustyResponseError && error.status === 409 && error.code === "checkpoint_generation_required") {
            return { type: "mirrorWriteRejected", id: effect.id }
          }
          throw error
        }
        return { type: "mirrorStored", id: effect.id }
      }
      case "putChunk": {
        const receipt = await putRustyBlobChunk(access, effect.objectId, Uint8Array.from(effect.bytes), fetcher)
        return { type: "blobStored", blobId: effect.descriptor.blobId, index: effect.index, objectId: effect.objectId, receipt }
      }
    }
  }

}

async function readFrame(stream: MeshStream, maximumBytes = maxFrameBytes): Promise<unknown> {
  if (!stream.readRaw) throw new Error("Workspace RPC requires bounded raw streams")
  return JSON.parse(decoder.decode(await stream.readRaw(maximumBytes)))
}

function peerAcknowledgementTimeout(frame: unknown): number {
  const blobs = (frame as { departureBlobs?: BlobDescriptor[] } | null)?.departureBlobs
  if (!blobs?.length) return peerAckTimeoutMs
  const chunks = blobs.reduce((total, descriptor) => total + Math.ceil(descriptor.size / BLOB_CHUNK_BYTES), 0)
  return Math.min(2 ** 31 - 1, 12_000 + 2_000 * chunks)
}

async function readPeerAcknowledgement(stream: MeshStream, timeout: number): Promise<unknown> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new MeshNetworkError("Workspace journal acknowledgement timed out")), timeout)
  })
  try { return await Promise.race([readFrame(stream, maxPeerAckBytes), deadline]) }
  finally { clearTimeout(timer) }
}
