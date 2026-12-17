import {
  authorizeIdentityDataDevice,
  canonicalizeJson,
  sha256Base64Url,
  signEnvelope,
  toBase64Url,
  verifyEnvelope,
  verifyDeviceCertificateChain,
  verifyIdentityAuthorityView,
  type DeviceCertificate,
  type IdentityAuthorityView,
  type LocalProfile,
  type SignedEnvelope,
  type VerifiedIdentityAuthorityView,
} from "@meta-uber/mesh-identity"
import { decodeBlindBytes, type RustyReplicaAccess } from "@meta-uber/mesh-replication/rusty-replica"
import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"
import type { WorkspaceGrant, WorkspaceAuthority, WorkspaceMemberBundle } from "./index"

const domain = "MESH-OWNER-RECONNECT/1"
const maxLifetimeMs = 10 * 60 * 1000

export type OwnerReconnectSession = {
  invitationId: string
  workspaceId: string
  issuerPersonId: string
  issuerDeviceId: string
  issuerPublicKey: string
  issuerEndpoint: string
  issuerRelayUrl?: string
  expiresAt: string
  secret: string
}

/** Existing owner-scoped storage fields only. Participant access wrappers never cross this contract. */
export type OwnerReplicaConfig = RustyReplicaAccess & {
  purpose?: "workspace"
  workspaceId: string
  keyEpoch: number
  contentKey: string
  historicalContentKeys?: Record<string, string>
  historicalContentKeyVariants?: Record<string, string[]>
  cursor?: number
  lastUploaded?: string
  preferenceRevision?: string
  removalPending?: boolean
}

export type OwnerReconnectAuthority = {
  genesisOwner: WorkspaceAuthority
  genesisEpoch: number
  currentOwner: WorkspaceAuthority
  currentEpoch: number
  ownershipTransfers: unknown[]
  successionClaims: unknown[]
  revocations: unknown[]
  deviceRevocations: unknown[]
  departures: unknown[]
}

/** Saved workspace invitation payload, carried intact to restore normal workspace connectivity. */
export type OwnerReconnectMeshEnvelope = {
  version: 1
  workspaceId: string
  ownerPersonId: string
  ownerPublicKey: string
  ownerCertificates: unknown[]
  transportSecret: string
  epoch: number
  peers: unknown[]
  departures?: unknown[]
  deviceRevocations?: unknown[]
  revocations?: unknown[]
  ownerHistory?: unknown[]
  ownershipTransfers?: unknown[]
  successionPolicy?: unknown
  successionVotes?: unknown[]
  successionClaims?: unknown[]
  scopeAuthoritySnapshot?: unknown
}

export type OwnerReconnectSourceState = {
  title: string
  workspaceAuthority: OwnerReconnectAuthority
  scopeAuthoritySnapshot: unknown
  grant: WorkspaceGrant
  meshEnvelope: OwnerReconnectMeshEnvelope
  sourcePeer: WorkspaceMemberBundle
  replicaConfig?: OwnerReplicaConfig
  ownerStorageProof?: OwnerReconnectOwnerStorageProof
}

export type OwnerReconnectOwnerStorageProof = {
  authorization: SignedEnvelope<Record<string, unknown> & { kind: "workspace-rusty-access"; version: 2 }>
  certificates: DeviceCertificate[]
}

export type OwnerReconnectApprovalIntent = {
  workspaceId: string
  scopeId: string
  ownerPersonId: string
  sourcePersonId: string
  sourceRole: "editor" | "visitor"
  expiresAt: string
}
export type OwnerReconnectAuthenticatedPeer = { workspaceId: string; personId: string; deviceId: string }

export type OwnerReconnectHello = SignedEnvelope<{
  kind: "mesh-owner-reconnect-hello"
  version: 1
  invitationId: string
  workspaceId: string
  ownerPersonId: string
  ownerPublicKey: string
  ownerDeviceId: string
  ownerDevicePublicKey: string
  ownerEndpointId: string
  ownerAuthorityView: IdentityAuthorityView
  nonce: string
  issuedAt: string
  expiresAt: string
}>

export type OwnerReconnectChallenge = SignedEnvelope<{
  kind: "mesh-owner-reconnect-challenge"
  version: 1
  invitationId: string
  workspaceId: string
  scopeId: string
  ownerPersonId: string
  ownerPublicKey: string
  ownerDeviceId: string
  ownerDevicePublicKey: string
  ownerEndpointId: string
  sourceEndpointId: string
  sourcePersonId: string
  sourceDeviceId: string
  sourcePublicKey: string
  sourceDevicePublicKey: string
  sourceAuthorityView: IdentityAuthorityView
  sourceWorkspaceAccessProof: { grant: WorkspaceGrant; workspaceAuthority: OwnerReconnectAuthority }
  scopeAuthoritySnapshot: unknown
  helloDigest: string
  nonce: string
  issuedAt: string
  expiresAt: string
}>

export type OwnerReconnectApproval = SignedEnvelope<{
  kind: "mesh-owner-reconnect-approval"
  version: 1
  invitationId: string
  workspaceId: string
  scopeId: string
  ownerPersonId: string
  ownerDeviceId: string
  challengeDigest: string
  ownerAuthorityView: IdentityAuthorityView
  approvedAt: string
}>

export type OwnerReconnectOffer = {
  envelope: SignedEnvelope<{
    kind: "mesh-owner-reconnect-offer"
    version: 2
    invitationId: string
    workspaceId: string
    scopeId: string
    ownerPersonId: string
    ownerDeviceId: string
    ownerEndpointId: string
    sourceEndpointId: string
    sourcePersonId: string
    sourceDeviceId: string
    challengeDigest: string
    approvalDigest: string
    sourceAuthorityView: IdentityAuthorityView
    contentDigest: string
    issuedAt: string
    expiresAt: string
  }>
  content: OwnerReconnectSourceState
}

export type VerifiedOwnerReconnectWorkspace = OwnerReconnectSourceState & {
  workspaceId: string
  sourcePersonId: string
  sourceDeviceId: string
  sourceEndpointId: string
  sourceRole: "editor" | "visitor"
  offerDigest: string
}

export type OwnerReconnectReceipt = SignedEnvelope<{
  kind: "mesh-owner-reconnect-receipt"
  version: 1
  invitationId: string
  workspaceId: string
  ownerPersonId: string
  sourcePersonId: string
  offerDigest: string
  committedAt: string
}>

export type OwnerReconnectMessage = OwnerReconnectHello | OwnerReconnectChallenge | OwnerReconnectApproval |
  OwnerReconnectOffer | OwnerReconnectReceipt

export function encodeOwnerReconnectMessage(value: OwnerReconnectMessage): Uint8Array {
  const captured = captureJson(value)
  return new TextEncoder().encode(JSON.stringify(captured))
}

export function decodeOwnerReconnectMessage(bytes: Uint8Array): OwnerReconnectMessage {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > 16 * 1024 * 1024) {
    throw new Error("Invalid owner reconnect message size")
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as OwnerReconnectMessage
  } catch {
    throw new Error("Invalid owner reconnect message")
  }
}

export async function createOwnerReconnectHello(input: {
  session: OwnerReconnectSession
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  endpointId: string
  now?: number
}): Promise<OwnerReconnectHello> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  if (!input.endpointId) throw new Error("Owner reconnect endpoint is required")
  const authorityView = await currentIdentityView(input.profile, input.authorityView)
  const ownerDevicePublicKey = await authorizeIdentityDataDevice(authorityView, input.profile.device.deviceId)
  if (ownerDevicePublicKey !== input.profile.device.publicKey) throw new Error("Owner reconnect device is not active")
  const issuedAt = new Date(now).toISOString()
  const expiresAt = earlierTime(Date.parse(session.expiresAt), now + maxLifetimeMs)
  return signEnvelope(input.profile.privateKeys.devicePrivateKey, {
    kind: "mesh-owner-reconnect-hello", version: 1,
    invitationId: session.invitationId, workspaceId: session.workspaceId,
    ownerPersonId: input.profile.identity.personId, ownerPublicKey: input.profile.identity.publicKey,
    ownerDeviceId: input.profile.device.deviceId, ownerDevicePublicKey,
    ownerEndpointId: input.endpointId,
    ownerAuthorityView: authorityView, nonce: randomNonce(), issuedAt, expiresAt,
  }, input.profile.device.deviceId, domain) as Promise<OwnerReconnectHello>
}

export async function createOwnerReconnectChallenge(input: {
  session: OwnerReconnectSession
  hello: OwnerReconnectHello
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  source: OwnerReconnectSourceState
  sourceEndpointId: string
  now?: number
}): Promise<OwnerReconnectChallenge> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  if (!input.sourceEndpointId) throw new Error("Owner reconnect source endpoint is required")
  const sourceView = await currentIdentityView(input.profile, input.authorityView)
  const sourceKey = await authorizeIdentityDataDevice(sourceView, input.profile.device.deviceId)
  if (sourceKey !== input.profile.device.publicKey) throw new Error("Owner reconnect source device is not active")
  await verifyHelloForSession(input.hello, session, now)
  const ownerScope = validateCurrentScope(input.source.scopeAuthoritySnapshot, session.workspaceId, now)
  const ownerAuthority = input.source.workspaceAuthority.currentOwner
  if (ownerScope.controller.personId !== ownerAuthority.personId || ownerScope.controller.publicKey !== ownerAuthority.publicKey) {
    throw new Error("Rusty scope controller differs from current workspace owner")
  }
  if (input.profile.identity.personId === ownerAuthority.personId ||
      input.hello.payload.ownerPersonId !== ownerAuthority.personId ||
      input.hello.payload.ownerPublicKey !== ownerAuthority.publicKey) {
    throw new Error("Owner reconnect request does not match the current workspace owner")
  }
  await verifySourceReadAccess(input.source, input.profile, session.workspaceId, now,
    input.sourceEndpointId)
  const storage = ownerReconnectStorage(input.source)
  const expiresAt = earlierTime(Date.parse(session.expiresAt), Date.parse(input.hello.payload.expiresAt), now + maxLifetimeMs)
  return signEnvelope(input.profile.privateKeys.devicePrivateKey, {
    kind: "mesh-owner-reconnect-challenge", version: 1,
    invitationId: session.invitationId, workspaceId: session.workspaceId,
    scopeId: storage?.replicaConfig.scopeId ?? session.workspaceId,
    ownerPersonId: ownerAuthority.personId, ownerPublicKey: ownerAuthority.publicKey,
    ownerDeviceId: input.hello.payload.ownerDeviceId,
    ownerDevicePublicKey: input.hello.payload.ownerDevicePublicKey,
    ownerEndpointId: input.hello.payload.ownerEndpointId,
    sourceEndpointId: input.sourceEndpointId,
    sourcePersonId: input.profile.identity.personId, sourceDeviceId: input.profile.device.deviceId,
    sourcePublicKey: input.profile.identity.publicKey, sourceDevicePublicKey: sourceKey, sourceAuthorityView: sourceView,
    sourceWorkspaceAccessProof: { grant: input.source.grant, workspaceAuthority: input.source.workspaceAuthority },
    scopeAuthoritySnapshot: input.source.scopeAuthoritySnapshot,
    helloDigest: await digest(input.hello), nonce: randomNonce(),
    issuedAt: new Date(now).toISOString(), expiresAt,
  }, input.profile.device.deviceId, domain) as Promise<OwnerReconnectChallenge>
}

export async function createOwnerReconnectApproval(input: {
  session: OwnerReconnectSession
  hello: OwnerReconnectHello
  challenge: OwnerReconnectChallenge
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  now?: number
}): Promise<OwnerReconnectApproval> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  const authorityView = await currentIdentityView(input.profile, input.authorityView)
  await verifyHelloForSession(input.hello, session, now)
  await verifyChallengeForSession(input.challenge, session, input.hello, now)
  const ownerKey = await authorizeIdentityDataDevice(authorityView, input.profile.device.deviceId)
  if (ownerKey !== input.profile.device.publicKey || input.profile.identity.personId !== input.challenge.payload.ownerPersonId ||
      input.profile.identity.publicKey !== input.challenge.payload.ownerPublicKey ||
      input.profile.device.deviceId !== input.challenge.payload.ownerDeviceId) {
    throw new Error("Owner reconnect challenge is for another current Identity device")
  }
  return signEnvelope(input.profile.privateKeys.devicePrivateKey, {
    kind: "mesh-owner-reconnect-approval", version: 1,
    invitationId: session.invitationId, workspaceId: session.workspaceId,
    scopeId: input.challenge.payload.scopeId,
    ownerPersonId: input.profile.identity.personId, ownerDeviceId: input.profile.device.deviceId,
    challengeDigest: await digest(input.challenge), ownerAuthorityView: authorityView,
    approvedAt: new Date(now).toISOString(),
  }, input.profile.device.deviceId, domain) as Promise<OwnerReconnectApproval>
}

export async function ownerReconnectApprovalIntent(input: { session: OwnerReconnectSession; hello: OwnerReconnectHello;
  challenge: OwnerReconnectChallenge; profile: LocalProfile; authorityView: IdentityAuthorityView; now?: number }): Promise<OwnerReconnectApprovalIntent> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  const view = await currentIdentityView(input.profile, input.authorityView)
  await verifyHelloForSession(input.hello, session, now)
  await verifyChallengeForSession(input.challenge, session, input.hello, now)
  const ownerKey = await authorizeIdentityDataDevice(view, input.profile.device.deviceId)
  if (ownerKey !== input.profile.device.publicKey || input.profile.identity.personId !== input.challenge.payload.ownerPersonId ||
      input.profile.device.deviceId !== input.challenge.payload.ownerDeviceId) {
    throw new Error("Owner reconnect challenge is for another current Identity device")
  }
  return {
    workspaceId: input.challenge.payload.workspaceId,
    scopeId: input.challenge.payload.scopeId,
    ownerPersonId: input.challenge.payload.ownerPersonId,
    sourcePersonId: input.challenge.payload.sourcePersonId,
    sourceRole: input.challenge.payload.sourceWorkspaceAccessProof.grant.payload.role as "editor" | "visitor",
    expiresAt: input.challenge.payload.expiresAt,
  }
}

export async function ownerReconnectAuthenticatedPeer(sessionValue: OwnerReconnectSession,
  hello: OwnerReconnectHello, now = Date.now()): Promise<OwnerReconnectAuthenticatedPeer> {
  const session = validateSession(sessionValue, now)
  await verifyHelloForSession(hello, session, now)
  return { workspaceId: session.workspaceId, personId: hello.payload.ownerPersonId, deviceId: hello.payload.ownerDeviceId }
}

export async function createOwnerReconnectOffer(input: {
  session: OwnerReconnectSession
  hello: OwnerReconnectHello
  challenge: OwnerReconnectChallenge
  approval: OwnerReconnectApproval
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  source: OwnerReconnectSourceState
  sourceEndpointId: string
  now?: number
}): Promise<OwnerReconnectOffer> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  if (!input.sourceEndpointId) throw new Error("Owner reconnect source endpoint is required")
  await verifyHelloForSession(input.hello, session, now)
  await verifyChallengeForSession(input.challenge, session, input.hello, now)
  await verifyApprovalForChallenge(input.approval, input.challenge, now)
  const sourceView = await currentIdentityView(input.profile, input.authorityView)
  const sourceKey = await authorizeIdentityDataDevice(sourceView, input.profile.device.deviceId)
  if (sourceKey !== input.profile.device.publicKey || input.challenge.payload.sourcePersonId !== input.profile.identity.personId ||
      input.challenge.payload.sourceDeviceId !== input.profile.device.deviceId ||
      input.challenge.payload.sourceEndpointId !== input.sourceEndpointId ||
      canonicalizeJson(sourceView) !== canonicalizeJson(input.challenge.payload.sourceAuthorityView)) {
    throw new Error("Owner reconnect source does not match the invitation")
  }
  await verifySourceReadAccess(input.source, input.profile, session.workspaceId, now, input.sourceEndpointId)
  if (canonicalizeJson(input.source.scopeAuthoritySnapshot) !== canonicalizeJson(input.challenge.payload.scopeAuthoritySnapshot) ||
      canonicalizeJson(input.source.workspaceAuthority.currentOwner) !==
      canonicalizeJson(input.challenge.payload.sourceWorkspaceAccessProof.workspaceAuthority.currentOwner) ||
      canonicalizeJson(input.source.grant) !== canonicalizeJson(input.challenge.payload.sourceWorkspaceAccessProof.grant)) {
    throw new Error("Owner reconnect source authority changed after challenge")
  }
  const storage = ownerReconnectStorage(input.source)
  if (storage) {
    validateReplicaConfig(storage.replicaConfig, session.workspaceId, input.challenge.payload.scopeId)
  } else if (input.challenge.payload.scopeId !== session.workspaceId) {
    throw new Error("Owner reconnect challenge has an unexpected storage scope")
  }
  const content = captureJson({
    title: input.source.title,
    workspaceAuthority: input.source.workspaceAuthority,
    sourcePeer: input.source.sourcePeer,
    scopeAuthoritySnapshot: input.source.scopeAuthoritySnapshot,
    grant: input.source.grant,
    meshEnvelope: input.source.meshEnvelope,
    ...(storage ? {
      replicaConfig: normalizeOwnerReplicaConfig(storage.replicaConfig),
      ownerStorageProof: storage.ownerStorageProof,
    } : {}),
  })
  const contentDigest = await digest(content)
  const expiresAt = earlierTime(Date.parse(session.expiresAt), Date.parse(input.challenge.payload.expiresAt))
  const envelope = await signEnvelope(input.profile.privateKeys.devicePrivateKey, {
    kind: "mesh-owner-reconnect-offer", version: 2,
    invitationId: session.invitationId, workspaceId: session.workspaceId,
    scopeId: input.challenge.payload.scopeId,
    ownerPersonId: input.challenge.payload.ownerPersonId,
    ownerDeviceId: input.challenge.payload.ownerDeviceId,
    sourcePersonId: input.profile.identity.personId, sourceDeviceId: input.profile.device.deviceId,
    ownerEndpointId: input.challenge.payload.ownerEndpointId, sourceEndpointId: input.sourceEndpointId,
    challengeDigest: await digest(input.challenge), approvalDigest: await digest(input.approval),
    sourceAuthorityView: sourceView, contentDigest,
    issuedAt: new Date(now).toISOString(), expiresAt,
  }, input.profile.device.deviceId, domain)
  return { envelope: envelope as OwnerReconnectOffer["envelope"], content }
}

export async function verifyOwnerReconnectOffer(input: {
  session: OwnerReconnectSession
  hello: OwnerReconnectHello
  challenge: OwnerReconnectChallenge
  approval: OwnerReconnectApproval
  offer: OwnerReconnectOffer
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  ownerEndpointId: string
  now?: number
}): Promise<VerifiedOwnerReconnectWorkspace> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  const ownerView = await currentIdentityView(input.profile, input.authorityView)
  const ownerKey = await authorizeIdentityDataDevice(ownerView, input.profile.device.deviceId)
  if (ownerKey !== input.profile.device.publicKey) throw new Error("Owner reconnect device is not active")
  await verifyHelloForSession(input.hello, session, now)
  await verifyChallengeForSession(input.challenge, session, input.hello, now)
  await verifyApprovalForChallenge(input.approval, input.challenge, now)
  const payload = input.offer.envelope?.payload
  if (!payload || payload.kind !== "mesh-owner-reconnect-offer" || payload.version !== 2 ||
      payload.invitationId !== session.invitationId || payload.workspaceId !== session.workspaceId ||
      payload.scopeId !== input.challenge.payload.scopeId || payload.ownerPersonId !== input.profile.identity.personId ||
      payload.ownerDeviceId !== input.profile.device.deviceId ||
      payload.ownerEndpointId !== input.ownerEndpointId ||
      payload.sourceEndpointId !== input.challenge.payload.sourceEndpointId ||
      payload.sourcePersonId !== input.challenge.payload.sourcePersonId ||
      payload.sourceDeviceId !== input.challenge.payload.sourceDeviceId ||
      canonicalizeJson(payload.sourceAuthorityView) !== canonicalizeJson(input.challenge.payload.sourceAuthorityView) ||
      payload.challengeDigest !== await digest(input.challenge) || payload.approvalDigest !== await digest(input.approval) ||
      !Number.isFinite(Date.parse(payload.expiresAt)) || !Number.isFinite(Date.parse(payload.issuedAt)) ||
      Date.parse(payload.expiresAt) <= now || Date.parse(payload.issuedAt) > now + 5 * 60 * 1000) {
    throw new Error("Owner reconnect offer does not match the approved challenge")
  }
  const sourceView = await verifyIdentityAuthorityView(payload.sourceAuthorityView)
  const sourceKey = await authorizeIdentityDataDevice(sourceView, payload.sourceDeviceId)
  if (sourceView.personId !== payload.sourcePersonId || sourceKey !== input.challenge.payload.sourceDevicePublicKey ||
      input.offer.envelope.signerKeyId !== payload.sourceDeviceId ||
      !await verifyEnvelope(input.offer.envelope, sourceKey, domain)) {
    throw new Error("Owner reconnect offer is not signed by the active source device")
  }
  const content = captureJson(input.offer.content)
  if (await digest(content) !== payload.contentDigest) throw new Error("Owner reconnect offer content changed")
  if (!content || Object.keys(content).some(key =>
    !["title", "workspaceAuthority", "sourcePeer", "scopeAuthoritySnapshot", "grant", "meshEnvelope", "replicaConfig", "ownerStorageProof"].includes(key))) {
    throw new Error("Invalid owner reconnect access offer")
  }
  const source = content as OwnerReconnectSourceState
  const sourceRole = await verifySourceReadAccess(source,
    { identity: { personId: payload.sourcePersonId }, device: { deviceId: payload.sourceDeviceId } },
    session.workspaceId, now, payload.sourceEndpointId)
  const owner = source.workspaceAuthority.currentOwner
  if (owner.personId !== input.profile.identity.personId || owner.publicKey !== input.profile.identity.publicKey ||
      canonicalizeJson(source.scopeAuthoritySnapshot) !== canonicalizeJson(input.challenge.payload.scopeAuthoritySnapshot) ||
      canonicalizeJson(source.grant) !== canonicalizeJson(input.challenge.payload.sourceWorkspaceAccessProof.grant)) {
    throw new Error("Owner reconnect authority differs from the approved challenge")
  }
  const storage = ownerReconnectStorage(source)
  if (storage) validateReplicaConfig(storage.replicaConfig, session.workspaceId, payload.scopeId)
  else if (payload.scopeId !== session.workspaceId) throw new Error("Owner reconnect offer has an unexpected storage scope")
  return { ...source, workspaceId: session.workspaceId, sourcePersonId: payload.sourcePersonId,
    sourceDeviceId: payload.sourceDeviceId, sourceEndpointId: payload.sourceEndpointId, sourceRole, offerDigest: await digest(input.offer) }
}

export async function createOwnerReconnectReceipt(input: {
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  session: OwnerReconnectSession
  verified: VerifiedOwnerReconnectWorkspace
  now?: number
}): Promise<OwnerReconnectReceipt> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  const view = await currentIdentityView(input.profile, input.authorityView)
  const publicKey = await authorizeIdentityDataDevice(view, input.profile.device.deviceId)
  if (publicKey !== input.profile.device.publicKey || input.verified.workspaceId !== session.workspaceId) {
    throw new Error("Owner reconnect receipt identity changed")
  }
  return signEnvelope(input.profile.privateKeys.devicePrivateKey, {
    kind: "mesh-owner-reconnect-receipt", version: 1,
    invitationId: session.invitationId, workspaceId: session.workspaceId,
    ownerPersonId: input.profile.identity.personId, sourcePersonId: input.verified.sourcePersonId,
    offerDigest: input.verified.offerDigest, committedAt: new Date(now).toISOString(),
  }, input.profile.device.deviceId, domain) as Promise<OwnerReconnectReceipt>
}

export async function verifyOwnerReconnectReceipt(input: {
  session: OwnerReconnectSession
  hello: OwnerReconnectHello
  challenge: OwnerReconnectChallenge
  offer: OwnerReconnectOffer
  receipt: OwnerReconnectReceipt
  now?: number
}): Promise<void> {
  const now = input.now ?? Date.now()
  const session = validateSession(input.session, now)
  const payload = input.receipt?.payload
  if (!payload || payload.kind !== "mesh-owner-reconnect-receipt" || payload.version !== 1 ||
      payload.invitationId !== session.invitationId || payload.workspaceId !== session.workspaceId ||
      payload.ownerPersonId !== input.challenge.payload.ownerPersonId ||
      payload.sourcePersonId !== input.offer.envelope.payload.sourcePersonId ||
      payload.offerDigest !== await digest(input.offer)) {
    throw new Error("Owner reconnect receipt does not match the committed offer")
  }
  const view = await verifyIdentityAuthorityView(input.hello.payload.ownerAuthorityView)
  const key = await authorizeIdentityDataDevice(view, input.receipt.signerKeyId)
  if (input.receipt.signerKeyId !== input.challenge.payload.ownerDeviceId ||
      key !== input.challenge.payload.ownerDevicePublicKey || !await verifyEnvelope(input.receipt, key, domain)) {
    throw new Error("Owner reconnect receipt is not signed by the approved owner device")
  }
}

async function verifyHelloForSession(hello: OwnerReconnectHello, session: OwnerReconnectSession, now: number): Promise<void> {
  const payload = hello?.payload
  if (!payload || payload.kind !== "mesh-owner-reconnect-hello" || payload.version !== 1 ||
      payload.invitationId !== session.invitationId || payload.workspaceId !== session.workspaceId ||
      payload.ownerPersonId !== await keyId(payload.ownerPublicKey) ||
      !payload.ownerEndpointId ||
      payload.ownerDeviceId !== hello.signerKeyId || Date.parse(payload.expiresAt) <= now ||
      !Number.isFinite(Date.parse(payload.expiresAt)) || !Number.isFinite(Date.parse(payload.issuedAt)) ||
      Date.parse(payload.issuedAt) > now + 5 * 60 * 1000 || Date.parse(payload.expiresAt) > Date.parse(session.expiresAt)) {
    throw new Error("Invalid or expired owner reconnect hello")
  }
  const view = await verifyIdentityAuthorityView(payload.ownerAuthorityView)
  const key = await authorizeIdentityDataDevice(view, payload.ownerDeviceId)
  if (view.personId !== payload.ownerPersonId || key !== payload.ownerDevicePublicKey ||
      !await verifyEnvelope(hello, key, domain)) throw new Error("Owner reconnect hello has no active Identity device proof")
}

async function verifyChallengeForSession(challenge: OwnerReconnectChallenge, session: OwnerReconnectSession,
  hello: OwnerReconnectHello, now: number): Promise<void> {
  const payload = challenge?.payload
  if (!payload || payload.kind !== "mesh-owner-reconnect-challenge" || payload.version !== 1 ||
      payload.invitationId !== session.invitationId || payload.workspaceId !== session.workspaceId ||
      payload.ownerPersonId !== hello.payload.ownerPersonId || payload.ownerPublicKey !== hello.payload.ownerPublicKey ||
      payload.ownerDeviceId !== hello.payload.ownerDeviceId || payload.helloDigest !== await digest(hello) ||
      payload.ownerEndpointId !== hello.payload.ownerEndpointId || payload.sourceEndpointId !== session.issuerEndpoint ||
      payload.sourcePersonId !== session.issuerPersonId || payload.sourceDeviceId !== session.issuerDeviceId ||
      Date.parse(payload.expiresAt) <= now ||
      !Number.isFinite(Date.parse(payload.expiresAt)) || !Number.isFinite(Date.parse(payload.issuedAt)) ||
      Date.parse(payload.issuedAt) > now + 5 * 60 * 1000 || Date.parse(payload.expiresAt) > Date.parse(session.expiresAt)) {
    throw new Error("Invalid or expired owner reconnect challenge")
  }
  const sourceView = await verifyIdentityAuthorityView(payload.sourceAuthorityView)
  const sourceKey = await authorizeIdentityDataDevice(sourceView, payload.sourceDeviceId)
  if (sourceView.personId !== payload.sourcePersonId || sourceView.identityPublicKey !== payload.sourcePublicKey ||
      sourceKey !== payload.sourceDevicePublicKey || sourceKey !== session.issuerPublicKey ||
      challenge.signerKeyId !== payload.sourceDeviceId || !await verifyEnvelope(challenge, sourceKey, domain)) {
    throw new Error("Owner reconnect challenge has no active source device proof")
  }
  const scope = validateCurrentScope(payload.scopeAuthoritySnapshot, session.workspaceId, now)
  if (scope.scopeId !== session.workspaceId || scope.controller.personId !== payload.ownerPersonId ||
      scope.controller.publicKey !== payload.ownerPublicKey) {
    throw new Error("Owner reconnect challenge names a different scope controller")
  }
  verifyOwnerMembershipProof(payload.sourceWorkspaceAccessProof.workspaceAuthority, payload.sourceWorkspaceAccessProof.grant,
    payload.sourcePersonId, payload.sourceDeviceId, session.workspaceId, scope.controller, now)
}

async function verifyApprovalForChallenge(approval: OwnerReconnectApproval, challenge: OwnerReconnectChallenge, now: number): Promise<void> {
  const payload = approval?.payload
  const expectedChallenge = await digest(challenge)
  if (!payload || payload.kind !== "mesh-owner-reconnect-approval" || payload.version !== 1 ||
      payload.invitationId !== challenge.payload.invitationId || payload.workspaceId !== challenge.payload.workspaceId ||
      payload.scopeId !== challenge.payload.scopeId || payload.ownerPersonId !== challenge.payload.ownerPersonId ||
      payload.ownerDeviceId !== challenge.payload.ownerDeviceId || payload.challengeDigest !== expectedChallenge ||
      !Number.isFinite(Date.parse(payload.approvedAt)) ||
      Date.parse(payload.approvedAt) > now + 5 * 60 * 1000) {
    throw new Error("Owner reconnect approval does not match the challenge")
  }
  const view = await verifyIdentityAuthorityView(payload.ownerAuthorityView)
  const key = await authorizeIdentityDataDevice(view, payload.ownerDeviceId)
  if (view.personId !== payload.ownerPersonId || key !== challenge.payload.ownerDevicePublicKey ||
      approval.signerKeyId !== payload.ownerDeviceId || !await verifyEnvelope(approval, key, domain)) {
    throw new Error("Owner reconnect approval has no active owner device proof")
  }
}

async function verifySourceReadAccess(source: OwnerReconnectSourceState,
  profile: { identity: { personId: string }; device: { deviceId: string } },
  workspaceId: string, now: number, endpoint: string): Promise<"editor" | "visitor"> {
  if (typeof source.title !== "string" || !source.title.trim() || source.title.length > 512) {
    throw new Error("Invalid owner reconnect board title")
  }
  const { workspaceAuthority: authority, scopeAuthoritySnapshot, grant, meshEnvelope: envelope } = source
  const owner = authority.currentOwner
  const scope = validateCurrentScope(scopeAuthoritySnapshot, workspaceId, now)
  if (scope.controller.personId !== owner.personId || scope.controller.publicKey !== owner.publicKey) {
    throw new Error("Rusty scope controller differs from current workspace owner")
  }
  const { personId } = profile.identity
  const { deviceId } = profile.device
  verifyOwnerMembershipProof(authority, grant, personId, deviceId, workspaceId, owner, now)
  const state = meshRustRuntime().state
  if (!envelope || envelope.workspaceId !== workspaceId || envelope.ownerPersonId !== owner.personId ||
      envelope.ownerPublicKey !== owner.publicKey || canonicalizeJson(envelope.scopeAuthoritySnapshot) !== canonicalizeJson(scopeAuthoritySnapshot) ||
      !state.isWorkspaceEnvelope(envelope, now)) {
    throw new Error("Owner reconnect source has no current durable mesh invitation")
  }
  const credential = state.planInvitationCredential({ workspaceId, envelope, previousCredential: null, previousAuthority: null,
    localPersonId: personId, localGrant: grant, updatedAt: new Date(now).toISOString() })
  if (state.hasAuthorityConflict(credential) || state.isGrantRevoked(credential, personId, grant) ||
      state.hasLeftWorkspace(credential, personId, grant) || state.isDeviceRevoked(credential, personId, deviceId)) {
    throw new Error("Owner reconnect source workspace access is revoked")
  }
  const verifyRoute = (peer: unknown) => {
    const verified = state.verifyWorkspaceMemberBundle(peer, { workspaceId, ownerPersonId: owner.personId,
      ownerPublicKey: owner.publicKey, ownerCertificates: envelope.ownerCertificates,
      ownerHistory: envelope.ownerHistory ?? [owner], allowStaleRoute: false }, now) as {
      payload: { personId: string; deviceId: string; endpoint: string }; grant?: WorkspaceGrant; role: string
    }
    if (verified.payload.personId !== personId || verified.payload.deviceId !== deviceId ||
        canonicalizeJson(verified.grant) !== canonicalizeJson(grant) || verified.role !== grant.payload.role) {
      throw new Error("Owner reconnect source route does not match its signed board grant")
    }
    return verified.payload.endpoint
  }
  if (verifyRoute(source.sourcePeer) !== endpoint) throw new Error("Owner reconnect source route differs from the pairing endpoint")
  if (!envelope.peers.some(peer => {
    try { return verifyRoute(peer) !== endpoint } catch { return false }
  })) throw new Error("Owner reconnect source has no persistent workspace route")
  const storage = ownerReconnectStorage(source)
  if (storage) {
    validateReplicaConfig(storage.replicaConfig, workspaceId, storage.replicaConfig.scopeId)
    await verifyOwnerStorageProof(storage.ownerStorageProof, storage.replicaConfig, scopeAuthoritySnapshot, authority, workspaceId, owner)
  }
  return grant.payload.role as "editor" | "visitor"
}

function ownerReconnectStorage(source: { replicaConfig?: unknown; ownerStorageProof?: unknown }):
  { replicaConfig: OwnerReplicaConfig; ownerStorageProof: OwnerReconnectOwnerStorageProof } | undefined {
  const hasConfig = Object.hasOwn(source, "replicaConfig")
  const hasProof = Object.hasOwn(source, "ownerStorageProof")
  if (hasConfig !== hasProof) {
    throw new Error("Owner reconnect replica config and storage proof must be supplied together")
  }
  if (!hasConfig) return undefined

  const replicaConfig = source.replicaConfig
  const ownerStorageProof = source.ownerStorageProof
  if (!replicaConfig || typeof replicaConfig !== "object" || Array.isArray(replicaConfig) ||
      !ownerStorageProof || typeof ownerStorageProof !== "object" || Array.isArray(ownerStorageProof)) {
    throw new Error("Invalid owner reconnect storage payload")
  }
  return { replicaConfig: replicaConfig as OwnerReplicaConfig, ownerStorageProof: ownerStorageProof as OwnerReconnectOwnerStorageProof }
}

function verifyOwnerMembershipProof(authority: OwnerReconnectAuthority, grant: WorkspaceGrant,
  personId: string, deviceId: string, workspaceId: string, currentOwner: { personId: string; publicKey: string }, now: number): void {
  if (grant.payload.workspaceId !== workspaceId || grant.payload.personId !== personId ||
      (grant.payload.role !== "editor" && grant.payload.role !== "visitor")) {
    throw new Error("Owner reconnect source grant is not read-authorized")
  }
  const owners = [authority.currentOwner, ...authority.ownershipTransfers.flatMap((record: any) => {
    const payload = record?.payload
    return payload ? [{ personId: payload.fromOwnerPersonId, publicKey: payload.fromOwnerPublicKey,
      certificates: payload.fromOwnerCertificates ?? [] }, { personId: payload.toOwnerPersonId,
      publicKey: payload.toOwnerPublicKey, certificates: payload.toOwnerCertificates ?? [] }] : []
  }), authority.genesisOwner]
  const verified = owners.some(owner => owner.personId && owner.publicKey &&
    (() => { try { return meshRustRuntime().state.verifyWorkspaceGrant(grant, workspaceId, personId, owner) === grant.payload.role }
      catch { return false } })())
  if (!verified || authority.currentOwner.personId !== currentOwner.personId ||
      authority.currentOwner.publicKey !== currentOwner.publicKey) throw new Error("Owner reconnect source grant failed owner-history verification")
  const grantEpoch = grant.payload.accessEpoch ?? 1
  const hasActiveDeparture = authority.departures.some((entry: any) => entry?.record?.payload?.personId === personId &&
    Number.isSafeInteger(entry.record.payload.accessEpoch) && entry.record.payload.accessEpoch >= grantEpoch)
  const hasActiveRevocation = authority.revocations.some((entry: any) => entry?.payload?.personId === personId &&
    Number.isSafeInteger(entry.payload.epoch) && entry.payload.epoch >= grantEpoch)
  const hasDeviceRevocation = authority.deviceRevocations.some((entry: any) => {
    const payload = entry?.record?.payload ?? entry?.payload
    return payload?.personId === personId && payload?.deviceId === deviceId
  })
  if (hasActiveDeparture || hasActiveRevocation || hasDeviceRevocation) throw new Error("Owner reconnect source workspace access is revoked")
  void now
}

function validateCurrentScope(snapshot: unknown, workspaceId: string, now: number): {
  scopeId: string; controller: { personId: string; publicKey: string }
} {
  const scope = meshRustRuntime().state.validateScopeAuthority(snapshot, now) as {
    scopeId: string; controller: { personId: string; publicKey: string }
  }
  if (!scope || scope.scopeId !== workspaceId || !scope.controller?.personId || !scope.controller.publicKey) {
    throw new Error("Invalid owner reconnect Rusty scope authority")
  }
  return scope
}

async function verifyOwnerStorageProof(proof: OwnerReconnectOwnerStorageProof, config: OwnerReplicaConfig,
  scopeAuthoritySnapshot: unknown, authority: OwnerReconnectAuthority, workspaceId: string,
  owner: WorkspaceAuthority): Promise<void> {
  const envelope = proof?.authorization
  const payload = envelope?.payload
  const commonKeys = ["kind", "version", "ownerPersonId", "workspaceId", "connection"]
  const allowedKeys = [...commonKeys, "readTokenHash", "writeTokenHash", "subjectPersonId", "subjectPublicKey", "grantId",
    "policyEpoch", "actions", "workspaceGrant", "scopeAuthority"]
  if (!payload || !proof || !Array.isArray(proof.certificates) || proof.certificates.length < 1 || proof.certificates.length > 32 ||
      payload.kind !== "workspace-rusty-access" || payload.version !== 2 ||
      Object.keys(payload).some(key => !allowedKeys.includes(key)) ||
      commonKeys.some(key => !Object.hasOwn(payload, key)) ||
      payload.ownerPersonId !== owner.personId || payload.workspaceId !== workspaceId ||
      canonicalizeJson(payload.connection) !== canonicalizeJson(ownerStorageConnection(config))) {
    throw new Error("Owner reconnect storage proof does not bind the existing Rusty connection")
  }
  if (payload.readTokenHash === undefined || payload.workspaceGrant === undefined || payload.scopeAuthority === undefined ||
      payload.subjectPersonId === undefined || payload.subjectPublicKey === undefined || payload.grantId === undefined ||
      payload.policyEpoch === undefined || payload.actions === undefined ||
      canonicalizeJson(payload.scopeAuthority) !== canonicalizeJson(scopeAuthoritySnapshot)) {
    throw new Error("Invalid owner reconnect storage proof")
  }
  if (typeof payload.writeTokenHash !== "string" ||
      payload.writeTokenHash !== await sha256Base64Url(new TextEncoder().encode(config.writeToken))) {
    throw new Error("Owner reconnect storage proof does not bind the owner write token")
  }
  const signerKey = await verifyDeviceCertificateChain({ personId: owner.personId, publicKey: owner.publicKey, displayName: "" },
    envelope.signerKeyId, proof.certificates)
  if (authority.deviceRevocations.some(entry => {
    const record = entry as { payload?: { personId?: string; deviceId?: string }; record?: { payload?: { personId?: string; deviceId?: string } } }
    const revoked = record.record?.payload ?? record.payload
    return revoked?.personId === owner.personId && revoked.deviceId === envelope.signerKeyId
  }) || !await verifyEnvelope(envelope, signerKey)) {
    throw new Error("Owner reconnect storage proof is not signed by a current owner device")
  }
}

function ownerStorageConnection(config: OwnerReplicaConfig): Record<string, unknown> {
  const localOrPrivate = new Set(["writeToken", "cursor", "lastUploaded", "preferenceRevision", "boardAccess"])
  return Object.fromEntries(Object.entries(config).filter(([key]) => !localOrPrivate.has(key)))
}

function normalizeOwnerReplicaConfig(config: OwnerReplicaConfig): OwnerReplicaConfig {
  const localFields = new Set(["cursor", "lastUploaded", "preferenceRevision", "removalPending", "boardAccess"])
  return Object.fromEntries(Object.entries(config).filter(([key]) => !localFields.has(key))) as OwnerReplicaConfig
}

function validateReplicaConfig(config: OwnerReplicaConfig, workspaceId: string, scopeId: string): void {
  const allowed = new Set(["origin", "scopeId", "servicePublicKey", "readToken", "writeToken", "policyRevision", "client", "clientBuild",
    "purpose", "workspaceId", "keyEpoch", "contentKey", "historicalContentKeys", "historicalContentKeyVariants",
    "cursor", "lastUploaded", "preferenceRevision", "removalPending"])
  if (!config || typeof config !== "object" || Array.isArray(config) || Object.keys(config).some(key => !allowed.has(key)) ||
      Object.hasOwn(config as object, "boardAccess") || (config as Record<string, unknown>).workspaceId !== workspaceId ||
      (config as Record<string, unknown>).scopeId !== scopeId || !config.origin || !config.servicePublicKey ||
      (config.purpose !== undefined && config.purpose !== "workspace") || config.removalPending === true ||
      (config.cursor !== undefined && (!Number.isSafeInteger(config.cursor) || config.cursor < 0)) ||
      (config.lastUploaded !== undefined && typeof config.lastUploaded !== "string") ||
      !config.readToken || !config.writeToken || typeof config.readToken !== "string" || typeof config.writeToken !== "string" ||
      !Number.isSafeInteger(config.policyRevision) || config.policyRevision < 1 ||
      !Number.isSafeInteger(config.keyEpoch) || config.keyEpoch < 1) {
    throw new Error("Invalid existing owner Rusty replica config")
  }
  if (decodeBlindBytes(config.contentKey).byteLength !== 32) throw new Error("Invalid owner replica content key")
}

async function currentIdentityView(profile: LocalProfile, view: IdentityAuthorityView): Promise<VerifiedIdentityAuthorityView> {
  const verified = await verifyIdentityAuthorityView(view)
  if (verified.personId !== profile.identity.personId || verified.identityPublicKey !== profile.identity.publicKey) {
    throw new Error("Owner reconnect Identity authority does not match the current profile")
  }
  return verified
}

async function keyId(publicKey: string): Promise<string> {
  const { publicKeyId } = await import("@meta-uber/mesh-identity")
  return publicKeyId(publicKey)
}

async function digest(value: unknown): Promise<string> {
  return sha256Base64Url(new TextEncoder().encode(canonicalizeJson(value)))
}

function validateSession(session: OwnerReconnectSession, now: number): OwnerReconnectSession {
  if (!session || !session.invitationId || !session.workspaceId || !session.issuerPersonId || !session.issuerDeviceId ||
      !session.issuerPublicKey || !session.issuerEndpoint || !session.secret || !Number.isFinite(now) ||
      !Number.isFinite(Date.parse(session.expiresAt)) || Date.parse(session.expiresAt) <= now) {
    throw new Error("Invalid or expired owner reconnect invitation")
  }
  return session
}

function earlierTime(...times: number[]): string {
  const value = Math.min(...times)
  if (!Number.isFinite(value)) throw new Error("Invalid owner reconnect expiry")
  return new Date(value).toISOString()
}

function randomNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return toBase64Url(bytes)
}

function captureJson<T>(value: T): T {
  try {
    const serialized = JSON.stringify(value)
    if (serialized === undefined) throw new Error("Invalid owner reconnect data")
    return JSON.parse(serialized) as T
  } catch {
    throw new Error("Owner reconnect data must be JSON serializable")
  }
}
