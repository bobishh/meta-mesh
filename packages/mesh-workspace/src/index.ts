import {
  canonicalizeJson,
  fromBase64Url,
  sha256Base64Url,
  type DeviceCertificate,
  type LocalProfile,
  type SignedEnvelope,
} from "@meta-uber/mesh-identity"
import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"
import { WasmIdentityCrypto } from "@meta-uber/mesh-transport/wasm"
import { signWorkspaceRecord, workspaceSignerCertificates, type WorkspaceRecordSigner } from "./signing"
export type { WorkspaceRecordSigner } from "./signing"

export * from "./coownership"
export * from "./ownerReconnect"
export { signScopedAutomationGrant, type AutomationWorkspaceGrantIntent, type ScopedAutomationGrant } from "./scopedAutomationGrant"
export { createDelegatedCertificate } from "@meta-uber/mesh-identity"

export type WorkspaceRole = "owner" | "editor" | "visitor" | "automation"
export type WorkspaceMemberGrant = WorkspaceGrant
export type WorkspaceGrant<AutomationScope = unknown> = SignedEnvelope<{
  kind: "workspace-grant"
  version: 1
  grantId: string
  workspaceId: string
  personId: string
  role: WorkspaceRole
  accessEpoch?: number
  automation?: AutomationScope
}>

/** Capture mutable profile data without cloning opaque WebCrypto key handles. */
function captureSigningProfile(profile: LocalProfile): LocalProfile {
  return { ...profile, identity: structuredClone(profile.identity), device: structuredClone(profile.device),
    certificate: structuredClone(profile.certificate), privateKeys: { ...profile.privateKeys } }
}

export async function certHashDefault(cert: DeviceCertificate): Promise<string> {
  return sha256Base64Url(new TextEncoder().encode(canonicalizeJson(cert)))
}

export async function createWorkspaceGrant(
  profile: LocalProfile,
  workspaceId: string,
  personId: string,
  role: "owner" | "editor" | "visitor",
  accessEpoch = 1,
  signing?: WorkspaceRecordSigner,
): Promise<WorkspaceGrant<never>> {
  if (role !== "owner" && role !== "editor" && role !== "visitor") {
    throw new TypeError("Use an explicit scoped automation grant for automation access")
  }
  return await signWorkspaceRecord(profile, {
    kind: "workspace-grant" as const,
    version: 1 as const,
    grantId: crypto.randomUUID(),
    workspaceId,
    personId,
    role,
    accessEpoch,
  }, signing)
}

export const MAX_PEER_ADVERTISEMENT_SIZE = 65536 // 64 KiB
export const MAX_ENDPOINT_LENGTH = 2048
export const MAX_STRING_LENGTH = 256
export const MAX_FUTURE_TOLERANCE_MS = 5 * 60 * 1000 // 5 minutes
export const MAX_CERT_CHAIN_LENGTH = 32
export const MAX_SUCCESSION_EDITORS = 32

export type PeerAdvertisementPayload = {
  kind: "peer-advertisement"
  version: 1
  workspaceId: string
  personId: string
  deviceId: string
  instanceId?: string
  endpoint: string
  issuedAt: string // ISO 8601 string
  routeSequence?: number
  expiresAt?: string
  deviceName?: string
  userAgent?: string
}

export type PeerAdvertisement = SignedEnvelope<PeerAdvertisementPayload>

export type WorkspaceRevocationPayload = {
  kind: "workspace-revocation"
  version: 1
  workspaceId: string
  ownerPersonId: string
  personId: string
  epoch: number
  workspaceHeads: string[]
  revokedAt: string
}

export type WorkspaceRevocation = SignedEnvelope<WorkspaceRevocationPayload>

export type WorkspaceAuthority = {
  personId: string
  publicKey: string
  certificates: DeviceCertificate[]
}

export type WorkspaceOwnershipTransferPayload = {
  kind: "workspace-ownership-transfer"
  version: 1
  workspaceId: string
  fromOwnerPersonId: string
  toOwnerPersonId: string
  toOwnerPublicKey: string
  toOwnerCertificates: DeviceCertificate[]
  toOwnerGrant: WorkspaceGrant
  formerOwnerGrant: WorkspaceGrant
  workspaceHeads: string[]
  epoch: number
  transferredAt: string
}

export type WorkspaceOwnershipTransfer = SignedEnvelope<WorkspaceOwnershipTransferPayload>

export function hasConflictingOwnershipTransfers(records: WorkspaceOwnershipTransfer[]): boolean {
  return meshRustRuntime().state.hasConflictingOwnershipTransfers(records)
}

export type WorkspaceSuccessionPolicy = SignedEnvelope<{
  kind: "workspace-succession-policy"; version: 1; workspaceId: string; ownerPersonId: string
  successorPersonId: string | null; eligibleEditorPersonIds: string[]; epoch: number; updatedAt: string
}>
export type WorkspaceSuccessionVote = {
  signed: SignedEnvelope<{
    kind: "workspace-succession-vote"; version: 1; workspaceId: string; ownerPersonId: string
    voterPersonId: string; candidatePersonId: string; policySignature: string; votedAt: string
  }>
  voterPublicKey: string
  voterCertificates: DeviceCertificate[]
  voterGrant: WorkspaceGrant
}
export type WorkspaceSuccessionClaim = SignedEnvelope<{
  kind: "workspace-succession-claim"; version: 1; workspaceId: string; fromOwnerPersonId: string
  toOwnerPersonId: string; toOwnerPublicKey: string; toOwnerCertificates: DeviceCertificate[]
  candidateGrant: WorkspaceGrant; formerOwnerGrant: WorkspaceGrant
  policy: WorkspaceSuccessionPolicy; votes: WorkspaceSuccessionVote[]; workspaceHeads: string[]
  epoch: number; claimedAt: string
}>

export type WorkspaceMemberBundle = {
  advertisement: PeerAdvertisement
  signed?: PeerAdvertisement
  payload?: PeerAdvertisementPayload
  signerKeyId?: string
  signature?: string
  publicKey: string
  certificates: DeviceCertificate[]
  grant?: WorkspaceMemberGrant
  ownerPublicKey?: string
  ownerCertificates?: DeviceCertificate[]
  role?: WorkspaceRole
}

export type CreatePeerAdvertisementOptions = {
  signing?: WorkspaceRecordSigner
  profile?: LocalProfile
  workspaceId: string
  endpoint: string
  instanceId?: string
  certificates?: DeviceCertificate[]
  grant?: WorkspaceMemberGrant
  ownerPublicKey?: string
  ownerCertificates?: DeviceCertificate[]
  issuedAt?: string
  routeSequence?: number
  expiresAt?: string
  deviceName?: string
  userAgent?: string
}

export type VerifyDeviceChainOptions = {
  personId?: string
  publicKey: string
  deviceId: string
  certificates: DeviceCertificate[]
}

export type VerifyWorkspaceMemberBundleOptions = {
  workspaceId?: string
  ownerPersonId?: string
  ownerPublicKey?: string
  ownerCertificates?: DeviceCertificate[]
  ownerHistory?: WorkspaceAuthority[]
  maxByteLength?: number
  now?: number | Date | string
  allowStaleRoute?: boolean
}

export type VerifiedWorkspaceMember = Omit<
  WorkspaceMemberBundle,
  "payload" | "signed" | "signerKeyId" | "signature"
> & {
  advertisement: PeerAdvertisement
  signed: PeerAdvertisement
  payload: PeerAdvertisementPayload
  signerKeyId: string
  signature: string
  devicePublicKey: string
  role: WorkspaceRole
}

export async function keyId(key: string): Promise<string> {
  if (typeof key !== "string" || !key) {
    throw new Error("Invalid public key: must be a non-empty string")
  }
  const bytes = fromBase64Url(key)
  if (bytes.byteLength !== 32) {
    throw new Error(`Invalid public key: expected 32 bytes, got ${bytes.byteLength}`)
  }
  return sha256Base64Url(bytes)
}

/**
 * Reusable certificate chain validator that validates that target deviceId is
 * transitively rooted in the provided identity public key via a valid sequence
 * of DeviceCertificates.
 *
 * Returns the target device's public key (base64url) on success.
 */
export async function verifyDeviceChain(
  options: VerifyDeviceChainOptions,
): Promise<string> {
  const personId = options.personId ?? await keyId(options.publicKey)
  return WasmIdentityCrypto.verifyDeviceCertificateChain({
    personId,
    publicKey: options.publicKey,
    displayName: "",
  }, options.deviceId, options.certificates)
}

/**
 * Creates a signed PeerAdvertisement and bundles it with identity public key,
 * certificate chain, and optional WorkspaceGrant.
 */
export async function createPeerAdvertisement(
  profileOrOptions: LocalProfile | (CreatePeerAdvertisementOptions & { profile: LocalProfile }),
  workspaceIdOrOptions?: string | CreatePeerAdvertisementOptions,
  endpoint?: string,
  extraOptions?: Partial<CreatePeerAdvertisementOptions>
): Promise<WorkspaceMemberBundle> {
  let profile: LocalProfile
  let workspaceId: string
  let ep: string
  let certificates: DeviceCertificate[] | undefined
  let signing: WorkspaceRecordSigner | undefined
  let grant: WorkspaceMemberGrant | undefined
  let ownerPublicKey: string | undefined
  let ownerCertificates: DeviceCertificate[] | undefined
  let issuedAt: string | undefined
  let routeSequence: number | undefined
  let expiresAt: string | undefined
  let deviceName: string | undefined
  let userAgent: string | undefined
  let instanceId: string | undefined

  if (
    typeof profileOrOptions === "object" &&
    "profile" in profileOrOptions &&
    profileOrOptions.profile
  ) {
    const opts = profileOrOptions as CreatePeerAdvertisementOptions & { profile: LocalProfile }
    profile = opts.profile
    workspaceId = opts.workspaceId
    ep = opts.endpoint
    certificates = opts.certificates
    signing = opts.signing
    grant = opts.grant
    ownerPublicKey = opts.ownerPublicKey
    ownerCertificates = opts.ownerCertificates
    issuedAt = opts.issuedAt
    routeSequence = opts.routeSequence
    expiresAt = opts.expiresAt
    deviceName = opts.deviceName
    userAgent = opts.userAgent
    instanceId = opts.instanceId
  } else {
    profile = profileOrOptions as LocalProfile
    if (typeof workspaceIdOrOptions === "object" && workspaceIdOrOptions !== null) {
      workspaceId = workspaceIdOrOptions.workspaceId
      ep = workspaceIdOrOptions.endpoint
      certificates = workspaceIdOrOptions.certificates
      signing = workspaceIdOrOptions.signing
      grant = workspaceIdOrOptions.grant
      ownerPublicKey = workspaceIdOrOptions.ownerPublicKey
      ownerCertificates = workspaceIdOrOptions.ownerCertificates
      issuedAt = workspaceIdOrOptions.issuedAt
      routeSequence = workspaceIdOrOptions.routeSequence
      expiresAt = workspaceIdOrOptions.expiresAt
      deviceName = workspaceIdOrOptions.deviceName
      userAgent = workspaceIdOrOptions.userAgent
      instanceId = workspaceIdOrOptions.instanceId
    } else {
      workspaceId = workspaceIdOrOptions as string
      ep = endpoint as string
      if (extraOptions) {
        certificates = extraOptions.certificates
        signing = extraOptions.signing
        grant = extraOptions.grant
        ownerPublicKey = extraOptions.ownerPublicKey
        ownerCertificates = extraOptions.ownerCertificates
        issuedAt = extraOptions.issuedAt
        routeSequence = extraOptions.routeSequence
        expiresAt = extraOptions.expiresAt
        deviceName = extraOptions.deviceName
        userAgent = extraOptions.userAgent
        instanceId = extraOptions.instanceId
      }
    }
  }

  profile = captureSigningProfile(profile)
  grant = grant ? structuredClone(grant) : undefined
  ownerCertificates = ownerCertificates ? structuredClone(ownerCertificates) : undefined
  certificates = certificates ? structuredClone(certificates) : undefined
  if (!profile?.identity?.personId || !profile?.device?.deviceId || !profile?.privateKeys?.devicePrivateKey) {
    throw new Error("Invalid LocalProfile: missing required identity or device keys")
  }
  if (!workspaceId || typeof workspaceId !== "string") {
    throw new Error("Invalid workspaceId: must be a non-empty string")
  }
  if (!ep || typeof ep !== "string") {
    throw new Error("Invalid endpoint: must be a non-empty string")
  }
  if (instanceId !== undefined && (!instanceId || instanceId.length > MAX_STRING_LENGTH)) {
    throw new Error("Invalid instanceId")
  }
  if (routeSequence !== undefined && (!Number.isSafeInteger(routeSequence) || routeSequence < 1)) {
    throw new Error("Invalid routeSequence")
  }
  if (expiresAt !== undefined && (!Number.isFinite(Date.parse(expiresAt)) || new Date(expiresAt).toISOString() !== expiresAt)) {
    throw new Error("Invalid expiresAt")
  }

  const reportedDeviceName = (deviceName ?? profile.device.displayName).trim().slice(0, MAX_STRING_LENGTH)
  const reportedUserAgent = (userAgent ?? (typeof navigator !== "undefined" ? navigator.userAgent : "")).trim().slice(0, MAX_STRING_LENGTH)
  const payload: PeerAdvertisementPayload = {
    kind: "peer-advertisement",
    version: 1,
    workspaceId,
    personId: profile.identity.personId,
    deviceId: profile.device.deviceId,
    ...(instanceId ? { instanceId } : {}),
    endpoint: ep,
    issuedAt: issuedAt ?? new Date().toISOString(),
    ...(routeSequence !== undefined ? { routeSequence } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    ...(reportedDeviceName ? { deviceName: reportedDeviceName } : {}),
    ...(reportedUserAgent ? { userAgent: reportedUserAgent } : {}),
  }

  const advertisement = await signWorkspaceRecord(profile, payload, signing) as PeerAdvertisement

  const certChain = signing ? workspaceSignerCertificates(profile, signing) : certificates ?? [profile.certificate]

  const bundle: WorkspaceMemberBundle = {
    advertisement,
    signed: advertisement,
    payload: advertisement.payload,
    signerKeyId: advertisement.signerKeyId,
    signature: advertisement.signature,
    publicKey: profile.identity.publicKey,
    certificates: certChain,
    grant,
    ownerPublicKey,
    ownerCertificates,
  }

  return bundle
}

export const createWorkspaceMemberBundle = createPeerAdvertisement

export async function verifyWorkspaceMemberBundle(
  rawBundle: unknown,
  workspaceIdOrOptions?: string | VerifyWorkspaceMemberBundleOptions,
  ownerPersonIdOrPublicKeyOrOptions?: string | VerifyWorkspaceMemberBundleOptions,
  optionsOrOwnerPublicKey?: string | VerifyWorkspaceMemberBundleOptions,
  maybeOptions?: VerifyWorkspaceMemberBundleOptions,
): Promise<VerifiedWorkspaceMember> {
  let options: VerifyWorkspaceMemberBundleOptions = {}
  if (typeof workspaceIdOrOptions === "object" && workspaceIdOrOptions) options = workspaceIdOrOptions
  else if (typeof ownerPersonIdOrPublicKeyOrOptions === "object" && ownerPersonIdOrPublicKeyOrOptions) {
    options = { ...ownerPersonIdOrPublicKeyOrOptions, ...(typeof workspaceIdOrOptions === "string" ? { workspaceId: workspaceIdOrOptions } : {}) }
  } else if (typeof optionsOrOwnerPublicKey === "object" && optionsOrOwnerPublicKey) {
    options = { ...optionsOrOwnerPublicKey, ...(typeof workspaceIdOrOptions === "string" ? { workspaceId: workspaceIdOrOptions } : {}) }
  } else if (typeof maybeOptions === "object" && maybeOptions) {
    options = { ...maybeOptions, ...(typeof workspaceIdOrOptions === "string" ? { workspaceId: workspaceIdOrOptions } : {}) }
  } else if (typeof workspaceIdOrOptions === "string") options = { workspaceId: workspaceIdOrOptions }
  const ownerKey = typeof ownerPersonIdOrPublicKeyOrOptions === "string" ? ownerPersonIdOrPublicKeyOrOptions : undefined
  const alternateKey = typeof optionsOrOwnerPublicKey === "string" ? optionsOrOwnerPublicKey : undefined
  let ownerPublicKey = options.ownerPublicKey
  let ownerPersonId = options.ownerPersonId
  if (ownerKey && !ownerPublicKey) {
    ownerPublicKey = ownerKey
    try { ownerPersonId ??= await keyId(ownerKey) } catch { ownerPersonId ??= ownerKey }
  }
  if (ownerKey && alternateKey) {
    try {
      if ((await keyId(alternateKey)) === ownerKey) { ownerPersonId = ownerKey; ownerPublicKey = alternateKey }
      else if ((await keyId(ownerKey)) === alternateKey) { ownerPersonId = alternateKey; ownerPublicKey = ownerKey }
    } catch {}
  }
  const now = typeof options.now === "number" ? options.now : options.now instanceof Date ? options.now.getTime()
    : typeof options.now === "string" ? Date.parse(options.now) : Date.now()
  const verified = meshRustRuntime().state.verifyWorkspaceMemberBundle(rawBundle, {
    workspaceId: options.workspaceId, ownerPersonId, ownerPublicKey,
    ownerCertificates: options.ownerCertificates ?? [], ownerHistory: options.ownerHistory ?? [],
    maxByteLength: options.maxByteLength, allowStaleRoute: options.allowStaleRoute ?? false,
  }, now) as VerifiedWorkspaceMember & { grant?: WorkspaceMemberGrant | null }
  if (verified.grant === null) delete verified.grant
  return verified
}

export const verifyPeerAdvertisement = verifyWorkspaceMemberBundle

export async function createWorkspaceRevocation(profile: LocalProfile, workspaceId: string, personId: string, epoch: number,
  workspaceHeads: string[], revokedAt = new Date().toISOString(), signing?: WorkspaceRecordSigner): Promise<WorkspaceRevocation> {
  if (!workspaceId || !personId || personId === profile.identity.personId || !Number.isSafeInteger(epoch) || epoch < 2 ||
    !Array.isArray(workspaceHeads) || !workspaceHeads.length || workspaceHeads.length > 256 ||
    workspaceHeads.some(head => typeof head !== "string" || !head) ||
    !Number.isFinite(Date.parse(revokedAt)) || new Date(revokedAt).toISOString() !== revokedAt) throw new Error("Invalid workspace revocation")
  return signWorkspaceRecord(profile, {
    kind: "workspace-revocation", version: 1, workspaceId, ownerPersonId: profile.identity.personId,
    personId, epoch, workspaceHeads, revokedAt,
  }, signing, true)
}

export async function verifyWorkspaceRevocation(raw: unknown, workspaceId: string, ownerPersonId: string,
  ownerPublicKey: string, ownerCertificates: DeviceCertificate[], now = Date.now()): Promise<WorkspaceRevocation> {
  return meshRustRuntime().state.verifyWorkspaceRevocation(raw, workspaceId, {
    personId: ownerPersonId, publicKey: ownerPublicKey, certificates: ownerCertificates,
  }, now) as WorkspaceRevocation
}


export async function verifyWorkspaceGrant(grant: WorkspaceMemberGrant | undefined, scope: {
  workspaceId: string; personId: string; ownerPersonId: string; ownerPublicKey: string; ownerCertificates: DeviceCertificate[]
}): Promise<WorkspaceRole> {
  if (!grant) throw new Error("Missing workspace grant for non-owner member")
  return meshRustRuntime().state.verifyWorkspaceGrant(grant, scope.workspaceId, scope.personId, {
    personId: scope.ownerPersonId, publicKey: scope.ownerPublicKey, certificates: scope.ownerCertificates,
  })
}

export async function createWorkspaceOwnershipTransfer(
  profile: LocalProfile,
  workspaceId: string,
  target: { personId: string; publicKey: string; certificates: DeviceCertificate[] },
  workspaceHeads: string[],
  epoch: number,
  transferredAt = new Date().toISOString(),
  signing?: WorkspaceRecordSigner,
): Promise<WorkspaceOwnershipTransfer> {
  profile = captureSigningProfile(profile)
  target = structuredClone(target)
  workspaceHeads = structuredClone(workspaceHeads)
  if (!workspaceId || !target.personId || target.personId === profile.identity.personId ||
    !Array.isArray(workspaceHeads) || workspaceHeads.length === 0 || workspaceHeads.length > 256 ||
    workspaceHeads.some(head => typeof head !== "string" || !head) || !Number.isSafeInteger(epoch) || epoch < 2 ||
    !Number.isFinite(Date.parse(transferredAt)) || new Date(transferredAt).toISOString() !== transferredAt) {
    throw new Error("Invalid workspace ownership transfer")
  }
  if (await keyId(target.publicKey) !== target.personId) throw new Error("Invalid new owner identity")
  await verifyDeviceChain({ personId: target.personId, publicKey: target.publicKey,
    deviceId: target.certificates[0]?.payload.deviceId, certificates: target.certificates })
  const toOwnerGrant = await createWorkspaceGrant(profile, workspaceId, target.personId, "owner", 1, signing)
  const formerOwnerGrant = await createWorkspaceGrant(profile, workspaceId, profile.identity.personId, "editor", 1, signing)
  return signWorkspaceRecord(profile, {
    kind: "workspace-ownership-transfer", version: 1, workspaceId,
    fromOwnerPersonId: profile.identity.personId, toOwnerPersonId: target.personId,
    toOwnerPublicKey: target.publicKey, toOwnerCertificates: target.certificates,
    toOwnerGrant, formerOwnerGrant, workspaceHeads, epoch, transferredAt,
  }, signing)
}

export async function verifyWorkspaceOwnershipTransfer(
  raw: unknown,
  workspaceId: string,
  authority: WorkspaceAuthority,
  minimumEpoch: number,
  now = Date.now(),
): Promise<WorkspaceOwnershipTransfer> {
  return meshRustRuntime().state.verifyWorkspaceOwnershipTransfer(
    raw, workspaceId, authority, minimumEpoch, now,
  ) as WorkspaceOwnershipTransfer
}

function validIso(value: unknown, now = Date.now()) {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value &&
    Date.parse(value) <= now + MAX_FUTURE_TOLERANCE_MS
}

export async function createWorkspaceSuccessionPolicy(profile: LocalProfile, workspaceId: string,
  successorPersonId: string | null, eligibleEditorPersonIds: string[], epoch: number,
  updatedAt = new Date().toISOString(), signing?: WorkspaceRecordSigner): Promise<WorkspaceSuccessionPolicy> {
  const eligible = [...new Set(eligibleEditorPersonIds)].sort()
  if (!workspaceId || !Number.isSafeInteger(epoch) || epoch < 1 || eligible.length > MAX_SUCCESSION_EDITORS ||
    eligible.some(id => typeof id !== "string" || !id || id === profile.identity.personId) ||
    eligible.join("\0") !== eligibleEditorPersonIds.join("\0") ||
    (successorPersonId !== null && !eligible.includes(successorPersonId)) || !validIso(updatedAt)) {
    throw new Error("Invalid workspace succession policy")
  }
  return signWorkspaceRecord(profile, {
    kind: "workspace-succession-policy", version: 1, workspaceId, ownerPersonId: profile.identity.personId,
    successorPersonId, eligibleEditorPersonIds: eligible, epoch, updatedAt,
  }, signing)
}

export async function verifyWorkspaceSuccessionPolicy(raw: unknown, workspaceId: string,
  authority: WorkspaceAuthority, now = Date.now()): Promise<WorkspaceSuccessionPolicy> {
  return meshRustRuntime().state.verifyWorkspaceSuccessionPolicy(
    raw, workspaceId, authority, now,
  ) as WorkspaceSuccessionPolicy
}

export async function createWorkspaceSuccessionVote(profile: LocalProfile, policy: WorkspaceSuccessionPolicy,
  candidatePersonId: string, voterGrant: WorkspaceGrant,
  votedAt = new Date().toISOString(), voterCertificates: DeviceCertificate[] = [profile.certificate],
  signing?: WorkspaceRecordSigner): Promise<WorkspaceSuccessionVote> {
  profile = captureSigningProfile(profile)
  policy = structuredClone(policy)
  voterGrant = structuredClone(voterGrant)
  voterCertificates = structuredClone(voterCertificates)
  const p = policy.payload
  if (!candidatePersonId || !p.eligibleEditorPersonIds.includes(profile.identity.personId) ||
    !p.eligibleEditorPersonIds.includes(candidatePersonId) || !validIso(votedAt)) throw new Error("Invalid workspace succession vote")
  return {
    signed: await signWorkspaceRecord(profile, {
      kind: "workspace-succession-vote", version: 1, workspaceId: p.workspaceId, ownerPersonId: p.ownerPersonId,
      voterPersonId: profile.identity.personId, candidatePersonId, policySignature: policy.signature, votedAt,
    }, signing),
    voterPublicKey: profile.identity.publicKey,
    voterCertificates: signing ? workspaceSignerCertificates(profile, signing) : voterCertificates,
    voterGrant,
  }
}

export async function verifyWorkspaceSuccessionVote(raw: unknown, policy: WorkspaceSuccessionPolicy, candidatePersonId: string,
  authority: WorkspaceAuthority, revoked: Set<string>, now: number): Promise<WorkspaceSuccessionVote> {
  return meshRustRuntime().state.verifyWorkspaceSuccessionVote(
    raw, policy, candidatePersonId, authority, [...revoked], now,
  ) as WorkspaceSuccessionVote
}

export async function createWorkspaceSuccessionClaim(profile: LocalProfile, policy: WorkspaceSuccessionPolicy,
  votes: WorkspaceSuccessionVote[], candidateGrant: WorkspaceGrant, workspaceHeads: string[], epoch: number,
  toOwnerCertificates: DeviceCertificate[] = [profile.certificate], claimedAt = new Date().toISOString(),
  signing?: WorkspaceRecordSigner): Promise<WorkspaceSuccessionClaim> {
  profile = captureSigningProfile(profile)
  policy = structuredClone(policy)
  votes = structuredClone(votes)
  candidateGrant = structuredClone(candidateGrant)
  workspaceHeads = structuredClone(workspaceHeads)
  toOwnerCertificates = structuredClone(toOwnerCertificates)
  if (!Array.isArray(workspaceHeads) || !workspaceHeads.length || workspaceHeads.length > 256 ||
    workspaceHeads.some(head => typeof head !== "string" || !head) || !Number.isSafeInteger(epoch) || epoch < 2 ||
    !Array.isArray(toOwnerCertificates) || !toOwnerCertificates.length || toOwnerCertificates.length > MAX_CERT_CHAIN_LENGTH || !validIso(claimedAt)) {
    throw new Error("Invalid workspace succession claim")
  }
  const formerOwnerGrant = await createWorkspaceGrant(profile, policy.payload.workspaceId, policy.payload.ownerPersonId, "editor", 1, signing)
  toOwnerCertificates = signing ? workspaceSignerCertificates(profile, signing) : toOwnerCertificates
  return signWorkspaceRecord(profile, {
    kind: "workspace-succession-claim", version: 1, workspaceId: policy.payload.workspaceId,
    fromOwnerPersonId: policy.payload.ownerPersonId, toOwnerPersonId: profile.identity.personId,
    toOwnerPublicKey: profile.identity.publicKey, toOwnerCertificates, candidateGrant,
    formerOwnerGrant, policy, votes, workspaceHeads, epoch, claimedAt,
  }, signing)
}

export async function verifyWorkspaceSuccessionClaim(raw: unknown, workspaceId: string, authority: WorkspaceAuthority,
  minimumEpoch: number, revoked: Set<string>, now = Date.now()): Promise<WorkspaceSuccessionClaim> {
  return meshRustRuntime().state.verifyWorkspaceSuccessionClaim(
    raw, workspaceId, authority, minimumEpoch, [...revoked], now,
  ) as WorkspaceSuccessionClaim
}

export type WorkspaceDeviceRevocation = {
  record: SignedEnvelope<{ kind: "workspace-device-revocation"; version: 1; workspaceId: string; personId: string; deviceId: string; workspaceHeads: string[]; revokedAt: string; restores?: string[] }>
  authority: WorkspaceAuthority
}

export async function createWorkspaceDeviceRevocation(profile: LocalProfile, workspaceId: string,
  personId: string, deviceId: string, workspaceHeads: string[], certificates: DeviceCertificate[],
  signing?: WorkspaceRecordSigner): Promise<WorkspaceDeviceRevocation> {
  profile = captureSigningProfile(profile)
  certificates = structuredClone(certificates)
  if (!workspaceId || !personId || !deviceId || !Array.isArray(workspaceHeads) || !workspaceHeads.length ||
    workspaceHeads.length > 256 || workspaceHeads.some(head => typeof head !== "string" || !head)) {
    throw new Error("Invalid workspace device revocation")
  }
  const record = await signWorkspaceRecord(profile, {
    kind: "workspace-device-revocation" as const, version: 1 as const, workspaceId, personId, deviceId,
    workspaceHeads, revokedAt: new Date().toISOString(),
  }, signing)
  return { record, authority: { personId: profile.identity.personId, publicKey: profile.identity.publicKey,
    certificates: signing ? workspaceSignerCertificates(profile, signing) : certificates } }
}

export async function createWorkspaceDeviceRestoration(profile: LocalProfile, workspaceId: string,
  personId: string, deviceId: string, workspaceHeads: string[],
  restores: string[], signing: WorkspaceRecordSigner): Promise<WorkspaceDeviceRevocation> {
  profile = captureSigningProfile(profile)
  const record = await signWorkspaceRecord(profile, { kind: "workspace-device-revocation" as const,
    version: 1 as const, workspaceId, personId, deviceId, workspaceHeads: [...workspaceHeads],
    revokedAt: new Date().toISOString(), restores: [...new Set(restores)].sort() }, signing)
  return { record, authority: { personId: profile.identity.personId, publicKey: profile.identity.publicKey,
    certificates: workspaceSignerCertificates(profile, signing) } }
}

export function verifyWorkspaceDeviceRevocation(value: WorkspaceDeviceRevocation, workspaceId: string,
  ownerPersonId: string): WorkspaceDeviceRevocation {
  const record = meshRustRuntime().state.verifyWorkspaceDeviceRevocation(value.record, workspaceId,
    ownerPersonId, value.authority, Date.now()) as WorkspaceDeviceRevocation["record"]
  return { record, authority: value.authority }
}

export type WorkspaceDeparture = {
  record: SignedEnvelope<{ kind: "workspace-departure"; version: 1; workspaceId: string; personId: string; accessEpoch: number; workspaceHeads: string[]; leftAt: string }>
  authority: WorkspaceAuthority
}
export async function createWorkspaceDeparture(profile: LocalProfile, workspaceId: string, accessEpoch: number,
  workspaceHeads: string[], certificates: DeviceCertificate[], signing?: WorkspaceRecordSigner): Promise<WorkspaceDeparture> {
  profile = captureSigningProfile(profile)
  certificates = structuredClone(certificates)
  if (!workspaceId || !Number.isSafeInteger(accessEpoch) || accessEpoch < 1 || !Array.isArray(workspaceHeads) ||
    !workspaceHeads.length || workspaceHeads.length > 256 || workspaceHeads.some(head => typeof head !== "string" || !head)) {
    throw new Error("Invalid workspace departure")
  }
  const record = await signWorkspaceRecord(profile, {
    kind: "workspace-departure" as const, version: 1 as const, workspaceId, personId: profile.identity.personId,
    accessEpoch, workspaceHeads, leftAt: new Date().toISOString(),
  }, signing)
  return { record, authority: { personId: profile.identity.personId, publicKey: profile.identity.publicKey,
    certificates: signing ? workspaceSignerCertificates(profile, signing) : certificates } }
}
export function verifyWorkspaceDeparture(input: unknown, workspaceId: string): WorkspaceDeparture {
  if (!input || typeof input !== "object" || !("record" in input) || !("authority" in input)) throw new Error("Invalid workspace departure")
  const { record, authority } = input as WorkspaceDeparture
  return { record: meshRustRuntime().state.verifyWorkspaceDeparture(record, workspaceId, authority, Date.now()) as WorkspaceDeparture["record"], authority }
}

export * from "./browserRuntime"
export { requestPeerArchiveObject, servePeerArchiveObject, copyWorkspaceArchive, extendWorkspaceArchiveRoute, originalArchiveRoute, createLocatedWorkspaceArchiveReader, fetchWorkspaceHistoryBaselineEvidence, encodeWorkspaceArchiveRoute, decodeWorkspaceArchiveRoute, type WorkspaceArchiveRoute } from "./archiveQueries"

export * from "./invitationAuthority"
export * from "./keeperInvitation"

export * from "./samePersonReceipt"
