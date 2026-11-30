import {
  authorizeIdentityDataDevice,
  canonicalizeJson,
  publicKeyId,
  sha256Base64Url,
  verifyEnvelope,
  verifyIdentityAuthorityView,
  type IdentityAuthorityView,
  type PublicIdentity,
  toBase64Url,
  type SignedEnvelope,
} from "@meta-uber/mesh-identity"
import { rustyOrigin, decodeBlindBytes, readRustyJson } from "./rustyReplica"
import type { RustyFetch } from "./rustyDiscovery"
import {
  readRustyScopeAuthorityStatus,
  type ScopeAuthorityValidation,
} from "./rustyScopeAuthorityClient"
import { meshRustRuntime } from "./runtime"
import { revokeRustyResourcePrincipal, type RustyResourcePrincipalRevocationOptions } from "./rustyPrincipalRevocationClient"

const encoder = new TextEncoder()
const idPattern = /^[A-Za-z0-9_-]{1,128}$/u

export type RustyWorkspaceMembershipGrant = SignedEnvelope<{
  kind: "workspace-grant"
  version: 1
  grantId: string
  workspaceId: string
  personId: string
  role: "owner" | "editor" | "visitor" | "automation"
  accessEpoch?: number
  automation?: unknown
}>

export type RustyResourcePrincipalGrant = SignedEnvelope<{
  kind: "rusty-resource-principal-grant"
  version: 1
  serviceId: string
  origin: string
  workspaceId: string
  resourceKind: "scope"
  resourceId: string
  scopeId: string
  ownerPersonId: string
  subjectPersonId: string
  subjectPublicKey: string
  grantId: string
  policyEpoch: number
  readTokenHash: string
  writeTokenHash?: string
  actions: Array<"read" | "write">
  workspaceGrant: RustyWorkspaceMembershipGrant
  scopeAuthority: unknown
}>

export type RegisterRustyResourcePrincipalGrantOptions = {
  origin: string
  servicePublicKey: string
  storageScopeId: string
  workspaceId: string
  expectedScopeAuthoritySnapshot: unknown
  identity: PublicIdentity
  authorityView: IdentityAuthorityView
  deviceId: string
  devicePublicKey: string
  subjectIdentity: PublicIdentity
  workspaceGrant: RustyWorkspaceMembershipGrant
  readToken?: string
  writeToken?: string
  fetcher?: RustyFetch
  ensureCurrent?: () => void | Promise<void>
  validateSnapshot: (snapshot: unknown) => ScopeAuthorityValidation
  signAuthorization: (payload: RustyResourcePrincipalGrant["payload"]) => Promise<RustyResourcePrincipalGrant>
  /** Explicitly allow replacing an older membership for this same subject after a verified durable revocation. */
  signRevocation?: RustyResourcePrincipalRevocationOptions["signAuthorization"]
  now?: () => number
}

export type RegisteredRustyResourcePrincipalGrant = {
  principalGrant: RustyResourcePrincipalGrant
  scopeAuthority: ScopeAuthorityValidation
}

/** Validate one current workspace member and register its scoped Rusty data grant. */
export async function registerRustyResourcePrincipalGrant(
  options: RegisterRustyResourcePrincipalGrantOptions,
): Promise<RegisteredRustyResourcePrincipalGrant> {
  const now = options.now ?? Date.now
  const origin = rustyOrigin(options.origin)
  const { storageScopeId, workspaceId } = options
  if (![storageScopeId, workspaceId].every((value) => idPattern.test(value))) {
    throw new Error("Invalid Rusty resource principal binding")
  }
  const membershipGrant = structuredClone(options.workspaceGrant)
  const grant = membershipGrant
  if (!grant || typeof grant !== "object" || !grant.payload || typeof grant.payload !== "object" ||
      !["owner", "editor", "visitor", "automation"].includes(grant.payload.role)) {
    throw new Error("Invalid workspace membership grant for Rusty resource access")
  }
  const automation = grant.payload.role === "automation"
    ? grant.payload.automation as { service?: { version?: unknown; issuerKeyId?: unknown }; membership?: unknown } | undefined
    : undefined
  const serviceApproval = automation?.service !== undefined
  if (grant.payload.role === "automation" && !serviceApproval && !automation?.membership) {
    throw new Error("Automation storage requires a standing workspace grant")
  }
  const serviceId = await publicKeyId(options.servicePublicKey)
  const readOnly = grant.payload.role === "visitor"
  const scopedCredential = serviceApproval || Boolean(automation?.membership && !options.readToken && !options.writeToken)
  if (serviceApproval && (options.readToken !== undefined || options.writeToken !== undefined)) {
    throw new Error("Service principal approval requires credential access")
  }
  const readToken = scopedCredential ? "" : validateToken(options.readToken, "read")
  const writeToken = options.writeToken === undefined ? undefined : validateToken(options.writeToken, "write")
  if (readOnly && writeToken !== undefined) {
    throw new Error("Read-only Rusty resource principal must not include a write token")
  }
  if (!readOnly && !scopedCredential && writeToken === undefined) {
    throw new Error("Writable Rusty resource principal requires a write token")
  }

  const identity = structuredClone(options.identity)
  const subjectIdentity = structuredClone(options.subjectIdentity)
  if (await publicKeyId(identity.publicKey) !== identity.personId ||
      await publicKeyId(subjectIdentity.publicKey) !== subjectIdentity.personId) {
    throw new Error("Invalid Rusty resource principal Identity")
  }
  const view = await verifyIdentityAuthorityView(options.authorityView)
  if (view.personId !== identity.personId || view.identityPublicKey !== identity.publicKey) {
    throw new Error("Rusty resource principal Identity authority mismatch")
  }
  const activeKey = await authorizeIdentityDataDevice(view, options.deviceId)
  if (activeKey !== options.devicePublicKey || await publicKeyId(activeKey) !== options.deviceId) {
    throw new Error("Rusty resource principal signer is not an active Identity device")
  }

  await options.ensureCurrent?.()
  const accepted = await readRustyScopeAuthorityStatus({
    origin,
    servicePublicKey: options.servicePublicKey,
    scopeId: storageScopeId,
    fetcher: options.fetcher,
    validateSnapshot: options.validateSnapshot,
    now,
  })
  const authority = accepted.authority
  if (!authority || authority.workspaceId !== workspaceId ||
      authority.controllerPersonId !== identity.personId || authority.controllerPublicKey !== identity.publicKey) {
    throw new Error("Rusty resource principal requires the current workspace controller")
  }

  const state = meshRustRuntime().state
  const expected = normalizeScopeSnapshot(options.expectedScopeAuthoritySnapshot, options.validateSnapshot, now())
  const current = normalizeScopeSnapshot(authority.snapshot, options.validateSnapshot, now())
  if (expected.workspaceId !== workspaceId || expected.controllerPersonId !== authority.controllerPersonId ||
      expected.controllerPublicKey !== authority.controllerPublicKey || expected.controlEpoch !== authority.controlEpoch ||
      canonicalizeJson(expected.snapshot) !== canonicalizeJson(current.snapshot)) {
    throw new Error("Rusty resource principal scope authority changed")
  }

  const member = grant.payload
  if (!idPattern.test(member.grantId) || member.workspaceId !== workspaceId ||
      member.personId !== subjectIdentity.personId || member.personId === identity.personId ||
      !Number.isSafeInteger(member.accessEpoch ?? 1) || (member.accessEpoch ?? 1) < 1) {
    throw new Error("Workspace membership grant does not match the Rusty principal subject")
  }
  if (serviceApproval) {
    const issuerKey = grant.signerKeyId === identity.personId
      ? identity.publicKey : await authorizeIdentityDataDevice(view, grant.signerKeyId)
    if (automation?.service?.version !== 1 || automation.service.issuerKeyId !== serviceId ||
        !await verifyEnvelope(grant, issuerKey, "MATCH/1")) {
      throw new Error("Invalid automation service approval for this Rusty issuer")
    }
  } else {
    verifyGrantInAcceptedControllerHistory(state, membershipGrant, authority.snapshot, workspaceId, subjectIdentity.personId, view)
  }
  const role = member.role
  const actions: Array<"read" | "write"> = role === "visitor" ? ["read"] : ["read", "write"]
  await options.ensureCurrent?.()

  const payload: RustyResourcePrincipalGrant["payload"] = {
    kind: "rusty-resource-principal-grant",
    version: 1,
    serviceId,
    origin,
    workspaceId,
    resourceKind: "scope",
    resourceId: storageScopeId,
    scopeId: storageScopeId,
    ownerPersonId: identity.personId,
    subjectPersonId: subjectIdentity.personId,
    subjectPublicKey: subjectIdentity.publicKey,
    grantId: member.grantId,
    policyEpoch: member.accessEpoch ?? 1,
    readTokenHash: await sha256Base64Url(encoder.encode(readToken)),
    ...(writeToken === undefined ? {} : { writeTokenHash: await sha256Base64Url(encoder.encode(writeToken)) }),
    actions,
    workspaceGrant: membershipGrant,
    scopeAuthority: structuredClone(authority.snapshot),
  }
  const principalGrant = await options.signAuthorization(payload)
  if (!hasExactKeys(principalGrant, ["payload", "signerKeyId", "signature"]) ||
      principalGrant.signerKeyId !== options.deviceId ||
      canonicalizeJson(principalGrant.payload) !== canonicalizeJson(payload) ||
      !await verifyEnvelope(principalGrant, activeKey, "MATCH/1")) {
    throw new Error("Invalid Rusty resource principal grant authorization")
  }
  await options.ensureCurrent?.()

  const request = { version: 1, grant: principalGrant }
  const requestId = options.signRevocation ? randomNonce() : undefined
  const send = () => (options.fetcher ?? fetch)(
    `${origin}/v2/scopes/${encodeURIComponent(storageScopeId)}/principals/${encodeURIComponent(member.grantId)}`,
    {
      method: "PUT",
      headers: { "content-type": "application/json", accept: "application/json",
        ...(requestId ? { "X-Rusty-Request-Id": requestId } : {}) },
      body: JSON.stringify(request), cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000),
    },
  )
  let response = await send()
  if (response.status === 200 && options.signRevocation && requestId) {
    const previous = await verifyReplacementStatus(await readRustyJson(response, 4_096),
      { principalGrant, servicePublicKey: options.servicePublicKey, requestId,
        requestHash: await sha256Base64Url(encoder.encode(canonicalizeJson(request))), now: now() })
    await options.ensureCurrent?.()
    await revokeRustyResourcePrincipal({ ...options, origin, grantId: previous.grantId,
      subjectPersonId: member.personId, policyEpoch: previous.policyEpoch,
      signAuthorization: options.signRevocation })
    await options.ensureCurrent?.()
    response = await send()
  }
  if (response.status !== 204) {
    const message = `Rusty resource principal registration failed with HTTP ${response.status}`
    try { await readRustyJson(response, 2_048) }
    catch (cause) {
      const reason = cause instanceof Error ? cause.message.slice(0, 512) : "Invalid error response"
      throw new Error(`${message}: ${reason}`, { cause })
    }
    throw new Error(message)
  }
  await options.ensureCurrent?.()
  return { principalGrant, scopeAuthority: current }
}

function normalizeScopeSnapshot(
  snapshot: unknown,
  validateSnapshot: RegisterRustyResourcePrincipalGrantOptions["validateSnapshot"],
  nowMs: number,
): ScopeAuthorityValidation {
  const validated = validateSnapshot(snapshot)
  const normalized = meshRustRuntime().state.mergeScopeAuthoritySnapshots(snapshot, snapshot, nowMs)
  const result = validateSnapshot(normalized)
  if (validated.workspaceId !== result.workspaceId || validated.controllerPersonId !== result.controllerPersonId ||
      validated.controllerPublicKey !== result.controllerPublicKey || validated.controlEpoch !== result.controlEpoch) {
    throw new Error("Rusty resource principal scope snapshot changed while normalizing")
  }
  return result
}

async function verifyReplacementStatus(value: unknown, expected: {
  principalGrant: RustyResourcePrincipalGrant; servicePublicKey: string;
  requestId: string; requestHash: string; now: number;
}): Promise<{ grantId: string; policyEpoch: number }> {
  const receipt = (value as { replacement?: unknown })?.replacement as SignedEnvelope<Record<string, unknown> & { kind: string }> | undefined
  const grant = expected.principalGrant.payload
  const fields = ["kind", "version", "serviceId", "origin", "storageScopeId", "workspaceId", "ownerPersonId",
    "subjectPersonId", "grantId", "policyEpoch", "previousGrantId", "previousPolicyEpoch", "requestId", "requestHash", "issuedAt"]
  if (!hasExactKeys(value, ["replacement"]) || !hasExactKeys(receipt, ["payload", "signerKeyId", "signature"]) ||
      !hasExactKeys(receipt?.payload, fields) || receipt!.signerKeyId !== grant.serviceId ||
      !await verifyEnvelope(receipt!, expected.servicePublicKey, "RUSTY/2")) {
    throw new Error("Invalid Rusty principal replacement status signature or shape")
  }
  const status = receipt!.payload
  if (status.kind !== "rusty-resource-principal-replacement-required" || status.version !== 1 ||
      status.serviceId !== grant.serviceId || status.origin !== grant.origin || status.storageScopeId !== grant.scopeId ||
      status.workspaceId !== grant.workspaceId || status.ownerPersonId !== grant.ownerPersonId ||
      status.subjectPersonId !== grant.subjectPersonId || status.grantId !== grant.grantId ||
      status.policyEpoch !== grant.policyEpoch || status.requestId !== expected.requestId || status.requestHash !== expected.requestHash ||
      typeof status.previousGrantId !== "string" || !idPattern.test(status.previousGrantId) || status.previousGrantId === grant.grantId ||
      !Number.isSafeInteger(status.previousPolicyEpoch) || (status.previousPolicyEpoch as number) < 1 ||
      (status.previousPolicyEpoch as number) >= grant.policyEpoch || !Number.isSafeInteger(status.issuedAt) ||
      (status.issuedAt as number) < expected.now - 120_000 || (status.issuedAt as number) > expected.now + 60_000) {
    throw new Error("Rusty principal replacement status does not match this newer membership request")
  }
  return { grantId: status.previousGrantId, policyEpoch: status.previousPolicyEpoch as number }
}

function randomNonce(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
}

function verifyGrantInAcceptedControllerHistory(
  state: ReturnType<typeof meshRustRuntime>["state"],
  grant: RustyWorkspaceMembershipGrant,
  snapshot: unknown,
  workspaceId: string,
  subjectPersonId: string,
  currentIdentity: IdentityAuthorityView,
): RustyWorkspaceMembershipGrant["payload"]["role"] {
  const controllers = scopeControllers(snapshot)
  const matches = new Map<string, RustyWorkspaceMembershipGrant["payload"]["role"]>()
  for (const controller of controllers) {
    const chains = [controller.certificates]
    if (controller.personId === currentIdentity.personId && controller.publicKey === currentIdentity.identityPublicKey) {
      chains.push(currentIdentity.certificates)
    }
    for (const certificates of chains) {
      try {
        const role = state.verifyWorkspaceGrant(grant, workspaceId, subjectPersonId, { ...controller, certificates }) as RustyWorkspaceMembershipGrant["payload"]["role"]
        matches.set(`${controller.personId}\u0000${controller.publicKey}`, role)
      } catch {
        // Device proofs may arrive after immutable genesis; their root must still match an authenticated controller.
      }
    }
  }
  if (matches.size !== 1) throw new Error("Workspace membership grant is not uniquely bound to accepted scope history")
  return [...matches.values()][0]!
}

function scopeControllers(snapshot: unknown): Array<{ personId: string; publicKey: string; certificates: unknown[] }> {
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    throw new Error("Invalid accepted Rusty workspace scope snapshot")
  }
  const value = snapshot as {
    genesis?: { payload?: { creator?: unknown } }
    controlTransfers?: Array<{ payload?: { toController?: unknown } }>
    successionTransfers?: Array<{ claim?: { payload?: unknown } }>
  }
  const candidates: Array<{ personId: string; publicKey: string; certificates: unknown[] }> = []
  const add = (raw: unknown) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return
    const candidate = raw as Record<string, unknown>
    if (typeof candidate.personId !== "string" || typeof candidate.publicKey !== "string" ||
        !Array.isArray(candidate.certificates)) return
    candidates.push({ personId: candidate.personId, publicKey: candidate.publicKey, certificates: candidate.certificates })
  }
  add(value.genesis?.payload?.creator)
  for (const transfer of value.controlTransfers ?? []) add(transfer.payload?.toController)
  for (const transfer of value.successionTransfers ?? []) {
    const claim = transfer.claim?.payload
    if (claim && typeof claim === "object" && !Array.isArray(claim)) {
      const payload = claim as Record<string, unknown>
      add({ personId: payload.toOwnerPersonId, publicKey: payload.toOwnerPublicKey,
        certificates: payload.toOwnerCertificates })
    }
  }
  if (candidates.length === 0) throw new Error("Accepted Rusty scope snapshot has no controller history")
  return candidates
}

function validateToken(value: string | undefined, label: string): string {
  if (typeof value !== "string" || decodeBlindBytes(value).byteLength !== 32) {
    throw new Error(`Invalid Rusty resource principal ${label} token`)
  }
  return value
}

function hasExactKeys(value: unknown, expected: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === expected.length && expected.every((key) => Object.hasOwn(value, key))
}
