import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"
import { canonicalizeJson } from "@meta-uber/mesh-identity"
import { verifyWorkspaceMemberBundle, type WorkspaceMemberBundle, type WorkspaceGrant, type WorkspaceAuthority,
  type WorkspaceDeparture, type WorkspaceDeviceRevocation, type WorkspaceRevocation } from "./index"

type InvitationEnvelope = { workspaceId: string; ownerPersonId: string; ownerPublicKey: string; ownerCertificates: WorkspaceAuthority["certificates"];
  peers: WorkspaceMemberBundle[]; revocations?: WorkspaceRevocation[]; deviceRevocations?: WorkspaceDeviceRevocation[];
  departures?: WorkspaceDeparture[]; ownershipTransfers?: unknown[]; successionClaims?: unknown[]; successionVotes?: unknown[];
  successionPolicy?: unknown; ownerHistory?: WorkspaceAuthority[]; scopeAuthoritySnapshot?: unknown }

type Credential = { workspaceId: string; ownerPersonId: string; ownerPublicKey: string; ownerCertificates: WorkspaceAuthority["certificates"]; catalog?: unknown }
const verifiedPlans = new WeakMap<object, InvitationAuthorityPlan>()
export type InvitationAuthorityPlan = { credential: Credential; peers: unknown[]; routes: WorkspaceMemberBundle[]; localPersonId: string; localDeviceId: string }

export function readInvitationAuthority(plan: InvitationAuthorityPlan): InvitationAuthorityPlan {
  const verified = verifiedPlans.get(plan)
  if (!verified) throw new Error("Invitation authority plan is not verified")
  return structuredClone(verified)
}

/** Prepare the complete invitation set before any workspace is made available. */
export async function prepareInvitationSet(input: { envelopes: InvitationEnvelope[]; workspaceIds: string[]; grants: WorkspaceGrant[];
  localPersonId: string; localDeviceId: string; bases: Array<{ previousCredential: unknown | null; previousAuthority: unknown | null; peers: unknown[] }>; now: number }) {
  const captured = structuredClone(input)
  if (captured.bases.length !== captured.workspaceIds.length || captured.grants.some(grant =>
    grant.payload.personId !== captured.localPersonId || !captured.workspaceIds.includes(grant.payload.workspaceId)) ||
    new Set(captured.grants.map(grant => grant.payload.workspaceId)).size !== captured.grants.length) {
    throw new Error("Invitation grant set is invalid")
  }
  const entries = meshRustRuntime().state.planInvitation({ raw: captured.envelopes, workspaceIds: captured.workspaceIds,
    grantWorkspaceIds: captured.grants.map(grant => grant.payload.workspaceId),
    // Owner changes are checked against signed lineage by planInvitationAuthority below.
    existingOwnerPersonIds: captured.bases.map(() => null) })
  return Promise.all(entries.map((entry, index) => planInvitationAuthority({ envelope: captured.envelopes[entry.envelopeIndex]!,
    grant: entry.grantIndex === null ? undefined : captured.grants[entry.grantIndex], ...captured.bases[index]!,
    localPersonId: captured.localPersonId, localDeviceId: captured.localDeviceId, now: captured.now })))
}

/** Validate all supplied authority before exposing an import plan to durable storage. */
export async function planInvitationAuthority(input: { envelope: InvitationEnvelope; localPersonId: string; localDeviceId: string;
  grant?: WorkspaceGrant; previousCredential: unknown | null; previousAuthority: unknown | null; peers: unknown[]; now: number }) {
  const { envelope, localPersonId, localDeviceId, now, previousCredential, previousAuthority, grant } = structuredClone(input)
  const state = meshRustRuntime().state
  let prior = previousCredential as (Credential & { epoch: number; transportSecret?: string; localGrant?: WorkspaceGrant; ownerHistory?: WorkspaceAuthority[];
    catalog?: { ownershipTransfers?: unknown[]; revocations?: Array<{ payload: { personId: string } }> } }) | null
  let peers = structuredClone(input.peers)
  let adopted = false
  const previousScope = (previousAuthority as { scopeAuthoritySnapshot?: unknown } | null)?.scopeAuthoritySnapshot
  let scope: unknown = previousScope
  if (envelope.scopeAuthoritySnapshot) {
    scope = state.mergeScopeAuthoritySnapshots(previousScope ?? null, envelope.scopeAuthoritySnapshot, now)
    const checked = state.validateScopeAuthority(scope, now) as { scopeId: string; controller: { personId: string; publicKey: string } }
    if (checked.scopeId !== envelope.workspaceId || checked.controller.personId !== envelope.ownerPersonId ||
        checked.controller.publicKey !== envelope.ownerPublicKey) throw new Error("Invitation scope authority does not match the owner")
  }
  if (prior && prior.ownerPersonId !== envelope.ownerPersonId) {
    if (previousAuthority && (!previousScope || !envelope.scopeAuthoritySnapshot)) throw new Error("Ownership transition requires verified scope authority")
    const ownership = state.planOwnershipMerge({ workspaceId: envelope.workspaceId,
      currentOwner: { personId: prior.ownerPersonId, publicKey: prior.ownerPublicKey, certificates: prior.ownerCertificates },
      ownerHistory: prior.ownerHistory ?? [], ownerEpoch: prior.epoch, current: prior.catalog?.ownershipTransfers ?? [],
      incoming: envelope.ownershipTransfers ?? [], revokedPeople: (prior.catalog?.revocations ?? []).map(record => record.payload.personId), nowMs: now })
    if (ownership.conflicted || !ownership.steps.length) throw new Error("Workspace ownership proof is missing")
    for (const step of ownership.steps) {
      const adoption = state.planOwnershipAdoption({ credential: prior, peers, localPersonId,
        verifiedCurrentOwnerEpoch: step.previousOwnerEpoch, transition: { kind: "transfer", record: step.record, accepted: step.accepted } })
      prior = adoption.credential as typeof prior
      peers = adoption.peers
    }
    if (!prior || prior.ownerPersonId !== envelope.ownerPersonId || prior.ownerPublicKey !== envelope.ownerPublicKey) {
      throw new Error("Workspace ownership proof does not reach the invitation owner")
    }
    adopted = true
  }
  if (adopted && (!prior || prior.workspaceId !== envelope.workspaceId || prior.transportSecret !== (envelope as InvitationEnvelope & { transportSecret?: string }).transportSecret ||
      (localPersonId !== prior.ownerPersonId && canonicalizeJson(prior.localGrant ?? null) !== canonicalizeJson(grant ?? null)))) {
    throw new Error("Invitation does not match the verified ownership transition")
  }
  let credential = adopted ? prior! : state.planInvitationCredential({ workspaceId: envelope.workspaceId, envelope,
    previousCredential: prior, previousAuthority, localPersonId,
    localGrant: grant ?? null, updatedAt: new Date(now).toISOString() }) as Credential
  if (scope) credential = { ...credential, scopeAuthoritySnapshot: scope } as Credential
  for (const [kind, records] of [["deviceRevocations", envelope.deviceRevocations ?? []],
    ["departures", envelope.departures ?? []], ["revocations", envelope.revocations ?? []]] as const) {
    const plan = state.planAuthorityMerge({ credential, peers, localPersonId, localDeviceId, nowMs: now, records: { kind, records } })
    credential = plan.credential as Credential
    if (plan.localAccessRevoked) throw new Error("Workspace access revoked")
    // The policy returns only changed peers; retain unchanged records for subsequent checks.
    const changed = new Map((plan.peers as Array<{ deviceId: string }>).map(peer => [peer.deviceId, peer]))
    peers = peers.map(peer => changed.get((peer as { deviceId: string }).deviceId) ?? peer)
  }
  if (envelope.ownershipTransfers?.length) {
    const catalog = (credential.catalog ?? {}) as { revocations?: Array<{ payload: { personId: string } }> }
    const previousTransfers = prior?.catalog?.ownershipTransfers ?? []
    const ownership = state.planOwnershipMerge({ workspaceId: envelope.workspaceId,
      currentOwner: { personId: credential.ownerPersonId, publicKey: credential.ownerPublicKey, certificates: credential.ownerCertificates },
      ownerHistory: envelope.ownerHistory ?? [], ownerEpoch: (credential as Credential & { epoch: number }).epoch,
      current: previousTransfers, incoming: envelope.ownershipTransfers, revokedPeople: (catalog.revocations ?? []).map(record => record.payload.personId), nowMs: now })
    if (ownership.conflicted || ownership.steps.length || ownership.accepted.length < envelope.ownershipTransfers.length) {
      throw new Error("Invitation ownership lineage is invalid or requires adoption")
    }
    credential = { ...credential, catalog: { ...catalog, ownershipTransfers: ownership.accepted } }
  }
  {
    const owner = { personId: credential.ownerPersonId, publicKey: credential.ownerPublicKey, certificates: credential.ownerCertificates }
    const catalog = (credential.catalog ?? {}) as { revocations?: Array<{ payload: { personId: string; epoch: number } }> }
    const previousCatalog = ((previousCredential as { catalog?: { successionPolicy?: unknown; successionVotes?: unknown[]; successionClaims?: unknown[] } } | null)?.catalog ?? {})
    const revocations = catalog.revocations ?? []
    const epoch = (credential as Credential & { epoch: number }).epoch
    const succession = state.planSuccessionMerge({ workspaceId: envelope.workspaceId, owner, ownerHistory: [], epoch,
      currentPolicy: previousCatalog.successionPolicy ?? null, currentVotes: previousCatalog.successionVotes ?? [],
      currentClaims: previousCatalog.successionClaims ?? [], incomingPolicy: envelope.successionPolicy ?? null,
      incomingVotes: envelope.successionVotes ?? [], incomingClaims: envelope.successionClaims ?? [], revokedPeople: revocations.map(record => record.payload.personId),
      revokedBeforeEpoch: revocations.filter(record => record.payload.epoch < epoch).map(record => record.payload.personId) }, now)
    if (succession.conflicted || succession.transitions.length || (envelope.successionPolicy && !succession.policy)) throw new Error("Invitation succession authority is invalid")
    const planned = state.planSuccessionCatalog({ originalCatalog: credential.catalog ?? {}, originalOwnerPersonId: credential.ownerPersonId,
      credential, policy: succession.policy ?? null, votes: succession.votes, claims: succession.claims, updatedAt: new Date(now).toISOString() })
    credential = planned.credential as Credential
  }
  for (const peer of envelope.peers) {
    await verifyWorkspaceMemberBundle(peer, { workspaceId: envelope.workspaceId, ownerPersonId: credential.ownerPersonId,
      ownerPublicKey: credential.ownerPublicKey, ownerCertificates: credential.ownerCertificates })
    const payload = peer.advertisement.payload
    if (state.isDeviceRevoked(credential, payload.personId, payload.deviceId) || state.isGrantRevoked(credential, payload.personId, peer.grant ?? null)) {
      throw new Error("Workspace peer access revoked")
    }
  }
  const plan = Object.freeze({ credential, peers, routes: envelope.peers, localPersonId, localDeviceId })
  verifiedPlans.set(plan, structuredClone(plan))
  return plan
}
