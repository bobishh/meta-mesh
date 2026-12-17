import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"
import { verifyWorkspaceGrant, verifyWorkspaceMemberBundle, type WorkspaceAuthority, type WorkspaceGrant, type WorkspaceMemberBundle } from "./index"

export type KeeperInvitationAuthority = { genesisOwner: WorkspaceAuthority; currentOwner: WorkspaceAuthority; genesisEpoch: number; currentEpoch: number;
  ownershipTransfers: unknown[]; successionClaims: unknown[]; revocations: unknown[]; deviceRevocations: unknown[]; departures: unknown[] }

/** Encode the native Keeper approval after validating signed owner and recipient scope. */
export async function createKeeperInvitationApproval(input: { workspaceId: string; authority: KeeperInvitationAuthority; grant: WorkspaceGrant;
  ownerPeer: WorkspaceMemberBundle; archiveAuthority?: unknown }): Promise<Uint8Array> {
  const { workspaceId, authority, grant, ownerPeer, archiveAuthority } = structuredClone(input)
  const owner = authority.currentOwner
  if (!workspaceId || !owner || grant.payload.workspaceId !== workspaceId || grant.payload.role !== "visitor") {
    throw new Error("Keeper invitation requires a scoped visitor grant")
  }
  const role = await verifyWorkspaceGrant(grant, { workspaceId, personId: grant.payload.personId, ownerPersonId: owner.personId,
    ownerPublicKey: owner.publicKey, ownerCertificates: owner.certificates })
  const peer = await verifyWorkspaceMemberBundle(ownerPeer, { workspaceId, ownerPersonId: owner.personId,
    ownerPublicKey: owner.publicKey, ownerCertificates: owner.certificates })
  if (role !== "visitor" || peer.role !== "owner" || peer.payload.personId !== owner.personId) throw new Error("Keeper invitation owner is invalid")
  if (archiveAuthority) {
    const scope = meshRustRuntime().state.validateScopeAuthority(archiveAuthority, Date.now()) as { scopeId: string; controller: { personId: string; publicKey: string } }
    if (scope.scopeId !== workspaceId || scope.controller.personId !== owner.personId || scope.controller.publicKey !== owner.publicKey) {
      throw new Error("Keeper invitation archive scope is invalid")
    }
  }
  const { currentOwner, currentEpoch: _currentEpoch, ...controls } = authority
  return new TextEncoder().encode(JSON.stringify({ authority: { ...controls, workspaceId, expectedCurrentOwner: currentOwner, document: [] },
    grant, archiveAuthority: archiveAuthority ?? null, ownerPeer }))
}
