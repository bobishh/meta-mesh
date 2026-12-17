export type RustStateCore = {
  resourceAccess(input: unknown): unknown
  createCoownershipGenesisPayload(input: unknown): unknown
  validateCoownershipLedger(ledger: unknown): unknown
  mergeCoownershipLedgers(current: unknown, incoming: unknown): unknown
  planCoownershipTransition(input: unknown): unknown
  planCoownershipResolution(input: unknown): unknown
  planCoownershipFork(input: unknown): unknown
  validateScopeAuthority(snapshot: unknown, nowMs: number): unknown
  mergeScopeAuthoritySnapshots(current: unknown, incoming: unknown, nowMs: number): unknown
  requireChangeAuthorizationCoverage(changeHashes: string[], records: unknown[]): void
  createScopeGenesis(input: unknown): { scopeId: string; creatorPersonId: string;
    creatorPublicKey: string; creatorCertificates: unknown[] }
  createScopeGenesisPayload(input: unknown): unknown
  planScopeGenesis(input: unknown): unknown
  createScopeControlTransferPayload(input: unknown, nowMs: number): unknown
  preferredSessionDirection(localDeviceId: string, localInstanceId: string, remoteDeviceId: string, remoteInstanceId: string): "incoming" | "outgoing"
  hasAuthorityConflict(credential: unknown): boolean
  prepareWriteEvidence(input: unknown): unknown
  planSuccessionCatalog(input: unknown): { credential: unknown; persist: boolean; publish: boolean }
  planOwnershipMerge(input: unknown): { accepted: unknown[];
    steps: Array<{ record: unknown; accepted: unknown[]; previousOwnerEpoch: number }>;
    conflicted: boolean; persistCatalog: boolean }
  canRemoveWorkspaceDevice(credential: unknown, localPersonId: string, localPublicKey: string,
    localDeviceId: string, targetPersonId: string, targetDeviceId: string, peerPersonId?: string): boolean
  partitionCredentials(input: unknown): { activeIndices: number[]; mismatchedIndices: number[] }
  planInvitationAuthorityImport(hasRevocations: boolean):
    Array<"deviceRevocations" | "departures" | "revocations" | "succession" | "refreshCredential" | "peers">
  selectMeshHandshakeBundle(candidates: Array<{ deviceId: string; instanceId?: string }>, localDeviceId: string,
    localInstanceId: string): number | null
  credentialBelongsToProfile(credential: unknown, personId: string, publicKey: string): boolean
  canReuseMemberBundle(input: unknown): boolean
  planSuccessionPolicyRefresh(current: unknown, eligible: string[], epoch: number): {
    changed: boolean; successorPersonId: string | null }
  planGuestAdvertisements(input: unknown): Array<{ workspaceId: string; bundleIndex: number; grantIndex: number }>
  knowsWorkspaceIssuer(workspaces: unknown[], issuerPersonId: string, localPersonId: string, localDeviceId: string): boolean
  nextAccessEpoch(credential: unknown, issuedGrants: unknown[]): number
  planInvitationCredential(input: unknown): unknown
  planWorkspaceAuthorityRecovery(input: unknown, nowMs: number): unknown
  selectOwnershipTransfer(input: unknown): { peerIndices: number[]; advertisementIndex: number | null;
    pendingIndex: number | null; targetOnline: boolean }
  planOwnershipAuthorityFlow(input: unknown): { selection: { peerIndices: number[];
    advertisementIndex: number | null; pendingIndex: number | null; targetOnline: boolean };
    actions: Array<"verifyTarget" | "createTransfer" | "persistProposal" | "confirmDelivery" | "mergeTransfer" | "notify" | "publish"> }
  isWorkspaceEnvelope(raw: unknown, nowMs: number): boolean
  hasLeftWorkspace(credential: unknown, personId: string, grant: unknown): boolean
  isGrantRevoked(credential: unknown, personId: string, grant: unknown): boolean
  isDeviceRevoked(credential: unknown, personId: string, deviceId: string): boolean
  planOwnerCertificateRefresh(credential: unknown, localPersonId: string, certificates: unknown[], updatedAt: string): unknown | null
  decideOwnerCredential(existingOwnerPersonId: string | undefined, localPersonId: string): string
  planInvitation(input: unknown): Array<{ workspaceId: string; envelopeIndex: number; grantIndex: number | null }>
  planMemberGrant(input: unknown): { bundle?: unknown; credential?: unknown; grant?: unknown; grantId?: string }
  planAuthorityMerge(input: unknown): { credential: unknown; peers: unknown[]; evictDeviceIds: string[];
    evictPersonIds: string[]; localAccessRevoked: boolean }
  planOwnershipAdoption(input: unknown): { previousOwnerPersonId: string; credential: unknown; peers: unknown[] }
  planSuccessionMerge(input: unknown, nowMs: number): {
    noop: boolean
    policy?: unknown
    votes: unknown[]
    claims: unknown[]
    transitions: unknown[]
    conflicted: boolean
  }
  planAuthorityCommand(input: unknown): Array<
    "createRevocation" | "mergeRevocation" | "refreshSuccessionPolicy" | "publish" | "reloadCredential" |
    "notify" | "leave" | "createPolicy" | "setPolicy" | "createVote" |
    "mergeVote" | "createClaim" | "mergeClaim" | "verifyTarget" | "createTransfer" |
    "persistProposal" | "confirmDelivery" | "mergeTransfer" | "createGrant" | "persistGrant"
  >
  decideOpenWorkspaceAccess(input: unknown, graph: Record<string, string[]>, nowMs: number): "owner" | "editor" | "visitor" | "automation"
  decideWorkspaceAccess(input: unknown, nowMs: number): "owner" | "editor" | "visitor"
  validateMeshCatalog(raw: unknown, nowMs: number): unknown
  verifyWorkspaceMemberBundle(raw: unknown, options: unknown, nowMs: number): unknown
  verifyWorkspaceGrant(grant: unknown, workspaceId: string, memberPersonId: string, authority: unknown): "owner" | "editor" | "visitor"
  admitWorkspaceChangeAuthorization(authorization: unknown, snapshot: unknown, neededHashes: string[], nowMs: number): Array<{
    hash: string; role: "owner" | "editor" | "visitor"
  }>
  admitWorkspaceChangeAuthorizations(authorizations: unknown[], snapshot: unknown, neededHashes: string[], nowMs: number): Array<{
    hash: string; role: "owner" | "editor" | "visitor"
  }>
  hasConflictingOwnershipTransfers(records: unknown): boolean
  planOwnershipTransitions(records: unknown, initialOwnerPersonId: string, initialEpoch: number): { records: unknown[], conflicted: boolean }
  nextVerifiedOwnershipTransition(records: unknown, workspaceId: string, currentOwner: unknown, currentEpoch: number,
    revokedPeople: string[], nowMs: number): { candidates: unknown[], selected?: unknown | null, conflicted: boolean }
  summarizeSuccession(policy: unknown, claims: unknown, votes: unknown, transfers: unknown, revocations: unknown, epoch: number): unknown
  eligibleEditorPersonIds(peers: unknown): string[]
  canonicalRevocations(records: unknown): unknown
  verifyWorkspaceDeparture(record: unknown, workspaceId: string, authority: unknown, nowMs: number): unknown
  verifyWorkspaceDeviceRevocation(record: unknown, workspaceId: string, ownerPersonId: string, authority: unknown, nowMs: number): unknown
  verifyWorkspaceRevocation(record: unknown, workspaceId: string, authority: unknown, nowMs: number): unknown
  verifyWorkspaceOwnershipTransfer(record: unknown, workspaceId: string, authority: unknown, minimumEpoch: number, nowMs: number): unknown
  verifyWorkspaceSuccessionPolicy(policy: unknown, workspaceId: string, authority: unknown, nowMs: number): unknown
  verifyWorkspaceSuccessionVote(vote: unknown, policy: unknown, candidatePersonId: string, authority: unknown, revoked: string[], nowMs: number): unknown
  verifyWorkspaceSuccessionClaim(claim: unknown, workspaceId: string, authority: unknown, minimumEpoch: number, revoked: string[], nowMs: number): unknown
  planChangeAdmission(documentId: string, changes: unknown, verifiedAt: string): unknown
  planChangeAdmissionFlow(input: unknown, nowMs: number): unknown
  authorizationRecordPages(bundle: unknown): unknown[][]
  authorizationExport(document: Uint8Array, bundle: unknown): unknown
  transitionOutboxClaim(current: unknown, input: unknown): unknown
  mergePeerRecords(existing: unknown, incoming: unknown): unknown
  recoveryPeerAdvertisements(peer: unknown, nowMs: number): unknown[]
  reconcileReplicaSets(left: unknown, right: unknown): unknown
  selectScopedNeighbors(localDeviceId: string, candidates: unknown, bounds: unknown, nowMs: number, rotation: number): string[]
  validateDeviceRoute(route: unknown): void
  validateDeviceRoutePayload(payload: unknown): void
  validateDurableAckPayload(payload: unknown): void
  verifyDeviceRoute(envelope: unknown, publicKey: string, nowMs: number, allowExpired: boolean): unknown
  verifyDurableAck(envelope: unknown, publicKey: string): unknown
  durableAckMatches(ack: unknown, batch: unknown, targetDeviceId: string): boolean
  orderDeliveryRoutes(targetDeviceId: string, routes: unknown): unknown
}

export type RustDeviceRouteCatalog = {
  admit(route: unknown): unknown
  routesFor(scopeId: string, deviceId: string): unknown
  free?(): void
}

export type RustAutomergeSyncEngine = {
  loadDocument(scopeId: string, documentId: string, bytes: Uint8Array): void
  saveDocument(documentId: string): Uint8Array
  heads(documentId: string): string[]
  reset(documentId: string, remoteDeviceId: string): void
  generate(documentId: string, remoteDeviceId: string, authorized: boolean, proof: unknown): unknown
  receive(remoteDeviceId: string, frame: unknown, authorized: boolean, responseProof: unknown): unknown
  prepareReceive(remoteDeviceId: string, frame: unknown, authorized: boolean, responseProof: unknown): unknown
  commitPreparedReceive(documentId: string, remoteDeviceId: string): void
  abortPreparedReceive(documentId: string, remoteDeviceId: string): void
  free?(): void
}

export type RustRelayDialPolicy = {
  planDial(peerKey: string, relayAvailable: boolean, nowMs: number): {
    mode: "direct" | "relay"; relayFallbackAtMs?: number
  }
  recordNetworkFailure(peerKey: string, nowMs: number): void
  recordDialSuccess(peerKey: string, mode: "direct" | "relay", nowMs: number): void
  free?(): void
}

export type RustMeshLifecycleState = {
  readonly stopped: boolean
  readonly externallyPaused: boolean
  readonly disposed: boolean
  beginStart(): boolean
  canContinueStart(): boolean
  completeStart(): boolean
  cancelStart(): void
  stop(): boolean
  finishStop(): void
  pause(): void
  resume(): boolean
  dispose(): void
  free?(): void
}

export type RustAutomergeDeviceSyncFlow = {
  nextRound(frame: unknown): { kind: "round"; value: {
    round: number
    batch: { protocolVersion: 1; scopeId: string; documentId: string; batchId: string;
      changes: Array<{ hash: string; bytes: Uint8Array | number[] }> }
    request: { kind: "mesh-automerge-device-sync"; version: 1; batchId: string; frame: unknown }
    selectedRouteInstanceId: string | null
  } } | { kind: "converged"; value: { rounds: number; routeInstanceIds: string[] } }
  validateResponse(response: unknown): void
  completeRound(routeInstanceId: string, response: unknown): unknown
  free?(): void
}

export type RustBatchDeliveryAction =
  | { kind: "launchRoute"; round: number; routeIndex: number }
  | { kind: "armFallback" | "armRetry"; round: number; delayMs: number }
  | { kind: "cancelOtherRoutes"; round: number; routeIndex: number }
  | { kind: "cancelAllRoutes"; round: number }
  | { kind: "completed"; round: number; routeIndex: number; attemptedRouteIds: string[] }
  | { kind: "exhausted"; attemptedRouteIds: string[]; message: string }
  | { kind: "aborted" }

export type RustBatchDeliveryFlow = {
  start(): { actions: RustBatchDeliveryAction[] }
  routeResult(round: number, routeIndex: number, accepted: boolean, failure: string): { actions: RustBatchDeliveryAction[] }
  fallbackElapsed(round: number): { actions: RustBatchDeliveryAction[] }
  retryElapsed(round: number): { actions: RustBatchDeliveryAction[] }
  abort(): { actions: RustBatchDeliveryAction[] }
  free?(): void
}

export type MeshRustRuntime = {
  state: RustStateCore
  createDeviceRouteCatalog(): RustDeviceRouteCatalog
  createAutomergeSyncEngine(localDeviceId: string, maximumFrameBytes?: number): RustAutomergeSyncEngine
  createAutomergeDeviceSyncFlow(targetDeviceId: string, documentId: string, maximumRounds: number): RustAutomergeDeviceSyncFlow
  decodeAutomergeDeviceSyncRequest(request: unknown, expectedRemoteDeviceId: string): {
    frame: unknown
    batch: { protocolVersion: 1; scopeId: string; documentId: string; batchId: string;
      changes: Array<{ hash: string; bytes: Uint8Array | number[] }> }
  }
  encodeAutomergeDeviceSyncResponse(batchId: string, ack: unknown, frame: unknown): unknown
  createBatchDeliveryFlow(targetDeviceId: string, routeInstanceIds: string[], fallbackDelayMs: number,
    retryDelaysMs: number[]): RustBatchDeliveryFlow
  createRelayDialPolicy(): RustRelayDialPolicy
  createMeshLifecycleState(): RustMeshLifecycleState
}

let installed: MeshRustRuntime | undefined

export function installMeshRustRuntime(runtime: MeshRustRuntime | undefined): () => void {
  const previous = installed
  installed = runtime
  return () => { installed = previous }
}

export function meshRustRuntime(): MeshRustRuntime {
  if (!installed) throw new Error("Rust mesh runtime is not installed")
  return installed
}
