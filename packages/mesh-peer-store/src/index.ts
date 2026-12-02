/**
 * PeerStore: Robust IndexedDB peer catalog and local node secret storage.
 *
 * Requirements:
 * - Persistent local 32-byte node secret
 * - Workspace peer records keyed by [workspaceId, deviceId]
 * - Endpoint, person/device IDs, per-peer transport secret, role (owner/editor)
 * - Monotonic lastSeen and optional revokedAt
 * - Deterministic merge/upsert with canonical tie-breaking
 * - Strictly IndexedDB: zero secrets or data in localStorage
 * - Strong validation and transactional completion (durability)
 */
import { meshRustRuntime } from "@meta-uber/mesh-replication/runtime"

export type PeerRole = "owner" | "editor" | "visitor" | "automation"

export interface PeerTransportInstance {
  instanceId: string
  endpoint: string
  lastSeen: string
  advertisement?: unknown
}

export interface DeviceReplicaRecord {
  scopeId: string
  deviceId: string
  personId: string
  role: PeerRole
  revokedAt?: string | null
  routes: PeerTransportInstance[]
}

export interface WorkspacePeerRecord {
  workspaceId: string
  deviceId: string
  instanceId?: string
  personId: string
  endpoint: string
  transportSecret: string | Uint8Array
  role: PeerRole
  lastSeen: string // ISO 8601 string
  revokedAt?: string | null // optional ISO 8601 string or null
  advertisement?: unknown
  instances?: PeerTransportInstance[]
}

export interface WorkspaceMeshCredential {
  version: 1
  genesisOwnerPersonId?: string
  scopeAuthoritySnapshot?: WorkspaceAuthorityRecord["scopeAuthoritySnapshot"]
  workspaceId: string
  ownerPersonId: string
  ownerPublicKey: string
  transportSecret: string
  epoch: number
  updatedAt: string
  localGrant?: unknown
  ownerCertificates: unknown[]
  ownerHistory?: Array<{
    personId: string
    publicKey: string
    certificates: unknown[]
  }>
  catalog?: unknown
}

/** Durable signed workspace authority. Kept when routes or active mesh membership are removed. */
export interface WorkspaceAuthorityRecord {
  version: 1
  workspaceId: string
  genesisOwnerPersonId?: string
  ownerPersonId: string
  ownerPublicKey: string
  epoch: number
  updatedAt: string
  localGrant?: unknown
  ownerCertificates: unknown[]
  ownerHistory?: Array<{
    personId: string
    publicKey: string
    certificates: unknown[]
  }>
  catalog?: unknown
  /** Signed scope authority ledger. Validate with Rust before persistence. */
  scopeAuthoritySnapshot?: {
    genesis: unknown
    grants: unknown[]
    grantIssuers: unknown[]
    revocations: unknown[]
    controlTransfers: unknown[]
  }
}

/** Credential and durable authority observed in the same local database snapshot. */
export interface WorkspaceAuthorizationSnapshot {
  workspaceId: string
  credential: WorkspaceMeshCredential | null
  authority: WorkspaceAuthorityRecord | null
}

/** Locally durable proposal awaiting a delivery receipt. It is deliberately
 * outside the authenticated workspace catalog. */
export interface PendingWorkspaceOwnershipTransfer {
  version: 1
  workspaceId: string
  transfer: unknown
  scopeAuthoritySnapshot?: WorkspaceAuthorityRecord["scopeAuthoritySnapshot"]
}

export const DEFAULT_PEER_DB_NAME = "match-peer-catalog-v1"
export const STORE_PEERS = "peers"
export const STORE_NODE = "node"
export const STORE_AUTHORITY = "authority"

export const INDEX_PEERS_WORKSPACE = "by_workspace"
export const INDEX_PEERS_DEVICE = "by_device"
export const INDEX_PEERS_LAST_SEEN = "by_last_seen"

const NODE_SECRET_KEY = "localNodeSecret"
const INSTANCE_SEQUENCE_PREFIX = "instance-sequence:"
const WORKSPACE_CREDENTIAL_PREFIX = "workspace:"
const PENDING_OWNERSHIP_TRANSFER_PREFIX = "pending-ownership-transfer:"

export const MAX_STRING_LENGTH = 256
export const MAX_ENDPOINT_LENGTH = 2048
export const MAX_SECRET_LENGTH = 4096
export const MAX_AUTH_BUNDLE_LENGTH = 131072

export function validateWorkspaceCredential(value: unknown): asserts value is WorkspaceMeshCredential {
  const item = value as WorkspaceMeshCredential
  if (!item || item.version !== 1 || typeof item.workspaceId !== "string" || !item.workspaceId || item.workspaceId.length > MAX_STRING_LENGTH ||
    typeof item.ownerPersonId !== "string" || !item.ownerPersonId || item.ownerPersonId.length > MAX_STRING_LENGTH ||
    typeof item.ownerPublicKey !== "string" || !item.ownerPublicKey || item.ownerPublicKey.length > MAX_SECRET_LENGTH ||
    typeof item.transportSecret !== "string" || !item.transportSecret || item.transportSecret.length > MAX_SECRET_LENGTH ||
    !Number.isSafeInteger(item.epoch) || item.epoch < 1 ||
    typeof item.updatedAt !== "string" || Number.isNaN(Date.parse(item.updatedAt)) ||
    !Array.isArray(item.ownerCertificates) || item.ownerCertificates.length > 32 ||
    (item.ownerHistory !== undefined && (!Array.isArray(item.ownerHistory) || item.ownerHistory.length > 32 || item.ownerHistory.some(owner =>
      !owner || typeof owner.personId !== "string" || !owner.personId || typeof owner.publicKey !== "string" || !owner.publicKey ||
      !Array.isArray(owner.certificates) || owner.certificates.length > 32))) ||
    new TextEncoder().encode(JSON.stringify(item)).byteLength > MAX_AUTH_BUNDLE_LENGTH) {
    throw new Error("Invalid workspace mesh credential")
  }
}

export function validateWorkspaceAuthority(value: unknown): asserts value is WorkspaceAuthorityRecord {
  const item = value as WorkspaceAuthorityRecord
  if (!item || item.version !== 1 || typeof item.workspaceId !== "string" || !item.workspaceId || item.workspaceId.length > MAX_STRING_LENGTH ||
    (item.genesisOwnerPersonId !== undefined && (typeof item.genesisOwnerPersonId !== "string" || !item.genesisOwnerPersonId || item.genesisOwnerPersonId.length > MAX_STRING_LENGTH)) ||
    typeof item.ownerPersonId !== "string" || !item.ownerPersonId || item.ownerPersonId.length > MAX_STRING_LENGTH ||
    typeof item.ownerPublicKey !== "string" || !item.ownerPublicKey || item.ownerPublicKey.length > MAX_SECRET_LENGTH ||
    !Number.isSafeInteger(item.epoch) || item.epoch < 1 ||
    typeof item.updatedAt !== "string" || Number.isNaN(Date.parse(item.updatedAt)) ||
    !Array.isArray(item.ownerCertificates) || item.ownerCertificates.length > 32 ||
    (item.ownerHistory !== undefined && (!Array.isArray(item.ownerHistory) || item.ownerHistory.length > 32 || item.ownerHistory.some(owner =>
      !owner || typeof owner.personId !== "string" || !owner.personId || typeof owner.publicKey !== "string" || !owner.publicKey ||
      !Array.isArray(owner.certificates) || owner.certificates.length > 32))) ||
    (item.scopeAuthoritySnapshot !== undefined && (!item.scopeAuthoritySnapshot ||
      !Object.prototype.hasOwnProperty.call(item.scopeAuthoritySnapshot, "genesis") ||
      !Array.isArray(item.scopeAuthoritySnapshot.grants) || item.scopeAuthoritySnapshot.grants.length > 4096 ||
      !Array.isArray(item.scopeAuthoritySnapshot.grantIssuers) || item.scopeAuthoritySnapshot.grantIssuers.length > 4096 ||
      !Array.isArray(item.scopeAuthoritySnapshot.revocations) || item.scopeAuthoritySnapshot.revocations.length > 4096 ||
      !Array.isArray(item.scopeAuthoritySnapshot.controlTransfers) || item.scopeAuthoritySnapshot.controlTransfers.length > 128)) ||
    new TextEncoder().encode(JSON.stringify(item)).byteLength > MAX_AUTH_BUNDLE_LENGTH) {
    throw new Error("Invalid workspace authority")
  }
  if (item.scopeAuthoritySnapshot) meshRustRuntime().state.validateScopeAuthority(item.scopeAuthoritySnapshot, Date.now())
}

export function authorityFromCredential(credential: WorkspaceMeshCredential): WorkspaceAuthorityRecord {
  validateWorkspaceCredential(credential)
  const { transportSecret: _transportSecret, ...authority } = credential
  validateWorkspaceAuthority(authority)
  return structuredClone(authority)
}

function validatePendingOwnershipTransfer(value: unknown, expectedWorkspaceId?: string): asserts value is PendingWorkspaceOwnershipTransfer {
  const proposal = value as PendingWorkspaceOwnershipTransfer
  if (!proposal || proposal.version !== 1 || typeof proposal.workspaceId !== "string" || !proposal.workspaceId ||
    proposal.workspaceId.length > MAX_STRING_LENGTH || (expectedWorkspaceId !== undefined && proposal.workspaceId !== expectedWorkspaceId) ||
    !proposal.transfer || typeof proposal.transfer !== "object" ||
    new TextEncoder().encode(JSON.stringify(proposal)).byteLength > MAX_AUTH_BUNDLE_LENGTH) {
    throw new Error("Invalid pending ownership transfer")
  }
  if (proposal.scopeAuthoritySnapshot) meshRustRuntime().state.validateScopeAuthority(proposal.scopeAuthoritySnapshot, Date.now())
}

/**
 * Validates that a node secret is a 32-byte Uint8Array.
 */
export function validateNodeSecret(secret: unknown): asserts secret is Uint8Array {
  const isUint8 =
    secret instanceof Uint8Array ||
    (typeof secret === "object" && secret !== null && (secret as { constructor?: { name?: string } }).constructor?.name === "Uint8Array")

  if (!isUint8) {
    throw new Error("Invalid node secret: must be a Uint8Array of exactly 32 bytes")
  }
  if ((secret as Uint8Array).byteLength !== 32) {
    throw new Error("Invalid node secret: must be a Uint8Array of exactly 32 bytes")
  }
}

/**
 * Validates all fields of a WorkspacePeerRecord.
 */
export function validatePeerRecord(peer: unknown): asserts peer is WorkspacePeerRecord {
  if (typeof peer !== "object" || peer === null) {
    throw new Error("Invalid peer record: must be a non-null object")
  }
  const r = peer as Record<string, unknown>

  if (typeof r.workspaceId !== "string" || r.workspaceId.trim().length === 0 || r.workspaceId.length > MAX_STRING_LENGTH) {
    throw new Error(`Invalid peer record: workspaceId must be a non-empty string <= ${MAX_STRING_LENGTH} characters`)
  }
  if (typeof r.deviceId !== "string" || r.deviceId.trim().length === 0 || r.deviceId.length > MAX_STRING_LENGTH) {
    throw new Error(`Invalid peer record: deviceId must be a non-empty string <= ${MAX_STRING_LENGTH} characters`)
  }
  if (r.instanceId !== undefined && (typeof r.instanceId !== "string" || !r.instanceId || r.instanceId.length > MAX_STRING_LENGTH)) {
    throw new Error(`Invalid peer record: instanceId must be a non-empty string <= ${MAX_STRING_LENGTH} characters`)
  }
  if (r.instances !== undefined && (!Array.isArray(r.instances) || r.instances.length > 32 || r.instances.some(instance =>
    !instance || typeof instance.instanceId !== "string" || !instance.instanceId || instance.instanceId.length > MAX_STRING_LENGTH ||
    typeof instance.endpoint !== "string" || !instance.endpoint || instance.endpoint.length > MAX_ENDPOINT_LENGTH ||
    typeof instance.lastSeen !== "string" || Number.isNaN(Date.parse(instance.lastSeen))))) {
    throw new Error("Invalid peer record transport instances")
  }
  if (typeof r.personId !== "string" || r.personId.trim().length === 0 || r.personId.length > MAX_STRING_LENGTH) {
    throw new Error(`Invalid peer record: personId must be a non-empty string <= ${MAX_STRING_LENGTH} characters`)
  }
  if (typeof r.endpoint !== "string" || r.endpoint.trim().length === 0 || r.endpoint.length > MAX_ENDPOINT_LENGTH) {
    throw new Error(`Invalid peer record: endpoint must be a non-empty string <= ${MAX_ENDPOINT_LENGTH} characters`)
  }

  const isSecretString = typeof r.transportSecret === "string" && r.transportSecret.length > 0 && r.transportSecret.length <= MAX_SECRET_LENGTH
  const isSecretBytes = r.transportSecret instanceof Uint8Array && r.transportSecret.byteLength > 0 && r.transportSecret.byteLength <= MAX_SECRET_LENGTH
  if (!isSecretString && !isSecretBytes) {
    throw new Error(`Invalid peer record: transportSecret must be a non-empty string or Uint8Array <= ${MAX_SECRET_LENGTH} bytes`)
  }

  if (r.role !== "owner" && r.role !== "editor" && r.role !== "visitor" && r.role !== "automation") {
    throw new Error("Invalid peer record: unknown workspace role")
  }

  if (typeof r.lastSeen !== "string" || Number.isNaN(Date.parse(r.lastSeen))) {
    throw new Error("Invalid peer record: lastSeen must be a valid ISO 8601 date string")
  }

  if (r.revokedAt !== undefined && r.revokedAt !== null) {
    if (typeof r.revokedAt !== "string" || Number.isNaN(Date.parse(r.revokedAt))) {
      throw new Error("Invalid peer record: revokedAt must be a valid ISO 8601 date string or null/undefined")
    }
  }
  if (r.advertisement !== undefined && new TextEncoder().encode(JSON.stringify(r.advertisement)).byteLength > MAX_AUTH_BUNDLE_LENGTH) {
    throw new Error("Invalid peer record: advertisement is too large")
  }
}

/**
 * Deterministically serializes a value to canonical JSON.
 */
export function canonicalJson(val: unknown, seen = new Set<unknown>()): string {
  if (val === null) return "null"
  const type = typeof val
  if (type === "boolean" || type === "number" || type === "string") {
    return JSON.stringify(val)
  }
  if (type === "undefined" || type === "symbol" || type === "function") {
    return "null"
  }
  if (type === "bigint") {
    throw new TypeError("BigInt cannot be serialized to canonical JSON")
  }
  if (val instanceof Uint8Array) {
    let bin = ""
    for (let i = 0; i < val.byteLength; i++) {
      bin += String.fromCharCode(val[i])
    }
    return JSON.stringify(btoa(bin))
  }
  if (typeof val === "object") {
    if (seen.has(val)) {
      throw new TypeError("Circular reference detected")
    }
    seen.add(val)
    try {
      if (Array.isArray(val)) {
        const items = val.map((item) => (item === undefined ? "null" : canonicalJson(item, seen)))
        return `[${items.join(",")}]`
      }
      const obj = val as Record<string, unknown>
      const keys = Object.keys(obj).sort()
      const entries: string[] = []
      for (const key of keys) {
        const v = obj[key]
        if (v !== undefined && typeof v !== "function" && typeof v !== "symbol") {
          entries.push(`${JSON.stringify(key)}:${canonicalJson(v, seen)}`)
        }
      }
      return `{${entries.join(",")}}`
    } finally {
      seen.delete(val)
    }
  }
  return "null"
}

/**
 * Deterministically merges an existing peer record with an incoming update.
 *
 * Rules:
 * - workspaceId and deviceId must match
 * - lastSeen: monotonic progression (maximum timestamp)
 * - role: owner priority on tie, otherwise newer timestamp wins
 * - endpoint & transportSecret: newer timestamp wins, or deterministic tie-break
 * - revokedAt: once revoked, stays revoked unless explicitly unrevoked (null).
 *   If both have revokedAt, earliest revocation date is preserved.
 */
export function mergePeerRecords(
  existing: WorkspacePeerRecord,
  incoming: WorkspacePeerRecord
): WorkspacePeerRecord {
  return meshRustRuntime().state.mergePeerRecords(existing, incoming) as WorkspacePeerRecord
}

function promisifyRequest<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error || new Error("IndexedDB request failed"))
  })
}

// Transport timestamps cannot erase verified security records saved by another tab.
function mergeCredentialSecurity(current: WorkspaceMeshCredential, incoming: WorkspaceMeshCredential): WorkspaceMeshCredential {
  const newer = incoming.epoch > current.epoch || (incoming.epoch === current.epoch && incoming.updatedAt >= current.updatedAt)
  const result = structuredClone(newer ? incoming : current)
  const left = (current.catalog ?? {}) as Record<string, unknown>
  const right = (incoming.catalog ?? {}) as Record<string, unknown>
  const catalog = { ...(result.catalog as Record<string, unknown> | undefined) }
  const repairs = [...(Array.isArray(left.revocationBoundaryHistory) ? left.revocationBoundaryHistory : []),
    ...(Array.isArray(right.revocationBoundaryHistory) ? right.revocationBoundaryHistory : [])]
  const repairByKey = new Map(repairs.map(value => [canonicalJson(value), value]))
  const revocationBoundaryHistory = [...repairByKey.values()].slice(-32)
  const superseded = new Set(revocationBoundaryHistory.flatMap(value => {
    const removed = (value as { removed?: unknown })?.removed
    return Array.isArray(removed) ? removed.map(record => canonicalJson(record)) : []
  }))
  for (const key of ["deviceRevocations", "departures", "revocations"]) {
    if (!Array.isArray(left[key]) && !Array.isArray(right[key])) continue
    const values = [...(Array.isArray(left[key]) ? left[key] : []), ...(Array.isArray(right[key]) ? right[key] : [])]
    const unique = new Map(values.filter(value => key !== "revocations" || !superseded.has(canonicalJson(value)))
      .map(value => [canonicalJson(value), value]))
    if (unique.size > 512) throw new Error("Too many workspace security records")
    catalog[key] = [...unique.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, value]) => value)
  }
  if (revocationBoundaryHistory.length) catalog.revocationBoundaryHistory = revocationBoundaryHistory
  result.catalog = catalog
  type Grant = { payload: { personId: string; accessEpoch?: number } }
  const oldGrant = current.localGrant as Grant | undefined, nextGrant = incoming.localGrant as Grant | undefined
  if (oldGrant && nextGrant && oldGrant.payload.personId === nextGrant.payload.personId) {
    result.localGrant = (oldGrant.payload.accessEpoch ?? 1) > (nextGrant.payload.accessEpoch ?? 1) ? current.localGrant : incoming.localGrant
  }
  result.ownerCertificates = [...new Map([...current.ownerCertificates, ...incoming.ownerCertificates]
    .map(value => [canonicalJson(value), value])).values()]
  return result
}

/** Retain signed device evidence, without treating an extra certificate as authorization.
 * Scope control still comes only from Native; every consumer verifies the used chain and revocations.
 */
function controllerCertificateEvidence(controller: { personId: string; publicKey: string; certificates: unknown[] },
  projections: WorkspaceAuthorityRecord[]): unknown[] {
  const evidence = [...controller.certificates]
  for (const projection of projections) {
    if (projection.ownerPersonId !== controller.personId || projection.ownerPublicKey !== controller.publicKey) continue
    for (const certificate of projection.ownerCertificates) {
      const personId = (certificate as { payload?: { personId?: unknown } } | null)?.payload?.personId
      if (personId === controller.personId) evidence.push(certificate)
    }
  }
  const unique = new Map(evidence.map(value => [canonicalJson(value), value]))
  if (unique.size > 512) throw new Error("Too many workspace owner certificates")
  return structuredClone([...unique.values()])
}

async function putAuthorityIfNewer(store: IDBObjectStore, authority: WorkspaceAuthorityRecord): Promise<void> {
  const current = await promisifyRequest<WorkspaceAuthorityRecord | undefined>(store.get(authority.workspaceId))
  if (current) {
    const merged = mergeWorkspaceAuthority(current, authority)
    if (canonicalJson(merged) === canonicalJson(current)) return
    authority = merged
  } else {
    validateWorkspaceAuthority(authority)
  }
  await promisifyRequest(store.put(structuredClone(authority)))
}

/** Applies the same monotonic and snapshot-inheritance rules used by the durable write. */
function mergeWorkspaceAuthority(
  current: WorkspaceAuthorityRecord,
  incoming: WorkspaceAuthorityRecord,
): WorkspaceAuthorityRecord {
  // Validate incoming before checking epoch or equality. A malformed stale
  // snapshot must never be silently accepted as a harmless no-op.
  validateWorkspaceAuthority(incoming)
  validateWorkspaceAuthority(current)
  const currentSnapshot = current.scopeAuthoritySnapshot
  const incomingSnapshot = incoming.scopeAuthoritySnapshot
  const snapshot = currentSnapshot && incomingSnapshot
    ? meshRustRuntime().state.mergeScopeAuthoritySnapshots(currentSnapshot, incomingSnapshot, Date.now()) as WorkspaceAuthorityRecord["scopeAuthoritySnapshot"]
    : currentSnapshot ?? incomingSnapshot
  const validated = snapshot
    ? meshRustRuntime().state.validateScopeAuthority(snapshot, Date.now()) as {
      creator: { personId: string; publicKey: string; certificates: unknown[] }
      controller: { personId: string; publicKey: string; certificates: unknown[] }
      controlEpoch: number
    }
    : undefined

  const sameController = current.ownerPersonId === incoming.ownerPersonId && current.ownerPublicKey === incoming.ownerPublicKey
  if (!validated && !sameController && current.epoch === incoming.epoch) {
    throw new Error("Conflicting workspace authority at the same epoch")
  }
  const byEpoch = incoming.epoch > current.epoch ? incoming : current
  const sameControllerProjection = incoming.epoch > current.epoch || (sameController && Date.parse(incoming.updatedAt) >= Date.parse(current.updatedAt))
    ? incoming : current
  const preferred = validated
    ? [sameControllerProjection, sameControllerProjection === current ? incoming : current].find(item => item.ownerPersonId === validated.controller.personId &&
      item.ownerPublicKey === validated.controller.publicKey) ?? byEpoch
    : sameControllerProjection
  const merged: WorkspaceAuthorityRecord = { ...structuredClone(preferred), epoch: Math.max(current.epoch, incoming.epoch),
    updatedAt: Date.parse(incoming.updatedAt) > Date.parse(current.updatedAt) ? incoming.updatedAt : current.updatedAt,
    scopeAuthoritySnapshot: snapshot }

  if (validated) {
    merged.genesisOwnerPersonId = validated.creator.personId
    merged.ownerPersonId = validated.controller.personId
    merged.ownerPublicKey = validated.controller.publicKey
    merged.ownerCertificates = controllerCertificateEvidence(validated.controller, [current, incoming])
  } else {
    merged.genesisOwnerPersonId = current.genesisOwnerPersonId ?? incoming.genesisOwnerPersonId
  }

  const histories = [
    ...(current.ownerHistory ?? []),
    { personId: current.ownerPersonId, publicKey: current.ownerPublicKey, certificates: current.ownerCertificates },
    ...(incoming.ownerHistory ?? []),
    { personId: incoming.ownerPersonId, publicKey: incoming.ownerPublicKey, certificates: incoming.ownerCertificates },
    ...(validated ? [validated.creator, validated.controller] : []),
  ].filter(owner => owner.personId !== merged.ownerPersonId || owner.publicKey !== merged.ownerPublicKey)
  const ownerHistory = [...new Map(histories.map(owner => [`${owner.personId}\u0000${owner.publicKey}`, structuredClone(owner)])).values()]
  if (ownerHistory.length > 32) throw new Error("Too much workspace owner history")
  if (ownerHistory.length) merged.ownerHistory = ownerHistory
  else delete merged.ownerHistory

  const leftCatalog = (current.catalog ?? {}) as Record<string, unknown>
  const rightCatalog = (incoming.catalog ?? {}) as Record<string, unknown>
  const catalog = { ...((preferred.catalog ?? {}) as Record<string, unknown>) }
  const repairedHistory = [...(Array.isArray(leftCatalog.revocationBoundaryHistory) ? leftCatalog.revocationBoundaryHistory : []),
    ...(Array.isArray(rightCatalog.revocationBoundaryHistory) ? rightCatalog.revocationBoundaryHistory : [])]
  const uniqueRepairs = [...new Map(repairedHistory.map(value => [canonicalJson(value), value])).values()].slice(-32)
  const superseded = new Set(uniqueRepairs.flatMap(value => {
    const removed = (value as { removed?: unknown })?.removed
    return Array.isArray(removed) ? removed.map(record => canonicalJson(record)) : []
  }))
  const catalogArrayKeys = new Set([...Object.keys(leftCatalog), ...Object.keys(rightCatalog)].filter(key =>
    Array.isArray(leftCatalog[key]) || Array.isArray(rightCatalog[key])))
  for (const key of catalogArrayKeys) {
    const values = [...(Array.isArray(leftCatalog[key]) ? leftCatalog[key] as unknown[] : []),
      ...(Array.isArray(rightCatalog[key]) ? rightCatalog[key] as unknown[] : [])]
    const unique = new Map(values.filter(value => key !== "revocations" || !superseded.has(canonicalJson(value)))
      .map(value => [canonicalJson(value), value]))
    if (unique.size > 512) throw new Error("Too many workspace security records")
    catalog[key] = [...unique.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, value]) => value)
  }
  if (uniqueRepairs.length) catalog.revocationBoundaryHistory = uniqueRepairs
  if (Object.keys(catalog).length) merged.catalog = catalog
  else delete merged.catalog

  type Grant = { payload?: { personId?: string; accessEpoch?: number } }
  const oldGrant = current.localGrant as Grant | undefined
  const nextGrant = incoming.localGrant as Grant | undefined
  if (oldGrant && !nextGrant) merged.localGrant = current.localGrant
  else if (oldGrant?.payload?.personId && oldGrant.payload.personId === nextGrant?.payload?.personId &&
      (oldGrant.payload.accessEpoch ?? 1) > (nextGrant?.payload.accessEpoch ?? 1)) merged.localGrant = current.localGrant
  return merged
}

export class PeerStore {
  private readonly dbName: string
  private readonly idbFactory?: IDBFactory
  private dbInstance: IDBDatabase | null = null

  constructor(dbName: string = DEFAULT_PEER_DB_NAME, idbFactory?: IDBFactory) {
    this.dbName = dbName
    this.idbFactory = idbFactory
  }

  private getIdb(): IDBFactory {
    if (this.idbFactory) {
      return this.idbFactory
    }
    if (typeof indexedDB !== "undefined" && indexedDB) {
      return indexedDB
    }
    throw new Error("IndexedDB is not available in this environment")
  }

  private openDb(): Promise<IDBDatabase> {
    const idb = this.getIdb()
    return new Promise((resolve, reject) => {
      const request = idb.open(this.dbName, 2)

      request.onblocked = () => {
        reject(new Error(`IndexedDB open blocked for database ${this.dbName}`))
      }

      request.onerror = () => {
        reject(request.error || new Error(`Failed to open IndexedDB ${this.dbName}`))
      }

      request.onupgradeneeded = () => {
        const db = request.result
        if (!db.objectStoreNames.contains(STORE_PEERS)) {
          const peerStore = db.createObjectStore(STORE_PEERS, {
            keyPath: ["workspaceId", "deviceId"],
          })
          peerStore.createIndex(INDEX_PEERS_WORKSPACE, "workspaceId", { unique: false })
          peerStore.createIndex(INDEX_PEERS_DEVICE, "deviceId", { unique: false })
          peerStore.createIndex(INDEX_PEERS_LAST_SEEN, "lastSeen", { unique: false })
        }
        if (!db.objectStoreNames.contains(STORE_NODE)) {
          db.createObjectStore(STORE_NODE, { keyPath: "key" })
        }
        if (!db.objectStoreNames.contains(STORE_AUTHORITY)) {
          db.createObjectStore(STORE_AUTHORITY, { keyPath: "workspaceId" })
        }
      }

      request.onsuccess = () => {
        const db = request.result
        db.onversionchange = () => {
          try {
            db.close()
          } catch {}
          this.dbInstance = null
        }
        db.onclose = () => {
          this.dbInstance = null
        }
        resolve(db)
      }
    })
  }

  private async getDb(): Promise<IDBDatabase> {
    if (this.dbInstance) {
      return this.dbInstance
    }
    const db = await this.openDb()
    this.dbInstance = db
    return db
  }

  /**
   * Executes an atomic IndexedDB transaction.
   * Resolves only after tx.oncomplete fires (durability guarantee).
   */
  private runTx<T>(
    storeNames: string[],
    mode: IDBTransactionMode,
    fn: (tx: IDBTransaction) => Promise<T>
  ): Promise<T> {
    return new Promise(async (resolve, reject) => {
      let db: IDBDatabase
      try {
        db = await this.getDb()
      } catch (err) {
        reject(err)
        return
      }

      let tx: IDBTransaction
      try {
        tx = db.transaction(storeNames, mode)
      } catch (err) {
        reject(err)
        return
      }

      let result: T
      let isResultReady = false
      let hasTxFinished = false

      tx.oncomplete = () => {
        hasTxFinished = true
        if (isResultReady) {
          resolve(result)
        } else {
          reject(new Error("Transaction completed before result was produced"))
        }
      }

      tx.onerror = () => {
        hasTxFinished = true
        reject(tx.error || new Error("Transaction error"))
      }

      tx.onabort = () => {
        hasTxFinished = true
        reject(tx.error || new Error("Transaction aborted"))
      }

      try {
        result = await fn(tx)
        isResultReady = true
        if (hasTxFinished) {
          resolve(result)
        }
      } catch (err) {
        try {
          tx.abort()
        } catch {}
        reject(err)
      }
    })
  }

  /**
   * Retrieves the persistent local 32-byte node secret, or null if not yet created.
   */
  async getNodeSecret(): Promise<Uint8Array | null> {
    return this.runTx([STORE_NODE], "readonly", async (tx) => {
      const store = tx.objectStore(STORE_NODE)
      const record = await promisifyRequest<{ key: string; secret: Uint8Array }>(store.get(NODE_SECRET_KEY))
      if (!record || !record.secret) {
        return null
      }
      validateNodeSecret(record.secret)
      return new Uint8Array(record.secret)
    })
  }

  /**
   * Sets or overrides the persistent local 32-byte node secret.
   */
  async setNodeSecret(secret: Uint8Array): Promise<void> {
    validateNodeSecret(secret)
    await this.runTx([STORE_NODE], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_NODE)
      await promisifyRequest(
        store.put({
          key: NODE_SECRET_KEY,
          secret: new Uint8Array(secret),
          updatedAt: new Date().toISOString(),
        })
      )
    })
  }

  /**
   * Gets the persistent local 32-byte node secret, generating and persisting a new one if absent.
   */
  async getOrCreateNodeSecret(): Promise<Uint8Array> {
    return this.getOrCreateNamedNodeSecret(NODE_SECRET_KEY)
  }

  async getOrCreateInstanceNodeSecret(instanceId: string): Promise<Uint8Array> {
    if (!instanceId || instanceId.length > MAX_STRING_LENGTH) throw new Error("Invalid mesh instanceId")
    return this.getOrCreateNamedNodeSecret(`instance:${instanceId}`, instanceId === "slot-0" ? NODE_SECRET_KEY : undefined)
  }

  async nextInstanceAdvertisementSequence(instanceId: string): Promise<number> {
    if (!instanceId || instanceId.length > MAX_STRING_LENGTH) throw new Error("Invalid mesh instanceId")
    return this.runTx([STORE_NODE], "readwrite", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const key = `${INSTANCE_SEQUENCE_PREFIX}${instanceId}`
      const record = await promisifyRequest<{ key: string; sequence: number } | undefined>(store.get(key))
      const sequence = Number.isSafeInteger(record?.sequence) ? record!.sequence + 1 : 1
      await promisifyRequest(store.put({ key, sequence, updatedAt: new Date().toISOString() }))
      return sequence
    })
  }

  private async getOrCreateNamedNodeSecret(key: string, fallbackKey?: string): Promise<Uint8Array> {
    const existing = await this.runTx([STORE_NODE], "readonly", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const record = await promisifyRequest<{ key: string; secret: Uint8Array }>(store.get(key))
      const fallback = fallbackKey
        ? await promisifyRequest<{ key: string; secret: Uint8Array }>(store.get(fallbackKey))
        : undefined
      if (fallback?.secret) {
        validateNodeSecret(fallback.secret)
        if (!record?.secret || !new Uint8Array(record.secret).every((byte, index) => byte === fallback.secret[index])) return null
        return new Uint8Array(fallback.secret)
      }
      if (!record?.secret) return null
      validateNodeSecret(record.secret)
      return new Uint8Array(record.secret)
    })
    if (existing) {
      return existing
    }

    const newSecret = new Uint8Array(32)
    crypto.getRandomValues(newSecret)

    return this.runTx([STORE_NODE], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_NODE)
      const current = await promisifyRequest<{ key: string; secret: Uint8Array }>(store.get(key))
      const fallback = fallbackKey
        ? await promisifyRequest<{ key: string; secret: Uint8Array }>(store.get(fallbackKey))
        : undefined
      if (fallback?.secret) validateNodeSecret(fallback.secret)
      if (current?.secret && !fallback?.secret) {
        validateNodeSecret(current.secret)
        return new Uint8Array(current.secret)
      }
      const storedSecret = fallback?.secret ? new Uint8Array(fallback.secret) : new Uint8Array(newSecret)

      await promisifyRequest(
        store.put({
          key,
          secret: storedSecret,
          createdAt: new Date().toISOString(),
        })
      )
      return new Uint8Array(storedSecret)
    })
  }

  async getWorkspaceCredential(workspaceId: string): Promise<WorkspaceMeshCredential | null> {
    if (!workspaceId) throw new Error("Invalid workspaceId")
    return this.runTx([STORE_NODE], "readonly", async tx => {
      const record = await promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(
        tx.objectStore(STORE_NODE).get(`${WORKSPACE_CREDENTIAL_PREFIX}${workspaceId}`)
      )
      if (!record) return null
      validateWorkspaceCredential(record.credential)
      return structuredClone(record.credential)
    })
  }

  /** One coherent read for selected boards; legacy authority is projected without migration writes. */
  async readWorkspaceAuthorization(workspaceIds: readonly string[]): Promise<WorkspaceAuthorizationSnapshot[]> {
    if (!Array.isArray(workspaceIds) || !workspaceIds.length || workspaceIds.length > 512 ||
        workspaceIds.some(id => typeof id !== "string" || !id || id.length > MAX_STRING_LENGTH) ||
        new Set(workspaceIds).size !== workspaceIds.length) throw new Error("Invalid workspace authorization selection")
    const selected = [...workspaceIds]
    return this.runTx([STORE_NODE, STORE_AUTHORITY], "readonly", tx => Promise.all(selected.map(async workspaceId => {
      const [record, storedAuthority] = await Promise.all([
        promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(
          tx.objectStore(STORE_NODE).get(`${WORKSPACE_CREDENTIAL_PREFIX}${workspaceId}`)),
        promisifyRequest<WorkspaceAuthorityRecord | undefined>(tx.objectStore(STORE_AUTHORITY).get(workspaceId)),
      ])
      const credential = record?.credential ?? null
      if (credential) {
        validateWorkspaceCredential(credential)
        if (credential.workspaceId !== workspaceId) throw new Error("Stored workspace credential binding is invalid")
      }
      if (storedAuthority) {
        validateWorkspaceAuthority(storedAuthority)
        if (storedAuthority.workspaceId !== workspaceId) throw new Error("Stored workspace authority binding is invalid")
      }
      return structuredClone({ workspaceId, credential,
        authority: storedAuthority ?? (credential ? authorityFromCredential(credential) : null) })
    })))
  }

  async putWorkspaceCredential(credential: WorkspaceMeshCredential): Promise<void> {
    validateWorkspaceCredential(credential)
    await this.runTx([STORE_NODE, STORE_AUTHORITY], "readwrite", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const key = `${WORKSPACE_CREDENTIAL_PREFIX}${credential.workspaceId}`
      const current = await promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(store.get(key))
      if (current) {
        validateWorkspaceCredential(current.credential)
        if (current.credential.ownerPersonId !== credential.ownerPersonId) throw new Error("Workspace mesh owner cannot change")
        credential = mergeCredentialSecurity(current.credential, credential)
      }
      await promisifyRequest(store.put({ key, credential: structuredClone(credential) }))
      await putAuthorityIfNewer(tx.objectStore(STORE_AUTHORITY), authorityFromCredential(credential))
    })
  }

  /**
   * Replaces one owner's revocation generation after the caller verifies every
   * old signature and signs higher-epoch replacements against an admitted doc.
   * CAS and both credential projections commit in one transaction.
   */
  async replaceWorkspaceRevocationGeneration(input: {
    workspaceId: string
    personId: string
    expected: unknown[]
    replacements: unknown[]
  }): Promise<WorkspaceMeshCredential> {
    const { workspaceId, personId, expected, replacements } = input
    if (!workspaceId || !personId || !expected.length || !replacements.length ||
      expected.length > 128 || replacements.length > 32) throw new Error("Invalid revocation boundary repair")
    return this.runTx([STORE_NODE, STORE_AUTHORITY], "readwrite", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const key = `${WORKSPACE_CREDENTIAL_PREFIX}${workspaceId}`
      const entry = await promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(store.get(key))
      if (!entry) throw new Error("Workspace credential disappeared during revocation boundary repair")
      const current = entry.credential
      validateWorkspaceCredential(current)
      const catalog = (current.catalog ?? {}) as Record<string, unknown>
      const records = Array.isArray(catalog.revocations) ? catalog.revocations : []
      const currentTarget = records.filter(value => (value as { payload?: { personId?: unknown } })?.payload?.personId === personId)
      if (canonicalJson(currentTarget) !== canonicalJson(expected))
        throw new Error("Workspace revocations changed during boundary repair")
      const payloadOf = (value: unknown) => (value as { payload?: Record<string, unknown> } | null)?.payload
      const oldEpochs = expected.map(value => payloadOf(value)?.epoch)
      if (expected.some(value => {
        const payload = payloadOf(value)
        return !payload || payload.workspaceId !== workspaceId || payload.personId !== personId ||
          payload.ownerPersonId !== current.ownerPersonId || !Number.isSafeInteger(payload.epoch)
      })) throw new Error("Invalid expected revocation generation")
      if (replacements.some(value => {
        const payload = payloadOf(value)
        return !payload || payload.workspaceId !== workspaceId || payload.personId !== personId ||
          payload.ownerPersonId !== current.ownerPersonId || !Number.isSafeInteger(payload.epoch) ||
          (payload.epoch as number) <= Math.max(...oldEpochs as number[])
      })) throw new Error("Replacement revocation must advance the same generation")
      const history = Array.isArray(catalog.revocationBoundaryHistory) ? catalog.revocationBoundaryHistory : []
      const updatedAt = new Date().toISOString()
      const next: WorkspaceMeshCredential = {
        ...current,
        updatedAt,
        catalog: {
          ...catalog,
          revocations: [...records.filter(value => (value as { payload?: { personId?: unknown } })?.payload?.personId !== personId), ...replacements],
          revocationBoundaryHistory: [...history, { personId, removed: expected, replacements, repairedAt: updatedAt }].slice(-32),
        },
      }
      validateWorkspaceCredential(next)
      await promisifyRequest(store.put({ key, credential: structuredClone(next) }))
      await putAuthorityIfNewer(tx.objectStore(STORE_AUTHORITY), authorityFromCredential(next))
      return structuredClone(next)
    })
  }

  async getPendingOwnershipTransfer(workspaceId: string): Promise<PendingWorkspaceOwnershipTransfer | null> {
    if (!workspaceId) throw new Error("Invalid workspaceId")
    return this.runTx([STORE_NODE], "readonly", async tx => {
      const record = await promisifyRequest<{ key: string; proposal: PendingWorkspaceOwnershipTransfer } | undefined>(
        tx.objectStore(STORE_NODE).get(`${PENDING_OWNERSHIP_TRANSFER_PREFIX}${workspaceId}`))
      if (!record) return null
      validatePendingOwnershipTransfer(record.proposal, workspaceId)
      return structuredClone(record.proposal)
    })
  }

  async putPendingOwnershipTransfer(proposal: PendingWorkspaceOwnershipTransfer): Promise<void> {
    validatePendingOwnershipTransfer(proposal)
    await this.runTx([STORE_NODE], "readwrite", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const key = `${PENDING_OWNERSHIP_TRANSFER_PREFIX}${proposal.workspaceId}`
      const existing = await promisifyRequest<{ key: string; proposal: PendingWorkspaceOwnershipTransfer } | undefined>(store.get(key))
      if (existing) {
        validatePendingOwnershipTransfer(existing.proposal, proposal.workspaceId)
        if (JSON.stringify(existing.proposal) !== JSON.stringify(proposal))
          throw new Error("A different ownership transfer is already pending")
        return
      }
      await promisifyRequest(store.put({
        key, proposal: structuredClone(proposal),
      }))
    })
  }

  async transferWorkspaceCredential(expectedOwnerPersonId: string, credential: WorkspaceMeshCredential,
    scopeAuthoritySnapshot?: WorkspaceAuthorityRecord["scopeAuthoritySnapshot"]): Promise<void> {
    validateWorkspaceCredential(credential)
    await this.runTx([STORE_NODE, STORE_AUTHORITY], "readwrite", async tx => {
      const store = tx.objectStore(STORE_NODE)
      const key = `${WORKSPACE_CREDENTIAL_PREFIX}${credential.workspaceId}`
      const current = await promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(store.get(key))
      if (!current) throw new Error("Missing workspace mesh credential")
      validateWorkspaceCredential(current.credential)
      if (current.credential.ownerPersonId !== expectedOwnerPersonId) throw new Error("Workspace owner changed before transfer")
      if (credential.epoch <= current.credential.epoch) {
        throw new Error("Invalid workspace ownership transfer")
      }
      await promisifyRequest(store.put({ key, credential: structuredClone(credential) }))
      await putAuthorityIfNewer(tx.objectStore(STORE_AUTHORITY), {
        ...authorityFromCredential(credential), scopeAuthoritySnapshot,
      })
      await promisifyRequest(store.delete(`${PENDING_OWNERSHIP_TRANSFER_PREFIX}${credential.workspaceId}`))
    })
  }

  async getWorkspaceAuthority(workspaceId: string): Promise<WorkspaceAuthorityRecord | null> {
    if (!workspaceId) throw new Error("Invalid workspaceId")
    const authority = await this.runTx([STORE_AUTHORITY], "readonly", async tx =>
      promisifyRequest<WorkspaceAuthorityRecord | undefined>(tx.objectStore(STORE_AUTHORITY).get(workspaceId)))
    if (authority) {
      validateWorkspaceAuthority(authority)
      return structuredClone(authority)
    }
    // Lazy v1 migration: copy authority before any transport cleanup can remove it.
    const credential = await this.getWorkspaceCredential(workspaceId)
    if (!credential) return null
    const migrated = authorityFromCredential(credential)
    await this.putWorkspaceAuthority(migrated)
    return migrated
  }

  async putWorkspaceAuthority(authority: WorkspaceAuthorityRecord): Promise<void> {
    // Catalog replays commonly carry an unchanged authority snapshot. Avoid
    // taking the cross-tab IndexedDB write lock when this merge is already
    // durable; the write transaction below repeats the merge against its own
    // current value if this snapshot represents a real change.
    const current = await this.runTx([STORE_AUTHORITY], "readonly", async tx =>
      promisifyRequest<WorkspaceAuthorityRecord | undefined>(tx.objectStore(STORE_AUTHORITY).get(authority.workspaceId)))
    if (current) {
      if (canonicalJson(mergeWorkspaceAuthority(current, authority)) === canonicalJson(current)) return
    } else {
      validateWorkspaceAuthority(authority)
    }

    await this.runTx([STORE_AUTHORITY], "readwrite", async tx => {
      await putAuthorityIfNewer(tx.objectStore(STORE_AUTHORITY), authority)
    })
  }

  async listWorkspaceAuthorities(): Promise<WorkspaceAuthorityRecord[]> {
    const records = await this.runTx([STORE_AUTHORITY], "readonly", async tx =>
      promisifyRequest<WorkspaceAuthorityRecord[]>(tx.objectStore(STORE_AUTHORITY).getAll()))
    for (const record of records) validateWorkspaceAuthority(record)
    return records.map(record => structuredClone(record)).sort((a, b) => a.workspaceId.localeCompare(b.workspaceId))
  }

  async listWorkspaceCredentials(): Promise<WorkspaceMeshCredential[]> {
    return this.runTx([STORE_NODE], "readonly", async tx => {
      // The node store also contains instance keys and pending transfers.
      // ";" is the next UTF-16 code unit after ":", so every workspace suffix is included.
      const range = IDBKeyRange.bound(WORKSPACE_CREDENTIAL_PREFIX, "workspace;", false, true)
      const records = await promisifyRequest<Array<{ key: string; credential?: WorkspaceMeshCredential }>>(
        tx.objectStore(STORE_NODE).getAll(range))
      const result: WorkspaceMeshCredential[] = []
      for (const record of records) {
        if (!record.key.startsWith(WORKSPACE_CREDENTIAL_PREFIX) || !record.credential) continue
        validateWorkspaceCredential(record.credential)
        result.push(structuredClone(record.credential))
      }
      return result.sort((a, b) => a.workspaceId.localeCompare(b.workspaceId))
    })
  }

  /**
   * Retrieves a single workspace peer record by compound key [workspaceId, deviceId].
   */
  async getPeer(workspaceId: string, deviceId: string): Promise<WorkspacePeerRecord | null> {
    if (typeof workspaceId !== "string" || !workspaceId) {
      throw new Error("Invalid workspaceId")
    }
    if (typeof deviceId !== "string" || !deviceId) {
      throw new Error("Invalid deviceId")
    }

    return this.runTx([STORE_PEERS], "readonly", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      const record = await promisifyRequest<WorkspacePeerRecord | undefined>(
        store.get([workspaceId, deviceId])
      )
      return record ?? null
    })
  }

  /**
   * Atomically upserts a peer record, deterministically merging with any existing record.
   */
  async upsertPeer(peer: WorkspacePeerRecord): Promise<WorkspacePeerRecord> {
    validatePeerRecord(peer)

    // Replayed catalog entries are common. Avoid queueing a write transaction
    // when the deterministic merge would leave the durable record unchanged.
    // A changed snapshot still goes through the write transaction below and
    // is merged again there, so concurrent newer routes/revocations win.
    const existing = await this.runTx([STORE_PEERS], "readonly", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      return await promisifyRequest<WorkspacePeerRecord | undefined>(
        store.get([peer.workspaceId, peer.deviceId])
      )
    })
    if (existing && canonicalJson(mergePeerRecords(existing, peer)) === canonicalJson(existing)) {
      return existing
    }

    return this.runTx([STORE_PEERS], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      const current = await promisifyRequest<WorkspacePeerRecord | undefined>(
        store.get([peer.workspaceId, peer.deviceId])
      )

      const merged = current ? mergePeerRecords(current, peer) : {
        ...peer,
        transportSecret: peer.transportSecret instanceof Uint8Array
          ? new Uint8Array(peer.transportSecret)
          : peer.transportSecret,
      }

      if (current && canonicalJson(merged) === canonicalJson(current)) return current

      await promisifyRequest(store.put(merged))
      return merged
    })
  }

  /**
   * Bulk deterministic merge/upsert of multiple peer records in a single transaction.
   */
  async mergePeers(peers: WorkspacePeerRecord[]): Promise<WorkspacePeerRecord[]> {
    for (const peer of peers) {
      validatePeerRecord(peer)
    }

    if (peers.length === 0) return []

    return this.runTx([STORE_PEERS], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      const results: WorkspacePeerRecord[] = []

      for (const peer of peers) {
        const existing = await promisifyRequest<WorkspacePeerRecord | undefined>(
          store.get([peer.workspaceId, peer.deviceId])
        )
        const merged = existing ? mergePeerRecords(existing, peer) : {
          ...peer,
          transportSecret: peer.transportSecret instanceof Uint8Array
            ? new Uint8Array(peer.transportSecret)
            : peer.transportSecret,
        }
        await promisifyRequest(store.put(merged))
        results.push(merged)
      }

      return results
    })
  }

  /**
   * Lists peers for a given workspaceId, or across all workspaces if omitted.
   * Returns records sorted deterministically by workspaceId then deviceId.
   */
  async listPeers(workspaceId?: string): Promise<WorkspacePeerRecord[]> {
    return this.runTx([STORE_PEERS], "readonly", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      let list: WorkspacePeerRecord[]

      if (workspaceId !== undefined) {
        if (typeof workspaceId !== "string" || !workspaceId) {
          throw new Error("Invalid workspaceId")
        }
        const index = store.index(INDEX_PEERS_WORKSPACE)
        list = await promisifyRequest<WorkspacePeerRecord[]>(index.getAll(workspaceId))
      } else {
        list = await promisifyRequest<WorkspacePeerRecord[]>(store.getAll())
      }

      return list.sort((a, b) => {
        if (a.workspaceId !== b.workspaceId) {
          return a.workspaceId.localeCompare(b.workspaceId)
        }
        return a.deviceId.localeCompare(b.deviceId)
      })
    })
  }

  async listDeviceReplicas(workspaceId?: string): Promise<DeviceReplicaRecord[]> {
    return (await this.listPeers(workspaceId)).map(peer => {
      const routes = new Map<string, PeerTransportInstance>()
      for (const route of peer.instances ?? []) routes.set(route.instanceId, structuredClone(route))
      if (peer.instanceId && !routes.has(peer.instanceId)) routes.set(peer.instanceId, {
        instanceId: peer.instanceId,
        endpoint: peer.endpoint,
        lastSeen: peer.lastSeen,
        ...(peer.advertisement === undefined ? {} : { advertisement: structuredClone(peer.advertisement) }),
      })
      return {
        scopeId: peer.workspaceId,
        deviceId: peer.deviceId,
        personId: peer.personId,
        role: peer.role,
        ...(peer.revokedAt === undefined ? {} : { revokedAt: peer.revokedAt }),
        routes: [...routes.values()].sort((left, right) => left.instanceId.localeCompare(right.instanceId)),
      }
    })
  }

  async listPeerInstances(workspaceId?: string): Promise<WorkspacePeerRecord[]> {
    const peers = await this.listPeers(workspaceId)
    return peers.flatMap(peer => {
      const instances = new Map<string, PeerTransportInstance>()
      for (const instance of peer.instances ?? []) instances.set(instance.instanceId, instance)
      if (peer.instanceId) instances.set(peer.instanceId, {
        instanceId: peer.instanceId, endpoint: peer.endpoint, lastSeen: peer.lastSeen, advertisement: peer.advertisement,
      })
      if (!instances.size) return [peer]
      return [...instances.values()].map(instance => ({ ...peer, instanceId: instance.instanceId,
        endpoint: instance.endpoint, lastSeen: instance.lastSeen, advertisement: instance.advertisement }))
    }).sort((a, b) => a.workspaceId.localeCompare(b.workspaceId) || a.deviceId.localeCompare(b.deviceId) ||
      (a.instanceId ?? "").localeCompare(b.instanceId ?? ""))
  }

  /**
   * Removes a peer record by workspaceId and deviceId.
   * Returns true if existed and removed, false if not found.
   */
  async removePeer(workspaceId: string, deviceId: string): Promise<boolean> {
    if (typeof workspaceId !== "string" || !workspaceId) {
      throw new Error("Invalid workspaceId")
    }
    if (typeof deviceId !== "string" || !deviceId) {
      throw new Error("Invalid deviceId")
    }

    return this.runTx([STORE_PEERS], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      const existing = await promisifyRequest<WorkspacePeerRecord | undefined>(
        store.get([workspaceId, deviceId])
      )
      if (!existing) {
        return false
      }
      await promisifyRequest(store.delete([workspaceId, deviceId]))
      return true
    })
  }

  /**
   * Clears peers for a specific workspace, or all peers if omitted.
   */
  async clearPeers(workspaceId?: string): Promise<void> {
    return this.runTx([STORE_PEERS], "readwrite", async (tx) => {
      const store = tx.objectStore(STORE_PEERS)
      if (workspaceId !== undefined) {
        if (typeof workspaceId !== "string" || !workspaceId) {
          throw new Error("Invalid workspaceId")
        }
        const index = store.index(INDEX_PEERS_WORKSPACE)
        const items = await promisifyRequest<WorkspacePeerRecord[]>(index.getAll(workspaceId))
        for (const item of items) {
          await promisifyRequest(store.delete([item.workspaceId, item.deviceId]))
        }
      } else {
        await promisifyRequest(store.clear())
      }
    })
  }

  /** Removes active transport state while preserving durable signed authority and the local document. */
  async removeWorkspaceMeshData(workspaceId: string): Promise<void> {
    if (typeof workspaceId !== "string" || !workspaceId) throw new Error("Invalid workspaceId")
    await this.runTx([STORE_PEERS, STORE_NODE, STORE_AUTHORITY], "readwrite", async tx => {
      const peers = tx.objectStore(STORE_PEERS)
      const items = await promisifyRequest<WorkspacePeerRecord[]>(peers.index(INDEX_PEERS_WORKSPACE).getAll(workspaceId))
      for (const item of items) await promisifyRequest(peers.delete([item.workspaceId, item.deviceId]))
      const node = tx.objectStore(STORE_NODE)
      const key = `${WORKSPACE_CREDENTIAL_PREFIX}${workspaceId}`
      const active = await promisifyRequest<{ key: string; credential: WorkspaceMeshCredential } | undefined>(node.get(key))
      if (active) {
        validateWorkspaceCredential(active.credential)
        const authorityStore = tx.objectStore(STORE_AUTHORITY)
        const authority = authorityFromCredential(active.credential)
        await putAuthorityIfNewer(authorityStore, authority)
      }
      await promisifyRequest(node.delete(key))
      await promisifyRequest(node.delete(`${PENDING_OWNERSHIP_TRANSFER_PREFIX}${workspaceId}`))
    })
  }

  /**
   * Clears all stores (peers and node secret). Useful for test isolation.
   */
  async clearAll(): Promise<void> {
    return this.runTx([STORE_PEERS, STORE_NODE, STORE_AUTHORITY], "readwrite", async (tx) => {
      const peerStore = tx.objectStore(STORE_PEERS)
      const nodeStore = tx.objectStore(STORE_NODE)
      const authorityStore = tx.objectStore(STORE_AUTHORITY)
      await promisifyRequest(peerStore.clear())
      await promisifyRequest(nodeStore.clear())
      await promisifyRequest(authorityStore.clear())
    })
  }

  /**
   * Alias for clearAll().
   */
  async clear(): Promise<void> {
    return this.clearAll()
  }

  /**
   * Closes any open IndexedDB database connection.
   */
  close(): void {
    if (this.dbInstance) {
      try {
        this.dbInstance.close()
      } catch {}
      this.dbInstance = null
    }
  }
}

export const peerStore = new PeerStore()
