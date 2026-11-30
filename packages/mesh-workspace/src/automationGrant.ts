import { canonicalizeJson, verifyEnvelope, type LocalProfile, type SignedEnvelope } from "@meta-uber/mesh-identity"
import type { WorkspaceGrant } from "./index"
import { signWorkspaceRecord, type WorkspaceRecordSigner } from "./signing"

export type AutomationGrantScope = NonNullable<WorkspaceGrant["payload"]["automation"]>
type AutomationBoardScope = Omit<AutomationGrantScope, "expiresAt">
export type StandingAutomationGrantScope = AutomationBoardScope & {
  service: {
    version: 1
    definitionId: string
    issuerKeyId: string
  }
}
export type AutomationMembershipScope = AutomationBoardScope & {
  membership: { version: 1; definitionId: string }
}
type ScopedAutomationGrant<Scope> = SignedEnvelope<
  Omit<WorkspaceGrant["payload"], "role" | "automation" | "accessEpoch"> & { role: "automation"; automation: Scope; accessEpoch: number }
>
export type StandingAutomationWorkspaceGrant = ScopedAutomationGrant<StandingAutomationGrantScope>
export type AutomationMembershipGrant = ScopedAutomationGrant<AutomationMembershipScope>

export type AutomationWorkspaceGrantIntent<Scope = AutomationGrantScope> = {
  workspaceId: string
  personId: string
  scope: Scope
  accessEpoch?: number
  /** Retain this ID with the approval intent to retry the same grant. */
  grantId?: string
}

const boardScopeFields = ["version", "boardId", "columns", "fieldIds"]
const definitionId = /^[A-Za-z0-9_-]{1,128}$/u

/** Validate the protocol shape; the application chooses the actual board, fields and lifetime. */
export function parseAutomationGrantScope(value: unknown, now = Date.now()): AutomationGrantScope {
  const scope = structuredClone(value) as AutomationGrantScope
  if (!exactKeys(scope, [...boardScopeFields, "expiresAt"]) || !validBoardScope(scope) ||
      !Number.isSafeInteger(scope.expiresAt) || scope.expiresAt <= now) {
    throw new TypeError("Invalid automation grant scope")
  }
  return scope
}

/** Parse standing approval evidence. A current credential is required to exercise the scope. */
export function parseStandingAutomationGrantScope(value: unknown): StandingAutomationGrantScope {
  const scope = structuredClone(value) as StandingAutomationGrantScope
  if (!exactKeys(scope, [...boardScopeFields, "service"]) || !validBoardScope(scope) ||
      !exactKeys(scope.service, ["version", "definitionId", "issuerKeyId"]) || scope.service.version !== 1 ||
      typeof scope.service.definitionId !== "string" || !definitionId.test(scope.service.definitionId) ||
      typeof scope.service.issuerKeyId !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(scope.service.issuerKeyId)) {
    throw new TypeError("Invalid standing automation grant scope")
  }
  return scope
}

export function parseAutomationMembershipScope(value: unknown): AutomationMembershipScope {
  const scope = structuredClone(value) as AutomationMembershipScope
  if (!exactKeys(scope, [...boardScopeFields, "membership"]) || !validBoardScope(scope) ||
      !exactKeys(scope.membership, ["version", "definitionId"]) || scope.membership.version !== 1 ||
      typeof scope.membership.definitionId !== "string" || !definitionId.test(scope.membership.definitionId)) {
    throw new TypeError("Invalid automation membership scope")
  }
  return scope
}

function validBoardScope(scope: AutomationBoardScope): boolean {
  return [1, 2].includes(scope.version) && typeof scope.boardId === "string" && Boolean(scope.boardId.trim()) &&
    validColumns(scope.columns) && uniqueIds(scope.fieldIds, 128)
}

/** Issue one exact scoped grant, with optional application-owned live signing authorization. */
export async function createAutomationWorkspaceGrant(profile: LocalProfile, intent: AutomationWorkspaceGrantIntent,
  signer?: WorkspaceRecordSigner): Promise<WorkspaceGrant> {
  return signScopedAutomationGrant(profile, { ...intent, scope: parseAutomationGrantScope(intent.scope) }, signer)
}

/** Sign standing service approval. Protected use requires a separate, current issuer credential. */
export async function createStandingAutomationWorkspaceGrant(profile: LocalProfile,
  intent: AutomationWorkspaceGrantIntent<StandingAutomationGrantScope>,
  signer?: WorkspaceRecordSigner): Promise<StandingAutomationWorkspaceGrant> {
  return signScopedAutomationGrant(profile, { ...intent, scope: parseStandingAutomationGrantScope(intent.scope) }, signer)
}

export async function createAutomationMembershipGrant(profile: LocalProfile,
  intent: AutomationWorkspaceGrantIntent<AutomationMembershipScope>,
  signer?: WorkspaceRecordSigner): Promise<AutomationMembershipGrant> {
  return signScopedAutomationGrant(profile, { ...intent, scope: parseAutomationMembershipScope(intent.scope) }, signer)
}

async function signScopedAutomationGrant<Scope extends AutomationGrantScope | StandingAutomationGrantScope | AutomationMembershipScope>(
  profile: LocalProfile, intent: AutomationWorkspaceGrantIntent<Scope>,
  signer?: WorkspaceRecordSigner): Promise<ScopedAutomationGrant<Scope>> {
  const owner = { ...profile, identity: structuredClone(profile.identity), device: structuredClone(profile.device),
    certificate: structuredClone(profile.certificate), privateKeys: { ...profile.privateKeys } }
  const captured = structuredClone(intent)
  const accessEpoch = captured.accessEpoch ?? 1
  const grantId = captured.grantId ?? crypto.randomUUID()
  if (typeof captured.workspaceId !== "string" || !captured.workspaceId.trim() ||
      typeof captured.personId !== "string" || !captured.personId.trim() || !Number.isSafeInteger(accessEpoch) || accessEpoch < 1 ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(grantId)) {
    throw new TypeError("Invalid automation workspace grant intent")
  }
  const payload: ScopedAutomationGrant<Scope>["payload"] = { kind: "workspace-grant", version: 1, grantId,
    workspaceId: captured.workspaceId, personId: captured.personId, role: "automation", accessEpoch, automation: captured.scope }
  const authorization = await signWorkspaceRecord(owner, payload, signer)
  if (authorization.signerKeyId !== owner.device.deviceId ||
      canonicalizeJson(authorization.payload) !== canonicalizeJson(payload) ||
      !await verifyEnvelope(authorization, owner.device.publicKey)) {
    throw new Error("Invalid automation grant authorization")
  }
  return authorization
}

function exactKeys(value: unknown, fields: string[]): boolean {
  return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field)))
}

function uniqueIds(value: unknown, limit: number): value is string[] {
  return Array.isArray(value) && value.length <= limit && value.every(id => typeof id === "string" && Boolean(id)) &&
    new Set(value).size === value.length
}

function validColumns(value: AutomationGrantScope["columns"]): boolean {
  if (!exactKeys(value, ["lead", "interview", "rejected", ...(value?.applied === undefined ? [] : ["applied"])])) return false
  return uniqueIds([value.lead, value.interview, value.rejected, ...(value.applied === undefined ? [] : [value.applied])], 4)
}
