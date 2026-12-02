import { canonicalizeJson, verifyEnvelope, type LocalProfile, type SignedEnvelope } from "@meta-uber/mesh-identity"
import type { WorkspaceGrant } from "./index"
import { signWorkspaceRecord, type WorkspaceRecordSigner } from "./signing"

export type ScopedAutomationGrant<Scope> = SignedEnvelope<
  Omit<WorkspaceGrant["payload"], "role" | "automation" | "accessEpoch"> & { role: "automation"; automation: Scope; accessEpoch: number }
>

export type AutomationWorkspaceGrantIntent<Scope> = {
  workspaceId: string
  personId: string
  scope: Scope
  accessEpoch?: number
  /** Retain this ID with the approval intent to retry the same grant. */
  grantId?: string
}

/** The application validates its scope. The SDK binds that exact JSON to the grant and verifies the signature. */
export async function signScopedAutomationGrant<Scope extends object>(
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
