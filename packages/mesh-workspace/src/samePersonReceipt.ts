import { authorizeIdentityDataDevice, identityDeviceCertificateChain, verifyDeviceCertificateChain, verifyEnvelope, verifyIdentityAuthorityView,
  type DeviceCertificate, type IdentityAuthorityView, type PublicIdentity, type SignedEnvelope } from "@meta-uber/mesh-identity"
import type { WorkspaceGrant } from "./index"

export type SamePersonWorkspaceAttestation = {
  kind: "same-person-workspace-attestation"; version: 1; intentId: string; personId: string; workspaceId: string
  recipientDeviceId: string; recipientPublicKey: string; donorDeviceId: string; authorityViewDigest: string
  role: "owner" | "editor" | "visitor"; ownerPersonId: string; ownerPublicKey: string; accessEpoch: number
}
export type SamePersonReceiptPlan = Readonly<{ readonly kind: "same-person-receipt-plan" }>
export type SamePersonReceiptProof = { approval: SignedEnvelope<SamePersonWorkspaceAttestation>; identity: PublicIdentity;
  certificates: DeviceCertificate[]; grant: WorkspaceGrant | null }
const plans = new WeakMap<object, SamePersonReceiptProof>()

/** Identity validates both devices and its revocation history before workspace admission. */
export async function planSamePersonReceipt(approval: SignedEnvelope<SamePersonWorkspaceAttestation>,
  authority: IdentityAuthorityView, grant: WorkspaceGrant | undefined, assertCurrent: () => void): Promise<SamePersonReceiptPlan> {
  assertCurrent()
  const signed = structuredClone(approval), view = await verifyIdentityAuthorityView(authority), payload = signed.payload
  const fields = ["kind", "version", "intentId", "personId", "workspaceId", "recipientDeviceId", "recipientPublicKey",
    "donorDeviceId", "authorityViewDigest", "role", "ownerPersonId", "ownerPublicKey", "accessEpoch"]
  if (!payload || Object.keys(payload).length !== fields.length || fields.some(key => !Object.hasOwn(payload, key)) ||
      payload.kind !== "same-person-workspace-attestation" || payload.version !== 1 || !payload.intentId || !payload.workspaceId ||
      payload.personId !== view.personId || payload.authorityViewDigest !== view.viewDigest ||
      signed.signerKeyId !== payload.donorDeviceId || payload.donorDeviceId === payload.recipientDeviceId ||
      !["owner", "editor", "visitor"].includes(payload.role) || !Number.isSafeInteger(payload.accessEpoch) || payload.accessEpoch < 1) {
    throw new Error("Invalid same-person workspace attestation")
  }
  const donor = await authorizeIdentityDataDevice(view, payload.donorDeviceId)
  const recipient = await authorizeIdentityDataDevice(view, payload.recipientDeviceId)
  if (recipient !== payload.recipientPublicKey || !await verifyEnvelope(signed, donor)) throw new Error("Invalid same-person device proof")
  const identity = { personId: view.personId, publicKey: view.identityPublicKey, displayName: "" }
  const donorChain = await identityDeviceCertificateChain(identity, view, payload.donorDeviceId)
  const recipientChain = await identityDeviceCertificateChain(identity, view, payload.recipientDeviceId)
  const certificates = [...new Map([...donorChain, ...recipientChain].map(certificate => [certificate.signature, certificate])).values()]
  if (certificates.length > 32) throw new Error("Same-person device proof is too large")
  assertCurrent()
  const plan: SamePersonReceiptPlan = Object.freeze({ kind: "same-person-receipt-plan" })
  plans.set(plan, { approval: signed, identity, certificates, grant: grant ? structuredClone(grant) : null })
  return plan
}

export function readSamePersonReceiptPlan(plan: SamePersonReceiptPlan) {
  const verified = plans.get(plan)
  if (!verified) throw new Error("Same-person receipt plan is not verified")
  return structuredClone(verified)
}

/** Historical proof identifies a delivered workspace; it does not grant current access. */
export async function verifyStoredSamePersonReceipt(value: unknown, authority: IdentityAuthorityView, assertCurrent: () => void) {
  assertCurrent()
  const signed = structuredClone(value) as SignedEnvelope<SamePersonWorkspaceAttestation>
  const view = await verifyIdentityAuthorityView(authority), payload = signed?.payload
  if (!payload || payload.kind !== "same-person-workspace-attestation" || payload.version !== 1 ||
      payload.personId !== view.personId || !payload.workspaceId || !payload.intentId ||
      signed.signerKeyId !== payload.donorDeviceId || payload.donorDeviceId === payload.recipientDeviceId) {
    throw new Error("Invalid stored same-person workspace receipt")
  }
  const identity = { personId: view.personId, publicKey: view.identityPublicKey, displayName: "" }
  const donor = await verifyDeviceCertificateChain(identity, payload.donorDeviceId, view.certificates)
  const recipient = await verifyDeviceCertificateChain(identity, payload.recipientDeviceId, view.certificates)
  if (recipient !== payload.recipientPublicKey || !await verifyEnvelope(signed, donor)) throw new Error("Invalid stored same-person device proof")
  assertCurrent()
  return signed
}

/** Verify historical public evidence; current workspace admission is checked by WorkspaceEngine. */
export async function verifyPortableSamePersonProof(value: unknown): Promise<SamePersonReceiptProof> {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join() !== "approval,certificates,grant,identity") {
    throw new Error("Invalid same-person workspace proof")
  }
  const proof = structuredClone(value) as SamePersonReceiptProof, payload = proof.approval?.payload
  if (!proof.identity || !Array.isArray(proof.certificates) || !payload || payload.kind !== "same-person-workspace-attestation" ||
      payload.version !== 1 || payload.personId !== proof.identity.personId || payload.donorDeviceId === payload.recipientDeviceId ||
      proof.approval.signerKeyId !== payload.donorDeviceId || !payload.workspaceId || !payload.intentId) {
    throw new Error("Invalid same-person workspace proof")
  }
  const donor = await verifyDeviceCertificateChain(proof.identity, payload.donorDeviceId, proof.certificates)
  const recipient = await verifyDeviceCertificateChain(proof.identity, payload.recipientDeviceId, proof.certificates)
  if (recipient !== payload.recipientPublicKey || !await verifyEnvelope(proof.approval, donor)) throw new Error("Invalid same-person device proof")
  return proof
}
