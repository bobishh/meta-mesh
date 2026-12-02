import { describe, expect, it, vi } from "vitest"
import { certificateHash, createDeviceRevocation, createRecoverableIdentity, identityDeviceCertificateChain,
  openIdentityRecoveryEnvelope, publicKeyId, signEnvelope, toBase64Url, verifyIdentityDeviceAuthority } from "./index"
import { createDeviceAuthorizationRequest, issueDeviceAuthorization } from "./deviceAuthorization"
import { emptyIdentityProfileState } from "./identityProfile"

describe("active Identity device certificate chain", () => {
  it("Given twelve devices share an issuer and one revocation, when verifying authority, then hash and verify each certificate once", async () => {
    const owner = (await createRecoverableIdentity("better", "Owner")).profile
    const issuerCertificateHash = await certificateHash(owner.certificate)
    const children = await Promise.all(Array.from({ length: 12 }, async () => {
      const { publicKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])
      const devicePublicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey)))
      return signEnvelope(owner.privateKeys.devicePrivateKey, {
        ...owner.certificate.payload, deviceId: await publicKeyId(devicePublicKey),
        devicePublicKey, issuerCertificateHash, canEnrollDevices: false,
      }, owner.device.deviceId)
    }))
    const certificates = [...children, owner.certificate]
    const revokedDeviceId = children[0]!.payload.deviceId
    const record = await signEnvelope(owner.privateKeys.devicePrivateKey, {
      kind: "mesh-identity-device-revocation" as const, version: 1 as const,
      personId: owner.identity.personId, deviceId: revokedDeviceId, revision: 1, profileOperationHashes: {},
    }, owner.device.deviceId)
    const digest = vi.spyOn(crypto.subtle, "digest")
    const verify = vi.spyOn(crypto.subtle, "verify")
    try {
      const authority = await verifyIdentityDeviceAuthority(owner.identity, { certificates, revocations: [record] })
      expect(authority.blockedDeviceIds).toEqual([revokedDeviceId])
      expect(digest.mock.calls.length).toBeLessThanOrEqual(2 * certificates.length + 1)
      expect(verify.mock.calls.length).toBeLessThanOrEqual(certificates.length + 1)
    } finally { digest.mockRestore(); verify.mockRestore() }
  })

  it("Given a catalog with an unrelated app certificate, when preparing a Rusty request, then return only the active signer chain", async () => {
    const owner = (await createRecoverableIdentity("better", "Owner")).profile
    const app = (await createRecoverableIdentity("better", "App")).profile
    const request = await createDeviceAuthorizationRequest(app, {
      applicationOrigin: "https://boards.example", challenge: "a".repeat(64),
      expiresAt: Date.now() + 90_000, personId: owner.identity.personId,
    })
    const appCertificate = await issueDeviceAuthorization(owner, request, { applicationOrigin: "https://boards.example",
      challenge: "a".repeat(64) })
    const evidence = { certificates: [owner.certificate, appCertificate], revocations: [] }

    await expect(identityDeviceCertificateChain(owner.identity, evidence, owner.device.deviceId))
      .resolves.toEqual([owner.certificate])
    await expect(identityDeviceCertificateChain(owner.identity, evidence, app.device.deviceId))
      .resolves.toEqual([appCertificate, owner.certificate])
  })

  it("Given a revoked app key, when deriving its Rusty signer chain, then reject the key", async () => {
    const recovered = await createRecoverableIdentity("better", "Owner")
    const owner = recovered.profile
    const remainingManager = await openIdentityRecoveryEnvelope(recovered.recoveryEnvelope, recovered.recoveryKey, "Owner")
    const app = (await createRecoverableIdentity("better", "App")).profile
    const request = await createDeviceAuthorizationRequest(app, {
      applicationOrigin: "https://boards.example", challenge: "b".repeat(64),
      expiresAt: Date.now() + 90_000, personId: owner.identity.personId,
    })
    const appCertificate = await issueDeviceAuthorization(owner, request, { applicationOrigin: "https://boards.example",
      challenge: "b".repeat(64) })
    const certificates = [owner.certificate, remainingManager.certificate, appCertificate]
    const authority = await verifyIdentityDeviceAuthority(owner.identity, { certificates, revocations: [] })
    const revocation = await createDeviceRevocation(remainingManager, authority, app.device.deviceId,
      emptyIdentityProfileState(owner.identity.personId))
    await expect(identityDeviceCertificateChain(owner.identity, { certificates, revocations: [revocation] }, app.device.deviceId))
      .rejects.toThrow(/revoked/i)
  })
})
