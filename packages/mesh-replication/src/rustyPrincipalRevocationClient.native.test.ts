import { spawn, type ChildProcess } from "node:child_process"
import { createServer } from "node:net"
import { mkdtemp, rm, unlink } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { setTimeout as delay } from "node:timers/promises"
import { expect, it } from "vitest"
import {
  certificateHash,
  createIdentityAuthorityView,
  createIdentityEnrollmentDevice,
  createRecoverableIdentity,
  emptyIdentityProfileState,
  publicKeyId,
  signEnvelope,
} from "@meta-uber/mesh-identity"
import { discoverRustyService } from "./rustyDiscovery"
import { publishRustyIdentityAuthorityView } from "./rustyIdentityAuthority"
import { createRustyScopeEnrollmentClient, type RustyScopeEnrollmentJournal } from "./rustyScopeEnrollment"
import { publishRustyScopeAuthoritySnapshot, type ScopeAuthorityValidation } from "./rustyScopeAuthorityClient"
import { createRustyIdentityRequestProof } from "./rustyIdentityRequestProof"
import { createRustyAutomationCredentials } from "./rustyAutomationCredentials"
import { meshRustRuntime } from "./runtime"
import { registerRustyResourcePrincipalGrant, type RustyResourcePrincipalGrant,
  type RustyWorkspaceMembershipGrant, type RegisterRustyResourcePrincipalGrantOptions } from "./rustyResourcePrincipalGrantClient"
import { revokeRustyResourcePrincipal } from "./rustyPrincipalRevocationClient"
import { classifyRustyPersonIdentityScope } from "./rustyScopePurposeClient"

const rustyBinary = process.env.TINCANBAN_RUSTY_BINARY

it.skipIf(!rustyBinary).each(["original", "current"])("Given a current Identity device absent from immutable scope genesis and a %s membership signer, When it registers or revokes a resource principal, Then Rusty authorizes it through the current Identity view", async membershipSigner => {
  const owner = (await createRecoverableIdentity("better", "Legacy scope owner")).profile
  const subject = (await createRecoverableIdentity("better", "Resource principal subject")).profile
  const oldDevice = await createIdentityEnrollmentDevice("Original workspace controller")
  const currentDevice = await createIdentityEnrollmentDevice("Current Identity device")
  const oldCertificate = await signEnvelope(owner.privateKeys.devicePrivateKey, {
    kind: "device-certificate" as const, version: 1 as const, personId: owner.identity.personId,
    deviceId: oldDevice.device.deviceId, devicePublicKey: oldDevice.device.publicKey,
    issuerCertificateHash: await certificateHash(owner.certificate), canEnrollDevices: false,
  }, owner.device.deviceId, "MATCH/1")
  const currentCertificate = await signEnvelope(owner.privateKeys.devicePrivateKey, {
    kind: "device-certificate" as const, version: 1 as const, personId: owner.identity.personId,
    deviceId: currentDevice.device.deviceId, devicePublicKey: currentDevice.device.publicKey,
    issuerCertificateHash: await certificateHash(owner.certificate), canEnrollDevices: false,
  }, owner.device.deviceId, "MATCH/1")
  const authorityView = await createIdentityAuthorityView(owner.identity,
    { certificates: [owner.certificate, oldCertificate, currentCertificate], revocations: [] },
    emptyIdentityProfileState(owner.identity.personId))
  const stateDirectory = await mkdtemp(resolve(tmpdir(), "mesh-resource-principal-current-device-"))
  const port = await unusedLoopbackPort()
  const origin = `http://127.0.0.1:${port}`
  const storageScopeId = `scope-${crypto.randomUUID()}`
  const workspaceId = `workspace-${crypto.randomUUID()}`
  const readToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
  const writeToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
  let child: ChildProcess | undefined
  let registrationResponse: { status: number; body: string } | undefined
  let revocationResponse: { status: number; body: string } | undefined
  try {
    child = await startRusty(owner, stateDirectory, port)
    const service = await discoverRustyService(origin)
    const signOwner = <T extends { kind: string }>(payload: T) => signEnvelope(
      owner.privateKeys.devicePrivateKey, payload, owner.device.deviceId, "MATCH/1")
    const signCurrentDevice = <T extends { kind: string }>(payload: T) => signEnvelope(
      currentDevice.privateKey, payload, currentDevice.device.deviceId, "MATCH/1")
    await publishRustyIdentityAuthorityView({ origin, servicePublicKey: service.servicePublicKey,
      identity: owner.identity, deviceId: owner.device.deviceId, devicePublicKey: owner.device.publicKey,
      view: authorityView, signAuthorization: signOwner })

    const enrollment = createRustyScopeEnrollmentClient({
      scopePurpose: "workspace",
      access: { origin, scopeId: storageScopeId, servicePublicKey: service.servicePublicKey, readToken, writeToken },
      identity: owner.identity, deviceId: owner.device.deviceId, devicePublicKey: owner.device.publicKey,
      certificates: [owner.certificate], ensureCurrent: () => {}, getManagementCapability: async () => undefined,
      ensureManagementCurrent: () => {}, signAuthorization: signOwner, journal: createMemoryEnrollmentJournal(),
    })
    await enrollment.enroll({ minimumWriterVersion: 2, allowLegacyUnmanagedScope: true })
    const scopeAuthority = {
      genesis: await signEnvelope(oldDevice.privateKey, {
        kind: "scope-genesis", version: 1, scopeId: workspaceId,
        creator: { personId: owner.identity.personId, publicKey: owner.identity.publicKey,
          certificates: [owner.certificate, oldCertificate] }, controlEpoch: 1,
      }, oldDevice.device.deviceId, "MATCH/1"),
    }
    const validateSnapshot = (snapshot: unknown): ScopeAuthorityValidation => {
      const validated = meshRustRuntime().state.validateScopeAuthority(snapshot, Date.now()) as {
        scopeId: string; controller: { personId: string; publicKey: string }; controlEpoch: number
      }
      return { workspaceId: validated.scopeId, controllerPersonId: validated.controller.personId,
        controllerPublicKey: validated.controller.publicKey, controlEpoch: validated.controlEpoch, snapshot }
    }
    await publishRustyScopeAuthoritySnapshot({ origin, servicePublicKey: service.servicePublicKey,
      scopeId: storageScopeId, workspaceId, identity: owner.identity, authorityView,
      deviceId: currentDevice.device.deviceId, devicePublicKey: currentDevice.device.publicKey,
      scopeAuthority, validateSnapshot, mergeSnapshots: (_stored, incoming) => incoming,
      signAuthorization: signCurrentDevice })

    const grantId = "legacy-controller-editor-grant"
    const memberIssuer = membershipSigner === "current" ? currentDevice : oldDevice
    const membership = await signEnvelope(memberIssuer.privateKey, {
      kind: "workspace-grant" as const, version: 1 as const, grantId, workspaceId, personId: subject.identity.personId,
      role: "editor" as const, accessEpoch: 1,
    }, memberIssuer.device.deviceId, "MATCH/1")
    const fetcher = async (input: RequestInfo | URL, init?: RequestInit) => {
      const response = await fetch(input, init)
      const path = new URL(String(input)).pathname
      if (init?.method === "PUT" && path.includes("/principals/") && path.endsWith("/revocation")) {
        revocationResponse = { status: response.status, body: await response.clone().text() }
      } else if (init?.method === "PUT" && path.includes("/principals/")) {
        registrationResponse = { status: response.status, body: await response.clone().text() }
      }
      return response
    }
    const registrationOptions: RegisterRustyResourcePrincipalGrantOptions = {
      origin, servicePublicKey: service.servicePublicKey, storageScopeId, workspaceId,
      expectedScopeAuthoritySnapshot: scopeAuthority, identity: owner.identity, authorityView,
      deviceId: currentDevice.device.deviceId, devicePublicKey: currentDevice.device.publicKey,
      subjectIdentity: subject.identity, workspaceGrant: membership, readToken, writeToken, fetcher,
      ensureCurrent: () => {}, validateSnapshot,
      signAuthorization: payload => signCurrentDevice(payload as RustyResourcePrincipalGrant["payload"]),
    }
    const prior = await registerRustyResourcePrincipalGrant({ ...registrationOptions,
      deviceId: oldDevice.device.deviceId, devicePublicKey: oldDevice.device.publicKey,
      signAuthorization: payload => signEnvelope(oldDevice.privateKey, payload, oldDevice.device.deviceId, "MATCH/1"),
    })
    expect(registrationResponse?.status).toBe(204)
    expect(prior.principalGrant.signerKeyId).toBe(oldDevice.device.deviceId)
    const registration = await registerRustyResourcePrincipalGrant(registrationOptions)
    expect(registration.principalGrant.payload.grantId).toBe(grantId)
    expect(registrationResponse?.status).toBe(204)

    const revocation = await revokeRustyResourcePrincipal({ origin, servicePublicKey: service.servicePublicKey,
      storageScopeId, workspaceId, grantId, subjectPersonId: subject.identity.personId, policyEpoch: 1,
      identity: owner.identity, authorityView, deviceId: currentDevice.device.deviceId,
      devicePublicKey: currentDevice.device.publicKey, fetcher, validateSnapshot,
      signAuthorization: signCurrentDevice,
    })
    expect(revocation.payload.grantId).toBe(grantId)
    expect(revocationResponse?.status).toBe(200)

    const second = await signCurrentDevice({ ...membership.payload, grantId: "second-editor-grant", accessEpoch: 2 })
    await registerRustyResourcePrincipalGrant({ ...registrationOptions, workspaceGrant: second })
    const replacement = await signCurrentDevice({ ...membership.payload,
      grantId: "renewed-visitor-grant", role: "visitor" as const, accessEpoch: 3 })
    let loseReply = true
    const replace = () => registerRustyResourcePrincipalGrant({ ...registrationOptions,
      workspaceGrant: replacement, writeToken: undefined, signRevocation: signCurrentDevice,
      fetcher: async (input, init) => {
        const response = await fetcher(input, init)
        const isLostStep = membershipSigner === "original"
          ? String(input).endsWith("/second-editor-grant/revocation") && response.ok
          : String(input).endsWith("/renewed-visitor-grant") && response.status === 204
        if (loseReply && isLostStep) {
          loseReply = false
          await response.body?.cancel()
          throw new Error("Committed membership transition reply lost")
        }
        return response
      },
    })
    await expect(replace()).rejects.toThrow("Committed membership transition reply lost")
    expect(loseReply).toBe(false)
    await stopRusty(child)
    child = await startRusty(owner, stateDirectory, port)
    const renewed = await replace()
    expect(renewed.principalGrant.payload).toMatchObject({ grantId: "renewed-visitor-grant", policyEpoch: 3, actions: ["read"] })
    await expect(registerRustyResourcePrincipalGrant({ ...registrationOptions, workspaceGrant: second }))
      .rejects.toThrow(/revoked/)
  } catch (cause) {
    throw new Error(`${String(cause)}; registration: ${registrationResponse?.body ?? "none"}; revocation: ${revocationResponse?.body ?? "none"}`, { cause })
  } finally {
    if (child) await stopRusty(child)
    await rm(stateDirectory, { recursive: true, force: true })
  }
})

it.skipIf(!rustyBinary)("Given an approved service, When its SDK acquires a Rusty credential, Then Rusty accepts its signed data request until withdrawal", async () => {
  const owner = (await createRecoverableIdentity("better", "Automation scope owner")).profile
  const worker = (await createRecoverableIdentity("better", "Automation worker")).profile
  const stateDirectory = await mkdtemp(resolve(tmpdir(), "mesh-automation-credential-"))
  const port = await unusedLoopbackPort()
  const origin = `http://127.0.0.1:${port}`
  const scopeId = `scope-${crypto.randomUUID()}`
  const workspaceId = `workspace-${crypto.randomUUID()}`
  let child = await startRusty(owner, stateDirectory, port, "additive")
  try {
    const { servicePublicKey } = await discoverRustyService(origin)
    const issuerKeyId = await publicKeyId(servicePublicKey)
    const signOwner = <T extends { kind: string }>(payload: T) =>
      signEnvelope(owner.privateKeys.devicePrivateKey, payload, owner.device.deviceId)
    const signWorker = <T extends { kind: string }>(payload: T) =>
      signEnvelope(worker.privateKeys.devicePrivateKey, payload, worker.device.deviceId)
    const view = (profile: typeof owner) => createIdentityAuthorityView(profile.identity,
      { certificates: [profile.certificate], revocations: [] }, emptyIdentityProfileState(profile.identity.personId))
    const ownerView = await view(owner)
    const workerView = await view(worker)
    const ownerAccess = { origin, servicePublicKey, identity: owner.identity,
      deviceId: owner.device.deviceId, devicePublicKey: owner.device.publicKey, signAuthorization: signOwner }
    const workerAccess = { origin, servicePublicKey, identity: worker.identity,
      deviceId: worker.device.deviceId, devicePublicKey: worker.device.publicKey, signAuthorization: signWorker }
    await publishRustyIdentityAuthorityView({ ...ownerAccess, view: ownerView })
    await publishRustyIdentityAuthorityView({ ...workerAccess, view: workerView })
    const readToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
    const writeToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
    await createRustyScopeEnrollmentClient({ ...ownerAccess, scopePurpose: "workspace",
      access: { origin, scopeId, servicePublicKey, readToken, writeToken }, certificates: [owner.certificate],
      ensureCurrent: () => {}, ensureManagementCurrent: () => {}, getManagementCapability: async () => undefined,
      journal: createMemoryEnrollmentJournal(),
    }).enroll({ minimumWriterVersion: 2, allowLegacyUnmanagedScope: true })
    const scopeAuthority = { genesis: await signOwner({
      kind: "scope-genesis", version: 1, scopeId: workspaceId, controlEpoch: 1, creator: {
        personId: owner.identity.personId, publicKey: owner.identity.publicKey, certificates: [owner.certificate],
      },
    }) }
    const validateSnapshot = (snapshot: unknown): ScopeAuthorityValidation => {
      const result = meshRustRuntime().state.validateScopeAuthority(snapshot, Date.now()) as {
        scopeId: string; controller: { personId: string; publicKey: string }; controlEpoch: number
      }
      return { workspaceId: result.scopeId, controllerPersonId: result.controller.personId,
        controllerPublicKey: result.controller.publicKey, controlEpoch: result.controlEpoch, snapshot }
    }
    await publishRustyScopeAuthoritySnapshot({ ...ownerAccess, authorityView: ownerView, scopeId, workspaceId,
      scopeAuthority, validateSnapshot, mergeSnapshots: (_stored, incoming) => incoming })
    const inventory = `${origin}/v2/scopes/${scopeId}/objects`
    const bearerOnly = () => fetch(inventory, { headers: { authorization: `Bearer ${readToken}` } })
    expect((await bearerOnly()).status).toBe(200)
    const grantId = "standing-grant"
    const workspaceGrant = await signOwner({ kind: "workspace-grant" as const, version: 1 as const,
      grantId, workspaceId, personId: worker.identity.personId, role: "automation" as const, accessEpoch: 1,
      automation: { version: 2, boardId: "board", fieldIds: ["source"],
        columns: { lead: "lead", interview: "interview", rejected: "rejected" },
        service: { version: 1, definitionId: "job-search", issuerKeyId } },
    })
    await registerRustyResourcePrincipalGrant({ ...ownerAccess, authorityView: ownerView, storageScopeId: scopeId,
      workspaceId, expectedScopeAuthoritySnapshot: scopeAuthority, subjectIdentity: worker.identity, workspaceGrant,
      validateSnapshot })
    expect((await bearerOnly()).status).toBe(428)
    const ownerRequest = async () => createRustyIdentityRequestProof({ ...ownerAccess, view: ownerView, scopeId,
      grantId: null, policyEpoch: 1, method: "GET", action: "read", token: readToken,
      url: inventory, bodyBytes: new Uint8Array() })
    const proof = await ownerRequest()
    expect((await fetch(proof.url, { headers: proof.headers })).status).toBe(200)
    const credentials = createRustyAutomationCredentials({ ...workerAccess, view: workerView, scopeId,
      workspaceId, grantId, policyEpoch: 1, approvalSignature: workspaceGrant.signature })
    const credential = await credentials.get()
    const operation = { kind: "workspace-changes" as const, signature: "A".repeat(86) }
    await expect(credentials.attest(operation)).resolves.toMatchObject({
      issuerPublicKey: servicePublicKey, credential: { payload: { operation, grantId, scopeId } },
    })
    const read = await createRustyIdentityRequestProof({ ...workerAccess, view: workerView, scopeId, grantId,
      policyEpoch: 1, method: "GET", action: "read", token: credential.token,
      url: `${origin}/v2/scopes/${scopeId}/objects`, bodyBytes: new Uint8Array() })
    expect((await fetch(read.url, { headers: read.headers })).status).toBe(200)
    let lostReceipt: unknown
    const revoke = () => revokeRustyResourcePrincipal({ ...ownerAccess, authorityView: ownerView, storageScopeId: scopeId,
      workspaceId, grantId, policyEpoch: 1, subjectPersonId: worker.identity.personId, validateSnapshot,
      fetcher: async (url, init) => {
        const response = await fetch(url, init)
        if (init?.method === "PUT" && String(url).endsWith("/revocation") && response.ok && !lostReceipt) {
          lostReceipt = (await response.json() as { receipt: unknown }).receipt
          throw new Error("Committed automation revocation reply lost")
        }
        return response
      },
    })
    await expect(revoke()).rejects.toThrow("Committed automation revocation reply lost")
    expect((await fetch(read.url, { headers: read.headers })).status).toBe(403)
    await expect(credentials.confirm()).rejects.toMatchObject({ state: "revoked" })
    await expect(credentials.attest({ ...operation, signature: "B".repeat(86) })).rejects.toMatchObject({ state: "revoked" })
    await stopRusty(child)
    child = await startRusty(owner, stateDirectory, port, "additive")
    expect(await revoke()).toEqual(lostReceipt)
    expect((await bearerOnly()).status).toBe(428)
    const afterRestart = await ownerRequest()
    expect((await fetch(afterRestart.url, { headers: afterRestart.headers })).status).toBe(200)
    expect((await fetch(read.url, { headers: read.headers })).status).toBe(403)
    await expect(credentials.confirm()).rejects.toMatchObject({ state: "revoked" })
  } finally {
    await stopRusty(child)
    await rm(stateDirectory, { recursive: true, force: true })
  }
})

it.skipIf(!rustyBinary)("Given strict Rusty and mixed-case certified device IDs, When the SDK revokes a principal, Then Rusty accepts the authority view and returns the same durable receipt after restart", async () => {
  const profile = (await createRecoverableIdentity("better", "Revocation contract owner")).profile
  const editor = (await createRecoverableIdentity("better", "Revocation contract editor")).profile
  const visitor = (await createRecoverableIdentity("better", "Revocation contract visitor")).profile
  const stateDirectory = await mkdtemp(resolve(tmpdir(), "mesh-principal-revocation-"))
  const port = await unusedLoopbackPort()
  const origin = `http://127.0.0.1:${port}`
  const opaqueScopeId = `scope-${crypto.randomUUID()}`
  const workspaceId = `workspace-${crypto.randomUUID()}`
  const readToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
  const writeToken = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
  let child: ChildProcess | undefined
  try {
    child = await startRusty(profile, stateDirectory, port)
    const discovery = await discoverRustyService(origin)
    const ownerCertificates = [profile.certificate]
    let localeOrderDiffers = false
    for (let index = 0; index < 31 && !localeOrderDiffers; index += 1) {
      const device = await createIdentityEnrollmentDevice(`Wire order ${index}`)
      ownerCertificates.push(await signEnvelope(profile.privateKeys.identityPrivateKey!, {
        kind: "device-certificate", version: 1, personId: profile.identity.personId,
        deviceId: device.device.deviceId, devicePublicKey: device.device.publicKey,
        issuerCertificateHash: null, canEnrollDevices: false,
      }, profile.identity.personId))
      const localeOrder = [...ownerCertificates].sort((left, right) => left.payload.deviceId.localeCompare(right.payload.deviceId))
      const bytewiseOrder = [...ownerCertificates].sort((left, right) => left.payload.deviceId < right.payload.deviceId ? -1 :
        left.payload.deviceId > right.payload.deviceId ? 1 : 0)
      localeOrderDiffers = localeOrder.some((certificate, index) => certificate.payload.deviceId !== bytewiseOrder[index]!.payload.deviceId)
    }
    expect(localeOrderDiffers).toBe(true)
    const authorityView = await createIdentityAuthorityView(
      profile.identity,
      { certificates: ownerCertificates, revocations: [] },
      emptyIdentityProfileState(profile.identity.personId),
    )
    expect(authorityView.certificates.map(certificate => certificate.payload.deviceId)).toEqual(
      [...ownerCertificates].sort((left, right) => left.payload.deviceId < right.payload.deviceId ? -1 :
        left.payload.deviceId > right.payload.deviceId ? 1 : 0).map(certificate => certificate.payload.deviceId))
    const signOwner = <T extends { kind: string }>(payload: T) => signEnvelope(
      profile.privateKeys.devicePrivateKey,
      payload,
      profile.device.deviceId,
      "MATCH/1",
    )
    await publishRustyIdentityAuthorityView({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      identity: profile.identity,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      view: authorityView,
      signAuthorization: signOwner,
    })

    const access = { origin, scopeId: opaqueScopeId, servicePublicKey: discovery.servicePublicKey, readToken, writeToken }
    const journal = createMemoryEnrollmentJournal()
    const enrollment = createRustyScopeEnrollmentClient({
      scopePurpose: "workspace",
      access,
      identity: profile.identity,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      certificates: [profile.certificate],
      ensureCurrent: () => {},
      getManagementCapability: async () => undefined,
      ensureManagementCurrent: () => {},
      signAuthorization: signOwner,
      journal,
    })
    await enrollment.enroll({ minimumWriterVersion: 2, allowLegacyUnmanagedScope: true })

    const scopeAuthority = {
      genesis: await signEnvelope(profile.privateKeys.devicePrivateKey, {
        kind: "scope-genesis",
        version: 1,
        scopeId: workspaceId,
        creator: { personId: profile.identity.personId, publicKey: profile.identity.publicKey,
          certificates: [profile.certificate] },
        controlEpoch: 1,
      }, profile.device.deviceId, "MATCH/1"),
      grants: [], grantIssuers: [], revocations: [], controlTransfers: [], successionTransfers: [],
    }
    const validateSnapshot = (snapshot: unknown): ScopeAuthorityValidation => {
      const validated = meshRustRuntime().state.validateScopeAuthority(snapshot, Date.now()) as {
        scopeId: string; controller: { personId: string; publicKey: string }; controlEpoch: number
      }
      return { workspaceId: validated.scopeId, controllerPersonId: validated.controller.personId,
        controllerPublicKey: validated.controller.publicKey, controlEpoch: validated.controlEpoch, snapshot }
    }
    await publishRustyScopeAuthoritySnapshot({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      scopeId: opaqueScopeId,
      workspaceId,
      identity: profile.identity,
      authorityView,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      scopeAuthority,
      validateSnapshot,
      mergeSnapshots: (_current, incoming) => incoming,
      signAuthorization: signOwner,
    })

    const editorAuthorityView = await createIdentityAuthorityView(
      editor.identity,
      { certificates: [editor.certificate], revocations: [] },
      emptyIdentityProfileState(editor.identity.personId),
    )
    const signEditor = <T extends { kind: string }>(payload: T) => signEnvelope(
      editor.privateKeys.devicePrivateKey,
      payload,
      editor.device.deviceId,
      "MATCH/1",
    )
    await publishRustyIdentityAuthorityView({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      identity: editor.identity,
      deviceId: editor.device.deviceId,
      devicePublicKey: editor.device.publicKey,
      view: editorAuthorityView,
      signAuthorization: signEditor,
    })

    const visitorAuthorityView = await createIdentityAuthorityView(
      visitor.identity,
      { certificates: [visitor.certificate], revocations: [] },
      emptyIdentityProfileState(visitor.identity.personId),
    )
    const signVisitor = <T extends { kind: string }>(payload: T) => signEnvelope(
      visitor.privateKeys.devicePrivateKey,
      payload,
      visitor.device.deviceId,
      "MATCH/1",
    )
    await publishRustyIdentityAuthorityView({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      identity: visitor.identity,
      deviceId: visitor.device.deviceId,
      devicePublicKey: visitor.device.publicKey,
      view: visitorAuthorityView,
      signAuthorization: signVisitor,
    })

    const grantId = "editor-grant-revoked"
    const workspaceGrant = await signOwner({ kind: "workspace-grant", version: 1, grantId,
      workspaceId, personId: editor.identity.personId, role: "editor", accessEpoch: 3 } as const)
    const grantPuts: string[] = []
    const fetcher: typeof fetch = async (input, init) => {
      const url = new URL(String(input))
      if (init?.method === "PUT" && url.pathname.includes("/principals/")) grantPuts.push(url.pathname)
      const response = await fetch(input, init)
      return response
    }
    const register = (subjectIdentity: typeof editor.identity = editor.identity,
      membershipGrant: RustyWorkspaceMembershipGrant = workspaceGrant,
      expectedSnapshot = scopeAuthority, writeTokenValue: string | null = writeToken) => registerRustyResourcePrincipalGrant({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      storageScopeId: opaqueScopeId,
      workspaceId,
      expectedScopeAuthoritySnapshot: expectedSnapshot,
      identity: profile.identity,
      authorityView,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      subjectIdentity,
      workspaceGrant: membershipGrant,
      readToken,
      ...(writeTokenValue === null ? {} : { writeToken: writeTokenValue }),
      fetcher,
      ensureCurrent: () => {},
      validateSnapshot,
      signAuthorization: signOwner,
    })
    const mismatchedGrant = await signOwner({ kind: "workspace-grant", version: 1, grantId: "other-subject-grant",
      workspaceId, personId: visitor.identity.personId, role: "editor", accessEpoch: 3 } as const)
    await expect(register(editor.identity, mismatchedGrant)).rejects.toThrow(/membership grant/i)
    const forkedScopeAuthority = {
      ...scopeAuthority,
      genesis: await signEnvelope(editor.privateKeys.devicePrivateKey, {
        kind: "scope-genesis", version: 1, scopeId: workspaceId,
        creator: { personId: editor.identity.personId, publicKey: editor.identity.publicKey, certificates: [editor.certificate] },
        controlEpoch: 1,
      }, editor.device.deviceId, "MATCH/1"),
    }
    await expect(register(editor.identity, workspaceGrant, forkedScopeAuthority)).rejects.toThrow("Rusty resource principal scope authority changed")
    const forgedGrant = await signEnvelope(editor.privateKeys.devicePrivateKey, workspaceGrant.payload,
      editor.device.deviceId, "MATCH/1")
    await expect(register(editor.identity, forgedGrant)).rejects.toThrow(/accepted scope history/i)
    expect(grantPuts).toEqual([])

    const registeredEditor = await register()
    expect(registeredEditor.principalGrant.payload).toMatchObject({
      kind: "rusty-resource-principal-grant", workspaceId, scopeId: opaqueScopeId,
      ownerPersonId: profile.identity.personId, subjectPersonId: editor.identity.personId,
      grantId, policyEpoch: 3, actions: ["read", "write"],
    })
    expect(registeredEditor.scopeAuthority.snapshot).toEqual(scopeAuthority)
    expect(grantPuts).toEqual([`/v2/scopes/${opaqueScopeId}/principals/${grantId}`])
    const replacement = await signOwner({ ...workspaceGrant.payload, grantId: "unrevoked-replacement" })
    await expect(register(editor.identity, replacement)).rejects.toThrow(/replacement requires prior revocation/)
    const readProof = await createEditorReadProof(origin, discovery.servicePublicKey, opaqueScopeId, readToken,
      editor, editorAuthorityView, grantId, 3)
    const readUrl = `${origin}/v2/scopes/${encodeURIComponent(opaqueScopeId)}/objects`
    const readBeforeRevoke = await fetch(readUrl, { method: "GET", headers: readProof.headers, cache: "no-store" })
    expect(readBeforeRevoke.status).toBe(200)

    const visitorGrant = await signOwner({ kind: "workspace-grant", version: 1, grantId: "visitor-grant",
      workspaceId, personId: visitor.identity.personId, role: "visitor", accessEpoch: 1 } as const)
    const registeredVisitor = await register(visitor.identity, visitorGrant, scopeAuthority, null)
    expect(registeredVisitor.principalGrant.payload).toMatchObject({
      workspaceId, subjectPersonId: visitor.identity.personId, grantId: "visitor-grant", actions: ["read"],
    })
    expect(registeredVisitor.principalGrant.payload).not.toHaveProperty("writeTokenHash")
    const visitorReadProof = await createEditorReadProof(origin, discovery.servicePublicKey, opaqueScopeId, readToken,
      visitor, visitorAuthorityView, "visitor-grant", 1)
    const visitorRead = await fetch(readUrl, { method: "GET", headers: visitorReadProof.headers, cache: "no-store" })
    expect(visitorRead.status).toBe(200)
    const writeUrl = `${origin}/v2/scopes/${encodeURIComponent(opaqueScopeId)}/objects/${crypto.randomUUID()}`
    const writeBody = new TextEncoder().encode("{}")
    const visitorWriteProof = await createRustyIdentityRequestProof({
      origin, servicePublicKey: discovery.servicePublicKey, identity: visitor.identity, view: visitorAuthorityView,
      deviceId: visitor.device.deviceId, devicePublicKey: visitor.device.publicKey, scopeId: opaqueScopeId,
      token: writeToken, method: "PUT", url: writeUrl, bodyBytes: writeBody, action: "write",
      grantId: "visitor-grant", policyEpoch: 1,
      signAuthorization: payload => signVisitor(payload),
    })
    const visitorWrite = await fetch(writeUrl, { method: "PUT", headers: visitorWriteProof.headers,
      body: writeBody, cache: "no-store" })
    expect(visitorWrite.status).toBe(403)

    const revoke = () => revokeRustyResourcePrincipal({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      storageScopeId: opaqueScopeId,
      workspaceId,
      grantId,
      subjectPersonId: editor.identity.personId,
      policyEpoch: 3,
      identity: profile.identity,
      authorityView,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      validateSnapshot,
      signAuthorization: signOwner,
    })
    const first = await revoke()
    expect(first.payload).toMatchObject({
      kind: "rusty-resource-principal-revocation-receipt",
      serviceId: await publicKeyId(discovery.servicePublicKey),
      origin,
      storageScopeId: opaqueScopeId,
      workspaceId,
      grantId: "editor-grant-revoked",
      subjectPersonId: editor.identity.personId,
      policyEpoch: 3,
    })
    const readAfterRevoke = await fetch(readUrl, { method: "GET", headers: readProof.headers, cache: "no-store" })
    expect(readAfterRevoke.status).toBe(403)

    await stopRusty(child)
    child = await startRusty(profile, stateDirectory, port)
    const replay = await revoke()
    expect(replay).toEqual(first)
    const deniedAfterRestart = await fetch(readUrl, { method: "GET", headers: readProof.headers, cache: "no-store" })
    expect(deniedAfterRestart.status).toBe(403)

    await unlink(join(stateDirectory, "scopes", opaqueScopeId, "policy.json"))
    let classificationFailure: { status: number; body: string } | undefined
    const missingScope = classifyRustyPersonIdentityScope({
      origin,
      servicePublicKey: discovery.servicePublicKey,
      scopeId: opaqueScopeId,
      policyRevision: 1,
      identity: profile.identity,
      authorityView,
      deviceId: profile.device.deviceId,
      devicePublicKey: profile.device.publicKey,
      signAuthorization: signOwner,
      fetcher: async (input, init) => {
        const response = await fetch(input, init)
        if (new URL(String(input)).pathname.endsWith("/purpose")) {
          classificationFailure = { status: response.status, body: await response.clone().text() }
        }
        return response
      },
    })
    const error = await missingScope.catch(value => value as Error)
    expect(classificationFailure).toEqual({ status: 400, body: JSON.stringify({ message: "Scope unavailable" }) })
    expect(error).toMatchObject({ name: "RustyScopePurposeError", reason: "scope-unavailable", status: 400 })
  } finally {
    if (child) await stopRusty(child)
    await rm(stateDirectory, { recursive: true, force: true })
  }
})

function createMemoryEnrollmentJournal(): RustyScopeEnrollmentJournal {
  const requests = new Map<string, string>()
  return {
    read: async (binding) => {
      const body = requests.get(binding.scopeId)
      return body === undefined ? undefined : { body }
    },
    prepare: async (binding, body) => { requests.set(binding.scopeId, body) },
    replace: async (binding, previousBody, nextBody) => {
      if (requests.get(binding.scopeId) !== previousBody) throw new Error("Enrollment retry journal changed")
      requests.set(binding.scopeId, nextBody)
    },
    complete: async (binding, body) => { requests.set(binding.scopeId, body) },
  }
}

async function createEditorReadProof(
  origin: string,
  servicePublicKey: string,
  scopeId: string,
  token: string,
  editor: Awaited<ReturnType<typeof createRecoverableIdentity>>["profile"],
  authorityView: Awaited<ReturnType<typeof createIdentityAuthorityView>>,
  grantId: string,
  policyEpoch: number,
) {
  const url = `${origin}/v2/scopes/${encodeURIComponent(scopeId)}/objects`
  return createRustyIdentityRequestProof({
    origin,
    servicePublicKey,
    identity: editor.identity,
    view: authorityView,
    deviceId: editor.device.deviceId,
    devicePublicKey: editor.device.publicKey,
    scopeId,
    token,
    method: "GET",
    url,
    bodyBytes: new Uint8Array(),
    action: "read",
    grantId,
    policyEpoch,
    signAuthorization: (payload) => signEnvelope(editor.privateKeys.devicePrivateKey, payload,
      editor.device.deviceId, "MATCH/1"),
  })
}

async function startRusty(profile: Awaited<ReturnType<typeof createRecoverableIdentity>>["profile"],
  stateDirectory: string, port: number, enforcement: "strict" | "additive" = "strict"): Promise<ChildProcess> {
  const origin = `http://127.0.0.1:${port}`
  const child = spawn(resolve(rustyBinary!), [stateDirectory, `127.0.0.1:${port}`], {
    env: {
      ...process.env,
      RUSTY_PUBLIC_ORIGIN: origin,
      RUSTY_IDENTITY_AUTHORITY_ENFORCEMENT: enforcement,
      RUSTY_LOG: "off",
    },
    stdio: ["ignore", "pipe", "pipe"],
  })
  let output = ""
  child.stdout?.on("data", (chunk: Buffer) => { output = `${output}${chunk}`.slice(-8_000) })
  child.stderr?.on("data", (chunk: Buffer) => { output = `${output}${chunk}`.slice(-8_000) })
  let spawnError: Error | undefined
  child.once("error", (error) => { spawnError = error })
  try {
    await waitForRusty(child, origin, () => output, () => spawnError)
    return child
  } catch (error) {
    await stopRusty(child)
    throw error
  }
}

async function unusedLoopbackPort(): Promise<number> {
  const listener = createServer()
  await new Promise<void>((resolveListen, reject) => {
    listener.once("error", reject)
    listener.listen(0, "127.0.0.1", () => resolveListen())
  })
  const address = listener.address()
  if (!address || typeof address === "string") throw new Error("Loopback listener did not expose a port")
  await new Promise<void>((resolveClose, reject) => listener.close((error) => error ? reject(error) : resolveClose()))
  return address.port
}

async function waitForRusty(child: ChildProcess, origin: string, output: () => string,
  spawnError: () => Error | undefined): Promise<void> {
  const deadline = Date.now() + 30_000
  while (Date.now() < deadline) {
    if (spawnError()) throw new Error(`Unable to spawn Rusty: ${spawnError()?.message}`)
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`Rusty exited during startup: ${output()}`)
    try {
      if ((await fetch(`${origin}/health`, { signal: AbortSignal.timeout(2_000) })).ok) return
    } catch { /* The listener may still be starting. */ }
    await delay(40)
  }
  throw new Error(`Rusty did not become ready: ${output()}`)
}

async function stopRusty(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return
  child.kill("SIGINT")
  await Promise.race([
    new Promise<void>((resolveExit) => child.once("exit", () => resolveExit())),
    delay(5_000).then(() => { throw new Error("Rusty did not stop") }),
  ])
}
