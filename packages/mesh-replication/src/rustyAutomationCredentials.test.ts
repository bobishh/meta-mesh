import { expect, it } from "vitest"
import { canonicalizeJson, createIdentityAuthorityView, createRecoverableIdentity,
  emptyIdentityProfileState, publicKeyId, sha256Base64Url, signEnvelope } from "@meta-uber/mesh-identity"
import * as credentials from "./rustyAutomationCredentials"
import type { RustyIdentityRequestProofPayload } from "./rustyIdentityRequestProof"
import { encodeBlindBytes } from "./rustyReplica"

const encoder = new TextEncoder()

async function fixture() {
  const issuer = (await createRecoverableIdentity("better", "Rusty")).profile
  const worker = (await createRecoverableIdentity("better", "Worker")).profile
  const issuerId = await publicKeyId(issuer.identity.publicKey)
  const view = await createIdentityAuthorityView(worker.identity,
    { certificates: [worker.certificate], revocations: [] }, emptyIdentityProfileState(worker.identity.personId))
  let now = 1_000_000
  const options = {
    origin: "https://rusty.example",
    servicePublicKey: issuer.identity.publicKey,
    scopeId: "scope-1",
    workspaceId: "workspace-1",
    grantId: "approval-1",
    approvalSignature: "signed-owner-approval",
    policyEpoch: 2,
    identity: worker.identity,
    view,
    deviceId: worker.device.deviceId,
    devicePublicKey: worker.device.publicKey,
    signAuthorization: (payload: RustyIdentityRequestProofPayload) =>
      signEnvelope(worker.privateKeys.devicePrivateKey!, payload, worker.device.deviceId),
    now: () => now,
  }
  const payload = () => ({
    kind: "automation-service-credential" as const, version: 1 as const,
    grantId: options.grantId, approvalSignature: options.approvalSignature,
    deviceId: options.deviceId, scopeId: options.scopeId, authorityRevision: 3,
    issuedAt: now, expiresAt: now + 300_000,
  })
  const reply = async (value: ReturnType<typeof payload> & { operation?: { kind: string; signature: string } } = payload(), actor = issuer) => {
    const signed = await signEnvelope(actor.privateKeys.identityPrivateKey!, value,
      issuerId, "MESH-AUTOMATION-SERVICE/1")
    return Response.json({ credential: "ac1." + encodeBlindBytes(encoder.encode(JSON.stringify(signed))) })
  }
  return { options, reply, payload, worker, issuer, issuerId, advance: (ms: number) => { now += ms } }
}

it("Given an approved service, when its short credential nears expiry, then renew once without owner or shared bearer", async () => {
  const f = await fixture()
  let calls = 0
  const client = credentials.createRustyAutomationCredentials({
    ...f.options,
    fetcher: async (url, init) => {
      expect(url).toBe("https://rusty.example/v2/scopes/scope-1/credentials")
      expect(init.method).toBe("POST")
      expect(new Headers(init.headers).has("authorization")).toBe(false)
      expect(new Headers(init.headers).has("x-rusty-identity-proof")).toBe(true)
      calls++
      return f.reply()
    },
  })
  const [first, same] = await Promise.all([client.get(), client.get()])
  expect(same).toEqual(first)
  expect(await client.get()).toEqual(first)
  expect(calls).toBe(1)
  f.advance(250_000)
  const renewed = await client.get()
  expect(renewed.expiresAt).toBeGreaterThan(first.expiresAt)
  expect(calls).toBe(2)
  expect(await client.confirm()).toEqual(renewed)
  expect(calls).toBe(3)
})

it("Given a service operation, when requesting issuer evidence, then bind its exact signature without changing the transport cache", async () => {
  const f = await fixture()
  const operation = { kind: "workspace-changes" as const, signature: "B".repeat(86) }
  let mismatch = false
  const client = credentials.createRustyAutomationCredentials({
    ...f.options,
    fetcher: async (_url, init) => {
      if (!init.body) return f.reply()
      expect(JSON.parse(String(init.body))).toEqual({ operation })
      return f.reply({ ...f.payload(),
        operation: mismatch ? { ...operation, signature: "C".repeat(86) } : operation })
    },
  })
  const first = await client.get()
  const evidence = await client.attest(operation)
  expect(evidence.credential.payload.operation).toEqual(operation)
  expect(evidence.issuerPublicKey).toBe(f.options.servicePublicKey)
  expect(await client.get()).toEqual(first)
  mismatch = true
  await expect(client.attest(operation)).rejects.toMatchObject({ state: "unavailable" })
})

it("Given an issuer response, when its exact lease binding or signature changes, then reject it", async () => {
  const f = await fixture()
  for (const response of [
    () => f.reply({ ...f.payload(), scopeId: "another-scope" }),
    () => f.reply({ ...f.payload(), expiresAt: f.payload().issuedAt + 300_001 }),
    () => f.reply(f.payload(), f.worker),
  ]) {
    const client = credentials.createRustyAutomationCredentials({ ...f.options, fetcher: response })
    await expect(client.get()).rejects.toMatchObject({ state: "unavailable" })
  }
})

it("Given a pinned Rusty revocation, when the service requests a fresh credential, then only a verified receipt establishes revocation", async () => {
  const f = await fixture()
  const binding = { serviceId: f.issuerId, origin: f.options.origin, storageScopeId: f.options.scopeId,
    workspaceId: f.options.workspaceId, grantId: f.options.grantId, subjectPersonId: f.worker.identity.personId,
    policyEpoch: f.options.policyEpoch }
  const requestHash = await sha256Base64Url(encoder.encode(canonicalizeJson({
    kind: "rusty-resource-principal-revocation", version: 1, ...binding,
  })))
  const revocation = await signEnvelope(f.issuer.privateKeys.identityPrivateKey!, {
    kind: "rusty-resource-principal-revocation-receipt", version: 1, ...binding,
    requestHash, committedAt: f.options.now(),
  }, f.issuerId, "RUSTY/2")
  for (const [receipt, state] of [[revocation, "revoked"], [{ ...revocation, signature: "invalid" }, "denied"]] as const) {
    const client = credentials.createRustyAutomationCredentials({ ...f.options,
      fetcher: async () => Response.json({ message: "Storage principal grant has been revoked", revocation: receipt }, { status: 403 }) })
    await expect(client.confirm()).rejects.toMatchObject({ state })
  }
})

it("Given a scoped client, when its replica writes after expiry, then sign the exact request with a renewed credential", async () => {
  const f = await fixture()
  let issued = 0
  const proofTokens: string[] = []
  const scope = f.options.origin + "/v2/scopes/" + f.options.scopeId
  const client = credentials.createRustyAutomationCredentials({
    ...f.options,
    fetcher: async (url, init) => {
      if (url.endsWith("/credentials")) {
        issued++
        return f.reply()
      }
      const headers = new Headers(init.headers)
      expect(url).toBe(scope + "/objects/object")
      expect(headers.get("x-rusty-identity-proof")).toBeTruthy()
      proofTokens.push(headers.get("authorization")!)
      expect(init.body).toBe('{"object":true}')
      return Response.json({ status: "stored" })
    },
  })
  const write = () => client.fetch(scope + "/objects/object", {
    method: "PUT", body: '{"object":true}', headers: { authorization: "Bearer old-scope-token" },
  })
  expect((await write()).status).toBe(200)
  f.advance(310_000)
  expect((await write()).status).toBe(200)
  expect(issued).toBe(2)
  expect(proofTokens).toHaveLength(2)
  expect(proofTokens[1]).toMatch(/^Bearer ac1\./u)
  expect(proofTokens[1]).not.toBe(proofTokens[0])
  await expect(client.fetch(f.options.origin + "/v2/scopes/other/objects", {})).rejects.toThrow(/scope/i)
  expect(issued).toBe(2)
})
