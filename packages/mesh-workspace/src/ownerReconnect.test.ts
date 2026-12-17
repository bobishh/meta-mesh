import { describe, expect, it } from "vitest"
import { BrowserIdentityStore, canonicalizeJson, createIdentityAuthorityView, emptyIdentityProfileState,
  sha256Base64Url, signEnvelope, toBase64Url, type LocalProfile } from "@meta-uber/mesh-identity"
import { createOwnerReconnectInvite } from "@meta-uber/mesh-pairing"
import { createPeerAdvertisement, type WorkspaceAuthority } from "./index"
import {
  createOwnerReconnectApproval, createOwnerReconnectChallenge, createOwnerReconnectHello,
  createOwnerReconnectOffer, decodeOwnerReconnectMessage, encodeOwnerReconnectMessage,
  ownerReconnectAuthenticatedPeer, verifyOwnerReconnectOffer,
  type OwnerReconnectOffer, type OwnerReconnectSession, type OwnerReconnectSourceState,
} from "./ownerReconnect"

const authority = (profile: LocalProfile): WorkspaceAuthority => ({ personId: profile.identity.personId,
  publicKey: profile.identity.publicKey, certificates: [profile.certificate] })

async function profile(name: string) {
  return new BrowserIdentityStore({ storageKey: crypto.randomUUID(), signatureDomain: "MATCH/1" }).bootstrap(name)
}

async function fixture() {
  const owner = await profile("Bo")
  const source = await profile("Ray")
  const workspaceId = "existing-job-workspace"
  const scopeId = "existing-rusty-scope"
  const ownerAuthority = authority(owner)
  const workspaceAuthority = { genesisOwner: ownerAuthority, genesisEpoch: 1, currentOwner: ownerAuthority, currentEpoch: 1,
    ownershipTransfers: [], successionClaims: [], revocations: [], deviceRevocations: [], departures: [] }
  const grant = await (await import("./index")).createWorkspaceGrant(owner, workspaceId, source.identity.personId, "editor")
  const scopeAuthoritySnapshot = {
    genesis: await signEnvelope(owner.privateKeys.devicePrivateKey, { kind: "scope-genesis", version: 1, scopeId: workspaceId,
      creator: ownerAuthority, controlEpoch: 1 }, owner.device.deviceId),
    grants: [], grantIssuers: [], revocations: [], controlTransfers: [], successionTransfers: [],
  }
  const ownerView = await createIdentityAuthorityView(owner.identity, { certificates: [owner.certificate], revocations: [] },
    emptyIdentityProfileState(owner.identity.personId))
  const sourceView = await createIdentityAuthorityView(source.identity, { certificates: [source.certificate], revocations: [] },
    emptyIdentityProfileState(source.identity.personId))
  const persistentSourceBundle = await createPeerAdvertisement(source, workspaceId, "iroh://ray-persistent-route", {
    instanceId: "ray-workspace-instance", grant, ownerPublicKey: owner.identity.publicKey,
    ownerCertificates: [owner.certificate],
  })
  const meshEnvelope = { version: 1 as const, workspaceId, ownerPersonId: owner.identity.personId,
    ownerPublicKey: owner.identity.publicKey, ownerCertificates: [owner.certificate], transportSecret: "shared-workspace-secret",
    epoch: 1, peers: [persistentSourceBundle], scopeAuthoritySnapshot }
  const replicaConfig = { purpose: "workspace" as const, origin: "https://rusty.example", scopeId, servicePublicKey: "service", readToken: "owner-read",
    writeToken: "owner-write", policyRevision: 1, workspaceId, keyEpoch: 1, contentKey: toBase64Url(new Uint8Array(32).fill(7)),
    cursor: 0, lastUploaded: "", preferenceRevision: "peer:1" }
  const ownerStorageAuthorization = await signEnvelope(owner.privateKeys.devicePrivateKey, {
    kind: "workspace-rusty-access" as const, version: 2 as const, ownerPersonId: owner.identity.personId, workspaceId,
    connection: Object.fromEntries(Object.entries(replicaConfig).filter(([key]) =>
      !["writeToken", "cursor", "lastUploaded", "preferenceRevision"].includes(key))),
    readTokenHash: await sha256Base64Url(new TextEncoder().encode(replicaConfig.readToken)),
    writeTokenHash: await sha256Base64Url(new TextEncoder().encode(replicaConfig.writeToken)),
    subjectPersonId: source.identity.personId, subjectPublicKey: source.identity.publicKey, grantId: "fixture-grant",
    policyEpoch: 1, actions: ["read", "write"], workspaceGrant: grant, scopeAuthority: scopeAuthoritySnapshot,
  }, owner.device.deviceId)
  const sourceState: OwnerReconnectSourceState = {
    title: "Existing workspace", workspaceAuthority,
    sourcePeer: await createPeerAdvertisement(source, workspaceId, "source-endpoint", {
      instanceId: "ray-workspace-instance", grant, ownerPublicKey: owner.identity.publicKey,
      ownerCertificates: [owner.certificate],
    }),
    scopeAuthoritySnapshot,
    grant,
    meshEnvelope,
    replicaConfig,
    ownerStorageProof: { authorization: ownerStorageAuthorization, certificates: [owner.certificate] },
  }
  const secret = "owner-reconnect-secret"
  const invite = createOwnerReconnectInvite("source-endpoint", secret, source, workspaceId,
    { now: Date.now(), lifetimeMs: 300_000, relayUrl: "https://relay.example" })
  const session: OwnerReconnectSession = { invitationId: invite.invitationId, workspaceId, issuerPersonId: invite.issuerPersonId,
    issuerDeviceId: invite.issuerDeviceId, issuerPublicKey: invite.issuerPublicKey, issuerEndpoint: invite.issuerEndpoint,
    issuerRelayUrl: invite.issuerRelayUrl, expiresAt: invite.expiresAt, secret }
  return { owner, source, ownerView, sourceView, session, sourceState, workspaceId }
}

describe("identity-authorized owner reconnect proof", () => {
  it("Given an authorized participant copy without Rusty credentials, when owner receives the serialized offer, then verify and return the exact board without storage fields", async () => {
    const f = await fixture()
    const source = { ...f.sourceState } as Partial<OwnerReconnectSourceState>
    delete source.replicaConfig
    delete source.ownerStorageProof
    const sourceState = source as OwnerReconnectSourceState
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const challenge = await createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: sourceState, sourceEndpointId: "source-endpoint" })
    const approval = await createOwnerReconnectApproval({ session: f.session, hello, challenge, profile: f.owner,
      authorityView: f.ownerView })
    const offer = await createOwnerReconnectOffer({ session: f.session, hello, challenge, approval, profile: f.source,
      authorityView: f.sourceView, source: sourceState, sourceEndpointId: "source-endpoint" })
    const received = decodeOwnerReconnectMessage(encodeOwnerReconnectMessage(offer)) as OwnerReconnectOffer

    expect(Object.hasOwn(received.content, "replicaConfig")).toBe(false)
    expect(Object.hasOwn(received.content, "ownerStorageProof")).toBe(false)
    expect(received.content.meshEnvelope).toEqual(f.sourceState.meshEnvelope)
    const verified = await verifyOwnerReconnectOffer({ session: f.session, hello, challenge, approval, offer: received,
      profile: f.owner, authorityView: f.ownerView, ownerEndpointId: "owner-ephemeral-endpoint" })

    expect(verified.title).toBe(f.sourceState.title)
    expect(Object.hasOwn(verified, "replicaConfig")).toBe(false)
    expect(Object.hasOwn(verified, "ownerStorageProof")).toBe(false)
    expect(verified.meshEnvelope).toEqual(f.sourceState.meshEnvelope)
  })

  it("rejects a signed participant route for a different endpoint before approval", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "another-endpoint" }))
      .rejects.toThrow(/differs from the pairing endpoint/i)
  })

  it("Given a current read grant, when the source lacks a persistent mesh invitation route, then reject before approval", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const source = { ...f.sourceState, meshEnvelope: { ...f.sourceState.meshEnvelope, peers: [] } }
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/persistent workspace route/i)
  })

  it("Given a read-authorized source, when the durable mesh invitation is missing or names another owner, then reject before approval", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const missingEnvelope = { ...f.sourceState, meshEnvelope: undefined as unknown as OwnerReconnectSourceState["meshEnvelope"] }
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: missingEnvelope, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/durable mesh invitation/i)

    const changedOwner = { ...f.sourceState, meshEnvelope: { ...f.sourceState.meshEnvelope, ownerPersonId: "another-owner" } }
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: changedOwner, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/durable mesh invitation/i)
  })

  it("Given a reconnect invitation endpoint, when it is reused as the source advertisement, then reject the one-shot route", async () => {
    const f = await fixture()
    const oneShot = await createPeerAdvertisement(f.source, f.workspaceId, "source-endpoint", {
      instanceId: "ray-workspace-instance", grant: f.sourceState.grant,
      ownerPublicKey: f.owner.identity.publicKey, ownerCertificates: [f.owner.certificate],
    })
    const source = { ...f.sourceState, meshEnvelope: { ...f.sourceState.meshEnvelope, peers: [oneShot] } }
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/persistent workspace route/i)
  })

  it("Given the right source endpoint, when its peer bundle carries another member's grant, then reject the invitation", async () => {
    const f = await fixture()
    const unrelatedGrant = await (await import("./index")).createWorkspaceGrant(f.owner, f.workspaceId, "another-member", "editor")
    const mismatchedBundle = await createPeerAdvertisement(f.source, f.workspaceId, "iroh://ray-persistent-route", {
      instanceId: "ray-workspace-instance", grant: unrelatedGrant,
      ownerPublicKey: f.owner.identity.publicKey, ownerCertificates: [f.owner.certificate],
    })
    const source = { ...f.sourceState, meshEnvelope: { ...f.sourceState.meshEnvelope, peers: [mismatchedBundle] } }
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source, sourceEndpointId: "source-endpoint" })).rejects.toThrow()
  })

  it("Given only one Rusty storage field or a forged owner proof, when source authorization is checked, then reject before creating the offer", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const missingProof = { ...f.sourceState } as Partial<OwnerReconnectSourceState>
    delete missingProof.ownerStorageProof
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: missingProof as OwnerReconnectSourceState, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/must be supplied together/i)

    const missingConfig = { ...f.sourceState } as Partial<OwnerReconnectSourceState>
    delete missingConfig.replicaConfig
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: missingConfig as OwnerReconnectSourceState, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/must be supplied together/i)

    const forged = { ...f.sourceState, ownerStorageProof: { ...f.sourceState.ownerStorageProof!,
      authorization: { ...f.sourceState.ownerStorageProof!.authorization, signature: toBase64Url(new Uint8Array(64)) } } }
    await expect(createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: forged, sourceEndpointId: "source-endpoint" }))
      .rejects.toThrow(/not signed by a current owner device/i)
  })

  it("Given a source-signed offer, when one storage field is removed or its owner proof is forged, then receiver rejects instead of downgrading", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const challenge = await createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const approval = await createOwnerReconnectApproval({ session: f.session, hello, challenge, profile: f.owner,
      authorityView: f.ownerView })
    const offer = await createOwnerReconnectOffer({ session: f.session, hello, challenge, approval, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const resign = async (content: OwnerReconnectOffer["content"]): Promise<OwnerReconnectOffer> => {
      const contentDigest = await sha256Base64Url(new TextEncoder().encode(canonicalizeJson(content)))
      const envelope = await signEnvelope(f.source.privateKeys.devicePrivateKey,
        { ...offer.envelope.payload, contentDigest }, f.source.device.deviceId, "MESH-OWNER-RECONNECT/1")
      return { envelope: envelope as OwnerReconnectOffer["envelope"], content }
    }

    const oneSidedContent = { ...offer.content }
    delete oneSidedContent.ownerStorageProof
    const oneSided = await resign(oneSidedContent)
    await expect(verifyOwnerReconnectOffer({ session: f.session, hello, challenge, approval, offer: oneSided,
      profile: f.owner, authorityView: f.ownerView, ownerEndpointId: "owner-ephemeral-endpoint" }))
      .rejects.toThrow(/must be supplied together/i)

    const forgedContent = { ...offer.content, ownerStorageProof: { ...offer.content.ownerStorageProof!,
      authorization: { ...offer.content.ownerStorageProof!.authorization, signature: toBase64Url(new Uint8Array(64)) } } }
    const forged = await resign(forgedContent)
    await expect(verifyOwnerReconnectOffer({ session: f.session, hello, challenge, approval, offer: forged,
      profile: f.owner, authorityView: f.ownerView, ownerEndpointId: "owner-ephemeral-endpoint" }))
      .rejects.toThrow(/not signed by a current owner device/i)
  })

  it("Given a participant-held existing workspace, when current owner approves, then only the signed offer carries owner config and the native source route", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    await expect(ownerReconnectAuthenticatedPeer(f.session, JSON.parse(JSON.stringify(hello)))).resolves.toEqual({
      workspaceId: f.workspaceId, personId: f.owner.identity.personId, deviceId: f.owner.device.deviceId,
    })
    const challenge = await createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    expect(challenge.payload).not.toHaveProperty("workspace")
    expect(challenge.payload).not.toHaveProperty("replicaConfig")
    expect(challenge.payload.sourceWorkspaceAccessProof.grant.payload.role).toBe("editor")

    const approval = await createOwnerReconnectApproval({ session: f.session, hello, challenge, profile: f.owner,
      authorityView: f.ownerView })
    const offer = await createOwnerReconnectOffer({ session: f.session, hello, challenge, approval, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const verified = await verifyOwnerReconnectOffer({ session: f.session, hello, challenge, approval, offer,
      profile: f.owner, authorityView: f.ownerView, ownerEndpointId: "owner-ephemeral-endpoint" })

    expect(verified).toMatchObject({ workspaceId: f.workspaceId, sourcePersonId: f.source.identity.personId,
      sourceDeviceId: f.source.device.deviceId, sourceRole: "editor" })
    expect(verified.title).toBe(f.sourceState.title)
    expect(verified.replicaConfig!.writeToken).toBe("owner-write")
    expect(verified.replicaConfig!.scopeId).toBe("existing-rusty-scope")
    expect(verified.replicaConfig!.workspaceId).toBe("existing-job-workspace")
    expect(verified.replicaConfig!.purpose).toBe("workspace")
    expect(verified.replicaConfig).not.toHaveProperty("cursor")
    expect(verified.replicaConfig).not.toHaveProperty("lastUploaded")
    expect(verified.replicaConfig).not.toHaveProperty("boardAccess")
    expect(verified.sourcePeer).toEqual(f.sourceState.sourcePeer)
    expect(offer.content).not.toHaveProperty("workspace")
  })

  it("Given distinct logical and opaque scope IDs, when the authority snapshot is substituted, then reject it", async () => {
    const f = await fixture()
    const changedSource = { ...f.sourceState, scopeAuthoritySnapshot: structuredClone(f.sourceState.scopeAuthoritySnapshot) }
    const changedSnapshot = changedSource.scopeAuthoritySnapshot as { genesis: { payload: { scopeId: string } } }
    changedSnapshot.genesis.payload.scopeId = changedSource.replicaConfig!.scopeId
    const invalidSnapshot = await signEnvelope(f.owner.privateKeys.devicePrivateKey, { kind: "scope-genesis", version: 1,
      scopeId: f.sourceState.replicaConfig!.scopeId,
      creator: authority(f.owner), controlEpoch: 1 }, f.owner.device.deviceId)
    changedSnapshot.genesis = invalidSnapshot
    await expect(createOwnerReconnectChallenge({ session: f.session,
      hello: await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
        endpointId: "owner-ephemeral-endpoint" }), profile: f.source, authorityView: f.sourceView,
      source: changedSource, sourceEndpointId: "source-endpoint" })).rejects.toThrow(/scope authority/i)
  })

  it("Given an approved challenge, when the opaque storage scope is swapped, then reject the offer", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const challenge = await createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const approval = await createOwnerReconnectApproval({ session: f.session, hello, challenge, profile: f.owner,
      authorityView: f.ownerView })
    const changedSource = { ...f.sourceState, replicaConfig: { ...f.sourceState.replicaConfig! } }
    changedSource.replicaConfig.scopeId = "another-opaque-scope"
    await expect(createOwnerReconnectOffer({ session: f.session, hello, challenge, approval, profile: f.source,
      authorityView: f.sourceView, source: changedSource, sourceEndpointId: "source-endpoint" })).rejects.toThrow(/storage proof/i)
  })

  it("Given a signed offer, when its exact workspace or scope is changed, then reject before commit", async () => {
    const f = await fixture()
    const hello = await createOwnerReconnectHello({ session: f.session, profile: f.owner, authorityView: f.ownerView,
      endpointId: "owner-ephemeral-endpoint" })
    const challenge = await createOwnerReconnectChallenge({ session: f.session, hello, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const approval = await createOwnerReconnectApproval({ session: f.session, hello, challenge, profile: f.owner,
      authorityView: f.ownerView })
    const offer = await createOwnerReconnectOffer({ session: f.session, hello, challenge, approval, profile: f.source,
      authorityView: f.sourceView, source: f.sourceState, sourceEndpointId: "source-endpoint" })
    const changed = structuredClone(offer)
    changed.content.meshEnvelope.workspaceId = "another-workspace"
    await expect(verifyOwnerReconnectOffer({ session: f.session, hello, challenge, approval, offer: changed,
      profile: f.owner, authorityView: f.ownerView, ownerEndpointId: "owner-ephemeral-endpoint" })).rejects.toThrow(/content changed/i)
  })
})
