import { expect, test } from "vitest"
import { BrowserIdentityStore, verifyEnvelope } from "@meta-uber/mesh-identity"
import { signScopedAutomationGrant } from "./index"

test("Given a scope defined by another mesh application, when an owner signs its grant, then preserve the exact scope", async () => {
  const owner = await new BrowserIdentityStore({ storageKey: crypto.randomUUID(), signatureDomain: "MATCH/1" }).bootstrap("Owner")
  const scope = { dataset: "inventory", actions: ["tag"] }
  const grant = await signScopedAutomationGrant(owner, {
    workspaceId: "inventory", personId: "tagger", grantId: crypto.randomUUID(), scope,
  })
  expect(grant.payload.role).toBe("automation")
  expect(grant.payload.automation).toEqual({ dataset: "inventory", actions: ["tag"] })
  expect(await verifyEnvelope(grant, owner.device.publicKey)).toBe(true)
})
