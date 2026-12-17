import { expect, it } from "vitest"
import { canonicalizeJson, sha256Base64Url, toBase64Url } from "@meta-uber/mesh-identity"
import { buildArchiveIndex, writeArchiveBytes, type ArchiveObjectStore } from "@meta-uber/mesh-replication/history-archive"
import { extendWorkspaceArchiveRoute, workspaceArchiveAddresses, copyWorkspaceArchive, fetchArchivedEntityEvidence, fetchWorkspaceHistoryBaselineEvidence, createLocatedWorkspaceArchiveReader, encodeWorkspaceArchiveRoute, decodeWorkspaceArchiveRoute } from "./archiveQueries"
import { archiveLocatorKey, buildArchiveLocators } from "@meta-uber/mesh-replication/history-archive-locators"
import { sealArchiveObject, type EncryptedArchiveObject } from "@meta-uber/mesh-replication/history-archive-crypto"
import { BrowserWorkspaceRuntime } from "./browserRuntime"

it("fetches only the indexed item evidence and rejects an unavailable object", async () => {
  const objects = new Map<string, Uint8Array>(), encoder = new TextEncoder()
  const store: ArchiveObjectStore = { read: async id => objects.get(id), write: async (id, bytes) => { objects.set(id, bytes) } }
  const workspaceId = "board", historyEpoch = 1, entity = "item-1"
  const digest = await sha256Base64Url(encoder.encode(entity))
  const context = { workspaceId, historyEpoch, indexId: "catalogue" }
  const record = encoder.encode(canonicalizeJson({ kind: "workspace-history-archive-record", hash: "a".repeat(64) }))
  const recordId = await sha256Base64Url(record); objects.set(recordId, record)
  const entityContext = { ...context, indexId: `entity/${digest}/versions` }
  const root = await buildArchiveIndex(entityContext, [{ key: `ffffffffffffffff/${"a".repeat(64)}`, objectId: recordId }], store)
  const index = encoder.encode(canonicalizeJson({ kind: "workspace-history-entity-index", version: 1, entityId: entity, context: entityContext, root }))
  const indexId = await sha256Base64Url(index); objects.set(indexId, index)
  const catalogue = await buildArchiveIndex(context, [{ key: `entity/${digest}`, objectId: indexId }], store)
  const baseline = { signed: toBase64Url(encoder.encode(JSON.stringify({ payload: { workspaceId, historyEpoch, archive: { context, root: catalogue } } }))), document: "", objects: {} }
  const read = async (id: string) => objects.get(id)
  const result = await fetchArchivedEntityEvidence(baseline, entity, read, async () => {})
  expect(result.objects[recordId]).toBe(toBase64Url(record))
  objects.delete(recordId)
  await expect(fetchArchivedEntityEvidence(baseline, entity, read, async () => {})).rejects.toThrow(/unavailable/)
})

it("fetches only the authenticated baseline bootstrap paths and refuses missing evidence", async () => {
  const encoder = new TextEncoder(), objects = new Map<string, Uint8Array>()
  const store: ArchiveObjectStore = { read: async id => objects.get(id), write: async (id, bytes) => { objects.set(id, bytes) } }
  const context = { workspaceId: "board", historyEpoch: 1, indexId: "catalogue" }, head = "a".repeat(64)
  const records = await Promise.all(["control", "document", `change/${head}`].map(async key => {
    const bytes = encoder.encode(key), objectId = await sha256Base64Url(bytes); objects.set(objectId, bytes); return { key, objectId }
  }))
  const root = await buildArchiveIndex(context, records.sort((left, right) => left.key < right.key ? -1 : 1), store)
  const baseline = { signed: toBase64Url(encoder.encode(JSON.stringify({ payload: { workspaceId: "board", historyEpoch: 1,
    sourceHeads: [head], archive: { context, root } } }))), document: "document", objects: {} }
  const read = async (id: string) => objects.get(id)
  const evidence = await fetchWorkspaceHistoryBaselineEvidence(baseline, read, async () => {})
  for (const entry of records) expect(evidence.objects[entry.objectId]).toBeDefined()
  objects.delete(records[0]!.objectId)
  await expect(fetchWorkspaceHistoryBaselineEvidence(baseline, read, async () => {})).rejects.toThrow(/unavailable/)
})

it("reads a located encrypted object only for the admitted archive routing context", async () => {
  const encoder = new TextEncoder(), scope = { scopeId: "scope", keyEpoch: 1, key: new Uint8Array(32).fill(7) }
  const locatorContext = { workspaceId: "board", historyEpoch: 1, indexId: "archive-locators" }
  const binding = { workspaceId: "board", historyEpoch: 1, indexId: "catalogue", objectKind: "record" as const, partIndex: 0, partCount: 1 }
  const bytes = encoder.encode("original"), objectId = await sha256Base64Url(bytes)
  const data = await sealArchiveObject(scope, { ...binding, objectId }, bytes), objects = new Map<string, EncryptedArchiveObject>()
  objects.set(data.ciphertextId, data.object)
  const locator = await buildArchiveLocators(scope, locatorContext, [{ key: await archiveLocatorKey({ ...binding, objectId }), ciphertextId: data.ciphertextId }],
    { ensureCurrent: () => {}, write: async (target, value) => { const sealed = await sealArchiveObject(scope, target, value); objects.set(sealed.ciphertextId, sealed.object); return sealed } })
  const baselineId = "A".repeat(43)
  const baseline = { signed: toBase64Url(encoder.encode(JSON.stringify({ payload: { workspaceId: "board", historyEpoch: 1, baselineId,
    locatorRoot: locator, storage: { keyEpoch: scope.keyEpoch, authority: { scopeId: scope.scopeId } } } }))), document: "", objects: {} }
  const route = encodeWorkspaceArchiveRoute({ baseline, scopeId: scope.scopeId, keyEpoch: scope.keyEpoch, locator })
  expect(decodeWorkspaceArchiveRoute(baseline, route)).toEqual({ baselineId, scopeId: scope.scopeId, keyEpoch: scope.keyEpoch, locator })
  const runtime = new BrowserWorkspaceRuntime({ workspace: "board", config: {}, initialSnapshot: {}, handshake: () => ({}),
    connect: async () => { throw new Error("unexpected network") }, blobs: { async putStream() {}, async readRange() { return undefined } },
    storage: { async read() { return { revision: 1, bytes: "checkpoint" } }, async compareAndSet() { throw new Error("unexpected write") } },
    policy: { evaluateWorkspace(_config, _snapshot, _previous, json) {
      const request = JSON.parse(json) as { type: string }
      return JSON.stringify(request.type === "inspectHistoryLineage" ? { historyLineage: [baseline] } :
        { transferAllowed: true, historyBaselineId: baselineId, mirror: { archiveRoute: route } })
    } } })
  expect(await runtime.activeArchive()).toEqual({ baseline, route: decodeWorkspaceArchiveRoute(baseline, route) })
  expect(() => decodeWorkspaceArchiveRoute({ ...baseline, signed: toBase64Url(encoder.encode(JSON.stringify({ payload: { workspaceId: "other", historyEpoch: 1, baselineId } }))) }, route)).toThrow()
  const first = { ...decodeWorkspaceArchiveRoute(baseline, route), scopeId: "replacement" }
  const nextLocator = { ...locator, context: { ...locator.context, historyEpoch: 2 } }
  const second = { ...first, baselineId: "B".repeat(42) + "A", locator: nextLocator }
  const next = { ...baseline, signed: toBase64Url(encoder.encode(JSON.stringify({ payload: {
    workspaceId: "board", historyEpoch: 2, baselineId: second.baselineId, locatorRoot: nextLocator,
    storage: { keyEpoch: scope.keyEpoch, authority: { scopeId: second.scopeId } } } }))) }
  const extended = extendWorkspaceArchiveRoute([baseline], canonicalizeJson([first]), next)
  expect(workspaceArchiveAddresses([baseline, next], extended)).toEqual({ route: second, copies: [first, second] })
  expect(() => extendWorkspaceArchiveRoute([baseline], canonicalizeJson([{ ...first, locator: nextLocator }]), next)).toThrow()
  const download = async (id: string) => { const object = objects.get(id); if (!object) throw new Error("missing"); return object }
  const read = createLocatedWorkspaceArchiveReader({ baseline, scope, locator, download, ensureCurrent: () => {} })
  expect(await read(objectId, binding)).toEqual(bytes)
  expect(() => createLocatedWorkspaceArchiveReader({ baseline, scope, locator: { ...locator, context: { ...locator.context, workspaceId: "other" } },
    download, ensureCurrent: () => {} })).toThrow(/scope|context/i)
  let allowed = true
  const fenced = createLocatedWorkspaceArchiveReader({ baseline, scope, locator, download: async id => { const object = await download(id); allowed = false; return object },
    ensureCurrent: () => { if (!allowed) throw new Error("revoked") } })
  await expect(fenced(objectId, binding)).rejects.toThrow("revoked")
})

it("fetches the selected change and its original proof, and fails when the proof is unavailable", async () => {
  const objects = new Map<string, Uint8Array>(), encoder = new TextEncoder()
  const store: ArchiveObjectStore = { read: async id => objects.get(id), write: async (id, bytes) => { objects.set(id, bytes) } }
  const context = { workspaceId: "board", historyEpoch: 1, indexId: "catalogue" }, hash = "a".repeat(64), entity = "item-1"
  const record = async (value: unknown) => { const bytes = encoder.encode(canonicalizeJson(value)), id = await sha256Base64Url(bytes); objects.set(id, bytes); return id }
  const child = (indexId: string) => ({ ...context, indexId })
  const proof = await writeArchiveBytes(child("source-proof/0000000000000000"), [encoder.encode("signed proof")], store)
  const proofId = await record(proof)
  const authorizations = await buildArchiveIndex(child(`change/${hash}/authorizations`), [{ key: "0000000000000000", objectId: proofId }], store)
  const bytes = await writeArchiveBytes(child(`change/${hash}/bytes`), [encoder.encode("original change")], store)
  const dependencies = await writeArchiveBytes(child(`change/${hash}/dependencies`), [encoder.encode("[]")], store)
  const changeId = await record({ bytes, dependencies, authorizations })
  const digest = await sha256Base64Url(encoder.encode(entity)), key = `entity/${digest}`
  const versions = child(`${key}/versions`), versionId = await record({ hash })
  const root = await buildArchiveIndex(versions, [{ key: `ffffffffffffffff/${hash}`, objectId: versionId }], store)
  const indexId = await record({ kind: "workspace-history-entity-index", version: 1, entityId: entity, context: versions, root })
  const catalogue = await buildArchiveIndex(context, [{ key: `change/${hash}`, objectId: changeId }, { key, objectId: indexId }], store)
  const baseline = { signed: toBase64Url(encoder.encode(JSON.stringify({ payload: { workspaceId: context.workspaceId, historyEpoch: context.historyEpoch, archive: { context, root: catalogue } } }))), document: "", objects: {} }
  const read = async (id: string) => objects.get(id)
  const evidence = await fetchArchivedEntityEvidence(baseline, entity, read, async () => {}, hash)
  expect(evidence.objects[proofId]).toBeDefined()
  const staged = new Set<string>()
  await copyWorkspaceArchive(baseline, read, async binding => { staged.add(binding.objectId) })
  expect(staged).toEqual(new Set(objects.keys()))
  objects.delete(proofId)
  await expect(copyWorkspaceArchive(baseline, read, async () => {})).rejects.toThrow(/unavailable/)
  await expect(fetchArchivedEntityEvidence(baseline, entity, read, async () => {}, hash)).rejects.toThrow(/unavailable/)
})

it("rejects an oversized bootstrap document before fetching archive objects", async () => {
  const context = { workspaceId: "board", historyEpoch: 1, indexId: "catalogue" }
  const objects = new Map<string, Uint8Array>()
  const root = await buildArchiveIndex(context, [{ key: "control", objectId: "A".repeat(43) }],
    { read: async id => objects.get(id), write: async (id, bytes) => { objects.set(id, bytes) } })
  const baseline = { signed: toBase64Url(new TextEncoder().encode(JSON.stringify({ payload: {
    workspaceId: "board", historyEpoch: 1, sourceHeads: [], archive: { context, root },
  } }))), document: toBase64Url(new Uint8Array(32)), objects: {} }
  let downloads = 0
  await expect(fetchWorkspaceHistoryBaselineEvidence(baseline, async () => { downloads++; return undefined }, async () => {}, 16))
    .rejects.toThrow(/budget|bound/i)
  expect(downloads).toBe(0)
})
