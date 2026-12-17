import type { MeshStream } from "@meta-uber/mesh-transport"
import { canonicalizeJson, fromBase64Url, sha256Base64Url, toBase64Url } from "@meta-uber/mesh-identity"
import { readArchiveBytes, readArchiveIndex, validateArchiveObjectId, type ArchiveBytesReference, type ArchiveIndexRoot, type ArchiveObjectReadBinding, type ArchiveObjectStore,
  type ArchiveTreeContext } from "@meta-uber/mesh-replication/history-archive"
import type { WorkspaceHistoryBaseline } from "./browserRuntime"
import { captureArchiveLocatorRoot, createLocatedArchiveStore, type ArchiveLocatorRoot } from "@meta-uber/mesh-replication/history-archive-locators"
import { captureArchiveEncryptionScope, type ArchiveEncryptionScope, type EncryptedArchiveObject } from "@meta-uber/mesh-replication/history-archive-crypto"

export type WorkspaceArchiveRead = (id: string, binding: ArchiveObjectReadBinding, maximumBytes?: number) => Promise<Uint8Array | undefined>

/** Fetch bounded original bootstrap paths; WorkspaceEngine verifies the signed baseline before activation. */
export async function fetchWorkspaceHistoryBaselineEvidence(baseline: WorkspaceHistoryBaseline, read: WorkspaceArchiveRead,
  ensureCurrent: () => Promise<void>, maximumEvidenceBytes?: number): Promise<WorkspaceHistoryBaseline> {
  if (maximumEvidenceBytes !== undefined && (!Number.isSafeInteger(maximumEvidenceBytes) || maximumEvidenceBytes < 0)) {
    throw new Error("Invalid archive bootstrap evidence budget")
  }
  const budget = maximumEvidenceBytes ?? 64 * 1024 * 1024
  const encodedSize = (value: string) => {
    if (typeof value !== "string" || value.length % 4 === 1 || !/^[A-Za-z0-9_-]*$/.test(value)) {
      throw new Error("Invalid archive bootstrap encoding")
    }
    return Math.floor(value.length * 3 / 4)
  }
  let total = maximumEvidenceBytes === undefined ? 0 :
    encodedSize(baseline.signed) + encodedSize(baseline.document) +
      Object.values(baseline.objects).reduce((sum, encoded) => sum + encodedSize(encoded), 0)
  if (total > budget) throw new Error("Archive bootstrap evidence exceeds its budget")
  const signed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(baseline.signed))) as {
    payload?: { workspaceId?: unknown; historyEpoch?: unknown; sourceHeads?: unknown;
      archive?: { context?: ArchiveTreeContext; root?: ArchiveIndexRoot; sourceGenesis?: unknown } }
  }
  const payload = signed.payload, context = payload?.archive?.context, root = payload?.archive?.root
  if (!context || !root || context.workspaceId !== payload?.workspaceId || context.historyEpoch !== payload.historyEpoch ||
      context.indexId !== "catalogue" || !Array.isArray(payload.sourceHeads) || payload.sourceHeads.length > 256 ||
      !payload.sourceHeads.every(hash => typeof hash === "string" && /^[a-f0-9]{64}$/.test(hash)) ||
      payload.archive?.sourceGenesis !== undefined && (typeof payload.archive.sourceGenesis !== "string" || !/^[a-f0-9]{64}$/.test(payload.archive.sourceGenesis))) {
    throw new Error("Invalid archive bootstrap context")
  }
  const objects = { ...baseline.objects }, retained = new Map<string, Uint8Array>()
  const store: ArchiveObjectStore = {
    async read(id, maximum, binding) {
      await ensureCurrent()
      let bytes = retained.get(id)
      if (!bytes) {
        if (!binding || maximum > 64 * 1024) throw new Error("Invalid archive bootstrap read")
        const alreadyRetained = objects[id] !== undefined
        const remaining = budget - total
        if (!alreadyRetained && remaining <= 0) throw new Error("Archive bootstrap evidence exceeds its budget")
        bytes = alreadyRetained ? fromBase64Url(objects[id]!) : await read(id, binding, Math.min(maximum, remaining))
        await ensureCurrent()
        if (!(bytes instanceof Uint8Array)) throw new Error("Archive bootstrap evidence is unavailable")
        if (bytes.length > maximum || await sha256Base64Url(bytes) !== id) throw new Error("Archive bootstrap evidence failed verification")
        if (maximumEvidenceBytes === undefined || !alreadyRetained) total += bytes.length
        if (total > budget || retained.size >= 16_384) throw new Error("Archive bootstrap evidence exceeds its bound")
        bytes = bytes.slice(); retained.set(id, bytes); objects[id] = toBase64Url(bytes)
      }
      if (bytes.length > maximum) throw new Error("Archive bootstrap object exceeds its bound")
      return bytes.slice()
    },
    async write() { throw new Error("Archive bootstrap cannot write") },
  }
  const heads = [...new Set([...payload.sourceHeads, ...(typeof payload.archive?.sourceGenesis === "string" ? [payload.archive.sourceGenesis] : [])])]
  for (const key of ["control", "document", ...heads.map(hash => `change/${hash}`)]) {
    const page = await readArchiveIndex(context, root, store, { prefix: key, limit: 2 })
    const entry = page.entries.find(value => value.key === key)
    if (!entry || !await store.read(entry.objectId, 64 * 1024, { ...context, objectKind: "record", partIndex: 0, partCount: 1 })) {
      throw new Error("Archive bootstrap evidence is unavailable")
    }
  }
  await ensureCurrent()
  return { ...baseline, objects }
}

export type WorkspaceArchiveRoute = { baselineId: string; scopeId: string; keyEpoch: number; locator: ArchiveLocatorRoot }

function archiveRoute(baseline: WorkspaceHistoryBaseline, route: WorkspaceArchiveRoute): WorkspaceArchiveRoute {
  const signed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(baseline.signed))) as {
    payload?: { baselineId?: unknown; workspaceId?: unknown; historyEpoch?: unknown; locatorRoot?: unknown;
      storage?: { keyEpoch?: unknown; authority?: { scopeId?: unknown } } }
  }
  const locator = captureArchiveLocatorRoot(route.locator)
  validateArchiveObjectId(route.baselineId)
  if (signed.payload?.baselineId !== route.baselineId || typeof route.scopeId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(route.scopeId) ||
      !Number.isSafeInteger(route.keyEpoch) || route.keyEpoch < 1 || locator.context.workspaceId !== signed.payload.workspaceId ||
      locator.context.historyEpoch !== signed.payload.historyEpoch || locator.context.indexId !== "archive-locators" ||
      canonicalizeJson(signed.payload.locatorRoot) !== canonicalizeJson(locator) || signed.payload.storage?.keyEpoch !== route.keyEpoch ||
      signed.payload.storage?.authority?.scopeId !== route.scopeId) {
    throw new Error("Archive route does not match the baseline")
  }
  return { baselineId: route.baselineId, scopeId: route.scopeId, keyEpoch: route.keyEpoch, locator }
}

export function encodeWorkspaceArchiveRoute(input: { baseline: WorkspaceHistoryBaseline; scopeId: string; keyEpoch: number; locator: ArchiveLocatorRoot }): string {
  const signed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(input.baseline.signed))) as { payload?: { baselineId?: unknown } }
  if (typeof signed.payload?.baselineId !== "string") throw new Error("Archive baseline ID is unavailable")
  return canonicalizeJson(archiveRoute(input.baseline, { baselineId: signed.payload.baselineId, scopeId: input.scopeId,
    keyEpoch: input.keyEpoch, locator: input.locator }))
}

export function decodeWorkspaceArchiveRoute(baseline: WorkspaceHistoryBaseline, encoded: string): WorkspaceArchiveRoute {
  if (typeof encoded !== "string" || encoded.length > 64 * 1024) throw new Error("Invalid archive route")
  const value = JSON.parse(encoded) as WorkspaceArchiveRoute
  if (!value || Object.keys(value).sort().join() !== "baselineId,keyEpoch,locator,scopeId" || canonicalizeJson(value) !== encoded) {
    throw new Error("Invalid archive route")
  }
  return archiveRoute(baseline, value)
}

/** Original addresses are attested by the baseline. A copied address is only a
 * transport hint in the new mirror. It cannot change the signed catalogue. */
export function originalArchiveRoute(baseline: WorkspaceHistoryBaseline) {
  const { payload } = JSON.parse(new TextDecoder().decode(fromBase64Url(baseline.signed))) as {
    payload: { baselineId: string; storage?: { authority: { scopeId: string }; keyEpoch: number }; locatorRoot?: ArchiveLocatorRoot }
  }
  if (!payload.storage || !payload.locatorRoot) return undefined
  return archiveRoute(baseline, { baselineId: payload.baselineId, locator: payload.locatorRoot,
    scopeId: payload.storage.authority.scopeId, keyEpoch: payload.storage.keyEpoch })
}

/** Preserve the addresses of earlier generations when compacting a replacement mirror. */
export function extendWorkspaceArchiveRoute(lineage: WorkspaceHistoryBaseline[], prior: string | undefined, next: WorkspaceHistoryBaseline) {
  const route = originalArchiveRoute(next)
  if (!route) throw new Error("Missing covered archive locator")
  if (!prior?.startsWith("[")) return canonicalizeJson(route)
  const { copies } = workspaceArchiveAddresses(lineage, prior)
  if (!copies || copies[0]!.scopeId !== route.scopeId) throw new Error("Archive mirror changed during publication")
  return canonicalizeJson([...copies, route])
}

export function workspaceArchiveAddresses(lineage: WorkspaceHistoryBaseline[], encoded: string) {
  if (!encoded.startsWith("[")) return { route: decodeWorkspaceArchiveRoute(lineage.at(-1)!, encoded) }
  const copies = JSON.parse(encoded) as WorkspaceArchiveRoute[]
  if (encoded.length > 256 * 1024 || copies.length !== lineage.length || !copies.length ||
    canonicalizeJson(copies) !== encoded) throw new Error("Invalid archive address list")
  for (const [index, copy] of copies.entries()) {
    const original = originalArchiveRoute(lineage[index]!)
    const locator = captureArchiveLocatorRoot(copy.locator)
    if (!original || copy.baselineId !== original.baselineId || copy.scopeId !== copies[0]!.scopeId ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(copy.scopeId) || !Number.isSafeInteger(copy.keyEpoch) || copy.keyEpoch < 1 ||
      canonicalizeJson(locator.context) !== canonicalizeJson(original.locator.context) ||
      locator.root.count !== original.locator.root.count) throw new Error("Copied archive does not match the signed lineage")
  }
  return { route: copies.at(-1)!, copies }
}

/** Route encrypted objects for an admitted baseline; WorkspaceEngine still verifies the signed lineage and catalogue. */
export function createLocatedWorkspaceArchiveReader(input: { baseline: WorkspaceHistoryBaseline; scope: ArchiveEncryptionScope;
  locator: ArchiveLocatorRoot; download(id: string, maximumBytes?: number): Promise<EncryptedArchiveObject>; ensureCurrent(): void | Promise<void> }): WorkspaceArchiveRead {
  const signed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(input.baseline.signed))) as {
    payload?: { workspaceId?: unknown; historyEpoch?: unknown }
  }
  const locator = captureArchiveLocatorRoot(input.locator), scope = captureArchiveEncryptionScope(input.scope)
  if (typeof signed.payload?.workspaceId !== "string" || !Number.isSafeInteger(signed.payload.historyEpoch) ||
      locator.context.workspaceId !== signed.payload.workspaceId || locator.context.historyEpoch !== signed.payload.historyEpoch ||
      locator.context.indexId !== "archive-locators") throw new Error("Archive locator scope does not match the baseline")
  const store = createLocatedArchiveStore(scope, locator, { download: input.download, ensureCurrent: input.ensureCurrent })
  return async (id, binding, maximumBytes) => {
    if (binding.workspaceId !== locator.context.workspaceId || binding.historyEpoch !== locator.context.historyEpoch) {
      throw new Error("Archive object context does not match the baseline")
    }
    return store.read(id, maximumBytes ?? 256 * 1024, binding)
  }
}

/** Fetch bounded index evidence; WorkspaceEngine must verify the returned baseline before exposing results. */
export async function fetchArchivedEntityEvidence(baseline: WorkspaceHistoryBaseline, entity: string,
  read: WorkspaceArchiveRead, ensureCurrent: () => Promise<void>, selectedHash?: string): Promise<WorkspaceHistoryBaseline> {
  if (!entity || entity.length > 1024 || entity.includes("\0")) throw new Error("Invalid archived entity")
  const envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64Url(baseline.signed))) as {
    payload?: { workspaceId?: unknown; historyEpoch?: unknown; archive?: { context?: ArchiveTreeContext; root?: ArchiveIndexRoot } }
  }
  const payload = envelope.payload, context = payload?.archive?.context, root = payload?.archive?.root
  if (!context || !root || context.workspaceId !== payload?.workspaceId || context.historyEpoch !== payload.historyEpoch || context.indexId !== "catalogue") {
    throw new Error("Invalid archive catalogue routing")
  }
  const objects = { ...baseline.objects }, retained = new Map<string, Uint8Array>()
  let total = 0
  const store: ArchiveObjectStore = {
    async read(id, max, binding) {
      await ensureCurrent()
      let bytes = retained.get(id)
      if (!bytes) {
        if (!binding) throw new Error("Archive object binding is unavailable")
        const local = objects[id]
        bytes = local === undefined ? await read(id, binding) : fromBase64Url(local)
        await ensureCurrent()
        if (!(bytes instanceof Uint8Array)) throw new Error("Archive object is unavailable")
        if (bytes.length > max || await sha256Base64Url(bytes) !== id) throw new Error("Archive object failed verification")
        total += bytes.length
        if (retained.size >= 42_048 || total > 64 * 1024 * 1024) throw new Error("Archive index exceeds its read budget")
        bytes = bytes.slice(); retained.set(id, bytes); objects[id] = toBase64Url(bytes)
      }
      if (bytes.length > max) throw new Error("Archive object exceeds its bound")
      return bytes.slice()
    },
    async write() { throw new Error("Archive queries cannot write") },
  }
  const digest = await sha256Base64Url(new TextEncoder().encode(entity)), key = `entity/${digest}`
  const found = await readArchiveIndex(context, root, store, { prefix: key, limit: 2 })
  const entry = found.entries.find(item => item.key === key)
  if (!entry) throw new Error("Archived entity index is unavailable")
  const raw = await store.read(entry.objectId, 64 * 1024, { ...context, objectKind: "record", partIndex: 0, partCount: 1 })
  if (!raw) throw new Error("Archived entity index is unavailable")
  const index = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as {
    kind?: unknown; version?: unknown; entityId?: unknown; context?: ArchiveTreeContext; root?: ArchiveIndexRoot
  }
  const expected = { ...context, indexId: `${key}/versions` }
  if (index.kind !== "workspace-history-entity-index" || index.version !== 1 || index.entityId !== entity ||
      canonicalizeJson(index.context) !== canonicalizeJson(expected) || !index.root) throw new Error("Invalid archived entity index")
  let after: string | undefined, count = 0
  do {
    const page = await readArchiveIndex(expected, index.root, store, { after, limit: 128 })
    for (const version of page.entries) {
      if (!/^[a-f0-9]{16}\/[a-f0-9]{64}$/.test(version.key)) throw new Error("Invalid archived entity version key")
      if (!await store.read(version.objectId, 64 * 1024, { ...context, objectKind: "record", partIndex: 0, partCount: 1 })) throw new Error("Archive object is unavailable")
      if (++count > 20_000) throw new Error("Archived entity index exceeds its bound")
    }
    after = page.nextAfter ?? undefined
  } while (after !== undefined)
  if (selectedHash !== undefined) {
    if (!/^[a-f0-9]{64}$/.test(selectedHash)) throw new Error("Invalid archived change hash")
    const queue = [selectedHash], seen = new Set<string>()
    const record = async (id: string) => {
      const bytes = await store.read(id, 64 * 1024, { ...context, objectKind: "record", partIndex: 0, partCount: 1 })
      if (!bytes) throw new Error("Archive record is unavailable")
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Record<string, unknown>
    }
    const collect = async (indexId: string, value: unknown): Promise<Uint8Array> => {
      const parts: Uint8Array[] = []
      for await (const part of await readArchiveBytes({ ...context, indexId }, value as ArchiveBytesReference, store)) parts.push(part)
      const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
      let offset = 0
      for (const part of parts) { bytes.set(part, offset); offset += part.length }
      return bytes
    }
    while (queue.length) {
      const hash = queue.pop()!
      if (seen.has(hash)) continue
      if (!/^[a-f0-9]{64}$/.test(hash) || seen.size >= 20_000) throw new Error("Archived dependency closure exceeds its bound")
      seen.add(hash)
      const changeKey = `change/${hash}`
      const found = await readArchiveIndex(context, root, store, { prefix: changeKey, limit: 2 })
      const change = found.entries.find(item => item.key === changeKey)
      if (!change) throw new Error("Archived change is unavailable")
      const captured = await record(change.objectId)
      await collect(`change/${hash}/bytes`, captured.bytes)
      const encoded = await collect(`change/${hash}/dependencies`, captured.dependencies)
      const dependencies = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(encoded)) as unknown
      if (!Array.isArray(dependencies) || !dependencies.every(value => typeof value === "string")) throw new Error("Invalid archived dependencies")
      queue.push(...dependencies)
      const proofContext = { ...context, indexId: `change/${hash}/authorizations` }
      let next: string | undefined
      do {
        const page = await readArchiveIndex(proofContext, captured.authorizations as ArchiveIndexRoot, store, { after: next, limit: 128 })
        for (const proof of page.entries) {
          if (!/^[a-f0-9]{16}$/.test(proof.key)) throw new Error("Invalid archived authorization key")
          await collect(`source-proof/${proof.key}`, await record(proof.objectId))
        }
        next = page.nextAfter ?? undefined
      } while (next !== undefined)
    }
  }
  await ensureCurrent()
  return { ...baseline, objects }
}

/** Walk the admitted catalogue. Neither the old encryption key nor its ciphertext crosses scopes. */
export async function copyWorkspaceArchive(baseline: WorkspaceHistoryBaseline, read: WorkspaceArchiveRead,
  stage: (binding: ArchiveObjectReadBinding & { objectId: string }, bytes: Uint8Array) => Promise<void>) {
  const { payload } = JSON.parse(new TextDecoder().decode(fromBase64Url(baseline.signed))) as {
    payload: { workspaceId: string; historyEpoch: number; archive: { context: ArchiveTreeContext; root: ArchiveIndexRoot } }
  }
  const { context, root } = payload.archive
  if (context.workspaceId !== payload.workspaceId || context.historyEpoch !== payload.historyEpoch ||
    context.indexId !== "catalogue") throw new Error("Invalid archive catalogue")
  const store: ArchiveObjectStore = {
    async read(id, maximum, binding) {
      if (!binding) throw new Error("Missing archive binding")
      const bytes = await read(id, binding, maximum)
      if (!bytes || bytes.length > maximum || await sha256Base64Url(bytes) !== id) throw new Error("Archive object unavailable or corrupt")
      await stage({ ...binding, objectId: id }, bytes)
      return bytes
    },
    async write() { throw new Error("Archive source is immutable") },
  }
  async function* records(indexId: string, index: ArchiveIndexRoot) {
    let after: string | undefined
    do {
      const page = await readArchiveIndex({ ...context, indexId }, index, store, { after, limit: 128 })
      for (const { key, objectId } of page.entries) {
        const bytes = await store.read(objectId, 65536, { ...context, objectKind: "record", partIndex: 0, partCount: 1 })
        yield { key, value: JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown> }
      }
      after = page.nextAfter ?? undefined
    } while (after !== undefined)
  }
  async function parts(indexId: string, reference: unknown) {
    for await (const _part of await readArchiveBytes({ ...context, indexId }, reference as ArchiveBytesReference, store)) {
      // The store stages each verified part without buffering the whole value.
    }
  }
  for await (const { key, value } of records("catalogue", root)) {
    if (key.startsWith("change/")) {
      await parts(`${key}/bytes`, value.bytes)
      await parts(`${key}/dependencies`, value.dependencies)
      for await (const proof of records(`${key}/authorizations`, value.authorizations as ArchiveIndexRoot)) {
        await parts(`source-proof/${proof.key}`, proof.value)
      }
    } else if (key.startsWith("entity/")) {
      for await (const _version of records(`${key}/versions`, value.root as ArchiveIndexRoot)) {
        // Versions reference the original catalogue records.
      }
    } else await parts(`source-${key}`, value)
  }
  return { ...context, objectId: root.objectId, objectKind: "page" as const, partIndex: 0, partCount: 1 }
}

const peerObjectLimit = 256 * 1024

/** One bounded, content-addressed object per authenticated archive stream. */
export function requestPeerArchiveObject(baselineId: string, objectId: string) {
  validateArchiveObjectId(baselineId)
  validateArchiveObjectId(objectId)
  return async (open: () => Promise<MeshStream>) => {
    const stream = await open()
    if (!stream.readRaw) throw new Error("Peer archive requires bounded raw streams")
    await stream.send(new TextEncoder().encode(`${baselineId}:${objectId}`))
    await stream.closeSend()
    const reply = await stream.readRaw(peerObjectLimit + 1)
    if (reply.length === 1 && reply[0] === 0) return
    const bytes = reply.subarray(1)
    if (reply[0] !== 1 || bytes.length > peerObjectLimit || await sha256Base64Url(bytes) !== objectId) {
      throw new Error("Peer archive object failed integrity validation")
    }
    return bytes
  }
}

/** Only an admitted baseline for this workspace can address a locally retained object. */
export async function servePeerArchiveObject(workspace: string, lineage: readonly WorkspaceHistoryBaseline[], frame: Uint8Array,
  read: (baselineId: string, objectId: string) => Promise<Uint8Array | undefined>, stream: Pick<MeshStream, "send" | "closeSend">) {
  const decoder = new TextDecoder("utf-8", { fatal: true })
  const ids = decoder.decode(frame).split(":")
  if (ids.length !== 2) throw new Error("Invalid peer archive request")
  const [baselineId, objectId] = ids
  validateArchiveObjectId(baselineId)
  validateArchiveObjectId(objectId)
  const admitted = lineage.some(baseline => {
    const { payload } = JSON.parse(decoder.decode(fromBase64Url(baseline.signed)))
    return payload.workspaceId === workspace && payload.baselineId === baselineId
  })
  const bytes = admitted ? await read(baselineId, objectId) : undefined
  if (bytes && bytes.length > peerObjectLimit) throw new Error("Peer archive object exceeds its bound")
  const reply = new Uint8Array(1 + (bytes?.length ?? 0))
  if (bytes) { reply[0] = 1; reply.set(bytes, 1) }
  await stream.send(reply)
  await stream.closeSend()
}
