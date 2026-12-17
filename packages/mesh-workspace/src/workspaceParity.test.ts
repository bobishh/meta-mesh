import { readFile } from "node:fs/promises"
import { resolve } from "node:path"
import { pathToFileURL } from "node:url"
import { IDBFactory } from "fake-indexeddb"
import { expect, it } from "vitest"
import { BrowserWorkspaceRuntime, IndexedDbWorkspaceCheckpoints, type WorkspacePolicy } from "./browserRuntime"

const nativeFixture = process.env.MESH_WORKSPACE_PARITY_FIXTURE
const loadWasm = async () => {
  const directory = resolve("dist/workspace-parity-wasm")
  const wasm = await import(/* @vite-ignore */ pathToFileURL(resolve(directory, "meta_mesh_policy.js")).href) as WorkspacePolicy & {
    default(input: { module_or_path: Buffer }): Promise<unknown>
  }
  await wasm.default({ module_or_path: await readFile(resolve(directory, "meta_mesh_policy_bg.wasm")) })
  return wasm
}

it.skipIf(!nativeFixture)("the same event sequence yields identical checkpoint, effects and rejections on native and WASM", async () => {
  const { input, results } = JSON.parse(await readFile(nativeFixture!, "utf8"))
  const wasm = await loadWasm()
  let checkpoint: string | undefined
  for (const [index, step] of input.steps.entries()) {
    const actual = JSON.parse(await wasm.evaluateWorkspace(JSON.stringify(input.config), JSON.stringify(input.snapshot),
      checkpoint, JSON.stringify(step.request), step.time))
    expect(actual).toEqual(results[index])
    checkpoint = actual.checkpoint
  }
  expect(results[0].state).toBe("from peer")
  expect(results[2].state).toBe("offline")
  expect(results[3].effects.map((effect: { type: string }) => effect.type)).toContain("putObject")
  expect(results[4].rejection).toBe("Missing required text")
})

it.skipIf(!nativeFixture)("two browser tabs commit one incoming batch and reopen the same admitted state", async () => {
  const { input } = JSON.parse(await readFile(nativeFixture!, "utf8"))
  const policy = await loadWasm()
  const indexedDB = new IDBFactory()
  const db = await new Promise<IDBDatabase>((resolveOpen, reject) => {
    const request = indexedDB.open("workspace-tests", 1)
    request.onupgradeneeded = () => request.result.createObjectStore("workspaces")
    request.onsuccess = () => resolveOpen(request.result)
    request.onerror = () => reject(request.error)
  })
  try {
    const projected: string[] = []
    const journal = new IndexedDbWorkspaceCheckpoints(db, "workspaces", input.snapshot.workspaceId)
    const make = () => new BrowserWorkspaceRuntime<string>({
      policy, workspace: input.snapshot.workspaceId, config: input.config, initialSnapshot: input.snapshot,
      clock: () => input.steps[0].time,
      storage: journal,
      blobs: { async putStream() {}, async readRange() { return undefined } },
      connect: async () => { throw new Error("Unscheduled peer connection") },
      handshake: () => input.steps[0].request.event.handshake,
      onProjection: state => projected.push(state),
    })
    await Promise.all([make().dispatch(input.steps[0].request.event), make().dispatch(input.steps[0].request.event)])
    expect(projected).toEqual(["from peer"])
    const runtime = make()
    expect(await runtime.projection()).toBe("from peer")
    const saved = await journal.read()
    const { endpoint, handshake } = input.steps[0].request.event
    await expect(runtime.verifyPeerRoute(endpoint, handshake.peer)).resolves.toEqual({
      person: handshake.peer.advertisement.payload.personId, device: handshake.peer.advertisement.payload.deviceId,
      member: handshake.peer,
    })
    await expect(runtime.verifyPeerRoute("another-endpoint", handshake.peer)).rejects.toThrow(/endpoint/i)
    expect(await journal.read()).toEqual(saved)
    const verified = JSON.parse(await policy.evaluateWorkspace(JSON.stringify(input.config), "null", saved?.bytes,
      JSON.stringify({ type: "verifyPeerAccess", endpoint, handshake }), input.steps[0].time))
    expect(verified.peerDevice).toBe(handshake.peer.advertisement.payload.deviceId)
    expect(verified).not.toHaveProperty("checkpoint")
    expect(verified).not.toHaveProperty("state")
  } finally { db.close() }
})

it.skipIf(!nativeFixture)("retained signed history opens in the browser without replaying the old transport", async () => {
  const { input, results } = JSON.parse(await readFile(nativeFixture!, "utf8"))
  const policy = await loadWasm()
  const { snapshot, proofs } = JSON.parse(results[0].checkpoint).replica
  const options = {
    policy, workspace: snapshot.workspaceId, config: input.config, initialSnapshot: snapshot,
    clock: () => input.steps[0].time,
    storage: { async read() { return undefined }, async compareAndSet() { return false } },
    blobs: { async putStream() {}, async readRange() { return undefined } },
    connect: async () => { throw new Error("Unscheduled peer connection") },
    handshake: () => input.steps[0].request.event.handshake,
  }
  const browser = new BrowserWorkspaceRuntime<string>({ ...options, initialProofs: proofs })
  expect(await browser.projection()).toBe("from peer")
  const incomplete = new BrowserWorkspaceRuntime<string>({ ...options, initialProofs: [] })
  await expect(incomplete.projection()).rejects.toBe("Workspace import requires fully admitted signed history")
})
