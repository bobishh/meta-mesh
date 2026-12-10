import { once } from "node:events"
import { spawn } from "node:child_process"
import { createHmac } from "node:crypto"
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { setTimeout as delay } from "node:timers/promises"
import { expect, it } from "vitest"
import { discoverRustyService, getRustyBlobChunk } from "@meta-uber/mesh-replication"
import { BLOB_CHUNK_BYTES, createBlobDescriptor, deriveRustyBlobChunk, RustyBlobStore, RustyBlobReader,
  rustyBlobChunkObjects, type BlobStorage } from "./index"

const binary = process.env.MESH_RUSTY_BINARY

it.skipIf(!binary)("a cold reader seeks through real Rusty and rejects substituted ciphertext", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mesh-blob-chunks-"))
  const scopeId = "workspace-test"
  const scope = join(directory, "scopes", scopeId)
  const seed = new Uint8Array(32).fill(41)
  const readToken = "r".repeat(43)
  const writeToken = "w".repeat(43)
  const mac = (token: string) => createHmac("sha256", seed).update(`storage/${scopeId}\0${token}`).digest("base64url")
  await mkdir(join(scope, "objects"), { recursive: true })
  await writeFile(join(directory, "service-key"), seed, { mode: 0o600 })
  await writeFile(join(scope, "policy.json"), JSON.stringify({
    revision: 1, minimumWriterVersion: 2, readMac: mac(readToken), writeMac: mac(writeToken), revoked: false,
  }))
  const probe = createServer().listen(0, "127.0.0.1")
  await once(probe, "listening")
  const address = probe.address()
  if (!address || typeof address === "string") throw new Error("Missing test address")
  await new Promise<void>((resolve, reject) => probe.close(error => error ? reject(error) : resolve()))
  const origin = `http://127.0.0.1:${address.port}`
  const child = spawn(binary!, [directory, `127.0.0.1:${address.port}`], {
    env: { ...process.env, RUSTY_PUBLIC_ORIGIN: origin, RUSTY_IDENTITY_AUTHORITY_ENFORCEMENT: "additive", RUSTY_LOG: "off" },
    stdio: ["ignore", "ignore", "inherit"],
  })
  const exited = once(child, "exit")
  try {
    let ready = false
    for (let attempt = 0; attempt < 30 && child.exitCode === null; attempt++) {
      if (await fetch(`${origin}/health`).then(response => response.ok, () => false)) { ready = true; break }
      await delay(50)
    }
    expect(ready).toBe(true)
    const discovery = await discoverRustyService(origin)
    const access = { origin, scopeId, servicePublicKey: discovery.servicePublicKey, readToken, writeToken, policyRevision: 1 }
    const source = Uint8Array.from({ length: 5 * BLOB_CHUNK_BYTES + 31 }, (_, index) => (index ^ (index >> 13)) & 255)
    const descriptor = await createBlobDescriptor(source, "sample", "application/octet-stream")
    const key = new Uint8Array(32).fill(19)
    const cache = new Map<string, Uint8Array>()
    const staging: BlobStorage = {
      async putStream(value, input) {
        const bytes = new Uint8Array(value.size)
        let offset = 0
        for await (const part of input) { bytes.set(part, offset); offset += part.length }
        expect(await createBlobDescriptor(bytes, value.name, value.mediaType)).toEqual(value)
        cache.set(value.blobId, bytes)
      },
      async readRange(value, offset, length) {
        const bytes = cache.get(value.blobId)
        if (bytes) return (async function* () { yield bytes.slice(offset, offset + length) })()
      },
    }
    const backend = rustyBlobChunkObjects(access)
    const store = new RustyBlobStore(key, backend, staging)
    await store.putStream(descriptor, (async function* () { yield source })())
    const requested: string[] = []
    const reader = new RustyBlobReader(key, async id => { requested.push(id); return backend.getObject(id) })
    const start = 4 * BLOB_CHUNK_BYTES - 15
    const read = async (target: RustyBlobReader) => {
      const result = []
      for await (const part of await target.readRange(descriptor, start, 30)) result.push(...part)
      return result
    }
    expect(await read(reader)).toEqual(Array.from(source.slice(start, start + 30)))
    const third = deriveRustyBlobChunk(key, descriptor, 3).objectId
    const fourth = deriveRustyBlobChunk(key, descriptor, 4).objectId
    expect(requested).toEqual([third, fourth])
    const ciphertext = (await backend.getObject(third))!
    await backend.putObject(third, ciphertext)
    const chunkEndpoint = `${origin}/v2/scopes/${scopeId}/blob-chunks/${third}`
    for (const writerVersion of [1, 2]) {
      const selected = await fetch(`${chunkEndpoint}?writerVersion=${writerVersion}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${writeToken}`,
          "Content-Type": "application/octet-stream",
          "X-Rusty-Request-Id": "test-version-selector",
        },
        body: Uint8Array.from(ciphertext),
      })
      expect(selected.status).toBe(400)
      await selected.body?.cancel()
    }
    for (const [path, method] of [[`blobs/${third}`, "PUT"], ["blob-coverage", "POST"]]) {
      const removed = await fetch(`${origin}/v2/scopes/${scopeId}/${path}`, {
        method,
        headers: { Authorization: `Bearer ${writeToken}`, "Content-Type": "application/json" },
        body: "{}",
      })
      expect(removed.status).toBe(404)
      await removed.body?.cancel()
    }
    const corrupted = ciphertext.slice()
    corrupted[0] ^= 1
    await expect(backend.putObject(third, corrupted)).rejects.toMatchObject({ status: 409 })
    await expect(getRustyBlobChunk({ ...access, readToken: "x".repeat(43) }, third)).rejects.toMatchObject({ status: 403 })
    const replaced = new RustyBlobReader(key, async () => backend.getObject(fourth))
    await expect(read(replaced)).rejects.toThrow()
    const tampered = new RustyBlobReader(key, async () => corrupted)
    await expect(read(tampered)).rejects.toThrow()
    const response = await fetch(`${origin}/v2/scopes/${scopeId}/blob-chunks/${third}`, { headers: { Authorization: `Bearer ${readToken}` } })
    expect(response.headers.get("Cache-Control")).toContain("immutable")
    await response.body?.cancel()
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM")
    await exited
    await rm(directory, { recursive: true, force: true })
  }
}, 30_000)
