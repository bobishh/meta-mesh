import { readFile } from "node:fs/promises"
import { expect, it } from "vitest"
import * as policy from "../../mesh-transport/wasm/policy/meta_mesh_policy"
import * as transport from "../../mesh-transport/transport-wasm/meta_mesh"
import { createBlobDescriptor } from "./index"

it("verifies a BLAKE3 range through the shipped Rust policy WASM", async () => {
  const wasm = await readFile(new URL("../../mesh-transport/wasm/policy/meta_mesh_policy_bg.wasm", import.meta.url))
  policy.initSync({ module: wasm })
  const bytes = new TextEncoder().encode("a short blob fits one Bao leaf")
  const descriptor = await createBlobDescriptor(bytes, "leaf", "text/plain")
  expect(policy.decodeBlobChunkProof(descriptor, 0n, bytes)).toEqual(bytes)
  policy.verifyBlobOutboardChunk(descriptor, 0n, bytes, new Uint8Array())
  bytes[0] ^= 1
  expect(() => policy.decodeBlobChunkProof(descriptor, 0n, bytes)).toThrow()
  expect(() => policy.verifyBlobOutboardChunk(descriptor, 0n, bytes, new Uint8Array())).toThrow()
})

it("ships the incremental stream read and flat Iroh blob descriptor together", async () => {
  const wasm = await readFile(new URL("../../mesh-transport/transport-wasm/meta_mesh_bg.wasm", import.meta.url))
  transport.initSync({ module: wasm })
  expect(typeof transport.BrowserStream.prototype.readSome).toBe("function")
  const bytes = new Uint8Array([5, 6, 7])
  const engine = new transport.WasmBlobEngine()
  try {
    expect(engine.createBlob(bytes, "leaf", "text/plain")).toEqual(await createBlobDescriptor(bytes, "leaf", "text/plain"))
  } finally {
    engine.free()
  }
})
