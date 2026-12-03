import { spawnSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import { dirname, resolve } from "node:path"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")
const forbidden = /^(iroh|tincanban)(?:-[\w-]+)? v/m
const result = spawnSync("cargo", [
  "tree",
  "--manifest-path", "Cargo.toml",
  "--locked",
  "--target", "wasm32-unknown-unknown",
  "-p", "meta-mesh-policy",
  "--edges", "features",
  "--prefix", "none",
], {
  cwd: root,
  encoding: "utf8",
  timeout: 90_000,
  maxBuffer: 16 * 1024 * 1024,
})

if (result.error) {
  throw new Error(`Could not verify policy dependency tree: ${result.error.message}`)
}
if (result.status !== 0) {
  process.stderr.write(result.stderr)
  throw new Error(`cargo tree failed with status ${result.status}`)
}
const dependency = forbidden.exec(result.stdout)?.[1]
if (dependency) {
  throw new Error(`Shared policy WASM dependency tree includes ${dependency}`)
}

process.stdout.write("Policy WASM dependency tree excludes Iroh and Tincanban.\n")
