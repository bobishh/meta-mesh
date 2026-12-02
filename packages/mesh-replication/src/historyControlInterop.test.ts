import { WasmStateCore } from "@meta-uber/mesh-transport/wasm"
import * as A from "@automerge/automerge"
import { openWorkspaceControlGraph } from "./openWorkspaceHistory"
import { expect, it, vi } from "vitest"
import { fromBase64Url } from "@meta-uber/mesh-identity"
import { meshRustRuntime } from "./runtime"
import fixture from "../fixtures/history-control-v2.json"

const cases = fixture.cases as Array<{
  name: string
  control: Record<string, unknown>
  document: string
  allowed: boolean
}>

it("Given original v2 control observations, when a v3 reader loads them, then retain original policy metadata and report the current compiled rules separately", () => {
  expect(fixture.policy).toBe("mesh-causal-admission@2")
  expect(WasmStateCore.causalAdmissionPolicyId()).toBe("mesh-causal-admission@4")
})

it.each(cases)("Given Native history control vector $name, when packaged policy WASM validates it, then match Native authorization", vector => {
  const snapshot = {
    ...vector.control,
    document: Array.from(fromBase64Url(vector.document)),
  }
  let allowed = true
  try {
    meshRustRuntime().state.admitWorkspaceChangeAuthorizations([], snapshot, [], 0)
  } catch {
    allowed = false
  }
  expect(allowed).toBe(vector.allowed)
})

it("Given workspace bytes in a Uint8Array, when packaged WASM verifies authority, then read the bytes directly", () => {
  const vector = cases.find(candidate => candidate.allowed)!
  const document = fromBase64Url(vector.document)
  const iterateBytes = vi.fn(document[Symbol.iterator].bind(document))
  Object.defineProperty(document, Symbol.iterator, { value: iterateBytes })
  const identity = vector.control.expectedCurrentOwner as { certificates: Array<{ payload: { deviceId: string } }> }
  const input = { identity, deviceId: identity.certificates[0]!.payload.deviceId,
    snapshot: { ...vector.control, document } }
  const policy = meshRustRuntime().state
  expect(policy.decideWorkspaceAccess(input, 0)).toBe("owner")
  expect(policy.admitWorkspaceChangeAuthorizations([], input.snapshot, [], 0)).toEqual([])
  expect(iterateBytes).not.toHaveBeenCalled()
})

it.each(cases)("Given Native history control vector $name, when an open document resolves its current owner, then preserve the full verifier's outcome", vector => {
  const bytes = fromBase64Url(vector.document)
  const doc = A.load(bytes)
  try {
    const identity = vector.control.expectedCurrentOwner as { certificates: Array<{ payload: { deviceId: string } }> }
    const input = { identity, deviceId: identity.certificates[0]!.payload.deviceId,
      snapshot: { ...vector.control, document: [] } }
    const policy = meshRustRuntime().state
    const full = () => policy.decideWorkspaceAccess({ ...input, snapshot: { ...vector.control, document: Array.from(bytes) } }, 0)
    const local = () => policy.decideOpenWorkspaceAccess(input, openWorkspaceControlGraph(doc, vector.control), 0)
    if (vector.allowed) expect(local()).toBe(full())
    else { expect(full).toThrow(); expect(local).toThrow() }
  } finally { A.free(doc) }
})
