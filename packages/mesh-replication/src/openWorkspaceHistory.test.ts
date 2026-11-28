import { describe, expect, it } from "vitest"
import * as A from "@automerge/automerge"
import { openWorkspaceControlGraph } from "./openWorkspaceHistory"

const record = (...workspaceHeads: string[]) => ({ payload: { workspaceHeads } })

describe("control frontiers of an open workspace", () => {
  it("preserves historical-owner ancestry across branches and omits unknown control heads", () => {
    const base = A.from({ title: "Board" })
    const left = A.change(A.clone(base), d => { d.title = "left" })
    const right = A.change(A.clone(base), d => { d.title = "right" })
    const later = A.change(left, d => { d.title = "later" })
    const doc = A.merge(later, right)
    const [before] = A.getHeads(left), [concurrent] = A.getHeads(right), [transfer] = A.getHeads(later)
    const unknown = "f".repeat(64)
    expect(openWorkspaceControlGraph(doc, {
      ownershipTransfers: [record(transfer)], revocations: [record(before), record(concurrent), record(unknown)],
      departures: [{ record: record(concurrent) }],
    })).toEqual({ [transfer]: [before], [before]: [], [concurrent]: [] })
    expect(openWorkspaceControlGraph(A.view(doc, [before]), { deviceRevocations: [{record: record(transfer)}] })).toEqual({})
  })
})
