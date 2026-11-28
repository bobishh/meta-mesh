import { getBackend, getHeads, type Doc } from "@automerge/automerge/slim"

type Control = { payload?: { workspaceHeads?: string[] } }
type ControlEvidence = {
  ownershipTransfers?: Control[]
  successionClaims?: Control[]
  revocations?: Control[]
  deviceRevocations?: { record: Control }[]
  departures?: { record: Control }[]
}

/** Project only the signed control frontiers from a local Automerge document.
 * The Rust policy validates each signed record. A missing head stays missing.
 * Only former-owner revocations need ancestry relative to an ownership transition.
 */
export function openWorkspaceControlGraph<T>(doc: Doc<T>, snapshot: ControlEvidence): Record<string, string[]> {
  const transitions = [...snapshot.ownershipTransfers ?? [], ...snapshot.successionClaims ?? []]
  const revocations = [...snapshot.revocations ?? [], ...(snapshot.deviceRevocations ?? []).map(entry => entry.record)]
  const heads = (records: Control[]) => new Set(records.flatMap(record => record.payload?.workspaceHeads ?? []))
  const transitionHeads = heads(transitions)
  const revocationHeads = heads(revocations)
  const required = new Set([...transitionHeads, ...revocationHeads, ...heads((snapshot.departures ?? []).map(entry => entry.record))])
  const graph: Record<string, string[]> = Object.create(null)
  if (!required.size) return graph
  const backend = getBackend(doc)
  const present = (hash: string) => /^[a-f0-9]{64}$/.test(hash) && backend.getChangeMetaByHash(hash) !== null
  const view = getHeads(doc)
  // An immutable view can share the backend of a newer document.
  const current = backend.getHeads()
  const visible = current.length === view.length && current.every(head => view.includes(head))
    ? required : reachable(view, required)
  for (const hash of visible) if (present(hash)) graph[hash] = []
  for (const head of transitionHeads) {
    if (!graph[head] || !revocationHeads.size) continue
    const candidates = new Set([...revocationHeads].filter(hash => hash !== head && graph[hash]))
    if (candidates.size) graph[head] = [...reachable([head], candidates)]
  }
  return graph

  function reachable(roots: string[], targets: Set<string>) {
    const result = new Set<string>(), seen = new Set<string>(), pending = roots.slice()
    while (pending.length && result.size < targets.size) {
      const next = pending.pop()!
      if (seen.has(next)) continue
      seen.add(next)
      if (targets.has(next)) result.add(next)
      if (result.size < targets.size) {
        const change = backend.getChangeMetaByHash(next)
        if (change) for (const dependency of change.deps) pending.push(dependency)
      }
    }
    return result
  }
}
