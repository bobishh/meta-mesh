# Causal write admission

`meta_mesh_core::causal_admission::evaluate_causal_admission` and browser
`WasmStateCore.evaluateCausalAdmission` rebuild an authorized Automerge document
from raw change history, signed write proofs and signed authority frontiers.
They reclassify every available hash, including previously accepted changes.
They do not mutate or persist the raw history.

## Input and output

Input contains `records`, a `WorkspaceWriteAuthorizationSnapshot`, optional
`pendingChangeBytes`, and `nowMs`. The snapshot document is the raw history,
not its authorized projection. Pending bytes are actual encoded Automerge
changes, allowing a missing-dependency change to remain explicit. Dependencies,
hashes and transaction metadata come from those bytes rather than a host graph.

Output contains sorted per-hash `decisions`, `verifiedAuthorizations`, and
`authorizedDocument` bytes. Browser WASM returns the document as a `Uint8Array`.
An admitted change requires authorized dependencies.
A missing, pending or quarantined dependency makes its descendant pending.
Once dependencies are admitted, missing or incompatible write authority makes
the change quarantined. Both statuses are reconsidered when evidence changes.
Invalid signed evidence rejects evaluation; it is not an admitted change.

Hosts with an authenticated local classification can call
`evaluate_causal_admission_extension` or browser
`WasmStateCore.evaluateCausalAdmissionExtension(baseDocument, trustedDecisions, input)`.
The host first verifies the complete admitted base and exact unchanged authority,
history basis and retained proof evidence. The native reader checks that the
classification covers the base and that new changes form a linear suffix from all
base heads. It validates signed provenance and effects for the suffix, returning
`plan`, `reusedChanges` and `evaluatedChanges`.

A fork before the base frontier, entity-map replacement, pending evidence or an
excluded suffix returns an error beginning `Causal admission extension is not
applicable:`. The host then performs full admission. Changes to authority or
retained proof evidence also require full admission. Hosts authenticate the local
base through their durable admission cache before using this trusted-base API.

## Revocation and renewed access

A signed revocation preserves old-grant history inside its frontier. Old-grant
changes outside that frontier leave the authorized projection even if a replica
accepted them before learning about revocation. Raw history remains evidence.
A renewed grant permits new commands; it cannot approve an old signature merely
by being attached to the same hash.

Native applications can call `evaluate_causal_admission_with_policy` for Owner,
Editor and Visitor changes. The policy receives the verified writer and only
changes with admitted dependencies. It can inspect the document roots at that
change's causal frontier and reject changes that violate its own content rules.
The initial workspace change still requires an Owner.

`prepare_workspace_history_with_policy` binds the application's versioned policy
ID to the preparation revision, archived observations, and signed baseline.
An application supplies its configured ID when verifying an Owner-attested
baseline from encrypted storage or from a peer. It uses the same policy for
the signed active tail. Existing archives keep their original policy IDs.

Tincanban's compatibility entry points select its historical content rules
for the full document, retained frontier, and restored tail. The shared
evaluator checks signed provenance and builds the admitted projection for
both the compatibility adapter and native application policies.
Native applications that supply their own policy can depend on
`meta-mesh-core` with `default-features = false` to omit the
`tincanban-policy` compatibility adapter. The published browser policy
explicitly enables the adapter and continues to support Tincanban's archive
policy IDs.

An application can use `verify_scoped_workspace_grant` with its own automation
scope type. MetaMesh checks the workspace, participant and owner signature before
calling the application's scope validator. The application still decides which
operations are authorized by its current policy.

New editor transactions include `authorityGrantHash` in their Automerge message:
base64url SHA-256 of the canonical JSON of the complete signed grant envelope.
The hash therefore binds the change to the particular signed grant. Transaction
metadata also includes author person and device IDs, checked against the write
proof for every role. Legacy V1 transaction metadata without `kind` remains
recognized. Legacy editor changes without grant binding cannot use a renewed
grant to cross a revocation boundary. Non-genesis history without usable author
identity cannot be rebound by an owner outside signed frontiers. An explicit
review creates a new command on the authorized document, with a new hash and
signature; the original quarantined change remains unchanged.

## Clock and resource bounds

Causal permission ignores `nowMs` and Automerge change timestamps. This explicit
path retains signed authority timestamp syntax validation but disables its
receiver-clock future-skew comparison. Legacy authority APIs retain their
existing clock sanity checks; this does not claim their admission is independent
of clock skew. Automerge conflict structure remains its own merge rule; timestamps
cannot confer write authority here.

Evaluation accepts at most 256 MiB of raw plus pending change bytes, 64 MiB of
serialized write-proof records, 20,000 proof records and 1,000,000 changes.
These are rejection bounds, not a latency guarantee. Full evaluation replays the
complete history. Trusted-base extension reuses previous decisions and evaluates
the causally appended suffix.

See [bounded model and conformance](../formal/CausalAdmission.md). Applications
own durable raw/view storage, retries, review UI and capability negotiation.
This additive API does not migrate every MetaMesh consumer to the new policy.

## Automation card moves

Policy `mesh-causal-admission@4` permits scoped job-card moves with unchanged
application-source metadata and leaf document attachments. A nested job card,
including one beneath a document, still blocks the move. Automation cannot edit
the attached document as part of the move. Historical baseline receive retains
support for policy identities `@1` through `@3`; new writes require an upgraded
reader to interpret the expanded move policy.
