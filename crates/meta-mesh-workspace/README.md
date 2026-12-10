# Workspace replication

Implement `meta_mesh_core::AppAuthority` in the product crate. Use the same
implementation with `WorkspaceEngine` on native and export it from the
product WASM crate with `meta_mesh_workspace::export_workspace_policy!`.
The browser shell signs prepared commands through its existing device signer.

The engine accepts a trusted workspace genesis and an event clock. A host must
commit the returned checkpoint before sending frames, replying with an ACK, or
starting mirror I/O. Use a single native runner per encrypted checkpoint or
the browser's IndexedDB compare-and-set. Bind incoming frames to the remote
transport endpoint. Use a dedicated Rusty scope and encryption key per
workspace. Inject a request signer for scopes that require Identity proofs.

| Reference behavior | Owner |
| --- | --- |
| Tincanban `durableMesh` and dial routes | `catalog.rs` ranks signed routes and tracks ACKs per durable device. |
| Tincanban `rusty` and `blind` | `mirror.rs` owns the durable outbox, dependency-aware cursor, and blob progress. |
| Workspace catalog, recovery, and departure | `WorkspaceEngine` emits recovery work and retains the signed final snapshot through delivery. |
| History archive receive and compact baseline activation | `archive.rs` verifies lineage through MetaMesh core before activation. |
| Keeper pairing and provision policy | `pairing.rs` emits replica provisioning for selected and future workspaces after the host authenticates pairing. |

Use `NativeNode::start_workspace` for Keeper nodes. This serves verified Bao
ranges through workspace-authorized Iroh RPC. The app supplies its HTTP/SSR
router and client authentication. The Keeper gateway uses the same durable
replica and accepts writes only with an explicitly configured scoped grant.

Run the production WASM build with `./scripts/build-wasm.sh`. Generate the
cross-target conformance fixture with
`cargo run -p meta-mesh-workspace --features wasm,test-support --example workspace_parity`.
Set `MESH_WORKSPACE_PARITY_FIXTURE` to the captured JSON path and run the
workspace Vitest tests after building the fixture policy with
`./scripts/build-wasm.sh --workspace-parity`. Set `MESH_RUSTY_BINARY`
to the local Rusty executable for the live encrypted range tests.
