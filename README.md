# MetaMesh

MetaMesh lets an app sync a workspace across devices and check who was allowed to make each change. Edit on your laptop, open the app on your phone, and the phone checks the signed changes before applying them. If the laptop is offline, the phone can recover from an encrypted backup on Rusty if it has access.

Apps use MetaMesh for device pairing, access checks, sync, and recovery across web, native, and mobile clients.

## Architecture

```mermaid
flowchart TD
    accTitle: Web and native clients share one Rust protocol core
    Web["Web apps"] --> Browser["TypeScript SDK + WASM"]
    NativeApp["Native and mobile apps"] --> Native["Iroh runtime + mobile bindings"]
    Browser --> Core["Shared Rust protocol core"]
    Native --> Core
```

The [Rust core](crates/meta-mesh-core) defines the shared protocol rules. The [TypeScript SDK](packages) handles browser sessions, IndexedDB, and replica workflows. The [native runtime](crates/meta-mesh-native) handles Iroh connections, gossip, and blob transfer. Applications own their UI, storage, and product-level access decisions.

## What we borrowed

- [Automerge](https://automerge.org/) merges concurrent document edits.
- [Iroh](https://www.iroh.computer/) connects devices and carries sync traffic. The native runtime uses [iroh-gossip](https://github.com/n0-computer/iroh-gossip) and [iroh-blobs](https://github.com/n0-computer/iroh-blobs) for gossip and file transfer.
- [UniFFI](https://mozilla.github.io/uniffi-rs/) generates Swift and Kotlin bindings.

That left us the small matter of deciding whose edits count, what survives a revocation, and how a phone can recover a workspace while the laptop is off.

## Try it locally

From the repository root, use Node.js 22 to run the browser SDK tests for device identity and recovery.

```sh
npm ci
npm test -- packages/mesh-identity/src/index.test.ts
```

See [build and test](docs/build-and-test.md) for the Rust suite, WASM rebuilds, mobile packages, and TLA+ checks.

## Use the SDK

Consumer repositories pin MetaMesh as a Git submodule while the package APIs stabilize. Browser clients initialize the policy WASM for local checks and load the separate transport WASM when they start network work. See [browser WASM entry points](docs/build-and-test.md#browser-wasm) and the [browser runtime API](packages/mesh-runtime/README.md).

| Task | Guide |
| --- | --- |
| Sign in, enroll devices, or connect a service | [Identity and resource access](docs/identity-and-resource-access.md) · [Resource SDK](packages/mesh-resource/README.md) |
| Route, sync, or store data on Rusty | [Replication and delivery](docs/replication.md) |
| Verify authorship, grants, or revocations | [Causal write admission](docs/causal-admission.md) · [Co-ownership](docs/coownership.md) |
| Archive history and reopen from a compact basis | [History archives](docs/history-archives.md) |
| Check protocol guarantees or performance | [TLA+ models](formal/README.md) · [Measurements](docs/measurements.md) |
