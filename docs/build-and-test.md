# Build and test

Run commands from the repository root. Use Node.js 22 for the browser SDK and a stable Rust toolchain for native tests. The npm root is private. Consumers pin the SDK as a Git submodule.

## Local checks

```sh
npm ci
npm run check
npm test
cargo test --workspace --features meta-mesh-core/tincanban-policy
cargo test --locked -p meta-mesh-core
cargo test --manifest-path crates/meta-mesh-native/Cargo.toml
cargo test --manifest-path crates/meta-mesh-mobile/Cargo.toml
```

The native and mobile crates use separate workspace manifests. See the [Verify workflow](../.github/workflows/ci.yml) for the CI jobs and platform prerequisites.

## Browser WASM

| Package entry point | Contents | When to initialize |
| --- | --- | --- |
| `@meta-uber/mesh-transport/wasm` | Policy, identity, pairing, Automerge, and runtime state machines from `meta-mesh-policy` | Before local policy reads |
| `@meta-uber/mesh-transport/transport-wasm` | `BrowserNode`, gossip, and blobs from the browser WebRTC transport adapter | When starting network work |

The policy crate has no Iroh or WebRTC dependency. Import admission and authenticated
session verification from the policy entry point. The transport entry point shares
one in-flight initialization across callers and allows a retry after failure.
Synchronous initialization rejects while asynchronous initialization is pending.
Existing direct-path consumers can still find the original `wasm/meta_mesh.js` files.
Use package entry points for new clients.

The Rust `meta-mesh-policy` crate builds the shared browser bindings by default.
`build-wasm.sh` selects `tincanban-policy` when it builds the checked-in browser
artifact so existing Tincanban clients can keep using their history policy.

Install LLVM and LLD with WASM support, then rebuild both artifacts and check their public API.

```sh
rustup toolchain install 1.98.0 --profile minimal --target wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.118 --locked
./scripts/build-wasm.sh
./scripts/check-wasm-api.sh
```

The build pins Rust to keep download size reproducible. It uses size optimization, thin LTO, and one code generation unit for browser artifacts. It removes the WebAssembly debugging `name` section while preserving exports and executable sections. Native builds use their own release profiles. For symbolized local debugging, run `wasm-bindgen` on `target/wasm32-unknown-unknown/release/meta_mesh.wasm` into a separate directory and omit `--remove-name-section`.

## Mobile bindings

The [mobile crate](../crates/meta-mesh-mobile) wraps the shared core and native runtime with UniFFI. The bindings generator writes the checked-in Swift and Kotlin APIs.

```sh
./scripts/generate-mobile-bindings.sh
```

On macOS, install the iOS Rust targets and build and verify the Apple package.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
./scripts/build-apple-xcframework.sh
./scripts/verify-apple-xcframework.sh
```

The [Swift package](../crates/meta-mesh-mobile/generated/Package.swift) is checked in. The XCFramework is produced locally. Use Java and Gradle versions from the Verify workflow to run the Swift and Kotlin clients against the native runtime, including revocation and deny-by-default checks.

```sh
./scripts/test-mobile-language-interop.sh
```

## Protocol models

The [formal suite](../formal/README.md) runs TLC, checks reachable model transitions against Rust, and verifies that the conformance tests catch selected implementation mutations. It uses Java 21, Python 3, and stable Rust in CI.

```sh
MATCH_MUTATIONS=skip ./formal/check.sh
```

The command runs the MetaMesh model and Rust mutation checks. Match-specific mutation checks run in Match CI.
