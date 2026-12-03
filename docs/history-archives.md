# History archives

A verified archive retains original signed history while a compact Automerge basis carries the current admitted state. The receiver verifies the basis and admits new changes against its exact frontier. Earlier entity versions remain available through bounded archive indexes.

```mermaid
flowchart TD
    accTitle: Preparing and verifying an archived history baseline
    Source["Retained changes, proofs, and control"] --> Prepare["Verify history and preparing owner"]
    Prepare --> Capture["Capture original signed bytes"]
    Prepare --> Rebase["Rebase admitted state"]
    Capture --> Coverage["Verify archive and locator storage"]
    Rebase --> Attest["Owner signs the baseline"]
    Coverage --> Attest
    Attest --> Receive["Receiver verifies baseline and admits tail"]
```

## Preparation and capture

`history_preparation::prepare_workspace_history` derives causal admission and verifies the preparing owner device. `history_capture::capture_workspace_history` consumes the private preparation token, validates retained original JSON against that evidence, and preserves its bytes. It rejects duplicate or unknown fields and changed signed payloads. Unsigned container defaults may be absent.

`VerifiedHistoryArchiveCapture::write_catalogue` emits content-addressed original records, source document and control, proofs, and pending originals. The native and browser codecs share page and part bindings. Records and index pages are at most 64 KiB, parts are at most 256 KiB, and index fanout is at most 64. A sink failure leaves the source intact.

Catalogue indexes support lookup by change hash and paged chronological entity history, including imports that lack command metadata. Lookup data describes content. Authority comes from the signed evidence and receiver verification. Preparation and its change and proof maps scale with the source history.

### Admission policy versions

The [native policy](../crates/meta-mesh-core/src/causal_admission.rs) reports `mesh-causal-admission@4`. `WasmStateCore.causalAdmissionPolicyId()` reports the policy compiled into the browser artifact. Semantic changes require a new ID and change the preparation revision. Archived observations retain their original policy IDs.

| Version | Historical compatibility |
| --- | --- |
| 2 | Preserves valid historical owner device removals. Historical owner person removals are bounded by the outgoing ownership frontier. |
| 3 | Admits application-source v2 records with immutable original message and ATS references. |
| 4 | Allows an unchanged leaf document under a job card. Automation can neither edit that document nor move a card containing job descendants. |

## Compact basis

`VerifiedHistoryPreparation::rebase` copies admitted current state into one deterministic, marked Automerge basis change. A typed binary digest preserves scalar types, Unicode text, tables, and current counter values. Signed test histories of 1,000, 10,000, and 100,000 edits to the same state each reduce to a basis under 2 KiB. Preparation still reads the full source history.

Conflicting current values, marked or block text, and unsupported scalar types fail safely and leave the source intact. A verified received baseline checks tail changes against the exact compact root and current signed control evidence.

## Encrypted storage and coverage

The archive locator index maps complete archive bindings to opaque ciphertext IDs. Its bounded encrypted pages carry plaintext and ciphertext hashes for child pages, so a cold reader starts from one root. `history-archive-locator-preparation` freezes the directory in a separate durable journal after data coverage. It binds source, authority, private context, and storage, and resumes the same ciphertext after a lost reply.

Storage verification has two stages.

1. `VerifiedHistoryArchiveCapture::verify_storage_directory` regenerates every captured object, follows authenticated locator pages, decrypts the addressed object, and compares its bytes. Its private token retains the catalogue, locator root, scope and key digest, and exact data and directory ciphertext sets. This work scales with the history and runs during preparation.
2. `VerifiedHistoryArchiveStorage::verify_coverage` builds coverage trees from those sets and verifies both aggregate receipts under `RUSTY/2`. It binds the pinned service, scope, policy, key epoch, and distinct preparation IDs. A signed subset fails even if it includes the catalogue root. The private coverage token retains roots, native revisions, key digest, and the receipts.

## Owner attestation and receipt

`VerifiedHistoryArchiveCapture::bind_rebase` joins rebase and coverage evidence for the exact source, authority and capture revisions, history epoch, data preparation ID, and preparing owner and device chain. The joined token retains verified control evidence and the source frontier. Owner attestation, receiver verification, and the application activation transaction follow separately.

- `propose_peer_history_baseline` prepares the owner attestation for locally retained archives. Native derives the catalogue from verified history and writes its content-addressed objects to the host's sink. The host commits every object before activating the checkpoint. The signed payload binds the same compact state, source frontier, and scope authority. The authenticated peer verifier checks the signed catalogue proof paths. Encrypted replica routes still require their storage binding.
- `propose_owner_attested_baseline` prepares a `workspace-history-baseline@2` payload for the owner to sign. It binds the signed scope ledger, current control, compact document digest, and original archive roots. The attestation has a 256-KiB bound. The compact document has a separate 256-MiB bound. A cold receiver verifies independently admitted scope genesis, the owner and device chain, and control continuity.
- Older archives use `VerifiedHistoryBasisArchive::propose_baseline` to prepare a `workspace-history-baseline@1` payload under `MESH-HISTORY/1`. It binds the policy, raw and admitted frontiers, signer chain, state and basis hashes, archive and locator roots, and both storage receipts. Epoch one starts the chain. Later epochs need a verified parent, a consecutive epoch, the admitted parent basis, and preservation of known signed control. `confirm` checks source stability, the exact signed payload, domain and keys, and preserves the original envelope and basis for verification.

`VerifiedReceivedHistoryBaseline::admit_tail` accepts descendants of the exact compact root and applies native authorization to each tail change.

## Client integration

The WASM adapter exposes opaque handles for preparation, capture, rebase, storage, coverage, and received baselines. A consumer such as Tincanban connects them to durable encrypted preparation and a compare-and-swap workspace journal. Activation freezes and drains pending writes. Original changes, proofs, pending or quarantined observations, and older baselines stay in the archive.

Authorized direct peers can send bounded plaintext archive objects through an authenticated encrypted device channel while keeping Rusty credentials local. The receiver verifies the baseline and content-addressed proof paths and rechecks saved proofs after restart. Rusty ciphertext correspondence is verified separately through storage coverage.

A client loads earlier entity versions explicitly through their bounded index paths. Restoring a version records a new command under the author's current permissions and retains the original evidence and classification.

## Test tools

Create a fresh current-policy vector while keeping committed historical fixtures available to exercise older formats.

```sh
cargo run --locked -p meta-mesh-core --features tincanban-policy --example history_capture_fixture > /tmp/history-capture-current.json
```

[Browser interop tests](../packages/mesh-replication/src/historyCaptureInterop.test.ts) exercise lazy original reads, original signatures, WASM reclassification, and exact encrypted-journal resume. The SDK and Rust coverage tests share signed vectors for 1, 64, 65, 512, 513, and 4,101 objects. The native suite also exercises a lazy 100,000-object set.

The [native verification example](../crates/meta-mesh-core/examples/history_archive_verify.rs) can drive a consumer's HTTP acceptance suite. It accepts up to 32 MiB on stdin, runs preparation through coverage, and joins the verified basis to the original archive. The optional initial-proposal request returns the payload and verifies the externally signed envelope. Signing keys stay with the caller. Activation requires the application transaction and verified evidence described above.

```sh
cargo build -p meta-mesh-core --features tincanban-policy --example history_archive_verify
```
