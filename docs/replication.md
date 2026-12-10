# Replica-aware replication

## Identity and routing

| Name | Durable? | Meaning |
| --- | --- | --- |
| `personId` | yes | Human identity root and authorization subject. |
| `deviceId` | yes | Device certificate and durable delivery target. |
| `replicaId` | yes | Logical replica identifier. Current browser adapters use `deviceId`. |
| `instanceId` | no | One running browser tab or process. |
| `endpoint` | no | Current Iroh address for one instance. |

One device can expose several simultaneous routes. No tab owns the device identity and no tab acts as leader. Every live instance may receive traffic. A durable-device ACK stops redundant delivery after one instance commits the batch. That instance publishes a local invalidation through `BroadcastChannel`; sibling tabs reload committed state from IndexedDB.

Iroh supplies encrypted transport and endpoint reachability. Meta-mesh supplies signed route discovery, device grouping, retries, authorization, durable admission, gossip, and convergence.

## Signed route catalog

`DeviceRoute` binds scope, person, device, instance, endpoint, monotonic sequence, issue time, and expiry. Device key signs the canonical payload. Catalog admission verifies signature, certificate chain, scope authorization, lifetime, and sequence. For equal sequence, deterministic canonical bytes break ties.

Expiry removes an address from dialing candidates. It does not delete the person, device, messages, documents, or authorization. A new instance publishes a higher sequence. Revocation rejects routes signed by the revoked device.

## Contact rendezvous and durable locators

Public contact invitations use durable identity locators (`twang-contact` version 3), decoupling long-lived contact discovery from ephemeral 10-minute `DeviceRoute` leases.

### Lifecycle and trust boundary

1. **Durable locator:** A `ContactLocatorCard` binds the person identity, device certificate, device ID, and a deterministic contact rendezvous endpoint. It is signed by the device key under the `TWANG-CONTACT-LOCATOR/1` domain. Unlike raw `DeviceRoute` links, it does not expire after 10 minutes and contains no private keys.
2. **Deterministic rendezvous:** A 32-byte contact rendezvous seed is derived deterministically from the root `identitySeed` using HKDF-SHA256 with salt `meta-mesh/contact-rendezvous/v1`. Multiple tabs or devices sharing the same identity converge on the same rendezvous endpoint. A browser leader lease ensures a single tab hosts the incoming rendezvous node without endpoint contention.
3. **Idempotent admission:** Incoming contact requests are keyed and deduplicated by `senderPersonId`. Repeated clicks, reconnects, or requests from multiple devices of the same sender update the single existing pending request rather than creating duplicate contacts or duplicate rooms.
4. **Internal route exchange:** Once the recipient accepts the contact request (or if the contact was already established), both peers exchange fresh, signed 10-minute `DeviceRoute` records directly over the secure channel. Short-lived device routes remain strictly internal to active communication.

### Availability and decentralization contract

1. **Zero central sync services:** The system does not depend on a central sync service, hosted directory, or hardcoded `syncServiceUrl`. Identity roots and rendezvous endpoints are fully self-sovereign and derived locally via Ed25519 and HKDF-SHA256.
2. **Durability vs. reachability:** The public locator card is durable and permanent (it never expires and requires no refresh). However, rendezvous requires an active host: the recipient must have at least one online instance hosting their deterministic rendezvous endpoint on Iroh transport to receive requests in real time.
3. **Store-and-retry delivery:** When the recipient is offline, the sender's device keeps the outgoing request persisted in its local pending queue and automatically retries upon reconnect or background polling. Once the recipient comes online, the handshake completes transparently without requiring new links or re-authorization.

## Delivery state machine

```mermaid
flowchart TD
    A[Logical batch for durable device] --> B[Rank current instance routes]
    B --> C[Dial best route]
    C -->|fallback delay or failure| D[Dial next route]
    C --> E[Remote validates and commits]
    D --> E
    E --> F[Remote signs durable ACK]
    F --> G{ACK identity, batch and signature valid?}
    G -->|yes| H[Stop sibling attempts; mark delivered]
    G -->|no| I[Keep outbox entry and retry]
    E --> J[Broadcast local invalidation]
    J --> K[Sibling tabs reload IndexedDB]
```

ACK means the receiving durable device committed admitted changes. Transport success, open connection, presence, and an application response without a valid ACK do not mark delivery complete. Duplicate batches are safe: immutable Automerge change hashes and batch IDs make admission idempotent.

`connectToDevice` and `deliverBatchToDevice` use health-ranked happy-eyeballs. The first route starts immediately; siblings start after the fallback delay or an earlier failure. Losing attempts are aborted. Retry state belongs to route instances; delivery completion belongs to durable devices.

## Automerge anti-entropy

Applications inject one compatible `@automerge/automerge` runtime into `AutomergeAntiEntropy`. Sync state is keyed by document and remote durable device. The wire format carries native incremental sync messages, not whole serialized documents. Admission order:

1. Validate frame bounds, scope, document, sender, and recipient.
2. Verify remote authorization.
3. Call Rust `prepare_receive`/`prepareReceive`/`prepareReceiveJson`. It returns candidate bytes and `acceptedHashes` without changing the live document or peer sync state.
4. Verify signed authorization for every accepted hash, then run application semantic validation. Abort the prepared receive on any rejection.
5. Commit the prepared Rust state and persist the admitted document. If persistence fails, reload Rust from durable storage and reset that peer's sync state.
6. Publish local invalidation.
7. Sign durable ACK only after persistence succeeds.

Native and mobile hosts must use the prepare/commit boundary when document admission depends on application rules. The direct `receive` API is for callers whose authorization decision is already complete. A changed document between prepare and commit rejects the stale candidate so the host can retry from current durable state.

Reconnect can discard ephemeral sync state. Native Automerge anti-entropy reconstructs missing dependencies and heals partitions from durable document state.

## Sparse gossip

Neighbors are selected per durable device, never per tab. Defaults are low-water 2, target 4, high-water 6, eager fanout 3. For each selected device, every live local instance schedules an independent session to each advertised remote instance that it does not already hold. A deterministic `(deviceId, instanceId)` endpoint tie-break selects exactly one dialer for each endpoint pair, avoiding the Iroh connection alias that can occur when both sides dial the same endpoint at once. Announcements advertise bounded change hashes and heads. Peers request missing hashes and validate each change before admission. Periodic repair exchanges frontiers so missed live pushes converge.

Small meshes can connect fully. Larger meshes keep bounded neighbors and rely on repeated gossip. Offline delivery still requires some later overlap between replicas or an explicitly trusted store-and-forward node. More historical peers alone do not provide delivery when no current path exists.

## Browser lifecycle

Each tab owns its Iroh node, `instanceId`, route lease, and AbortControllers. IndexedDB owns durable documents, changes, outbox claims, route catalog, and device identity. `BroadcastChannel` carries invalidation hints only; durable state remains authoritative.

Each live endpoint gets one reusable outbound Iroh connection per tab. Independent request/response exchanges open separate bidirectional streams on that connection. A transport failure or timeout evicts and closes the pooled connection so the next attempt redials; a verified application rejection leaves the healthy connection reusable. Closing the node closes every pooled connection.

Browser stores discover missing object stores and perform an additive IndexedDB version upgrade. Existing stores and records remain intact. New replica journals may also use a separate database when an application cannot coordinate an upgrade with older deployed tabs.

Closing a tab ends only its route. Other instances for the same device remain valid. A reopened tab publishes a fresh signed route, reloads durable state, and resumes repair. Stale route records may remain for diagnostics until expiry; dial selection ignores expired records.

## Security boundary

- Person roots authorize device certificates.
- Device keys sign routes and durable ACKs.
- Scope grants authorize document access and role.
- Revocation blocks future route admission and document writes.
- Size and count bounds apply before allocation or Automerge admission.
- Ownership and succession records remain application policy until generalized separately; transport cannot grant a role.

Local same-device tabs share storage trust. `BroadcastChannel` is not authenticated and never changes authorization or confirms remote delivery.

## Operational traces

Shared APIs accept a structured trace callback. Stable events:

| Event | Meaning |
| --- | --- |
| `route.attempt` | Dial started for one instance route. |
| `route.failed` | Dial or acceptance failed; includes normalized error. |
| `route.selected` | One instance route won device-level connection. |
| `delivery.route.attempt` | Batch delivery started on a route. |
| `delivery.route.failed` | Route failed or returned invalid ACK. |
| `delivery.ack.durable` | Verified durable-device commit ACK received. |
| `sync.round` | Native Automerge request/response round started. |
| `sync.converged` | Engine has no next frame for the remote device. |

Log device and instance IDs in shortened or hashed form in production UI. Keep full IDs in downloadable diagnostics. Presence should derive from recent successful transport activity. Convergence should derive from sync state and acknowledged heads. These are separate signals.

## Rusty replica clients

The `@meta-uber/mesh-replication/rusty-replica` entry point defines shared Rusty origin, bounded HTTP, opaque encryption and AAD, object hashing, and pinned storage receipts. `uploadRustyObject` verifies the signed receipt against the exact scope, epoch, object, request, and policy. The receipt certifies durable ciphertext storage. The host decides whether an operation is authorized and uses the separate `replica-engine` and `history-archive*` entries for replica and archive workflows.

Hosts own credentials, durable compare-and-swap, lifecycle guards, and product admission. Persist the exact pending ciphertext and request ID before sending. After an uncertain reply, retry from that record. Recheck authority and persist accepted progress before acknowledging it or publishing saved state. The [independent consumer test](../packages/mesh-replication/src/independentReplicaConsumer.test.ts) exercises the public API with a matching policy WASM build.

`@meta-uber/mesh-replication/rusty-principal-grant` registers a current workspace member. Supply membership intent, accepted scope authority, and a local signing capability. The SDK checks authority freshness, hashes tokens, normalizes wire data, verifies signatures, and sends registration requests. The host's `ensureCurrent` guard rejects revoked grants and rechecks current membership at every step.

Retries use the same signed grant. An accepted controller or policy change requires fresh authoritative state. Controller devices approved after scope genesis can sign using certificates from the current verified Identity authority. The accepted scope history still binds the controller's person and public key. See [replacing a storage principal](identity-and-resource-access.md#replacing-a-registered-storage-principal) for optional revocation and retry.

## Shared workspace Keeper contract (proposed)

A Keeper makes an existing workspace available when its other replicas are offline. The workspace ID is the same ID the application already uses. A board and a household supply their respective workspace IDs to the same interface.

1. The controller approves the Keeper service identity through Keeper pairing. The signed policy can cover selected existing workspaces and include future workspaces owned by that identity in the same application. Selecting all eligible existing workspaces with the future policy enabled covers both. Existing workspaces omitted at approval stay excluded. Inviting a person follows the existing membership flow.
2. The shared runtime resolves the signed Keeper approval, provisions the required scope credentials, and transfers the workspace through the existing Mesh replication protocol. Any credentials required to participate at the transport layer are provisioned by the runtime. Approval to keep a replica confers no authority to author product changes or manage members.
3. The Keeper confirms availability only after the changes, their signed evidence, and the required attachments are durable. A retry of the same operation preserves the workspace and Keeper binding. Current revocation blocks further delivery and recovery for the revoked access. Receiving applications still apply their normal admission rules.

MetaMesh owns the pairing interface, provisioning, and replication lifecycle. The runtime offers new eligible workspaces automatically when the controller's client can reach the Keeper. Applications supply their existing workspace and product admission rules through the regular Mesh interface. A deployment may supply the service address for discovery. A browser connecting directly to Rusty must use an origin allowed by `RUSTY_CORS_ORIGINS`. The signed policy authorizes access to workspace data.

Acceptance requires recovering a signed change and its attachment on an authorized device after a Keeper restart while all other replicas holding the data are offline. Run the same scenario for TinCanBan and a second application using their existing workspace IDs. Verify that a new workspace covered by the future policy syncs without another approval, an existing workspace outside the selection stays excluded, and interrupted persistence does not acknowledge the change. Migration must preserve existing workspaces and encrypted Rusty recovery permissions.

## Blob streaming

`@meta-uber/mesh-blob` exposes `MeshBlobStore.putStream(descriptor, source)` and `getStream(descriptor)`. Both load storage lazily. The `@meta-uber/mesh-blob/stream` entry exports incremental hashing, source helpers, and `preloadBlobStreamStorage()` for warming the implementation before going offline.

Sources and readers use asynchronous byte iterables. Persisted chunks are at most 256 KiB. A write stages an immutable chunk set, verifies the descriptor size and SHA-256 or BLAKE3 digest, then publishes its pointer with an atomic compare-and-swap. A committed pointer takes precedence over legacy byte records, including corrupt records left in place after repair. Full read verification requires draining the iterable. Legacy records still require a bounded whole-record read. Callers that collect bytes during network encryption or transfer still allocate the complete file within the existing maximum.

## Stream limits

| Input | Limit |
| --- | --- |
| Pairing header including newline | 4 KiB |
| Ordinary pairing frame including header | 16 MiB |
| Raw stream read with no caller limit | 16 MiB |
| Control, owner-offer page, gossip, and inner Automerge payload | 256 KiB |
| Automerge JSON and Base64 envelope | 512 KiB |
| Complete proof frame | 256 KiB |

Pairing readers validate frame kind before retaining payload bytes. Raw readers have a separate API and can request a tighter limit. Blob requests for a 256-KiB attachment chunk cap the wire read at `ceil(256 KiB / 3) * 4 + 4096` bytes and verify the frame length separately.

- **Browser.** One authenticated endpoint shares a 32-MiB reservation across its connections. Up to 32 waiting headers reserve 4 KiB each. At most two active payload reads reserve the remainder. Adapters without split reads use the conservative full-frame reservation and bounded queue. The browser transport requires a matching WASM profile and bounded read API. A stale adapter fails closed.
- **Native Iroh.** Each peer has separate inbound and outbound budgets across connections and ALPNs. Each direction allows two active frames, for up to 64 MiB of active payloads across both directions at the ordinary frame ceiling. Scratch buffers are bounded. Oversized and timed-out reads reset the affected stream and keep the connection. The registry tracks up to 1,024 live endpoint entries and removes idle entries as new peers connect.
- **Native queues.** Up to 32 inbound streams per peer can wait without reading payloads. The queue shares the 600-second transfer deadline, cancels on connection close, and resets only an overflowing stream. `NativeNode.request` rejects a third concurrent outbound request. `NativeBrowserConnection.exchange` can wait within its caller-supplied deadline, including stream open.
- **Logical paging.** One control or owner-offer reassembly can retain up to 24 MiB and 256 pages for 600 seconds. Oversized owner offers require the authenticated `owner-workspace-paging-v1` capability before sending.

Run focused wrapper, blob, and native stream-state tests from the repository root.

```sh
npm test -- packages/mesh-transport/src/streamReadLimit.test.ts packages/mesh-blob/src/index.test.ts packages/mesh-transport/src/streamReset.test.ts
cargo test -p meta-mesh-transport-tests --lib stream_state::tests
```
