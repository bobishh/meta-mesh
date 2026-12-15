# Identity and resource access

This specification defines shared sign-in and resource authorization for the
Mesh family. MetaMesh owns the reusable protocol and SDK. Identity, Tincanban,
Rusty, TinSink, Reflux and Repetitor retain their own domain state and policies.
A shared protocol does not require a shared deployment or a single service.

## Ownership and sources of truth

| Concern | Authoritative owner | Consumer responsibility |
| --- | --- | --- |
| Person and certified devices | Signed Identity authority | Verify the exact device, chain and learned revocations |
| Name, photo and approved service links | Verified Identity profile state | Persist and display a projection; do not create a second authoritative profile |
| Resource ownership and permitted operations | Resource provider | Check current ownership and policy on every protected operation |
| Workflow configuration and owner | Reflux | Store the verified creator's person ID and enforce workflow ownership |
| Delegated workflow access | Resource provider's signed grant | Retain the grant, respect scope and expiry, and handle revocation |
| Service administration | Independently configured server secret | Keep service administration separate from ordinary Identity sessions |
| Wire encoding, signatures and verification | MetaMesh SDK/core | Call public operations with domain intent; do not assemble protocol JSON in UI code |

Identity establishes who acts. A valid Identity does not itself grant access to
another person's resource or confer service administration. An app-device
certificate does not imply workspace ownership. A storage receipt proves storage,
not permission to change product data.

Resource IDs, workflow IDs, opaque Rusty storage scope IDs and Identity person IDs
have different meanings. Their links must be explicit. Equality between different
IDs must never be required accidentally by a verifier or test fixture.

### Device authority and immutable resource history

A resource controller is an Identity, identified by its person ID and root public
key. Certificates embedded in genesis or a control transfer authenticate that
historical record. Enrolling another device MUST NOT require editing or signing
genesis again.

Current Rusty scope-authority updates, principal registrations and principal
revocations SHALL authenticate their signer through the current verified Identity
authority and bind that Identity to the resource controller. Current actions
require an active device and a valid request signature. Historical workspace
grants and control decisions retain their original controller Identity binding.
A grant issued by a later device of the current controller may use that
controller's verified Identity certificates; certificates cannot introduce a
different controller or change the grant's subject, role or access epoch.

Offline board-storage attestations carry both the membership issuer's and storage
signer's chains in the existing
`BoardStorageAccess.certificates` field. Consumers SHALL verify that chain against
a controller Identity established by signed scope history, verify the attestation
signature, and enforce learned revocations. The chain does not replace workspace
grants, resource policy, role, scope or storage-token binding checks.

### Recovery and signed payloads

A random 256-bit Ed25519 root defines the person ID. A 4-, 12-, or 24-word recovery phrase derives an AES-256-GCM wrapping key with PBKDF2-HMAC-SHA-256 and 600,000 iterations. Rewrapping changes recovery strength while preserving the person ID. The application stores and replicates the encrypted version-3 recovery envelope. Application-specific passphrases can wrap the same root in a separate envelope. Applications discard pre-envelope sessions. JavaScript recovery helpers are available through `@meta-uber/mesh-identity/recovery`.

`signEnvelope` captures detached plain JSON before asynchronous signing. It omits undefined object members and requires defined, dense array entries. It rejects unsupported types, accessors, cycles, and non-finite numbers. Applications must encode binary data explicitly. The returned payload is the exact captured data covered by the signature.

An approved device can publish its verified Identity authority to a new Rusty service through `createIdentityManagerAuthorityView`, which checks the manager certificate chain and revocations without requiring recovery material. App certificates lack this management role. For application genesis, `createLocalRootIdentityAuthorityView` requires the local root.

`BrowserIdentityStore.refreshPresentation()` verifies durable presentation metadata against the current Identity, certificate, and keys. Unchanged labels retain the active profile and its in-flight signing guards. Concurrent reads share verification for the same cached profile and expected bytes. It rejects stale captures and real key, certificate, or Identity replacement without overwriting storage.

## Ordinary sign-in

1. The application creates a fresh, bounded request for its exact origin and
   return route. Each new attempt supersedes its earlier attempt.
2. The same browser tab opens Identity. Identity shows the requesting application
   and selected person, and obtains the required consent.
3. Identity returns signed evidence bound to the original origin, challenge,
   device and lifetime. Browser approval data travels in a fragment, never in
   query parameters, telemetry or an external referrer.
4. The application's callback captures and clears the fragment before telemetry
   or other requests. The SDK verifies the evidence against the locally retained
   request. Unsolicited, mismatched, denied or expired evidence cannot sign in.
5. The application durably adopts the approved state or exchanges the evidence
   for a server session. It loads the verified public profile and restores the
   local return route. Success means the resulting state also survives reload.

Browser applications authorize an application device through the public
`deviceAuthorization` operations. Server applications use the shared service-login
browser transport and the same core verifier. Service-login request version 2
binds `return_to` to the exact application origin and fixed
`/.well-known/mesh-service-login/callback` route; its signed proof uses
`mesh-service-login` version 1. Protocol evolution belongs in the SDK and core,
with actual client/server compatibility tests.

The callback must not silently accept incomplete profile state as a completed
profile load. Signed name and photo must describe the same approved Identity;
transported profile data must be bound to verified evidence. A presentation cache
cannot authorize a person or revive a revoked device. Large profile histories or
images must respect explicit transport bounds rather than growing redirect URLs
without a limit.

The pending request is temporary transport state. It is not a durable user-facing
process with a separate Cancel sign-in action. A subsequent Sign in starts fresh.
An existing-board invitation and Add another device remain separate actions and
must not appear as the ordinary sign-in form.

### App-owned resource bootstrap

Ordinary sign-in to an application that already has resources for the selected
person SHALL restore that application's current owner-authorized resource
catalog. The Identity device certificate proves the person and app device; it
does not create or imply resource permission. The resource owner remains the
authority for the catalog locator, access grant, resource ownership and permitted
operations.

The owner MAY register an app-scoped bootstrap in the encrypted Personal Identity
Document. Identity acts only as a credential wallet and delivery relay: it stores
and returns the opaque owner-issued record, but cannot create, widen or renew its
resource authority. The record is bound to one exact application origin and
person. Its owner-signed content contains only the catalog locator and the access
needed to retrieve that authoritative catalog. It does not copy the catalog or
resource contents into Identity.

The signed application approval distinguishes `ready`, `empty` and
`unavailable` catalog results. `ready` contains one or more verified entries;
`empty` means a successful lookup found no entry, or a current Identity profile
is known to have no Rusty service pins. The absence of a pin from an enrolled
device's stale local profile does not establish an empty catalog. When saved
Identity peer contacts exist, the provider must finish that profile exchange
before taking a no-pin approval snapshot. Failed or timed-out synchronization
produces `unavailable`, not `empty`. A device which already has the verified
service locator need not wait for another Identity device to be online merely
to query Rusty. `unavailable` also means catalog lookup failed. The approval digest
binds this status and its entries. An application may start a new catalog flow
only for `empty`; `unavailable` keeps local work intact and exposes a retryable
state.

For a Rusty service that advertises paginated catalog lookup, the SDK signs each
page request and verifies the returned cursor and page before requesting more.
The page size does not limit the stored catalog. The signed application approval
continues to bound its total encrypted bytes.

When the application requests a bootstrap during ordinary sign-in, the returned
envelope SHALL bind the exact application origin, person ID, app device ID,
original sign-in challenge, bootstrap revision and expiry. The SDK owns envelope
sealing, opening, binding validation and proof verification. Bootstrap secrets
SHALL NOT appear in redirect URLs, browser history, telemetry or external
referrers. Root keys, recovery evidence and data for other applications SHALL NOT
be included. The resource provider still verifies its current signed owner grant
before exposing the catalog or any resource.

A fresh local application has its own Identity and owns its initial board. An
untouched default board must not block ordinary sign-in: once the verified target
catalog is ready, discard that default and select the approved person's board.
Do not carry the default into the new catalog as another person's visitor board.

If local boards contain user changes, ask before switching. The user may adopt
those boards into the approved Identity or stay with the current local Identity
and boards. Adoption preserves content and explicitly records the authorized
ownership change; staying cancels the switch. There is no unnamed local holding
area and no silent reassignment. A failed catalog lookup preserves local data,
reports the failure and offers a fresh sign-in attempt.

#### Scenario: Sign-in restores the selected person's current catalog

- **GIVEN** an application has a current owner-issued catalog locator and scoped
  access record for the selected Identity, and this device has only its normal
  anonymous initial board
- **WHEN** the user approves ordinary same-tab sign-in and the application
  verifies the exact-origin, person, device, challenge, revision and expiry
  bindings
- **THEN** the application loads only resources allowed by the current owner
  authority and selects the person's authorized resource
- **AND** it discards an untouched initial board; changed local boards require
  the explicit adopt-or-stay choice before switching
- **AND** an existing approved device receives the latest owner-signed revision
  through Identity synchronization before using it

#### Scenario: Bootstrap is absent or denied

- **GIVEN** a valid Identity approval but no current owner-issued bootstrap, or a
  bootstrap that is expired, revoked or for another app, person or device
- **WHEN** the application returns from Identity
- **THEN** it keeps local anonymous work active and intact, reports resource
  access as pending or unavailable, and offers a fresh retry
- **AND** it does not infer ownership from the person ID or use another
  application's credentials

**Implementation status:** The SDK and Rusty transport now define a bounded,
owner-authorized catalog-access exchange. Tincanban caller and Identity provider
integration are present; cold-provider profile-readiness and live cross-device
acceptance require their own evidence. The [readiness model](../formal/IdentitySignIn.md)
checks bounded ordering and required negative controls, not implementation
conformance. The transport carries an opaque catalog locator and
scoped access record; it does not grant board membership or expose catalog data
to Identity. Do not substitute an unbound URL secret, manual pairing/recovery as
a sign-in prerequisite, root-key conversion or a new service.

### Tincanban presentation

- Before sign-in, the application presents **Sign in**.
- The connected profile, photo, refresh and editing actions live together in
  Settings → Identity. The header must not add a separate Identity or avatar
  control duplicating that section.
- Profile editing has one owner in Identity. An application may show the verified
  profile and open its editor with a return route; it must not present an unrelated
  editable copy as if it were the connected Identity profile.
- A saved certificate with an unavailable profile produces an explicit loading
  or failure state. It must not fall back to an onboarding menu that hides the
  existing sign-in.

## Reconnecting an existing owner's board

A participant may retain a board whose current owner no longer has its local
application configuration. This is a copy exchange with the existing owner,
separate from ordinary sign-in, device enrollment and ownership transfer.

**Connect owner device** creates one expiring QR/link for one exact workspace.
The link contains rendezvous data and a pairing secret, never board content,
storage credentials, private Identity keys or a membership grant. The receiving
device must already have the current owner's verified Identity.

The SDK verifies the receiver before reading source workspace state, then binds
the challenge and approval to that invitation, workspace, logical authority,
opaque storage scope, both endpoints, devices, nonce and expiry. A wrong Identity
cannot read the copy, write local state or consume the owner's invitation.

Before commit, the receiver independently verifies the source's current read
admission, causal history, current controller and original owner-signed storage
connection. Logical workspace IDs and opaque Rusty scope IDs remain distinct.
An existing historical connection may be used as signed evidence in this exchange;
this does not change ordinary Rusty network authorization or issue a new principal.
A source lacking the required scoped key material reports it unavailable.

The signed offer also carries the source's existing DurableMesh invitation
envelope. The SDK verifies its current owner, source grant and persistent source
route. The application receives that envelope through its existing invitation
path so the restored workspace retains its shared transport secret and peer
contacts; it must not mint a replacement secret or substitute the one-shot
reconnect endpoint.

SDK framing and existing bounded history readers carry the verified snapshot,
archive data and scoped configuration. The application admits and durably saves
them under the same workspace ID, registers that owner's catalog and activates
the existing owner configuration. Only then may the SDK return a receipt. Retry
must not create another board or accept changed evidence as the same commit.
Owner, role and authority epoch remain unchanged. Offline exchange uses locally
verified authority; learned revocations retain the consistency rules below.

See the [browser runtime interface](../packages/mesh-runtime/README.md).

## Server sessions and sign-out

The service owns a short-lived, one-time challenge and browser-bound login intent.
Successful verification creates a bounded, HttpOnly session. Protected mutations
also require the expected origin and CSRF protection. The verifier's result must
distinguish a valid person from the set of resources that person may access.

Sign-out invalidates the application session and returns to a visible sign-in
screen. Reload must not restore that session. Signing out of one application
does not erase Identity, browser boards or other applications' sessions.

A separately labelled administrator entry uses a server-managed secret. It is
not Identity recovery and must not make one configured person a universal
operator. If HTTP Basic authentication is retained for that entry, its browser
credential caching must not be presented as a logout-capable ordinary session.

## Resource access policy

Every protected read or write resolves a resource and applies its provider's
current policy to the authenticated principal. Resource ownership is stored or
cryptographically verified by that provider; it is not inferred from a display
name, a resource ID supplied by the caller, or a successful sign-in.

TinSink initially permits analytics and log access only to a resource's current
**owner**. Editor and visitor roles do not receive this permission. The decision
belongs in one named access-policy function so changing this product rule does
not require editing unrelated query handlers. Filtering applies before event
deduplication, totals, aggregation, pagination and export. An owner of one resource
must not learn another resource's events or protected metadata.

Reflux initially permits ordinary users to list, read and manage only workflows
they own. New workflows receive the creator's verified Identity person ID.
Existing unowned workflows require an explicit administrative assignment;
sign-in must never claim them automatically. Service-wide administration and
executor configuration require the separate administrator authority.

A valid Identity with no owned resources receives an authenticated empty view
with an explanation. It must not receive all service data or a misleading
cryptographic sign-in failure. New resource ownership and explicit administrative
assignment must be durable and independently enforceable by the resource owner.

Legacy per-service owner allowlists and Tincanban-mediated service-login routes
must not remain alternate ways around these checks. A static deployment field
containing one person's key is not the resource-access model.

## Connecting resources to workflows

Reflux owns a workflow; the board or learning service owns the resource the
workflow wants to use. Workflow ownership does not implicitly authorize external
resource access.

1. The owner selects a resource operation while configuring a workflow.
2. The resource provider identifies the person through Identity and verifies the
   person's current authority over that resource.
3. The provider shows the selected workflow, resource, operations and lifetime.
   Approval issues a grant for the workflow's own principal and exact scope.
4. The caller persists the verified connection and returns to the same workflow.
   Retry after an uncertain response must resume or safely replace that intent
   without creating a second independent grant silently.
5. Execution verifies the grant and current policy. Expiry or learned revocation
   stops further authorized operations and produces an actionable workflow state.

The shared resource client/provider interface owns connection challenges,
proofs, replay protection, grants and their verification. Product adapters define
the resource vocabulary and enforce operations. They must not recreate a second
signing or HTTP protocol around that interface.

For Tincanban automation, a grant can constrain board, columns, fields and expiry.
For Repetitor, its local account must be explicitly linked to Identity before
Identity-based ownership can replace the current account/token relationship.
The provider must preserve that account's actual ownership; matching names or
assuming that all users belong to one person is insufficient.

### Workspace grants and authority storage

`@meta-uber/mesh-workspace` exports `createAutomationWorkspaceGrant` for explicitly scoped automation. The host chooses the board, columns, fields, and expiry, provides a current signing guard, and persists the approval intent and its `grantId` for retries. The SDK validates and signs the wire data. `parseAutomationGrantScope` validates detached evidence and preserves its exact scope.

`mesh-peer-store` keeps owner history, grants, revocations, transfers, and succession records in its durable `authority` store. Leaving an active mesh clears peers and transport credentials while preserving that signed authority. A full local-data reset can clear both.

## Rusty and learned revocations

Rusty is infrastructure linked through the signed Identity service catalog.
An approved endpoint and service key are discovered once for that Identity;
applications choose which resources replicate there. A server is not repeatedly
added as a separate per-board identity relationship.

Replacing a Rusty service key requires explicit approval of that service link.
An obsolete cached approval must not override a newer verified catalog removal.
The catalog is a discovery projection, not permission to read arbitrary encrypted
resources. Resource-level storage policies remain independently verified.

Offline local work and authorized offline exchange remain available. Revocations
take effect when learned and verified; the system must describe this consistency
limit rather than claim immediate global revocation while disconnected. A learned
revocation cannot be forgotten through an older snapshot. When a durable domain
change requires propagation, persist its delivery intent atomically or make that
intent reconstructible from authoritative state.

## Failure and verification contract

Errors distinguish denial, expired intent, callback delivery, invalid evidence,
profile loading, missing resource permission and unavailable infrastructure.
Browser text must not collapse all of them into an uninformative retry loop.
Diagnostics retain bounded operation and reason codes, with no credentials,
approval fragments, private keys or resource content.

Required acceptance coverage includes:

- Same-tab approval and denial, fresh retry, origin mismatch, replay and expiry.
- Signed-in profile and photo after return and reload; visible profile-load failure.
- Session sign-out followed by reload.
- Owner access to one resource and denial of another; editor/visitor denial and
  an authenticated empty view for a person without resources.
- Explicit resource assignment and workflow creation under the verified owner.
- Delegated resource connection, retry, expiry and learned revocation.
- Export/import preserving board content under the importing Identity without
  importing old participant authority as the new owner's authority.
- Actual SDK-to-server compatibility, including omitted JSON defaults, delegated
  certificate chains and distinct resource/storage IDs.

Production publication uses committed source and immutable checked artifacts.
Changes must reach each repository's main branch, pass its applicable CI and be
verified at the served revision. A local test, a feature-branch commit or a dirty
checkout deployment is not publication evidence.

### Replacing a registered storage principal

An owner explicitly installing a higher workspace membership epoch may provide
`signRevocation` to the SDK registration call. On a fresh `X-Rusty-Request-Id`,
Rusty can return HTTP 200 with a `replacement` envelope under `RUSTY/2`; this is
pending control-plane work, not a successful registration. The signed statement
binds the service, origin, storage scope, workspace, controller, subject, desired
grant and epoch, previous installed grant and epoch, challenge, canonical request
hash and issue time. No other principal or equal/newer epoch can be retired.
The SDK verifies all bindings, checks host freshness, obtains the existing signed
durable revocation receipt and repeats the exact registration; only HTTP 204
completes installation. Hosts retain the current signed workspace membership,
not a second mutable access registry. Revocations survive restart, so interrupted
retries can finish even when the old grant is absent locally. Ordinary reads never
perform this lifecycle operation. Clients without the opt-in retain the existing
prior-revocation rejection.
