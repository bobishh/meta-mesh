import { publicKeyId, verifyEnvelope, type SignedEnvelope } from "@meta-uber/mesh-identity"
import { createRustyAutomationCredentialRequest, createRustyIdentityRequestProof, type RustyAutomationCredentialRequestOptions, type RustyAutomationOperationBinding } from "./rustyIdentityRequestProof"
import { decodeBlindBytes, fetchRusty, readRustyJsonBody, rustyOrigin, type RustyFetch } from "./rustyReplica"
import { verifyRustyResourcePrincipalRevocationReceipt } from "./rustyPrincipalRevocationClient"

const tokenPrefix = "ac1."
const maximumLifetimeMs = 300_000
const renewalMarginMs = 60_000

export type RustyAutomationCredentialEvidence = SignedEnvelope<{
  kind: "automation-service-credential"
  version: 1
  grantId: string
  approvalSignature: string
  deviceId: string
  scopeId: string
  authorityRevision: number
  issuedAt: number
  expiresAt: number
  operation?: RustyAutomationOperationBinding
}>

export type RustyAutomationOperationEvidence = {
  issuerPublicKey: string
  credential: RustyAutomationCredentialEvidence
}

export type { RustyAutomationOperationBinding }

export type RustyAutomationCredential = {
  token: string
  expiresAt: number
  evidence: RustyAutomationCredentialEvidence
}

export type RustyAutomationCredentialOptions = RustyAutomationCredentialRequestOptions & {
  workspaceId: string
  approvalSignature: string
  fetcher?: RustyFetch
}

export class RustyAutomationAccessError extends Error {
  constructor(readonly state: "revoked" | "denied" | "unavailable", cause?: unknown) {
    const message = {
      revoked: "Automation access was revoked",
      denied: "Rusty did not authorize automation access",
      unavailable: "Automation credential unavailable",
    }[state]
    super(message, { cause })
    this.name = "RustyAutomationAccessError"
  }
}

export function createRustyAutomationCredentials(options: RustyAutomationCredentialOptions) {
  const now = options.now ?? Date.now
  let current: RustyAutomationCredential | undefined
  let pending: Promise<RustyAutomationCredential> | undefined

  function confirm(): Promise<RustyAutomationCredential> {
    pending ??= requestCredential(options, now)
      .then(credential => { current = credential; return credential })
      .catch((error: unknown) => { current = undefined; throw error })
      .finally(() => { pending = undefined })
    return pending
  }

  function get(): Promise<RustyAutomationCredential> {
    if (current && current.expiresAt - now() > renewalMarginMs) return Promise.resolve(current)
    return confirm()
  }

  return {
    get,
    confirm,
    async fetch(target: string, init: RequestInit): Promise<Response> {
      const url = new URL(target)
      if (url.origin !== rustyOrigin(options.origin) || url.username || url.password || url.hash ||
          !url.pathname.startsWith(`/v2/scopes/${options.scopeId}/`)) {
        throw new Error("Rusty automation request does not match its configured scope")
      }
      const method = (init.method ?? "GET").toUpperCase()
      if (!["GET", "POST", "PUT"].includes(method)) throw new Error("Invalid Rusty automation request method")
      const action = method === "PUT" || (method === "POST" && url.pathname.endsWith("/checkpoint")) ? "write" : "read"
      const bytes = requestBodyBytes(init.body)
      const { token } = await get()
      const proof = await createRustyIdentityRequestProof({
        ...options, token, method, action, url: url.href, bodyBytes: bytes,
      })
      const headers = new Headers(init.headers)
      for (const [name, value] of Object.entries(proof.headers)) headers.set(name, value)
      return fetchRusty(proof.url, { ...init, method, headers }, options.fetcher)
    },
    async attest(operation: RustyAutomationOperationBinding): Promise<RustyAutomationOperationEvidence> {
      const { evidence } = await requestCredential(options, now, operation)
      return { issuerPublicKey: options.servicePublicKey, credential: evidence }
    },
  }
}

function requestBodyBytes(body: RequestInit["body"]): Uint8Array {
  if (body == null) return new Uint8Array()
  if (typeof body === "string") return new TextEncoder().encode(body)
  if (body instanceof ArrayBuffer) return new Uint8Array(body)
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength)
  throw new Error("Invalid Rusty automation request body")
}

async function requestCredential(options: RustyAutomationCredentialOptions, now: () => number,
  operation?: RustyAutomationOperationBinding) {
  try {
    const request = await createRustyAutomationCredentialRequest(options, operation)
    const response = await fetchRusty(request.url, {
      method: "POST", body: request.body,
      headers: { ...request.headers, ...(request.body ? { "Content-Type": "application/json" } : {}) },
      cache: "no-store", signal: AbortSignal.timeout(10_000),
    }, options.fetcher)
    const body = await readRustyJsonBody(response, 8 * 1024) as { credential?: unknown; revocation?: unknown } | null
    if (response.status === 403 && body?.revocation) {
      const receipt = await verifyRustyResourcePrincipalRevocationReceipt({
        origin: options.origin, servicePublicKey: options.servicePublicKey,
        storageScopeId: options.scopeId, workspaceId: options.workspaceId,
        grantId: options.grantId, subjectPersonId: options.identity.personId,
        policyEpoch: options.policyEpoch, receipt: body.revocation, now,
      }).catch(() => undefined)
      if (receipt) throw new RustyAutomationAccessError("revoked")
    }
    if (response.status === 401 || response.status === 403) throw new RustyAutomationAccessError("denied")
    if (!response.ok) throw new RustyAutomationAccessError("unavailable")
    return await verifyCredential(body?.credential, options, now(), operation)
  } catch (error) {
    if (error instanceof RustyAutomationAccessError) throw error
    throw new RustyAutomationAccessError("unavailable", error)
  }
}

async function verifyCredential(token: unknown, options: RustyAutomationCredentialOptions, now: number,
  operation?: RustyAutomationOperationBinding): Promise<RustyAutomationCredential> {
  if (typeof token !== "string" || !token.startsWith(tokenPrefix) || token.length > 4 * 1024) {
    throw new Error("Malformed Rusty automation credential")
  }
  const bytes = decodeBlindBytes(token.slice(tokenPrefix.length))
  const evidence = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as RustyAutomationCredentialEvidence
  const payload = evidence?.payload
  if (!payload || Object.keys(evidence).length !== 3 || Object.keys(payload).length !== (operation ? 10 : 9) ||
      (operation
        ? !payload.operation || Object.keys(payload.operation).length !== 2 ||
          payload.operation.kind !== operation.kind || payload.operation.signature !== operation.signature
        : payload.operation !== undefined) ||
      payload.kind !== "automation-service-credential" || payload.version !== 1 ||
      payload.grantId !== options.grantId || payload.approvalSignature !== options.approvalSignature ||
      payload.deviceId !== options.deviceId || payload.scopeId !== options.scopeId ||
      !Number.isSafeInteger(payload.authorityRevision) || payload.authorityRevision < 1 ||
      !Number.isSafeInteger(payload.issuedAt) || payload.issuedAt > now ||
      !Number.isSafeInteger(payload.expiresAt) || payload.expiresAt <= now ||
      payload.expiresAt - payload.issuedAt > maximumLifetimeMs ||
      evidence.signerKeyId !== await publicKeyId(options.servicePublicKey) ||
      !await verifyEnvelope(evidence, options.servicePublicKey, "MESH-AUTOMATION-SERVICE/1")) {
    throw new Error("Invalid Rusty automation credential binding")
  }
  return { token, expiresAt: payload.expiresAt, evidence }
}
