import { authorizeIdentityDataDevice, verifyIdentityAuthorityView,
  type IdentityAuthorityView, type LocalProfile, type VerifiedIdentityAuthorityView } from "@meta-uber/mesh-identity"
import { createOwnerReconnectInvite, createPairingSecret, encodePairingFrame, decodePairingFrame, invitationUrl,
  type OwnerReconnectInvitation } from "@meta-uber/mesh-pairing"
import { meshNetworkConnection, waitForRelayUrl, type IrohConnection, type IrohNode, type MeshConnection, type MeshStream } from "@meta-uber/mesh-transport"
import {
  BrowserWorkspaceRuntime, readWorkspacePeerOrPairing, createOwnerReconnectApproval, createOwnerReconnectChallenge,
  createOwnerReconnectHello, createOwnerReconnectOffer, createOwnerReconnectReceipt, encodeOwnerReconnectMessage,
  ownerReconnectApprovalIntent, ownerReconnectAuthenticatedPeer, verifyOwnerReconnectOffer, verifyOwnerReconnectReceipt,
  type OwnerReconnectApproval, type OwnerReconnectAuthenticatedPeer, type OwnerReconnectChallenge,
  type OwnerReconnectOffer, type OwnerReconnectReceipt, type OwnerReconnectSession, type OwnerReconnectSourceState,
  type VerifiedOwnerReconnectWorkspace,
} from "@meta-uber/mesh-workspace"
import { initializeBrowserIdentityRuntime } from "./browserIdentityEnrollment"

const frameType = "mesh-owner-reconnect-v1"
const maxWireFrameBytes = 16 * 1024 * 1024
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })

type Acceptor = { accept(): Promise<IrohConnection | undefined>; close(): Promise<void> }
export type BrowserOwnerReconnectHost = {
  invitation: OwnerReconnectInvitation
  inviteUrl: string
  done: Promise<void>
  close(): Promise<void>
}

export type StartBrowserOwnerReconnectHostOptions<S> = {
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  origin: string
  workspaceId: string
  /** Current owner identity from the already-known workspace credential; checked before reading board state. */
  expectedOwner: { personId: string; publicKey: string }
  readSource(peer: OwnerReconnectAuthenticatedPeer, endpoint: string): OwnerReconnectSourceState | Promise<OwnerReconnectSourceState>
  openWorkspace(source: OwnerReconnectSourceState, signal: AbortSignal): Promise<BrowserWorkspaceRuntime<S>>
  ensureCurrent?(): void | Promise<void>
  relayUrls?: string[]
  signal?: AbortSignal
}

export type ConnectBrowserOwnerReconnectOptions = {
  invitation: OwnerReconnectInvitation
  profile: LocalProfile
  authorityView: IdentityAuthorityView
  approve(request: { workspaceId: string; scopeId: string; ownerPersonId: string; sourcePersonId: string;
    sourceRole: "editor" | "visitor"; expiresAt: string }): boolean | Promise<boolean>
  commit(workspace: VerifiedOwnerReconnectWorkspace, transport: OwnerReconnectTransport): void | Promise<void>
  ensureCurrent?(): void | Promise<void>
  relayUrls?: string[]
  signal?: AbortSignal
}

export type OwnerReconnectTransport = { connection: MeshConnection; localEndpointId: string; signal: AbortSignal }

/** Host one exact workspace for its verified current owner. Workspace data remains behind approval. */
export async function startBrowserOwnerReconnectHost<S>(options: StartBrowserOwnerReconnectHostOptions<S>): Promise<BrowserOwnerReconnectHost> {
  validateOrigin(options.origin)
  if (!options.workspaceId || !options.expectedOwner.personId || !options.expectedOwner.publicKey) {
    throw new Error("Owner reconnect requires one workspace and its current owner")
  }
  await ensureCurrent(options.ensureCurrent, options.signal)
  const authority = await currentView(options.profile, options.authorityView)
  await authorizeIdentityDataDevice(authority, options.profile.device.deviceId)
  const transport = await initializeBrowserIdentityRuntime()
  const node = await transport.BrowserNode.start(randomBytes(32), options.relayUrls)
  let relayUrl: string
  let acceptor: Acceptor
  try {
    relayUrl = await waitForRelayUrl(node, { timeoutMs: 10_000, signal: options.signal })
    acceptor = await abortable(node.accept(), options.signal, () => node.close("Owner reconnect host cancelled"))
  } catch (error) {
    await node.close("Owner reconnect host failed to start").catch(() => undefined)
    throw error
  }
  const secret = createPairingSecret()
  const invitation = createOwnerReconnectInvite(node.endpointId, secret, options.profile, options.workspaceId, { relayUrl })
  const session = sessionFromInvitation(invitation)
  let closed = false
  let activeRaw: IrohConnection | undefined
  let closePromise: Promise<void> | undefined
  const close = async () => {
    if (closePromise) return closePromise
    closed = true
    closePromise = (async () => {
      await acceptor.close().catch(() => undefined)
      await activeRaw?.close().catch(() => undefined)
      await node.close("Owner reconnect host closed").catch(() => undefined)
    })()
    return closePromise
  }
  const done = serveOwnerReconnectHost({ options, node, acceptor, session, secret, setActive: raw => { activeRaw = raw }, isClosed: () => closed })
    .finally(() => { void close() })
  void done.catch(() => undefined)
  if (options.signal) {
    const abort = () => { void close() }
    options.signal.addEventListener("abort", abort, { once: true })
    void done.finally(() => options.signal?.removeEventListener("abort", abort)).catch(() => undefined)
  }
  return { invitation, inviteUrl: invitationUrl(options.origin, invitation), done, close }
}

/** Prove current Identity ownership before reading a scope offer; commit owns durable workspace admission. */
export async function connectBrowserOwnerReconnect(options: ConnectBrowserOwnerReconnectOptions): Promise<{ workspaceId: string; offerDigest: string }> {
  const invitation = options.invitation
  if (!invitation || invitation.kind !== "owner-reconnect" || Date.parse(invitation.expiresAt) <= Date.now()) {
    throw new Error("Invalid or expired owner reconnect invitation")
  }
  const signal = sessionSignal(options.signal, invitation.expiresAt)
  options = { ...options, signal }
  await ensureCurrent(options.ensureCurrent, signal)
  const ownerView = await currentView(options.profile, options.authorityView)
  const transport = await initializeBrowserIdentityRuntime()
  const node = await transport.BrowserNode.start(randomBytes(32), options.relayUrls)
  let raw: IrohConnection | undefined
  try {
    const relay = await waitForRelayUrl(node, { timeoutMs: 10_000, signal: options.signal })
    raw = await abortable(node.dialRelay(invitation.issuerEndpoint, invitation.issuerRelayUrl ?? relay), options.signal,
      () => node.close("Owner reconnect dial cancelled"), connection => connection.close())
    if (raw.remoteEndpointId && raw.remoteEndpointId !== invitation.issuerEndpoint) throw new Error("Owner reconnect endpoint changed")
    const connection = meshNetworkConnection(raw, new transport.WasmIngressBudgetProfile(), frameType)
    const session = sessionFromInvitation(invitation)
    const hello = await createOwnerReconnectHello({ session, profile: options.profile, authorityView: ownerView, endpointId: node.endpointId })
    const helloStream = await abortable(connection.openStream(), options.signal, () => raw?.close(), stream => stream.reset?.())
    await sendOnStream(helloStream, invitation.secret, hello, options.signal)
    const challengeValue = await readOnStream(helloStream, invitation.secret, options.signal)
    if (isRejected(challengeValue, sessionFromInvitation(invitation))) {
      await sendOneWay(connection, invitation.secret, { kind: "owner-reconnect-rejection-ack", invitationId: invitation.invitationId }, options.signal)
      throw new Error("This invitation is for a different workspace owner")
    }
    const challenge = challengeValue as OwnerReconnectChallenge
    assertRemoteSourceEndpoint(challenge, raw.remoteEndpointId, invitation.issuerEndpoint)
    const intent = await ownerReconnectApprovalIntent({ session, hello, challenge, profile: options.profile, authorityView: ownerView })
    if (!await abortable(Promise.resolve(options.approve(intent)), options.signal, () => raw?.close())) {
      await sendOneWay(connection, invitation.secret, { kind: "owner-reconnect-declined", invitationId: session.invitationId })
      throw new Error("Owner declined workspace reconnect")
    }
    await ensureCurrent(options.ensureCurrent, options.signal)
    const approval: OwnerReconnectApproval = await createOwnerReconnectApproval({ session, hello, challenge,
      profile: options.profile, authorityView: await currentView(options.profile, options.authorityView) })
    const approvalStream = await abortable(connection.openStream(), options.signal, () => raw?.close(), stream => stream.reset?.())
    await sendOnStream(approvalStream, invitation.secret, approval, options.signal)
    const offer = await readOnStream(approvalStream, invitation.secret, signal) as OwnerReconnectOffer
    const verified = await verifyOwnerReconnectOffer({ session, hello, challenge, approval, offer, profile: options.profile,
      authorityView: await currentView(options.profile, options.authorityView), ownerEndpointId: node.endpointId })
    await ensureCurrent(options.ensureCurrent, signal)
    await options.commit(verified, { connection, localEndpointId: node.endpointId, signal })
    await ensureCurrent(options.ensureCurrent, signal)
    const receipt: OwnerReconnectReceipt = await createOwnerReconnectReceipt({ session, profile: options.profile,
      authorityView: await currentView(options.profile, options.authorityView), verified })
    const receiptStream = await abortable(connection.openStream(), options.signal, () => raw?.close(), stream => stream.reset?.())
    await sendOnStream(receiptStream, invitation.secret, receipt, options.signal)
    const accepted = parseReceiptAccepted(await readOnStream(receiptStream, invitation.secret, options.signal))
    if (accepted.offerDigest !== verified.offerDigest) throw new Error("Owner reconnect receipt was not accepted")
    return { workspaceId: verified.workspaceId, offerDigest: verified.offerDigest }
  } finally {
    await raw?.close().catch(() => undefined)
    await node.close("Owner reconnect completed").catch(() => undefined)
  }
}

async function serveOwnerReconnectHost<S>(input: {
  options: StartBrowserOwnerReconnectHostOptions<S>; node: IrohNode; acceptor: Acceptor; session: OwnerReconnectSession;
  secret: string; setActive(raw?: IrohConnection): void; isClosed(): boolean
}): Promise<void> {
  const signal = sessionSignal(input.options.signal, input.session.expiresAt)
  const options = { ...input.options, signal }
  while (!input.isClosed()) {
    const raw = await abortable(input.acceptor.accept(), signal, () => input.acceptor.close(), connection => connection?.close())
    if (!raw) throw new Error("Owner reconnect listener closed before a peer connected")
    input.setActive(raw)
    try {
      const transport = await initializeBrowserIdentityRuntime()
      const connection = meshNetworkConnection(raw, new transport.WasmIngressBudgetProfile(), frameType)
      const helloStream = await abortable(connection.acceptStream(), signal, () => raw.close(), stream => stream.reset?.())
      const hello = await readOnStream(helloStream, input.secret, signal) as { payload: { ownerEndpointId: string } }
      if (hello.payload.ownerEndpointId !== raw.remoteEndpointId) throw new Error("Owner reconnect hello endpoint does not match transport")
      const peer = await ownerReconnectAuthenticatedPeer(input.session, hello as never)
      if (peer.personId !== options.expectedOwner.personId ||
          (hello as { payload: { ownerPublicKey?: string } }).payload.ownerPublicKey !== options.expectedOwner.publicKey) {
        await sendOnStream(helloStream, input.secret, { kind: "owner-reconnect-rejected", invitationId: input.session.invitationId,
          reason: "wrong-identity" }, signal)
        try {
          const ackSignal = AbortSignal.any([signal, AbortSignal.timeout(5_000)])
          const ackStream = await abortable(connection.acceptStream(), ackSignal, () => raw.close(), stream => stream.reset?.())
          const ack = await readOnStream(ackStream, input.secret, ackSignal)
          if (!isRejectionAck(ack, input.session)) await ackStream.reset?.()
        } catch (error) {
          if (signal.aborted) throw error
        }
        continue
      }
      await ensureCurrent(options.ensureCurrent, signal)
      const source = await options.readSource(peer, input.node.endpointId)
      const challenge = await createOwnerReconnectChallenge({ session: input.session, hello: hello as never,
        profile: options.profile, authorityView: await currentView(options.profile, options.authorityView),
        source, sourceEndpointId: input.node.endpointId })
      await sendOnStream(helloStream, input.secret, challenge, signal)

      const approvalStream = await abortable(connection.acceptStream(), signal, () => raw.close(), stream => stream.reset?.())
      const approvalValue = await readOnStream(approvalStream, input.secret, signal)
      if (isDeclined(approvalValue, input.session)) throw new Error("Owner declined workspace reconnect")
      const approval = approvalValue as OwnerReconnectApproval
      await ensureCurrent(options.ensureCurrent, signal)
      const offerSource = await options.readSource(peer, input.node.endpointId)
      const offer = await createOwnerReconnectOffer({ session: input.session, hello: hello as never, challenge, approval,
        profile: options.profile, authorityView: await currentView(options.profile, options.authorityView),
        source: offerSource, sourceEndpointId: input.node.endpointId })
      const replica = await options.openWorkspace(offerSource, signal)
      await sendOnStream(approvalStream, input.secret, offer, signal)
      while (!input.isClosed()) {
        const request = await abortable(readWorkspacePeerOrPairing(connection), signal, () => raw.close())
        await ensureCurrent(options.ensureCurrent, signal)
        if (request.workspacePeer) {
          await BrowserWorkspaceRuntime.receiveRoutedPeer(connection,
            id => id === input.session.workspaceId ? replica : undefined, request)
          continue
        }
        const value: unknown = JSON.parse(decoder.decode(decodePairingFrame(request.frame, frameType, input.secret)))
        if (!isReceipt(value)) throw new Error("Expected the owner reconnect receipt")
        await verifyOwnerReconnectReceipt({ session: input.session, hello: hello as never, challenge, offer, receipt: value })
        await sendOnStream(request.stream, input.secret, { kind: "owner-reconnect-receipt-accepted", offerDigest: value.payload.offerDigest }, signal)
        return
      }
      throw new Error("Owner reconnect host closed")
    } finally {
      await raw.close().catch(() => undefined)
      input.setActive(undefined)
    }
  }
  throw new Error("Owner reconnect host closed")
}

function sessionFromInvitation(invite: OwnerReconnectInvitation): OwnerReconnectSession {
  return { invitationId: invite.invitationId, workspaceId: invite.workspaceId, issuerPersonId: invite.issuerPersonId,
    issuerDeviceId: invite.issuerDeviceId, issuerPublicKey: invite.issuerPublicKey, issuerEndpoint: invite.issuerEndpoint,
    ...(invite.issuerRelayUrl ? { issuerRelayUrl: invite.issuerRelayUrl } : {}), expiresAt: invite.expiresAt, secret: invite.secret }
}

async function currentView(profile: LocalProfile, value: IdentityAuthorityView): Promise<VerifiedIdentityAuthorityView> {
  const view = await verifyIdentityAuthorityView(value)
  if (view.personId !== profile.identity.personId || view.identityPublicKey !== profile.identity.publicKey ||
      !await authorizeIdentityDataDevice(view, profile.device.deviceId)) throw new Error("Owner reconnect Identity authority is not current")
  return view
}

async function sendOneWay(connection: MeshConnection, secret: string, value: unknown, signal?: AbortSignal) {
  const stream = await abortable(connection.openStream(), signal, undefined, created => created.reset?.())
  await sendOnStream(stream, secret, value, signal)
}

async function sendOnStream(stream: MeshStream, secret: string, value: unknown, signal?: AbortSignal): Promise<void> {
  const bytes = value && typeof value === "object" && "payload" in value && "signerKeyId" in value
    ? encodeOwnerReconnectMessage(value as never) : encoder.encode(JSON.stringify(value))
  const frame = encodePairingFrame(frameType, secret, bytes)
  if (frame.byteLength > maxWireFrameBytes) throw new Error("Owner reconnect frame exceeds its size bound")
  await abortable(stream.send(frame), signal, () => stream.reset?.())
  await abortable(stream.closeSend(), signal, () => stream.reset?.())
}

async function readOnStream(stream: MeshStream, secret: string, signal?: AbortSignal): Promise<unknown> {
  const frame = await abortable(stream.read(maxWireFrameBytes), signal, () => stream.reset?.())
  const bytes = decodePairingFrame(frame, frameType, secret)
  try { return JSON.parse(decoder.decode(bytes)) as unknown }
  catch { throw new Error("Invalid owner reconnect transport message") }
}

function parseReceiptAccepted(value: unknown): { offerDigest: string } {
  if (!value || typeof value !== "object" || (value as {kind?: unknown}).kind !== "owner-reconnect-receipt-accepted" ||
      typeof (value as {offerDigest?: unknown}).offerDigest !== "string") throw new Error("Owner reconnect receipt was not acknowledged")
  return value as { offerDigest: string }
}

function isReceipt(value: unknown): value is OwnerReconnectReceipt {
  return Boolean(value && typeof value === "object" && (value as OwnerReconnectReceipt).payload?.kind === "mesh-owner-reconnect-receipt")
}

function isDeclined(value: unknown, session: OwnerReconnectSession): boolean {
  const item = value as {kind?: unknown; invitationId?: unknown}
  return item?.kind === "owner-reconnect-declined" && item.invitationId === session.invitationId
}

function isRejected(value: unknown, session: OwnerReconnectSession): boolean {
  const item = value as { kind?: unknown; invitationId?: unknown; reason?: unknown }
  return item?.kind === "owner-reconnect-rejected" && item.invitationId === session.invitationId && item.reason === "wrong-identity"
}

function isRejectionAck(value: unknown, session: OwnerReconnectSession): boolean {
  const item = value as { kind?: unknown; invitationId?: unknown }
  return item?.kind === "owner-reconnect-rejection-ack" && item.invitationId === session.invitationId
}

function assertRemoteSourceEndpoint(challenge: OwnerReconnectChallenge, actual: string | undefined, expected: string) {
  if (!challenge.payload || challenge.payload.sourceEndpointId !== expected || (actual && actual !== expected)) {
    throw new Error("Owner reconnect source endpoint does not match the invitation")
  }
}

function randomBytes(length: number) { return crypto.getRandomValues(new Uint8Array(length)) }

async function ensureCurrent(ensure: (() => void | Promise<void>) | undefined, signal: AbortSignal | undefined) {
  if (signal?.aborted) throw new Error("Owner reconnect cancelled")
  await ensure?.()
  if (signal?.aborted) throw new Error("Owner reconnect cancelled")
}
function sessionSignal(signal: AbortSignal | undefined, expiresAt: string): AbortSignal {
  const remaining = Date.parse(expiresAt) - Date.now()
  if (!Number.isFinite(remaining) || remaining <= 0) throw new Error("Owner reconnect invitation expired")
  const deadline = AbortSignal.timeout(remaining)
  return signal ? AbortSignal.any([signal, deadline]) : deadline
}
function validateOrigin(value: string) {
  const origin = new URL(value)
  if (origin.origin !== value || (origin.protocol !== "https:" && origin.hostname !== "localhost" && origin.hostname !== "127.0.0.1")) {
    throw new Error("Owner reconnect requires an exact HTTPS or local origin")
  }
}
function abortable<T>(promise: Promise<T>, signal?: AbortSignal, close?: () => void | Promise<void>,
  disposeLate?: (value: T) => void | Promise<void>): Promise<T> {
  if (!signal) return promise
  if (signal.aborted) {
    void Promise.resolve(close?.()).catch(() => undefined)
    void promise.then(value => Promise.resolve(disposeLate?.(value)).catch(() => undefined), () => undefined)
    return Promise.reject(new Error("Owner reconnect cancelled"))
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false
    const abort = () => {
      if (settled) return
      settled = true
      signal.removeEventListener("abort", abort)
      void Promise.resolve(close?.()).catch(() => undefined)
      reject(new Error("Owner reconnect cancelled"))
    }
    signal.addEventListener("abort", abort, { once: true })
    promise.then(value => {
      if (settled) { void Promise.resolve(disposeLate?.(value)).catch(() => undefined); return }
      settled = true
      signal.removeEventListener("abort", abort)
      resolve(value)
    }, error => {
      if (settled) return
      settled = true
      signal.removeEventListener("abort", abort)
      reject(error)
    })
  })
}
