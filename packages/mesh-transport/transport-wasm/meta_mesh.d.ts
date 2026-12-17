/* tslint:disable */
/* eslint-disable */
/**
 * The `ReadableStreamType` enum.
 *
 * *This API requires the following crate features to be activated: `ReadableStreamType`*
 */

type ReadableStreamType = "bytes";

export class BrowserAcceptor {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    accept(): Promise<BrowserConnection | undefined>;
    close(): Promise<void>;
}

export class BrowserConnection {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    acceptStream(): Promise<BrowserStream>;
    close(): Promise<void>;
    openStream(): Promise<BrowserStream>;
    readonly remoteEndpointId: string;
    readonly transport: string;
}

export class BrowserNode {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    accept(): Promise<BrowserAcceptor>;
    close(reason?: string | null): Promise<void>;
    dial(remote_endpoint: string): Promise<BrowserConnection>;
    dialRelay(remote_endpoint: string, relay_url?: string | null): Promise<BrowserConnection>;
    dialWebRtc(remote_endpoint: string): Promise<BrowserConnection>;
    static start(secret?: Uint8Array | null, relay_urls?: string[] | null): Promise<BrowserNode>;
    waitForRelayUrl(): Promise<string>;
    readonly endpointId: string;
    readonly relayUrl: string | undefined;
}

export class BrowserStream {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    closeSend(): Promise<void>;
    read(maximum_bytes?: number | null): Promise<Uint8Array>;
    readPairingFrame(maximum_bytes?: number | null): Promise<Uint8Array>;
    /**
     * Read only a bounded header before requesting the peer's payload reservation.
     */
    readPairingFrameAdmitted(maximum_bytes: number, admit: Function): Promise<Uint8Array>;
    readPairingOrRawPrefix(raw_prefix: Uint8Array, maximum_raw_bytes?: number | null): Promise<Uint8Array>;
    readPairingOrRawPrefixAdmitted(raw_prefix: Uint8Array, maximum_raw_bytes: number, maximum_frame_bytes: number, admit: Function): Promise<Uint8Array>;
    readSome(maximum_bytes: number): Promise<Uint8Array>;
    reset(): Promise<void>;
    send(bytes: Uint8Array): Promise<void>;
}

export class IntoUnderlyingByteSource {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    cancel(): void;
    pull(controller: ReadableByteStreamController): Promise<any>;
    start(controller: ReadableByteStreamController): void;
    readonly autoAllocateChunkSize: number;
    readonly type: ReadableStreamType;
}

export class IntoUnderlyingSink {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    abort(reason: any): Promise<any>;
    close(): Promise<any>;
    write(chunk: any): Promise<any>;
}

export class IntoUnderlyingSource {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    cancel(): void;
    pull(controller: ReadableStreamDefaultController): Promise<any>;
}

export class WasmAutomergeDeviceSyncFlow {
    free(): void;
    [Symbol.dispose](): void;
    completeRound(route_instance_id: string, response: any): any;
    static decodeIncomingRequest(request: any, expected_remote_device_id: string): any;
    static encodeResponse(batch_id: string, ack: any, frame: any): any;
    constructor(target_device_id: string, document_id: string, maximum_rounds: number);
    nextRound(frame: any): any;
    validateResponse(response: any): void;
}

export class WasmAutomergeSyncEngine {
    free(): void;
    [Symbol.dispose](): void;
    abortPreparedReceive(document_id: string, remote_device_id: string): void;
    commitPreparedReceive(document_id: string, remote_device_id: string): void;
    generate(document_id: string, remote_device_id: string, authorized: boolean, proof: any): any;
    heads(document_id: string): string[];
    loadDocument(scope_id: string, document_id: string, bytes: Uint8Array): void;
    constructor(local_device_id: string, maximum_frame_bytes?: number | null);
    prepareReceive(remote_device_id: string, frame: any, authorized: boolean, response_proof: any): any;
    receive(remote_device_id: string, frame: any, authorized: boolean, response_proof: any): any;
    reset(document_id: string, remote_device_id: string): void;
    saveDocument(document_id: string): Uint8Array;
}

export class WasmBlobEngine {
    free(): void;
    [Symbol.dispose](): void;
    createBlob(data: Uint8Array, name: string, media_type: string): any;
    createTicket(hash: string, endpoint: string): string;
    getBlob(hash: string): Uint8Array | undefined;
    hasBlob(hash: string): boolean;
    constructor();
    static parseTicket(ticket: string): any;
    putBlob(hash: string, data: Uint8Array): void;
    verifyBlob(hash: string, data: Uint8Array): boolean;
}

export class WasmGossipEngine {
    free(): void;
    [Symbol.dispose](): void;
    activeNeighbors(topic_name: string): string[];
    broadcast(topic_name: string, content: Uint8Array): any;
    expireTimer(timer_id: bigint): any;
    handleMessage(sender: string, raw_packet: Uint8Array): any;
    joinTopic(topic_name: string, bootstrap_peers: string[]): any;
    leaveTopic(topic_name: string): any;
    constructor(local_peer_id: string);
    peerDisconnected(peer: string): any;
}

export class WasmIdentityCrypto {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    static canonicalizeJson(value: any): string;
    static certificateHash(certificate: any): string;
    static deriveDeviceSeed(device_entropy: Uint8Array): Uint8Array;
    static identitySecurityForRecovery(value: string): string | undefined;
    static legacyRecoveryFromSamples(samples: Uint16Array): string;
    static openIdentitySeed(envelope: any, recovery_key: string): Uint8Array;
    static openIdentitySeedWithPassphrase(envelope: any, passphrase: string): Uint8Array;
    static publicKeyFromSeed(seed: Uint8Array): string;
    static publicKeyId(public_key: string): string;
    static recoveryPhraseFromEntropy(entropy: Uint8Array): string;
    static recoveryPhraseToEntropy(value: string): Uint8Array;
    static sealIdentitySeed(seed: Uint8Array, person_id: string, recovery_key: string, security: string, salt: Uint8Array, iv: Uint8Array): any;
    static sealIdentitySeedWithPassphrase(seed: Uint8Array, person_id: string, passphrase: string, salt: Uint8Array, iv: Uint8Array): any;
    static signEnvelope(seed: Uint8Array, payload: any, signer_key_id: string, domain?: string | null): any;
    static verifyDeviceCertificateChain(identity: any, device_id: string, certificates: any, domain?: string | null): string;
    static verifyEnvelope(envelope: any, public_key: string, domain?: string | null): boolean;
    static verifyWorkspaceGrant(grant: any, workspace_id: string, member_person_id: string, owner: any, owner_certificates: any): string;
}

export class WasmIngressBudgetProfile {
    free(): void;
    [Symbol.dispose](): void;
    maxConcurrentFramesPerConnection(): number;
    maxConcurrentHeadersPerConnection(): number;
    maxFrameBytes(frame_type: string): number;
    maxHeaderBytes(): number;
    maxInFlightBytesPerConnection(): number;
    maxLogicalTransferBytes(): number;
    maxPayloadBytes(frame_type: string): number;
    maxTransferDeadlineMs(): number;
    maxTransferPages(): number;
    constructor();
}

export class WasmInvitations {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    static createDeviceEnrollment(endpoint: string, secret: string, issuer: any, invitation_id: string, now_ms: number): any;
    static createWorkspaceJoin(endpoint: string, secret: string, issuer: any, invitation_id: string, workspaces: any, role: string, now_ms: number): any;
    static invitationUrl(origin: string, invitation: any): string;
    static pairingInviteUrl(origin: string, invite: any): string;
    static parseInvitation(raw: string, now_ms: number): any;
    static parsePairingInvite(raw: string): any;
}

export class WasmMeshBatchDeliveryFlow {
    free(): void;
    [Symbol.dispose](): void;
    abort(): any;
    fallbackElapsed(round: number): any;
    constructor(target_device_id: string, route_ids: any, fallback_delay_ms: number, retry_delays_ms: any);
    retryElapsed(round: number): any;
    routeResult(round: number, route_index: number, accepted: boolean, failure: string): any;
    start(): any;
}

export class WasmMeshLifecycleState {
    free(): void;
    [Symbol.dispose](): void;
    beginStart(): boolean;
    canContinueStart(): boolean;
    cancelStart(): void;
    completeStart(): boolean;
    dispose(): void;
    finishStop(): void;
    constructor();
    pause(): void;
    resume(): boolean;
    stop(): boolean;
    readonly disposed: boolean;
    readonly externallyPaused: boolean;
    readonly stopped: boolean;
}

export class WasmPairingCodec {
    free(): void;
    [Symbol.dispose](): void;
    decode(frame: Uint8Array, expected_type: string, expected_secret: string): Uint8Array;
    encode(frame_type: string, secret: string, payload: Uint8Array): Uint8Array;
    inspect(frame: Uint8Array): any;
    constructor();
}

export class WasmRelayDialPolicy {
    free(): void;
    [Symbol.dispose](): void;
    constructor();
    planDial(peer_key: string, relay_available: boolean, now_ms: number): any;
    recordDialSuccess(peer_key: string, mode: string, now_ms: number): void;
    recordNetworkFailure(peer_key: string, now_ms: number): void;
}

export class WasmWorkspaceJoinHandoff {
    free(): void;
    [Symbol.dispose](): void;
    guestBeginConfirmation(): Uint8Array;
    guestConfirmationFailed(): string;
    guestConfirmationSent(): string;
    guestReceiveReady(frame: Uint8Array): void;
    guestRequest(): Uint8Array;
    guestResumeFailed(retryable: boolean): string;
    guestResumeSucceeded(): void;
    guestTransportFailed(retryable: boolean): string;
    hostReceiveConfirmation(frame: Uint8Array): void;
    hostReceiveRequest(frame: Uint8Array): Uint8Array;
    constructor(secret: string, side: string);
}

export class WasmWorkspaceJoinHandshake {
    free(): void;
    [Symbol.dispose](): void;
    acknowledgeRejection(): Uint8Array;
    acknowledgeSuccess(payload: Uint8Array): Uint8Array;
    constructor(secret: string, side: string);
    receiveAck(frame: Uint8Array): any;
    receiveRequest(frame: Uint8Array): Uint8Array;
    receiveResponse(frame: Uint8Array): any;
    reject(message: string): Uint8Array;
    rejectAcceptedResponse(message: string): Uint8Array;
    respond(payload: Uint8Array): Uint8Array;
    sendRequest(payload: Uint8Array): Uint8Array;
}

export function browserTransportDebugLoggingEnabled(): boolean;

export function mesh_version(): string;

export function setBrowserTransportDebugLogging(enabled: boolean): void;

export function start_browser_node(secret?: Uint8Array | null): Promise<BrowserNode>;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_browseracceptor_free: (a: number, b: number) => void;
    readonly __wbg_browserconnection_free: (a: number, b: number) => void;
    readonly __wbg_browsernode_free: (a: number, b: number) => void;
    readonly __wbg_browserstream_free: (a: number, b: number) => void;
    readonly __wbg_wasmautomergedevicesyncflow_free: (a: number, b: number) => void;
    readonly __wbg_wasmautomergesyncengine_free: (a: number, b: number) => void;
    readonly __wbg_wasmblobengine_free: (a: number, b: number) => void;
    readonly __wbg_wasmgossipengine_free: (a: number, b: number) => void;
    readonly __wbg_wasmidentitycrypto_free: (a: number, b: number) => void;
    readonly __wbg_wasmmeshbatchdeliveryflow_free: (a: number, b: number) => void;
    readonly __wbg_wasmmeshlifecyclestate_free: (a: number, b: number) => void;
    readonly __wbg_wasmrelaydialpolicy_free: (a: number, b: number) => void;
    readonly __wbg_wasmworkspacejoinhandoff_free: (a: number, b: number) => void;
    readonly __wbg_wasmworkspacejoinhandshake_free: (a: number, b: number) => void;
    readonly browserTransportDebugLoggingEnabled: () => number;
    readonly browseracceptor_accept: (a: number) => any;
    readonly browseracceptor_close: (a: number) => any;
    readonly browserconnection_acceptStream: (a: number) => any;
    readonly browserconnection_close: (a: number) => any;
    readonly browserconnection_openStream: (a: number) => any;
    readonly browserconnection_remoteEndpointId: (a: number) => [number, number];
    readonly browserconnection_transport: (a: number) => [number, number];
    readonly browsernode_accept: (a: number) => any;
    readonly browsernode_close: (a: number, b: number, c: number) => any;
    readonly browsernode_dial: (a: number, b: number, c: number) => any;
    readonly browsernode_dialRelay: (a: number, b: number, c: number, d: number, e: number) => any;
    readonly browsernode_dialWebRtc: (a: number, b: number, c: number) => any;
    readonly browsernode_endpointId: (a: number) => [number, number];
    readonly browsernode_relayUrl: (a: number) => [number, number];
    readonly browsernode_start: (a: number, b: number, c: number, d: number) => any;
    readonly browsernode_waitForRelayUrl: (a: number) => any;
    readonly browserstream_closeSend: (a: number) => any;
    readonly browserstream_read: (a: number, b: number) => any;
    readonly browserstream_readPairingFrame: (a: number, b: number) => any;
    readonly browserstream_readPairingFrameAdmitted: (a: number, b: number, c: any) => any;
    readonly browserstream_readPairingOrRawPrefix: (a: number, b: number, c: number, d: number) => any;
    readonly browserstream_readPairingOrRawPrefixAdmitted: (a: number, b: number, c: number, d: number, e: number, f: any) => any;
    readonly browserstream_readSome: (a: number, b: number) => any;
    readonly browserstream_reset: (a: number) => any;
    readonly browserstream_send: (a: number, b: number, c: number) => any;
    readonly mesh_version: () => [number, number];
    readonly setBrowserTransportDebugLogging: (a: number) => void;
    readonly start_browser_node: (a: number, b: number) => any;
    readonly wasmautomergedevicesyncflow_completeRound: (a: number, b: number, c: number, d: any) => [number, number, number];
    readonly wasmautomergedevicesyncflow_decodeIncomingRequest: (a: any, b: number, c: number) => [number, number, number];
    readonly wasmautomergedevicesyncflow_encodeResponse: (a: number, b: number, c: any, d: any) => [number, number, number];
    readonly wasmautomergedevicesyncflow_new: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmautomergedevicesyncflow_nextRound: (a: number, b: any) => [number, number, number];
    readonly wasmautomergedevicesyncflow_validateResponse: (a: number, b: any) => [number, number];
    readonly wasmautomergesyncengine_abortPreparedReceive: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmautomergesyncengine_commitPreparedReceive: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly wasmautomergesyncengine_generate: (a: number, b: number, c: number, d: number, e: number, f: number, g: any) => [number, number, number];
    readonly wasmautomergesyncengine_heads: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmautomergesyncengine_loadDocument: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly wasmautomergesyncengine_new: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmautomergesyncengine_prepareReceive: (a: number, b: number, c: number, d: any, e: number, f: any) => [number, number, number];
    readonly wasmautomergesyncengine_receive: (a: number, b: number, c: number, d: any, e: number, f: any) => [number, number, number];
    readonly wasmautomergesyncengine_reset: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmautomergesyncengine_saveDocument: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmblobengine_createBlob: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly wasmblobengine_createTicket: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly wasmblobengine_getBlob: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmblobengine_hasBlob: (a: number, b: number, c: number) => number;
    readonly wasmblobengine_new: () => number;
    readonly wasmblobengine_parseTicket: (a: number, b: number) => [number, number, number];
    readonly wasmblobengine_putBlob: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly wasmblobengine_verifyBlob: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmgossipengine_activeNeighbors: (a: number, b: number, c: number) => [number, number];
    readonly wasmgossipengine_broadcast: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmgossipengine_expireTimer: (a: number, b: bigint) => [number, number, number];
    readonly wasmgossipengine_handleMessage: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmgossipengine_joinTopic: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmgossipengine_leaveTopic: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmgossipengine_new: (a: number, b: number) => number;
    readonly wasmgossipengine_peerDisconnected: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmidentitycrypto_canonicalizeJson: (a: any) => [number, number, number, number];
    readonly wasmidentitycrypto_certificateHash: (a: any) => [number, number, number, number];
    readonly wasmidentitycrypto_deriveDeviceSeed: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_identitySecurityForRecovery: (a: number, b: number) => [number, number];
    readonly wasmidentitycrypto_legacyRecoveryFromSamples: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_openIdentitySeed: (a: any, b: number, c: number) => [number, number, number, number];
    readonly wasmidentitycrypto_openIdentitySeedWithPassphrase: (a: any, b: number, c: number) => [number, number, number, number];
    readonly wasmidentitycrypto_publicKeyFromSeed: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_publicKeyId: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_recoveryPhraseFromEntropy: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_recoveryPhraseToEntropy: (a: number, b: number) => [number, number, number, number];
    readonly wasmidentitycrypto_sealIdentitySeed: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => [number, number, number];
    readonly wasmidentitycrypto_sealIdentitySeedWithPassphrase: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number];
    readonly wasmidentitycrypto_signEnvelope: (a: number, b: number, c: any, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly wasmidentitycrypto_verifyDeviceCertificateChain: (a: any, b: number, c: number, d: any, e: number, f: number) => [number, number, number, number];
    readonly wasmidentitycrypto_verifyEnvelope: (a: any, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmidentitycrypto_verifyWorkspaceGrant: (a: any, b: number, c: number, d: number, e: number, f: any, g: any) => [number, number, number, number];
    readonly wasmingressbudgetprofile_maxConcurrentFramesPerConnection: (a: number) => number;
    readonly wasmingressbudgetprofile_maxConcurrentHeadersPerConnection: (a: number) => number;
    readonly wasmingressbudgetprofile_maxFrameBytes: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmingressbudgetprofile_maxHeaderBytes: (a: number) => number;
    readonly wasmingressbudgetprofile_maxInFlightBytesPerConnection: (a: number) => number;
    readonly wasmingressbudgetprofile_maxLogicalTransferBytes: (a: number) => number;
    readonly wasmingressbudgetprofile_maxPayloadBytes: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmingressbudgetprofile_maxTransferDeadlineMs: (a: number) => number;
    readonly wasmingressbudgetprofile_maxTransferPages: (a: number) => number;
    readonly wasmingressbudgetprofile_new: () => number;
    readonly wasminvitations_createDeviceEnrollment: (a: number, b: number, c: number, d: number, e: any, f: number, g: number, h: number) => [number, number, number];
    readonly wasminvitations_createWorkspaceJoin: (a: number, b: number, c: number, d: number, e: any, f: number, g: number, h: any, i: number, j: number, k: number) => [number, number, number];
    readonly wasminvitations_invitationUrl: (a: number, b: number, c: any) => [number, number, number, number];
    readonly wasminvitations_pairingInviteUrl: (a: number, b: number, c: any) => [number, number, number, number];
    readonly wasminvitations_parseInvitation: (a: number, b: number, c: number) => [number, number, number];
    readonly wasminvitations_parsePairingInvite: (a: number, b: number) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_abort: (a: number) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_fallbackElapsed: (a: number, b: number) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_new: (a: number, b: number, c: any, d: number, e: any) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_retryElapsed: (a: number, b: number) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_routeResult: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly wasmmeshbatchdeliveryflow_start: (a: number) => [number, number, number];
    readonly wasmmeshlifecyclestate_beginStart: (a: number) => number;
    readonly wasmmeshlifecyclestate_canContinueStart: (a: number) => number;
    readonly wasmmeshlifecyclestate_cancelStart: (a: number) => void;
    readonly wasmmeshlifecyclestate_completeStart: (a: number) => number;
    readonly wasmmeshlifecyclestate_dispose: (a: number) => void;
    readonly wasmmeshlifecyclestate_disposed: (a: number) => number;
    readonly wasmmeshlifecyclestate_externallyPaused: (a: number) => number;
    readonly wasmmeshlifecyclestate_finishStop: (a: number) => void;
    readonly wasmmeshlifecyclestate_new: () => number;
    readonly wasmmeshlifecyclestate_pause: (a: number) => void;
    readonly wasmmeshlifecyclestate_resume: (a: number) => number;
    readonly wasmmeshlifecyclestate_stop: (a: number) => number;
    readonly wasmmeshlifecyclestate_stopped: (a: number) => number;
    readonly wasmpairingcodec_decode: (a: number, b: any, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly wasmpairingcodec_encode: (a: number, b: number, c: number, d: number, e: number, f: any) => [number, number, number, number];
    readonly wasmpairingcodec_inspect: (a: number, b: any) => [number, number, number];
    readonly wasmrelaydialpolicy_new: () => number;
    readonly wasmrelaydialpolicy_planDial: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly wasmrelaydialpolicy_recordDialSuccess: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmrelaydialpolicy_recordNetworkFailure: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmworkspacejoinhandoff_guestBeginConfirmation: (a: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_guestConfirmationFailed: (a: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_guestConfirmationSent: (a: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_guestReceiveReady: (a: number, b: number, c: number) => [number, number];
    readonly wasmworkspacejoinhandoff_guestRequest: (a: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_guestResumeFailed: (a: number, b: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_guestResumeSucceeded: (a: number) => [number, number];
    readonly wasmworkspacejoinhandoff_guestTransportFailed: (a: number, b: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_hostReceiveConfirmation: (a: number, b: number, c: number) => [number, number];
    readonly wasmworkspacejoinhandoff_hostReceiveRequest: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandoff_new: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly wasmworkspacejoinhandshake_acknowledgeRejection: (a: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_acknowledgeSuccess: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_new: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly wasmworkspacejoinhandshake_receiveAck: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmworkspacejoinhandshake_receiveRequest: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_receiveResponse: (a: number, b: number, c: number) => [number, number, number];
    readonly wasmworkspacejoinhandshake_reject: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_rejectAcceptedResponse: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_respond: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmworkspacejoinhandshake_sendRequest: (a: number, b: number, c: number) => [number, number, number, number];
    readonly __wbg_wasmingressbudgetprofile_free: (a: number, b: number) => void;
    readonly __wbg_wasminvitations_free: (a: number, b: number) => void;
    readonly __wbg_wasmpairingcodec_free: (a: number, b: number) => void;
    readonly wasmpairingcodec_new: () => number;
    readonly __wbg_intounderlyingbytesource_free: (a: number, b: number) => void;
    readonly __wbg_intounderlyingsink_free: (a: number, b: number) => void;
    readonly __wbg_intounderlyingsource_free: (a: number, b: number) => void;
    readonly intounderlyingbytesource_autoAllocateChunkSize: (a: number) => number;
    readonly intounderlyingbytesource_cancel: (a: number) => void;
    readonly intounderlyingbytesource_pull: (a: number, b: any) => any;
    readonly intounderlyingbytesource_start: (a: number, b: any) => void;
    readonly intounderlyingbytesource_type: (a: number) => number;
    readonly intounderlyingsink_abort: (a: number, b: any) => any;
    readonly intounderlyingsink_close: (a: number) => any;
    readonly intounderlyingsink_write: (a: number, b: any) => any;
    readonly intounderlyingsource_cancel: (a: number) => void;
    readonly intounderlyingsource_pull: (a: number, b: any) => any;
    readonly ring_core_0_17_14__bn_mul_mont: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___wasm_bindgen_d31589becda867ae___JsValue__core_f0fd674eaa06beef___result__Result_____wasm_bindgen_d31589becda867ae___JsError___true_: (a: number, b: number, c: any) => [number, number];
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___js_sys_5a4c77fb7c77c397___Function_fn_wasm_bindgen_d31589becda867ae___JsValue_____wasm_bindgen_d31589becda867ae___sys__Undefined___js_sys_5a4c77fb7c77c397___Function_fn_wasm_bindgen_d31589becda867ae___JsValue_____wasm_bindgen_d31589becda867ae___sys__Undefined_______true_: (a: number, b: number, c: any, d: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___wasm_bindgen_d31589becda867ae___JsValue______true_: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___web_sys_ffc54ba13c3069c___features__gen_CloseEvent__CloseEvent______true_: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___web_sys_ffc54ba13c3069c___features__gen_RtcDataChannelEvent__RtcDataChannelEvent______true_: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___web_sys_ffc54ba13c3069c___features__gen_MessageEvent__MessageEvent______true_: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___web_sys_ffc54ba13c3069c___features__gen_RtcDataChannelEvent__RtcDataChannelEvent______true__5: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke___web_sys_ffc54ba13c3069c___features__gen_RtcDataChannelEvent__RtcDataChannelEvent______true__6: (a: number, b: number, c: any) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke_______true_: (a: number, b: number) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke_______true__1_: (a: number, b: number) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke_______true__2_: (a: number, b: number) => void;
    readonly wasm_bindgen_d31589becda867ae___convert__closures_____invoke_______true__3_: (a: number, b: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_destroy_closure: (a: number, b: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
