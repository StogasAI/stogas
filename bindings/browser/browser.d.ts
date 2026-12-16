export { default } from '../../pkg/browser/stogas.js';
import type { Requirements } from '../../pkg/browser/stogas.js';

export type StogasKeyExchange = 'mlkem1024-p384' | 'mlkem1024-p384-frodokem-1344-x448';

export interface StogasTransportOptions {
	baseURL?: string;
	environment?: 'prod' | 'staging';
	/**
	 * The key exchange of requests that name none. `mlkem1024-p384-frodokem-1344-x448` adds a second
	 * exchange that uses no NIST design, FrodoKEM-1344 with X448, and 43 KB to each setup. Default:
	 * `mlkem1024-p384-frodokem-1344-x448`.
	 */
	keyExchange?: StogasKeyExchange;
	/**
	 * One initial session for each key exchange, growing on capacity pressure to this maximum.
	 * Default: four.
	 */
	maxConnections?: number;
	/** Carries every request, evidence included. One that uses a proxy, such as Tor, sends them all through it. */
	fetch?: typeof globalThis.fetch;
	/**
	 * Requests go through a proxy, such as Tor, where each crosses several relays, so every time
	 * limit is four times as long, as the Rust SDK's are through a proxy. Default: true on a page
	 * served from an onion address, otherwise false.
	 */
	proxied?: boolean;
	/** Delivered only after the requested terminal content receipt verifies. */
	onMetadata?: (metadata: unknown) => void;
	/**
	 * Organization keys by registered label, sent as `encryption_keys` with each request that sends
	 * none.
	 */
	encryptionKeys?: Record<string, string>;
	/**
	 * Requirements of your own that every gateway's hardware report must meet, on top of what
	 * signed evidence requires: such as launch measurements, processors or a firmware minimum.
	 */
	requirements?: Requirements;
}

/** Frozen, with everything in it, and shared by every listener. */
export interface StogasEvidenceSnapshot {
	readonly evidence: unknown | null;
	readonly evidenceURL: string | null;
	readonly error: string | null;
	/** The failed refresh's code from the SDK's error codes, such as `newer_format`. */
	readonly errorCode: string | null;
	readonly fetchedAtUnixMs: number | null;
	readonly status: 'idle' | 'refreshing' | 'ready' | 'error';
	/** Time spent waiting for origins, from the start of acquisition until this delivery,
	 * excluding verification. A slow or failed first origin is included. */
	readonly fetchDurationMs: number | null;
	/** Local verifier work that accepted the current evidence, across attempted origins. May
	 * reuse authenticated artifacts. A refresh that delivers the same bytes keeps it. */
	readonly verificationDurationMs: number | null;
	/** The checks that accepted the current evidence; a refresh that delivers the same bytes keeps them. */
	readonly verificationChecks: readonly StogasVerificationCheck[];
}

/** A completed local check; only an accepted snapshot establishes complete evidence trust. */
export interface StogasVerificationCheck {
	readonly step:
		| 'decode'
		| 'sigstore'
		| 'key_manifest'
		| 'vendor_revocations'
		| 'signature'
		| 'gateway_release'
		| 'catalog_release'
		| 'hardware_policy'
		| 'vendor_collateral'
		| 'onion_services'
		| 'accepted';
	readonly reference: string | null;
	/** Reused authenticated artifact bytes; current selection is still checked. */
	readonly cached: boolean;
	readonly durationMs: number;
}

export interface StogasOpenAIOptions {
	apiKey: string;
	baseURL: string;
	dangerouslyAllowBrowser: true;
	fetch: typeof globalThis.fetch;
}

export type StogasRequestPhase = 'securing' | 'encrypting' | 'sending' | 'acknowledged';

export interface StogasRequestInit extends RequestInit {
	/** Local setup/encryption/send progress, then one authenticated response start.
	 * Acknowledgement can precede inner headers; it does not imply authorization,
	 * complete upload or provider acceptance. Observer errors are ignored.
	 * Use the request's AbortSignal to cancel. */
	onProgress?: (phase: StogasRequestPhase) => void;
	/** The key exchange of the session that carries this request, in place of the transport's. */
	keyExchange?: StogasKeyExchange;
}

export declare class StogasTransport {
	constructor(options?: StogasTransportOptions);
	static create(options?: StogasTransportOptions): Promise<StogasTransport>;
	readonly baseURL: string;
	readonly evidenceSnapshot: StogasEvidenceSnapshot;
	readonly evidenceURLs: string[];
	readonly fetch: (input: RequestInfo | URL, init?: StogasRequestInit) => Promise<Response>;
	openAIOptions(apiKey: string): StogasOpenAIOptions;
	refreshEvidence(): Promise<unknown>;
	subscribe(listener: (snapshot: StogasEvidenceSnapshot) => void): () => void;
	close(): Promise<void>;
}

export {
	EvidenceVerifier,
	EvidenceSnapshot,
	inspect_snp_report,
	request_digest,
	response_digest,
	stream_response
} from '../../pkg/browser/stogas.js';
export type {
	PlatformRequirement,
	Requirements,
	RootKey,
	SavedStream,
	TcbVersion
} from '../../pkg/browser/stogas.js';

export {
	EncryptedSetup,
	EncryptedSession,
	EncryptedRequest,
	ResponseReceipt
} from '../../pkg/browser/stogas.js';
