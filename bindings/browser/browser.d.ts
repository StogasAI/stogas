export { default } from '../../pkg/browser/stogas.js';
import type { Requirements } from '../../pkg/browser/stogas.js';

export type StogasKeyExchange = 'mlkem1024' | 'mlkem1024-p384' | 'mlkem1024-x448-sntrup1277';

export interface StogasTransportOptions {
	baseURL?: string;
	environment?: 'prod' | 'staging';
	/**
	 * The key exchange of requests that name none. Default: `mlkem1024-x448-sntrup1277`, which
	 * holds while one of its three algorithms does. The others exist for rules that name their
	 * algorithms: `mlkem1024` alone for CNSA 2.0, and `mlkem1024-p384`. The default adds about 6 KB
	 * to each setup and 4 KB to each request and reply.
	 */
	keyExchange?: StogasKeyExchange;
	/**
	 * How many sessions share the requests of each key exchange. Each stays on the gateway that it
	 * reached, so more of them spread a heavy load over more gateways. Each opens once those before
	 * it are busy. This is no limit: the transport opens further sessions by itself when requests
	 * need them. Default: one.
	 */
	connections?: number;
	/** Carries every request, evidence included. One that uses a proxy, such as Tor, sends them all through it. */
	fetch?: typeof globalThis.fetch;
	/**
	 * Requests go through a proxy, such as Tor, where each crosses several relays, so every time
	 * limit is four times as long, as the Rust SDK's are through a proxy. Default: true on a page
	 * served from an onion address, otherwise false.
	 */
	proxied?: boolean;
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
	/**
	 * The workload to sign in as: every request then carries its access token in place of the
	 * client's API key. Transports that you create with the same object share the token.
	 */
	workloadIdentity?: StogasWorkloadIdentity;
}

/** A workload that an API key trusts, which uses the key without its secret. */
export interface StogasWorkloadIdentity {
	/** The ID of the API key. */
	apiKeyId: string;
	/**
	 * A file with the platform's token, read again for every exchange. Without it or
	 * `identityToken`, the transport takes the token from the variable `STOGAS_IDENTITY_TOKEN`, or
	 * requests the job's token in GitHub Actions. Node, Bun and Deno only.
	 */
	identityTokenFile?: string;
	/**
	 * Returns the platform's token, called for every exchange, in place of `identityTokenFile`. It
	 * has 15 seconds, or a minute with `proxied`.
	 */
	identityToken?: () => string | Promise<string>;
	/** The audience of the token that the transport requests in GitHub Actions. Default: `stogas`. */
	audience?: string;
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
	 * Acknowledgement comes once the gateway has the whole request, and can precede inner
	 * headers. The request can still be refused. Observer errors are ignored.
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
	/** Options for OpenAI's client. A transport with a workload identity needs no `apiKey`. */
	openAIOptions(apiKey?: string): StogasOpenAIOptions;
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
	PublicKey,
	Requirements,
	RootKey,
	SavedStream,
	TcbVersion
} from '../../pkg/browser/stogas.js';

export {
	EncryptedSetup,
	SetupAnswer,
	EncryptedSession,
	EncryptedRequest,
	ResponseReceipt
} from '../../pkg/browser/stogas.js';
