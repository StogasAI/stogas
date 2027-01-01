import { EvidenceClient } from './evidence-client.js';
import { SessionTransport } from './session-transport.js';
import { TransportError } from './http.js';
import { withAccessToken, Workload, workloadIdentity } from './workload.js';

const PATHS = new Set([
	'/v1/chat/completions',
	'/v1/responses',
	'/v1/messages',
	'/v1/policies/validate',
	'/v1/policies/simulate',
	'/v1/key/options'
]);
/** The paths whose requests open encrypted parts with the keys. Routing simulation takes labels. */
const KEYED = new Set([
	'/v1/chat/completions',
	'/v1/responses',
	'/v1/messages',
	'/v1/policies/validate'
]);
/**
 * Whether the path answers a GET: the limits of the request's key, or the public catalog, which is
 * the root, one part, the model list and one model.
 */
const isRead = (path) =>
	path === '/v1/key/limits' ||
	path === '/v1/catalog' ||
	path === '/v1/models' ||
	/^\/v1\/(models\/.+|catalog\/parts\/[0-9a-f]{128})$/.test(path);
// The gateway ignores a read's query, such as the `limit` that Anthropic's SDKs add to a model list,
// and reads the `beta=true` that they add to a Messages request from their beta methods as no query.
// The transport sends neither, since E2EE carries no query.
const isIgnoredQuery = (url) =>
	isRead(url.pathname) || (url.pathname === '/v1/messages' && url.search === '?beta=true');
const OPTIONS = new Set([
	'environment',
	'keyExchange',
	'baseURL',
	'connections',
	'fetch',
	'proxied',
	'encryptionKeys',
	'requirements',
	'workloadIdentity'
]);
// Through a proxy, such as Tor, each request crosses several relays and may wait for a new circuit,
// so every time limit is four times as long, as the Rust SDK's are through a proxy.
const PROXIED_PATIENCE = 4;

function baseURL(value) {
	let url;
	try {
		url = new URL(value);
	} catch {
		throw new TypeError('baseURL must be an HTTPS /v1 URL');
	}
	if (
		url.protocol !== 'https:' ||
		url.username ||
		url.password ||
		/[?#]/.test(url.href) ||
		!/^\/v1\/?$/.test(url.pathname)
	)
		throw new TypeError('baseURL must be an HTTPS /v1 URL without credentials, query or fragment');
	return `${url.origin}/v1`;
}

// The most that a request body holds, and that the gateway decodes.
const MAX_REQUEST_BYTES = 128 * 1024 * 1024;

// The body to send with `member`, a transport's `encryption_keys`, which a JSON object that has
// none gains after decoding from the gzip or deflate that `coding` names, if any. Every runtime's
// DecompressionStream reads those two. Such a body goes uncompressed and keeps the rest of its
// text. Any other body is null and goes unchanged, so the gateway answers for a body that it
// cannot read or that is no JSON object.
export async function withEncryptionKeys(bytes, coding, member) {
	let text;
	try {
		if (coding !== null) {
			const name = coding.trim().toLowerCase();
			if (name !== 'gzip' && name !== 'deflate') return null;
			bytes = await decompressed(bytes, name);
			if (bytes === null) return null;
		}
		text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		return null;
	}
	let parsed;
	try {
		parsed = JSON.parse(text);
	} catch {
		return null;
	}
	if (
		parsed === null ||
		typeof parsed !== 'object' ||
		Array.isArray(parsed) ||
		Object.hasOwn(parsed, 'encryption_keys')
	)
		return null;
	const open = text.indexOf('{') + 1;
	const comma = Object.keys(parsed).length ? ',' : '';
	return `${text.slice(0, open)}${member}${comma}${text.slice(open)}`;
}

// The decoded bytes, or null past the gateway's limit.
async function decompressed(bytes, coding) {
	const reader = new Blob([bytes])
		.stream()
		.pipeThrough(new DecompressionStream(coding))
		.getReader();
	const chunks = [];
	let size = 0;
	for (let read = await reader.read(); !read.done; read = await reader.read()) {
		size += read.value.byteLength;
		if (size > MAX_REQUEST_BYTES) {
			await reader.cancel();
			return null;
		}
		chunks.push(read.value);
	}
	return new Uint8Array(await new Blob(chunks).arrayBuffer());
}

// Whether a page's host is an onion address. Every request of such a page goes through Tor. A host
// name may end with the root's dot.
export const onionHost = (hostname) => /\.onion\.?$/.test(hostname ?? '');

// The same Fetch adapter runs in browsers, Node and Workers. All cryptographic
// state and trust choices come from the compiled Wasm core. `proxied` is the default of the option
// of that name, such as true on a page served from an onion address. `platform` reads a workload's
// token file and environment variables where a runtime has them, as Node, Bun and Deno do. Browsers
// and Workers have neither, so their workloads give the platform's token through `identityToken`.
export function createTransportClass({
	EvidenceVerifier,
	EncryptedSetup,
	boot_archive_path,
	transport_configuration,
	proxied: proxiedByDefault = false,
	platform
}) {
	// The canonical name of the key exchange that `name` selects, or of the default without one.
	const keyExchangeName = (name) => {
		if (name !== undefined && typeof name !== 'string')
			throw new TypeError(
				'keyExchange must be mlkem1024, mlkem1024-p384 or mlkem1024-x448-sntrup1277'
			);
		return EncryptedSetup.keyExchange(name);
	};
	return class StogasTransport {
		#baseURL;
		#origins;
		#evidence;
		// The key exchange of requests that name none, by its canonical name.
		#keyExchange;
		// What every pool of sessions shares: one per key exchange, all with the same evidence.
		#sessionOptions;
		#sessions = new Map();
		#listeners = new Set();
		#closed = false;
		#closing;
		#refresh;
		// The `encryption_keys` member that requests without one receive.
		#encryptionKeys;
		// The workload whose access token every request carries in place of the client's API key.
		#workload;
		// Snapshots and everything in them are frozen, so every listener shares one.
		#snapshot = Object.freeze({
			evidence: null,
			evidenceURL: null,
			error: null,
			errorCode: null,
			fetchedAtUnixMs: null,
			fetchDurationMs: null,
			verificationDurationMs: null,
			verificationChecks: Object.freeze([]),
			status: 'idle'
		});

		constructor(options = {}) {
			if (
				!options ||
				typeof options !== 'object' ||
				Array.isArray(options) ||
				Object.keys(options).some((key) => !OPTIONS.has(key))
			)
				throw new TypeError('Unsupported transport option');
			const connections = options.connections ?? 1;
			if (!Number.isSafeInteger(connections) || connections < 1)
				throw new RangeError('connections must be a positive safe integer');
			const fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
			if (typeof fetch !== 'function') throw new TypeError('fetch must be a function');
			const proxied = options.proxied ?? proxiedByDefault;
			if (typeof proxied !== 'boolean') throw new TypeError('proxied must be a boolean');
			const keys = options.encryptionKeys ?? {};
			if (
				!keys ||
				typeof keys !== 'object' ||
				Array.isArray(keys) ||
				Object.entries(keys).some(([label, key]) => !label || typeof key !== 'string' || !key)
			)
				throw new TypeError('encryptionKeys must give a key for each label');
			if (Object.keys(keys).length)
				this.#encryptionKeys = `"encryption_keys":${JSON.stringify(keys)}`;
			this.#keyExchange = keyExchangeName(options.keyExchange);
			const patience = proxied ? PROXIED_PATIENCE : 1;
			const config = transport_configuration(options.environment ?? 'prod');
			this.#baseURL = baseURL(options.baseURL ?? `${config.api_origin}/v1`);
			if (options.workloadIdentity !== undefined) {
				const identity = workloadIdentity(options.workloadIdentity);
				if (!platform && !identity.identityToken)
					throw new TypeError(
						'workloadIdentity needs identityToken in browsers and Workers, which have no token file or GitHub Actions variables'
					);
				this.#workload = new Workload(identity, {
					origin: config.app_origin,
					fetch,
					patience,
					platform,
					source: options.workloadIdentity
				});
			}
			this.#origins = config.evidence_origins;
			const core = EvidenceVerifier.for_stogas(config.environment);
			if (options.requirements !== undefined) core.require(options.requirements);
			this.#evidence = new EvidenceClient(core, this.#origins, fetch, {
				onSnapshot: (snapshot) =>
					this.#publish({ ...snapshot, status: 'ready', error: null, errorCode: null }),
				patience,
				bootPath: boot_archive_path
			});
			this.#sessionOptions = {
				Setup: EncryptedSetup,
				evidence: this.#evidence,
				environment: config.environment,
				endpoint: `${this.#baseURL}/session`,
				fetch,
				connections,
				patience
			};
			this.#sessionsFor(this.#keyExchange);
			this.fetch = this.fetch.bind(this);
		}

		static async create(options = {}) {
			const transport = new this(options);
			try {
				await transport.refreshEvidence();
				return transport;
			} catch (error) {
				await transport.close();
				throw error;
			}
		}

		get baseURL() {
			return this.#baseURL;
		}
		get evidenceURLs() {
			return [...this.#origins];
		}
		get evidenceSnapshot() {
			return this.#snapshot;
		}

		openAIOptions(apiKey) {
			this.#assertOpen();
			// OpenAI's client needs a key, which a workload's transport replaces with its access token.
			if (apiKey === undefined && this.#workload) apiKey = 'unused';
			if (typeof apiKey !== 'string' || !apiKey) throw new TypeError('apiKey is required');
			return {
				apiKey,
				baseURL: this.#baseURL,
				dangerouslyAllowBrowser: true,
				fetch: this.fetch
			};
		}

		subscribe(listener) {
			this.#assertOpen();
			if (typeof listener !== 'function') throw new TypeError('listener must be a function');
			this.#listeners.add(listener);
			try {
				listener(this.evidenceSnapshot);
			} catch {
				this.#listeners.delete(listener);
			}
			return () => this.#listeners.delete(listener);
		}

		async refreshEvidence() {
			this.#assertOpen();
			if (this.#refresh) return this.#refresh;
			this.#publish({ ...this.#snapshot, status: 'refreshing', error: null, errorCode: null });
			const refresh = this.#evidence
				.acquire()
				.catch((error) => {
					if (!this.#closed)
						this.#publish({
							...this.#snapshot,
							status: 'error',
							error: String(error.message ?? error),
							// The verifier's own code, or evidence_unavailable when no origin delivered
							// anything to check.
							errorCode:
								error?.name === 'EvidenceVerificationError' ? error.code : 'evidence_unavailable'
						});
					throw error;
				})
				.finally(() => {
					if (this.#refresh === refresh) this.#refresh = undefined;
				});
			this.#refresh = refresh;
			return refresh;
		}

		async fetch(input, init) {
			this.#assertOpen();
			if (init?.onProgress !== undefined && typeof init.onProgress !== 'function')
				throw new TypeError('onProgress must be a function');
			const keyExchange =
				init?.keyExchange === undefined ? this.#keyExchange : keyExchangeName(init.keyExchange);
			const request = new Request(input, init);
			const url = new URL(request.url);
			if (
				url.origin !== new URL(this.#baseURL).origin ||
				request.method !== (isRead(url.pathname) ? 'GET' : 'POST') ||
				(request.method === 'POST' && !PATHS.has(url.pathname)) ||
				(url.search && !isIgnoredQuery(url)) ||
				url.hash ||
				url.username ||
				url.password
			) {
				await request.body?.cancel().catch(() => {});
				throw new TransportError(
					'Unsupported confidential request origin, method or path',
					'not_sent'
				);
			}
			const keyed = this.#encryptionKeys && KEYED.has(url.pathname);
			if (!keyed && !url.search && !this.#workload)
				return this.#sessionsFor(keyExchange).send(request, init?.onProgress);
			let token;
			try {
				token = await this.#workload?.token(request.signal);
			} catch (error) {
				await request.body?.cancel().catch(() => {});
				throw error;
			}
			const copy = await this.#rewritten(request, `${url.origin}${url.pathname}`, keyed);
			const response = await this.#sessionsFor(keyExchange).send(copy(token), init?.onProgress);
			if (response.status !== 401 || !token) return response;
			// The gateway checks the credential before anything else, so a request that it refuses
			// with 401 did nothing and can go again with another token.
			const next = await this.#workload.replacement(token, request.signal);
			if (next === null) return response;
			await response.body?.cancel().catch(() => {});
			// The first attempt already reported each progress phase.
			return this.#sessionsFor(keyExchange).send(copy(next));
		}

		// Makes the request at `target`, the URL without its query, with the transport's keys when
		// `keyed` and with a workload's access token when it gets one.
		async #rewritten(request, target, keyed) {
			const { method, signal } = request;
			const headers = new Headers(request.headers);
			let body;
			if (method !== 'GET') {
				body = new Uint8Array(await request.arrayBuffer());
				const withKeys = keyed
					? await withEncryptionKeys(body, headers.get('content-encoding'), this.#encryptionKeys)
					: null;
				headers.delete('content-length');
				if (withKeys !== null) {
					headers.delete('content-encoding');
					body = withKeys;
				}
			}
			return (token) =>
				new Request(target, {
					method,
					headers: token ? withAccessToken(new Headers(headers), token) : headers,
					body,
					signal
				});
		}

		close() {
			if (this.#closing) return this.#closing;
			this.#closed = true;
			this.#listeners.clear();
			this.#workload?.close();
			// Close exchanges are constructed while current evidence is still owned.
			this.#closing = Promise.allSettled([...this.#sessions.values()].map((pool) => pool.close()))
				.then((closed) => closed.find(({ status }) => status === 'rejected'))
				.finally(() => this.#evidence.close())
				.then((failed) => {
					if (failed) throw failed.reason;
				});
			return this.#closing;
		}

		// The sessions of one key exchange, which open as its requests need them. A request that
		// waited for its body while the transport closed opens none.
		#sessionsFor(keyExchange) {
			this.#assertOpen();
			let pool = this.#sessions.get(keyExchange);
			if (!pool) {
				pool = new SessionTransport({ ...this.#sessionOptions, keyExchange });
				this.#sessions.set(keyExchange, pool);
			}
			return pool;
		}

		#assertOpen() {
			if (this.#closed) throw new TransportError('Transport closed', 'not_sent');
		}
		#publish(snapshot) {
			if (this.#closed) return;
			this.#snapshot = Object.freeze(snapshot);
			for (const listener of this.#listeners) {
				try {
					listener(this.#snapshot);
				} catch {
					this.#listeners.delete(listener);
				}
			}
		}
	};
}
