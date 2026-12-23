// Workload identity, with which a workload uses an API key without storing its secret: a CI job or
// a Kubernetes pod exchanges its platform's OpenID Connect token for an access token that uses the
// API key (RFC 8693). The exchange and its schedule are the Rust SDK's (crates/sdk/src/workload.rs).
import { deadlineSignal, waitWithSignal } from './evidence-client.js';
import { readBoundedBody, TransportError } from './http.js';

const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const SUBJECT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
// The token endpoint takes platform tokens of at most 16 KiB.
export const MAX_TOKEN_BYTES = 16 * 1024;
// Far above an access token and its few fields, or GitHub's token and its count.
const MAX_RESPONSE_BYTES = 64 * 1024;
// Holds the platform's token where the platform sets a variable, as GitLab CI does.
const IDENTITY_TOKEN = 'STOGAS_IDENTITY_TOKEN';
// GitHub Actions sets these for a job with the `id-token: write` permission.
const GITHUB_URL = 'ACTIONS_ID_TOKEN_REQUEST_URL';
const GITHUB_TOKEN = 'ACTIONS_ID_TOKEN_REQUEST_TOKEN';
// The time that `identityToken`, the platform's token service and the token endpoint may each take
// directly; a proxy gets more.
const REQUEST_BUDGET_MS = 15_000;
// A renewal starts this long before the access token expires, and a failed one may keep the token
// until KEEP_UNTIL_BEFORE_MS before its expiry, the schedule of Anthropic's SDKs. A token that lasts
// under ten minutes renews in its last fifth and serves until its last tenth.
const RENEW_BEFORE_MS = 120_000;
const KEEP_UNTIL_BEFORE_MS = 30_000;
// The pause after a failed exchange, which doubles with each failure in a row up to a minute.
export const FIRST_PAUSE_MS = 2_000;
const LONGEST_PAUSE_MS = 60_000;
// A token that a gateway refuses is replaced from this age on. The gateway would refuse another one
// as well if it refuses a younger one, and without a limit every request would exchange again.
export const REPLACE_AFTER_MS = 60_000;
// Far above the 24 hours that an access token may last.
const LONGEST_LIFETIME_MS = 366 * 24 * 60 * 60 * 1000;
const FIELDS = new Set(['apiKeyId', 'identityTokenFile', 'identityToken', 'audience']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// The headers that the gateway reads an API key from besides `Authorization`. It refuses two
// different keys, so a request that carries an access token carries none of them.
const KEY_HEADERS = ['api-key', 'x-api-key', 'x-goog-api-key'];
// The characters of a bearer token (RFC 6750 section 2.1).
const BEARER_TOKEN = /^[\w\-.~+/]+=*$/;

/** The identity that `value` describes, or a TypeError that names the field at fault. */
export function workloadIdentity(value) {
	if (
		!value ||
		typeof value !== 'object' ||
		Array.isArray(value) ||
		Object.keys(value).some((key) => !FIELDS.has(key))
	)
		throw new TypeError(
			'workloadIdentity takes apiKeyId, identityTokenFile, identityToken and audience'
		);
	const { apiKeyId, identityTokenFile, identityToken, audience = 'stogas' } = value;
	if (typeof apiKeyId !== 'string' || !UUID.test(apiKeyId))
		throw new TypeError("workloadIdentity.apiKeyId must be the API key's ID, a UUID");
	if (
		identityTokenFile !== undefined &&
		(typeof identityTokenFile !== 'string' || !identityTokenFile)
	)
		throw new TypeError('workloadIdentity.identityTokenFile must name a file');
	if (identityToken !== undefined && typeof identityToken !== 'function')
		throw new TypeError(
			"workloadIdentity.identityToken must be a function that returns the platform's token"
		);
	if (identityToken !== undefined && identityTokenFile !== undefined)
		throw new TypeError('workloadIdentity takes identityTokenFile or identityToken, not both');
	if (typeof audience !== 'string' || !audience)
		throw new TypeError('workloadIdentity.audience cannot be empty');
	return Object.freeze({ apiKeyId, identityTokenFile, identityToken, audience });
}

// What the transports of one `workloadIdentity` object share: the held token and the last failure.
// A Worker creates a transport for every event, so without this every event would exchange again.
// Each transport runs its own exchange, because an event in Workers cannot wait for a request that
// another event sent.
const STATES = new WeakMap();

/** The state that `source`, an object that describes `identity`, has for the dashboard at `origin`. */
function sharedState(source, identity, origin) {
	let known = STATES.get(source);
	// An object that changed since then describes another workload.
	if (!known || [...FIELDS].some((field) => known.identity[field] !== identity[field]))
		STATES.set(source, (known = { identity, origins: new Map() }));
	if (!known.origins.has(origin)) known.origins.set(origin, newState());
	return known.origins.get(origin);
}

const newState = () => ({
	// { value, replaceAt, renewAt, staleAt }, in milliseconds since the epoch.
	token: null,
	// { error, retryAt, count }
	failure: null
});

/** `headers` with `token` as their only API key. */
export function withAccessToken(headers, token) {
	for (const name of KEY_HEADERS) headers.delete(name);
	headers.set('authorization', `Bearer ${token}`);
	return headers;
}

const failure = (message) => new TransportError(message, 'not_sent');

/** The token endpoint's own answer that the key does not trust the platform's token. */
class Refusal extends TransportError {}

// Server text with control characters replaced, so it cannot drive a terminal.
const printable = (text) => text.replace(/\p{Cc}/gu, '�');

/**
 * The platform's token from `bytes`, which `name` describes, without the line end that files add.
 */
export function identityTokenText(bytes, name) {
	if (bytes.byteLength > MAX_TOKEN_BYTES)
		throw failure(`the token in ${name} is longer than 16 KiB`);
	let text;
	try {
		text = new TextDecoder('utf-8', { fatal: true }).decode(bytes).trim();
	} catch {
		throw failure(`could not read the platform's token from ${name}: it is not UTF-8 text`);
	}
	if (!text) throw failure(`${name} holds no token`);
	return text;
}

/**
 * The access token that a transport sends, renewed before it expires. A renewal runs beside the
 * requests while the held token still serves, so it delays none of them, and a failed one keeps
 * the token until 30 seconds before it expires: a short outage of the dashboard or the platform
 * interrupts nothing. Without a token to send, requests wait for one exchange together. After a
 * failed exchange, the next waits 2 seconds, then twice as long after each failure up to a minute,
 * and requests without a token get the failure at once.
 */
export class Workload {
	#identity;
	#endpoint;
	#fetch;
	#budget;
	#platform;
	#state;
	#shutdown = new AbortController();
	// The one exchange that runs, whose answer every waiting request shares.
	#exchange = null;

	/**
	 * `fetch` sends the exchange, `patience` multiplies its time limits, and `platform` reads the
	 * token file, at most `limit` bytes of it, and the environment's variables:
	 * `{ readFile(path, limit), variable(name) }`. An identity with `identityToken` needs none.
	 * Workloads with the same `source`, the caller's object, share their token.
	 */
	constructor(identity, { origin, fetch, patience = 1, platform, source }) {
		this.#identity = identity;
		this.#state = source ? sharedState(source, identity, origin) : newState();
		this.#endpoint = `${origin}/api/auth/token`;
		this.#fetch = fetch;
		this.#budget = REQUEST_BUDGET_MS * patience;
		this.#platform = platform;
	}

	/** The token to send. `signal` ends only the wait of its own request. */
	async token(signal) {
		const now = Date.now();
		const { token, failure } = this.#state;
		const paused = failure && now < failure.retryAt ? failure.error : null;
		if (token && now < token.staleAt) {
			// A request reports the failure if the token goes stale first.
			if (now >= token.renewAt && !paused && !this.#exchange) this.#renew().catch(() => {});
			return token.value;
		}
		if (!this.#exchange && paused) throw paused;
		return waitWithSignal(this.#exchange ?? this.#renew(), signal);
	}

	/**
	 * Another token to send in place of `refused`, or null when there is none. A gateway refuses a
	 * token before we expect it to expire when the key's identity was removed and added again with
	 * other values, or when the machine slept or its clock moved. While the token endpoint gives no
	 * answer, the held token stays in use.
	 */
	async replacement(refused, signal) {
		const state = this.#state;
		const held = state.token?.value === refused ? state.token : null;
		if (held) {
			if (Date.now() < held.replaceAt) return null;
			state.token = null;
		}
		try {
			return await this.token(signal);
		} catch (error) {
			if (held && !(error instanceof Refusal)) state.token ??= held;
			return null;
		}
	}

	/** Ends the exchange that runs. */
	close() {
		this.#shutdown.abort(new DOMException('Transport closed', 'AbortError'));
	}

	#renew() {
		// The lifetime counts from before the exchange, so a slow answer cannot make the token
		// look younger than it is.
		const now = Date.now();
		const running = this.exchange().then(
			({ token, expiresIn }) => {
				const lifetime = Math.min(expiresIn * 1000, LONGEST_LIFETIME_MS);
				const before = Math.min(RENEW_BEFORE_MS, lifetime / 5);
				// Up to a quarter earlier, so that workloads which started together do not all renew
				// in the same second.
				const renewBefore = before + before * 0.25 * Math.random();
				this.#state.token = {
					value: token,
					replaceAt: now + REPLACE_AFTER_MS,
					renewAt: now + Math.max(lifetime - renewBefore, 0),
					staleAt: now + Math.max(lifetime - Math.min(KEEP_UNTIL_BEFORE_MS, lifetime / 10), 0)
				};
				this.#state.failure = null;
				return token;
			},
			(error) => {
				// An exchange that the closing transport ended says nothing about the next one.
				if (this.#shutdown.signal.aborted) throw error;
				const count = (this.#state.failure?.count ?? 0) + 1;
				const pause = Math.min(FIRST_PAUSE_MS * 2 ** Math.min(count - 1, 8), LONGEST_PAUSE_MS);
				const retryAt = Date.now() + pause * (1 + 0.25 * Math.random());
				this.#state.failure = { error, retryAt, count };
				throw error;
			}
		);
		const exchange = running.finally(() => {
			if (this.#exchange === exchange) this.#exchange = null;
		});
		this.#exchange = exchange;
		return exchange;
	}

	/** Exchanges a fresh platform token for an access token: `{ token, expiresIn }`. */
	async exchange() {
		const subject = await this.#identityToken();
		const { status, body } = await this.#request(
			this.#endpoint,
			{
				method: 'POST',
				headers: {
					accept: 'application/json',
					'content-type': 'application/x-www-form-urlencoded'
				},
				body: new URLSearchParams({
					grant_type: GRANT_TYPE,
					subject_token_type: SUBJECT_TOKEN_TYPE,
					subject_token: subject,
					key_id: this.#identity.apiKeyId
				})
			},
			'the token exchange'
		);
		const answer = parsed(body);
		if (status < 200 || status > 299) {
			if (
				typeof answer?.error === 'string' &&
				(answer.error_description === undefined || typeof answer.error_description === 'string')
			)
				throw new Refusal(
					`the token exchange was refused: ${printable(answer.error_description ?? answer.error)}`,
					'not_sent'
				);
			// A refusal before the token endpoint, such as a rate limit, has the API's own form.
			throw failure(
				typeof answer?.message === 'string'
					? `the token endpoint answered ${status}: ${printable(answer.message)}`
					: `the token endpoint answered ${status}`
			);
		}
		if (
			typeof answer?.access_token !== 'string' ||
			!BEARER_TOKEN.test(answer.access_token) ||
			typeof answer.token_type !== 'string'
		)
			throw failure('the token endpoint sent an unexpected response');
		if (answer.token_type.toLowerCase() !== 'bearer')
			throw failure(
				`the token endpoint sent a ${printable(answer.token_type)} token, not a bearer token`
			);
		if (!Number.isSafeInteger(answer.expires_in) || answer.expires_in < 0)
			throw failure('the token endpoint sent an access token without its lifetime');
		return { token: answer.access_token, expiresIn: answer.expires_in };
	}

	// The platform's token: the function's, the file's, the variable's, or GitHub's for this job.
	async #identityToken() {
		const { identityToken } = this.#identity;
		if (identityToken) {
			const name = 'the token that identityToken returned';
			const { signal, dispose } = deadlineSignal(this.#shutdown.signal, this.#budget);
			let token;
			try {
				token = await waitWithSignal(Promise.resolve(identityToken()), signal);
			} catch (error) {
				if (isTimeout(signal)) throw failure('identityToken returned no token in time');
				throw failure(`identityToken failed: ${error?.message ?? error}`);
			} finally {
				dispose();
			}
			if (typeof token !== 'string')
				throw failure("identityToken must return the platform's token as a string");
			return identityTokenText(new TextEncoder().encode(token), name);
		}
		const file = this.#identity.identityTokenFile;
		if (file !== undefined) {
			let bytes;
			try {
				bytes = await this.#platform.readFile(file, MAX_TOKEN_BYTES + 1);
			} catch (error) {
				throw failure(`could not read ${file}: ${error?.message ?? error}`);
			}
			return identityTokenText(bytes, file);
		}
		const given = this.#platform.variable(IDENTITY_TOKEN);
		if (given) return identityTokenText(new TextEncoder().encode(given), IDENTITY_TOKEN);
		const url = this.#platform.variable(GITHUB_URL);
		const token = this.#platform.variable(GITHUB_TOKEN);
		if (!url || !token)
			throw failure(
				`the workload identity needs the platform's token: name its file, set ${IDENTITY_TOKEN}, or in GitHub Actions give the job the \`id-token: write\` permission`
			);
		return this.#githubToken(url, token);
	}

	// Requests the job's token for the audience, as GitHub's `actions/core` getIDToken does, through
	// the transport's `fetch`, because a runner behind a proxy reaches GitHub only through it.
	async #githubToken(address, token) {
		let url;
		try {
			url = new URL(address);
		} catch {
			throw failure("GitHub's token request URL is not a URL");
		}
		url.searchParams.append('audience', this.#identity.audience);
		const { status, body } = await this.#request(
			url,
			{ headers: { accept: 'application/json', authorization: `Bearer ${token}` } },
			"the request to GitHub's token service"
		);
		if (status < 200 || status > 299) throw failure(`GitHub's token service answered ${status}`);
		const value = parsed(body)?.value;
		if (typeof value !== 'string' || !value)
			throw failure("GitHub's token service sent an unexpected response");
		return value;
	}

	// One request within its budget. `name` starts the message of its failure. It carries the
	// platform's token or GitHub's, so it follows no redirect, which could take the token elsewhere.
	async #request(url, init, name) {
		const { signal, dispose } = deadlineSignal(this.#shutdown.signal, this.#budget);
		try {
			const response = await this.#fetch(url, {
				...init,
				credentials: 'omit',
				redirect: 'manual',
				signal
			});
			return {
				status: response.status,
				body: response.body
					? await readBoundedBody(response, MAX_RESPONSE_BYTES, signal)
					: new Uint8Array()
			};
		} catch (error) {
			if (isTimeout(signal)) throw failure(`${name} got no answer in time`);
			throw failure(`${name} failed: ${error?.message ?? error}`);
		} finally {
			dispose();
		}
	}
}

const isTimeout = (signal) => signal.aborted && signal.reason?.name === 'TimeoutError';

function parsed(bytes) {
	try {
		return JSON.parse(new TextDecoder().decode(bytes));
	} catch {
		return null;
	}
}
