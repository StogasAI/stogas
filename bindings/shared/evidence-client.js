import { readBoundedBody } from './http.js';

const MAX_EVIDENCE_BYTES = 16 * 1024 * 1024;
const ORIGIN_TIMEOUT_MS = 5_000;
// The primary answers within a second about 98% of the time. When it has not, the replica starts
// too and the first verified answer wins, so a slow origin costs about a second, not five.
const HEDGE_DELAY_MS = 1_000;
// A request asks for newer evidence once the last download ended this long ago, and waits for it
// once that is the limit. In steady use the answer is there before any request has to wait.
const CHECK_AHEAD_MS = 4 * 60 * 1_000;
const CHECK_LIMIT_MS = 5 * 60 * 1_000;
export const SETUP_TIMEOUT_MS = 15_000;

export function deadlineSignal(signal, milliseconds) {
	const controller = new AbortController();
	const abort = () => controller.abort(signal.reason);
	signal?.addEventListener('abort', abort, { once: true });
	const timeout = setTimeout(
		() => controller.abort(new DOMException('Setup deadline expired', 'TimeoutError')),
		Math.max(0, milliseconds)
	);
	timeout.unref?.();
	if (signal?.aborted) abort();
	return {
		signal: controller.signal,
		dispose() {
			clearTimeout(timeout);
			signal?.removeEventListener('abort', abort);
		}
	};
}

export function waitWithSignal(promise, signal) {
	if (!signal) return promise;
	return new Promise((resolve, reject) => {
		const abort = () => reject(signal.reason);
		signal.addEventListener('abort', abort, { once: true });
		if (signal.aborted) abort();
		promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
	});
}

const refusal = (error) => error?.name === 'EvidenceVerificationError';

// Every observer receives the same summary, so none of them can change it.
function deepFreeze(value) {
	if (value && typeof value === 'object' && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const child of Object.values(value)) deepFreeze(child);
	}
	return value;
}

// One network acquisition, two origin-specific representations and one current
// Rust snapshot. No timers, third-party fetches or per-missing-object registry.
export class EvidenceClient {
	#verifier;
	#fetch;
	#origins;
	#representations;
	#current;
	// The current snapshot's frozen summary and the report of the verification that accepted it.
	#accepted;
	#pending;
	#onSnapshot;
	// When a download last ended, whatever came of it. Wall time, as for sessions: a clock that moved
	// back cannot show that the copy is recent, and it ends the cooldown instead of extending it.
	#checkedAt = 0;
	#failedAt = 0;
	#retryAt = 0;
	#closed = new AbortController();
	#patience;

	// Patience multiplies every time limit for a slow route, such as Tor.
	constructor(verifier, origins, fetch, onSnapshot = () => {}, patience = 1) {
		this.#verifier = verifier;
		this.#fetch = fetch;
		this.#origins = origins;
		this.#representations = origins.map(() => undefined);
		this.#onSnapshot = onSnapshot;
		this.#patience = patience;
	}

	check(check) {
		if (!this.#current) throw new Error('evidence has not been initialized');
		this.#current.require_current_keys();
		return check(this.#current);
	}

	// Keeps the evidence of a request or a new session at most five minutes old, so that a transport
	// in use stops trusting a withdrawn release within minutes and not when its copy expires. After
	// four minutes the check runs in the background. After five, as at the first request after a
	// pause, the caller waits for it, up to a second. A check that fails or takes longer leaves the
	// copy in use until it expires.
	async keepRecent(signal) {
		// Without a copy, the caller loads the first one itself.
		if (!this.#current) return;
		const elapsed = Date.now() - this.#checkedAt;
		const age = elapsed < 0 ? Infinity : elapsed;
		if (age < CHECK_AHEAD_MS) return;
		if (!this.#pending) this.acquire().catch(() => {});
		if (age < CHECK_LIMIT_MS) return;
		const wait = deadlineSignal(signal, HEDGE_DELAY_MS * this.#patience);
		await waitWithSignal(this.#pending ?? Promise.resolve(), wait.signal).catch(() => {});
		wait.dispose();
	}

	// Check is synchronous and must not consume a setup secret on failure. A
	// successful check may return its newly verified session directly.
	async acquire(signal, check) {
		const deadline = deadlineSignal(signal, SETUP_TIMEOUT_MS * this.#patience);
		const combined = AbortSignal.any([deadline.signal, this.#closed.signal]);
		try {
			combined.throwIfAborted();
			if (check && this.#current) {
				try {
					this.#current.require_current_keys();
					return check(this.#current);
				} catch {
					/* Try current evidence once. */
				}
			}
			const previous = this.#current;
			while (this.#pending) {
				await waitWithSignal(
					this.#pending.catch(() => {}),
					combined
				);
				combined.throwIfAborted();
				if (this.#current) {
					if (check) {
						try {
							this.#current.require_current_keys();
							return check(this.#current);
						} catch {
							/* The other caller may have needed different evidence. */
						}
					} else if (this.#current !== previous) {
						return this.#accepted.evidence;
					}
				}
			}
			// The pause keeps every request that lacks evidence from asking again. Whoever refreshes
			// explicitly wants an answer about the evidence now.
			const now = Date.now();
			if (check && now >= this.#failedAt && now < this.#retryAt)
				throw new Error('evidence recovery is cooling down');
			const pending = this.#load(combined, check);
			this.#pending = pending;
			try {
				return await pending;
			} finally {
				if (this.#pending === pending) this.#pending = undefined;
			}
		} finally {
			deadline.dispose();
		}
	}

	// The next origin starts when the previous one fails, delivers evidence that leaves the miss
	// unresolved or, once, when the first has not answered within the hedge delay. The first
	// verified answer wins and cancels the other.
	async #load(signal, check) {
		const acquiring = performance.now();
		let failure;
		let verificationDurationMs = 0;
		const running = new Map();
		let started = 0;
		const startNext = () => {
			if (signal.aborted || started === this.#origins.length) return;
			const index = started++;
			const cancel = new AbortController();
			const attempt = deadlineSignal(
				AbortSignal.any([signal, cancel.signal]),
				ORIGIN_TIMEOUT_MS * this.#patience
			);
			const delivery = this.#loadRepresentation(index, attempt.signal).then(
				(representation) => ({ index, representation }),
				(error) => ({ index, error })
			);
			running.set(index, { attempt, cancel, delivery });
		};
		let hedge;
		let hedging = new Promise((resolve) => {
			hedge = setTimeout(resolve, HEDGE_DELAY_MS * this.#patience);
		});
		try {
			startNext();
			while (running.size > 0) {
				const settled = await Promise.race([
					...Array.from(running.values(), ({ delivery }) => delivery),
					...(hedging ? [hedging] : [])
				]);
				if (!settled) {
					hedging = undefined;
					startNext();
					continue;
				}
				const { index, representation, error } = settled;
				const { attempt } = running.get(index);
				running.delete(index);
				try {
					if (error) throw error;
					attempt.signal.throwIfAborted();
					// Rust retains authentic revocations even if another candidate object
					// fails validation. A 304 still rechecks time and those decisions.
					const verifying = performance.now();
					let checkpoint = verifying;
					const verificationChecks = [];
					const observe = (check) => {
						const finished = performance.now();
						verificationChecks.push(Object.freeze({ ...check, durationMs: finished - checkpoint }));
						checkpoint = finished;
					};
					let snapshot;
					try {
						snapshot = this.#verifier.refresh(representation.bytes, observe);
					} finally {
						verificationDurationMs += performance.now() - verifying;
					}
					// Verification runs on this thread, so the rest of the wait was for origins.
					const fetchDurationMs = performance.now() - acquiring - verificationDurationMs;
					this.#representations[index] = representation;
					const old = this.#current;
					// Repeated bytes return the current snapshot, which keeps its summary and the
					// report of the verification that accepted it.
					if (!old?.same_as(snapshot)) {
						this.#accepted = {
							evidence: deepFreeze(snapshot.summary()),
							verificationDurationMs,
							verificationChecks: Object.freeze(verificationChecks)
						};
					}
					this.#current = snapshot;
					old?.free(); // Requests own independent Arc-backed snapshot handles.
					try {
						this.#onSnapshot({
							...this.#accepted,
							evidenceURL: this.#origins[index],
							fetchedAtUnixMs: Date.now(),
							fetchDurationMs
						});
					} catch {
						/* An observer cannot change authenticated state or delivery. */
					}
					snapshot.require_current_keys();
					const result = check ? check(snapshot) : this.#accepted.evidence;
					this.#retryAt = 0;
					return result;
				} catch (error) {
					// Why evidence that arrived was refused says more than an origin without an answer,
					// whichever came last.
					if (!refusal(failure) || refusal(error)) failure = error;
					hedging = undefined;
					startNext();
				} finally {
					attempt.dispose();
				}
			}
		} finally {
			this.#checkedAt = Date.now();
			clearTimeout(hedge);
			for (const { attempt, cancel } of running.values()) {
				cancel.abort();
				attempt.dispose();
			}
		}
		signal.throwIfAborted();
		this.#failedAt = Date.now();
		this.#retryAt = this.#failedAt + 4_500 + Math.floor(Math.random() * 1_001);
		throw failure;
	}

	async #loadRepresentation(index, signal) {
		const cached = this.#representations[index];
		const response = await this.#fetch(this.#origins[index], {
			method: 'GET',
			credentials: 'omit',
			redirect: 'manual',
			signal,
			headers: {
				accept: 'application/json',
				...(cached?.etag ? { 'if-none-match': cached.etag } : {})
			}
		});
		if (response.status === 304 && cached) {
			await response.body?.cancel().catch(() => {});
			return cached;
		}
		if (response.status === 200) {
			const bytes = await readBoundedBody(response, MAX_EVIDENCE_BYTES, signal);
			return { bytes, etag: response.headers.get('etag') };
		}
		await response.body?.cancel().catch(() => {});
		throw new Error(`evidence origin returned HTTP ${response.status}`);
	}

	close() {
		if (this.#closed.signal.aborted) return;
		this.#closed.abort(new DOMException('Transport closed', 'AbortError'));
		this.#representations = [];
		this.#current?.free();
		this.#current = undefined;
		this.#accepted = undefined;
		this.#verifier.free();
	}
}
