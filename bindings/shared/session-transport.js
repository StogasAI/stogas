import { answered, TransportError, readBoundedBody, notifyRequestProgress } from './http.js';
import { SESSION_CONTENT_TYPE, sendSessionRequest } from './channel-http.js';
import { SETUP_TIMEOUT_MS, deadlineSignal, waitWithSignal } from './evidence-client.js';
import { wantsReceipt } from './receipt-response.js';

// The gateway's refusal is a fixed error object of about 100 bytes.
const MAX_REFUSAL_BYTES = 1024;
// How long after a session failed to open beside busy ones the next one tries.
const PAUSE_MS = 5_000;
// A session with this many requests at once is full, as in the Rust SDK: another one opens then,
// which may reach another gateway.
const FULL = 100;

const leastBusy = (sessions) =>
	sessions.reduce((least, next) => (next.active < least.active ? next : least));

// The injected setup constructor is the fixed Rust verification implementation.
// This module only schedules requests and owns HTTP/session lifetimes.
export class SessionTransport {
	#Setup;
	#evidence;
	#environment;
	#keyExchange;
	#endpoint;
	#fetch;
	#connections;
	#setupTimeout;
	#sessions = [];
	#opening;
	// The earliest time, on the monotonic clock, to open another session beside busy ones.
	#spreadAt = 0;
	#closing;
	#closed = false;
	#shutdown = new AbortController();

	// Requests spread over `connections` sessions, each opened once all before it are busy. More
	// open while each open one is full.
	constructor({
		Setup,
		evidence,
		environment,
		keyExchange,
		endpoint,
		fetch,
		connections = 1,
		patience = 1
	}) {
		this.#Setup = Setup;
		this.#evidence = evidence;
		this.#environment = environment;
		this.#keyExchange = keyExchange;
		this.#endpoint = endpoint;
		this.#fetch = fetch;
		this.#connections = connections;
		this.#setupTimeout = SETUP_TIMEOUT_MS * patience;
	}

	// A request the gateway refused without processing it goes once more through
	// another session. The copy keeps the request body until the gateway answers.
	async send(request, onProgress) {
		const copy = request.clone();
		let resent = false;
		try {
			notifyRequestProgress(onProgress, 'securing');
			const first = await this.#attempt(request, await this.#acquire(request), onProgress);
			if (!first.refused) return first.response;
			// Read the refusal, so its session holds no capacity the resend needs.
			const refusal = await readBoundedBody(first.response, MAX_REFUSAL_BYTES, request.signal).then(
				(body) => new Response(body, first.response),
				() => undefined
			);
			let selected;
			try {
				selected = await this.#acquire(copy);
			} catch (error) {
				// A resend that cannot get a session sends nothing, so the refusal stands.
				if (refusal) return refusal;
				throw error;
			}
			resent = true;
			// The first attempt already reported each progress phase.
			return (await this.#attempt(copy, selected)).response;
		} finally {
			if (!resent) void copy.body?.cancel().catch(() => {});
		}
	}

	async #acquire(request) {
		const receipt = wantsReceipt(request.headers);
		let selected;
		try {
			selected = await this.#select(request.signal, receipt);
		} catch (error) {
			throw new TransportError('Could not start the E2EE session', 'not_sent', error);
		}
		if (this.#closed) {
			selected.exchange.free();
			this.#release(selected.owner);
			throw new TransportError('Transport closed', 'not_sent');
		}
		return selected;
	}

	async #attempt(request, { owner, exchange }, onProgress) {
		let refused = false;
		const response = await sendSessionRequest({
			exchange,
			nodeID: owner.core.node_id,
			endpoint: this.#endpoint,
			request,
			fetch: this.#fetch,
			release: () => this.#release(owner),
			retire: () => this.#retire(owner),
			refuse: () => {
				refused = true;
				// A draining or paused gateway refuses on all of its sessions.
				const nodeID = owner.core.node_id;
				for (const other of [...this.#sessions])
					if (other.core.node_id === nodeID) this.#retire(other);
			},
			onProgress
		});
		return { response, refused };
	}

	async #select(signal, receipt) {
		const deadline = deadlineSignal(
			AbortSignal.any([signal, this.#shutdown.signal].filter(Boolean)),
			this.#setupTimeout
		);
		try {
			for (;;) {
				deadline.signal.throwIfAborted();
				if (this.#closed) throw new Error('Transport closed');
				// The gateway counts the idle hint from the end of each request, so a session
				// stops taking requests an idle hint after the last one began. A clock that
				// moved back cannot show that the session is still fresh.
				const now = Date.now();
				for (const owner of this.#usable()) {
					if (now < owner.dispatched || now - owner.dispatched >= owner.core.idle_seconds * 1_000)
						this.#retire(owner);
				}
				const usable = this.#usable();
				if (!usable.length) {
					await waitWithSignal(this.#opening ?? this.#setup(), deadline.signal);
					continue;
				}
				// The request holds its session from here: one that retires while evidence loads is
				// not freed under the request.
				const owner = this.#choose(usable);
				const active = owner.active++;
				await this.#evidence.keepRecent(deadline.signal);
				if (this.#closed || owner.retired) {
					this.#release(owner);
					continue;
				}
				let exchange;
				try {
					const allocate = (snapshot) => owner.core.request(snapshot, receipt);
					try {
						exchange = this.#evidence.check(allocate);
					} catch (error) {
						if (error.name === 'EncryptedChannelError') throw error;
						exchange = await this.#evidence.acquire(deadline.signal, allocate);
					}
				} catch (error) {
					this.#release(owner);
					// A session ends when it is used up or when current evidence refuses its
					// gateway. A failed download or a cancelled request says nothing about it.
					const ended =
						error.name === 'EncryptedChannelError' && ['closed', 'limit'].includes(error.code);
					if (ended || error.name === 'EvidenceVerificationError') this.#retire(owner);
					if (!ended) throw error;
					continue;
				}
				if (this.#closed || owner.retired) {
					exchange.free();
					this.#release(owner);
					continue;
				}
				owner.dispatched = now;
				// Another session opens for later requests. Its failure fails none of them, and one
				// after a pause tries again.
				if (
					(active >= FULL || (active > 0 && this.#usable().length < this.#connections)) &&
					!this.#opening &&
					performance.now() >= this.#spreadAt
				)
					this.#setup().catch(() => {
						this.#spreadAt = performance.now() + PAUSE_MS;
					});
				return { owner, exchange };
			}
		} finally {
			deadline.dispose();
		}
	}

	// A retired session only finishes its responses, so it holds back no new one.
	#usable() {
		return this.#sessions.filter((owner) => !owner.retired);
	}

	// The requests share the first sessions, the least busy first. The others take what those
	// cannot, the oldest first, so that they go idle and end once the load falls. While all are
	// full, the least busy one takes more.
	#choose(sessions) {
		const free = (owner) => owner.active < FULL;
		const shared = sessions.slice(0, this.#connections).filter(free);
		return shared.length ? leastBusy(shared) : (sessions.find(free) ?? leastBusy(sessions));
	}

	// Setup belongs to the transport. Canceling one waiter must not cancel a shared handshake
	// needed by another request.
	#setup() {
		const deadline = deadlineSignal(this.#shutdown.signal, this.#setupTimeout);
		this.#opening = this.#open(deadline.signal).finally(() => {
			deadline.dispose();
			this.#opening = undefined;
		});
		return this.#opening;
	}

	async #open(signal) {
		const started = Date.now();
		const setup = new this.#Setup(this.#environment, this.#keyExchange);
		let answer;
		try {
			// The first evidence, or a newer one after a pause, loads while the gateway answers. The
			// hello holds only public keys, and the setup completes only with both.
			const evidence = this.#evidence.prepare(signal);
			evidence.catch(() => {}); // The gateway's own failure may end the setup first.
			// In the pause after a failed download, the gateway is not asked either.
			await Promise.race([evidence, undefined]);
			const deliver = () =>
				this.#fetch(this.#endpoint, {
					method: 'POST',
					body: setup.hello,
					credentials: 'omit',
					redirect: 'manual',
					signal,
					headers: { 'content-type': SESSION_CONTENT_TYPE, accept: SESSION_CONTENT_TYPE }
				});
			let response = await deliver();
			if (response.status === 503) {
				// A setup runs nothing, so it may go out twice. A gateway that stops closes its
				// connection with this answer, so the next one reaches another gateway.
				await response.body?.cancel().catch(() => {});
				response = await deliver();
			}
			if (
				response.status !== 200 ||
				response.headers.get('content-type') !== SESSION_CONTENT_TYPE
			) {
				await response.body?.cancel().catch(() => {});
				throw new Error(
					response.status === 503
						? 'the gateway accepts no new E2EE sessions right now. Try again later'
						: `could not start the E2EE session: ${answered(response)}`
				);
			}
			answer = setup.read(await readBoundedBody(response, setup.maxResponseBytes, signal));
			const [boot] = await Promise.all([this.#evidence.boot(answer.bootPath, signal), evidence]);
			const verify = (snapshot) => setup.complete(answer, boot, snapshot);
			let core;
			try {
				core = this.#evidence.check(verify);
			} catch (error) {
				// Only evidence appraisal preserves the pending setup secret. Failed
				// possession is terminal and cannot become a refresh loop.
				if (error.name !== 'EvidenceVerificationError') throw error;
				core = await this.#evidence.acquire(signal, verify);
			}
			if (signal.aborted || this.#closed) {
				core.close();
				core.free();
				signal.throwIfAborted();
				throw new Error('Transport closed');
			}
			this.#sessions.push({ core, active: 0, retired: false, dispatched: started });
		} finally {
			answer?.free();
			setup.free();
		}
	}

	#retire(owner) {
		if (owner.retired) return;
		owner.retired = true;
		owner.core.close();
		if (owner.active === 0) this.#remove(owner);
	}
	#remove(owner) {
		const index = this.#sessions.indexOf(owner);
		if (index < 0) return;
		this.#sessions.splice(index, 1);
		owner.core.free();
	}
	#release(owner) {
		owner.active--;
		if (owner.active === 0 && owner.retired) this.#remove(owner);
	}

	// Explicit close erases local chains immediately after creating each optional
	// close exchange. Existing requests own their directional keys independently.
	close() {
		if (this.#closing) return this.#closing;
		this.#closed = true;
		this.#shutdown.abort(new DOMException('Transport closed', 'AbortError'));
		const closing = [];
		if (this.#opening) closing.push(this.#opening.catch(() => {}));
		for (const owner of [...this.#sessions]) {
			if (!owner.retired) {
				let exchange;
				try {
					exchange = this.#evidence.check((snapshot) => owner.core.request(snapshot, false));
				} catch {
					/* Idle cleanup covers lost close messages. */
				}
				if (exchange) {
					owner.active++;
					const deadline = deadlineSignal(undefined, this.#setupTimeout);
					closing.push(
						sendSessionRequest({
							exchange,
							nodeID: owner.core.node_id,
							endpoint: this.#endpoint,
							request: new Request(this.#endpoint, { method: 'DELETE' }),
							fetch: this.#fetch,
							signal: deadline.signal,
							release: () => this.#release(owner)
						})
							.then((response) => response.body?.cancel())
							.catch(() => {})
							.finally(() => deadline.dispose())
					);
				}
			}
			this.#retire(owner);
		}
		this.#closing = Promise.all(closing).then(() => {});
		return this.#closing;
	}
}
