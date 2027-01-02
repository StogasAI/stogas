import assert from 'node:assert/strict';
import { test } from 'node:test';
import { SessionTransport } from '../../bindings/shared/session-transport.js';
import { SESSION_CONTENT_TYPE } from '../../bindings/shared/channel-http.js';
import { Exchange, record, response } from './channel-fixture.mjs';

function fixture({
	fetchResponse,
	connections = 1,
	verify = () => {},
	request = () => {},
	fetchSetup,
	keepRecent = async () => {},
	prepare = keepRecent,
	boot = async () => 'boot file',
	read = (bytes) => assert.deepEqual([...bytes], [12]),
	nodeID = (index) => `node-${index}`
} = {}) {
	const cores = [];
	const exchanges = [];
	const nodes = [];
	let setups = 0;
	let setupFreed = 0;
	let answers = 0;
	let answersFreed = 0;
	let requests = 0;
	let closeRequests = 0;
	let snapshots = 1;
	let acquisitions = 0;
	const evidence = {
		keepRecent,
		prepare,
		boot,
		check(check) {
			return check(snapshots);
		},
		async acquire(_signal, check = () => {}) {
			acquisitions++;
			snapshots++;
			return check(snapshots);
		}
	};
	class Setup {
		hello = new Uint8Array([99]);
		maxResponseBytes = 1024;
		read(bytes) {
			read(bytes);
			const index = answers++;
			return {
				bootPath: `/ledger/boots/${nodeID(index)}.json`,
				free() {
					answersFreed++;
				}
			};
		}
		complete(answer, file, snapshot) {
			verify(answer, file, snapshot);
			const owner = {
				closed: false,
				freed: false,
				node_id: nodeID(cores.length),
				idle_seconds: 10,
				request(snapshot) {
					assert.equal(this.closed, false);
					request(snapshot, this);
					const exchange = new Exchange();
					exchanges.push(exchange);
					return exchange;
				},
				close() {
					this.closed = true;
				},
				free() {
					assert.equal(this.freed, false);
					this.freed = true;
				}
			};
			cores.push(owner);
			return owner;
		}
		free() {
			setupFreed++;
		}
	}
	const transport = new SessionTransport({
		Setup,
		evidence,
		environment: 'staging',
		endpoint: 'https://api.example/v1/session',
		connections,
		fetch: async (url, options) => {
			assert.equal(url, 'https://api.example/v1/session');
			assert.equal(options.headers.authorization, undefined);
			if (options.body instanceof Uint8Array) {
				setups++;
				assert.deepEqual([...options.body], [99]);
				assert.equal(options.headers['Stogas-Node-ID'], undefined);
				return fetchSetup
					? fetchSetup(options)
					: new Response(new Uint8Array([12]), {
							headers: { 'content-type': SESSION_CONTENT_TYPE }
						});
			}
			const bytes = new Uint8Array(await options.body.arrayBuffer());
			// The boundary double emits no DATA record for the authenticated close.
			if (bytes.length === 5) {
				closeRequests++;
				return response([record(1, '{"status":204,"headers":{}}'), record(3)]);
			}
			requests++;
			nodes.push(options.headers['Stogas-Node-ID']);
			return fetchResponse
				? fetchResponse(options, requests)
				: response([
						record(1, '{"status":200,"headers":{"content-type":"application/json"}}'),
						record(2, '{"ok":true}'),
						record(3)
					]);
		}
	});
	return {
		transport,
		cores,
		exchanges,
		nodes,
		get setups() {
			return setups;
		},
		get setupFreed() {
			return setupFreed;
		},
		get answers() {
			return [answers, answersFreed];
		},
		get requests() {
			return requests;
		},
		get closeRequests() {
			return closeRequests;
		},
		get acquisitions() {
			return acquisitions;
		},
		send(signal, onProgress) {
			return transport.send(
				new Request('https://api.example/v1/chat/completions', {
					method: 'POST',
					headers: { authorization: 'Bearer private-key' },
					body: '{}',
					signal
				}),
				onProgress
			);
		}
	};
}

test('concurrent requests share one verified setup and explicit close sends one authenticated disposal', async () => {
	const state = fixture();
	const results = await Promise.all(
		Array.from({ length: 20 }, async () => (await state.send()).json())
	);
	assert.deepEqual(results, Array(20).fill({ ok: true }));
	assert.equal(state.setups, 1);
	assert.equal(state.setupFreed, 1);
	assert.equal(state.requests, 20);
	assert.equal(state.cores[0].freed, false);
	await state.transport.close();
	await state.transport.close();
	assert.equal(state.closeRequests, 1);
	assert.equal(state.cores[0].freed, true);
	await assert.rejects(state.send(), { submission: 'not_sent' });
});

test('canceling the first waiter preserves shared setup for another request', async () => {
	let markReady, finishSetup;
	const ready = new Promise((resolve) => {
		markReady = resolve;
	});
	const setup = new Promise((resolve) => {
		finishSetup = resolve;
	});
	let setupSignal;
	const state = fixture({
		fetchSetup: ({ signal }) => {
			setupSignal = signal;
			markReady();
			return setup;
		}
	});
	const controller = new AbortController();
	const first = state.send(controller.signal);
	const rejected = assert.rejects(first, { submission: 'not_sent' });
	await ready;
	const second = state.send();
	controller.abort();
	await rejected;
	assert.equal(setupSignal.aborted, false);
	finishSetup(
		new Response(new Uint8Array([12]), { headers: { 'content-type': SESSION_CONTENT_TYPE } })
	);
	assert.deepEqual(await (await second).json(), { ok: true });
	assert.equal(state.setups, 1);
	assert.equal(state.requests, 1);
	assert.equal(state.setupFreed, 1);
	await state.transport.close();
});

test('a session takes requests for one idle hint after the last one began; open streams finish on it', async () => {
	const originalNow = Date.now;
	let now = 100_000;
	Date.now = () => now;
	try {
		const state = fixture();
		const open = await state.send();
		now += 9_999;
		await (await state.send()).text();
		now += 9_999;
		await (await state.send()).text();
		assert.equal(state.setups, 1);
		// The gateway may expire a session one idle hint after its last request
		// ends, so an open stream does not make the session safe for new work.
		now += 10_000;
		const next = await state.send();
		assert.equal(state.setups, 2);
		assert.equal(state.cores[0].closed, true);
		assert.equal(state.cores[0].freed, false);
		assert.deepEqual(await open.json(), { ok: true });
		assert.equal(state.cores[0].freed, true);
		await next.text();
		// A clock that moved back cannot show the session is still fresh.
		now -= 1;
		await (await state.send()).text();
		assert.equal(state.setups, 3);
		await state.transport.close();
	} finally {
		Date.now = originalNow;
	}
});

test('a session in steady use takes requests however long it has been open', async () => {
	const originalNow = Date.now;
	let now = 100_000;
	Date.now = () => now;
	try {
		const state = fixture();
		// Requests 9 seconds apart for an hour never reach the idle hint.
		for (let elapsed = 0; elapsed <= 3_600_000; elapsed += 9_000) {
			now = 100_000 + elapsed;
			await (await state.send()).text();
		}
		assert.equal(state.setups, 1);
		await state.transport.close();
	} finally {
		Date.now = originalNow;
	}
});

async function until(condition) {
	for (let turns = 0; !condition(); turns++) {
		assert.ok(turns < 10_000, 'the condition never held');
		await new Promise((resolve) => setImmediate(resolve));
	}
}

const refusal = () =>
	response([
		record(4),
		record(1, '{"status":503,"headers":{"retry-after":"1"},"refused":true}'),
		record(2, '{"error":"gateway_draining"}'),
		record(3)
	]);
const admitted = () =>
	response([record(1, '{"status":200,"headers":{}}'), record(2, 'admitted'), record(3)]);

test('a refused request goes once through a new session and retires every session on the refusing gateway', async () => {
	let output;
	let draining = false;
	const state = fixture({
		connections: 2,
		nodeID: (index) => (index < 2 ? 'draining' : 'other'),
		fetchResponse(options, count) {
			if (count === 1)
				return new Response(
					new ReadableStream({
						start(controller) {
							output = controller;
							controller.enqueue(record(1, '{"status":200,"headers":{}}'));
						}
					}),
					{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
				);
			return draining && options.headers['Stogas-Node-ID'] === 'draining' ? refusal() : admitted();
		}
	});
	const open = await state.send();
	// The first response is still open, so the second request opens another session beside it.
	await (await state.send()).text();
	await until(() => state.cores.length === 2);
	draining = true;
	const phases = [];
	const resent = await state.send(undefined, (phase) => phases.push(phase));
	assert.equal(resent.status, 200);
	assert.equal(await resent.text(), 'admitted');
	assert.deepEqual(state.nodes, ['draining', 'draining', 'draining', 'other']);
	assert.equal(state.setups, 3);
	// The resend carries the same request, and progress reports each phase once.
	assert.deepEqual(state.exchanges[3].sealed, state.exchanges[2].sealed);
	assert.deepEqual(phases, ['securing', 'encrypting', 'sending', 'acknowledged']);
	assert.deepEqual(
		state.cores.map((core) => [core.closed, core.freed]),
		[
			[true, false],
			[true, true],
			[false, false]
		]
	);
	// Work admitted before the refusal still finishes on its session.
	output.enqueue(record(2, 'open'));
	output.enqueue(record(3));
	output.close();
	assert.equal(await open.text(), 'open');
	assert.equal(state.cores[0].freed, true);
	await (await state.send()).text();
	assert.equal(state.setups, 3);
	await state.transport.close();
});

test('the refusal stands when no other session can start', async () => {
	const state = fixture({
		fetchSetup: () =>
			state.setups === 1
				? new Response(new Uint8Array([12]), { headers: { 'content-type': SESSION_CONTENT_TYPE } })
				: new Response(null, { status: 503 }),
		fetchResponse: refusal
	});
	const refused = await state.send();
	assert.equal(refused.status, 503);
	assert.equal(refused.headers.get('retry-after'), '1');
	assert.deepEqual(await refused.json(), { error: 'gateway_draining' });
	assert.equal(state.setups, 3, 'the resend tries one setup, twice, and sends nothing');
	assert.equal(state.requests, 1);
	assert.equal(state.cores[0].freed, true);
	await state.transport.close();
});

test('a request is resent at most once and never after an ordinary 503', async () => {
	const state = fixture({ fetchResponse: refusal });
	const refused = await state.send();
	assert.equal(refused.status, 503);
	await refused.text();
	assert.deepEqual(state.nodes, ['node-0', 'node-1']);
	await state.transport.close();

	const busy = fixture({
		fetchResponse: () =>
			response([record(1, '{"status":503,"headers":{"retry-after":"1"}}'), record(3)])
	});
	assert.equal((await busy.send()).status, 503);
	assert.equal(busy.requests, 1);
	assert.equal(busy.cores[0].closed, false);
	await busy.transport.close();
});

test('evidence that refuses a gateway ends its session; a failed download or a cancelled request keeps it', async () => {
	let failure;
	const state = fixture({
		request() {
			if (failure) throw failure;
		}
	});
	await (await state.send()).text();
	// The evidence download fails, so nothing is known about the gateway.
	failure = new Error('evidence origin unavailable');
	await assert.rejects(state.send(), { submission: 'not_sent' });
	assert.equal(state.cores[0].closed, false);
	failure = Object.assign(new Error('release withdrawn'), { name: 'EvidenceVerificationError' });
	await assert.rejects(state.send(), { submission: 'not_sent' });
	assert.equal(state.cores[0].closed, true);
	failure = undefined;
	await (await state.send()).text();
	assert.equal(state.setups, 2);
	await state.transport.close();
});

test('a new session renews old evidence while the gateway answers, and a request on an open one waits for it', async () => {
	const order = [];
	let answerSetup;
	const setup = new Promise((resolve) => {
		answerSetup = resolve;
	});
	const renewals = [];
	const fixtures = fixture({
		keepRecent() {
			order.push('check');
			return new Promise((resolve) => renewals.push(resolve));
		},
		fetchSetup: () => {
			order.push('setup');
			return setup;
		},
		verify: () => order.push('verify'),
		request: () => order.push('request')
	});
	const settle = () => new Promise((resolve) => setTimeout(resolve));
	const sent = fixtures.send();
	await settle();
	assert.deepEqual(order, ['check', 'setup']);
	answerSetup(
		new Response(new Uint8Array([12]), { headers: { 'content-type': SESSION_CONTENT_TYPE } })
	);
	await settle();
	assert.deepEqual(order, ['check', 'setup'], 'the setup waits for the evidence');
	renewals[0]();
	await settle();
	assert.deepEqual(order, ['check', 'setup', 'verify', 'check'], 'so does the request');
	renewals[1]();
	assert.equal((await sent).status, 200);
	assert.deepEqual(order, ['check', 'setup', 'verify', 'check', 'request']);
	await fixtures.transport.close();
});

test('the first evidence loads while the gateway answers, and nothing of a request leaves without it', async () => {
	let evidence;
	let paused = true;
	const state = fixture({
		prepare() {
			if (paused) return Promise.reject(new Error('the last evidence download failed'));
			return new Promise((resolve, reject) => {
				evidence = { resolve, reject };
			});
		}
	});
	const settle = () => new Promise((resolve) => setTimeout(resolve));
	// After a failed download the gateway is not asked until the pause is over.
	await assert.rejects(state.send(), { submission: 'not_sent' });
	assert.deepEqual([state.setups, state.setupFreed], [0, 1]);
	paused = false;
	const refused = state.send();
	await settle();
	assert.equal(state.setups, 1);
	evidence.reject(new Error('no evidence host answers'));
	await assert.rejects(refused, { submission: 'not_sent' });
	assert.deepEqual([state.requests, state.cores.length], [0, 0]);

	const sent = state.send();
	await settle();
	assert.deepEqual([state.setups, state.requests], [2, 0]);
	evidence.resolve();
	assert.equal((await sent).status, 200);
	assert.deepEqual([state.setups, state.requests, state.cores.length], [2, 1, 1]);
	assert.deepEqual([state.setupFreed, state.answers], [3, [2, 2]]);
	await state.transport.close();
});

test('a session that retires while a request waits for evidence leaves that request to a new session', async () => {
	const originalNow = Date.now;
	let now = 100_000;
	Date.now = () => now;
	try {
		let stale = false;
		const state = fixture({
			request() {
				if (stale) {
					stale = false;
					throw new Error('evidence needs a refresh');
				}
			}
		});
		await (await state.send()).text();
		// The first request waits for evidence on the idle session. The second one finds the
		// session past its idle hint and retires it before the first one continues.
		stale = true;
		const waiting = state.send();
		now += 10_000;
		const next = state.send();
		assert.deepEqual(await (await waiting).json(), { ok: true });
		assert.deepEqual(await (await next).json(), { ok: true });
		assert.equal(state.setups, 2);
		assert.equal(state.cores[0].freed, true);
		await state.transport.close();
	} finally {
		Date.now = originalNow;
	}
});

test('evidence recovery verifies the same setup before any application credentials leave', async () => {
	const downloads = [];
	const verified = [];
	const state = fixture({
		boot: async (path) => {
			downloads.push(path);
			return 'boot file';
		},
		verify(answer, file, snapshot) {
			verified.push([answer.bootPath, file]);
			if (snapshot === 1)
				throw Object.assign(new Error('missing release'), { name: 'EvidenceVerificationError' });
		}
	});
	await (await state.send()).text();
	assert.equal(state.setups, 1);
	assert.equal(state.requests, 1);
	assert.equal(state.acquisitions, 1);
	// The gateway's answer and its file serve both attempts.
	assert.deepEqual(downloads, ['/ledger/boots/node-0.json']);
	assert.deepEqual(verified, Array(2).fill(['/ledger/boots/node-0.json', 'boot file']));
	assert.deepEqual(state.answers, [1, 1]);
	await state.transport.close();
});

test('a gateway whose file no host has gets nothing, and the next request asks again', async () => {
	let missing = true;
	const state = fixture({
		boot: async () => {
			if (missing) throw new Error('evidence origin returned HTTP 404');
			return 'boot file';
		},
		verify: (_answer, file) => assert.equal(file, 'boot file')
	});
	await assert.rejects(state.send(), (error) => {
		assert.equal(error.submission, 'not_sent');
		assert.match(error.cause.message, /HTTP 404/);
		return true;
	});
	assert.equal(state.requests, 0);
	assert.equal(state.acquisitions, 0, 'newer evidence would not bring the file');
	assert.deepEqual([state.setupFreed, ...state.answers], [1, 1, 1]);
	missing = false;
	await (await state.send()).text();
	assert.equal(state.setups, 2);
	await state.transport.close();
});

test('closing ends a setup that waits for the file of its gateway', async () => {
	let asked;
	const waiting = new Promise((resolve) => {
		asked = resolve;
	});
	const state = fixture({
		boot: (_path, signal) =>
			new Promise((_resolve, reject) => {
				signal.addEventListener('abort', () => reject(signal.reason), { once: true });
				asked();
			})
	});
	const rejected = assert.rejects(state.send(), { submission: 'not_sent' });
	await waiting;
	await state.transport.close();
	await rejected;
	assert.equal(state.requests, 0);
	assert.deepEqual([state.setupFreed, ...state.answers], [1, 1, 1]);
});

test('invalid setup possession fails closed without refreshing or sending inference', async () => {
	const state = fixture({
		verify() {
			throw new Error('invalid confirmation');
		}
	});
	await assert.rejects(state.send(), { submission: 'not_sent' });
	assert.equal(state.requests, 0);
	assert.equal(state.acquisitions, 0);
	assert.equal(state.setupFreed, 1);
	await state.transport.close();
});

test('a lost request is never retried; subsequent new work establishes another owner', async () => {
	const state = fixture({
		fetchResponse: async (_options, count) =>
			count === 1
				? new Response(null, { status: 503 })
				: response([record(1, '{"status":200,"headers":{}}'), record(3)])
	});
	await assert.rejects(state.send(), { submission: 'execution_unknown' });
	assert.equal(state.requests, 1);
	await (await state.send()).text();
	assert.equal(state.requests, 2);
	assert.equal(state.setups, 2);
	assert.equal(state.cores[0].freed, true);
	await state.transport.close();
});

test('midstream failure retires only future use while admitted responses keep their keys', async () => {
	const state = fixture({
		fetchResponse: async (_options, count) =>
			count === 2
				? response([record(1, '{"status":200,"headers":{}}'), record(2, 'partial')])
				: response([record(1, '{"status":200,"headers":{}}'), record(3)])
	});
	const first = await state.send();
	const broken = await state.send();
	await assert.rejects(broken.text(), { submission: 'execution_unknown' });
	assert.equal(state.cores[0].closed, true);
	assert.equal(state.cores[0].freed, false);
	await (await state.send()).text();
	assert.equal(state.setups, 2);
	await first.text();
	assert.equal(state.cores[0].freed, true);
	await state.transport.close();
});

test('a session with no number left leaves the request to a new one', async () => {
	let last;
	const state = fixture({
		request(_snapshot, owner) {
			if (owner === last)
				throw Object.assign(new Error('limit'), { name: 'EncryptedChannelError', code: 'limit' });
		}
	});
	await (await state.send()).text();
	last = state.cores[0];
	assert.deepEqual(await (await state.send()).json(), { ok: true });
	assert.equal(state.setups, 2);
	assert.equal(state.cores[0].freed, true);
	await state.transport.close();
});

// Responses that stay open until the test ends them, so their requests stay active.
function openStreams() {
	const controllers = [];
	return {
		fetchResponse: () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controllers.push(controller);
						controller.enqueue(record(1, '{"status":200,"headers":{}}'));
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			),
		end() {
			for (const controller of controllers.splice(0)) {
				controller.enqueue(record(3));
				controller.close();
			}
		}
	};
}

test('a session with a hundred requests at once is full, and no request waits for another session', async () => {
	const setups = [];
	const streams = openStreams();
	const state = fixture({
		fetchResponse: streams.fetchResponse,
		fetchSetup: () => new Promise((resolve) => setups.push(resolve))
	});
	const opened = () =>
		setups.at(-1)(
			new Response(new Uint8Array([12]), { headers: { 'content-type': SESSION_CONTENT_TYPE } })
		);
	const many = (length) => Promise.all(Array.from({ length }, () => state.send()));
	const sent = (node) => state.nodes.filter((name) => name === node).length;
	const first = many(100);
	await until(() => state.setups === 1);
	opened();
	const open = await first;
	assert.equal(state.setups, 1, 'the session had room');
	// The full session takes these too, while one other opens.
	open.push(...(await many(50)));
	assert.deepEqual([state.setups, sent('node-0')], [2, 150]);
	opened();
	await until(() => state.cores.length === 2);
	open.push(...(await many(100)));
	assert.deepEqual([state.setups, sent('node-1')], [2, 100]);
	// With both full, the least busy one takes the next.
	open.push(await state.send());
	assert.deepEqual([state.setups, sent('node-1')], [3, 101]);
	opened();
	await until(() => state.cores.length === 3);
	streams.end();
	await Promise.all(open.map((response) => response.text()));
	// The first session has room again, so the others go idle.
	const next = await many(20);
	assert.deepEqual([sent('node-0'), sent('node-1'), sent('node-2')], [170, 101, 0]);
	streams.end();
	await Promise.all(next.map((response) => response.text()));
	await state.transport.close();
	assert.equal(state.closeRequests, 3);
});

test('a setup that a gateway refuses goes out once more, and any other answer is final', async () => {
	const accepted = () =>
		new Response(new Uint8Array([12]), { headers: { 'content-type': SESSION_CONTENT_TYPE } });
	const refused = () => new Response('busy', { status: 503 });
	const unknown = () => new Response('unknown key exchange', { status: 400 });
	for (const [answers, setups, failure] of [
		[[refused, accepted], 2],
		[[refused, refused, accepted], 2, /accepts no new E2EE sessions/],
		[[refused, unknown, accepted], 2, /could not start the E2EE session: HTTP 400$/],
		[[unknown, accepted], 1, /could not start the E2EE session: HTTP 400$/]
	]) {
		const state = fixture({ fetchSetup: () => answers[state.setups - 1]() });
		if (failure)
			await assert.rejects(state.send(), (error) => {
				assert.equal(error.submission, 'not_sent');
				assert.match(error.cause.message, failure);
				return true;
			});
		else assert.deepEqual(await (await state.send()).json(), { ok: true });
		assert.equal(state.setups, setups);
		assert.equal(state.requests, failure ? 0 : 1);
		assert.equal(state.setupFreed, 1);
		await state.transport.close();
	}
});

test('sessions that share the requests open while all before them are busy, and no request waits for one', async () => {
	const setups = [];
	const streams = openStreams();
	const state = fixture({
		connections: 3,
		fetchResponse: streams.fetchResponse,
		fetchSetup: () =>
			new Promise((resolve) => {
				setups.push(() =>
					resolve(
						new Response(new Uint8Array([12]), {
							headers: { 'content-type': SESSION_CONTENT_TYPE }
						})
					)
				);
			})
	});
	const first = state.send();
	await until(() => setups.length === 1);
	setups[0]();
	const open = [await first];
	assert.equal(state.setups, 1, 'an idle session opens no other');
	// One setup runs at a time, while the only open session takes the requests.
	open.push(await state.send(), await state.send());
	assert.equal(state.setups, 2);
	assert.deepEqual(state.nodes, ['node-0', 'node-0', 'node-0']);
	setups[1]();
	await until(() => state.cores.length === 2);
	open.push(await state.send());
	assert.equal(state.nodes.at(-1), 'node-1', 'the least busy session takes the request');
	assert.equal(state.setups, 2, 'an idle session was left');
	open.push(await state.send());
	assert.equal(state.setups, 3);
	setups[2]();
	await until(() => state.cores.length === 3);
	open.push(...(await Promise.all(Array.from({ length: 10 }, () => state.send()))));
	assert.equal(state.setups, 3);
	const shares = ['node-0', 'node-1', 'node-2'].map(
		(node) => state.nodes.filter((name) => name === node).length
	);
	assert.deepEqual(shares, [5, 5, 5]);
	streams.end();
	await Promise.all(open.map((response) => response.text()));
	await state.transport.close();
});

test('a session that fails to open beside another fails no request, and the next one tries after a pause', async () => {
	const originalNow = performance.now;
	let now = 100_000;
	performance.now = () => now;
	try {
		const streams = openStreams();
		const state = fixture({
			connections: 2,
			fetchResponse: streams.fetchResponse,
			fetchSetup: () =>
				state.setups === 1
					? new Response(new Uint8Array([12]), {
							headers: { 'content-type': SESSION_CONTENT_TYPE }
						})
					: new Response(null, { status: 502 })
		});
		const open = [await state.send()];
		for (const setups of [2, 3, 4]) {
			for (let requests = 0; requests < 3; requests++) {
				open.push(await state.send());
				await until(() => state.setupFreed === setups);
				assert.equal(state.setups, setups);
			}
			now += 5_000;
		}
		streams.end();
		await Promise.all(open.map((response) => response.text()));
		assert.equal(state.cores.length, 1);
		await state.transport.close();
	} finally {
		performance.now = originalNow;
	}
});

test('sessions that only finish their responses do not hold back a new session', async () => {
	const originalNow = Date.now;
	let now = 100_000;
	Date.now = () => now;
	try {
		const streams = openStreams();
		const state = fixture({ fetchResponse: streams.fetchResponse });
		const open = [];
		// Each request arrives an idle hint after the one before it, while that one still streams.
		for (let setups = 1; setups <= 4; setups++) {
			open.push(await state.send());
			assert.equal(state.setups, setups);
			now += 10_000;
		}
		assert.deepEqual(
			state.cores.map((core) => [core.closed, core.freed]),
			[
				[true, false],
				[true, false],
				[true, false],
				[false, false]
			]
		);
		streams.end();
		await Promise.all(open.map((response) => response.text()));
		assert.deepEqual(
			state.cores.map((core) => core.freed),
			[true, true, true, false]
		);
		await state.transport.close();
	} finally {
		Date.now = originalNow;
	}
});

test('local cancellation after authenticated feedback keeps the session for independent requests', async () => {
	const state = fixture({
		fetchResponse(_options, count) {
			if (count !== 1) return response([record(1, '{"status":200,"headers":{}}'), record(3)]);
			return new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(record(4));
						controller.enqueue(record(1, '{"status":200,"headers":{}}'));
						controller.enqueue(record(2, 'partial'));
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			);
		}
	});
	const cancel = new AbortController();
	const partial = await state.send(cancel.signal);
	cancel.abort();
	await assert.rejects(partial.text(), { submission: 'execution_unknown' });
	assert.equal(state.cores[0].closed, false);
	await (await state.send()).text();
	assert.equal(state.setups, 1);
	assert.equal(state.requests, 2);
	await state.transport.close();
});

test('close aborts a pending setup and never releases application bytes', async () => {
	let aborted = 0;
	let started;
	const ready = new Promise((resolve) => {
		started = resolve;
	});
	const state = fixture({
		fetchSetup: ({ signal }) =>
			new Promise((_resolve, reject) => {
				signal.addEventListener(
					'abort',
					() => {
						aborted++;
						reject(signal.reason);
					},
					{ once: true }
				);
				started();
			})
	});
	const waiting = state.send();
	await ready;
	await state.transport.close();
	await assert.rejects(waiting, { submission: 'not_sent' });
	assert.equal(aborted, 1);
	assert.equal(state.requests, 0);
	assert.equal(state.setupFreed, 1);
});

test('setup carriage accepts a reply of the size that the setup allows and rejects one extra byte before verification', async () => {
	// The size that the test's setup names; the core owns each key exchange's real one.
	const maximum = 1024;
	for (const size of [maximum, maximum + 1]) {
		let checked = 0;
		const state = fixture({
			fetchSetup: () =>
				new Response(new Uint8Array(size), { headers: { 'content-type': SESSION_CONTENT_TYPE } }),
			read(bytes) {
				checked++;
				assert.equal(bytes.byteLength, maximum);
			}
		});
		if (size === maximum) {
			assert.deepEqual(await (await state.send()).json(), { ok: true });
			assert.equal(checked, 1);
		} else {
			await assert.rejects(state.send(), { submission: 'not_sent' });
			assert.equal(checked, 0);
			assert.equal(state.requests, 0);
		}
		assert.equal(state.setupFreed, 1);
		await state.transport.close();
	}
});
