import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { SESSION_CONTENT_TYPE, sendSessionRequest } from '../../bindings/shared/channel-http.js';

import { readBoundedBody } from '../../bindings/shared/http.js';

import { Exchange, record, response } from './channel-fixture.mjs';

const header = { status: 200, headers: { 'Content-Type': 'text/event-stream' } };

test('acknowledgement can cancel safely even when headers arrive in the same chunk', async () => {
	const abort = new AbortController();
	const state = fixture({
		fetch: async () => response([record(4), record(1, JSON.stringify(header)), record(3)])
	});
	await assert.rejects(
		state.send({
			signal: abort.signal,
			onProgress(phase) {
				if (phase !== 'acknowledged') return;
				assert.equal(state.exchange.emitting, false);
				abort.abort();
			}
		}),
		{ submission: 'execution_unknown' }
	);
	assert.equal(state.exchange.freed, 1);
	assert.equal(state.releases, 1);
});

test('an incomplete response start cannot notify an acknowledgement', async () => {
	let calls = 0;
	const state = fixture({
		fetch: async () =>
			new Response(record(4).slice(0, -1), {
				headers: { 'content-type': SESSION_CONTENT_TYPE }
			})
	});
	await assert.rejects(
		state.send({
			onProgress(phase) {
				if (phase !== 'acknowledged') return;
				calls++;
			}
		}),
		{ submission: 'execution_unknown' }
	);
	assert.equal(calls, 0);
});

function fixture(options = {}) {
	const exchange = new Exchange();
	let releases = 0;
	let calls = 0;
	const request = new Request('https://api.example/v1/chat/completions', {
		method: 'POST',
		headers: { authorization: 'Bearer private-key', 'content-type': 'application/json' },
		body: '{"messages":[]}'
	});
	return {
		exchange,
		get releases() {
			return releases;
		},
		get calls() {
			return calls;
		},
		send(extra = {}) {
			return sendSessionRequest({
				exchange,
				nodeID: 'test-owner',
				endpoint: 'https://api.example/v1/session',
				request,
				fetch: async (...args) => {
					calls++;
					return options.fetch(...args);
				},
				release: () => {
					releases++;
				},
				...extra
			});
		}
	};
}

test('binary HTTP keeps credentials inside the first record and streams across arbitrary Fetch boundaries', async () => {
	for (const split of [1, 3, 65_536, 0]) {
		let sent;
		const state = fixture({
			fetch: async (url, init) => {
				sent = { url, init };
				return response(
					[
						record(1, JSON.stringify(header)),
						record(4),
						record(2, 'data: hello\n\ndata: [DONE]\n\n'),
						record(3)
					],
					{ split }
				);
			}
		});
		const result = await state.send();
		assert.equal(await result.text(), 'data: hello\n\ndata: [DONE]\n\n');
		assert.equal(result.headers.get('content-type'), 'text/event-stream');
		assert.equal(sent.url, 'https://api.example/v1/session');
		assert.deepEqual(sent.init.headers, {
			'content-type': SESSION_CONTENT_TYPE,
			accept: SESSION_CONTENT_TYPE,
			'Stogas-Node-ID': 'test-owner'
		});
		assert.equal(sent.init.credentials, 'omit');
		assert.equal(sent.init.redirect, 'manual');
		assert.ok(sent.init.body instanceof Blob);
		assert.deepEqual([...new Uint8Array(await sent.init.body.arrayBuffer())], [7, 8, 9, 1, 2, 3]);
		assert.equal(
			JSON.parse(new TextDecoder().decode(state.exchange.sealed[0].bytes)).headers.authorization,
			'Bearer private-key'
		);
		assert.equal(state.exchange.freed, 1);
		assert.equal(state.releases, 1);
	}
});

test('malformed, missing and trailing completion fail without replaying the request', async () => {
	for (const records of [
		[],
		[record(1, JSON.stringify(header)), record(2, 'partial')],
		[record(1, JSON.stringify(header)), record(3), record(2, 'late')],
		[record(1, JSON.stringify(header)), record(1, JSON.stringify(header)), record(3)],
		[record(1, '{"status":200,"headers":{"Content-Type":1}}'), record(3)],
		[record(1, '{"status":200,"headers":{"content-type":"a","Content-Type":"b"}}'), record(3)],
		[record(1, '{"status":101,"headers":{}}'), record(3)]
	]) {
		const state = fixture({ fetch: async () => response(records) });
		await assert.rejects(
			async () => {
				const result = await state.send();
				await result.text();
			},
			{ submission: 'execution_unknown' }
		);
		assert.equal(state.calls, 1);
		assert.equal(state.exchange.freed, 1);
		assert.equal(state.releases, 1);
	}
});

test('headers that the client does not know stay out of the response', async () => {
	const metadata = { status: 200, headers: { 'Content-Type': 'text/plain', 'X-Added-Later': '1' } };
	const state = fixture({
		fetch: async () => response([record(1, JSON.stringify(metadata)), record(2, 'ok'), record(3)])
	});
	const result = await state.send();
	assert.equal(await result.text(), 'ok');
	assert.deepEqual([...result.headers.keys()], ['content-type']);
});

test('an answer that the gateway compresses reaches the caller decoded', async () => {
	const text = JSON.stringify(Array.from({ length: 20_000 }, (_, i) => `deployment-${i}`));
	const packed = gzipSync(text);
	const start = (encoding) =>
		record(1, JSON.stringify({ status: 200, headers: { 'Content-Encoding': encoding } }));
	const answer = (...pieces) => pieces.map((piece) => record(2, [...piece]));
	const whole = fixture({
		fetch: async () =>
			response([
				start('gzip'),
				...answer(packed.subarray(0, 5), packed.subarray(5, 20_000), packed.subarray(20_000)),
				record(3)
			])
	});
	const result = await whole.send();
	assert.equal(await result.text(), text);
	assert.equal(result.headers.get('content-encoding'), null);
	const sent = JSON.parse(new TextDecoder().decode(whole.exchange.sealed[0].bytes));
	assert.equal(sent.headers['accept-encoding'], 'gzip');
	assert.equal(whole.exchange.freed, 1);

	// A body that ends early, or that fails its authentication, never looks complete.
	for (const records of [
		[start('gzip'), ...answer(packed.subarray(0, 20_000)), record(3)],
		[start('gzip'), ...answer(packed)]
	]) {
		const broken = fixture({ fetch: async () => response(records) });
		await assert.rejects((await broken.send()).text());
		assert.equal(broken.exchange.freed, 1);
	}
	const unknown = fixture({ fetch: async () => response([start('br'), record(3)]) });
	await assert.rejects(unknown.send(), { submission: 'execution_unknown' });

	// The caller may leave before the end. The decoder passes that on right after it.
	const left = fixture({
		fetch: async () => response([start('gzip'), ...answer(packed), record(3)])
	});
	await (await left.send()).body.cancel();
	await new Promise(setImmediate);
	assert.equal(left.exchange.freed, 1);
	assert.equal(left.releases, 1);
});

test('outer errors and lost connections never claim nonexecution', async () => {
	const redirect = { type: 'opaqueredirect', status: 0, headers: new Headers(), body: null };
	for (const [fetch, reason] of [
		[
			async () => new Response('Request Entity Too Large', { status: 413 }),
			'the gateway or a reverse proxy answered with HTTP 413 and no encryption'
		],
		[
			async () => redirect,
			'the gateway or a reverse proxy answered with a redirect and no encryption'
		],
		[
			async () => {
				throw new TypeError('network lost');
			},
			'network lost'
		]
	]) {
		const state = fixture({ fetch });
		await assert.rejects(state.send(), (error) => {
			assert.equal(error.submission, 'execution_unknown');
			assert.equal(error.cause.message, reason);
			return true;
		});
		assert.equal(state.calls, 1);
		assert.equal(state.releases, 1);
	}
});

test('an aborted unsent request never reaches Fetch', async () => {
	const state = fixture({
		fetch: async () => {
			throw new Error('unexpected fetch');
		}
	});
	const abort = new AbortController();
	abort.abort();
	await assert.rejects(state.send({ signal: abort.signal }), { submission: 'not_sent' });
	assert.equal(state.calls, 0);
	assert.equal(state.releases, 1);
});

test('upload cancellation releases a stalled body before submission', async () => {
	const abort = new AbortController();
	let cancelled = 0;
	const request = new Request('https://api.example/v1/responses', {
		method: 'POST',
		duplex: 'half',
		body: new ReadableStream({
			cancel() {
				cancelled++;
			}
		})
	});
	const state = fixture({
		fetch: async () => {
			throw new Error('unexpected fetch');
		}
	});
	const sending = state.send({ request, signal: abort.signal });
	await new Promise((resolve) => setImmediate(resolve));
	abort.abort();
	await assert.rejects(sending, { submission: 'not_sent' });
	assert.equal(cancelled, 1);
	assert.equal(state.exchange.freed, 1);
	assert.equal(state.calls, 0);
});

test('response cancellation releases its cipher without waiting for server EOF', async () => {
	let cancelled = 0;
	const state = fixture({
		fetch: async () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(record(1, JSON.stringify(header)));
					},
					cancel() {
						cancelled++;
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	});
	const result = await state.send();
	assert.equal(state.releases, 0);
	await result.body.cancel();
	assert.equal(cancelled, 1);
	assert.equal(state.exchange.freed, 1);
	assert.equal(state.releases, 1);
});

test('response-body abort interrupts a stalled read and retains execution ambiguity', async () => {
	const abort = new AbortController();
	let cancelled = 0;
	const state = fixture({
		fetch: async () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(record(1, JSON.stringify(header)));
					},
					cancel() {
						cancelled++;
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	});
	const result = await state.send({ signal: abort.signal });
	const body = result.text();
	await new Promise((resolve) => setImmediate(resolve));
	abort.abort();
	await assert.rejects(body, { submission: 'execution_unknown' });
	assert.equal(cancelled, 1);
	assert.equal(state.releases, 1);
});

test('source chunks fill every upload record except the last, without base64', async () => {
	const body = Uint8Array.from({ length: 200_000 }, (_, index) => index % 251);
	const irregular = () => {
		const sizes = [1, 70_000, 3, 65_515, 10, 64_471];
		let offset = 0;
		return new ReadableStream({
			pull(controller) {
				const size = sizes.shift();
				if (size === undefined) controller.close();
				else controller.enqueue(body.slice(offset, (offset += size)));
			}
		});
	};
	for (const source of [() => body, irregular]) {
		const state = fixture({
			fetch: async () =>
				response([record(1, JSON.stringify({ status: 204, headers: {} })), record(3)])
		});
		const request = new Request('https://api.example/v1/chat/completions', {
			method: 'POST',
			duplex: 'half',
			body: source()
		});
		const result = await state.send({ request });
		assert.equal(result.status, 204);
		assert.equal(result.body, null);
		const data = state.exchange.sealed.filter((entry) => entry.kind === 2);
		assert.ok(data.slice(0, -1).every((entry) => entry.bytes.length === 65_515));
		assert.ok(data.at(-1).bytes.length > 0 && data.at(-1).bytes.length <= 65_515);
		assert.deepEqual(new Uint8Array(Buffer.concat(data.map((entry) => entry.bytes))), body);
		assert.equal(state.releases, 1);
	}
});

test('bodyless statuses still require authenticated completion and reject body data', async () => {
	for (const tail of [[], [record(2, 'unexpected'), record(3)]]) {
		const state = fixture({
			fetch: async () =>
				response([record(1, JSON.stringify({ status: 204, headers: {} })), ...tail])
		});
		await assert.rejects(state.send(), { submission: 'execution_unknown' });
		assert.equal(state.releases, 1);
	}
});

test('bounded downloads enforce decoded bytes and abort physical readers', async () => {
	for (const headers of [{}, { 'content-length': '2' }, { 'content-length': '100' }]) {
		await assert.rejects(
			readBoundedBody(new Response(new Uint8Array(10), { headers }), 5),
			/byte limit/
		);
	}
	const abort = new AbortController();
	let cancelled = 0;
	const reading = readBoundedBody(
		new Response(
			new ReadableStream({
				cancel() {
					cancelled++;
				}
			})
		),
		10,
		abort.signal
	);
	abort.abort();
	await assert.rejects(reading, { name: 'AbortError' });
	assert.equal(cancelled, 1);
});

test('abort cleans up even when the caller never reads the response body', async () => {
	const abort = new AbortController();
	let cancelled = 0;
	const state = fixture({
		fetch: async () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(record(1, JSON.stringify(header)));
					},
					cancel() {
						cancelled++;
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	});
	const result = await state.send({ signal: abort.signal });
	abort.abort();
	await new Promise((resolve) => setImmediate(resolve));
	assert.equal(cancelled, 1);
	assert.equal(state.releases, 1);
	await assert.rejects(result.text(), { submission: 'execution_unknown' });
	assert.equal(state.exchange.freed, 1);
});

function deferred() {
	let resolve;
	const promise = new Promise((done) => {
		resolve = done;
	});
	return { promise, resolve };
}

test('asynchronous ciphers preserve upload order and wait for authenticated response records', async () => {
	await Promise.all(
		Array.from({ length: 32 }, async (_, index) => {
			const state = fixture({
				fetch: async () =>
					response(
						[
							record(1, JSON.stringify({ status: 200, headers: {} })),
							record(2, `response ${index}`),
							record(3)
						],
						{ split: 7 }
					)
			});
			for (const method of ['seal', 'push']) {
				const original = state.exchange[method].bind(state.exchange);
				let busy = false;
				state.exchange[method] = async (...args) => {
					assert.equal(busy, false, 'record operations must be serialized');
					busy = true;
					await new Promise((resolve) => setImmediate(resolve));
					const result = original(...args);
					busy = false;
					return result;
				};
			}
			const result = await state.send();
			assert.equal(await result.text(), `response ${index}`);
			assert.deepEqual(
				state.exchange.sealed.map(({ kind }) => kind),
				[1, 2, 3]
			);
			assert.equal(state.calls, 1);
			assert.equal(state.exchange.freed, 1);
		})
	);
});

test('abort during pending encryption frees the cipher before it completes and never submits', async () => {
	const state = fixture();
	const abort = new AbortController();
	const started = deferred();
	const pending = deferred();
	state.exchange.seal = async () => {
		started.resolve();
		await pending.promise;
		return new Uint8Array([1]);
	};
	const sending = state.send({ signal: abort.signal });
	await started.promise;
	abort.abort();
	assert.equal(state.exchange.freed, 1);
	pending.resolve();
	await assert.rejects(sending, { submission: 'not_sent' });
	assert.equal(state.calls, 0);
	assert.equal(state.releases, 1);
	assert.equal(state.exchange.freed, 1);
});

test('abort during pending authentication releases the cipher and rejects late plaintext', async () => {
	const state = fixture({
		fetch: async () => response([record(1, JSON.stringify(header)), record(3)])
	});
	const abort = new AbortController();
	const started = deferred();
	const pending = deferred();
	let lateRejected = false;
	state.exchange.push = async (_, emit) => {
		started.resolve();
		await pending.promise;
		try {
			emit(1, new TextEncoder().encode(JSON.stringify(header)));
		} catch (error) {
			lateRejected = true;
			throw error;
		}
	};
	const sending = state.send({ signal: abort.signal });
	await started.promise;
	abort.abort();
	assert.equal(state.exchange.freed, 1);
	pending.resolve();
	await assert.rejects(sending, { submission: 'execution_unknown' });
	assert.equal(lateRejected, true);
	assert.equal(state.calls, 1);
	assert.equal(state.exchange.freed, 1);
	assert.equal(state.releases, 1);
});

test('body cancellation closes pending crypto before the network cancellation finishes', async () => {
	const cancellation = deferred();
	const crypto = deferred();
	const started = deferred();
	const state = fixture({
		fetch: async () =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(new Uint8Array([1]));
						controller.enqueue(new Uint8Array([2]));
					},
					cancel() {
						return cancellation.promise;
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	});
	let lateRejected = false;
	state.exchange.push = async (input, emit) => {
		if (input[0] === 1) {
			emit(1, new TextEncoder().encode(JSON.stringify({ status: 200, headers: {} })));
			return;
		}
		started.resolve();
		await crypto.promise;
		try {
			emit(2, new TextEncoder().encode('late plaintext'));
		} catch (error) {
			lateRejected = true;
			throw error;
		}
	};
	const result = await state.send();
	const reader = result.body.getReader();
	const reading = reader.read();
	await started.promise;
	const cancelled = reader.cancel();
	assert.equal(state.exchange.freed, 1);
	assert.deepEqual(await reading, { value: undefined, done: true });
	crypto.resolve();
	await new Promise((resolve) => setImmediate(resolve));
	assert.equal(lateRejected, true);
	cancellation.resolve();
	await cancelled;
	assert.equal(state.releases, 1);
	assert.equal(state.exchange.freed, 1);
});
