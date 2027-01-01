import assert from 'node:assert/strict';
import { test } from 'node:test';
import OpenAI from 'openai';
import { createTransportClass } from '../../bindings/shared/transport.js';
import { SESSION_CONTENT_TYPE } from '../../bindings/shared/channel-http.js';
import { Exchange, record, response } from './channel-fixture.mjs';

// Exercise the real OpenAI client through the shared public Fetch adapter.
// Crypto is doubled; the same wire and receipt rules have real Rust/Wasm vectors.
// With `workloadIdentity`, the platform's token file holds `platform-token`.
async function fixture(inference, maxRetries = 0, workloadIdentity) {
	let calls = 0;
	const exchanges = [];
	const Transport = createTransportClass({
		boot_archive_path: () => '/ledger/boots/example.json',
		transport_configuration: () => ({
			environment: 'prod',
			api_origin: 'https://gateway.example',
			app_origin: 'https://app.example',
			evidence_origins: ['https://evidence.example/latest.json']
		}),
		platform: {
			readFile: async () => new TextEncoder().encode('platform-token\n'),
			variable: () => undefined
		},
		EvidenceVerifier: class {
			static for_stogas() {
				return new this();
			}
			refresh() {
				return { summary: () => ({}), same_as: () => false, require_current_keys() {}, free() {} };
			}
			free() {}
		},
		EncryptedSetup: class {
			static keyExchange(name) {
				return name ?? 'mlkem1024-x448-sntrup1277';
			}
			hello = new Uint8Array([99]);
			maxResponseBytes = 1024;
			read() {
				return { bootPath: '/ledger/boots/example.json', free() {} };
			}
			complete() {
				return {
					node_id: 'example-node',
					idle_seconds: 60,
					request() {
						const exchange = new Exchange();
						exchanges.push(exchange);
						return exchange;
					},
					close() {},
					free() {}
				};
			}
			free() {}
		}
	});
	let issued = 0;
	const transport = await Transport.create({
		workloadIdentity,
		fetch: async (url, options) => {
			assert.equal(new Headers(options.headers).has('authorization'), false);
			if (url === 'https://app.example/api/auth/token') {
				assert.equal(new URLSearchParams(options.body).get('subject_token'), 'platform-token');
				return Response.json({
					access_token: `stogas_workload_v1.token-${++issued}`,
					token_type: 'Bearer',
					expires_in: 3600
				});
			}
			if (url.includes('evidence.example')) return Response.json({});
			if (options.body instanceof Uint8Array)
				return new Response(new Uint8Array([1]), {
					headers: { 'content-type': SESSION_CONTENT_TYPE }
				});
			const { method } = JSON.parse(new TextDecoder().decode(exchanges.at(-1).sealed[0].bytes));
			if (method === 'DELETE')
				return response([record(1, '{"status":204,"headers":{}}'), record(3)]);
			calls++;
			return inference();
		}
	});
	return {
		transport,
		exchanges,
		client: new OpenAI({ ...transport.openAIOptions('private-example-key'), maxRetries }),
		calls: () => calls
	};
}

const request = { model: 'example/model', messages: [{ role: 'user', content: 'hello' }] };

test('OpenAI owns retries after an acknowledged inner rejection, with a fresh encrypted exchange', async () => {
	for (const status of [429, 503]) {
		let attempts = 0;
		const state = await fixture(() => {
			const rejected = ++attempts === 1;
			return response([
				record(4),
				record(4),
				record(
					1,
					JSON.stringify({
						status: rejected ? status : 200,
						headers: { 'content-type': 'application/json', 'retry-after': '0.001' }
					})
				),
				record(
					2,
					JSON.stringify(
						rejected
							? { error: { message: 'Try again', type: 'server_error' } }
							: { choices: [{ message: { content: 'Hello' } }] }
					)
				),
				record(3)
			]);
		}, 1);
		try {
			assert.equal(
				(await state.client.chat.completions.create(request)).choices[0].message.content,
				'Hello'
			);
			assert.equal(state.calls(), 2);
			assert.equal(state.exchanges.length, 2);
			assert.notEqual(state.exchanges[0], state.exchanges[1]);
			for (const exchange of state.exchanges) assert.equal(exchange.freed, 1);
		} finally {
			await state.transport.close();
		}
	}
});

test('acknowledgement precedes inner headers, runs outside decoding and fires once', async () => {
	let output;
	let acknowledge;
	const acknowledged = new Promise((resolve) => {
		acknowledge = resolve;
	});
	let calls = 0;
	const state = await fixture(
		() =>
			new Response(
				new ReadableStream({
					start(controller) {
						output = controller;
						controller.enqueue(record(4));
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	);
	let returned = false;
	const sending = state.transport
		.fetch(`${state.transport.baseURL}/chat/completions`, {
			method: 'POST',
			body: '{}',
			onProgress(phase) {
				if (phase !== 'acknowledged') return;
				calls++;
				assert.equal(state.exchanges[0].emitting, false);
				acknowledge();
				throw new Error('observer failure');
			}
		})
		.then((response) => {
			returned = true;
			return response;
		});
	await acknowledged;
	assert.equal(returned, false);
	output.enqueue(record(4));
	output.enqueue(
		record(
			1,
			'{"status":429,"headers":{"content-type":"application/json","retry-after":"7","x-should-retry":"false","x-request-id":"01a2624f-4401-720f-ad6e-f2c93855ba3f"}}'
		)
	);
	output.enqueue(record(2, '{"error":"later rejection"}'));
	output.enqueue(record(3));
	output.close();
	const response = await sending;
	assert.equal(response.status, 429);
	assert.equal(response.headers.get('retry-after'), '7');
	assert.equal(response.headers.get('x-should-retry'), 'false');
	assert.equal(response.headers.get('x-request-id'), '01a2624f-4401-720f-ad6e-f2c93855ba3f');
	assert.deepEqual(await response.json(), { error: 'later rejection' });
	assert.equal(calls, 1);
	assert.equal(state.exchanges[0].freed, 1);
	await state.transport.close();
});

test('outer IP rejection stays execution-unknown and OpenAI never resubmits it', async () => {
	for (const status of [429, 503]) {
		const state = await fixture(() =>
			Response.json(
				{ error: { code: 'ip_rate_limit_exceeded' } },
				{
					status,
					headers: { 'retry-after': '1' }
				}
			)
		);
		try {
			await assert.rejects(state.client.chat.completions.create(request), (error) => {
				assert.equal(error.cause?.submission, 'execution_unknown');
				return true;
			});
			assert.equal(state.calls(), 1);
		} finally {
			await state.transport.close();
		}
	}
});

test('OpenAI cancellation ends iteration, cancels the encrypted stream and never resends', async () => {
	let cancelled = 0;
	const content = { id: 'chat-1', choices: [{ index: 0, delta: { content: 'Hello' } }] };
	const state = await fixture(
		() =>
			new Response(
				new ReadableStream({
					start(controller) {
						controller.enqueue(
							record(
								1,
								JSON.stringify({ status: 200, headers: { 'content-type': 'text/event-stream' } })
							)
						);
						controller.enqueue(record(2, `data: ${JSON.stringify(content)}\n\n: waiting\n\n`));
					},
					cancel() {
						cancelled++;
					}
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			)
	);
	const cancellation = new AbortController();
	try {
		const stream = await state.client.chat.completions.create(
			{ ...request, stream: true },
			{ signal: cancellation.signal }
		);
		const iterator = stream[Symbol.asyncIterator]();
		assert.equal((await iterator.next()).value.choices[0].delta.content, 'Hello');
		cancellation.abort();
		// The SDK ends iteration after a caller abort; the aborted signal tells the caller why.
		assert.deepEqual(await iterator.next(), { value: undefined, done: true });
		assert.equal(cancelled, 1);
		assert.equal(state.exchanges[0].freed, 1);
		assert.equal(state.calls(), 1);
	} finally {
		await state.transport.close();
	}
});

test('OpenAI request objects use the transport and upstream errors do not retry inference', async () => {
	for (const status of [200, 429, 503]) {
		const body =
			status === 200
				? {
						id: 'chat-1',
						object: 'chat.completion',
						model: request.model,
						choices: [
							{ index: 0, message: { role: 'assistant', content: 'Hello' }, finish_reason: 'stop' }
						]
					}
				: { error: { message: 'Unavailable', type: 'server_error' } };
		const state = await fixture(() =>
			response([
				record(4),
				record(4),
				record(1, JSON.stringify({ status, headers: { 'content-type': 'application/json' } })),
				record(2, JSON.stringify(body)),
				record(3)
			])
		);
		try {
			const phases = [];
			const result = state.client.chat.completions.create(request, {
				fetchOptions: { onProgress: (phase) => phases.push(phase) }
			});
			if (status === 200) assert.equal((await result).choices[0].message.content, 'Hello');
			else await assert.rejects(result, (error) => error.status === status);
			assert.deepEqual(phases, ['securing', 'encrypting', 'sending', 'acknowledged']);
			assert.equal(state.calls(), 1);
			const headers = JSON.parse(new TextDecoder().decode(state.exchanges[0].sealed[0].bytes));
			assert.equal(headers.headers.authorization, 'Bearer private-example-key');
			assert.equal(headers.path, '/v1/chat/completions');
			assert.deepEqual(
				JSON.parse(new TextDecoder().decode(state.exchanges[0].sealed[1].bytes)),
				request
			);
		} finally {
			await state.transport.close();
		}
	}
});

test("a workload's access token replaces the key that the client sends", async () => {
	const state = await fixture(
		() =>
			response([
				record(4),
				record(4),
				record(1, '{"status":200,"headers":{"content-type":"application/json"}}'),
				record(2, '{"choices":[{"message":{"content":"Hello"}}]}'),
				record(3)
			]),
		0,
		{ apiKeyId: '0190c3f4-5b6a-7c8d-9e0f-a1b2c3d4e5f6', identityTokenFile: '/run/token' }
	);
	try {
		assert.equal(
			(await state.client.chat.completions.create(request)).choices[0].message.content,
			'Hello'
		);
		const sealed = JSON.parse(new TextDecoder().decode(state.exchanges[0].sealed[0].bytes));
		assert.equal(sealed.headers.authorization, 'Bearer stogas_workload_v1.token-1');
	} finally {
		await state.transport.close();
	}
});

test('a request whose access token the gateway refuses goes once more with a new one', async (t) => {
	const statuses = [200, 401, 200, 401, 401];
	const state = await fixture(
		() => {
			const status = statuses.shift();
			return response([
				record(4),
				record(4),
				record(1, JSON.stringify({ status, headers: { 'content-type': 'application/json' } })),
				record(
					2,
					status === 200
						? '{"choices":[{"message":{"content":"Hello"}}]}'
						: '{"error":{"message":"Invalid API key","code":"invalid_api_key"}}'
				),
				record(3)
			]);
		},
		0,
		{ apiKeyId: '0190c3f4-5b6a-7c8d-9e0f-a1b2c3d4e5f6', identityTokenFile: '/run/token' }
	);
	const now = Date.now();
	t.mock.timers.enable({ apis: ['Date'], now });
	const phases = [];
	const ask = () =>
		state.client.chat.completions.create(request, {
			fetchOptions: { onProgress: (phase) => phases.push(phase) }
		});
	const sent = () =>
		state.exchanges.map(({ sealed }) => [
			JSON.parse(new TextDecoder().decode(sealed[0].bytes)).headers.authorization,
			JSON.parse(new TextDecoder().decode(sealed[1].bytes))
		]);
	const token = (number) => [`Bearer stogas_workload_v1.token-${number}`, request];
	try {
		await ask();
		// An hour's token that the gateway refuses early, as after its identity was replaced.
		t.mock.timers.tick(10 * 60_000);
		phases.length = 0;
		assert.equal((await ask()).choices[0].message.content, 'Hello');
		assert.deepEqual(phases, ['securing', 'encrypting', 'sending', 'acknowledged']);
		assert.deepEqual(sent(), [token(1), token(1), token(2)]);
		// A second refusal is the answer.
		t.mock.timers.tick(10 * 60_000);
		await assert.rejects(ask(), { status: 401, code: 'invalid_api_key' });
		assert.deepEqual(sent().slice(3), [token(2), token(3)]);
	} finally {
		t.mock.timers.reset();
		await state.transport.close();
	}
});

// The gateway ignores a catalog read's query and reads the beta=true of a Messages request as no
// query, so both requests go without the query, which E2EE cannot carry.
test('a query that the gateway ignores is left out', async () => {
	const state = await fixture(() =>
		response([
			record(4),
			record(4),
			record(1, JSON.stringify({ status: 200, headers: { 'content-type': 'application/json' } })),
			record(2, '{}'),
			record(3)
		])
	);
	try {
		const body = JSON.stringify({ model: 'claude-opus-5-5', max_tokens: 1, messages: [] });
		const messages = await state.transport.fetch('https://gateway.example/v1/messages?beta=true', {
			method: 'POST',
			headers: { 'x-api-key': 'private-example-key', 'content-type': 'application/json' },
			body
		});
		assert.equal(messages.status, 200);
		await state.transport.fetch('https://gateway.example/v1/models?limit=1000');
		await state.transport.fetch('https://gateway.example/v1/key/limits');
		const sent = state.exchanges.map((exchange) =>
			JSON.parse(new TextDecoder().decode(exchange.sealed[0].bytes))
		);
		assert.deepEqual(
			sent.map(({ method, path }) => [method, path]),
			[
				['POST', '/v1/messages'],
				['GET', '/v1/models'],
				['GET', '/v1/key/limits']
			]
		);
		assert.equal(sent[0].headers['x-api-key'], 'private-example-key');
		assert.equal(new TextDecoder().decode(state.exchanges[0].sealed[1].bytes), body);
	} finally {
		await state.transport.close();
	}
});

// OpenAI's client encodes what a path cannot hold, and the gateway decodes it.
test("OpenAI's client reads one model by any name that a request can send", async () => {
	const id = 'provider:openai gpt-5.5';
	const state = await fixture(() =>
		response([
			record(4),
			record(4),
			record(1, JSON.stringify({ status: 200, headers: { 'content-type': 'application/json' } })),
			record(2, JSON.stringify({ id, object: 'model' })),
			record(3)
		])
	);
	try {
		assert.equal((await state.client.models.retrieve(id)).id, id);
		const sent = JSON.parse(new TextDecoder().decode(state.exchanges[0].sealed[0].bytes));
		assert.deepEqual([sent.method, sent.path], ['GET', '/v1/models/provider:openai%20gpt-5.5']);
	} finally {
		await state.transport.close();
	}
});

test('OpenAI DONE stays pending until record completion; a missing final record is an error', async () => {
	for (const valid of [true, false]) {
		let release;
		const gate = new Promise((resolve) => {
			release = resolve;
		});
		const content = {
			id: 'chat-1',
			object: 'chat.completion.chunk',
			model: request.model,
			choices: [{ index: 0, delta: { content: 'Hello' }, finish_reason: null }]
		};
		const state = await fixture(
			() =>
				new Response(
					new ReadableStream({
						async start(controller) {
							controller.enqueue(record(4));
							controller.enqueue(
								record(
									1,
									JSON.stringify({ status: 200, headers: { 'content-type': 'text/event-stream' } })
								)
							);
							controller.enqueue(
								record(
									2,
									`: STOGAS PROCESSING\n\ndata: ${JSON.stringify(content)}\n\ndata: [DONE]\n\n`
								)
							);
							await gate;
							if (valid) controller.enqueue(record(3));
							controller.close();
						}
					}),
					{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
				)
		);
		try {
			const phases = [];
			const stream = await state.client.chat.completions.create(
				{ ...request, stream: true },
				{
					fetchOptions: { onProgress: (phase) => phases.push(phase) }
				}
			);
			assert.deepEqual(phases, ['securing', 'encrypting', 'sending', 'acknowledged']);
			const iterator = stream[Symbol.asyncIterator]();
			assert.equal((await iterator.next()).value.choices[0].delta.content, 'Hello');
			let finished = false;
			const terminal = iterator.next().finally(() => {
				finished = true;
			});
			await new Promise((resolve) => setImmediate(resolve));
			assert.equal(finished, false);
			release();
			if (valid) assert.equal((await terminal).done, true);
			else await assert.rejects(terminal, { submission: 'execution_unknown' });
			assert.equal(state.calls(), 1);
		} finally {
			release();
			await state.transport.close();
		}
	}
});

test('OpenAI results keep the stogas object, and a failed receipt check throws', async () => {
	const stogas = { request_id: 'request-1', receipt: { schema: 'stogas.receipt.v1' } };
	const completion = {
		id: 'chat-1',
		object: 'chat.completion',
		model: request.model,
		choices: [
			{ index: 0, message: { role: 'assistant', content: 'Hello' }, finish_reason: 'stop' }
		],
		stogas
	};
	const chunks = [
		{
			id: 'chat-1',
			object: 'chat.completion.chunk',
			model: request.model,
			choices: [{ index: 0, delta: { content: 'Hello' }, finish_reason: 'stop' }]
		},
		{ id: 'chat-1', object: 'chat.completion.chunk', model: request.model, choices: [], stogas }
	];
	const answer = (stream) =>
		response([
			record(4),
			record(
				1,
				JSON.stringify({
					status: 200,
					headers: { 'content-type': stream ? 'text/event-stream' : 'application/json' }
				})
			),
			record(
				2,
				stream
					? `${chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join('')}data: [DONE]\n\n`
					: JSON.stringify(completion)
			),
			record(3)
		]);
	const headers = { 'Stogas-Metadata': 'v1' };
	for (const valid of [true, false]) {
		const state = await fixture(() => {
			state.exchanges.at(-1).receiptValid = valid;
			return answer(state.calls() === 2);
		});
		try {
			const buffered = state.client.chat.completions.create(request, { headers });
			if (valid) assert.deepEqual((await buffered).stogas, stogas);
			else
				await assert.rejects(buffered, (error) => {
					assert.equal(error.cause?.submission, 'execution_unknown');
					return true;
				});

			const stream = await state.client.chat.completions.create(
				{ ...request, stream: true },
				{ headers }
			);
			const received = [];
			const read = (async () => {
				for await (const chunk of stream) received.push(chunk);
			})();
			if (valid) {
				await read;
				assert.deepEqual(received.at(-1).stogas, stogas);
			} else await assert.rejects(read, { submission: 'execution_unknown' });
			assert.equal(state.calls(), 2);
		} finally {
			await state.transport.close();
		}
	}
});
