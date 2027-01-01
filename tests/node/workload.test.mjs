import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createTransportClass } from '../../bindings/shared/transport.js';
import {
	FIRST_PAUSE_MS,
	identityTokenText,
	MAX_TOKEN_BYTES,
	REPLACE_AFTER_MS,
	withAccessToken,
	Workload,
	workloadIdentity
} from '../../bindings/shared/workload.js';

const KEY_ID = '0190c3f4-5b6a-7c8d-9e0f-a1b2c3d4e5f6';
const ENDPOINT = 'https://app.example/api/auth/token';
const granted = (token, expiresIn) => ({
	status: 200,
	body: { access_token: token, token_type: 'Bearer', expires_in: expiresIn }
});

// A dashboard that answers each exchange with the current answer, and a platform with a token file
// whose text changes between exchanges, as a kubelet's does.
function workload(answer = granted('first', 3600), files = ['platform-token\n']) {
	const exchanges = [];
	let reads = 0;
	// `before` runs before each answer.
	const state = { answer, before: async () => {} };
	const fetch = async (url, init) => {
		assert.equal(String(url), ENDPOINT);
		// A redirect could take the platform's token elsewhere.
		assert.equal(init.redirect, 'manual');
		assert.equal(init.credentials, 'omit');
		exchanges.push(Object.fromEntries(new URLSearchParams(String(init.body))));
		await state.before(init.signal);
		return Response.json(state.answer.body, { status: state.answer.status });
	};
	const platform = {
		readFile: async (path, limit) => {
			assert.equal(path, '/run/token');
			assert.equal(limit, MAX_TOKEN_BYTES + 1);
			return new TextEncoder().encode(files[Math.min(reads++, files.length - 1)]);
		},
		variable: () => undefined
	};
	const identity = workloadIdentity({ apiKeyId: KEY_ID, identityTokenFile: '/run/token' });
	return {
		workload: new Workload(identity, { origin: 'https://app.example', fetch, platform }),
		exchanges,
		state
	};
}

test('an identity names a key by its ID, and a token file holds one token', () => {
	assert.deepEqual(workloadIdentity({ apiKeyId: KEY_ID }), {
		apiKeyId: KEY_ID,
		identityTokenFile: undefined,
		identityToken: undefined,
		audience: 'stogas'
	});
	for (const [value, message] of [
		[{ apiKeyId: 'sk-stogas-secret' }, /apiKeyId must be the API key's ID, a UUID/],
		[
			{ apiKeyId: KEY_ID, apiKey: 'secret' },
			/takes apiKeyId, identityTokenFile, identityToken and audience/
		],
		[{ apiKeyId: KEY_ID, identityTokenFile: '' }, /identityTokenFile must name a file/],
		[{ apiKeyId: KEY_ID, audience: '' }, /audience cannot be empty/],
		[{ apiKeyId: KEY_ID, identityToken: 'token' }, /identityToken must be a function/],
		[
			{ apiKeyId: KEY_ID, identityToken: () => 'token', identityTokenFile: '/run/token' },
			/identityTokenFile or identityToken, not both/
		],
		['key', /takes apiKeyId/]
	])
		assert.throws(() => workloadIdentity(value), message);

	const bytes = (text) => new TextEncoder().encode(text);
	assert.equal(
		identityTokenText(bytes('header.payload.signature\r\n'), 'token'),
		'header.payload.signature'
	);
	assert.throws(() => identityTokenText(bytes(' \n'), 'token'), /token holds no token/);
	assert.throws(
		() => identityTokenText(bytes('a'.repeat(MAX_TOKEN_BYTES + 1)), 'token'),
		/longer than 16 KiB/
	);
	assert.throws(
		() => identityTokenText(new Uint8Array([0xff, 0xfe]), 'token'),
		/token: it is not UTF-8 text/
	);
});

test('an access token replaces every API key that a client sends', () => {
	const headers = withAccessToken(
		new Headers({
			authorization: 'Bearer sk-client',
			'x-api-key': 'sk-client',
			'api-key': 'sk-client',
			'x-goog-api-key': 'sk-client',
			'content-type': 'application/json'
		}),
		'stogas_workload_v1.token'
	);
	assert.deepEqual(Object.fromEntries(headers), {
		authorization: 'Bearer stogas_workload_v1.token',
		'content-type': 'application/json'
	});
});

test('an exchange sends the platform token for the key and names each refusal', async () => {
	const {
		workload: exchanging,
		exchanges,
		state
	} = workload(granted('first', 3600), ['platform-token\n', 'replaced-token\n']);
	assert.deepEqual(await exchanging.exchange(), { token: 'first', expiresIn: 3600 });
	assert.deepEqual(exchanges, [
		{
			grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
			subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
			subject_token: 'platform-token',
			key_id: KEY_ID
		}
	]);
	// The file is read again for every exchange.
	await exchanging.exchange();
	assert.equal(exchanges[1].subject_token, 'replaced-token');

	for (const [answer, message] of [
		[
			{
				status: 400,
				body: { error: 'invalid_request', error_description: 'No identity\nmatches' }
			},
			'the token exchange was refused: No identity�matches'
		],
		[
			{ status: 400, body: { error: 'invalid_request' } },
			'the token exchange was refused: invalid_request'
		],
		[
			{ status: 429, body: { message: 'Too many requests' } },
			'the token endpoint answered 429: Too many requests'
		],
		[{ status: 503, body: null }, 'the token endpoint answered 503'],
		[
			{ status: 200, body: { access_token: 't', token_type: 'mac', expires_in: 60 } },
			'the token endpoint sent a mac token, not a bearer token'
		],
		[
			{ status: 200, body: { access_token: 't', token_type: 'bearer' } },
			'the token endpoint sent an access token without its lifetime'
		],
		[{ status: 302, body: null }, 'the token endpoint answered 302'],
		[{ status: 200, body: { token: 't' } }, 'the token endpoint sent an unexpected response'],
		// Neither could go in a header, and an empty one would leave the client's own key in it.
		[granted('', 60), 'the token endpoint sent an unexpected response'],
		[granted('line\nbreak', 60), 'the token endpoint sent an unexpected response']
	]) {
		state.answer = answer;
		await assert.rejects(exchanging.exchange(), (error) => {
			assert.equal(error.name, 'StogasTransportError');
			assert.equal(error.submission, 'not_sent');
			assert.equal(error.message, message);
			return true;
		});
	}
});

test("in GitHub Actions without a file, the job's token is requested for the audience", async () => {
	const requests = [];
	const fetch = async (url, init) => {
		requests.push({ url: String(url), headers: init.headers });
		if (String(url).startsWith('https://actions.example/'))
			return Response.json({ value: 'github-token', count: 1 });
		return Response.json(granted('first', 3600).body);
	};
	const variables = {
		ACTIONS_ID_TOKEN_REQUEST_URL: 'https://actions.example/token?api-version=2.0',
		ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token'
	};
	const platform = { readFile: assert.fail, variable: (name) => variables[name] };
	const github = new Workload(workloadIdentity({ apiKeyId: KEY_ID, audience: 'custom' }), {
		origin: 'https://app.example',
		fetch,
		platform
	});
	assert.equal((await github.exchange()).token, 'first');
	assert.equal(requests[0].url, 'https://actions.example/token?api-version=2.0&audience=custom');
	assert.equal(requests[0].headers.authorization, 'Bearer request-token');

	const outside = new Workload(workloadIdentity({ apiKeyId: KEY_ID }), {
		origin: 'https://app.example',
		fetch,
		platform: { readFile: assert.fail, variable: () => undefined }
	});
	await assert.rejects(outside.exchange(), {
		message:
			"the workload identity needs the platform's token: name its file, set STOGAS_IDENTITY_TOKEN, or in GitHub Actions give the job the `id-token: write` permission"
	});
});

test("a variable can hold the platform's token, after a named file and before GitHub's", async () => {
	const subjects = [];
	const fetch = async (_url, init) => {
		subjects.push(new URLSearchParams(String(init.body)).get('subject_token'));
		return Response.json(granted('first', 3600).body);
	};
	const variables = {
		STOGAS_IDENTITY_TOKEN: 'variable-token\n',
		ACTIONS_ID_TOKEN_REQUEST_URL: 'https://actions.example/token',
		ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token'
	};
	const platform = {
		readFile: async () => new TextEncoder().encode('file-token'),
		variable: (name) => variables[name]
	};
	for (const identity of [{}, { identityTokenFile: '/run/token' }])
		await new Workload(workloadIdentity({ apiKeyId: KEY_ID, ...identity }), {
			origin: 'https://app.example',
			fetch,
			platform
		}).exchange();
	assert.deepEqual(subjects, ['variable-token', 'file-token']);
	variables.STOGAS_IDENTITY_TOKEN = ' ';
	await assert.rejects(
		new Workload(workloadIdentity({ apiKeyId: KEY_ID }), {
			origin: 'https://app.example',
			fetch,
			platform
		}).exchange(),
		{ message: 'STOGAS_IDENTITY_TOKEN holds no token' }
	);
});

test('a function can give the platform token in any runtime', async () => {
	const subjects = [];
	const fetch = async (_url, init) => {
		subjects.push(new URLSearchParams(String(init.body)).get('subject_token'));
		return Response.json(granted('first', 3600).body);
	};
	let next = 'function-token\n';
	const given = new Workload(
		workloadIdentity({ apiKeyId: KEY_ID, identityToken: async () => next }),
		{ origin: 'https://app.example', fetch, platform: null }
	);
	assert.equal((await given.exchange()).token, 'first');
	assert.deepEqual(subjects, ['function-token']);
	for (const [value, message] of [
		[
			() => Promise.reject(new Error('metadata unavailable')),
			'identityToken failed: metadata unavailable'
		],
		[() => 42, "identityToken must return the platform's token as a string"],
		[() => ' ', 'the token that identityToken returned holds no token']
	]) {
		const failing = new Workload(workloadIdentity({ apiKeyId: KEY_ID, identityToken: value }), {
			origin: 'https://app.example',
			fetch,
			platform: null
		});
		await assert.rejects(failing.exchange(), { submission: 'not_sent', message });
	}
	// A function or a dashboard that never answers would hold up every request that waits for the
	// exchange. No request keeps this process alive meanwhile, and a deadline does not.
	const alive = setInterval(() => {}, 1_000);
	const silent = (_url, { signal }) =>
		new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
	for (const [identityToken, fetch, message] of [
		[() => new Promise(() => {}), silent, 'identityToken returned no token in time'],
		[() => 'platform-token', silent, 'the token exchange got no answer in time']
	]) {
		const waiting = new Workload(workloadIdentity({ apiKeyId: KEY_ID, identityToken }), {
			origin: 'https://app.example',
			fetch,
			platform: null,
			patience: 0.001
		});
		await assert.rejects(waiting.token(), { submission: 'not_sent', message });
	}
	clearInterval(alive);
});

test('a request that is aborted stops waiting, and the exchange answers the others', async () => {
	const { workload: renewing, exchanges, state } = workload();
	let answer;
	const answered = new Promise((resolve) => {
		answer = resolve;
	});
	state.before = () => answered;
	const aborted = new AbortController();
	const waiting = [renewing.token(aborted.signal), renewing.token(new AbortController().signal)];
	aborted.abort();
	await assert.rejects(waiting[0], { name: 'AbortError' });
	answer();
	assert.equal(await waiting[1], 'first');
	assert.equal(exchanges.length, 1);
});

test('closing ends the exchange that runs', async () => {
	const { workload: renewing, state } = workload();
	const started = new Promise((resolve) => {
		state.before = (signal) =>
			new Promise((_, reject) => {
				signal.addEventListener('abort', () => reject(signal.reason));
				resolve();
			});
	});
	const waiting = assert.rejects(renewing.token(), {
		submission: 'not_sent',
		message: 'the token exchange failed: Transport closed'
	});
	await started;
	renewing.close();
	await waiting;
});

test('requests without a token share one exchange', async () => {
	const { workload: renewing, exchanges } = workload();
	const tokens = await Promise.all(Array.from({ length: 20 }, () => renewing.token()));
	assert.ok(tokens.every((token) => token === 'first'));
	assert.equal(exchanges.length, 1);
	// The token then serves without the dashboard.
	assert.equal(await renewing.token(), 'first');
	assert.equal(exchanges.length, 1);
});

/**
 * A test whose clock starts at 0. Deno, unlike Node and Bun, keeps mocked timers after a test ends,
 * so each test resets them.
 */
const timed = (name, body) =>
	test(name, async (t) => {
		t.mock.timers.enable({ apis: ['Date'], now: 0 });
		try {
			await body(t);
		} finally {
			t.mock.timers.reset();
		}
	});

timed('a renewal runs beside the requests that the held token serves', async (t) => {
	const { workload: renewing, exchanges, state } = workload();
	assert.equal(await renewing.token(), 'first');
	state.answer = granted('second', 3600);
	// In the first three quarters of its life, no renewal starts.
	t.mock.timers.tick(2_699_999);
	assert.equal(await renewing.token(), 'first');
	assert.equal(exchanges.length, 1);
	// In its last fifth, every request gets the held token at once, and one renewal starts.
	t.mock.timers.tick(180_001);
	const tokens = await Promise.all(Array.from({ length: 20 }, () => renewing.token()));
	assert.ok(tokens.every((token) => token === 'first'));
	await settled();
	assert.equal(exchanges.length, 2);
	assert.equal(await renewing.token(), 'second');
	assert.equal(exchanges.length, 2);
});

timed('a failed renewal keeps the token until it is stale and then pauses', async (t) => {
	const { workload: renewing, exchanges, state } = workload();
	assert.equal(await renewing.token(), 'first');
	state.answer = {
		status: 400,
		body: { error: 'invalid_grant', error_description: 'No identity matches' }
	};
	t.mock.timers.tick(3600_000 - 31_000);
	assert.equal(await renewing.token(), 'first');
	await settled();
	assert.equal(exchanges.length, 2);
	// The failure puts off the next exchange, and the token still serves.
	assert.equal(await renewing.token(), 'first');
	await settled();
	assert.equal(exchanges.length, 2);

	// Within 30 seconds of expiry the token is too old to send, and requests get the failure at once
	// until the pause ends.
	t.mock.timers.tick(1_500);
	for (let attempt = 0; attempt < 5; attempt++)
		await assert.rejects(renewing.token(), {
			message: 'the token exchange was refused: No identity matches'
		});
	assert.equal(exchanges.length, 2);

	// After the pause, the next exchange runs, and each failure in a row doubles the pause.
	t.mock.timers.tick(FIRST_PAUSE_MS * 1.25);
	await assert.rejects(renewing.token());
	assert.equal(exchanges.length, 3);
	t.mock.timers.tick(FIRST_PAUSE_MS * 1.25);
	await assert.rejects(renewing.token());
	assert.equal(exchanges.length, 3);

	// A success ends the pause.
	state.answer = granted('second', 3600);
	t.mock.timers.tick(FIRST_PAUSE_MS * 1.5);
	assert.equal(await renewing.token(), 'second');
	assert.equal(exchanges.length, 4);
});

// How long a token lasts, when its renewal may start, up to a quarter of the last fifth early, and
// when it is too old to send, in seconds.
for (const [lifetime, earliest, latest, end] of [
	[100, 75, 80, 90],
	[300, 225, 240, 270],
	[3_600, 2_700, 2_880, 3_570],
	[86_400, 64_800, 69_120, 86_370]
])
	timed(
		`a token of ${lifetime} seconds renews in its last fifth and serves almost until its end`,
		async (t) => {
			const { workload: renewing, exchanges, state } = workload(granted('held', lifetime));
			assert.equal(await renewing.token(), 'held');
			state.answer = { status: 503, body: null };
			t.mock.timers.tick(earliest * 1000 - 1);
			assert.equal(await renewing.token(), 'held');
			await settled();
			assert.equal(exchanges.length, 1);
			t.mock.timers.tick((latest - earliest) * 1000 + 1);
			assert.equal(await renewing.token(), 'held');
			await settled();
			assert.equal(exchanges.length, 2);
			t.mock.timers.tick((end - latest) * 1000 - 1);
			assert.equal(await renewing.token(), 'held');
			await settled();
			t.mock.timers.tick(1);
			await assert.rejects(renewing.token(), /the token endpoint answered 503/);
		}
	);

timed('a token counts its lifetime from before its exchange', async (t) => {
	const { workload: renewing, exchanges, state } = workload(granted('slow', 100));
	// The dashboard issues the token and its answer takes 14 seconds.
	state.before = async () => t.mock.timers.tick(14_000);
	assert.equal(await renewing.token(), 'slow');
	t.mock.timers.tick(75_999);
	assert.equal(await renewing.token(), 'slow');
	await settled();
	assert.equal(exchanges.length, 2);
	state.before = async () => {};
	t.mock.timers.tick(14_000);
	assert.equal(await renewing.token(), 'slow');
	assert.equal(exchanges.length, 2);
});

timed('a token that a gateway refuses is replaced once for every request', async (t) => {
	const { workload: renewing, exchanges, state } = workload();
	assert.equal(await renewing.token(), 'first');
	// A gateway that refuses a new token would refuse another one too.
	assert.equal(await renewing.replacement('first'), null);
	t.mock.timers.tick(REPLACE_AFTER_MS);
	state.answer = granted('second', 3600);
	const replaced = await Promise.all(
		Array.from({ length: 20 }, () => renewing.replacement('first'))
	);
	assert.ok(replaced.every((token) => token === 'second'));
	assert.equal(exchanges.length, 2);
	// A later refusal of the first token gets the second one without another exchange.
	assert.equal(await renewing.replacement('first'), 'second');
	assert.equal(await renewing.token(), 'second');
	assert.equal(exchanges.length, 2);
});

timed('a refused token stays in use only while the dashboard gives no answer', async (t) => {
	const { workload: renewing, exchanges, state } = workload();
	assert.equal(await renewing.token(), 'first');
	t.mock.timers.tick(REPLACE_AFTER_MS);
	state.answer = { status: 503, body: null };
	assert.equal(await renewing.replacement('first'), null);
	assert.equal(await renewing.token(), 'first');
	// The pause after a failure holds here too.
	assert.equal(await renewing.replacement('first'), null);
	assert.equal(await renewing.token(), 'first');
	assert.equal(exchanges.length, 2);

	// Once the dashboard says that the key trusts the workload no longer, requests say so.
	t.mock.timers.tick(FIRST_PAUSE_MS * 1.25);
	state.answer = {
		status: 400,
		body: { error: 'invalid_request', error_description: 'No identity matches' }
	};
	assert.equal(await renewing.replacement('first'), null);
	await assert.rejects(renewing.token(), {
		message: 'the token exchange was refused: No identity matches'
	});
	assert.equal(exchanges.length, 3);
});

test('a transport sends the access token, and browsers and Workers take it from a function', async () => {
	const binding = (platform) =>
		createTransportClass({
			transport_configuration: (environment) => ({
				environment,
				api_origin: 'https://api.example',
				app_origin: 'https://app.example',
				evidence_origins: ['https://r2.example/evidence']
			}),
			EvidenceVerifier: class {
				static for_stogas() {
					return new this();
				}
				free() {}
			},
			EncryptedSetup: class {
				static keyExchange(name) {
					return name ?? 'mlkem1024-x448-sntrup1277';
				}
			},
			platform
		});
	const workloadIdentity = { apiKeyId: KEY_ID, identityTokenFile: '/run/token' };
	// Browsers and Workers have no token file or GitHub Actions variables, so only a function gives
	// them a token.
	assert.throws(
		() => new (binding())({ workloadIdentity }),
		/workloadIdentity needs identityToken in browsers and Workers/
	);
	assert.throws(
		() => new (binding())({ workloadIdentity: { apiKeyId: KEY_ID } }),
		/needs identityToken/
	);
	await new (binding())({
		workloadIdentity: { apiKeyId: KEY_ID, identityToken: () => 'platform-token' }
	}).close();

	const sent = [];
	const Transport = binding({
		readFile: async () => new TextEncoder().encode('platform-token'),
		variable: () => undefined
	});
	const transport = new Transport({
		workloadIdentity,
		fetch: async (url) => {
			sent.push(String(url));
			return Response.json(
				{ error: 'invalid_request', error_description: 'No identity matches' },
				{ status: 400 }
			);
		}
	});
	assert.equal(transport.openAIOptions().apiKey, 'unused');
	const keyed = new Transport();
	assert.throws(() => keyed.openAIOptions(), /apiKey is required/);
	await keyed.close();
	// Without a token, the request goes nowhere else.
	await assert.rejects(
		transport.fetch('https://api.example/v1/chat/completions', { method: 'POST', body: '{}' }),
		{ name: 'StogasTransportError', submission: 'not_sent', message: /No identity matches/ }
	);
	assert.deepEqual(sent, [ENDPOINT]);
	await transport.close();
});

// Lets a renewal that a request started finish.
async function settled() {
	for (let turn = 0; turn < 10; turn++) await new Promise((resolve) => setImmediate(resolve));
}

test('transports of one identity object share its token and its last failure', async () => {
	const { exchanges, state, workload: alone } = workload();
	let subjects = 0;
	const fetch = async (url, init) => {
		exchanges.push(`${url} ${new URLSearchParams(String(init.body)).get('key_id')}`);
		await state.before(init.signal);
		return Response.json(state.answer.body, { status: state.answer.status });
	};
	const source = { apiKeyId: KEY_ID, identityToken: () => `platform-token-${++subjects}` };
	const open = (from = source, origin = 'https://app.example') =>
		new Workload(workloadIdentity(from), { origin, fetch, source: from });
	assert.equal(await open().token(), 'first');
	assert.equal(await open().token(), 'first');
	assert.equal(exchanges.length, 1);

	// Another object, another dashboard and an object that changed each describe another workload.
	state.answer = granted('second', 3600);
	assert.equal(await open({ ...source }).token(), 'second');
	assert.equal(await open(source, 'https://other.example').token(), 'second');
	assert.equal(await open().token(), 'first');
	const other = KEY_ID.replace('0190c3f4', '0190c3f5');
	source.apiKeyId = other;
	assert.equal(await open().token(), 'second');
	assert.deepEqual(exchanges.slice(1), [
		`${ENDPOINT} ${KEY_ID}`,
		`https://other.example/api/auth/token ${KEY_ID}`,
		`${ENDPOINT} ${other}`
	]);

	// The pause after a failure holds for the next transport too, but closing a transport is none.
	source.apiKeyId = KEY_ID;
	exchanges.length = 0;
	const closing = open();
	let ended;
	await new Promise((sent) => {
		state.before = (signal) => {
			sent();
			return new Promise((_, reject) =>
				signal.addEventListener('abort', () => reject(signal.reason))
			);
		};
		ended = closing.token();
	});
	closing.close();
	await assert.rejects(ended, /Transport closed/);
	state.before = async () => {};
	state.answer = { status: 503, body: {} };
	await assert.rejects(open().token(), /answered 503/);
	await assert.rejects(open().token(), /answered 503/);
	assert.equal(exchanges.length, 2);
	alone.close();
});
