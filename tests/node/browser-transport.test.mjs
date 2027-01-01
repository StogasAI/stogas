import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
	createTransportClass,
	onionHost,
	withEncryptionKeys
} from '../../bindings/shared/transport.js';

// Lifecycle doubles; cryptographic checks use the real Wasm core in browser tests.
function binding(refresh, setups = []) {
	let freed = 0;
	const Transport = createTransportClass({
		transport_configuration(environment) {
			assert.equal(environment, 'prod');
			return {
				environment,
				api_origin: 'https://api.example',
				evidence_origins: ['https://r2.example/evidence', 'https://aws.example/evidence']
			};
		},
		EvidenceVerifier: class {
			static for_stogas() {
				return new this();
			}
			refresh(bytes) {
				if (refresh) return refresh(bytes);
				assert.equal(new TextDecoder().decode(bytes), '{}');
				return {
					summary: () => ({ document: { revision: 1 } }),
					same_as: () => false,
					require_current_keys() {},
					free() {}
				};
			}
			free() {
				freed++;
			}
		},
		EncryptedSetup: class {
			hello = new Uint8Array(1);
			maxResponseBytes = 1;
			constructor(_environment, keyExchange) {
				setups.push(keyExchange);
			}
			free() {}
			static keyExchange(name) {
				if (name === undefined) return 'mlkem1024-x448-sntrup1277';
				if (['mlkem1024', 'mlkem1024-p384', 'mlkem1024-x448-sntrup1277'].includes(name))
					return name;
				throw new Error('keyExchange must be one of three names');
			}
		}
	});
	return {
		Transport,
		get freed() {
			return freed;
		}
	};
}

test('options are explicit and confidential fetch never falls through to ordinary requests', async () => {
	const { Transport } = binding();
	for (const options of [
		{ connections: 0 },
		{ connections: 1.5 },
		{ connections: Infinity },
		{ bundleRefreshIntervalSeconds: 300 },
		{ security: 'both' },
		{ proxied: 'yes' },
		{ proxied: 1 }
	])
		assert.throws(() => new Transport(options), /Unsupported|positive safe integer|boolean/);
	for (const proxied of [true, false, undefined]) new Transport({ proxied }).close();
	for (const baseURL of [
		'http://api.example/v1',
		'https://user@api.example/v1',
		'https://api.example/v1?',
		'https://api.example/v1#',
		'https://api.example/other'
	])
		assert.throws(() => new Transport({ baseURL }), /HTTPS/);
	let calls = 0;
	const transport = new Transport({
		fetch: async () => {
			calls++;
			throw new Error('must not send');
		}
	});
	for (const url of [
		'https://unrelated.example/v1/chat/completions',
		'https://api.example/v1/models',
		'https://api.example/v1/models/gpt-5.5',
		'https://api.example/v1/files',
		'https://api.example/v1/chat/completions?key=secret',
		'https://api.example/v1/chat/completions?beta=true',
		'https://api.example/v1/messages?beta=false'
	])
		await assert.rejects(
			transport.fetch(url, {
				method: 'POST',
				headers: { authorization: 'Bearer secret' },
				body: '{}'
			}),
			(error) => error.submission === 'not_sent'
		);
	// Only the catalog reads take GET, and a part is named by 128 lowercase hex digits.
	for (const path of [
		'/v1/chat/completions',
		'/v1/files',
		'/v1/models/',
		'/v1/catalog/parts/',
		`/v1/catalog/parts/${'0A'.repeat(64)}`,
		`/v1/catalog/parts/${'0a'.repeat(32)}`,
		'/v1/messages'
	])
		await assert.rejects(
			transport.fetch(`https://api.example${path}`),
			(error) => error.submission === 'not_sent'
		);
	assert.equal(calls, 0);
	// A path that the transport carries asks for evidence before anything else.
	for (const [method, path] of [
		['POST', '/v1/chat/completions'],
		['POST', '/v1/responses'],
		['POST', '/v1/messages'],
		['POST', '/v1/policies/validate'],
		['POST', '/v1/policies/simulate'],
		['POST', '/v1/key/options'],
		['GET', '/v1/catalog'],
		['GET', '/v1/models'],
		['GET', '/v1/models/provider%3Aopenai%20gpt-5.5'],
		['GET', `/v1/catalog/parts/${'0a'.repeat(64)}`]
	]) {
		let asked = 0;
		const carrying = new Transport({
			fetch: async () => {
				asked++;
				throw new Error('offline');
			}
		});
		await assert.rejects(
			carrying.fetch(`https://api.example${path}`, {
				method,
				body: method === 'POST' ? '{}' : undefined
			})
		);
		assert.ok(asked > 0, path);
		await carrying.close();
	}
	const options = transport.openAIOptions('secret');
	assert.equal(options.baseURL, 'https://api.example/v1');
	assert.equal('maxRetries' in options, false);
	assert.equal(options.fetch, transport.fetch);
	await transport.close();
	await assert.rejects(
		transport.fetch('https://api.example/v1/chat/completions', { method: 'POST' }),
		(error) => error.submission === 'not_sent'
	);
});

// Through a proxy, such as Tor, every time limit is four times as long: here the hedge before the
// replica starts.
test('only a page at an onion address is proxied by default', () => {
	for (const [hostname, onion] of [
		['stogasappqs2wxofrdhiqbhvgtw47rd7xmcrc3zdmwwxvnlbzstfzhad.onion', true],
		['app.example.onion.', true],
		['app.stogas.ai', false],
		// A clearnet host whose name only holds the word.
		['onion.example.com', false],
		['example.onion.to', false],
		['', false],
		// A script without a location, such as a Worker's.
		[undefined, false]
	])
		assert.equal(onionHost(hostname), onion, String(hostname));
});

test('a proxied transport waits four times as long', { timeout: 15_000 }, async () => {
	for (const [proxied, hedge] of [
		[false, 1_000],
		[true, 4_000]
	]) {
		const fixture = binding();
		const started = performance.now();
		let replica;
		const transport = new fixture.Transport({
			proxied,
			fetch: (url, { signal }) => {
				if (url.includes('r2'))
					return new Promise((_, reject) =>
						signal.addEventListener('abort', () => reject(signal.reason), { once: true })
					);
				replica = performance.now() - started;
				return Promise.resolve(new Response('{}'));
			}
		});
		await transport.refreshEvidence();
		assert.ok(replica >= hedge - 2 && replica < hedge + 250, `replica at ${replica} ms`);
		await transport.close();
	}
});

test('explicit refresh shares acquisition, exposes frozen evidence, and isolates failed observers', async () => {
	const fixture = binding();
	const attempts = [];
	const transport = new fixture.Transport({
		fetch: async (url, options) => {
			attempts.push(url);
			assert.equal(options.credentials, 'omit');
			assert.equal(options.redirect, 'manual');
			assert.equal(new Headers(options.headers).has('authorization'), false);
			return url.includes('r2') ? new Response(null, { status: 503 }) : new Response('{}');
		}
	});
	let observed = 0;
	transport.subscribe(() => {
		observed++;
		if (observed > 1) throw new Error('observer');
	});
	const [first, second] = await Promise.all([
		transport.refreshEvidence(),
		transport.refreshEvidence()
	]);
	assert.deepEqual(first, second);
	assert.deepEqual(attempts, ['https://r2.example/evidence', 'https://aws.example/evidence']);
	assert.equal(observed, 2);
	const snapshot = transport.evidenceSnapshot;
	assert.equal(snapshot.status, 'ready');
	assert.equal(transport.evidenceSnapshot, snapshot);
	assert.throws(() => {
		snapshot.evidence.document.revision = 999;
	}, TypeError);
	assert.equal(transport.evidenceSnapshot.evidence.document.revision, 1);
	assert.deepEqual(transport.evidenceURLs, attempts);
	await transport.close();
	await transport.close();
	assert.equal(fixture.freed, 1);
});

test("a failed refresh reports the verifier's code, or evidence_unavailable", async () => {
	const failure = Object.assign(
		new Error('this version reads stogas.evidence.v1, not the newer stogas.evidence.v2'),
		{ name: 'EvidenceVerificationError', code: 'newer_format' }
	);
	for (const [refresh, status, code] of [
		[
			() => {
				throw failure;
			},
			200,
			'newer_format'
		],
		[undefined, 503, 'evidence_unavailable']
	]) {
		const transport = new (binding(refresh).Transport)({
			fetch: async () => new Response(status === 200 ? '{}' : null, { status })
		});
		await assert.rejects(transport.refreshEvidence());
		assert.equal(transport.evidenceSnapshot.status, 'error');
		assert.equal(transport.evidenceSnapshot.errorCode, code);
		await transport.close();
	}
});

test('disposal aborts acquisition and failed creation frees the compiled verifier', async () => {
	const fixture = binding();
	let started;
	const waiting = new Promise((resolve) => {
		started = resolve;
	});
	let aborted = false;
	const transport = new fixture.Transport({
		fetch: (_url, options) =>
			new Promise((_resolve, reject) => {
				options.signal.addEventListener(
					'abort',
					() => {
						aborted = true;
						reject(options.signal.reason);
					},
					{ once: true }
				);
				started();
			})
	});
	const refresh = transport.refreshEvidence();
	await waiting;
	await transport.close();
	await assert.rejects(refresh, /closed/i);
	assert.equal(aborted, true);
	assert.equal(fixture.freed, 1);
	await assert.rejects(
		fixture.Transport.create({ fetch: async () => new Response(null, { status: 503 }) }),
		/503/
	);
	assert.equal(fixture.freed, 2);
});

test('a transport adds its encryption keys only to requests that send none', async () => {
	const member = '"encryption_keys":{"providers":"key-one"}';
	const bytes = (text) => new TextEncoder().encode(text);
	const compressed = async (text, coding) =>
		new Uint8Array(
			await new Response(
				new Blob([text]).stream().pipeThrough(new CompressionStream(coding))
			).arrayBuffer()
		);
	for (const [sent, forwarded] of [
		// The rest of the body keeps its text, such as a number that a parser would round.
		[
			' {"model":"m","seed":12345678901234567890.5}',
			` {${member},"model":"m","seed":12345678901234567890.5}`
		],
		['{}', `{${member}}`],
		// A request's own keys stand, and so does a body that is no JSON object.
		['{"encryption_keys":{"providers":"mine"},"model":"m"}', null],
		['["model"]', null],
		['{"model":', null]
	])
		assert.equal(await withEncryptionKeys(bytes(sent), null, member), forwarded);
	// A gzip or deflate body gains the keys decoded, and any other body stays as it was sent.
	const body = '{"model":"m"}';
	for (const coding of ['gzip', ' Deflate '])
		assert.equal(
			await withEncryptionKeys(await compressed(body, coding.trim().toLowerCase()), coding, member),
			`{${member},"model":"m"}`
		);
	for (const [sent, coding] of [
		[await compressed(body, 'gzip'), 'br'],
		[await compressed(body, 'gzip'), 'gzip, gzip'],
		[bytes(body), 'gzip'],
		[bytes(body), ''],
		[new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]), null]
	])
		assert.equal(await withEncryptionKeys(sent, coding, member), null);
	const { Transport } = binding();
	for (const encryptionKeys of [[], 'key', { providers: '' }, { providers: 1 }])
		assert.throws(() => new Transport({ encryptionKeys }), TypeError);
	new Transport({ encryptionKeys: { providers: 'key-one' } }).close();
});

test('each request may choose its key exchange, and every session uses the same evidence', async () => {
	const setups = [];
	const { Transport } = binding(undefined, setups);
	const evidence = [];
	const transport = new Transport({
		fetch: async (url) => {
			if (url === 'https://api.example/v1/session') return new Response(null, { status: 503 });
			evidence.push(url);
			return new Response('{}');
		}
	});
	const send = (init) =>
		transport.fetch('https://api.example/v1/chat/completions', {
			method: 'POST',
			body: '{}',
			...init
		});
	await assert.rejects(send(), /Could not start the E2EE session/);
	await assert.rejects(send({ keyExchange: 'mlkem1024-p384' }), /Could not start the E2EE session/);
	// Naming the default is the same as naming none.
	await assert.rejects(
		send({ keyExchange: 'mlkem1024-x448-sntrup1277' }),
		/Could not start the E2EE session/
	);
	assert.deepEqual([...new Set(setups)], ['mlkem1024-x448-sntrup1277', 'mlkem1024-p384']);
	assert.deepEqual(evidence, ['https://r2.example/evidence']);
	await assert.rejects(send({ keyExchange: 1 }), TypeError);
	await assert.rejects(send({ keyExchange: 'x25519' }), /keyExchange must be/);
	await transport.close();
	await assert.rejects(send({ keyExchange: 'mlkem1024-p384' }), /Transport closed/);
});
