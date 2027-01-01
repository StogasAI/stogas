import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '../..');
const GLUE = resolve(ROOT, 'target/browser/stogas.js');
const WASM = resolve(ROOT, 'target/browser/stogas_bg.wasm');
const SIGSTORE_GLUE = resolve(ROOT, 'packages/sigstore/pkg/browser/stogas_sigstore.js');
const SIGSTORE_WASM = resolve(ROOT, 'packages/sigstore/pkg/browser/stogas_sigstore_bg.wasm');
const SEV_SNP_GLUE = resolve(ROOT, 'packages/sev-snp/pkg/browser/stogas_sev_snp.js');
const SEV_SNP_WASM = resolve(ROOT, 'packages/sev-snp/pkg/browser/stogas_sev_snp_bg.wasm');
const FIXTURE = resolve(ROOT, 'tests/fixtures/gateway-v0.0.1-attestation.jsonl');
const TRUSTED_ROOT = resolve(ROOT, 'tests/fixtures/sigstore-tuf/trusted_root.json');
const SUBJECTS = [
	{
		name: 'gateway.igvm',
		sha256: '1b75d0ea7f94bc5f5a21080dd30e21370e14278a5b90eb19858c90dcc83a1bc6'
	},
	{
		name: 'gateway-launch-policy.json',
		sha256: '8cc8926592b179283c8cab267a27dfb3df4d1086dff2504e51df5fa12b8ff008'
	}
];
const POLICY = {
	predicate_type: 'https://slsa.dev/provenance/v1',
	repository: 'https://github.com/StogasAI/gateway',
	source_commit: '27eb4b954a372975c9e7c5dbc77fbf0d0ca53b3f',
	source_ref: 'refs/tags/v0.0.1',
	workflow_identity:
		'https://github.com/StogasAI/gateway/.github/workflows/gateway-igvm-release.yml@refs/tags/v0.0.1'
};

test('browser boot history remains offline and separate from current evidence', async ({
	page
}) => {
	const requests = await initialize(page);
	const fixture = JSON.parse(
		await readFile(resolve(ROOT, 'tests/fixtures/hardware-session-v1.json'), 'utf8')
	);
	// A receipt and a request log proof that the sample's boot key signed.
	const receipt = JSON.parse(
		await readFile(resolve(ROOT, 'tests/fixtures/content-receipt-v1.json'), 'utf8')
	);
	const { proof } = JSON.parse(
		await readFile(resolve(ROOT, 'tests/fixtures/log-proof-v1.json'), 'utf8')
	);
	const result = await page.evaluate(
		({ fixture, receipt, proof }) => {
			const api = (
				globalThis as unknown as {
					stogasVerifierBindings: typeof import('../../pkg/browser/stogas.js');
				}
			).stogasVerifierBindings;
			const core = new api.EvidenceVerifier('staging', fixture.root);
			const archive = fixture.boot_archive;
			const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
			const text = (value: string) => new TextEncoder().encode(value);
			const unchecked = new Uint8Array();
			const code = (check: () => unknown) => {
				try {
					check();
				} catch (error) {
					return (error as { code?: string }).code;
				}
			};
			const previousNow = Date.now;
			Date.now = () => fixture.verified_at_ms + 366 * 24 * 60 * 60 * 1000;
			try {
				const verified = core.verify_boot_archive(encode(archive), encode(fixture.evidence));
				const boot = [encode(archive), encode(fixture.evidence)] as const;
				const stogas = { ...receipt.metadata, receipt: receipt.receipt, salts: receipt.salts };
				const sides = [
					api.request_digest(text(receipt.request)),
					api.response_digest(text(receipt.response))
				] as const;
				// The same request's reply as a Responses stream, whose events its receipt signs too.
				const stream = api.stream_response(text(receipt.stream.body));
				const howdy = api.stream_response(
					text(receipt.stream.body.replace('"delta":"H', '"delta":"J'))
				);
				const saved = {
					both: core.verify_receipt_archive(...boot, encode(stogas), ...sides),
					// A side without a digest stays unchecked, and needs no salt.
					hidden: core.verify_receipt_archive(
						...boot,
						encode({ ...stogas, salts: { response: receipt.salts.response } }),
						unchecked,
						sides[1]
					),
					changed: code(() =>
						core.verify_receipt_archive(
							...boot,
							encode(stogas),
							sides[0],
							api.response_digest(text('{"id":"another"}'))
						)
					),
					metadata: code(() =>
						core.verify_receipt_archive(
							...boot,
							encode({ ...stogas, billed_cost_usd: '0' }),
							unchecked,
							unchecked
						)
					),
					digest: code(() =>
						core.verify_receipt_archive(...boot, encode(stogas), sides[0].slice(1), unchecked)
					),
					content: code(() => api.request_digest(text('{"seed":9007199254740993}'))),
					cut: code(() => api.stream_response(text('data: {"id":"cut"}\n\n'))),
					stream: core.verify_receipt_archive(...boot, stream.stogas!, sides[0], stream.digest),
					// Its last event holds the whole response, which proves nothing about the others.
					streamResponse: core.verify_receipt_archive(
						...boot,
						stream.stogas!,
						sides[0],
						api.response_digest(stream.response)
					),
					streamChanged: code(() =>
						core.verify_receipt_archive(...boot, stream.stogas!, sides[0], howdy.digest)
					),
					sameResponse:
						new TextDecoder().decode(stream.response) === new TextDecoder().decode(howdy.response),
					row: core.verify_log_proof_archive(...boot, encode(proof)),
					// The record is that of the stream, and shared salts check content against it.
					rowStream: core.verify_log_content_archive(
						...boot,
						encode(proof),
						encode(receipt.salts),
						sides[0],
						stream.digest
					),
					rowUnchecked: core.verify_log_content_archive(
						...boot,
						encode(proof),
						encode(receipt.salts),
						unchecked,
						unchecked
					),
					rowContent: code(() =>
						core.verify_log_content_archive(
							...boot,
							encode(proof),
							encode(receipt.salts),
							sides[0],
							howdy.digest
						)
					),
					rowSalt: code(() =>
						core.verify_log_content_archive(
							...boot,
							encode(proof),
							encode({ response: receipt.salts.response }),
							sides[0],
							unchecked
						)
					),
					rowSalts: code(() =>
						core.verify_log_content_archive(
							...boot,
							encode(proof),
							encode({ request: 1 }),
							unchecked,
							unchecked
						)
					),
					altered: code(() =>
						core.verify_log_proof_archive(
							...boot,
							encode({ ...proof, row: { ...proof.row, usage: { billed_cost_usd: '0' } } })
						)
					),
					later: code(() =>
						core.verify_log_proof_archive(
							...boot,
							encode({ ...proof, batch: { ...proof.batch, sealed_at: '2026-11-03T08:36:00.005Z' } })
						)
					)
				};
				archive.document.evidence_sha512 = '0'.repeat(128);
				let rejected = false;
				try {
					core.verify_boot_archive(encode(archive), encode(fixture.evidence));
				} catch {
					rejected = true;
				}
				return { digest: verified.boot_sha512, node: verified.node_id, rejected, saved };
			} finally {
				core.free();
				Date.now = previousNow;
			}
		},
		{ fixture, receipt, proof }
	);
	const signed = {
		node_id: result.node,
		boot_sha512: receipt.receipt.boot_sha512,
		request_commitment: receipt.receipt.request_commitment,
		response_commitment: receipt.receipt.response_commitment
	};
	const streamed = {
		...signed,
		request_commitment: proof.row.receipt_commitments.request,
		response_commitment: proof.row.receipt_commitments.response,
		events_commitment: proof.row.receipt_commitments.events,
		request_verified: true,
		response_verified: true
	};
	const row = {
		request_id: proof.row.request_id,
		node_id: proof.batch.node_id,
		boot_sha512: receipt.receipt.boot_sha512,
		sequence: 4,
		index: 2,
		leaf_count: 3,
		opened_at: proof.batch.opened_at,
		sealed_at: proof.batch.sealed_at,
		receipt_commitments: proof.row.receipt_commitments
	};
	expect(result).toEqual({
		digest: receipt.receipt.boot_sha512,
		node: proof.batch.node_id,
		rejected: true,
		saved: {
			both: { ...signed, request_verified: true, response_verified: true },
			hidden: { ...signed, request_verified: false, response_verified: true },
			changed: 'receipt_content',
			metadata: 'receipt_signature',
			digest: 'invalid_operation',
			content: 'inexact_integer',
			cut: 'invalid_receipt',
			stream: { ...streamed, events_verified: true },
			streamResponse: { ...streamed, events_verified: false },
			streamChanged: 'receipt_content',
			sameResponse: true,
			row,
			rowStream: row,
			rowUnchecked: row,
			rowContent: 'log_content',
			rowSalt: 'log_salt',
			rowSalts: 'invalid_operation',
			altered: 'log_inclusion',
			later: 'log_signature'
		}
	});
	expect(requests).toEqual([]);
});

test('encrypted setup cannot release a browser session without its own verified exchange', async ({
	page
}) => {
	const requests = await initialize(page);
	const fixture = JSON.parse(
		await readFile(resolve(ROOT, 'tests/fixtures/hardware-session-v1.json'), 'utf8')
	);
	const result = await page.evaluate((fixture) => {
		const api = (
			globalThis as unknown as {
				stogasVerifierBindings: typeof import('../../pkg/browser/stogas.js');
			}
		).stogasVerifierBindings;
		const platformNow = Date.now;
		Date.now = () => fixture.verified_at_ms;
		const verifier = new api.EvidenceVerifier('staging', fixture.root);
		let snapshot: ReturnType<typeof verifier.refresh> | undefined;
		let pending: InstanceType<typeof api.EncryptedSetup> | undefined;
		let second: InstanceType<typeof api.EncryptedSetup> | undefined;
		try {
			snapshot = verifier.refresh(new TextEncoder().encode(JSON.stringify(fixture.evidence)));
			pending = new api.EncryptedSetup('staging');
			second = new api.EncryptedSetup('staging');
			const hello = pending.hello;
			const response = Uint8Array.from(
				fixture.encrypted_setup.response_hex.match(/../g),
				(pair: string) => parseInt(pair, 16)
			);
			const file = new TextEncoder().encode(JSON.stringify(fixture.boot_archive));
			let rejected = 0;
			// The archived response has genuine hardware evidence, but belongs to another
			// client's hello. Neither that evidence nor malformed framing can create keys.
			for (const candidate of [
				response,
				response.slice(0, -1),
				new Uint8Array(),
				new Uint8Array(64 * 1024)
			]) {
				try {
					pending.complete(pending.read(candidate), file, snapshot);
				} catch {
					rejected++;
				}
			}
			// A setup without a name uses the default.
			const sizes = (name?: string) => {
				const setup = new api.EncryptedSetup('staging', name);
				const both = [setup.hello.length, setup.maxResponseBytes];
				setup.free();
				return both;
			};
			const setupSizes = [
				sizes(),
				...['mlkem1024-x448-sntrup1277', 'mlkem1024-p384', 'mlkem1024'].map(sizes)
			];
			let unknownKeyExchange = false;
			try {
				new api.EncryptedSetup('staging', 'mlkem768-p384').free();
			} catch {
				unknownKeyExchange = true;
			}
			const secondHello = second.hello;
			const retainedHello = pending.hello;
			return {
				setupSizes,
				unknownKeyExchange,
				fresh: !hello.every((value: number, index: number) => value === secondHello[index]),
				retainedHello: hello.every(
					(value: number, index: number) => value === retainedHello[index]
				),
				noPrematureSeal: !('seal' in pending),
				rejected
			};
		} finally {
			pending?.free();
			second?.free();
			snapshot?.free();
			verifier.free();
			Date.now = platformNow;
		}
	}, fixture);
	// The hello has the client's public keys after 7 bytes, and the reply the server's keys and
	// ciphertexts after 42. A confirmation of 32 bytes and up to 16 KiB of evidence follow. The keys
	// and ciphertexts are those of ML-KEM-1024, P-384, X448 and sntrup1277.
	const end = 32 + 16 * 1024;
	const hedged = [7 + 1568 + 56 + 2067, 42 + 1568 + 56 + 2067 + 1568 + 1847 + end];
	const p384 = [7 + 1568 + 97, 42 + 1568 + 97 + 1568 + end];
	expect(result).toEqual({
		setupSizes: [hedged, hedged, p384, [7 + 1568, 42 + 1568 + 1568 + end]],
		unknownKeyExchange: true,
		fresh: true,
		retainedHello: true,
		noPrematureSeal: true,
		rejected: 4
	});
	expect(requests).toEqual([]);
});

async function initializeModule(
	page: import('@playwright/test').Page,
	gluePath: string,
	wasmPath: string,
	globalName: string
) {
	const source = await readFile(gluePath, 'utf8');
	const encoded = (await readFile(wasmPath)).toString('base64');
	const server = createServer((request, response) => {
		response.setHeader(
			'content-type',
			request.url === '/module.js' ? 'text/javascript' : 'text/html'
		);
		response.end(
			request.url === '/module.js' ? source : '<!doctype html><title>SDK consumer</title>'
		);
	});
	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
	try {
		const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
		await page.goto(origin);
		await page.evaluate(
			async ({ encoded, globalName, origin }) => {
				const bindings = await import(`${origin}/module.js`);
				const binary = Uint8Array.from(atob(encoded), (character) => character.charCodeAt(0));
				await bindings.default({ module_or_path: binary });
				(globalThis as unknown as Record<string, unknown>)[globalName] = bindings;
			},
			{ encoded, globalName, origin }
		);
	} finally {
		server.closeAllConnections();
		await new Promise<void>((resolve, reject) =>
			server.close((error) => (error ? reject(error) : resolve()))
		);
	}
	const requests: string[] = [];
	await page.route('**/*', async (route) => {
		requests.push(route.request().url());
		await route.abort('blockedbyclient');
	});
	return requests;
}

function initialize(page: import('@playwright/test').Page) {
	return initializeModule(page, GLUE, WASM, 'stogasVerifierBindings');
}

function initializeSigstore(page: import('@playwright/test').Page) {
	return initializeModule(page, SIGSTORE_GLUE, SIGSTORE_WASM, 'stogasSigstoreBindings');
}

// Release qualification runs the tests tagged @release against the installed packages' bytes.
test(
	'standalone Sigstore package verifies GitHub evidence with networking disabled',
	{ tag: '@release' },
	async ({ page }) => {
		const requests = await initializeSigstore(page);
		const fixture = await readFile(FIXTURE, 'utf8');
		const trustedRoot = await readFile(TRUSTED_ROOT, 'utf8');
		const result = await page.evaluate(
			({ fixture, subjects, policy, trustedRoot }) => {
				const api = (
					globalThis as typeof globalThis & {
						stogasSigstoreBindings: typeof import('../../packages/sigstore/pkg/browser/stogas_sigstore.js');
					}
				).stogasSigstoreBindings;
				return api.verify_build_attestation(
					new TextEncoder().encode(fixture),
					subjects,
					policy,
					trustedRoot
				);
			},
			{ fixture, subjects: SUBJECTS, policy: POLICY, trustedRoot }
		);
		expect(result.subjects).toHaveLength(2);
		expect(requests).toEqual([]);
	}
);

test(
	'standalone SEV-SNP package verifies a report with networking disabled',
	{ tag: '@release' },
	async ({ page }) => {
		const requests = await initializeModule(
			page,
			SEV_SNP_GLUE,
			SEV_SNP_WASM,
			'stogasSevSnpBindings'
		);
		const [report, table] = await Promise.all(
			['report-vmpl0.bin', 'certificates.bin'].map(async (name) => [
				...(await readFile(resolve(ROOT, 'tests/fixtures/sev-snp/gcp-milan', name)))
			])
		);
		const result = await page.evaluate(
			({ report, table }) => {
				const api = (
					globalThis as typeof globalThis & {
						stogasSevSnpBindings: typeof import('../../packages/sev-snp/pkg/browser/stogas_sev_snp.js');
					}
				).stogasSevSnpBindings;
				const bytes = Uint8Array.from(report);
				const endorsements = api.certificate_table_endorsements(Uint8Array.from(table), bytes);
				// 2026-11-14T00:00:00Z, when the VCEK is valid.
				const verified = api.verify(bytes, endorsements, { vmpl: 0 }, 1_794_614_400);
				return { product: verified.product, signingKey: verified.signing_key };
			},
			{ report, table }
		);
		expect(result).toEqual({ product: 'Milan', signingKey: 'vcek' });
		expect(requests).toEqual([]);
	}
);

/** Serve the `stogas` browser entry and its Wasm from a local origin, as a site would. */
async function servePackage() {
	const types: Record<string, string> = { '.js': 'text/javascript', '.wasm': 'application/wasm' };
	const served = { origin: '', wasmRequests: 0, close: async () => {} };
	const server = createServer((request, response) => {
		const path = new URL(request.url ?? '/', 'http://127.0.0.1').pathname;
		if (path === '/') return response.end('<!doctype html><title>SDK consumer</title>');
		const type = types[extname(path)];
		if (!type || !/^\/(bindings|pkg\/browser)\//.test(path)) {
			response.statusCode = 404;
			return response.end();
		}
		if (type === 'application/wasm') served.wasmRequests += 1;
		readFile(resolve(ROOT, `.${path}`)).then(
			(body) => response.setHeader('content-type', type).end(body),
			() => {
				response.statusCode = 404;
				response.end();
			}
		);
	});
	await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
	served.origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
	served.close = async () => {
		server.closeAllConnections();
		await new Promise<void>((done, fail) =>
			server.close((error) => (error ? fail(error) : done()))
		);
	};
	return served;
}

test(
	'concurrent initialization instantiates the browser package once, also after a failed start',
	{ tag: '@release' },
	async ({ page }) => {
		const served = await servePackage();
		try {
			await page.goto(served.origin);
			await page.route('**/*.wasm', (route) => route.abort(), { times: 1 });
			const result = await page.evaluate(async (origin) => {
				const sdk = await import(`${origin}/bindings/browser/browser.js`);
				const failed = await sdk.default().then(
					() => false,
					() => true
				);
				const [first, second] = await Promise.all([sdk.default(), sdk.default()]);
				return { failed, shared: first === second && (await sdk.default()) === first };
			}, served.origin);
			expect(result).toEqual({ failed: true, shared: true });
			expect(served.wasmRequests).toBe(1);
		} finally {
			await served.close();
		}
	}
);

test(
	'the browser package checks a production root without the network',
	{ tag: '@release' },
	async ({ page }) => {
		const { root } = JSON.parse(
			await readFile(resolve(ROOT, 'tests/fixtures/hardware-session-v1.json'), 'utf8')
		);
		const served = await servePackage();
		const elsewhere: string[] = [];
		page.on('request', (request) => {
			if (!request.url().startsWith(`${served.origin}/`)) elsewhere.push(request.url());
		});
		try {
			await page.goto(served.origin);
			const result = await page.evaluate(
				async ({ origin, root }) => {
					const sdk = await import(`${origin}/bindings/browser/browser.js`);
					await sdk.default();
					const verifier = new sdk.EvidenceVerifier('prod', root);
					let refusedMalformed = false;
					try {
						verifier.refresh(new TextEncoder().encode('{"document":'));
					} catch {
						refusedMalformed = true;
					} finally {
						verifier.free();
					}
					const invalid = [
						{ ...root, unknown: true },
						{ ...root, rekor_public_key: 'bad-key' },
						{ key_id: root.key_id, public_key: root.public_key },
						JSON.stringify(root)
					];
					const refusedRoots = invalid.filter((candidate) => {
						try {
							new sdk.EvidenceVerifier('prod', candidate).free();
							return false;
						} catch {
							return true;
						}
					}).length;
					return { refusedMalformed, refusedRoots };
				},
				{ origin: served.origin, root }
			);
			expect(result).toEqual({ refusedMalformed: true, refusedRoots: 4 });
			expect(elsewhere).toEqual([]);
		} finally {
			await served.close();
		}
	}
);
