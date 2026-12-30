import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as publicAPI from 'stogas';
import {
	EvidenceVerifier,
	StogasTransport,
	request_digest,
	response_digest,
	stream_response
} from 'stogas';

for (const retired of [
	'Verifier',
	'verify_bundle',
	'verify_staging_catalog_approval',
	'verify_staging_release_approval'
])
	assert.equal(retired in publicAPI, false);

const { root, evidence } = JSON.parse(
	readFileSync(new URL('../fixtures/hardware-session-v1.json', import.meta.url), 'utf8')
);
const verifier = new EvidenceVerifier('prod', root);
try {
	assert.throws(() => verifier.refresh(new TextEncoder().encode('{"document":')));
	// Neither cut-off evidence nor another environment's has parts to examine.
	for (const text of ['{"document":', JSON.stringify(evidence)])
		assert.throws(() => verifier.examine(new TextEncoder().encode(text)), {
			code: 'invalid_evidence'
		});
} finally {
	verifier.free();
}
// A root document keeps its Rekor v2 scope, so an invalid scope fails as the core rejects it.
const scope = {
	first_indexes: { 'log2025-1.rekor.sigstore.dev': 1 },
	opened_from: '2026-10-31T00:00:00Z'
};
new EvidenceVerifier('prod', { ...root, rekor_v2: scope }).free();
for (const invalid of [
	{ ...root, rekor_v2: { ...scope, opened_from: '2026-10-31' } },
	{ ...root, rekor_v2: { ...scope, first_indexes: { 'Log.Example': 1 } } },
	{ ...root, rekor_v2: { first_indexes: {} } },
	{ ...root, unknown: true },
	{ key_id: root.key_id, public_key: root.public_key },
	{ ...root, rekor_public_key: 'bad-key' },
	JSON.stringify(root)
])
	assert.throws(() => new EvidenceVerifier('prod', invalid));
assert.throws(() => new StogasTransport({ connections: 0 }), /positive safe integer/);

// A saved request and response hash as their receipt signs them, whatever their formatting.
const sample = JSON.parse(
	readFileSync(new URL('../fixtures/content-receipt-v1.json', import.meta.url), 'utf8')
);
const bytes = (text) => new TextEncoder().encode(text);
const hex = (digest) => Buffer.from(digest).toString('hex');
assert.equal(hex(request_digest(bytes(sample.request))), sample.request_digest);
assert.equal(hex(response_digest(bytes(sample.response))), sample.response_digest);
// A response hashes the same with the `stogas` object that carried its receipt.
const carried = { ...JSON.parse(sample.response), stogas: { receipt: sample.receipt } };
assert.equal(hex(response_digest(bytes(JSON.stringify(carried)))), sample.response_digest);
assert.throws(() => request_digest(bytes('[]')), { code: 'invalid_content' });
// A saved stream gives the response that its chunks add up to, and its `stogas` object when it
// carries one.
const chunk = (fields) =>
	`data: ${JSON.stringify({ id: 'chatcmpl-1', object: 'chat.completion.chunk', created: 1, model: 'm', ...fields })}\n\n`;
const chunks = [
	chunk({
		choices: [{ index: 0, delta: { role: 'assistant', content: 'Hello' }, finish_reason: null }]
	}),
	chunk({ choices: [{ index: 0, delta: { content: ' there' }, finish_reason: 'stop' }] })
];
const saved = (...events) => {
	const { response, stogas } = stream_response(bytes([...events, 'data: [DONE]\n\n'].join('')));
	return [response, stogas].map((part) => part && JSON.parse(new TextDecoder().decode(part)));
};
const completion = {
	id: 'chatcmpl-1',
	object: 'chat.completion',
	created: 1,
	model: 'm',
	choices: [
		{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'Hello there' } }
	]
};
const { stogas } = carried;
assert.deepEqual(saved(...chunks, chunk({ choices: [], stogas })), [completion, stogas]);
assert.deepEqual(saved(...chunks), [completion, undefined]);
// The digest of a Responses stream names its events after its response.
const stream = stream_response(bytes(sample.stream.body));
assert.equal(hex(stream.digest), sample.stream.response_digest + sample.stream.events_digest);
assert.equal(hex(response_digest(stream.response)), sample.stream.response_digest);
// One that was cut off before its end has no response to check.
assert.throws(() => stream_response(bytes(chunks.join(''))), { code: 'invalid_receipt' });
