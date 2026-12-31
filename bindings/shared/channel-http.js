import { abortableReader, answered, TransportError, notifyRequestProgress } from './http.js';
import { verifyReceiptResponse, wantsReceipt } from './receipt-response.js';

// HTTP owns delivery; the Rust core owns verification, record keys and counters.
export const SESSION_CONTENT_TYPE = 'application/vnd.stogas.session';
const MAX_RECORD_PAYLOAD = 65_515;
const MAX_METADATA_BYTES = 16 * 1024;
// The response headers that the encrypted channel passes to the caller, in lower case.
const RESPONSE_HEADERS = [
	'content-type',
	'cache-control',
	'retry-after',
	'x-should-retry',
	'x-request-id',
	'request-id'
];
const MAX_REQUEST_BYTES = 128 * 1024 * 1024;
const EMPTY = new Uint8Array();
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

async function encodeRequest(exchange, request, signal) {
	const url = new URL(request.url);
	if (url.search || url.hash)
		throw new Error('encrypted requests cannot contain a query or fragment');
	const headers = Object.fromEntries(request.headers);
	// Fetch may add a body length. HTTP framing belongs to the outer exchange.
	delete headers['content-length'];
	// The response's body leaves this transport decoded, as it leaves Fetch.
	headers['accept-encoding'] = 'gzip';
	const metadata = encoder.encode(
		JSON.stringify({
			method: request.method,
			path: url.pathname,
			headers
		})
	);
	if (metadata.byteLength > MAX_METADATA_BYTES)
		throw new Error('request headers exceed their byte limit');
	signal?.throwIfAborted();
	const parts = [exchange.prefix, await exchange.seal(1, metadata)];
	let size = 0;
	let source = request.body;
	// Some Fetch implementations expose buffered bodies only through blob().
	// Check its size before reading plaintext chunks; an absent body property
	// does not mean that the application sent an empty request.
	if (source === undefined) {
		const blob = await request.blob();
		signal?.throwIfAborted();
		if (blob.size > MAX_REQUEST_BYTES) throw new Error('request exceeds its byte limit');
		source = blob.stream();
	}
	if (source) {
		const reader = abortableReader(source, signal);
		// Only the final data record may be short; the gateway rejects others.
		const seal = async (bytes) => {
			signal?.throwIfAborted();
			parts.push(await exchange.seal(2, bytes));
		};
		let pending;
		let filled = 0;
		try {
			if (Number(request.headers.get('content-length')) > MAX_REQUEST_BYTES) {
				throw new Error('request exceeds its byte limit');
			}
			for (;;) {
				const { value, done } = await reader.read();
				if (done) break;
				if (!(value instanceof Uint8Array) || value.byteLength > MAX_REQUEST_BYTES - size) {
					throw new Error('request exceeds its byte limit');
				}
				size += value.byteLength;
				let offset = 0;
				if (filled) {
					offset = Math.min(MAX_RECORD_PAYLOAD - filled, value.byteLength);
					pending.set(value.subarray(0, offset), filled);
					filled += offset;
					if (filled < MAX_RECORD_PAYLOAD) continue;
					await seal(pending);
					filled = 0;
				}
				for (; value.byteLength - offset >= MAX_RECORD_PAYLOAD; offset += MAX_RECORD_PAYLOAD) {
					await seal(value.subarray(offset, offset + MAX_RECORD_PAYLOAD));
				}
				if (offset < value.byteLength) {
					pending ??= new Uint8Array(MAX_RECORD_PAYLOAD);
					pending.set(value.subarray(offset));
					filled = value.byteLength - offset;
				}
			}
			if (filled) await seal(pending.subarray(0, filled));
		} catch (error) {
			await reader.cancel(error);
			throw error;
		} finally {
			reader.release();
		}
	}
	signal?.throwIfAborted();
	parts.push(await exchange.seal(3, EMPTY));
	// A Blob works in browsers without streaming-upload support. Its contents are
	// only ciphertext; do not concatenate or base64-encode the complete request.
	return new Blob(parts, { type: SESSION_CONTENT_TYPE });
}

function responseMetadata(bytes) {
	if (bytes.byteLength > MAX_METADATA_BYTES)
		throw new Error('response headers exceed their byte limit');
	const value = JSON.parse(decoder.decode(bytes));
	if (
		!value ||
		typeof value !== 'object' ||
		Array.isArray(value) ||
		Object.keys(value).some((key) => !['status', 'headers', 'refused'].includes(key)) ||
		('refused' in value && typeof value.refused !== 'boolean') ||
		!Number.isInteger(value.status) ||
		value.status < 200 ||
		value.status > 599 ||
		!value.headers ||
		typeof value.headers !== 'object' ||
		Array.isArray(value.headers)
	) {
		throw new Error('invalid encrypted response metadata');
	}
	const headers = new Headers();
	let compressed = false;
	for (const [name, content] of Object.entries(value.headers)) {
		if (name.toLowerCase() === 'content-encoding') {
			if (content !== 'gzip') throw new Error('unsupported encrypted response encoding');
			compressed = true;
			continue;
		}
		// Only these headers reach the caller. A recipient ignores a header that it does not know, as
		// HTTP's own recipients do, so a gateway can send a new one without breaking clients.
		if (!RESPONSE_HEADERS.includes(name.toLowerCase())) continue;
		if (typeof content !== 'string' || headers.has(name)) {
			throw new Error('invalid encrypted response header');
		}
		headers.set(name, content);
	}
	return { status: value.status, headers, compressed, refused: value.refused === true };
}

// No delivery failure in this function retries an inference. The returned
// Response owns the exchange until authenticated EOF, cancellation or failure.
export async function sendSessionRequest({
	exchange,
	nodeID,
	endpoint,
	request,
	fetch,
	signal = request.signal,
	release = () => {},
	retire = () => {},
	refuse = () => {},
	onProgress
}) {
	let submitted = false;
	let acknowledged = false;
	let reader;
	let released = false;
	let abortResponse;
	let exchangeClosed = false;
	let receipt;
	let completion;
	const closeExchange = () => {
		if (exchangeClosed) return;
		exchangeClosed = true;
		exchange.free();
	};
	const cleanup = () => {
		if (released) return;
		released = true;
		if (abortResponse) signal?.removeEventListener('abort', abortResponse);
		reader?.release();
		completion?.free();
		completion = undefined;
		closeExchange();
		release();
	};
	const failure = (error) => {
		// A local cancellation after authenticated feedback erases this request's
		// independent keys. It does not invalidate the reusable session ratchet.
		if (submitted && !(acknowledged && signal?.aborted)) retire();
		return new TransportError(
			'Encrypted request failed',
			submitted ? 'execution_unknown' : 'not_sent',
			error
		);
	};
	try {
		signal?.throwIfAborted();
		abortResponse = () => {
			closeExchange();
			void (reader?.cancel(signal.reason) ?? Promise.resolve()).then(cleanup);
		};
		signal?.addEventListener('abort', abortResponse, { once: true });
		notifyRequestProgress(onProgress, 'encrypting');
		const body = await encodeRequest(exchange, request, signal);
		signal?.throwIfAborted();
		if (wantsReceipt(request.headers)) receipt = exchange.response_receipt();
		// Create before decoding: a Wasm push callback cannot re-enter its exchange.
		completion = exchange.response_completion();
		notifyRequestProgress(onProgress, 'sending');
		signal?.throwIfAborted();
		submitted = true;
		const outer = await fetch(endpoint, {
			method: 'POST',
			body,
			credentials: 'omit',
			redirect: 'manual',
			headers: {
				'content-type': SESSION_CONTENT_TYPE,
				accept: SESSION_CONTENT_TYPE,
				'Stogas-Node-ID': nodeID
			},
			signal
		});
		if (signal?.aborted) {
			await outer.body?.cancel().catch(() => {});
			signal.throwIfAborted();
		}
		if (
			outer.status !== 200 ||
			outer.headers.get('content-type') !== SESSION_CONTENT_TYPE ||
			!outer.body
		) {
			await outer.body?.cancel().catch(() => {});
			throw new Error(
				`the gateway or a reverse proxy answered with ${answered(outer)} and no encryption`
			);
		}
		reader = abortableReader(outer.body, signal);
		if (signal?.aborted) abortResponse();
		let metadata;
		let pending = [];
		let input = EMPTY;
		let inputOffset = 0;
		let finished = false;
		let sse = false;
		let authenticated = false;
		const emit = (kind, content) => {
			signal?.throwIfAborted();
			if (exchangeClosed) throw new Error('encrypted request is closed');
			authenticated = true;
			if (kind === 1) {
				if (metadata) throw new Error('duplicate encrypted response metadata');
				metadata = responseMetadata(content);
				sse =
					metadata.headers.get('content-type')?.split(';')[0].trim().toLowerCase() ===
					'text/event-stream';
			} else if (kind === 2) {
				if (!metadata || [204, 205, 304].includes(metadata.status))
					throw new Error('unexpected encrypted response body');
				if (sse) pending.push(...completion.push_sse(content));
				else pending.push(content);
			}
		};
		const advance = async () => {
			signal?.throwIfAborted();
			if (inputOffset === input.byteLength) {
				const next = await reader.read();
				if (next.done) {
					exchange.finish(); // Finished alone is insufficient: also consume outer EOF.
					// A stream that the gateway ended after an error event has no terminal event.
					if (sse && completion.finish_sse()) pending.push(new Uint8Array([10, 10]));
					finished = true;
					cleanup();
					return;
				}
				if (!(next.value instanceof Uint8Array)) throw new Error('invalid response bytes');
				input = next.value;
				inputOffset = 0;
			}
			// Limit copied plaintext per pull even when Fetch delivers a large chunk.
			const end = Math.min(inputOffset + 65_536, input.byteLength);
			await exchange.push(input.subarray(inputOffset, end), emit);
			signal?.throwIfAborted();
			if (exchangeClosed) throw new Error('encrypted request is closed');
			inputOffset = end;
			// Run observers after the Rust borrow ends. The first record says that the gateway
			// has the request or refuses it, and nothing about the provider.
			if (authenticated && !acknowledged) {
				acknowledged = true;
				notifyRequestProgress(onProgress, 'acknowledged');
				signal?.throwIfAborted();
				if (exchangeClosed) throw new Error('encrypted request is closed');
			}
		};
		while (!metadata && !finished) await advance();
		if (!metadata) throw new Error('encrypted response ended before metadata');
		// The gateway authenticated this request and refused it without processing it.
		// Session closure can enter Wasm; run it after the record callback's borrow ends.
		if (metadata.refused) refuse();
		if ([204, 205, 304].includes(metadata.status)) {
			while (!finished) await advance();
			if (receipt) throw new Error('receipt response has no content');
			return new Response(null, metadata);
		}
		const content = new ReadableStream(
			{
				async pull(controller) {
					try {
						signal?.throwIfAborted();
						while (pending.length === 0 && !finished) await advance();
						if (pending.length) {
							// One bounded decoder pass can produce several small records.
							for (const bytes of pending) controller.enqueue(bytes);
							pending = [];
						} else {
							controller.close();
						}
					} catch (error) {
						await reader.cancel(error);
						cleanup();
						controller.error(failure(error));
					}
				},
				async cancel(reason) {
					closeExchange();
					await reader.cancel(reason);
					cleanup();
				}
			},
			{ highWaterMark: 0 }
		);
		const response = new Response(
			metadata.compressed ? content.pipeThrough(new DecompressionStream('gzip')) : content,
			metadata
		);
		if (!receipt) return response;
		const ownedReceipt = receipt;
		receipt = undefined;
		return await verifyReceiptResponse(response, ownedReceipt, signal);
	} catch (error) {
		receipt?.free();
		await reader?.cancel(error);
		cleanup();
		throw failure(error);
	}
}
