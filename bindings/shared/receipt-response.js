import { abortableReader, readBoundedBody, TransportError } from './http.js';

// The largest response body, its Stogas metadata and the JSON that joins them.
const MAX_BUFFERED_RESPONSE = 64 * 1024 * 1024 + 96 * 1024 + 16;

// Whether a request asks for a receipt in its Stogas-Metadata header, whose only value is v1.
// Any other value is refused before the request is sent, as in the other SDKs.
export function wantsReceipt(headers) {
	const value = headers.get('Stogas-Metadata');
	if (value !== null && value !== 'v1')
		throw new TransportError('Stogas-Metadata must be v1', 'not_sent');
	return value === 'v1';
}
const TERMINAL_DELIMITER = new Uint8Array([10, 10]);

// This only verifies the already-executed response. It never sends a request or
// consults a newer catalog in place of the original request's boot appraisal.
export async function verifyReceiptResponse(response, receipt, signal) {
	let freed = false;
	const dispose = () => {
		if (freed) return;
		freed = true;
		receipt.free();
	};
	const fail = (cause) =>
		new TransportError('The receipt could not be verified', 'execution_unknown', cause);
	if (!response.ok) {
		dispose();
		return response;
	}
	const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
	if (type !== 'text/event-stream') {
		try {
			const bytes = await readBoundedBody(response, MAX_BUFFERED_RESPONSE, signal);
			receipt.finish_buffered(bytes);
			return new Response(bytes, { status: response.status, headers: response.headers });
		} catch (error) {
			throw fail(error);
		} finally {
			dispose();
		}
	}
	if (!response.body) {
		dispose();
		throw fail(new Error('the stream has no body'));
	}
	const reader = abortableReader(response.body, signal);
	let closed = false;
	const cleanup = () => {
		if (closed) return;
		closed = true;
		signal?.removeEventListener('abort', abort);
		reader.release();
		dispose();
	};
	const abort = () => {
		void reader.cancel(signal.reason).then(cleanup);
	};
	signal?.addEventListener('abort', abort, { once: true });
	if (signal?.aborted) abort();
	return new Response(
		new ReadableStream(
			{
				async pull(controller) {
					try {
						signal?.throwIfAborted();
						for (;;) {
							const next = await reader.read();
							if (next.done) {
								// A stream that ended with an error event has no receipt.
								if (receipt.finish_sse()) controller.enqueue(TERMINAL_DELIMITER);
								controller.close();
								cleanup();
								return;
							}
							let emitted = false;
							for (const bytes of receipt.push_sse(next.value)) {
								if (bytes.byteLength) {
									controller.enqueue(bytes);
									emitted = true;
								}
							}
							if (emitted) return;
						}
					} catch (error) {
						await reader.cancel(error);
						cleanup();
						controller.error(fail(error));
					}
				},
				async cancel(reason) {
					await reader.cancel(reason);
					cleanup();
				}
			},
			{ highWaterMark: 0 }
		),
		{ status: response.status, headers: response.headers }
	);
}
