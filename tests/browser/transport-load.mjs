// Real production Wasm request objects and Fetch scheduling, with a synthetic
// prepared peer. Both endpoints run here; this excludes WAN and fresh SNP quotes.
import { SessionTransport } from '../../bindings/shared/session-transport.js';
import { SESSION_CONTENT_TYPE } from '../../bindings/shared/channel-http.js';

const encode = (value) => new TextEncoder().encode(value);
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Every runtime runs these, in browsers and in Node, Bun and Deno.
export const LOAD_SCENARIOS = {
	'carry a thousand requests at once in one session': {
		connections: 1,
		concurrency: 1_000,
		requests: 1_200,
		ackDelayMs: 2
	},
	'stream many small records to slow readers': {
		connections: 4,
		concurrency: 32,
		requests: 96,
		stream: true,
		responseBytes: 131072,
		recordBytes: 256,
		slowReaderMs: 1
	},
	'cancel after the acknowledgement': {
		connections: 1,
		concurrency: 16,
		requests: 64,
		providerDelayMs: 2,
		cancelEvery: 3
	},
	'send again what a draining gateway refused': {
		connections: 1,
		concurrency: 16,
		requests: 96,
		responseBytes: 131072,
		slowReaderMs: 2,
		drainAfter: 8
	}
};

export async function runLoad(
	api,
	{
		connections = 1,
		concurrency = 4,
		requests = 128,
		requestBytes = 4096,
		responseBytes = 4096,
		recordBytes = 65_515,
		ackDelayMs = 0,
		providerDelayMs = 0,
		slowReaderMs = 0,
		stream = false,
		cancelEvery = 0,
		drainAfter = 0
	} = {}
) {
	const peers = new Map();
	// Vary server fragmentation without changing the real client record codec.
	if (!Number.isInteger(recordBytes) || recordBytes < 1 || recordBytes > 65_515)
		throw new RangeError('recordBytes exceeds the encrypted record bound');
	const counts = {
		setups: 0,
		freed: 0,
		dispatched: 0,
		responsesFreed: 0,
		closes: 0,
		acknowledged: 0,
		completed: 0,
		cancelled: 0,
		refused: 0,
		peakRequests: 0
	};
	let active = 0;
	const payload = JSON.stringify({ input: 'q'.repeat(requestBytes), stream });
	const data = encode(
		stream
			? `data: ${JSON.stringify({ choices: [{ delta: { content: 'r'.repeat(responseBytes) } }] })}\n\ndata: [DONE]\n\n`
			: JSON.stringify({ output: 'r'.repeat(responseBytes) })
	);
	const contentType = stream ? 'text/event-stream' : 'application/json';
	const refusal = encode('{"error":"gateway_draining"}');
	let firstNodeRequests = 0;
	class Setup {
		hello = new Uint8Array([1]);
		read() {
			return { bootPath: '/ledger/boots/test.json', free() {} };
		}
		complete() {
			const channel = new api.TestChannel();
			const node = `test-${counts.setups++}`;
			peers.set(node, channel);
			return {
				node_id: node,
				idle_seconds: 600,
				request: () => channel.request(),
				close: () => channel.close(),
				free() {
					channel.free();
					peers.delete(node);
					counts.freed++;
				}
			};
		}
		free() {}
	}
	const transport = new SessionTransport({
		Setup,
		connections,
		environment: 'staging',
		endpoint: 'https://fixture.example/v1/session',
		evidence: {
			check: (use) => use(undefined),
			keepRecent: async () => {},
			prepare: async () => {},
			boot: async () => new Uint8Array()
		},
		async fetch(_url, options) {
			if (options.body instanceof Uint8Array)
				return new Response(new Uint8Array([1]), {
					headers: { 'content-type': SESSION_CONTENT_TYPE }
				});
			if (new Headers(options.headers).has('authorization'))
				throw new Error('outer credential leak');
			const nodeID = new Headers(options.headers).get('stogas-node-id');
			const peer = peers.get(nodeID);
			const response = peer.accept(new Uint8Array(await options.body.arrayBuffer()));
			if (response.close) counts.closes++;
			else {
				counts.dispatched++;
				if (response.request_bytes !== encode(payload).length) {
					const actual = response.request_bytes;
					response.free();
					counts.responsesFreed++;
					throw new Error(`upload mismatch: ${actual} != ${encode(payload).length}`);
				}
			}
			// The first gateway drains after drainAfter requests. It refuses each later
			// request without processing it, and the client resends it elsewhere.
			const refused =
				!response.close &&
				drainAfter > 0 &&
				nodeID === 'test-0' &&
				++firstNodeRequests > drainAfter;
			if (refused) counts.refused++;
			const [metadata, body] = refused
				? [{ status: 503, headers: { 'retry-after': '1' }, refused }, refusal]
				: response.close
					? [{ status: 204, headers: {} }, data]
					: [{ status: 200, headers: { 'content-type': contentType } }, data];
			let closed = false,
				phase = 0,
				offset = 0;
			const finish = () => {
				if (!closed) {
					closed = true;
					response.free();
					counts.responsesFreed++;
				}
			};
			return new Response(
				new ReadableStream({
					async pull(controller) {
						try {
							if (phase === 0) {
								phase++;
								if (ackDelayMs) await delay(ackDelayMs);
								if (!closed) controller.enqueue(response.seal(4, new Uint8Array()));
							} else if (phase === 1) {
								phase++;
								if (providerDelayMs) await delay(providerDelayMs);
								if (!closed) controller.enqueue(response.seal(1, encode(JSON.stringify(metadata))));
							} else if (!response.close && offset < body.length) {
								const end = Math.min(offset + recordBytes, body.length);
								controller.enqueue(response.seal(2, body.subarray(offset, end)));
								offset = end;
							} else {
								controller.enqueue(response.seal(3, new Uint8Array()));
								controller.close();
								finish();
							}
						} catch (error) {
							controller.error(error);
							finish();
						}
					},
					cancel: finish
				}),
				{ headers: { 'content-type': SESSION_CONTENT_TYPE } }
			);
		}
	});
	const latencies = [];
	const failures = [];
	let next = 0;
	const start = performance.now();
	// A stalled run reports its counts and the last phase of each unfinished request.
	const phases = new Map();
	let stage = 'sending';
	globalThis.transportLoadProgress = () => {
		const unfinished = {};
		for (const phase of phases.values()) unfinished[phase] = (unfinished[phase] ?? 0) + 1;
		return { stage, ...counts, active, started: Math.min(next, requests), unfinished };
	};
	try {
		await Promise.all(
			Array.from({ length: concurrency }, async () => {
				for (;;) {
					const number = next++;
					if (number >= requests) return;
					const started = performance.now();
					const controller = new AbortController();
					const cancelling = cancelEvery > 0 && number % cancelEvery === 0;
					active++;
					counts.peakRequests = Math.max(active, counts.peakRequests);
					phases.set(number, 'queued');
					try {
						const response = await transport.send(
							new Request('https://fixture.example/v1/chat/completions', {
								method: 'POST',
								body: payload,
								signal: controller.signal,
								headers: { authorization: 'Bearer private-test-key' }
							}),
							(phase) => {
								phases.set(number, phase);
								if (phase === 'acknowledged') {
									counts.acknowledged++;
									if (cancelling) controller.abort();
								}
							}
						);
						if (response.status !== 200) throw new Error(`HTTP ${response.status}`);
						phases.set(number, 'reading');
						const reader = response.body.getReader();
						let size = 0;
						try {
							for (;;) {
								const chunk = await reader.read();
								if (chunk.done) break;
								size += chunk.value.length;
								if (slowReaderMs) await delay(slowReaderMs);
							}
						} finally {
							reader.releaseLock();
						}
						if (size !== data.length) throw new Error(`response bytes ${size} != ${data.length}`);
						if (cancelling) throw new Error('cancelled request completed');
						counts.completed++;
					} catch (error) {
						if (cancelling && controller.signal.aborted && error.submission === 'execution_unknown')
							counts.cancelled++;
						else
							failures.push(
								[error, error.cause, error.cause?.cause]
									.filter(Boolean)
									.map((value) => `${value.name}: ${value.message}\n${value.stack ?? ''}`)
									.join('\ncaused by: ')
							);
					} finally {
						phases.delete(number);
						active--;
						latencies.push(performance.now() - started);
					}
				}
			})
		);
	} finally {
		stage = 'closing';
		await transport.close();
		stage = 'closed';
	}
	const durationMs = performance.now() - start;
	latencies.sort((a, b) => a - b);
	if (
		counts.freed !== counts.setups ||
		peers.size ||
		counts.responsesFreed !== counts.dispatched + counts.closes
	)
		throw new Error(
			`retained fixture ownership: ${JSON.stringify(counts)}; failures: ${JSON.stringify(failures.slice(0, 2))}`
		);
	return {
		...counts,
		failures,
		durationMs,
		requestsPerSecond: (requests * 1000) / durationMs,
		p50Ms: latencies[Math.floor(latencies.length * 0.5)],
		p99Ms: latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.99))],
		maximumMs: latencies.at(-1)
	};
}
