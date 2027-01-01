import { readFileSync } from 'node:fs';
import { open } from 'node:fs/promises';
import {
	initSync,
	EvidenceVerifier,
	EncryptedSetup,
	boot_archive_path,
	transport_configuration
} from '../../pkg/browser/stogas.js';
import { createTransportClass } from '../shared/transport.js';

const wasm = readFileSync(new URL('../../pkg/browser/stogas_bg.wasm', import.meta.url));
initSync({ module: wasm });

// Node, Bun and Deno load this entry. Their workloads read a token file or the environment.
const platform = {
	// At most `limit` bytes, so that a wrong path, such as a device, cannot fill memory.
	async readFile(path, limit) {
		const file = await open(path, 'r');
		try {
			const bytes = new Uint8Array(limit);
			let size = 0;
			while (size < limit) {
				const { bytesRead } = await file.read(bytes, size, limit - size, null);
				if (bytesRead === 0) break;
				size += bytesRead;
			}
			return bytes.subarray(0, size);
		} finally {
			await file.close();
		}
	},
	variable: (name) => globalThis.process?.env[name]
};

export const StogasTransport = createTransportClass({
	EvidenceVerifier,
	EncryptedSetup,
	boot_archive_path,
	transport_configuration,
	platform
});

export {
	EvidenceVerifier,
	EvidenceSnapshot,
	request_digest,
	response_digest,
	stream_response
} from '../../pkg/browser/stogas.js';

export {
	EncryptedSetup,
	SetupAnswer,
	EncryptedSession,
	EncryptedRequest,
	ResponseReceipt
} from '../../pkg/browser/stogas.js';
