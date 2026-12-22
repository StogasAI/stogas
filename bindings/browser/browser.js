import {
	EvidenceVerifier,
	EvidenceSnapshot,
	EncryptedSetup,
	EncryptedSession,
	EncryptedRequest,
	ResponseReceipt,
	inspect_snp_report,
	request_digest,
	response_digest,
	stream_response,
	transport_configuration
} from '../../pkg/browser/stogas.js';
import { createTransportClass, onionHost } from '../shared/transport.js';

export {
	default,
	EvidenceVerifier,
	EvidenceSnapshot,
	EncryptedSetup,
	EncryptedSession,
	EncryptedRequest,
	ResponseReceipt,
	inspect_snp_report,
	request_digest,
	response_digest,
	stream_response
} from '../../pkg/browser/stogas.js';

// A page served from an onion address reaches every origin through Tor, so its transports are
// proxied unless their options say otherwise.
function onOnionAddress() {
	try {
		return onionHost(globalThis.location?.hostname);
	} catch {
		// Deno throws when a script started without --location reads its location.
		return false;
	}
}

export const StogasTransport = createTransportClass({
	EvidenceVerifier,
	EncryptedSetup,
	transport_configuration,
	proxied: onOnionAddress()
});
