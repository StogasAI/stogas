import wasmModule from '../../target/operator/stogas_bg.wasm';
import {
	initSync,
	EvidenceVerifier,
	verify_signature,
	join_signature,
	prepare_rekor_submission
} from '../../target/operator/stogas.js';
import { verify_build_attestation } from '../../packages/sigstore/bindings/worker/worker.js';
import fixtures from './operator-fixtures.js';

initSync({ module: wasmModule });

const bytes = (hex) => Uint8Array.from(hex.match(/../g), (part) => Number.parseInt(part, 16));
const base64 = (value) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const rejects = (operation) => {
	try {
		operation();
		return false;
	} catch {
		return true;
	}
};

// Operator primitives in the Workers runtime that runs them, and the Sigstore
// package beside them. Nothing here holds a signing private key.
export default {
	async fetch() {
		const { signing, signed, root, manifest, sigstore, alteredSigstore, attestation } = fixtures;
		const message = bytes(signing.message);
		const text = new TextEncoder().encode(signed.message);
		verify_signature(signed.public_key, text, signed.signature);
		const { mldsa87, ecdsa_p384, ed448, slhdsa_sha2_256s } = signed.signature;
		// The four parts that remote keys returned join into the signature of a document.
		const parts = [mldsa87, ecdsa_p384, ed448, slhdsa_sha2_256s].map(base64);
		const joined = join_signature(signed.public_key, text, ...parts);
		const { slhdsa_sha2_256s: _, ...withoutLastPart } = signed.signature;
		// A Rekor key's signature over the document's SHA-256 becomes its exact submission.
		const rekorKey = bytes(signing.rekor_spki);
		const rekorSignature = bytes(signing.rekor_signature);
		const submission = JSON.parse(prepare_rekor_submission(message, rekorKey, rekorSignature));
		const otherDocument = rejects(() =>
			prepare_rekor_submission(message.subarray(1), rekorKey, rekorSignature)
		);
		const verifier = new EvidenceVerifier('staging', root);
		const encoded = (value) => new TextEncoder().encode(JSON.stringify(value));
		const altered = structuredClone(manifest);
		altered.document.generation++;
		const changedProof = JSON.parse(attestation.bundle);
		const proof = changedProof.verificationMaterial.tlogEntries[0].inclusionProof;
		proof.hashes[0] = `${proof.hashes[0].startsWith('A') ? 'B' : 'A'}${proof.hashes[0].slice(1)}`;
		const sigstoreFiles = JSON.stringify(sigstore);
		const attested = (bundle) =>
			verify_build_attestation(
				new TextEncoder().encode(bundle),
				attestation.subjects,
				attestation.policy,
				attestation.trustedRoot
			);
		try {
			return Response.json({
				joined,
				wrongMessage: rejects(() => verify_signature(signed.public_key, message, signed.signature)),
				missingPart: rejects(() => verify_signature(signed.public_key, text, withoutLastPart)),
				swappedPart: rejects(() =>
					join_signature(signed.public_key, text, parts[0], parts[1], parts[1], parts[3])
				),
				unknownField: rejects(() =>
					verify_signature({ ...signed.public_key, rsa: '' }, text, signed.signature)
				),
				rekorSignature: submission.hashedRekordRequestV002.signature.content,
				digest: submission.hashedRekordRequestV002.digest,
				otherDocument,
				manifestKey: verifier.verify_key_manifest(encoded(manifest), sigstoreFiles).active_key
					.key_id,
				alteredManifest: rejects(() =>
					verifier.verify_key_manifest(encoded(altered), sigstoreFiles)
				),
				unsignedSigstore: rejects(() =>
					verifier.verify_key_manifest(encoded(manifest), JSON.stringify(alteredSigstore))
				),
				attestedSubjects: attested(attestation.bundle).subjects.length,
				changedInclusion: rejects(() => attested(JSON.stringify(changedProof)))
			});
		} finally {
			verifier.free();
		}
	}
};
