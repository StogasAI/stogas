//! Publication primitives for remote signers; no network or stored keys.

use js_sys::{Object, Reflect, Uint8Array};
use stogas_core::signing;
use wasm_bindgen::prelude::*;

/// Verify a composite ML-DSA-87 and ECDSA P-384 signature with a DER public key.
///
/// # Errors
/// Rejects other algorithms, malformed encodings or a signature mismatch.
#[wasm_bindgen]
pub fn verify_composite_signature(
    public_key_spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), JsError> {
    if message.len() > stogas_core::MAX_INPUT_BYTES {
        return Err(JsError::new("signature message exceeds the input limit"));
    }
    let key = signing::public_key_from_spki(public_key_spki).map_err(error)?;
    signing::verify(key, message, signature).map_err(error)
}

/// Prepare composite signing by two remote component keys: ML-DSA-87 signs
/// `mldsa_mu`, and ECDSA P-384 signs `ecdsa_digest` as a SHA-384 digest that it does not hash
/// again. `join_composite_signature` makes the signature from the two results.
///
/// # Errors
/// Rejects malformed public keys and oversized messages.
#[wasm_bindgen(unchecked_return_type = "{ mldsa_mu: Uint8Array; ecdsa_digest: Uint8Array }")]
pub fn composite_signing_input(public_key_spki: &[u8], message: &[u8]) -> Result<JsValue, JsError> {
    let key = signing::public_key_from_spki(public_key_spki).map_err(error)?;
    let input = signing::remote_signing_input(key, message).map_err(error)?;
    let output = Object::new();
    for (name, value) in [
        ("mldsa_mu", input.mldsa_mu.as_slice()),
        ("ecdsa_digest", input.ecdsa_digest.as_slice()),
    ] {
        Reflect::set(&output, &name.into(), &Uint8Array::from(value))
            .map_err(|_| JsError::new("signing input could not be returned"))?;
    }
    Ok(output.into())
}

/// Join the two remote component signatures of `composite_signing_input` into one composite
/// signature, with the ECDSA part as DER in its lower `s` form, and verify the result.
///
/// # Errors
/// Rejects malformed keys and component signatures, and a result that does not verify.
#[wasm_bindgen]
pub fn join_composite_signature(
    public_key_spki: &[u8],
    message: &[u8],
    mldsa_signature: &[u8],
    ecdsa_signature: &[u8],
) -> Result<Vec<u8>, JsError> {
    let key = signing::public_key_from_spki(public_key_spki).map_err(error)?;
    signing::join_remote_signature(key, message, mldsa_signature, ecdsa_signature).map_err(error)
}

/// Prepare the Rekor v2 request that logs exact signed bytes under the `submitter` P-256
/// `SubjectPublicKeyInfo` DER, from a DER ECDSA signature over their SHA-256 that a
/// non-exportable key made. The signed document's own signature remains independently
/// mandatory.
///
/// # Errors
/// Rejects oversized input, other keys and signatures that do not verify.
#[wasm_bindgen]
pub fn prepare_rekor_submission(
    signed_document: &[u8],
    submitter: &[u8],
    signature: &[u8],
) -> Result<String, JsError> {
    stogas_sigstore::prepare_document_submission(signed_document, submitter, signature)
        .map_err(|error| JsError::new(&error.to_string()))
}

/// Verify that the `submitter` P-256 `SubjectPublicKeyInfo` DER logged exact signed bytes,
/// and return the log time in Unix seconds. Sigstore's keys come from the given TUF files. This
/// does not establish document authorship, nor check a Rekor v2 entry against the root's Rekor
/// v2 scope, outside which clients reject it.
///
/// # Errors
/// Rejects invalid Sigstore files, malformed proofs, changed documents, other submitters and
/// invalid log signatures.
#[wasm_bindgen]
pub fn verify_rekor_document_inclusion(
    bundle: &[u8],
    signed_document: &[u8],
    submitter: &[u8],
    sigstore_files_json: &str,
) -> Result<f64, JsError> {
    let sigstore = super::verified_sigstore(sigstore_files_json)?;
    let time = stogas_sigstore::verify_rekor_document_inclusion(
        sigstore.trusted_root(),
        bundle,
        signed_document,
        submitter,
    )
    .map_err(|error| JsError::new(&error.to_string()))?
    .time;
    // JavaScript numbers represent every whole number below 2^53 exactly.
    if time >= 1 << 53 {
        return Err(JsError::new("Rekor log time is out of range"));
    }
    #[allow(clippy::cast_precision_loss)]
    Ok(time as f64)
}

fn error(error: signing::Error) -> JsError {
    JsError::new(&error.to_string())
}
