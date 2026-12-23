//! Publication primitives for remote signers; no network or stored keys.

use stogas_core::signing::{self, PublicKey, Signature};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const SIGNATURE: &str = r"
/** One signature of each algorithm in standard base64, with ECDSA as DER. */
export interface Signature {
    mldsa87: string;
    ecdsa_p384: string;
    ed448: string;
    slhdsa_sha2_256s: string;
}
";

/// Verify a signature with all four parts.
///
/// # Errors
/// Rejects malformed keys and parts, a missing part and any part that does not verify.
#[wasm_bindgen]
pub fn verify_signature(
    #[wasm_bindgen(unchecked_param_type = "PublicKey")] public_key: &JsValue,
    message: &[u8],
    #[wasm_bindgen(unchecked_param_type = "Signature")] signature: &JsValue,
) -> Result<(), JsValue> {
    if message.len() > stogas_core::MAX_INPUT_BYTES {
        return Err(js_sys::Error::new("signature message exceeds the input limit").into());
    }
    let public_key: PublicKey = super::from_js_value(public_key, "public key")?;
    let signature: Signature = super::from_js_value(signature, "signature")?;
    public_key
        .verify_lasting(message, &signature)
        .map_err(error)
}

/// Join the parts that four remote keys made of the same message into one signature, with the
/// lower `s` of ECDSA, and verify it.
///
/// # Errors
/// Rejects malformed keys and parts, and a result that does not verify.
#[wasm_bindgen(unchecked_return_type = "Signature")]
pub fn join_signature(
    #[wasm_bindgen(unchecked_param_type = "PublicKey")] public_key: &JsValue,
    message: &[u8],
    mldsa87: &[u8],
    ecdsa_p384: &[u8],
    ed448: &[u8],
    slhdsa_sha2_256s: &[u8],
) -> Result<JsValue, JsValue> {
    let public_key: PublicKey = super::from_js_value(public_key, "public key")?;
    let signature = public_key
        .join(message, mldsa87, ecdsa_p384, ed448, slhdsa_sha2_256s)
        .map_err(error)?;
    Ok(super::to_js_value(&signature)?)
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

fn error(error: signing::Error) -> JsValue {
    js_sys::Error::new(&error.to_string()).into()
}
