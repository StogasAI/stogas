//! Saved receipts and request record proofs, checked against the archived boot that signed them.

use stogas_core::{
    evidence,
    log_batch::{self, Proof},
    receipt::{self, ContentDigest, ResponseDigest},
};
use wasm_bindgen::prelude::*;

use crate::evidence::{EvidenceVerifier, boot_archive, coded_error, verification_error};

#[wasm_bindgen(typescript_custom_section)]
const SAVED_STREAM: &str = r"
/** A saved stream's parts, as a receipt signs them and a request record commits them. */
export interface SavedStream {
    /** The response that the stream adds up to, as JSON. */
    response: Uint8Array;
    /**
     * The digest to check the stream with, as the response digest: that of the response, and for a
     * Responses stream also that of its events.
     */
    digest: Uint8Array;
    /** The stream's `stogas` object, as JSON, when its last event carries one. */
    stogas?: Uint8Array;
}
";

#[wasm_bindgen(js_class = EvidenceVerifier)]
impl EvidenceVerifier {
    /// Verify a saved `stogas` object, salts included, under the archived boot that its receipt
    /// names. Each digest comes from `request_digest`, `response_digest` or `stream_response`, or
    /// is empty to leave that side unchecked. This establishes neither current authorization nor
    /// when inference ran.
    ///
    /// # Errors
    /// Rejects an archive that fails historical appraisal, another boot's receipt, changed
    /// content or metadata, a checked side without its salt and a failed signature.
    pub fn verify_receipt_archive(
        &self,
        archive: &[u8],
        evidence: &[u8],
        stogas: &[u8],
        request_digest: &[u8],
        response_digest: &[u8],
    ) -> Result<JsValue, JsValue> {
        let request = given_request_digest(request_digest)?;
        let response = given_response_digest(response_digest)?;
        let boot = self.archived_boot(archive, evidence)?;
        let verified = receipt::verify_metadata(stogas, &boot, request.as_ref(), response.as_ref())
            .map_err(content_error)?;
        Ok(super::to_js_value(&verified.receipt)?)
    }

    /// Verify a request record's proof under the archived boot that its batch names. It does not show
    /// that analytics holds every row the batch counts.
    ///
    /// # Errors
    /// Rejects a row that does not reach its batch's root, before the archive is read, then an
    /// archive that fails historical appraisal, another boot's batch and a failed signature.
    pub fn verify_log_proof_archive(
        &self,
        archive: &[u8],
        evidence: &[u8],
        proof: &[u8],
    ) -> Result<JsValue, JsValue> {
        Ok(super::to_js_value(
            &self.verified_row(archive, evidence, proof)?,
        )?)
    }

    /// Verify a request record's proof as `verify_log_proof_archive` does, then check content
    /// against the commitments that the record holds. `salts` is a JSON object with the hex salt of
    /// each side to check, such as the `salts` of a response's `stogas` object or of a file that
    /// `stogas verify record --share` wrote. Each digest comes from `request_digest`,
    /// `response_digest` or `stream_response`, or is empty to leave that side unchecked.
    ///
    /// # Errors
    /// Rejects what `verify_log_proof_archive` rejects, then a record without commitments, a
    /// checked side without its salt and changed content.
    pub fn verify_log_content_archive(
        &self,
        archive: &[u8],
        evidence: &[u8],
        proof: &[u8],
        salts: &[u8],
        request_digest: &[u8],
        response_digest: &[u8],
    ) -> Result<JsValue, JsValue> {
        let request = given_request_digest(request_digest)?;
        let response = given_response_digest(response_digest)?;
        let salts: receipt::Salts = serde_json::from_slice(salts).map_err(|_| {
            coded_error(
                "salts must be a JSON object with a request or a response salt",
                "invalid_operation",
            )
        })?;
        let row = self.verified_row(archive, evidence, proof)?;
        row.verify_content(request.as_ref(), response.as_ref(), &salts)
            .map_err(log_error)?;
        Ok(super::to_js_value(&row)?)
    }

    fn verified_row(
        &self,
        archive: &[u8],
        evidence: &[u8],
        proof: &[u8],
    ) -> Result<log_batch::VerifiedRow, JsValue> {
        let proof = Proof::parse(proof).map_err(log_error)?;
        proof.verify_inclusion().map_err(log_error)?;
        let boot = self.archived_boot(archive, evidence)?;
        proof.verify(&boot).map_err(log_error)
    }

    fn archived_boot(
        &self,
        archive: &[u8],
        evidence: &[u8],
    ) -> Result<evidence::boot::VerifiedBoot, JsValue> {
        self.core
            .verify_boot_archive(&boot_archive(archive)?, evidence, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))
    }
}

/// SHA-512 of a request as its receipt signs it: the RFC 8785 form of the body without its
/// top-level `encryption_keys`.
///
/// # Errors
/// Rejects anything but one JSON object without duplicate keys and with exact integers.
#[wasm_bindgen]
pub fn request_digest(body: &[u8]) -> Result<Vec<u8>, JsValue> {
    receipt::request_digest(body)
        .map(Vec::from)
        .map_err(|error| content_error(error.into()))
}

/// SHA-512 of a buffered response as its receipt signs it: the RFC 8785 form of the body without
/// its top-level `stogas` object.
///
/// # Errors
/// Rejects anything but one JSON object without duplicate keys and with exact integers.
#[wasm_bindgen]
pub fn response_digest(body: &[u8]) -> Result<Vec<u8>, JsValue> {
    receipt::response_digest(body)
        .map(Vec::from)
        .map_err(|error| content_error(error.into()))
}

/// The response that a complete saved stream adds up to, its digest, and the stream's `stogas`
/// object when it carries one.
///
/// # Errors
/// Rejects incomplete or malformed streams.
#[wasm_bindgen(unchecked_return_type = "SavedStream")]
pub fn stream_response(stream: &[u8]) -> Result<JsValue, JsValue> {
    let (content, stogas) = match receipt::stream_response(stream) {
        Ok((content, stogas)) => (content, Some(stogas)),
        // A request record can commit the response of a stream without a receipt.
        Err(error) => (
            receipt::stream_content(stream).map_err(|_| content_error(error))?,
            None,
        ),
    };
    let digest = content
        .digest()
        .map_err(|error| content_error(error.into()))?;
    let response = serde_json::to_vec(&content.response)
        .map_err(|_| content_error(receipt::Error::Invalid))?;
    let saved = js_sys::Object::new();
    for (name, bytes) in [
        ("response", Some(response)),
        ("digest", Some(digest.to_bytes())),
        ("stogas", stogas),
    ]
    .into_iter()
    .filter_map(|(name, bytes)| Some((name, bytes?)))
    {
        // Fixed own properties on a newly constructed object.
        let _ = js_sys::Reflect::set(
            &saved,
            &JsValue::from_str(name),
            &js_sys::Uint8Array::from(bytes.as_slice()),
        );
    }
    Ok(saved.into())
}

#[allow(clippy::needless_pass_by_value)]
fn log_error(error: log_batch::Error) -> JsValue {
    coded_error(&error.to_string(), error.code())
}

#[allow(clippy::needless_pass_by_value)]
fn content_error(error: receipt::Error) -> JsValue {
    coded_error(&error.to_string(), error.code())
}

/// The request's digest, or `None` when the caller leaves the request unchecked.
fn given_request_digest(bytes: &[u8]) -> Result<Option<ContentDigest>, JsValue> {
    if bytes.is_empty() {
        return Ok(None);
    }
    ContentDigest::try_from(bytes).map(Some).map_err(|_| {
        coded_error(
            "request digest must be 64 bytes or empty",
            "invalid_operation",
        )
    })
}

/// The response's digest, or `None` when the caller leaves the response unchecked.
fn given_response_digest(bytes: &[u8]) -> Result<Option<ResponseDigest>, JsValue> {
    if bytes.is_empty() {
        return Ok(None);
    }
    ResponseDigest::from_bytes(bytes).map(Some).ok_or_else(|| {
        coded_error(
            "response digest must be 64 bytes, 128 for a Responses stream, or empty",
            "invalid_operation",
        )
    })
}
