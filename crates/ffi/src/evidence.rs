//! Offline evidence ownership for C and Go. Network retrieval belongs to the caller.

use super::{AbiError, input_slice, response_coded};
use serde::Deserialize;
use std::{
    ffi::c_char,
    sync::{Arc, Mutex},
};
use stogas_core::{
    authority::{Environment, RootKey},
    evidence,
    receipt::{ContentDigest, ResponseDigest, canonical::DIGEST_BYTES},
};

mod history;
pub use history::*;

/// Offline verifier and learned root/vendor revocations.
pub struct StogasEvidence {
    core: Mutex<evidence::Verifier>,
}

/// Immutable verified evidence, independent of the verifier handle's lifetime.
pub struct StogasEvidenceSnapshot {
    core: Arc<evidence::Snapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    environment: Environment,
    /// A caller-owned offline trust seed; never read from downloaded evidence.
    root: Option<RootKey>,
    /// The caller's own requirements, which every gateway's hardware report must also meet.
    requirements: Option<evidence::Requirements>,
}

/// Construct an offline evidence verifier. Omitting `root` selects the compiled Stogas root.
///
/// # Safety
/// Input must address its declared readable length; output must be writable. A successful
/// handle must be freed once, after concurrent operations finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_new(
    configuration: *const u8,
    configuration_len: usize,
    output: *mut *mut StogasEvidence,
) -> *mut c_char {
    response_coded(|| {
        if output.is_null() {
            return Err("evidence output pointer is null".to_owned().into());
        }
        // SAFETY: the caller provides a writable output pointer.
        unsafe { output.write(std::ptr::null_mut()) };
        // SAFETY: the caller owns these readable bytes for the call.
        let bytes =
            unsafe { input_slice(configuration, configuration_len, 64 * 1024, "configuration")? };
        let config: Configuration = serde_json::from_slice(bytes)
            .map_err(|_| "invalid evidence configuration".to_owned())?;
        let mut core = match config.root {
            Some(root) => evidence::Verifier::new(config.environment, root)?,
            None => evidence::Verifier::stogas(config.environment)?,
        };
        if let Some(requirements) = config.requirements {
            core.require(requirements)?;
        }
        // SAFETY: output was checked above. Ownership passes only after successful construction.
        unsafe {
            output.write(Box::into_raw(Box::new(StogasEvidence {
                core: Mutex::new(core),
            })));
        };
        Ok(())
    })
}

/// # Safety
/// Handle must be null or live, with no concurrent operation, and freed only once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_free(handle: *mut StogasEvidence) {
    if !handle.is_null() {
        // SAFETY: the caller returns exclusive ownership exactly once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Verify a complete candidate and return an owned snapshot plus its public summary.
/// Authenticated revocations remain learned even when the candidate fails.
///
/// # Safety
/// Handle must be live; input must address its readable length; output must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_refresh(
    handle: *const StogasEvidence,
    evidence: *const u8,
    evidence_len: usize,
    now_unix_ms: i64,
    output: *mut *mut StogasEvidenceSnapshot,
) -> *mut c_char {
    response_coded(|| {
        if output.is_null() {
            return Err("snapshot output pointer is null".to_owned().into());
        }
        // SAFETY: the caller provides writable output and a live handle.
        unsafe { output.write(std::ptr::null_mut()) };
        // SAFETY: caller keeps the handle alive for this synchronous operation.
        let handle =
            unsafe { handle.as_ref() }.ok_or_else(|| "evidence handle is null".to_owned())?;
        // SAFETY: the caller owns readable bytes; the bound is checked before constructing a slice.
        let bytes = unsafe {
            input_slice(
                evidence,
                evidence_len,
                stogas_core::MAX_INPUT_BYTES,
                "evidence",
            )?
        };
        let mut verifier = handle
            .core
            .lock()
            .map_err(|_| "evidence lock is poisoned".to_owned())?;
        let core = verifier.refresh(bytes, now_unix_ms)?;
        drop(verifier);
        let summary = core.summary();
        // SAFETY: output was validated and takes ownership only on success.
        unsafe { output.write(Box::into_raw(Box::new(StogasEvidenceSnapshot { core }))) };
        Ok(summary)
    })
}

/// # Safety
/// Handle must be null or live, with no concurrent operation, and freed only once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_snapshot_free(handle: *mut StogasEvidenceSnapshot) {
    if !handle.is_null() {
        // SAFETY: the caller returns exclusive ownership exactly once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

unsafe fn snapshot<'a>(
    handle: *const StogasEvidenceSnapshot,
) -> Result<&'a evidence::Snapshot, AbiError> {
    // SAFETY: public ABI requires a live handle throughout the synchronous operation.
    unsafe { handle.as_ref() }
        .map(|handle| handle.core.as_ref())
        .ok_or_else(|| "evidence snapshot is null".to_owned().into())
}

/// Verify a boot report against the caller's one-use challenge; returns authenticated identity.
/// Gateway builds only: a booting gateway checks its own registration quote.
///
/// # Safety
/// Snapshot must be live. Every input must address its declared readable length.
#[cfg(feature = "gateway")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_verify_registration(
    handle: *const StogasEvidenceSnapshot,
    document: *const u8,
    document_len: usize,
    challenge: *const u8,
    challenge_len: usize,
    now_unix_ms: i64,
) -> *mut c_char {
    response_coded(|| {
        // SAFETY: callers own every input and the snapshot through this operation.
        let (snapshot, document, challenge) = unsafe {
            (
                snapshot(handle)?,
                input_slice(
                    document,
                    document_len,
                    stogas_core::attestation::evidence::MAX_EVIDENCE_BYTES,
                    "boot",
                )?,
                input_slice(challenge, challenge_len, 32, "challenge")?,
            )
        };
        let challenge = challenge
            .try_into()
            .map_err(|_| "challenge must be 32 bytes".to_owned())?;
        Ok(snapshot
            .verify_registration(document, challenge, now_unix_ms)?
            .summary())
    })
}

/// Verify exact logged boot bytes against the current evidence.
///
/// # Safety
/// Snapshot must be live. Every input must address its declared readable length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_verify_logged_boot(
    handle: *const StogasEvidenceSnapshot,
    document: *const u8,
    document_len: usize,
    inclusion: *const u8,
    inclusion_len: usize,
    now_unix_ms: i64,
) -> *mut c_char {
    response_coded(|| {
        // SAFETY: callers own every input and the snapshot through this operation.
        let (snapshot, document, inclusion) = unsafe {
            (
                snapshot(handle)?,
                input_slice(
                    document,
                    document_len,
                    stogas_core::attestation::evidence::MAX_EVIDENCE_BYTES,
                    "boot",
                )?,
                input_slice(
                    inclusion,
                    inclusion_len,
                    stogas_core::attestation::evidence::MAX_EVIDENCE_BYTES,
                    "inclusion",
                )?,
            )
        };
        Ok(snapshot
            .verify_logged_boot(document, inclusion, now_unix_ms)?
            .summary())
    })
}

/// Verify a complete Stogas metadata bag, salts included, against locally computed content digests.
///
/// Compute each digest with `stogas_receipt_request_digest`, `stogas_receipt_response_digest` or
/// a stream content reader. Each is 64 bytes, a Responses stream's is 128, and an empty one leaves
/// its side unchecked.
///
/// The boot is appraised against this snapshot at the caller's trusted clock.
/// The single signature covers content and canonical metadata, not inference time.
///
/// # Safety
/// Snapshot must be live. Every input must address its declared readable length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_evidence_verify_receipt(
    handle: *const StogasEvidenceSnapshot,
    document: *const u8,
    document_len: usize,
    inclusion: *const u8,
    inclusion_len: usize,
    receipt: *const u8,
    receipt_len: usize,
    request_digest: *const u8,
    request_digest_len: usize,
    response_digest: *const u8,
    response_digest_len: usize,
    now_unix_ms: i64,
) -> *mut c_char {
    use stogas_core::attestation::evidence::MAX_EVIDENCE_BYTES;
    response_coded(|| {
        // SAFETY: callers retain all slices and the snapshot through this synchronous call.
        let (snapshot, document, inclusion, receipt, request, response) = unsafe {
            (
                snapshot(handle)?,
                input_slice(document, document_len, MAX_EVIDENCE_BYTES, "boot")?,
                input_slice(inclusion, inclusion_len, MAX_EVIDENCE_BYTES, "inclusion")?,
                input_slice(
                    receipt,
                    receipt_len,
                    stogas_core::receipt::MAX_METADATA_BYTES,
                    "receipt",
                )?,
                input_slice(
                    request_digest,
                    request_digest_len,
                    DIGEST_BYTES,
                    "request digest",
                )?,
                input_slice(
                    response_digest,
                    response_digest_len,
                    2 * DIGEST_BYTES,
                    "response digest",
                )?,
            )
        };
        let request = given_request_digest(request)?;
        let response = given_response_digest(response)?;
        let boot = snapshot.verify_logged_boot(document, inclusion, now_unix_ms)?;
        Ok(stogas_core::receipt::verify_metadata(
            receipt,
            &boot,
            request.as_ref(),
            response.as_ref(),
        )?
        .receipt)
    })
}

/// The request's digest, or `None` when the caller leaves the request unchecked.
fn given_request_digest(bytes: &[u8]) -> Result<Option<ContentDigest>, AbiError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    bytes
        .try_into()
        .map(Some)
        .map_err(|_| "request digest must be 64 bytes or empty".to_owned().into())
}

/// The response's digest, or `None` when the caller leaves the response unchecked.
fn given_response_digest(bytes: &[u8]) -> Result<Option<ResponseDigest>, AbiError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    ResponseDigest::from_bytes(bytes).map(Some).ok_or_else(|| {
        "response digest must be 64 bytes, 128 for a Responses stream, or empty"
            .to_owned()
            .into()
    })
}

#[cfg(test)]
mod tests;
