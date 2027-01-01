//! Registration, sealing, release and publication checks for the operator build
//! used by Stogas's own services and CLI. Customer packages never enable it.
use stogas_core::{
    authority::{SigstoreFiles, VerifiedSigstore},
    secret_release,
};
use wasm_bindgen::prelude::*;

use super::{parse_unix_ms, to_js_value, verified_sigstore};

/// Report whether this artifact contains the private staging provenance policy.
#[wasm_bindgen(js_name = verifierSupportsStagingProvenance)]
#[must_use]
#[expect(
    clippy::missing_const_for_fn,
    reason = "wasm-bindgen rejects const exported functions"
)]
pub fn verifier_supports_staging_provenance() -> bool {
    cfg!(feature = "staging")
}

/// Verify a production SDK release's build proofs from GitHub and GitLab and its root-authorized
/// Stogas signature with Sigstore's keys from the given TUF files.
///
/// # Errors
/// Rejects invalid Sigstore files, release identity, build provenance, signing authority or
/// publication time.
#[wasm_bindgen]
pub fn verify_sdk_release(
    manifest: &[u8],
    github_attestation: &[u8],
    gitlab_attestation: &[u8],
    qualification: &[u8],
    signature: &[u8],
    sigstore_files_json: &str,
) -> Result<(), JsError> {
    let sigstore = verified_sigstore(sigstore_files_json)?;
    stogas_core::sdk_release::verify(
        manifest,
        github_attestation,
        gitlab_attestation,
        qualification,
        signature,
        &sigstore,
    )
    .map(drop)
    .map_err(|error| JsError::new(&error.to_string()))
}

/// Verify a production SDK release's build proofs from GitHub and GitLab with Sigstore's keys
/// from the given TUF files, as Stogas does before it signs the release.
///
/// # Errors
/// Rejects invalid Sigstore files, release identity or build provenance.
#[wasm_bindgen]
pub fn verify_sdk_builds(
    manifest: &[u8],
    github_attestation: &[u8],
    gitlab_attestation: &[u8],
    qualification: &[u8],
    sigstore_files_json: &str,
) -> Result<(), JsError> {
    let sigstore = verified_sigstore(sigstore_files_json)?;
    stogas_core::sdk_release::verify_builds(
        manifest,
        github_attestation,
        gitlab_attestation,
        qualification,
        &sigstore,
    )
    .map(drop)
    .map_err(|error| JsError::new(&error.to_string()))
}

/// Verify GitLab's build proof of a gateway release's manifest with Sigstore's keys from the given
/// TUF files, as Stogas does before it publishes the release.
///
/// # Errors
/// Rejects invalid Sigstore files, an invalid manifest, or a proof that does not name the manifest,
/// its tag and its commit.
#[wasm_bindgen]
pub fn verify_gateway_gitlab_build(
    manifest: &[u8],
    attestation: &[u8],
    sigstore_files_json: &str,
) -> Result<(), JsError> {
    let sigstore = verified_sigstore(sigstore_files_json)?;
    stogas_core::verify_gateway_gitlab_build(manifest, attestation, sigstore.trusted_root())
        .map_err(|error| JsError::new(&error.to_string()))
}

/// Verify GitLab's build proof of a catalog release's manifest with Sigstore's keys from the given
/// TUF files, as Stogas does before it lists the catalog in evidence.
///
/// # Errors
/// Rejects invalid Sigstore files, an invalid manifest, or a proof that does not name the manifest,
/// its tag and its commit.
#[wasm_bindgen]
pub fn verify_catalog_gitlab_build(
    manifest: &[u8],
    attestation: &[u8],
    sigstore_files_json: &str,
) -> Result<(), JsError> {
    let sigstore = verified_sigstore(sigstore_files_json)?;
    stogas_core::verify_catalog_gitlab_build(manifest, attestation, sigstore.trusted_root())
        .map_err(|error| JsError::new(&error.to_string()))
}

/// Seal one boot's provisioning envelope to the provisioning keys that its report attests.
///
/// # Errors
///
/// Returns a JavaScript error for an invalid key, digest or secret, or an encryption failure.
#[wasm_bindgen]
pub fn seal_boot_provisioning(
    public_key: &[u8],
    boot_sha512: &[u8],
    plaintext: &[u8],
) -> Result<JsValue, JsError> {
    let boot_sha512 = boot_sha512
        .try_into()
        .map_err(|_| JsError::new("boot digest must contain 64 bytes"))?;
    let sealed = secret_release::seal_provisioning(public_key, boot_sha512, plaintext)
        .map_err(|error| JsError::new(&error.to_string()))?;
    to_js_value(&sealed)
}

/// Check Sigstore files fetched for new evidence against Sigstore's current timestamp and
/// snapshot, and return their digest and versions.
///
/// # Errors
///
/// Returns a JavaScript error for malformed, unsigned, inconsistent or stale metadata.
#[wasm_bindgen]
pub fn verify_current_sigstore_files(
    files_json: &str,
    snapshot: &[u8],
    timestamp: &[u8],
    now_unix_ms: f64,
) -> Result<JsValue, JsError> {
    let files: SigstoreFiles = serde_json::from_str(files_json)
        .map_err(|error| JsError::new(&format!("invalid Sigstore files: {error}")))?;
    let verified = VerifiedSigstore::verify_current(
        &files,
        snapshot,
        timestamp,
        parse_unix_ms(now_unix_ms, "now_unix_ms")?,
    )
    .map_err(|error| JsError::new(&error.to_string()))?;
    to_js_value(&verified.summary())
}
