use std::sync::Arc;

use serde_json::json;
use stogas_core::{
    authority::RootKey,
    evidence::{self, BootArchive, Snapshot, VerificationCheck, boot::VerifiedBoot},
};
use wasm_bindgen::prelude::*;

/// Environment endpoints compiled into this artifact. Unsupported environments fail closed.
///
/// # Errors
/// Rejects environments absent from this build or failed output conversion.
#[wasm_bindgen]
pub fn transport_configuration(environment: &str) -> Result<JsValue, JsError> {
    let environment: stogas_core::authority::Environment =
        serde_json::from_value(json!(environment))
            .map_err(|_| JsError::new("unsupported verification environment"))?;
    super::to_js_value(&json!({
        "environment": environment,
        "evidence_origins": environment.evidence_origins(),
        "api_origin": environment.api_origin(),
        "app_origin": environment.app_origin()
    }))
}

#[wasm_bindgen(typescript_custom_section)]
const ROOT_KEY: &str = r#"
/**
 * The public key of each algorithm that a root signs with: the standard base64 of its DER
 * `SubjectPublicKeyInfo`, which is the text inside a PEM file.
 */
export interface PublicKey {
    mldsa87: string;
    ecdsa_p384: string;
    slhdsa_sha2_256s: string;
}

/** A root document, as an environment's root file gives it. */
export interface RootKey {
    key_id: string;
    public_key: PublicKey;
    rekor_public_key: string;
    /** Where the root's documents count in Rekor v2. */
    rekor_v2: { first_indexes: Record<string, number>; opened_from: string };
}

/** An AMD TCB. `fmc` is set for Turin alone. */
export interface TcbVersion {
    fmc?: number;
    bootloader: number;
    tee: number;
    snp: number;
    microcode: number;
}

/**
 * Processors that may run a gateway, and what each must report. A rule without a product, CPUID
 * or chip ID names every processor.
 */
export interface PlatformRequirement {
    product?: 'Milan' | 'Genoa' | 'Turin';
    cpuid_family?: number;
    cpuid_model?: number;
    cpuid_stepping?: number;
    chip_ids?: string[];
    /** Needs `product` or the CPUID family and model. */
    minimum_tcb?: TcbVersion;
    minimum_launch_tcb?: TcbVersion;
    /** As `major.minor.build`. */
    minimum_firmware_version?: string;
    permit_provisional_firmware?: boolean;
    required_platform_info_mask?: string;
    forbidden_platform_info_mask?: string;
    required_launch_mitigation_mask?: string;
    required_current_mitigation_mask?: string;
}

/**
 * Requirements of your own for every gateway's hardware report. An empty list or an absent
 * value requires nothing. Bytes are lowercase hexadecimal, and a mask is `0x` followed by 16
 * lowercase hexadecimal digits.
 */
export interface Requirements {
    measurements?: string[];
    host_data?: string;
    family_id?: string;
    image_id?: string;
    id_key_digests?: string[];
    author_key_digests?: string[];
    report_id?: string;
    report_id_ma?: string;
    vmpl?: number;
    minimum_guest_svn?: number;
    guest_policy?: {
        exact?: string;
        minimum_abi?: [number, number];
        require?: string;
        forbid?: string;
    };
    /** A report must meet one of these rules. */
    platforms?: PlatformRequirement[];
    signers?: ('vcek' | 'vlek')[];
    csp_ids?: string[];
}
"#;

/// Stateful offline verifier. The trust seed comes from local configuration, never the evidence.
#[wasm_bindgen(js_name = EvidenceVerifier)]
pub struct EvidenceVerifier {
    pub(crate) core: evidence::Verifier,
}

/// Owned immutable evidence for a connection or in-flight request. Free it when no longer used.
#[wasm_bindgen(js_name = EvidenceSnapshot)]
pub struct EvidenceSnapshot {
    pub(crate) core: Arc<Snapshot>,
}

#[wasm_bindgen(js_class = EvidenceVerifier)]
impl EvidenceVerifier {
    /// Inspect archived evidence without changing current trust.
    ///
    /// # Errors
    /// Rejects incomplete, altered or unauthenticated evidence.
    pub fn verify_evidence_archive(&self, evidence: &[u8]) -> Result<JsValue, JsValue> {
        let summary = self
            .core
            .verify_evidence_archive(evidence, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&summary)?)
    }

    /// Verify immutable boot history without changing current trust: the public file of a boot and
    /// the evidence that it names.
    ///
    /// # Errors
    /// Rejects altered history or evidence invalid at the authenticated log-inclusion time.
    pub fn verify_boot_archive(&self, archive: &[u8], evidence: &[u8]) -> Result<JsValue, JsValue> {
        let boot = self
            .core
            .verify_boot_archive(&boot_archive(archive)?, evidence, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&boot.summary())?)
    }

    /// Construct the managed Stogas verifier from its compiled environment authority.
    ///
    /// # Errors
    /// Rejects unsupported environments and unprovisioned authorities.
    pub fn for_stogas(environment: &str) -> Result<Self, JsValue> {
        let environment = serde_json::from_value(json!(environment))
            .map_err(|_| js_sys::Error::new("unsupported verification environment"))?;
        Ok(Self {
            core: evidence::Verifier::stogas(environment)
                .map_err(|error| verification_error(&error))?,
        })
    }

    /// Construct a verifier that trusts a root document, as an environment's root file gives it,
    /// in place of the compiled Stogas root.
    ///
    /// # Errors
    /// Rejects unsupported environments and malformed locally configured root keys.
    #[wasm_bindgen(constructor)]
    pub fn new(
        environment: &str,
        #[wasm_bindgen(unchecked_param_type = "RootKey")] root: &JsValue,
    ) -> Result<Self, JsValue> {
        let environment = serde_json::from_value(json!(environment))
            .map_err(|_| js_sys::Error::new("unsupported verification environment"))?;
        let root: RootKey = super::from_js_value(root, "root key")?;
        let core = evidence::Verifier::new(environment, root)
            .map_err(|error| verification_error(&error))?;
        Ok(Self { core })
    }

    /// Add requirements of your own that every gateway's hardware report must meet, on top of
    /// what signed evidence requires. The next refresh applies them.
    ///
    /// # Errors
    /// Rejects requirements that are malformed or that set what each connection already fixes.
    pub fn require(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "Requirements")] requirements: &JsValue,
    ) -> Result<(), JsValue> {
        let requirements = super::from_js_value(requirements, "requirements")?;
        self.core
            .require(requirements)
            .map_err(|error| verification_error(&error))
    }

    /// # Errors
    /// Rejects an invalid candidate. Authenticated revocations still constrain retained snapshots.
    pub fn refresh(
        &mut self,
        evidence: &[u8],
        observer: Option<js_sys::Function>,
    ) -> Result<EvidenceSnapshot, JsValue> {
        let now = super::wall_clock_ms()?;
        self.core
            .refresh_observed(evidence, now, observing(observer))
            .map(|core| EvidenceSnapshot { core })
            .map_err(|error| verification_error(&error))
    }

    /// What each part of delivered evidence is worth by itself, also after one that fails, for a
    /// page that shows evidence which a refresh refused. Its `failures` name each part that did
    /// not pass, and why. The report grants nothing and changes no trust.
    ///
    /// # Errors
    /// Rejects bytes that hold no evidence of this verifier's environment and format.
    pub fn examine(
        &self,
        evidence: &[u8],
        observer: Option<js_sys::Function>,
    ) -> Result<JsValue, JsValue> {
        let examination = self
            .core
            .examine(evidence, super::wall_clock_ms()?, observing(observer))
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&examination)?)
    }
}

/// Reports each check to a caller's function, for display and measurement.
fn observing(observer: Option<js_sys::Function>) -> impl FnMut(VerificationCheck<'_>) {
    move |check| {
        if let Some(observer) = &observer
            && let Ok(value) = super::to_js_value(&check)
        {
            // Display/measurement callbacks cannot alter authenticated state.
            let _ = observer.call1(&JsValue::NULL, &value);
        }
    }
}

#[wasm_bindgen(js_class = EvidenceSnapshot)]
impl EvidenceSnapshot {
    /// SHA-512 of the verified evidence document, for immutable archive references.
    #[must_use]
    pub fn evidence_sha512(&self) -> String {
        self.core.evidence_sha512().to_owned()
    }

    /// Whether both handles hold one accepted snapshot. A refresh that repeats the current
    /// delivery returns the snapshot that is already current.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.core, &other.core)
    }

    /// # Errors
    /// Returns an error if output conversion fails; this does not re-appraise a live node.
    pub fn summary(&self) -> Result<JsValue, JsError> {
        super::to_js_value(&self.core.summary())
    }

    /// # Errors
    /// Rejects an expired root decision or one superseded by an authenticated refresh.
    pub fn require_current_keys(&self) -> Result<(), JsValue> {
        self.core
            .require_current_keys()
            .map_err(|error| verification_error(&error))?;
        self.core
            .evidence()
            .valid_until(super::wall_clock_ms()?)
            .map_err(|error| verification_error(&evidence::Error::from(error)))?;
        Ok(())
    }

    /// Verify a boot with its public file, as it stands today.
    ///
    /// # Errors
    /// Rejects unknown log signers, wrong inclusion or failed current hardware appraisal.
    pub fn verify_logged_boot(&self, archive: &[u8]) -> Result<JsValue, JsValue> {
        Ok(super::to_js_value(&self.logged_boot(archive)?.summary())?)
    }
}

impl EvidenceSnapshot {
    fn logged_boot(&self, archive: &[u8]) -> Result<VerifiedBoot, JsValue> {
        self.core
            .verify_logged_boot(&boot_archive(archive)?, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))
    }
}

/// Where the evidence hosts serve this public file of a boot, which the boot document in it gives.
/// Nothing in the file is verified.
///
/// # Errors
/// Rejects bytes that are no such file.
#[wasm_bindgen]
pub fn boot_archive_path(archive: &[u8]) -> Result<String, JsValue> {
    Ok(BootArchive::path(&hex::encode(
        boot_archive(archive)?.boot_sha512(),
    )))
}

pub fn boot_archive(file: &[u8]) -> Result<BootArchive, JsValue> {
    BootArchive::parse(file).map_err(|error| verification_error(&error))
}

// Registration, issuance and publication checks for the operator build used by
// Stogas's own services and CLI. Customer packages never enable this feature.
#[cfg(feature = "operator")]
#[wasm_bindgen(js_class = EvidenceVerifier)]
impl EvidenceVerifier {
    /// Its log proof uses Sigstore's keys from the given TUF files, such as current evidence's.
    ///
    /// # Errors
    /// Rejects invalid Sigstore files, root signatures or inclusion, and conflicting or retired
    /// key decisions.
    pub fn verify_key_manifest(
        &self,
        bytes: &[u8],
        sigstore_files_json: &str,
    ) -> Result<JsValue, JsValue> {
        let sigstore = super::verified_sigstore(sigstore_files_json)?;
        let keys = self
            .core
            .verify_key_manifest(bytes, &sigstore, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&keys)?)
    }

    /// Check an unsigned evidence document as a refresh would, before anyone signs it. The
    /// result has no signature and never becomes current evidence.
    ///
    /// # Errors
    /// Rejects everything a refresh rejects, except the missing signature.
    pub fn check_unsigned(&self, document: &[u8]) -> Result<EvidenceSnapshot, JsValue> {
        self.core
            .check_unsigned(document, super::wall_clock_ms()?)
            .map(|core| EvidenceSnapshot { core })
            .map_err(|error| verification_error(&error))
    }
}

#[cfg(feature = "operator")]
#[wasm_bindgen(js_class = EvidenceSnapshot)]
impl EvidenceSnapshot {
    /// Highest approved catalog this approved gateway can run, or null when none is compatible.
    ///
    /// # Errors
    /// Returns an error if output conversion fails.
    pub fn compatible_catalog(&self, gateway_release_id: &str) -> Result<JsValue, JsError> {
        super::to_js_value(
            &self
                .core
                .compatible_catalog(gateway_release_id)
                .map(|(release_id, release)| json!({"release_id": release_id, "release": release})),
        )
    }

    /// The interval of this platform's chip certificate alone, for deciding when to fetch a new one.
    ///
    /// # Errors
    /// Rejects a platform without verified collateral.
    pub fn vcek_validity(&self, chip_id: &str, reported_tcb: &str) -> Result<JsValue, JsValue> {
        let validity = self
            .core
            .vcek_validity(chip_id, reported_tcb)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&json!({
            "valid_from_unix_ms": validity.not_before_unix_ms,
            "valid_until_unix_ms": validity.not_after_unix_ms
        }))?)
    }

    /// Check that AMD's certificates and revocation list let a gateway on this platform serve now.
    ///
    /// # Errors
    /// Rejects a platform whose collateral is missing, revoked, expired or not valid yet.
    pub fn require_current_collateral(
        &self,
        chip_id: &str,
        reported_tcb: &str,
    ) -> Result<(), JsValue> {
        self.core
            .collateral_validity(chip_id, reported_tcb, super::wall_clock_ms()?)
            .map(drop)
            .map_err(|error| verification_error(&error))
    }

    /// Whether a listed hardware policy accepts this platform, for deciding when evidence no
    /// longer needs its chip certificate.
    ///
    /// # Errors
    /// Rejects a platform without verified collateral.
    pub fn accepts_platform(&self, chip_id: &str, reported_tcb: &str) -> Result<bool, JsValue> {
        self.core
            .accepts_platform(chip_id, reported_tcb)
            .map_err(|error| verification_error(&error))
    }

    /// Verify the exact quote and the caller's one-use registration challenge.
    ///
    /// # Errors
    /// Rejects unapproved hardware/software, mismatched bindings and invalid hardware signatures.
    pub fn verify_registration(
        &self,
        document: &[u8],
        challenge: &[u8],
    ) -> Result<JsValue, JsValue> {
        let challenge = challenge
            .try_into()
            .map_err(|_| js_sys::Error::new("registration challenge must be 32 bytes"))?;
        let verified = self
            .core
            .verify_registration(document, challenge, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&verified.registration_summary())?)
    }

    /// Appraise registration and its TLS key's CSR before certificate issuance.
    ///
    /// # Errors
    /// Rejects failed registration, another CSR key/hostname or invalid proof of possession.
    pub fn verify_registration_csr(
        &self,
        document: &[u8],
        challenge: &[u8],
        csr_der: &[u8],
    ) -> Result<JsValue, JsValue> {
        let challenge = challenge
            .try_into()
            .map_err(|_| js_sys::Error::new("registration challenge must be 32 bytes"))?;
        let verified = self
            .core
            .verify_registration(document, challenge, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        verified
            .verify_csr(csr_der)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&verified.registration_summary())?)
    }

    /// Reappraise durable registration bytes and their CSR against current authorization.
    /// The expected digest is supplied by the registration store, not by the guest.
    ///
    /// # Errors
    /// Rejects changed registration, failed current appraisal or a mismatched CSR.
    pub fn verify_registered_boot_csr(
        &self,
        document: &[u8],
        registered_sha512: &[u8],
        csr_der: &[u8],
    ) -> Result<JsValue, JsValue> {
        let digest = registered_sha512
            .try_into()
            .map_err(|_| js_sys::Error::new("registered digest must be 64 bytes"))?;
        let verified = self
            .core
            .verify_registered_boot(document, digest, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))?;
        verified
            .verify_csr(csr_der)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&verified.registration_summary())?)
    }

    /// Verify a boot with its public file and possession of its exact TLS key.
    ///
    /// # Errors
    /// Rejects invalid history, current appraisal or CSR binding.
    pub fn verify_logged_boot_csr(
        &self,
        archive: &[u8],
        csr_der: &[u8],
    ) -> Result<JsValue, JsValue> {
        let verified = self.logged_boot(archive)?;
        verified
            .verify_csr(csr_der)
            .map_err(|error| verification_error(&error))?;
        Ok(super::to_js_value(&verified.summary())?)
    }

    /// Appraise only facts read from a trusted, previously verified registration store.
    /// This does not authenticate caller-supplied evidence or establish live identity.
    ///
    /// # Errors
    /// Rejects malformed facts, withdrawn releases, policy failure or invalid collateral.
    pub fn appraise_registered_boot(&self, facts: &[u8]) -> Result<(), JsValue> {
        if facts.len() > 4096 {
            return Err(verification_error(&evidence::Error::TooLarge));
        }
        let facts = serde_json::from_slice(facts)
            .map_err(|_| js_sys::Error::new("invalid registered boot facts"))?;
        self.core
            .appraise_registered_boot(&facts, super::wall_clock_ms()?)
            .map_err(|error| verification_error(&error))
    }
}

#[cfg(feature = "operator")]
#[wasm_bindgen(typescript_custom_section)]
const BOOT_KEY: &str = r"
/** The keys of one boot of a gateway, as `PublicKey` has them, with HSS/LMS in place of SLH-DSA. */
export interface BootPublicKey {
    mldsa87: string;
    ecdsa_p384: string;
    hss_lms: string;
}
";

/// Authenticate a request with the key from already verified boot evidence.
///
/// # Errors
/// Rejects malformed requests, changed identities, signatures or stale timestamps.
#[cfg(feature = "operator")]
#[wasm_bindgen]
pub fn verify_boot_request(
    request: &[u8],
    node_id: &str,
    #[wasm_bindgen(unchecked_param_type = "BootPublicKey")] public_key: &JsValue,
    purpose: &str,
) -> Result<(), JsValue> {
    let public_key = super::from_js_value(public_key, "public key")?;
    let purpose = serde_json::from_value(json!(purpose))
        .map_err(|_| js_sys::Error::new("invalid boot request purpose"))?;
    evidence::boot::verify_boot_request(
        request,
        node_id,
        &public_key,
        super::wall_clock_ms()?,
        purpose,
    )
    .map_err(|error| verification_error(&error))
}

pub fn verification_error(error: &evidence::Error) -> JsValue {
    coded_error(&error.to_string(), error.code())
}

/// A failed check, with the stable code that callers classify it by.
pub fn coded_error(message: &str, code: &str) -> JsValue {
    let value = js_sys::Error::new(message);
    value.set_name("EvidenceVerificationError");
    // Fixed own properties on a newly constructed Error; no caller-controlled setter is invoked.
    let _ = js_sys::Reflect::set(&value, &JsValue::from_str("code"), &JsValue::from_str(code));
    value.into()
}
