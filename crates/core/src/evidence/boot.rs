//! Immutable boot identity. Registration freshness and public log inclusion are separate checks.

use crate::kem::MlKem1024P384;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::Deserializable as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use super::{Error, Snapshot, VerifiedSnpReport};
use crate::{
    authority::Environment,
    platform::Platform,
    signing::{PublicKey, Signature},
};

pub const BOOT_SCHEMA: &str = "stogas.node-boot.v1";
pub const BOOT_PUBLICATION_SCHEMA: &str = "stogas.node-registration.v1";
pub const REPORT_DATA_SCHEMA: &str = "stogas.node-report.v1";
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootRequestPurpose {
    Certificate,
    Complete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootRequestAuthorization {
    node_id: String,
    issued_at_ms: i64,
    signature: Signature,
}

/// Authenticate a bounded request using the key from its verified boot evidence.
/// Both operations are idempotent; retries need no replay database.
///
/// # Errors
/// Rejects another identity, bad signatures or a timestamp more than five minutes away.
pub fn verify_boot_request(
    request: &[u8],
    expected_node_id: &str,
    public_key: &PublicKey,
    now_unix_ms: i64,
    purpose: BootRequestPurpose,
) -> Result<(), Error> {
    if request.len() > 7 * 1024 {
        return Err(Error::TooLarge);
    }
    let request: BootRequestAuthorization =
        serde_json::from_value(crate::strict_json::from_slice(request).map_err(invalid)?)
            .map_err(invalid)?;
    if request.node_id != expected_node_id
        || request.issued_at_ms <= 0
        || request.issued_at_ms.abs_diff(now_unix_ms) > 300_000
    {
        return Err(invalid("boot request identity or time differs"));
    }
    let message = request_message(purpose, &request.node_id, request.issued_at_ms);
    public_key
        .verify(&message, &request.signature)
        .map_err(invalid)
}

pub(crate) fn request_message(
    purpose: BootRequestPurpose,
    node_id: &str,
    issued_at_ms: i64,
) -> Vec<u8> {
    let domain: &[u8] = match purpose {
        BootRequestPurpose::Certificate => b"stogas.certificate-renewal.v1\0",
        BootRequestPurpose::Complete => b"stogas.registration-complete.v1\0",
    };
    [
        domain,
        node_id.as_bytes(),
        b"\0",
        &issued_at_ms.to_be_bytes(),
    ]
    .concat()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootReportData {
    pub schema: String,
    pub environment: Environment,
    pub signing_public_key: PublicKey,
    pub hpke_public_key: String,
    pub tls_spki_sha512: TlsKeyDigests,
    pub registration_challenge: String,
}

/// SHA-512 of the `SubjectPublicKeyInfo` of each key that the gateway has a certificate for.
///
/// It shows the P-384 certificate to every client that can check one, and the other to the rest,
/// such as Envoy, which by default speaks TLS 1.2 with 256-bit curves only.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsKeyDigests {
    pub ecdsa_p256: String,
    pub ecdsa_p384: String,
}

impl TlsKeyDigests {
    #[must_use]
    pub fn new(ecdsa_p256: &[u8; 64], ecdsa_p384: &[u8; 64]) -> Self {
        Self {
            ecdsa_p256: hex::encode(ecdsa_p256),
            ecdsa_p384: hex::encode(ecdsa_p384),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootRecord {
    pub schema: String,
    /// The hardware that made the report.
    pub platform: Platform,
    pub gateway_release_id: String,
    /// Canonical unpadded base64url of the platform's raw report.
    pub report: String,
    pub report_data: BootReportData,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootPublication {
    pub schema: String,
    pub boot: BootRecord,
    pub evidence_sha512: String,
}

/// The online key's signature and Rekor entry that published a boot.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootInclusion {
    pub evidence_sha512: String,
    pub signature: crate::StogasSignature,
    pub inclusion: serde_json::Value,
}

/// Compact facts for an authority's verified registration database. Deserialization
/// does not authenticate them: accept these only from a prior verified registration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredBootFacts {
    pub node_id: String,
    pub chip_id: String,
    pub gateway_release_id: String,
    pub hardware: stogas_sev_snp::PlatformFacts,
}

/// Hardware and registration checks passed. The Control transaction must still consume its
/// challenge atomically before releasing secrets to the bound provisioning recipient.
#[derive(Debug)]
pub struct VerifiedRegistration {
    record: BootRecord,
    hardware: VerifiedSnpReport,
    document_sha512: [u8; 64],
}

impl VerifiedRegistration {
    #[must_use]
    pub fn registered_facts(&self) -> RegisteredBootFacts {
        RegisteredBootFacts {
            node_id: self.hardware.node_id().into(),
            chip_id: self.hardware.chip_id().into(),
            gateway_release_id: self.record.gateway_release_id.clone(),
            hardware: *self.hardware.facts(),
        }
    }

    /// Registration output includes compact facts for subsequent policy previews.
    #[must_use]
    pub fn registration_summary(&self) -> serde_json::Value {
        let mut summary = self.summary();
        summary["policy_facts"] = serde_json::json!(self.registered_facts());
        summary
    }

    /// The boot quote authenticates both TLS keys; PKCS #10 proves possession of one and
    /// restricts issuance to this environment's compiled API hostname.
    ///
    /// # Errors
    /// Rejects another key, invalid signatures, extra identities or malformed DER.
    pub fn verify_csr(&self, csr_der: &[u8]) -> Result<(), Error> {
        let hostname = self
            .record
            .report_data
            .environment
            .api_origin()
            .strip_prefix("https://")
            .ok_or_else(|| invalid("invalid compiled API origin"))?;
        crate::csr::verify(csr_der, &self.record.report_data.tls_spki_sha512, hostname)
            .map_err(invalid)
    }

    /// Authenticated identity fields for bindings; registration still needs atomic consumption.
    #[must_use]
    pub fn summary(&self) -> serde_json::Value {
        self.identity_summary(None)
    }

    fn identity_summary(&self, logged_at_unix_ms: Option<i64>) -> serde_json::Value {
        serde_json::json!({
            "node_id": self.hardware.node_id(), "chip_id": self.hardware.chip_id(),
            "reported_tcb": self.hardware.reported_tcb(),
            "boot_sha512": hex::encode(self.document_sha512),
            "gateway_release_id": self.record.gateway_release_id,
            "signing_public_key": self.record.report_data.signing_public_key,
            "hpke_public_key": self.record.report_data.hpke_public_key,
            "tls_spki_sha512": self.record.report_data.tls_spki_sha512,
            "valid_from_unix_ms": self.hardware.validity().not_before_unix_ms,
            "valid_until_unix_ms": self.hardware.validity().not_after_unix_ms,
            "logged_at_unix_ms": logged_at_unix_ms
        })
    }

    #[must_use]
    pub const fn record(&self) -> &BootRecord {
        &self.record
    }

    #[must_use]
    pub const fn hardware(&self) -> &VerifiedSnpReport {
        &self.hardware
    }

    #[must_use]
    pub const fn document_sha512(&self) -> &[u8; 64] {
        &self.document_sha512
    }
}

/// Hardware boot identity plus verified inclusion of the exact document bytes.
#[derive(Debug)]
pub struct VerifiedBoot {
    identity: VerifiedRegistration,
    logged_at_unix_ms: i64,
}

impl VerifiedBoot {
    /// Check the TLS CSR against this authenticated boot's keys and environment.
    ///
    /// # Errors
    /// Rejects another key, invalid signatures, extra identities or malformed DER.
    pub fn verify_csr(&self, csr_der: &[u8]) -> Result<(), Error> {
        self.identity.verify_csr(csr_der)
    }

    /// Authenticated boot identity fields, including actual transparency inclusion time.
    #[must_use]
    pub fn summary(&self) -> serde_json::Value {
        self.identity.identity_summary(Some(self.logged_at_unix_ms))
    }

    #[must_use]
    pub const fn record(&self) -> &BootRecord {
        &self.identity.record
    }

    #[must_use]
    pub const fn hardware(&self) -> &VerifiedSnpReport {
        &self.identity.hardware
    }

    #[must_use]
    pub const fn document_sha512(&self) -> &[u8; 64] {
        &self.identity.document_sha512
    }

    #[must_use]
    pub const fn logged_at_unix_ms(&self) -> i64 {
        self.logged_at_unix_ms
    }
}

impl BootReportData {
    /// Hash the canonical report-data object without a file newline.
    ///
    /// # Errors
    /// Rejects unknown versions, malformed/weak keys and noncanonical public fields.
    pub fn commitment(&self) -> Result<[u8; 64], Error> {
        if self.schema != REPORT_DATA_SCHEMA {
            return Err(invalid("unsupported boot report-data schema"));
        }
        lower_hex::<64>(&self.tls_spki_sha512.ecdsa_p256)?;
        lower_hex::<64>(&self.tls_spki_sha512.ecdsa_p384)?;
        lower_hex::<32>(&self.registration_challenge)?;
        let recipient = decode(&self.hpke_public_key, crate::kem::PUBLIC_KEY_BYTES)?;
        <MlKem1024P384 as hpke::Kem>::PublicKey::from_bytes(&recipient).map_err(invalid)?;
        let canonical = crate::canonical_json(&serde_json::to_value(self).map_err(invalid)?)
            .map_err(invalid)?;
        Ok(Sha512::digest(
            canonical
                .strip_suffix('\n')
                .ok_or_else(|| invalid("canonical encoding"))?,
        )
        .into())
    }
}

impl Snapshot {
    /// Appraise facts from an authority's trusted registration database. Initial
    /// verification already checked the immutable release's launch policy. A new
    /// evidence revision may withdraw that release or change the hardware requirements.
    /// This method does not authenticate evidence, requests or sessions.
    ///
    /// # Errors
    /// Rejects a withdrawn release, stricter hardware policy or invalid current collateral.
    pub fn appraise_registered_boot(
        &self,
        facts: &RegisteredBootFacts,
        now_unix_ms: i64,
    ) -> Result<(), Error> {
        self.require_current_keys()?;
        self.gateway(&facts.gateway_release_id)
            .ok_or(Error::Authority(crate::authority::Error::NotApproved(
                "gateway",
            )))?;
        let hardware = &facts.hardware;
        let [family, model, _] = hardware
            .cpuid
            .ok_or_else(|| invalid("registered facts lack the processor's CPUID"))?;
        let product = stogas_sev_snp::Product::from_cpuid(family, model).map_err(invalid)?;
        stogas_sev_snp::PlatformRule::find(
            &self.platforms,
            product,
            &lower_hex::<64>(&facts.chip_id)?,
            hardware,
        )
        .map_err(|error| invalid(format!("{} {error}", facts.node_id)))?;
        self.collateral_validity(
            &facts.chip_id,
            &hex::encode(hardware.reported_tcb.to_bytes()),
            now_unix_ms,
        )?;
        Ok(())
    }

    /// Verify the initial quote before logging or secret release. This never accepts a public
    /// archived quote as fresh without the expected one-use Control challenge.
    ///
    /// # Errors
    /// Rejects stale challenges, wrong environments, unapproved hardware/releases and invalid quotes.
    pub fn verify_registration(
        &self,
        document: &[u8],
        challenge: &[u8; 32],
        now_unix_ms: i64,
    ) -> Result<VerifiedRegistration, Error> {
        let record = parse_record(document)?;
        if lower_hex::<32>(&record.report_data.registration_challenge)? != *challenge {
            return Err(invalid("registration challenge differs"));
        }
        // The policy reference records what the guest fetched when preparing its
        // immutable boot. A publication may advance before this request arrives.
        // Authorization always comes from the current policy in verify_boot_report,
        // never from this historical reference.
        self.verify_boot_report(document, record, now_unix_ms)
    }

    /// Reappraise an exact boot already accepted by the registration authority. The expected
    /// digest must come from its durable registration, never from the requesting guest.
    /// Current policy appraises the report; the original policy reference remains historical.
    /// This does not establish a new registration or transparency inclusion.
    ///
    /// # Errors
    /// Rejects changed boot bytes and any failed current hardware/release appraisal.
    pub fn verify_registered_boot(
        &self,
        document: &[u8],
        registered_sha512: &[u8; 64],
        now_unix_ms: i64,
    ) -> Result<VerifiedRegistration, Error> {
        let record = parse_record(document)?;
        if <[u8; 64]>::from(Sha512::digest(document)) != *registered_sha512 {
            return Err(invalid("boot differs from registered digest"));
        }
        self.verify_boot_report(document, record, now_unix_ms)
    }

    /// Verify an immutable logged boot against current hardware/release authorization. Retired
    /// online keys can authenticate this history; they cannot authorize a current release list.
    ///
    /// # Errors
    /// Rejects wrong log payloads, unknown signers, malformed history or failed live appraisal.
    pub fn verify_logged_boot(
        &self,
        document: &[u8],
        inclusion: &[u8],
        now_unix_ms: i64,
    ) -> Result<VerifiedBoot, Error> {
        if document.len().saturating_add(inclusion.len())
            > crate::attestation::evidence::MAX_EVIDENCE_BYTES
        {
            return Err(Error::TooLarge);
        }
        let proof: BootInclusion =
            serde_json::from_value(crate::strict_json::from_slice(inclusion).map_err(invalid)?)
                .map_err(invalid)?;
        self.verify_published_boot(document, proof, now_unix_ms)
    }

    pub(super) fn verify_published_boot(
        &self,
        document: &[u8],
        proof: BootInclusion,
        now_unix_ms: i64,
    ) -> Result<VerifiedBoot, Error> {
        let record = parse_record(document)?;
        if !crate::is_lower_hex(&proof.evidence_sha512, 64) {
            return Err(invalid("invalid initial evidence identity"));
        }
        let keys = self.evidence.keys();
        let signer = std::iter::once(&keys.active_key)
            .chain(&keys.retired_keys)
            .find(|key| key.key_id == proof.signature.key_id)
            .ok_or(Error::Authority(crate::authority::Error::InactiveKey))?;
        let publication = serde_json::to_value(BootPublication {
            schema: BOOT_PUBLICATION_SCHEMA.into(),
            boot: record.clone(),
            evidence_sha512: proof.evidence_sha512,
        })
        .map_err(invalid)?;
        crate::authority::verify_signature(
            &publication,
            &proof.signature,
            &signer.key_id,
            &signer.public_key,
        )?;
        let logged_at_unix_ms = crate::authority::verify_document_inclusion(
            &publication,
            &proof.signature,
            &proof.inclusion,
            self.evidence.sigstore().trusted_root(),
            &signer.rekor_public_key,
            self.evidence.rekor_v2(),
        )?;
        let identity = self.verify_boot_report(document, record, now_unix_ms)?;
        Ok(VerifiedBoot {
            identity,
            logged_at_unix_ms,
        })
    }

    fn verify_boot_report(
        &self,
        document: &[u8],
        record: BootRecord,
        now_unix_ms: i64,
    ) -> Result<VerifiedRegistration, Error> {
        if record.report_data.environment != self.evidence.document().environment {
            return Err(Error::Authority(crate::authority::Error::Authority));
        }
        let hardware = match record.platform {
            Platform::SevSnp => self.verify_snp_report(
                &decode(&record.report, stogas_sev_snp::REPORT_SIZE)?,
                &record.report_data.commitment()?,
                &record.gateway_release_id,
                now_unix_ms,
            )?,
        };
        Ok(VerifiedRegistration {
            record,
            hardware,
            document_sha512: Sha512::digest(document).into(),
        })
    }
}

fn parse_record(document: &[u8]) -> Result<BootRecord, Error> {
    if document.len() > crate::attestation::evidence::MAX_EVIDENCE_BYTES {
        return Err(Error::TooLarge);
    }
    let value = crate::strict_json::from_slice(document).map_err(invalid)?;
    crate::format::check(&value, BOOT_SCHEMA)?;
    Platform::check(&value)?;
    // One byte identity is used by the log, archive and live-session commitment.
    if crate::canonical_json(&value).map_err(invalid)?.as_bytes() != document {
        return Err(invalid("noncanonical boot document"));
    }
    let record: BootRecord = serde_json::from_value(value).map_err(invalid)?;
    if record.schema != BOOT_SCHEMA {
        return Err(invalid("unsupported boot schema"));
    }
    lower_hex::<64>(&record.gateway_release_id)?;
    Ok(record)
}

fn lower_hex<const N: usize>(value: &str) -> Result<[u8; N], Error> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("noncanonical hexadecimal field"));
    }
    hex::decode(value)
        .map_err(invalid)?
        .try_into()
        .map_err(|_| invalid("hexadecimal field length"))
}

fn decode(value: &str, size: usize) -> Result<Vec<u8>, Error> {
    if value.len() != (size * 8).div_ceil(6) {
        return Err(invalid("boot public field size"));
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).map_err(invalid)?;
    if bytes.len() != size || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(invalid("noncanonical boot public field"));
    }
    Ok(bytes)
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::Attestation(crate::format::brief(error))
}

#[cfg(test)]
mod tests;
