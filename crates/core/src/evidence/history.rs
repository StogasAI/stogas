//! Historical boot appraisal never installs current authorization or creates a live session.

use std::sync::Arc;

use serde_json::Value;

use super::{
    Error, Snapshot, Verifier,
    boot::{BOOT_PUBLICATION_SCHEMA, BOOT_SCHEMA, BootInclusion, VerifiedBoot},
};
use crate::{format, platform::Platform};

/// Maximum encoded boot archive size, including its signature and inclusion proof.
pub const MAX_ARCHIVE_BYTES: usize = 128 * 1024;

type Archive = crate::LoggedDocument<super::boot::BootPublication>;

#[cfg(all(test, feature = "staging"))]
mod tests {
    use super::*;
    use crate::authority::Environment;
    use serde_json::json;

    fn fixture() -> (Verifier, Value, Value, i64) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        let verifier = Verifier::new(
            Environment::Staging,
            serde_json::from_value(fixture["root"].clone()).unwrap(),
        )
        .unwrap();
        (
            verifier,
            fixture["boot_archive"].clone(),
            fixture["evidence"].clone(),
            fixture["verified_at_ms"].as_i64().unwrap(),
        )
    }

    fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn history_survives_expiry_and_cannot_restore_current_key_authorization() {
        let (mut verifier, archive, evidence, now) = fixture();
        let current = verifier.refresh(&bytes(&evidence), now).unwrap();
        let rotated: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-rotated-v1.json"
        ))
        .unwrap();
        let later = now + 366 * 24 * 60 * 60 * 1000;
        verifier
            .verify_key_manifest(
                &bytes(&rotated["document"]["keys"]),
                current.evidence.sigstore(),
                later,
            )
            .unwrap();
        assert!(current.require_current_keys().is_err());
        let summary = verifier
            .verify_evidence_archive(&bytes(&evidence), later)
            .unwrap();
        assert_eq!(summary["evidence_sha512"], current.evidence_sha512());
        assert_eq!(summary["document"], evidence["document"]);
        let boot = verifier
            .verify_boot_archive(&bytes(&archive), &bytes(&evidence), later)
            .unwrap();
        assert!(boot.hardware().validity().not_after_unix_ms < later);
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &current));
        assert!(current.require_current_keys().is_err());
        assert!(verifier.refresh(&bytes(&evidence), later).is_err());
        // A clock may run behind Rekor's by what live checks allow, and no further.
        let behind = boot.logged_at_unix_ms() - crate::MAX_CLOCK_LAG_MS;
        assert!(
            verifier
                .verify_boot_archive(&bytes(&archive), &bytes(&evidence), behind)
                .is_ok()
        );
        assert!(
            verifier
                .verify_boot_archive(&bytes(&archive), &bytes(&evidence), behind - 1)
                .is_err()
        );
    }

    #[test]
    fn archived_evidence_outlives_its_key_authorization() {
        let (mut verifier, _, evidence, _) = fixture();
        let expired = crate::rfc3339::unix_time(
            evidence["document"]["keys"]["document"]["expires_at"]
                .as_str()
                .unwrap(),
        )
        .map(|time| i64::try_from(time.as_millis()).unwrap())
        .unwrap();
        // Live use ends with the key authorization; the record that the key signed does not.
        assert!(verifier.refresh(&bytes(&evidence), expired).is_err());
        let summary = verifier
            .verify_evidence_archive(&bytes(&evidence), expired)
            .unwrap();
        assert_eq!(summary["document"], evidence["document"]);
        // The appraisal runs at the authenticated log time, never one the bundle merely claims.
        let logged =
            stogas_sigstore::claimed_document_log_time(&evidence["inclusion"]).unwrap() * 1000;
        let mut moved = evidence.clone();
        moved["inclusion"]["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
            json!((logged / 1000 + 1).to_string());
        assert!(
            verifier
                .verify_evidence_archive(&bytes(&moved), expired)
                .is_err()
        );
        assert!(
            verifier
                .verify_evidence_archive(&bytes(&evidence), logged - crate::MAX_CLOCK_LAG_MS - 1)
                .is_err()
        );
        assert!(verifier.current().is_none());
    }

    #[test]
    fn history_rejects_substituted_dependencies_signatures_times_and_hardware() {
        let (verifier, archive, evidence, now) = fixture();
        verifier
            .verify_boot_archive(&bytes(&archive), &bytes(&evidence), now)
            .unwrap();
        for (pointer, replacement) in [
            ("/document/evidence_sha512", json!("0".repeat(128))),
            (
                "/document/boot/report_data/tls_spki_sha512/ecdsa_p256",
                json!("0".repeat(128)),
            ),
            (
                "/document/boot/report_data/tls_spki_sha512/ecdsa_p384",
                json!("0".repeat(128)),
            ),
            (
                "/inclusion/verificationMaterial/timestampVerificationData/rfc3161Timestamps/0/signedTimestamp",
                json!("AAAA"),
            ),
            (
                "/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/rootHash",
                json!("AAAA"),
            ),
            ("/signature/mldsa87", json!("AAAA")),
        ] {
            let mut changed = archive.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                verifier
                    .verify_boot_archive(&bytes(&changed), &bytes(&evidence), now)
                    .is_err(),
                "{pointer}"
            );
            assert!(verifier.current().is_none());
        }
        for (pointer, schema) in [
            ("/document/schema", "stogas.node-registration.v2"),
            ("/document/boot/schema", "stogas.node-boot.v2"),
            ("/document/boot/platform", "tdx"),
        ] {
            let mut changed = archive.clone();
            *changed.pointer_mut(pointer).unwrap() = json!(schema);
            let error = verifier
                .verify_boot_archive(&bytes(&changed), &bytes(&evidence), now)
                .unwrap_err();
            assert_eq!(error.code(), "newer_format", "{pointer}");
        }
        let mut changed = evidence.clone();
        changed["document"]["gateways"] = json!([]);
        assert!(
            verifier
                .verify_boot_archive(&bytes(&archive), &bytes(&changed), now)
                .is_err()
        );
        let mut extra = archive.clone();
        extra["current"] = json!(true);
        assert!(
            verifier
                .verify_boot_archive(&bytes(&extra), &bytes(&evidence), now)
                .is_err()
        );
        // The two parts that a session carries verify, and an archive needs the third.
        let mut session = archive;
        let part = session["signature"]
            .as_object_mut()
            .unwrap()
            .remove("slhdsa_sha2_256s");
        assert!(part.is_some());
        let error = verifier
            .verify_boot_archive(&bytes(&session), &bytes(&evidence), now)
            .unwrap_err();
        assert!(
            error.to_string().contains("lacks its hash-based signature"),
            "{error}"
        );
        for malformed in [
            b"{}".as_slice(),
            br#"{"boot":{},"boot":{}}"#,
            &vec![b' '; MAX_ARCHIVE_BYTES + 1],
        ] {
            assert!(
                verifier
                    .verify_boot_archive(malformed, &bytes(&evidence), now)
                    .is_err()
            );
        }
        assert!(verifier.current().is_none());
    }
}

impl Verifier {
    /// Verify archived evidence without installing it as current trust. It is appraised when
    /// Rekor logged its signature, so a key authorization or collateral that expired since does
    /// not change what it said; boot-specific historical validity is checked by
    /// `verify_boot_archive`. The returned summary cannot establish a live connection.
    ///
    /// # Errors
    /// Rejects malformed, incomplete or unauthenticated evidence, future/forged log times and
    /// evidence that was invalid when it was logged.
    pub fn verify_evidence_archive(
        &self,
        evidence: &[u8],
        now_unix_ms: i64,
    ) -> Result<Value, Error> {
        Ok(self.archived(evidence, now_unix_ms)?.summary())
    }

    /// The Sigstore keys that archived evidence carried, for a proof that was made while that
    /// evidence was current, such as an SDK release's. The evidence is appraised as
    /// [`Self::verify_evidence_archive`] appraises it.
    ///
    /// # Errors
    /// Rejects what [`Self::verify_evidence_archive`] rejects.
    pub fn archived_sigstore(
        &self,
        evidence: &[u8],
        now_unix_ms: i64,
    ) -> Result<Arc<crate::authority::VerifiedSigstore>, Error> {
        Ok(Arc::clone(
            self.archived(evidence, now_unix_ms)?.evidence().sigstore(),
        ))
    }

    fn archived(&self, evidence: &[u8], now_unix_ms: i64) -> Result<Arc<Snapshot>, Error> {
        let value = super::parse_json(evidence)?;
        crate::authority::check_formats(&value["document"])?;
        let at = logged_time(&value["inclusion"], now_unix_ms)?;
        let snapshot = self.historical_verifier()?.refresh(evidence, at)?;
        if snapshot
            .evidence()
            .proof()
            .map(|proof| proof.logged_unix_ms)
            != Some(at)
        {
            return Err(super::invalid("evidence archive log time differs"));
        }
        Ok(snapshot)
    }

    fn historical_verifier(&self) -> Result<Self, Error> {
        Ok(Self {
            authority: self.authority.historical_authority()?,
            current: None,
            revocations: Arc::default(),
            delivery: None,
            // An archive is appraised as it was, without requirements that a caller has now.
            requirements: None,
        })
    }

    /// Appraise an archived boot at its authenticated log-inclusion time using the exact
    /// evidence it names. This proves historical evidence, not current permission
    /// or that any particular HTTPS connection reached the node.
    ///
    /// # Errors
    /// Rejects malformed archives, substituted evidence, future/forged log times, failed
    /// hardware/signature checks or collateral invalid at the logged time.
    pub fn verify_boot_archive(
        &self,
        archive: &[u8],
        evidence: &[u8],
        now_unix_ms: i64,
    ) -> Result<VerifiedBoot, Error> {
        if archive.len() > MAX_ARCHIVE_BYTES || evidence.len() > crate::MAX_INPUT_BYTES {
            return Err(Error::TooLarge);
        }
        let archive = crate::strict_json::from_slice(archive).map_err(super::invalid)?;
        format::check(&archive["document"], BOOT_PUBLICATION_SCHEMA)?;
        format::check(&archive["document"]["boot"], BOOT_SCHEMA)?;
        Platform::check(&archive["document"]["boot"])?;
        let archive: Archive = serde_json::from_value(archive).map_err(super::invalid)?;
        // verify_logged_boot authenticates this exact time before returning anything.
        let at = logged_time(&archive.inclusion, now_unix_ms)?;
        let snapshot = self.historical_verifier()?.refresh(evidence, at)?;
        if archive.document.schema != BOOT_PUBLICATION_SCHEMA
            || snapshot.evidence_sha512() != archive.document.evidence_sha512
        {
            return Err(super::invalid("boot archive evidence identity differs"));
        }
        // An archived boot has to stay verifiable for as long as the records that its key signed.
        if !archive.signature.signature.is_lasting() {
            return Err(super::invalid(
                "boot archive lacks its hash-based signature",
            ));
        }
        let document = crate::canonical_json(
            &serde_json::to_value(&archive.document.boot).map_err(super::invalid)?,
        )
        .map_err(super::invalid)?;
        let boot = snapshot.verify_published_boot(
            document.as_bytes(),
            BootInclusion {
                evidence_sha512: archive.document.evidence_sha512,
                signature: archive.signature,
                inclusion: archive.inclusion,
            },
            at,
        )?;
        if boot.logged_at_unix_ms() != at {
            return Err(super::invalid("boot archive log time differs"));
        }
        Ok(boot)
    }
}

/// When an archive's one Rekor entry says it was logged. This is only a candidate clock: the
/// caller must authenticate this exact time before it returns anything that it checked.
fn logged_time(inclusion: &Value, now_unix_ms: i64) -> Result<i64, Error> {
    stogas_sigstore::claimed_document_log_time(inclusion)
        .ok()
        .and_then(|value| value.checked_mul(1000))
        // Rekor's clock may run ahead of this machine's by what live checks allow.
        .filter(|value| *value > 0 && *value <= now_unix_ms.saturating_add(crate::MAX_CLOCK_LAG_MS))
        .ok_or_else(|| super::invalid("invalid archive log time"))
}
