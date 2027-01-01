//! Historical boot appraisal never installs current authorization or creates a live session.

use std::sync::Arc;

use serde_json::Value;

use super::{
    Error, Snapshot, Verifier,
    boot::{BootArchive, VerifiedBoot},
};

#[cfg(all(test, feature = "staging"))]
mod tests {
    use super::{
        super::{
            MAX_ARCHIVE_BYTES,
            hardware::{self, Hardware, bytes},
        },
        *,
    };
    use serde_json::json;

    #[test]
    fn history_survives_expiry_and_cannot_restore_current_key_authorization() {
        let mut hardware = hardware::load();
        let current = hardware.snapshot();
        let Hardware {
            fixture,
            mut verifier,
            evidence,
            archive,
            now,
            ..
        } = hardware;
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
        let summary = verifier.verify_evidence_archive(&evidence, later).unwrap();
        assert_eq!(summary["evidence_sha512"], current.evidence_sha512());
        assert_eq!(summary["document"], fixture["evidence"]["document"]);
        let boot = verifier
            .verify_boot_archive(&archive, &evidence, later)
            .unwrap();
        assert!(boot.hardware().validity().not_after_unix_ms < later);
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &current));
        assert!(current.require_current_keys().is_err());
        assert!(verifier.refresh(&evidence, later).is_err());
        // A clock may run behind Rekor's by what live checks allow, and no further.
        let behind = boot.logged_at_unix_ms() - crate::MAX_CLOCK_LAG_MS;
        assert!(
            verifier
                .verify_boot_archive(&archive, &evidence, behind)
                .is_ok()
        );
        assert!(
            verifier
                .verify_boot_archive(&archive, &evidence, behind - 1)
                .is_err()
        );
    }

    #[test]
    fn archived_evidence_outlives_its_key_authorization() {
        let Hardware {
            fixture,
            mut verifier,
            ..
        } = hardware::load();
        let evidence = &fixture["evidence"];
        let expired = crate::rfc3339::unix_time(
            evidence["document"]["keys"]["document"]["expires_at"]
                .as_str()
                .unwrap(),
        )
        .map(|time| i64::try_from(time.as_millis()).unwrap())
        .unwrap();
        // Live use ends with the key authorization; the record that the key signed does not.
        assert!(verifier.refresh(&bytes(evidence), expired).is_err());
        let summary = verifier
            .verify_evidence_archive(&bytes(evidence), expired)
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
                .verify_evidence_archive(&bytes(evidence), logged - crate::MAX_CLOCK_LAG_MS - 1)
                .is_err()
        );
        assert!(verifier.current().is_none());
    }

    #[test]
    fn history_rejects_substituted_dependencies_signatures_times_and_hardware() {
        let Hardware {
            fixture,
            verifier,
            evidence,
            now,
            ..
        } = hardware::load();
        let archive = &fixture["boot_archive"];
        let verify = |file: &Value, evidence: &[u8]| {
            verifier.verify_boot_archive(&BootArchive::parse(&bytes(file))?, evidence, now)
        };
        verify(archive, &evidence).unwrap();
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
            assert!(verify(&changed, &evidence).is_err(), "{pointer}");
            assert!(verifier.current().is_none());
        }
        for (pointer, schema) in [
            ("/document/schema", "stogas.node-registration.v2"),
            ("/document/boot/schema", "stogas.node-boot.v2"),
            ("/document/boot/platform", "tdx"),
        ] {
            let mut changed = archive.clone();
            *changed.pointer_mut(pointer).unwrap() = json!(schema);
            let error = verify(&changed, &evidence).unwrap_err();
            assert_eq!(error.code(), "newer_format", "{pointer}");
        }
        let mut changed = fixture["evidence"].clone();
        changed["document"]["gateways"] = json!([]);
        assert!(verify(archive, &bytes(&changed)).is_err());
        let mut extra = archive.clone();
        extra["current"] = json!(true);
        assert!(BootArchive::parse(&bytes(&extra)).is_err());
        for part in ["mldsa87", "ecdsa_p384", "slhdsa_sha2_256s"] {
            let mut short = archive.clone();
            let signature = short["signature"].as_object_mut().unwrap();
            signature.remove(part).unwrap();
            assert!(BootArchive::parse(&bytes(&short)).is_err(), "{part}");
        }
        for malformed in [
            b"{}".as_slice(),
            br#"{"document":{},"document":{}}"#,
            &vec![b' '; MAX_ARCHIVE_BYTES + 1],
        ] {
            assert!(BootArchive::parse(malformed).is_err());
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
    /// Rejects substituted evidence, future/forged log times, failed hardware/signature checks or
    /// collateral invalid at the logged time.
    pub fn verify_boot_archive(
        &self,
        archive: &BootArchive,
        evidence: &[u8],
        now_unix_ms: i64,
    ) -> Result<VerifiedBoot, Error> {
        // verify_logged_boot authenticates this exact time before returning anything.
        let at = logged_time(archive.inclusion(), now_unix_ms)?;
        let snapshot = self.historical_verifier()?.refresh(evidence, at)?;
        if snapshot.evidence_sha512() != archive.evidence_sha512() {
            return Err(super::invalid("boot archive evidence identity differs"));
        }
        let boot = snapshot.verify_logged_boot(archive, at)?;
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
