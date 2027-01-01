use super::{
    Error, Snapshot, Validity, VerifiedSnpReport,
    boot::{BootArchive, VerifiedBoot},
};
use crate::{
    attestation::{
        Binding, batch_signature_message,
        certificate::{self, ParsedNativeCertificate},
        evidence::{self, SessionEvidence},
    },
    authority::Environment,
    signing::Signature,
};
use std::sync::Arc;

/// Session evidence whose hardware report commits to one channel of this client, so that whoever
/// sent it holds that channel's key. [`Snapshot::verify_session`] verifies who that is.
#[derive(Debug)]
pub struct ChannelEvidence {
    report: Box<[u8]>,
    report_data: [u8; 64],
    boot_sha512: [u8; 64],
    boot_signature: Signature,
}

impl ChannelEvidence {
    /// The evidence in a TLS certificate for this fresh client challenge. The TLS connector must
    /// independently require the hybrid TLS 1.3 profile and verify `CertificateVerify`.
    ///
    /// # Errors
    /// Rejects malformed certificates, another challenge or key, and expired certificates.
    pub fn of_certificate(
        environment: Environment,
        certificate: &[u8],
        challenge: [u8; 32],
        now_unix_ms: i64,
    ) -> Result<Self, Error> {
        let parsed = ParsedNativeCertificate::parse(certificate).map_err(|error| match error {
            certificate::Error::Evidence(evidence::Error::Platform(error)) => error.into(),
            error => invalid(error),
        })?;
        parsed.valid_at(now_unix_ms).map_err(invalid)?;
        let binding = Binding::NativeTls {
            environment,
            boot_sha512: parsed.evidence.boot_sha512,
            challenge,
            signer_spki_sha512: parsed.signer_spki_sha512,
        };
        Self::bound(parsed.evidence, &binding).map_err(invalid)
    }

    /// Evidence whose report data commits to `binding`.
    pub(crate) fn bound(
        evidence: SessionEvidence<'_>,
        binding: &Binding,
    ) -> Result<Self, evidence::Error> {
        let report_data = *evidence.report_data()?;
        evidence.proof.verify(binding, &report_data)?;
        Ok(Self {
            report: evidence.report.into(),
            report_data,
            boot_sha512: evidence.boot_sha512,
            boot_signature: evidence.boot_signature,
        })
    }

    /// The boot that the other end claims, whose [`BootArchive`] its verification needs.
    #[must_use]
    pub const fn boot_sha512(&self) -> &[u8; 64] {
        &self.boot_sha512
    }
}

/// The live channel and its immutable boot belong to the same approved hardware guest.
#[derive(Debug)]
pub struct VerifiedSession {
    boot: VerifiedBoot,
    live: VerifiedSnpReport,
    validity: Validity,
    snapshot_identity: Arc<()>,
    channel: Arc<ChannelEvidence>,
    archive: Arc<BootArchive>,
}

impl VerifiedSession {
    #[must_use]
    pub const fn boot(&self) -> &VerifiedBoot {
        &self.boot
    }

    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }

    /// Whether this is the verification of exactly this evidence.
    #[must_use]
    pub fn covers(&self, channel: &Arc<ChannelEvidence>) -> bool {
        Arc::ptr_eq(&self.channel, channel)
    }
}

impl Snapshot {
    /// Check current time and learned revocation without repeating immutable cryptography.
    /// Call `reappraise_session` first when the accepted snapshot changes.
    ///
    /// # Errors
    /// Rejects another snapshot, learned retirement/revocation, missing material or expiry.
    pub fn check_session(
        &self,
        session: &VerifiedSession,
        now_unix_ms: i64,
    ) -> Result<Validity, Error> {
        if !Arc::ptr_eq(&self.identity, &session.snapshot_identity) {
            return Err(invalid("session needs appraisal against this snapshot"));
        }
        self.require_current_keys()?;
        let boot = session.boot.hardware();
        Ok(self
            .collateral_validity(boot.chip_id(), boot.reported_tcb(), now_unix_ms)?
            .intersect(self.collateral_validity(
                session.live.chip_id(),
                session.live.reported_tcb(),
                now_unix_ms,
            )?))
    }

    /// Recheck an existing channel under updated evidence and collateral, retaining its original
    /// verified challenge/key binding. This does not authenticate a new transport connection.
    ///
    /// # Errors
    /// Rejects withdrawn releases/platforms, untrusted boot history or invalid current collateral.
    pub fn reappraise_session(
        &self,
        session: &VerifiedSession,
        now_unix_ms: i64,
    ) -> Result<VerifiedSession, Error> {
        self.appraise_session(&session.channel, &session.archive, now_unix_ms)
    }

    /// Verify who sent a channel's evidence, with the public file of the boot that it names.
    ///
    /// # Errors
    /// Rejects the file of another boot, unlogged boots, failed appraisal and evidence that the
    /// boot's key did not sign.
    pub fn verify_session(
        &self,
        channel: &Arc<ChannelEvidence>,
        archive: &Arc<BootArchive>,
        now_unix_ms: i64,
    ) -> Result<VerifiedSession, Error> {
        if archive.boot_sha512() != &channel.boot_sha512 {
            return Err(invalid("boot archive is another gateway's"));
        }
        let session = self.appraise_session(channel, archive, now_unix_ms)?;
        // AMD signs reports with ECDSA alone. The logged boot's key signs the same report data, so
        // a forged hardware signature cannot bind a session to this boot. The report never
        // changes, so reappraisal does not repeat this check.
        session
            .boot
            .record()
            .report_data
            .signing_public_key
            .verify(
                &batch_signature_message(&channel.report_data),
                &channel.boot_signature,
            )
            .map_err(|_| invalid("boot key did not sign this report data"))?;
        Ok(session)
    }

    fn appraise_session(
        &self,
        channel: &Arc<ChannelEvidence>,
        archive: &Arc<BootArchive>,
        now_unix_ms: i64,
    ) -> Result<VerifiedSession, Error> {
        let boot = self.verify_logged_boot(archive, now_unix_ms)?;
        let live = self.verify_snp_report(
            &channel.report,
            &channel.report_data,
            &boot.record().gateway_release_id,
            now_unix_ms,
        )?;
        if live.report_id() != boot.hardware().report_id()
            || live.chip_id() != boot.hardware().chip_id()
        {
            return Err(invalid("live report belongs to a different boot"));
        }
        let validity = boot.hardware().validity().intersect(live.validity());
        Ok(VerifiedSession {
            boot,
            live,
            validity,
            snapshot_identity: Arc::clone(&self.identity),
            channel: Arc::clone(channel),
            archive: Arc::clone(archive),
        })
    }
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::Attestation(crate::format::brief(error))
}

#[cfg(all(test, feature = "staging"))]
mod tests;
