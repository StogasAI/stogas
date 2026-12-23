//! What each part of delivered evidence is worth by itself, for a page that shows evidence which
//! failed verification as a whole. The report grants nothing: it is no snapshot and cannot become
//! one, and no connection, receipt or archive check reads it.

use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use super::{
    Error, VerificationCheck, VerificationStep, Verifier, collateral, invalid, parse_json,
};
use crate::{
    ReleaseProvenance, StogasSignature, VerifiedCatalogRelease, VerifiedRelease,
    authority::{self, EvidenceDocument, SignedEvidence, VerifiedSigstore, payload_sha256},
};

/// Delivered evidence as it arrived, with what its valid parts say and why the others failed.
#[derive(Debug, Serialize)]
pub struct Examination {
    pub evidence_sha256: String,
    pub document: EvidenceDocument,
    pub signature: StogasSignature,
    pub inclusion: Value,
    /// When Rekor logged the signature, if both are valid.
    pub logged_at_unix_ms: Option<i64>,
    /// When Rekor logged the key manifest, if it is valid.
    pub key_manifest_logged_at_unix_ms: Option<i64>,
    /// The versions of Sigstore's files, if they are valid.
    pub sigstore: Option<Value>,
    pub gateways: Vec<ExaminedRelease<VerifiedRelease>>,
    pub catalogs: Vec<ExaminedRelease<VerifiedCatalogRelease>>,
    /// In the order of the checks. Without one, a first refresh accepts the evidence.
    pub failures: Vec<FailedPart>,
}

#[derive(Debug, Serialize)]
pub struct ExaminedRelease<T> {
    pub release_id: String,
    /// What the release says, if it is valid.
    pub release: Option<T>,
}

/// A part that did not pass its check.
#[derive(Debug, Serialize)]
pub struct FailedPart {
    pub step: VerificationStep,
    /// The release that the check was of.
    pub reference: Option<String>,
    #[serde(flatten)]
    pub finding: Finding,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Finding {
    /// The part is invalid.
    Failed { code: &'static str, reason: String },
    /// Only another part can vouch for it, and that one did not pass.
    Unsupported { needs: VerificationStep },
}

impl From<Error> for Finding {
    fn from(error: Error) -> Self {
        Self::Failed {
            code: error.code(),
            reason: error.to_string(),
        }
    }
}

impl From<authority::Error> for Finding {
    fn from(error: authority::Error) -> Self {
        Error::from(error).into()
    }
}

/// What a check needs from an earlier one.
fn needed<T>(part: Option<T>, needs: VerificationStep) -> Result<T, Finding> {
    part.ok_or(Finding::Unsupported { needs })
}

/// A release stands by the proofs of its two builders. The placeholders that a staging build has
/// in their place prove nothing, so only the evidence's signature vouches for such a release.
fn vouched(provenance: &ReleaseProvenance, signed: Option<()>) -> Result<(), Finding> {
    if matches!(provenance, ReleaseProvenance::Builders) {
        return Ok(());
    }
    needed(signed, VerificationStep::Signature)
}

struct Report<F> {
    observer: F,
    failures: Vec<FailedPart>,
}

impl<F: FnMut(VerificationCheck<'_>)> Report<F> {
    fn check<T>(
        &mut self,
        step: VerificationStep,
        reference: Option<&str>,
        check: impl FnOnce() -> Result<T, Finding>,
    ) -> Option<T> {
        match check() {
            Ok(value) => {
                (self.observer)(VerificationCheck {
                    step,
                    reference,
                    cached: false,
                });
                Some(value)
            }
            Err(finding) => {
                self.failures.push(FailedPart {
                    step,
                    reference: reference.map(str::to_owned),
                    finding,
                });
                None
            }
        }
    }
}

impl Verifier {
    /// Check each part of delivered evidence, also after one that fails. The first failure is why
    /// a refresh rejects the same bytes, except for one that would undo what this verifier
    /// accepted, which an examination neither reads nor changes.
    ///
    /// # Errors
    /// Rejects bytes that hold no evidence of this verifier's environment, or evidence in another
    /// version of its format, because none of their parts can be told apart.
    pub fn examine(
        &self,
        bytes: &[u8],
        now_unix_ms: i64,
        observer: impl FnMut(VerificationCheck<'_>),
    ) -> Result<Examination, Error> {
        use VerificationStep as Step;

        let value = parse_json(bytes)?;
        authority::check_formats(&value["document"])?;
        let revocations = Arc::new(collateral::Revocations::default());
        let revoked = revocations.observe(&value["document"], now_unix_ms);
        let SignedEvidence {
            document,
            signature,
            inclusion,
        } = serde_json::from_value(value).map_err(invalid)?;
        authority::check_shape(&document)?;
        let authority = self.authority.historical_authority()?;
        if document.environment != authority.environment() {
            return Err(authority::Error::Authority.into());
        }
        let mut report = Report {
            observer,
            failures: Vec::new(),
        };
        report.check(Step::Decode, None, || Ok(()));
        let sigstore = report.check(Step::Sigstore, None, || {
            Ok(Arc::new(VerifiedSigstore::verify(&document.sigstore)?))
        });
        let trust = sigstore.as_ref().map(|sigstore| sigstore.trusted_root());
        let keys = report.check(Step::KeyManifest, None, || {
            let manifest = serde_json::to_vec(&document.keys).map_err(invalid)?;
            let keys = authority.observe_keys(&manifest, needed(trust, Step::Sigstore)?)?;
            keys.valid_until(now_unix_ms)?;
            Ok(keys)
        });
        let key_manifest_logged_at_unix_ms =
            keys.as_ref().map(authority::VerifiedKeys::logged_unix_ms);
        let revoked = report.check(Step::VendorRevocations, None, || Ok(revoked?));
        let signed = report.check(Step::Signature, None, || {
            let keys = needed(keys, Step::KeyManifest)?;
            let sigstore = needed(sigstore.clone(), Step::Sigstore)?;
            let mut signed = authority.check(keys, document.clone(), sigstore, now_unix_ms)?;
            authority::verify_proof(&mut signed, signature.clone(), inclusion.clone())?;
            Ok(signed)
        });
        let proven = signed.as_ref().map(drop);

        let mut gateways = Vec::with_capacity(document.gateways.len());
        for gateway in &document.gateways {
            let release_id = payload_sha256(&gateway.document)?;
            let release = report.check(Step::GatewayRelease, Some(&release_id), || {
                let release = authority.verify_gateway(gateway, needed(trust, Step::Sigstore)?)?;
                vouched(&release.provenance, proven)?;
                Ok(release)
            });
            gateways.push(ExaminedRelease {
                release_id,
                release,
            });
        }
        let mut catalogs = Vec::with_capacity(document.catalogs.len());
        for catalog in &document.catalogs {
            let release_id = payload_sha256(&catalog.document)?;
            let release = report.check(Step::CatalogRelease, Some(&release_id), || {
                let release = authority.verify_catalog(catalog, needed(trust, Step::Sigstore)?)?;
                vouched(&release.provenance, proven)?;
                Ok(release)
            });
            catalogs.push(ExaminedRelease {
                release_id,
                release,
            });
        }
        // Whatever these parts hold, only the evidence's signature says that Stogas chose it.
        report.check(Step::HardwarePolicy, None, || {
            Ok(needed(signed.as_ref(), Step::Signature)?.verify_hardware_policies()?)
        });
        report.check(Step::VendorCollateral, None, || {
            needed(proven, Step::Signature)?;
            needed(revoked, Step::VendorRevocations)?;
            let rows = document.platforms.vendor_collateral();
            Ok(collateral::Store::verify(rows, None, revocations)?)
        });
        if document.onion_services.is_some() {
            report.check(Step::OnionServices, None, || {
                needed(proven, Step::Signature)
            });
        }
        Ok(Examination {
            evidence_sha256: payload_sha256(&document)?,
            logged_at_unix_ms: signed
                .as_ref()
                .and_then(|signed| signed.proof())
                .map(|proof| proof.logged_unix_ms),
            key_manifest_logged_at_unix_ms,
            sigstore: sigstore.map(|sigstore| sigstore.summary()),
            document,
            signature,
            inclusion,
            gateways,
            catalogs,
            failures: report.failures,
        })
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
