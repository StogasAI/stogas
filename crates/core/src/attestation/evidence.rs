//! The same bounded binary evidence is used by TLS certificates and E2EE setup.
//! Parsing supplies untrusted bytes; hardware, boot and current evidence appraisal follow.

use super::BatchProof;
use crate::{
    format::FormatError,
    platform::Platform,
    signing::{SIGNATURE_BYTES, Signature},
};
use thiserror::Error;

/// A report of AMD with the boot key's signature and the longest proof takes 12,315 bytes.
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("session evidence exceeds the transport size limit")]
    TooLarge,
    #[error("invalid session evidence framing")]
    Framing,
    /// The gateway runs on a platform that this version does not know.
    #[error(transparent)]
    Platform(#[from] FormatError),
    #[error("invalid session evidence proof: {0}")]
    Proof(#[from] super::Error),
}

#[derive(Debug)]
pub struct SessionEvidence<'a> {
    /// The hardware that made the report.
    pub platform: Platform,
    pub report: &'a [u8],
    /// The SHA-512 of the gateway's boot document. The evidence hosts serve the document under this
    /// name, with the signature of Stogas and its log entry.
    pub boot_sha512: [u8; 64],
    /// The boot key's signature over the report data. The hardware signature on the report is
    /// classical, so a session must not rest on it alone.
    pub boot_signature: Signature,
    pub proof: BatchProof,
}

impl<'a> SessionEvidence<'a> {
    /// Borrow the report and allocate only the signature and the bounded proof path.
    ///
    /// # Errors
    /// Rejects a platform that this version does not know, excessive, truncated or trailing
    /// fields and invalid proofs.
    pub fn from_bytes(mut payload: &'a [u8]) -> Result<Self, Error> {
        if payload.len() > MAX_EVIDENCE_BYTES {
            return Err(Error::TooLarge);
        }
        // The platform comes first, because its hardware decides what the rest holds.
        let length = usize::from(take(&mut payload, 1)?[0]);
        let name = std::str::from_utf8(take(&mut payload, length)?).map_err(|_| Error::Framing)?;
        let platform = Platform::named(name)?.ok_or(Error::Framing)?;
        let length = u32::from_be_bytes(array(take(&mut payload, 4)?)?);
        let length = usize::try_from(length).map_err(|_| Error::Framing)?;
        let report = take(&mut payload, length)?;
        if platform.read_report_data(report).is_none() {
            return Err(Error::Framing);
        }
        Ok(Self {
            platform,
            report,
            boot_sha512: array(take(&mut payload, 64)?)?,
            boot_signature: Signature::from_bytes(&array(take(&mut payload, SIGNATURE_BYTES)?)?)
                .map_err(|_| Error::Framing)?,
            // The proof says how long its path is, so nothing can follow it.
            proof: BatchProof::from_bytes(payload)?,
        })
    }

    /// The 64 bytes that the guest had its hardware sign with the report.
    ///
    /// # Errors
    /// Rejects a report of another size than the platform's.
    pub(crate) fn report_data(&self) -> Result<&[u8; 64], Error> {
        self.platform
            .read_report_data(self.report)
            .ok_or(Error::Framing)
    }

    /// The framing read by `from_bytes`.
    ///
    /// # Errors
    /// Rejects reports of another size.
    #[cfg(feature = "gateway")]
    pub fn encode(
        platform: Platform,
        report: &[u8],
        boot_sha512: &[u8; 64],
        boot_signature: &[u8; SIGNATURE_BYTES],
        proof: &BatchProof,
    ) -> Result<Vec<u8>, Error> {
        if platform.read_report_data(report).is_none() {
            return Err(Error::Framing);
        }
        let name = platform.name().as_bytes();
        let payload = [
            &[u8::try_from(name.len()).map_err(|_| Error::Framing)?],
            name,
            &u32::try_from(report.len())
                .map_err(|_| Error::Framing)?
                .to_be_bytes(),
            report,
            boot_sha512,
            boot_signature,
            &proof.to_bytes(),
        ]
        .concat();
        if payload.len() > MAX_EVIDENCE_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(payload)
    }
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], Error> {
    let (value, rest) = input.split_at_checked(length).ok_or(Error::Framing)?;
    *input = rest;
    Ok(value)
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Framing)
}
