//! The same bounded binary evidence is used by TLS certificates and E2EE setup.
//! Parsing supplies untrusted bytes; hardware, boot and current evidence appraisal follow.

use super::BatchProof;
use crate::{format::FormatError, platform::Platform, signing::signature_length};
use thiserror::Error;

pub const MAX_EVIDENCE_BYTES: usize = 56 * 1024;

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
    /// The boot key's signature over the report data. The hardware signature on the report is
    /// classical, so a session must not rest on it alone.
    pub boot_signature: &'a [u8],
    pub proof: BatchProof,
    pub boot_document: &'a [u8],
    pub boot_inclusion: &'a [u8],
}

impl<'a> SessionEvidence<'a> {
    /// Borrow payload bytes and allocate only the bounded proof path.
    ///
    /// # Errors
    /// Rejects a platform that this version does not know, excessive, truncated, empty or trailing
    /// fields and invalid proofs.
    pub fn from_bytes(mut payload: &'a [u8]) -> Result<Self, Error> {
        if payload.len() > MAX_EVIDENCE_BYTES {
            return Err(Error::TooLarge);
        }
        // The platform comes first, because its hardware decides what the rest holds.
        let length = usize::from(take(&mut payload, 1)?[0]);
        let name = std::str::from_utf8(take(&mut payload, length)?).map_err(|_| Error::Framing)?;
        let platform = Platform::named(name)?.ok_or(Error::Framing)?;
        let report = take_field(&mut payload)?;
        if platform.read_report_data(report).is_none() {
            return Err(Error::Framing);
        }
        // A composite signature states its own length.
        let length = signature_length(payload).ok_or(Error::Framing)?;
        let boot_signature = take(&mut payload, length)?;
        let proof_len = take(&mut payload, 2)?;
        let proof_len = usize::from(u16::from_be_bytes([proof_len[0], proof_len[1]]));
        let proof = BatchProof::from_bytes(take(&mut payload, proof_len)?)?;
        let boot_document = take_field(&mut payload)?;
        let boot_inclusion = take_field(&mut payload)?;
        if !payload.is_empty() {
            return Err(Error::Framing);
        }
        Ok(Self {
            platform,
            report,
            boot_signature,
            proof,
            boot_document,
            boot_inclusion,
        })
    }
}

impl SessionEvidence<'_> {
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
    /// Rejects reports of another size, empty boot fields and oversized evidence.
    #[cfg(feature = "gateway")]
    pub fn encode(
        platform: Platform,
        report: &[u8],
        boot_signature: &[u8],
        proof: &BatchProof,
        boot_document: &[u8],
        boot_inclusion: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let name = platform.name().as_bytes();
        let proof = proof.to_bytes();
        if platform.read_report_data(report).is_none()
            || signature_length(boot_signature) != Some(boot_signature.len())
            || boot_document.is_empty()
            || boot_inclusion.is_empty()
        {
            return Err(Error::Framing);
        }
        let size = 1
            + name.len()
            + 4
            + report.len()
            + boot_signature.len()
            + 2
            + proof.len()
            + 4
            + boot_document.len()
            + 4
            + boot_inclusion.len();
        if size > MAX_EVIDENCE_BYTES {
            return Err(Error::TooLarge);
        }
        let mut payload = Vec::with_capacity(size);
        payload.push(u8::try_from(name.len()).map_err(|_| Error::Framing)?);
        payload.extend_from_slice(name);
        put_field(&mut payload, report)?;
        payload.extend_from_slice(boot_signature);
        payload.extend_from_slice(
            &u16::try_from(proof.len())
                .map_err(|_| Error::Framing)?
                .to_be_bytes(),
        );
        payload.extend_from_slice(&proof);
        put_field(&mut payload, boot_document)?;
        put_field(&mut payload, boot_inclusion)?;
        Ok(payload)
    }
}

#[cfg(feature = "gateway")]
fn put_field(payload: &mut Vec<u8>, field: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(field.len()).map_err(|_| Error::Framing)?;
    payload.extend_from_slice(&length.to_be_bytes());
    payload.extend_from_slice(field);
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], Error> {
    let (value, rest) = input.split_at_checked(length).ok_or(Error::Framing)?;
    *input = rest;
    Ok(value)
}

fn take_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let prefix = take(input, 4)?;
    let length = usize::try_from(u32::from_be_bytes(
        prefix.try_into().map_err(|_| Error::Framing)?,
    ))
    .map_err(|_| Error::Framing)?;
    if length == 0 {
        return Err(Error::Framing);
    }
    take(input, length)
}
