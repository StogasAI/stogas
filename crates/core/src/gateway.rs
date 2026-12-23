//! Gateway-side producers for the formats this crate verifies: boot keys and
//! documents, quote batches, session evidence, receipts and boot requests.
//! Only the gateway's native build enables this module.

use crate::{
    attestation::{BatchProof, Binding, MAX_BATCH_LEAVES, evidence::SessionEvidence},
    authority::Environment,
    evidence::boot::{self, BootRecord, BootReportData, BootRequestPurpose},
    kem::{MlKem1024P384, PrivateKey},
    log_batch::{self, Batch},
    platform::Platform,
    receipt::{self, ContentDigest, Receipt, Salt, Salts, Side, SignedReceipt, canonical},
    secret_release,
    signing::{self, Signature, SigningKey, mldsa},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{Kem as _, Serializable as _};
use std::sync::Mutex;
use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid gateway input: {0}")]
    Input(&'static str),
    #[error("boot provisioning authentication failed")]
    Authentication,
    #[error(transparent)]
    Signing(#[from] signing::Error),
}

impl From<secret_release::Error> for Error {
    fn from(error: secret_release::Error) -> Self {
        match error {
            secret_release::Error::InvalidInput(reason) => Self::Input(reason),
            secret_release::Error::Crypto | secret_release::Error::Authentication => {
                Self::Authentication
            }
        }
    }
}

/// One boot's signing key and one-time provisioning key.
///
/// Private keys never leave this value. The provisioning key is erased after its
/// one successful open; the signing key when this value drops.
pub struct NodeKeys {
    signing: SigningKey,
    recipient: Mutex<Option<PrivateKey>>,
    recipient_public: String,
}

impl NodeKeys {
    /// Derive both keys from independent random secrets: those of the signing key, and the
    /// MLKEM1024-P384 seed for provisioning. The caller erases its copies.
    ///
    /// # Errors
    /// Rejects a P-384 scalar that is zero or not below the order, from the signing secrets or
    /// from the provisioning seed's expansion.
    pub fn from_secrets(
        signing: &[u8; signing::SECRET_BYTES],
        provisioning: &[u8; 32],
    ) -> Result<Self, Error> {
        let recipient = PrivateKey::from_seed(Zeroizing::new(*provisioning))
            .map_err(|_| Error::Input("provisioning seed"))?;
        Ok(Self {
            signing: SigningKey::from_secrets(signing)?,
            recipient_public: URL_SAFE_NO_PAD
                .encode(MlKem1024P384::sk_to_pk(&recipient).to_bytes()),
            recipient: Mutex::new(Some(recipient)),
        })
    }

    /// SNP report data committing this boot's public keys, TLS key and registration challenge.
    ///
    /// # Errors
    /// Rejects an environment absent from this build.
    pub fn report_data(
        &self,
        environment: Environment,
        tls_spki_sha256: &[u8; 32],
        challenge: &[u8; 32],
    ) -> Result<[u8; 64], Error> {
        self.boot_report_data(environment, tls_spki_sha256, challenge)
            .commitment()
            .map_err(|_| Error::Input("boot report data"))
    }

    /// The exact logged boot document for a quote over `report_data` with the same inputs.
    ///
    /// # Errors
    /// Rejects reports of another size or whose report data commits other inputs.
    pub fn boot_document(
        &self,
        environment: Environment,
        tls_spki_sha256: &[u8; 32],
        challenge: &[u8; 32],
        report: &[u8],
        gateway_release_id: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let data = self.boot_report_data(environment, tls_spki_sha256, challenge);
        let commitment = data
            .commitment()
            .map_err(|_| Error::Input("boot report data"))?;
        // The report that this build's guest reads from its hardware.
        let platform = Platform::SevSnp;
        if platform.read_report_data(report) != Some(&commitment) {
            return Err(Error::Input("boot quote commits other report data"));
        }
        let record = BootRecord {
            schema: boot::BOOT_SCHEMA.into(),
            platform,
            gateway_release_id: hex::encode(gateway_release_id),
            report: URL_SAFE_NO_PAD.encode(report),
            report_data: data,
        };
        let value = serde_json::to_value(record).map_err(|_| Error::Input("boot document"))?;
        crate::canonical_json(&value)
            .map(String::into_bytes)
            .map_err(|_| Error::Input("boot document"))
    }

    /// Sign one registration acknowledgement or certificate renewal for this boot.
    ///
    /// # Errors
    /// Fails only when signing fails.
    pub fn sign_boot_request(
        &self,
        purpose: BootRequestPurpose,
        node_id: &str,
        issued_at_ms: i64,
    ) -> Result<Signature, Error> {
        Ok(self
            .signing
            .sign(&boot::request_message(purpose, node_id, issued_at_ms))?)
    }

    /// Sign one quote batch's report data, which binds its sessions to this boot under a key
    /// that hardware attestation does not hold.
    ///
    /// # Errors
    /// Fails only when signing fails.
    pub fn sign_quote_batch(&self, report_data: &[u8; 64]) -> Result<Signature, Error> {
        Ok(self
            .signing
            .sign(&crate::attestation::batch_signature_message(report_data))?)
    }

    /// Sign the request and response under the salts that the client's proof key gives the
    /// request, or under fresh ones, and the metadata bag without its `receipt` and `salts`
    /// members. The salts are returned once and kept nowhere.
    ///
    /// # Errors
    /// Rejects malformed or oversized metadata, and randomness or signing failures.
    pub fn sign_receipt(
        &self,
        boot_sha256: &[u8; 32],
        request: &ContentDigest,
        response: &ContentDigest,
        metadata: &[u8],
        proof_salts: Option<&[Salt; 2]>,
    ) -> Result<SignedReceipt, Error> {
        let salts = if let Some(salts) = proof_salts {
            *salts
        } else {
            let mut salts = [[0; canonical::SALT_BYTES]; 2];
            getrandom::fill(salts.as_flattened_mut()).map_err(|_| signing::Error::Randomness)?;
            salts
        };
        self.sign_salted_receipt(boot_sha256, [request, response], metadata, &salts)
    }

    fn sign_salted_receipt(
        &self,
        boot_sha256: &[u8; 32],
        [request, response]: [&ContentDigest; 2],
        metadata: &[u8],
        [request_salt, response_salt]: &[Salt; 2],
    ) -> Result<SignedReceipt, Error> {
        if metadata.len() > receipt::MAX_METADATA_BYTES {
            return Err(Error::Input("receipt metadata size"));
        }
        let metadata = crate::strict_json::from_slice(metadata)
            .map_err(|_| Error::Input("receipt metadata"))?;
        let digest =
            receipt::metadata_digest(&metadata).map_err(|_| Error::Input("receipt metadata"))?;
        let request_commitment = canonical::commitment(Side::Request, request_salt, request);
        let response_commitment = canonical::commitment(Side::Response, response_salt, response);
        let signature = self.signing.sign(&receipt::message(
            &request_commitment,
            &response_commitment,
            &digest,
        ))?;
        Ok(SignedReceipt {
            receipt: Receipt {
                schema: receipt::SCHEMA.into(),
                boot_sha256: hex::encode(boot_sha256),
                request_commitment: hex::encode(request_commitment),
                response_commitment: hex::encode(response_commitment),
                signature,
            },
            salts: Salts {
                request: Some(hex::encode(request_salt)),
                response: Some(hex::encode(response_salt)),
            },
        })
    }

    /// Seal one batch of request records: the root of their leaves, signed with this boot's
    /// key together with the batch's number, the times it opened and was sealed, and its size.
    /// The signature of a finished batch is a `lasting` one, which holds the SLH-DSA part.
    ///
    /// # Errors
    /// Rejects an empty or oversized batch, batch number zero, a node ID that is not one, times
    /// that cannot be written or that run backwards, and signing failures.
    pub fn sign_log_batch(
        &self,
        boot_sha256: &[u8; 32],
        node_id: &str,
        sequence: u32,
        [opened_at_ms, sealed_at_ms]: [i64; 2],
        leaves: &[log_batch::Hash],
        lasting: bool,
    ) -> Result<Batch, Error> {
        let leaf_count = u32::try_from(leaves.len())
            .ok()
            .filter(|count| (1..=log_batch::MAX_LEAVES).contains(count))
            .ok_or(Error::Input("log batch size"))?;
        let (Some(opened_at), Some(sealed_at)) = (
            log_batch::timestamp(opened_at_ms),
            log_batch::timestamp(sealed_at_ms),
        ) else {
            return Err(Error::Input("log batch times"));
        };
        if sequence == 0
            || sealed_at_ms < opened_at_ms
            || node_id.is_empty()
            || node_id.len() > 100
            || !node_id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(Error::Input("log batch identity"));
        }
        let root = log_batch::root(leaves);
        let message = log_batch::message(
            boot_sha256,
            sequence,
            opened_at_ms,
            sealed_at_ms,
            leaf_count,
            &root,
        );
        let signature = if lasting {
            self.signing.sign_lasting(&message)?
        } else {
            self.signing.sign(&message)?
        };
        Ok(Batch {
            schema: log_batch::SCHEMA.into(),
            node_id: node_id.into(),
            boot_sha256: hex::encode(boot_sha256),
            sequence,
            opened_at,
            sealed_at,
            leaf_count,
            root: hex::encode(root),
            signature,
        })
    }

    /// Open Control's provisioning envelope for this exact boot, then erase the
    /// provisioning key. A rejected envelope leaves the key in place.
    ///
    /// # Errors
    /// Rejects another boot, a malformed envelope, failed authentication or a
    /// provisioning key that has already opened its envelope.
    pub fn open_provisioning(
        &self,
        boot_sha256: &[u8; 32],
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut recipient = self
            .recipient
            .lock()
            .map_err(|_| Error::Input("provisioning key state"))?;
        let opened = secret_release::open_provisioning(
            recipient
                .as_ref()
                .ok_or(Error::Input("provisioning key already used"))?,
            boot_sha256,
            envelope,
        )?;
        *recipient = None;
        drop(recipient);
        Ok(opened)
    }

    fn boot_report_data(
        &self,
        environment: Environment,
        tls_spki_sha256: &[u8; 32],
        challenge: &[u8; 32],
    ) -> BootReportData {
        BootReportData {
            schema: boot::REPORT_DATA_SCHEMA.into(),
            environment,
            signing_public_key: self.signing.public_key().clone(),
            hpke_public_key: self.recipient_public.clone(),
            tls_spki_sha256: hex::encode(tls_spki_sha256),
            registration_challenge: hex::encode(challenge),
        }
    }
}

/// Fresh per-connection native TLS signer using pure ML-DSA-87. Its SPKI digest
/// enters the quote batch.
pub struct TlsKey(mldsa::SigningKey);

impl TlsKey {
    /// # Errors
    /// Fails only when randomness is unavailable.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(mldsa::SigningKey::generate()?))
    }

    #[must_use]
    pub const fn public_key(&self) -> &[u8; mldsa::PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }

    /// Sign a TLS 1.3 handshake transcript or this connection's certificate, with no context.
    ///
    /// # Errors
    /// Fails only when signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; mldsa::SIGNATURE_BYTES], Error> {
        Ok(self.0.sign(message)?)
    }
}

/// Leaf for one native TLS handshake.
#[must_use]
pub fn tls_leaf(
    environment: Environment,
    boot_sha512: &[u8; 64],
    challenge: &[u8; 32],
    signer_spki_sha512: &[u8; 64],
) -> [u8; 64] {
    Binding::NativeTls {
        environment,
        boot_evidence_sha512: *boot_sha512,
        challenge: *challenge,
        signer_spki_sha512: *signer_spki_sha512,
    }
    .leaf_hash()
}

/// Leaf for one encrypted session setup transcript.
#[must_use]
pub fn e2ee_leaf(
    environment: Environment,
    boot_sha512: &[u8; 64],
    transcript_sha512: &[u8; 64],
) -> [u8; 64] {
    Binding::E2eeSession {
        environment,
        boot_evidence_sha512: *boot_sha512,
        transcript_sha512: *transcript_sha512,
    }
    .leaf_hash()
}

/// Commit up to 1,024 channel leaves in one SNP report, returning its report data and
/// each leaf's proof in input order.
///
/// # Errors
/// Rejects empty or oversized batches.
pub fn quote_batch(leaves: &[[u8; 64]]) -> Result<([u8; 64], Vec<BatchProof>), Error> {
    let count = u16::try_from(leaves.len())
        .ok()
        .filter(|count| (1..=MAX_BATCH_LEAVES).contains(count))
        .ok_or(Error::Input("quote batch size"))?;
    let mut siblings = vec![Vec::new(); leaves.len()];
    let root = crate::attestation::subtree(leaves, &mut siblings);
    let proofs = siblings
        .into_iter()
        .zip(0..)
        .map(|(siblings, index)| BatchProof::new(count, index, siblings))
        .collect();
    Ok((crate::attestation::batch_report_data(count, &root), proofs))
}

/// Encode the session evidence shared by native certificates and encrypted setup.
///
/// The boot signature is the quote batch's, as [`Signature::to_bytes`] writes it. `certificate`
/// selects the CMW extension value instead of the bare payload.
///
/// # Errors
/// Rejects invalid fields and evidence beyond the transport limit.
pub fn session_evidence(
    report: &[u8],
    boot_signature: &[u8; signing::SIGNATURE_BYTES],
    proof: &[u8],
    boot_document: &[u8],
    boot_inclusion: &[u8],
    certificate: bool,
) -> Result<Vec<u8>, Error> {
    let proof = BatchProof::from_bytes(proof).map_err(|_| Error::Input("quote proof"))?;
    let payload = SessionEvidence::encode(
        Platform::SevSnp,
        report,
        boot_signature,
        &proof,
        boot_document,
        boot_inclusion,
    )
    .map_err(|_| Error::Input("session evidence"))?;
    if certificate {
        SessionEvidence::extension(&payload).map_err(|_| Error::Input("session evidence"))
    } else {
        Ok(payload)
    }
}
