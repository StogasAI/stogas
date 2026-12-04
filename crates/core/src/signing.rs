//! Composite ML-DSA-87 with Ed25519 and SHA-512 for every Stogas-controlled signature.
//!
//! The construction is that of draft-ietf-lamps-pq-composite-sigs: ML-DSA-87 and Ed25519
//! both sign one message representative and both must verify, so forging a signature
//! requires breaking both algorithms. The draft registers ML-DSA-87 only with P-384, P-521,
//! brainpoolP384r1, Ed448 and RSA, so this pair has its own label and its own object
//! identifier, and no other party's software reads it. Formats own their purpose separation
//! and encodings, so the composite application context is always empty.

use ed25519_dalek::{Signature, Signer as _, VerifyingKey};
use sha2::{Digest as _, Sha512};
use spki::{ObjectIdentifier, SubjectPublicKeyInfoRef, der::Decode as _};

pub mod mldsa;

/// The ML-DSA-87 public key, then the Ed25519 public key.
pub const PUBLIC_KEY_BYTES: usize = mldsa::PUBLIC_KEY_BYTES + 32;
/// The ML-DSA-87 signature, then the Ed25519 signature.
pub const SIGNATURE_BYTES: usize = mldsa::SIGNATURE_BYTES + 64;
/// Each component's private key: an ML-DSA-87 key-generation seed or an Ed25519 secret.
pub const SEED_BYTES: usize = 32;
/// The message representative each component signs.
pub const REPRESENTATIVE_BYTES: usize = PREFIX.len() + LABEL.len() + 1 + 64;
/// The DER `SubjectPublicKeyInfo` of a composite key up to the key itself: the algorithm
/// 2.25.267206520927068914788145359290487281540, without parameters, and the header of the bit
/// string. The identifier is the UUID c9061a9f-abf8-45f5-a3ad-702e1d5c1784 under ITU-T X.667's
/// arc, which needs no registration. The key has one length, so this is the only encoding.
const SPKI_PREFIX: [u8; 33] = [
    0x30, 0x82, 0x0a, 0x5d, 0x30, 0x16, 0x06, 0x14, 0x69, 0x83, 0x92, 0x86, 0x8d, 0xa7, 0xf5, 0xbf,
    0xc2, 0x97, 0xeb, 0xa3, 0xd6, 0xdc, 0x85, 0xe1, 0xea, 0xf0, 0xaf, 0x04, 0x03, 0x82, 0x0a, 0x41,
    0x00,
];
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-Ed25519-SHA512";

/// Signature errors contain no key or document material.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum Error {
    /// The document exceeds the shared bounded-input profile.
    #[error("signed document exceeds the input limit")]
    TooLarge,
    /// The fixed profile's public key or signature length differs.
    #[error("invalid signature key or signature length")]
    Length,
    /// The SPKI is malformed, uses another algorithm, or has parameters.
    #[error("invalid signature public key encoding")]
    PublicKey,
    /// FIPS 204 limits the signing context to 255 bytes.
    #[error("ML-DSA signing context exceeds 255 bytes")]
    Context,
    /// The signature is malformed or does not authenticate this message.
    #[error("signature verification failed")]
    Verification,
    /// Signature generation failed.
    #[error("signing failed")]
    Signing,
    /// The platform could not supply cryptographic randomness.
    #[error("cryptographic randomness is unavailable")]
    Randomness,
}

/// A composite signing key whose components are erased on drop and never
/// implicitly cloned or formatted.
pub struct SigningKey {
    mldsa: mldsa::SigningKey,
    ed25519: ed25519_dalek::SigningKey,
    public: [u8; PUBLIC_KEY_BYTES],
}

impl SigningKey {
    /// Derive a key from two independent random component seeds, ML-DSA-87 first;
    /// the caller owns seed erasure.
    #[must_use]
    pub fn from_seeds([mldsa_seed, ed25519_secret]: &[[u8; SEED_BYTES]; 2]) -> Self {
        let mldsa = mldsa::SigningKey::from_seed(mldsa_seed);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519_secret);
        let mut public = [0; PUBLIC_KEY_BYTES];
        let (mldsa_public, ed25519_public) = public.split_at_mut(mldsa::PUBLIC_KEY_BYTES);
        mldsa_public.copy_from_slice(mldsa.public_key());
        ed25519_public.copy_from_slice(ed25519.verifying_key().as_bytes());
        Self {
            mldsa,
            ed25519,
            public,
        }
    }

    /// The raw composite public key, without an ASN.1 wrapper.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public
    }

    /// Encode the public key as DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn public_key_spki(&self) -> Vec<u8> {
        [SPKI_PREFIX.as_slice(), &self.public].concat()
    }

    /// Sign with hedged ML-DSA-87 and deterministic Ed25519.
    ///
    /// # Errors
    /// Fails when randomness is unavailable or either component fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], Error> {
        let representative = representative(message);
        let mut signature = [0; SIGNATURE_BYTES];
        let (mldsa_signature, ed25519_signature) = signature.split_at_mut(mldsa::SIGNATURE_BYTES);
        mldsa_signature.copy_from_slice(&self.mldsa.sign(&representative, LABEL)?);
        ed25519_signature.copy_from_slice(&self.ed25519.sign(&representative).to_bytes());
        Ok(signature)
    }
}

/// Verify a composite signature using a raw composite public key and the exact message.
/// Ed25519 verification is strict: it rejects weak keys and non-canonical encodings.
///
/// # Errors
/// Rejects wrong lengths and any component that does not verify.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public_key.len() != PUBLIC_KEY_BYTES || signature.len() != SIGNATURE_BYTES {
        return Err(Error::Length);
    }
    let (mldsa_key, ed25519_key) = public_key.split_at(mldsa::PUBLIC_KEY_BYTES);
    let (mldsa_signature, ed25519_signature) = signature.split_at(mldsa::SIGNATURE_BYTES);
    let representative = representative(message);
    mldsa::verify(mldsa_key, &representative, LABEL, mldsa_signature)?;
    verify_ed25519(ed25519_key, &representative, ed25519_signature)
}

/// Strict Ed25519 (RFC 8032) verification of the classical component.
fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    VerifyingKey::try_from(public_key)
        .and_then(|key| key.verify_strict(message, &Signature::from_slice(signature)?))
        .map_err(|_| Error::Verification)
}

/// What each component key signs when the two keys are remote, such as two Transit keys.
///
/// ML-DSA-87 signs `mldsa_mu` as FIPS 204's external message representative;
/// Ed25519 signs `ed25519_message`. Join the signatures in that order and verify
/// the result before use.
pub struct RemoteSigningInput {
    pub mldsa_mu: [u8; 64],
    pub ed25519_message: [u8; REPRESENTATIVE_BYTES],
}

/// Prepare remote component signing for a raw composite public key.
///
/// # Errors
/// Rejects invalid public-key lengths and oversized messages.
pub fn remote_signing_input(
    public_key: &[u8],
    message: &[u8],
) -> Result<RemoteSigningInput, Error> {
    if public_key.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Length);
    }
    if message.len() > crate::MAX_INPUT_BYTES {
        return Err(Error::TooLarge);
    }
    let ed25519_message = representative(message);
    Ok(RemoteSigningInput {
        mldsa_mu: mldsa::message_representative(
            &public_key[..mldsa::PUBLIC_KEY_BYTES],
            &ed25519_message,
            LABEL,
        )?,
        ed25519_message,
    })
}

/// Extract a composite public key from its strict DER `SubjectPublicKeyInfo` encoding.
///
/// # Errors
/// Rejects trailing bytes, algorithm parameters, other algorithms and wrong key lengths.
pub fn public_key_from_spki(der: &[u8]) -> Result<&[u8; PUBLIC_KEY_BYTES], Error> {
    let key = der.strip_prefix(&SPKI_PREFIX).ok_or(Error::PublicKey)?;
    key.try_into().map_err(|_| Error::Length)
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty context.
fn representative(message: &[u8]) -> [u8; REPRESENTATIVE_BYTES] {
    let digest = Sha512::digest(message);
    let mut output = [0; REPRESENTATIVE_BYTES];
    for (byte, value) in output
        .iter_mut()
        .zip(PREFIX.iter().chain(LABEL).chain(&[0]).chain(&digest))
    {
        *byte = *value;
    }
    output
}

fn spki_key<const N: usize>(der: &[u8], oid: ObjectIdentifier) -> Result<&[u8; N], Error> {
    let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|_| Error::PublicKey)?;
    if spki.algorithm.oid != oid || spki.algorithm.parameters.is_some() {
        return Err(Error::PublicKey);
    }
    spki.subject_public_key
        .as_bytes()
        .ok_or(Error::PublicKey)?
        .try_into()
        .map_err(|_| Error::Length)
}

#[cfg(test)]
mod tests;
