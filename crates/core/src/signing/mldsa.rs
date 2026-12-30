//! ML-DSA-87 (FIPS 204) over whole messages, without a context.
//!
//! It is one part of every signature, and alone it signs each attested TLS connection, because TLS
//! has no standard that combines it with P-384.

use super::Error;
// libcrux builds add AVX2 on x86-64 and NEON on ARM64, and pick a backend at run time.
use libcrux_ml_dsa::ml_dsa_87::{
    self as ml_dsa, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey,
};
use zeroize::{Zeroize as _, Zeroizing};

/// FIPS 204 ML-DSA-87 public key length.
pub const PUBLIC_KEY_BYTES: usize = 2592;
/// FIPS 204 ML-DSA-87 signature length.
pub const SIGNATURE_BYTES: usize = 4627;
/// The key-generation seed.
pub const SEED_BYTES: usize = 32;
/// DER `SubjectPublicKeyInfo` (RFC 9881) up to the key itself.
pub(super) const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// An expanded signing key, erased on drop and never implicitly cloned or formatted.
pub struct SigningKey {
    secret: MLDSA87SigningKey,
    public: [u8; PUBLIC_KEY_BYTES],
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.secret.as_ref_mut().zeroize();
    }
}

impl SigningKey {
    /// Derive a key from a cryptographically random seed; the caller owns seed erasure.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let pair = ml_dsa::generate_key_pair(*seed);
        Self {
            public: *pair.verification_key.as_ref(),
            secret: pair.signing_key,
        }
    }

    /// Generate a key from fresh operating-system randomness.
    ///
    /// # Errors
    /// Fails only when randomness is unavailable.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Randomness)?;
        Ok(Self::from_seed(&seed))
    }

    /// The FIPS 204 public key encoding, without an ASN.1 wrapper.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public
    }

    /// Sign using fresh randomness for each signature.
    ///
    /// # Errors
    /// Fails when randomness is unavailable or signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], Error> {
        let mut randomness = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *randomness).map_err(|_| Error::Randomness)?;
        self.sign_with_randomness(message, &randomness)
    }

    pub(super) fn sign_with_randomness(
        &self,
        message: &[u8],
        randomness: &[u8; 32],
    ) -> Result<[u8; SIGNATURE_BYTES], Error> {
        ml_dsa::sign(&self.secret, message, &[], *randomness)
            .map(|signature| *signature.as_ref())
            .map_err(|_| Error::Signing)
    }
}

/// Verify a signature of the whole message using a raw public key.
///
/// # Errors
/// Rejects wrong lengths and invalid signatures.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let public_key =
        MLDSA87VerificationKey::new(public_key.try_into().map_err(|_| Error::PublicKey)?);
    let signature = MLDSA87Signature::new(signature.try_into().map_err(|_| Error::Encoding)?);
    ml_dsa::verify(&public_key, message, &[], &signature).map_err(|_| Error::Verification)
}

/// Extract an ML-DSA-87 public key from its strict RFC 9881 `SubjectPublicKeyInfo`.
///
/// # Errors
/// Rejects trailing bytes, algorithm parameters, other algorithms and wrong key lengths.
pub fn public_key_from_spki(der: &[u8]) -> Result<&[u8; PUBLIC_KEY_BYTES], Error> {
    der.strip_prefix(&SPKI_PREFIX)
        .and_then(|key| key.try_into().ok())
        .ok_or(Error::PublicKey)
}
