//! Composite ML-DSA-87 with ECDSA P-384 and SHA-512 for every Stogas-controlled signature.
//!
//! This is RFC 10073's `id-MLDSA87-ECDSA-P384-SHA512`, byte for byte: ML-DSA-87 and ECDSA
//! both sign one message representative and both must verify, so forging a signature
//! requires breaking both algorithms. Formats own their purpose separation and encodings,
//! so the composite application context is always empty.
//!
//! The RFC encodes the ECDSA signature as DER, whose length varies, so a composite
//! signature has a largest size and states its own length. This verifier is stricter than
//! the RFC in one point: it accepts only the lower of the two `s` values that verify, so
//! nobody can turn one valid signature into another, as nobody can with ML-DSA.

use p384::{
    ecdsa::{
        self,
        signature::hazmat::{PrehashVerifier as _, RandomizedPrehashSigner as _},
    },
    elliptic_curve::scalar::IsHigh as _,
};
use sha2::{Digest as _, Sha384, Sha512};
use spki::{ObjectIdentifier, SubjectPublicKeyInfoRef, der::Decode as _};

pub mod mldsa;

/// The uncompressed P-384 point: `0x04`, then both coordinates.
const ECDSA_PUBLIC_KEY_BYTES: usize = 97;
/// The longest DER `Ecdsa-Sig-Value` of P-384: two 49-byte integers.
const ECDSA_MAX_SIGNATURE_BYTES: usize = 104;
/// The ML-DSA-87 public key, then the uncompressed P-384 point.
pub const PUBLIC_KEY_BYTES: usize = mldsa::PUBLIC_KEY_BYTES + ECDSA_PUBLIC_KEY_BYTES;
/// The longest signature: the ML-DSA-87 signature, then the DER ECDSA signature.
pub const MAX_SIGNATURE_BYTES: usize = mldsa::SIGNATURE_BYTES + ECDSA_MAX_SIGNATURE_BYTES;
/// The ML-DSA-87 key-generation seed.
pub const SEED_BYTES: usize = 32;
/// The P-384 private scalar, big-endian.
pub const ECDSA_SECRET_BYTES: usize = 48;
/// The message representative each component signs.
pub const REPRESENTATIVE_BYTES: usize = PREFIX.len() + LABEL.len() + 1 + 64;
const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.49");
/// The DER `SubjectPublicKeyInfo` of a composite key up to the key itself: the algorithm
/// without parameters, and the header of the bit string.
const SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x0a, 0x92, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31,
    0x03, 0x82, 0x0a, 0x82, 0x00,
];
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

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
    /// The private scalar is zero or not below the order of P-384.
    #[error("invalid signing secret")]
    Secret,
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
    ecdsa: ecdsa::SigningKey,
    public: [u8; PUBLIC_KEY_BYTES],
}

impl SigningKey {
    /// Derive a key from two independent random secrets: the ML-DSA-87 seed and the P-384
    /// scalar. The caller owns their erasure.
    ///
    /// # Errors
    /// Rejects a scalar that is zero or not below the order of P-384, which random bytes
    /// are with a chance below 2^-190.
    pub fn from_secrets(
        mldsa_seed: &[u8; SEED_BYTES],
        ecdsa_secret: &[u8; ECDSA_SECRET_BYTES],
    ) -> Result<Self, Error> {
        let mldsa = mldsa::SigningKey::from_seed(mldsa_seed);
        let ecdsa = ecdsa::SigningKey::from_slice(ecdsa_secret).map_err(|_| Error::Secret)?;
        let mut public = [0; PUBLIC_KEY_BYTES];
        let (mldsa_public, ecdsa_public) = public.split_at_mut(mldsa::PUBLIC_KEY_BYTES);
        mldsa_public.copy_from_slice(mldsa.public_key());
        ecdsa_public.copy_from_slice(ecdsa.verifying_key().to_sec1_point(false).as_bytes());
        Ok(Self {
            mldsa,
            ecdsa,
            public,
        })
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

    /// Sign with hedged ML-DSA-87 and hedged ECDSA: each takes fresh randomness, and RFC
    /// 6979 also derives the ECDSA secret number from the key and the message, so a failed
    /// random source cannot repeat one.
    ///
    /// # Errors
    /// Fails when randomness is unavailable or either component fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let representative = representative(message);
        let mut signature = Vec::with_capacity(MAX_SIGNATURE_BYTES);
        signature.extend_from_slice(&self.mldsa.sign(&representative, LABEL)?);
        let ecdsa: ecdsa::Signature = self
            .ecdsa
            .sign_prehash_with_rng(&mut getrandom::SysRng, &Sha384::digest(representative))
            .map_err(|_| Error::Randomness)?;
        signature.extend_from_slice(ecdsa.normalize_s().to_der().as_bytes());
        Ok(signature)
    }
}

/// The length of the composite signature that starts `bytes`, read from its ECDSA part's
/// DER header, for formats that hold a signature before other fields.
#[must_use]
pub fn signature_length(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(mldsa::SIGNATURE_BYTES..mldsa::SIGNATURE_BYTES + 2)?;
    let length = mldsa::SIGNATURE_BYTES + 2 + usize::from(header[1]);
    (header[0] == 0x30 && length <= MAX_SIGNATURE_BYTES && length <= bytes.len()).then_some(length)
}

/// Verify a composite signature using a raw composite public key and the exact message.
/// The ECDSA part has one accepted encoding: canonical DER with the lower `s`.
///
/// # Errors
/// Rejects wrong lengths and any component that does not verify.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public_key.len() != PUBLIC_KEY_BYTES
        || signature.len() <= mldsa::SIGNATURE_BYTES
        || signature.len() > MAX_SIGNATURE_BYTES
    {
        return Err(Error::Length);
    }
    let (mldsa_key, ecdsa_key) = public_key.split_at(mldsa::PUBLIC_KEY_BYTES);
    let (mldsa_signature, ecdsa_signature) = signature.split_at(mldsa::SIGNATURE_BYTES);
    let representative = representative(message);
    mldsa::verify(mldsa_key, &representative, LABEL, mldsa_signature)?;
    verify_ecdsa(ecdsa_key, &Sha384::digest(representative), ecdsa_signature)
}

/// ECDSA P-384 verification of the classical component over a SHA-384 digest.
fn verify_ecdsa(public_key: &[u8], digest: &[u8], signature: &[u8]) -> Result<(), Error> {
    // SEC 1 also has a compressed form, which RFC 10073 does not accept.
    if public_key.len() != ECDSA_PUBLIC_KEY_BYTES || public_key[0] != 4 {
        return Err(Error::Verification);
    }
    let key = ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Error::Verification)?;
    let parsed = ecdsa::Signature::from_der(signature).map_err(|_| Error::Verification)?;
    if bool::from(parsed.s().is_high()) || parsed.to_der().as_bytes() != signature {
        return Err(Error::Verification);
    }
    key.verify_prehash(digest, &parsed)
        .map_err(|_| Error::Verification)
}

/// What each component key signs when the two keys are remote, such as two Transit keys.
///
/// ML-DSA-87 signs `mldsa_mu` as FIPS 204's external message representative; ECDSA P-384
/// signs `ecdsa_digest` as a SHA-384 digest. [`join_remote_signature`] joins the results.
pub struct RemoteSigningInput {
    pub mldsa_mu: [u8; 64],
    pub ecdsa_digest: [u8; 48],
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
    let representative = representative(message);
    Ok(RemoteSigningInput {
        mldsa_mu: mldsa::message_representative(
            &public_key[..mldsa::PUBLIC_KEY_BYTES],
            &representative,
            LABEL,
        )?,
        ecdsa_digest: Sha384::digest(representative).into(),
    })
}

/// Join two remote component signatures into the composite signature of `message`, and
/// verify it. A remote ECDSA signer returns either `s` value, so this writes the lower one.
///
/// # Errors
/// Rejects malformed components and a result that does not verify.
pub fn join_remote_signature(
    public_key: &[u8],
    message: &[u8],
    mldsa_signature: &[u8],
    ecdsa_signature: &[u8],
) -> Result<Vec<u8>, Error> {
    if mldsa_signature.len() != mldsa::SIGNATURE_BYTES {
        return Err(Error::Length);
    }
    let ecdsa = ecdsa::Signature::from_der(ecdsa_signature).map_err(|_| Error::Verification)?;
    let signature = [mldsa_signature, ecdsa.normalize_s().to_der().as_bytes()].concat();
    verify(public_key, message, &signature)?;
    Ok(signature)
}

/// Extract a composite public key from its strict DER `SubjectPublicKeyInfo` encoding.
///
/// # Errors
/// Rejects trailing bytes, algorithm parameters, other algorithms and wrong key lengths.
pub fn public_key_from_spki(der: &[u8]) -> Result<&[u8; PUBLIC_KEY_BYTES], Error> {
    spki_key(der, OID)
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
