//! The signature of every key that Stogas controls.
//!
//! A signer holds three keys, and each signs the whole message by its own standard, without a
//! context:
//!
//! - ML-DSA-87 (FIPS 204) rests on lattices and resists quantum computers.
//! - ECDSA P-384 with SHA-384 (FIPS 186-5) holds if lattices do not.
//! - The third rests on SHA-2 alone, so it holds if both of these break. The root and online keys
//!   are stored, and use SLH-DSA-SHA2-256s (FIPS 205). A gateway's key exists only in the memory of
//!   one guest, so it can count its signatures and uses HSS/LMS (RFC 8554, NIST SP 800-208), whose
//!   signatures are a fifth as long and take a tenth of a millisecond instead of half a second.
//!
//! What someone may check years later holds all three parts: key manifests, evidence, releases,
//! boots, receipts and request records. What is checked once, at the moment, may leave out the
//! third, as session evidence does.
//!
//! Every part that a signature holds must verify, so a forger has to break every algorithm. Each
//! part is the plain signature of its standard, so whoever may rely on one of them alone can check
//! that one with any tool. Formats state their purpose inside the message.

use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(any(feature = "gateway", test))]
use p384::ecdsa::signature::hazmat::RandomizedPrehashSigner as _;
use p384::{
    ecdsa::{self, signature::hazmat::PrehashVerifier as _},
    elliptic_curve::scalar::IsHigh as _,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use slh_dsa::Sha2_256s;
use stogas_lms::{HashFunction, Height, Tree, Width};

pub mod mldsa;

/// An uncompressed point: `0x04`, then both coordinates.
const ECDSA_PUBLIC_KEY_BYTES: usize = 97;
const SLHDSA_PUBLIC_KEY_BYTES: usize = 64;
const HSS_PUBLIC_KEY_BYTES: usize = 60;
/// `r` and `s`.
const ECDSA_SIGNATURE_BYTES: usize = 96;
const SLHDSA_SIGNATURE_BYTES: usize = 29_792;
const HSS_SIGNATURE_BYTES: usize = stogas_lms::signature_bytes(HashFunction::Sha256, &HSS_TREES);

/// The trees of a gateway's HSS/LMS key from the top. It makes 2^35 signatures, which last more
/// than a year at a thousand each second. The upper trees sign only the keys of the trees below
/// them, with the kind of one-time key that is short and slow, and the lowest one signs messages
/// with the fast kind.
const HSS_TREES: [Tree; 3] = {
    let upper = Tree {
        height: Height::H10,
        width: Width::W8,
    };
    let lowest = Tree {
        height: Height::H15,
        width: Width::W4,
    };
    [upper, upper, lowest]
};

/// ML-DSA-87's 32-byte seed and the 48-byte P-384 scalar.
#[cfg(any(feature = "gateway", test))]
const FIRST_SECRET_BYTES: usize = mldsa::SEED_BYTES + 48;
/// The secrets of a gateway's signer: those of the first two keys, and the 32 bytes that HSS/LMS
/// starts from.
#[cfg(any(feature = "gateway", test))]
pub const SECRET_BYTES: usize = FIRST_SECRET_BYTES + stogas_lms::SECRET_BYTES;
/// The two parts that every signature holds: ML-DSA-87, then `r` and `s` of ECDSA.
pub const SIGNATURE_BYTES: usize = mldsa::SIGNATURE_BYTES + ECDSA_SIGNATURE_BYTES;

// DER `SubjectPublicKeyInfo` up to the key itself. Every key here has one length, so the encoding
// before it never changes.
const ECDSA_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
const SLHDSA_SPKI_PREFIX: [u8; 18] = [
    0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18, 0x03,
    0x41, 0x00,
];
const HSS_SPKI_PREFIX: [u8; 20] = [
    0x30, 0x4e, 0x30, 0x0d, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03,
    0x11, 0x03, 0x3d, 0x00,
];

/// Signature errors contain no key or document material.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum Error {
    /// A public key is malformed, is of another algorithm or is not a valid key.
    #[error("invalid signature public key")]
    PublicKey,
    /// The P-384 scalar is zero or not below the order of the curve.
    #[error("invalid signing secret")]
    Secret,
    /// A part is missing, of another length or not in its only accepted form.
    #[error("invalid signature encoding")]
    Encoding,
    /// A part does not authenticate this message, or a lasting record lacks its third part.
    #[error("signature verification failed")]
    Verification,
    /// Signature generation failed, or the key has made all of its signatures.
    #[error("signing failed")]
    Signing,
    /// The platform could not supply cryptographic randomness.
    #[error("cryptographic randomness is unavailable")]
    Randomness,
}

/// The public keys of one signer.
///
/// JSON holds each as the standard base64 of its DER `SubjectPublicKeyInfo`, which is the text
/// inside a PEM file.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "EncodedPublicKey", into = "EncodedPublicKey")]
pub struct PublicKey {
    mldsa87: Box<[u8; mldsa::PUBLIC_KEY_BYTES]>,
    ecdsa_p384: ecdsa::VerifyingKey,
    hashes: HashKey,
}

/// The key of the third part, which rests on hashes alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashKey {
    /// Of a key that is stored.
    SlhDsa([u8; SLHDSA_PUBLIC_KEY_BYTES]),
    /// Of a key that exists only in the memory of one gateway.
    HssLms([u8; HSS_PUBLIC_KEY_BYTES]),
}

impl HashKey {
    /// Whether `signature` is of this key's algorithm and authenticates the message.
    fn verifies(&self, message: &[u8], signature: &HashSignature) -> bool {
        match (self, signature) {
            (Self::SlhDsa(key), HashSignature::SlhDsa(signature)) => {
                slh_dsa::VerifyingKey::<Sha2_256s>::try_from(key.as_slice())
                    .and_then(|key| {
                        let signature = slh_dsa::Signature::try_from(signature.as_slice())?;
                        key.try_verify_with_context(message, &[], &signature)
                    })
                    .is_ok()
            }
            (Self::HssLms(key), HashSignature::HssLms(signature)) => {
                stogas_lms::VerifyingKey::from_bytes(key)
                    .is_ok_and(|key| key.verify(message, signature.as_slice()).is_ok())
            }
            _ => false,
        }
    }
}

impl PublicKey {
    /// Verify every part that the signature holds.
    ///
    /// # Errors
    /// Rejects a signature with any part that does not verify.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        mldsa::verify(
            self.mldsa87.as_slice(),
            message,
            signature.mldsa87.as_slice(),
        )?;
        self.ecdsa_p384
            .verify_prehash(&Sha384::digest(message), &signature.ecdsa_p384)
            .map_err(|_| Error::Verification)?;
        signature
            .hashes
            .as_ref()
            .is_none_or(|part| self.hashes.verifies(message, part))
            .then_some(())
            .ok_or(Error::Verification)
    }

    /// Verify the signature of what someone may check years later, which holds all three parts.
    ///
    /// # Errors
    /// Rejects what [`Self::verify`] rejects, and a signature without the third part.
    pub fn verify_lasting(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        if !signature.is_lasting() {
            return Err(Error::Verification);
        }
        self.verify(message, signature)
    }

    /// Join the parts that the three remote keys of a stored signer made of `message`, and verify
    /// them. ECDSA is DER, and a remote signer returns either `s`.
    ///
    /// # Errors
    /// Rejects malformed parts and a result that does not verify.
    pub fn join(
        &self,
        message: &[u8],
        mldsa87: &[u8],
        ecdsa_p384: &[u8],
        slhdsa_sha2_256s: &[u8],
    ) -> Result<Signature, Error> {
        let signature = Signature {
            mldsa87: boxed(mldsa87)?,
            ecdsa_p384: ecdsa::Signature::from_der(ecdsa_p384)
                .map_err(|_| Error::Encoding)?
                .normalize_s(),
            hashes: Some(HashSignature::SlhDsa(boxed(slhdsa_sha2_256s)?)),
        };
        self.verify_lasting(message, &signature)?;
        Ok(signature)
    }

    /// Whether two signers share a key of any algorithm.
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.mldsa87 == other.mldsa87
            || self.ecdsa_p384 == other.ecdsa_p384
            || self.hashes == other.hashes
    }
}

/// One signature of a message.
///
/// JSON holds each part as standard base64, and ECDSA as the DER that certificates and command-line
/// tools use. ECDSA has two values of `s` that verify, and this holds only the lower one, so
/// nobody can turn one valid signature into another.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "EncodedSignature", into = "EncodedSignature")]
pub struct Signature {
    mldsa87: Box<[u8; mldsa::SIGNATURE_BYTES]>,
    ecdsa_p384: ecdsa::Signature,
    hashes: Option<HashSignature>,
}

/// The third part, which rests on hashes alone.
#[derive(Clone, Debug, PartialEq, Eq)]
enum HashSignature {
    SlhDsa(Box<[u8; SLHDSA_SIGNATURE_BYTES]>),
    HssLms(Box<[u8; HSS_SIGNATURE_BYTES]>),
}

impl Signature {
    /// Whether the signature holds all three parts.
    #[must_use]
    pub const fn is_lasting(&self) -> bool {
        self.hashes.is_some()
    }

    /// The first two parts, as sessions and Rekor carry the signature of a document.
    #[must_use]
    pub fn without_hashes(&self) -> Self {
        Self {
            hashes: None,
            ..self.clone()
        }
    }

    /// The two parts that every signature holds, as session evidence frames them.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
        let mut bytes = [0; SIGNATURE_BYTES];
        let (mldsa87, ecdsa_p384) = bytes.split_at_mut(mldsa::SIGNATURE_BYTES);
        mldsa87.copy_from_slice(self.mldsa87.as_slice());
        ecdsa_p384.copy_from_slice(&self.ecdsa_p384.to_bytes());
        bytes
    }

    /// Read what [`Self::to_bytes`] writes.
    ///
    /// # Errors
    /// Rejects ECDSA values outside their range and the higher `s`.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_BYTES]) -> Result<Self, Error> {
        let (mldsa87, ecdsa_p384) = bytes.split_at(mldsa::SIGNATURE_BYTES);
        Ok(Self {
            mldsa87: boxed(mldsa87)?,
            ecdsa_p384: lower_s(ecdsa::Signature::from_slice(ecdsa_p384))?,
            hashes: None,
        })
    }
}

/// The private keys of one gateway's signer, erased on drop and never implicitly cloned or
/// formatted.
#[cfg(any(feature = "gateway", test))]
pub struct SigningKey {
    first: FirstKeys,
    /// Counts its signatures, so it makes one at a time.
    hss_lms: std::sync::Mutex<stogas_lms::SigningKey>,
    public: PublicKey,
}

#[cfg(any(feature = "gateway", test))]
impl SigningKey {
    /// Derive the three keys from independent random secrets, which must never make another signer:
    /// HSS/LMS uses each of its one-time keys once. The caller owns the erasure of the secrets.
    /// This takes two to three seconds of one processor, spread over all of them.
    ///
    /// # Errors
    /// Rejects a P-384 scalar that is zero or not below the order, which random bytes are with a
    /// chance below 2^-190.
    pub fn from_secrets(secrets: &[u8; SECRET_BYTES]) -> Result<Self, Error> {
        let (first, secret) = secrets.split_at(FIRST_SECRET_BYTES);
        let first = FirstKeys::from_secrets(first.try_into().map_err(|_| Error::Secret)?)?;
        let Ok(hss_lms) =
            stogas_lms::SigningKey::generate(HashFunction::Sha256, HSS_TREES, |bytes| {
                bytes.copy_from_slice(secret);
                Ok::<_, std::convert::Infallible>(())
            });
        let public = hss_lms.verifying_key().to_bytes();
        Ok(Self {
            public: first.public_key(HashKey::HssLms(
                public.try_into().map_err(|_| Error::PublicKey)?,
            )),
            first,
            hss_lms: std::sync::Mutex::new(hss_lms),
        })
    }

    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Sign what is checked once, at the moment, without the third part.
    ///
    /// # Errors
    /// Fails when randomness is unavailable or a part fails.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        self.first.sign(message)
    }

    /// Sign what someone may check years later, with all three parts.
    ///
    /// # Errors
    /// Fails when randomness is unavailable, a part fails or the key has made all of its 2^35
    /// signatures.
    pub fn sign_lasting(&self, message: &[u8]) -> Result<Signature, Error> {
        let mut signature = self.first.sign(message)?;
        // A panic while signing poisons the lock. The one-time key counts as used before anything
        // is made with it, so the next signature is safe.
        let hss_lms = self
            .hss_lms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sign(message)
            .ok_or(Error::Signing)?;
        signature.hashes = Some(HashSignature::HssLms(boxed(&hss_lms)?));
        Ok(signature)
    }
}

/// The private keys of the parts that every signature holds.
#[cfg(any(feature = "gateway", test))]
struct FirstKeys {
    mldsa87: mldsa::SigningKey,
    ecdsa_p384: ecdsa::SigningKey,
}

#[cfg(any(feature = "gateway", test))]
impl FirstKeys {
    fn from_secrets(secrets: &[u8; FIRST_SECRET_BYTES]) -> Result<Self, Error> {
        let (mldsa_seed, ecdsa_scalar) = secrets.split_at(mldsa::SEED_BYTES);
        Ok(Self {
            mldsa87: mldsa::SigningKey::from_seed(
                mldsa_seed.try_into().map_err(|_| Error::Secret)?,
            ),
            ecdsa_p384: ecdsa::SigningKey::from_slice(ecdsa_scalar).map_err(|_| Error::Secret)?,
        })
    }

    fn public_key(&self, hashes: HashKey) -> PublicKey {
        PublicKey {
            mldsa87: Box::new(*self.mldsa87.public_key()),
            ecdsa_p384: *self.ecdsa_p384.verifying_key(),
            hashes,
        }
    }

    /// Both take fresh randomness, and ECDSA also derives its secret number from the key and the
    /// message, so a failed random source cannot repeat one.
    fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        let ecdsa_p384: ecdsa::Signature = self
            .ecdsa_p384
            .sign_prehash_with_rng(&mut getrandom::SysRng, &Sha384::digest(message))
            .map_err(|_| Error::Randomness)?;
        Ok(Signature {
            mldsa87: Box::new(self.mldsa87.sign(message)?),
            ecdsa_p384: ecdsa_p384.normalize_s(),
            hashes: None,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EncodedPublicKey {
    mldsa87: String,
    ecdsa_p384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slhdsa_sha2_256s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hss_lms: Option<String>,
}

impl TryFrom<EncodedPublicKey> for PublicKey {
    type Error = Error;

    fn try_from(encoded: EncodedPublicKey) -> Result<Self, Error> {
        let ecdsa_p384 = decode_key(&encoded.ecdsa_p384, &ECDSA_SPKI_PREFIX)?;
        Ok(Self {
            mldsa87: boxed(&decode_key(&encoded.mldsa87, &mldsa::SPKI_PREFIX)?)?,
            ecdsa_p384: ecdsa_key(&ecdsa_p384)?,
            hashes: match (encoded.slhdsa_sha2_256s, encoded.hss_lms) {
                (Some(key), None) => HashKey::SlhDsa(
                    decode_key(&key, &SLHDSA_SPKI_PREFIX)?
                        .try_into()
                        .map_err(|_| Error::PublicKey)?,
                ),
                (None, Some(key)) => HashKey::HssLms(
                    decode_key(&key, &HSS_SPKI_PREFIX)?
                        .try_into()
                        .map_err(|_| Error::PublicKey)?,
                ),
                _ => return Err(Error::PublicKey),
            },
        })
    }
}

impl From<PublicKey> for EncodedPublicKey {
    fn from(key: PublicKey) -> Self {
        let encode = |prefix: &[u8], key: &[u8]| STANDARD.encode([prefix, key].concat());
        let (slhdsa_sha2_256s, hss_lms) = match key.hashes {
            HashKey::SlhDsa(key) => (Some(encode(&SLHDSA_SPKI_PREFIX, &key)), None),
            HashKey::HssLms(key) => (None, Some(encode(&HSS_SPKI_PREFIX, &key))),
        };
        Self {
            mldsa87: encode(&mldsa::SPKI_PREFIX, key.mldsa87.as_slice()),
            ecdsa_p384: encode(
                &ECDSA_SPKI_PREFIX,
                key.ecdsa_p384.to_sec1_point(false).as_bytes(),
            ),
            slhdsa_sha2_256s,
            hss_lms,
        }
    }
}

/// A signature in JSON. A signed document's also names its key.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EncodedSignature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_id: Option<String>,
    mldsa87: String,
    ecdsa_p384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slhdsa_sha2_256s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hss_lms: Option<String>,
}

impl TryFrom<EncodedSignature> for Signature {
    type Error = Error;

    fn try_from(encoded: EncodedSignature) -> Result<Self, Error> {
        if encoded.key_id.is_some() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            mldsa87: boxed(&decode(&encoded.mldsa87)?)?,
            ecdsa_p384: ecdsa_signature(&decode(&encoded.ecdsa_p384)?)?,
            hashes: match (encoded.slhdsa_sha2_256s, encoded.hss_lms) {
                (Some(part), None) => Some(HashSignature::SlhDsa(boxed(&decode(&part)?)?)),
                (None, Some(part)) => Some(HashSignature::HssLms(boxed(&decode(&part)?)?)),
                (None, None) => None,
                (Some(_), Some(_)) => return Err(Error::Encoding),
            },
        })
    }
}

impl From<Signature> for EncodedSignature {
    fn from(signature: Signature) -> Self {
        let (slhdsa_sha2_256s, hss_lms) = match signature.hashes {
            None => (None, None),
            Some(HashSignature::SlhDsa(part)) => (Some(STANDARD.encode(part.as_slice())), None),
            Some(HashSignature::HssLms(part)) => (None, Some(STANDARD.encode(part.as_slice()))),
        };
        Self {
            key_id: None,
            mldsa87: STANDARD.encode(signature.mldsa87.as_slice()),
            ecdsa_p384: STANDARD.encode(signature.ecdsa_p384.to_der()),
            slhdsa_sha2_256s,
            hss_lms,
        }
    }
}

/// A DER `Ecdsa-Sig-Value` in its only accepted form: canonical, with the lower `s`.
fn ecdsa_signature(der: &[u8]) -> Result<ecdsa::Signature, Error> {
    let signature = lower_s(ecdsa::Signature::from_der(der))?;
    if signature.to_der().as_bytes() != der {
        return Err(Error::Encoding);
    }
    Ok(signature)
}

fn lower_s(signature: Result<ecdsa::Signature, ecdsa::Error>) -> Result<ecdsa::Signature, Error> {
    signature
        .ok()
        .filter(|signature| !bool::from(signature.s().is_high()))
        .ok_or(Error::Encoding)
}

/// An uncompressed P-384 point. SEC 1 also has a compressed form, which would give one key two
/// encodings.
fn ecdsa_key(bytes: &[u8]) -> Result<ecdsa::VerifyingKey, Error> {
    if bytes.len() != ECDSA_PUBLIC_KEY_BYTES || bytes[0] != 4 {
        return Err(Error::PublicKey);
    }
    ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::PublicKey)
}

/// The key in a DER `SubjectPublicKeyInfo`, whose encoding before the key is fixed. The caller
/// checks the key's length.
fn decode_key(text: &str, prefix: &[u8]) -> Result<Vec<u8>, Error> {
    let der = STANDARD.decode(text).map_err(|_| Error::PublicKey)?;
    der.strip_prefix(prefix)
        .map(<[u8]>::to_vec)
        .ok_or(Error::PublicKey)
}

fn decode(text: &str) -> Result<Vec<u8>, Error> {
    STANDARD.decode(text).map_err(|_| Error::Encoding)
}

fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, Error> {
    Box::<[u8]>::from(bytes)
        .try_into()
        .map_err(|_| Error::Encoding)
}

#[cfg(test)]
pub(crate) mod tests;
