//! Each turn's key agreement: P-384, the full ML-KEM-1024 exchange and, in key exchange 2, X448.
//! Private keys have one shared owner while a transaction is staged, and are erased when the last
//! owner retires.

use super::{Error, Secret, Suite, expand};
pub(super) use crate::kem::{MLKEM_PUBLIC_KEY_BYTES, POINT_BYTES};
use crate::kem::{encode_point, point};
use libcrux_ml_kem::mlkem1024 as kem;
use p384::{NonZeroScalar, Scalar, ecdh::diffie_hellman, elliptic_curve::ops::Reduce as _};
use subtle::ConstantTimeEq as _;
use x448::{PublicKey as X448PublicKey, StaticSecret as X448Secret};
use zeroize::{Zeroize as _, Zeroizing};

pub(super) const CIPHERTEXT_BYTES: usize = crate::kem::MLKEM_CIPHERTEXT_BYTES;
pub(super) const X448_BYTES: usize = 56;
const KEY_GENERATION_BYTES: usize = 48 + 64 + X448_BYTES;

/// The curve secrets of one turn: the X coordinate of the shared P-384 point, then the X448
/// secret of key exchange 2.
pub(super) struct Agreement {
    pub p384: Zeroizing<[u8; 48]>,
    pub x448: Option<Zeroizing<[u8; X448_BYTES]>>,
}

/// One side's public keys of a turn, in wire order: the P-384 point, the ML-KEM-1024 key, then
/// the X448 key of key exchange 2. Construction checks only the length of its suite.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct PublicKeys(Box<[u8]>);

impl PublicKeys {
    pub fn new(suite: Suite, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != suite.public_key_bytes() {
            return Err(Error::Record);
        }
        Ok(Self(bytes.into()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn kem(&self) -> Result<kem::MlKem1024PublicKey, Error> {
        kem::MlKem1024PublicKey::try_from(
            &self.0[POINT_BYTES..POINT_BYTES + MLKEM_PUBLIC_KEY_BYTES],
        )
        .map_err(|_| Error::Record)
    }

    fn x448(&self) -> Option<&[u8]> {
        self.0
            .get(POINT_BYTES + MLKEM_PUBLIC_KEY_BYTES..)
            .filter(|key| !key.is_empty())
    }

    // A point passes only uncompressed and on the curve, whose points all have the full order. An
    // X448 key passes only in canonical form, as both ends encode keys, and outside the small
    // subgroup, whose canonical points the crate refuses.
    pub fn validate(&self) -> Result<(), Error> {
        if point(&self.0[..POINT_BYTES]).is_none()
            || !kem::validate_public_key(&self.kem()?)
            || self
                .x448()
                .is_some_and(|key| !canonical(key) || X448PublicKey::from_bytes(key).is_none())
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    pub fn encapsulate(&self, random: [u8; 32]) -> Result<([u8; CIPHERTEXT_BYTES], Secret), Error> {
        // Remote keys are validated when accepting setup or a new turn.
        let (ciphertext, secret) = kem::encapsulate(&self.kem()?, random);
        Ok((*ciphertext.as_slice(), Zeroizing::new(secret)))
    }
}

/// X448 with a peer's public key, for setup and for each turn. It refuses a key that is not
/// canonical or has low order. Keys outside the small subgroup never give zero; an all-zero result
/// is refused all the same, so no peer can fix this part of a secret.
pub(in crate::channel) fn x448(
    secret: &X448Secret,
    public: &[u8],
) -> Result<Zeroizing<[u8; X448_BYTES]>, Error> {
    if !canonical(public) {
        return Err(Error::Authentication);
    }
    let public = X448PublicKey::from_bytes(public).ok_or(Error::Authentication)?;
    let shared = Zeroizing::new(*secret.diffie_hellman(&public).as_bytes());
    if bool::from(shared.ct_eq(&[0; X448_BYTES])) {
        return Err(Error::Authentication);
    }
    Ok(shared)
}

/// Whether a little-endian X448 coordinate is below the prime 2^448 - 2^224 - 1. RFC 7748 asks
/// receivers to reduce larger values, which would let 2^448 - 2^224 - 1 and the next value stand
/// for the points 0 and 1 of small order.
fn canonical(key: &[u8]) -> bool {
    let mut prime = [0xff; X448_BYTES];
    prime[28] = 0xfe;
    for (byte, limit) in key.iter().zip(prime).rev() {
        if *byte != limit {
            return *byte < limit;
        }
    }
    false
}

struct PrivateKem(kem::MlKem1024PrivateKey);

impl Drop for PrivateKem {
    fn drop(&mut self) {
        self.0[0..kem::MlKem1024PrivateKey::len()].zeroize();
    }
}

pub(super) struct KeyPair {
    // Each private part is erased when dropped.
    dh: NonZeroScalar,
    x448: Option<X448Secret>,
    kem: PrivateKem,
    pub public: PublicKeys,
}

impl KeyPair {
    pub fn from_seed(suite: Suite, seed: &Secret) -> Self {
        let bytes = expand::<KEY_GENERATION_BYTES>(suite, None, seed.as_ref(), b":KeyGeneration");
        // Reducing 384 uniform bits by the order leaves a bias below 2^-190, and zero has a
        // chance of 2^-384.
        let dh = NonZeroScalar::new(Scalar::reduce(
            &p384::FieldBytes::try_from(&bytes[..48]).expect("fixed width"),
        ))
        .expect("a uniform P-384 scalar is not zero");
        let mut kem_seed = Zeroizing::new([0; 64]);
        kem_seed.copy_from_slice(&bytes[48..112]);
        let (private, public) = kem::generate_key_pair(*kem_seed).into_parts();
        let mut encoded = Zeroizing::new(Vec::with_capacity(suite.public_key_bytes()));
        encoded.extend_from_slice(&encode_point(&dh));
        encoded.extend_from_slice(public.as_slice());
        let x448 = suite.x448().then(|| {
            let mut scalar = Zeroizing::new([0; X448_BYTES]);
            scalar.copy_from_slice(&bytes[112..]);
            // RFC 7748 clamps the scalar when the secret is built.
            X448Secret::from(*scalar)
        });
        if let Some(secret) = &x448 {
            encoded.extend_from_slice(X448PublicKey::from(secret).as_bytes());
        }
        Self {
            dh,
            x448,
            kem: PrivateKem(private),
            public: PublicKeys(encoded.as_slice().into()),
        }
    }

    pub fn agree(&self, remote: &PublicKeys) -> Result<Agreement, Error> {
        let peer = point(&remote.0[..POINT_BYTES]).ok_or(Error::Authentication)?;
        let mut p384 = Zeroizing::new([0; 48]);
        p384.copy_from_slice(diffie_hellman(&self.dh, peer.as_affine()).raw_secret_bytes());
        let x448 = match (&self.x448, remote.x448()) {
            (None, None) => None,
            (Some(secret), Some(key)) => Some(x448(secret, key)?),
            _ => return Err(Error::Record),
        };
        Ok(Agreement { p384, x448 })
    }

    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> Secret {
        // The private key is generated locally; no imported expanded key is accepted.
        Zeroizing::new(kem::decapsulate(&self.kem.0, &(*ciphertext).into()))
    }
}

#[cfg(test)]
mod tests;
