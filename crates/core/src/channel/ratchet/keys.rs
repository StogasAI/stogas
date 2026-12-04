//! Full ML-KEM-1024 and P-384 key agreement. Private keys have one shared owner
//! while a transaction is staged, and are erased when the last owner retires.

use super::{Error, Secret, expand};
use crate::kem::{POINT_BYTES, encode_point, point};
use libcrux_ml_kem::mlkem1024 as kem;
use p384::{NonZeroScalar, Scalar, ecdh::diffie_hellman, elliptic_curve::ops::Reduce as _};
use zeroize::{Zeroize as _, Zeroizing};

/// The uncompressed P-384 point, then the ML-KEM-1024 key.
pub const PUBLIC_KEY_BYTES: usize = POINT_BYTES + 1568;
pub(super) const CIPHERTEXT_BYTES: usize = 1568;
/// The X coordinate of the shared P-384 point.
pub(super) type Agreement = Zeroizing<[u8; 48]>;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PublicKeys(pub [u8; PUBLIC_KEY_BYTES]);

impl PublicKeys {
    fn kem(&self) -> Result<kem::MlKem1024PublicKey, Error> {
        kem::MlKem1024PublicKey::try_from(&self.0[POINT_BYTES..]).map_err(|_| Error::Record)
    }

    // A point passes only uncompressed and on the curve, whose points all have the full order.
    pub fn validate(&self) -> Result<(), Error> {
        if point(&self.0[..POINT_BYTES]).is_none() || !kem::validate_public_key(&self.kem()?) {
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

struct PrivateKem(kem::MlKem1024PrivateKey);

impl Drop for PrivateKem {
    fn drop(&mut self) {
        self.0[0..kem::MlKem1024PrivateKey::len()].zeroize();
    }
}

pub(super) struct KeyPair {
    // Erased when dropped.
    dh: NonZeroScalar,
    kem: PrivateKem,
    pub public: PublicKeys,
}

impl KeyPair {
    pub fn from_seed(seed: &Secret) -> Self {
        let bytes = expand::<112>(None, seed.as_ref(), b":KeyGeneration");
        // Reducing 384 uniform bits by the order leaves a bias below 2^-190, and zero has a
        // chance of 2^-384.
        let dh = NonZeroScalar::new(Scalar::reduce(
            &p384::FieldBytes::try_from(&bytes[..48]).expect("fixed width"),
        ))
        .expect("a uniform P-384 scalar is not zero");
        let mut kem_seed = Zeroizing::new([0; 64]);
        kem_seed.copy_from_slice(&bytes[48..]);
        let (private, public) = kem::generate_key_pair(*kem_seed).into_parts();
        let mut encoded = [0; PUBLIC_KEY_BYTES];
        encoded[..POINT_BYTES].copy_from_slice(&encode_point(&dh));
        encoded[POINT_BYTES..].copy_from_slice(public.as_slice());
        Self {
            dh,
            kem: PrivateKem(private),
            public: PublicKeys(encoded),
        }
    }

    pub fn agree(&self, remote: &PublicKeys) -> Result<Agreement, Error> {
        let peer = point(&remote.0[..POINT_BYTES]).ok_or(Error::Authentication)?;
        let mut shared = Zeroizing::new([0; 48]);
        shared.copy_from_slice(diffie_hellman(&self.dh, peer.as_affine()).raw_secret_bytes());
        Ok(shared)
    }

    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> Secret {
        // The private key is generated locally; no imported expanded key is accepted.
        Zeroizing::new(kem::decapsulate(&self.kem.0, &(*ciphertext).into()))
    }
}

#[cfg(test)]
mod tests;
