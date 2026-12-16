// HPKE's KEM interface for MLKEM1024-P384 (draft-ietf-hpke-pq, KEM 0x0051): ML-KEM-1024
// with ECDH on P-384, joined as draft-irtf-cfrg-hybrid-kems joins a KEM and a group.
// libcrux supplies ML-KEM and RustCrypto P-384. This adapter owns the combiner, checked
// serialization, secret lifetimes and HPKE's labeled key derivation.
use hpke::{Deserializable, HpkeError, Kem, Serializable, kem::SharedSecret, rand_core::CryptoRng};
use hybrid_array::typenum::{Sum, U1, U32, U64, U512, U1024};
use libcrux_ml_kem::mlkem1024 as mlkem;
use p384::{
    NonZeroScalar, PublicKey as Point, ecdh::diffie_hellman, elliptic_curve::sec1::ToSec1Point as _,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize as _, Zeroizing};

pub const MLKEM_PUBLIC_KEY_BYTES: usize = 1568;
pub const MLKEM_CIPHERTEXT_BYTES: usize = 1568;
/// An uncompressed P-384 point: `0x04`, then both coordinates.
pub const POINT_BYTES: usize = 97;
/// The ML-KEM-1024 key, then the P-384 point.
pub const PUBLIC_KEY_BYTES: usize = MLKEM_PUBLIC_KEY_BYTES + POINT_BYTES;
/// The ML-KEM-1024 ciphertext, then the ephemeral P-384 point.
pub const ENCAPSULATION_BYTES: usize = MLKEM_CIPHERTEXT_BYTES + POINT_BYTES;
const LABEL: &[u8] = b"MLKEM1024-P384";

type U1665 = Sum<Sum<Sum<U1024, U512>, U64>, Sum<U64, U1>>;

/// Parse an uncompressed point on the curve. SEC 1 also has a compressed form and an
/// encoding of the point at infinity, which the hybrid does not accept.
pub fn point(bytes: &[u8]) -> Option<Point> {
    (bytes.len() == POINT_BYTES && bytes[0] == 4)
        .then(|| Point::from_sec1_bytes(bytes).ok())
        .flatten()
}

/// A private scalar from 48 uniform bytes, as the group's `RandomScalar` reads them. A
/// value that is zero or not below the order has a chance below 2^-190.
pub fn scalar(bytes: &[u8]) -> Option<NonZeroScalar> {
    let mut repr = p384::FieldBytes::default();
    (bytes.len() == repr.len()).then(|| repr.copy_from_slice(bytes))?;
    let scalar = NonZeroScalar::from_repr(repr).into_option();
    repr.zeroize();
    scalar
}

pub fn encode_point(scalar: &NonZeroScalar) -> [u8; POINT_BYTES] {
    let mut output = [0; POINT_BYTES];
    output.copy_from_slice(
        Point::from_secret_scalar(scalar)
            .to_sec1_point(false)
            .as_bytes(),
    );
    output
}

struct MlKemPrivateKey(mlkem::MlKem1024PrivateKey);

impl Drop for MlKemPrivateKey {
    fn drop(&mut self) {
        self.0[0..mlkem::MlKem1024PrivateKey::len()].zeroize();
    }
}

pub struct PrivateKey {
    seed: Zeroizing<[u8; 32]>,
    mlkem: MlKemPrivateKey,
    scalar: NonZeroScalar,
    public: PublicKey,
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        Self {
            seed: self.seed.clone(),
            mlkem: MlKemPrivateKey(self.mlkem.0.clone()),
            scalar: self.scalar,
            public: self.public.clone(),
        }
    }
}

impl PrivateKey {
    /// # Errors
    /// Fails when the seed's 48 bytes for P-384 are zero or not below the group order. The
    /// specification's `RandomScalar` raises an exception then, which has a chance below 2^-192.
    pub(crate) fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self, HpkeError> {
        // expandDecapsKeyG: SHAKE-256 gives ML-KEM's 64-byte seed, then the scalar's 48.
        let expanded = Zeroizing::new(libcrux_sha3::shake256::<112>(seed.as_ref()));
        let scalar = scalar(&expanded[64..]).ok_or(HpkeError::ValidationError)?;
        let mut mlkem_seed = Zeroizing::new([0; 64]);
        mlkem_seed.copy_from_slice(&expanded[..64]);
        let (private, mlkem_public) = mlkem::generate_key_pair(*mlkem_seed).into_parts();
        let mut public = PublicKey([0; PUBLIC_KEY_BYTES]);
        public.0[..MLKEM_PUBLIC_KEY_BYTES].copy_from_slice(mlkem_public.as_slice());
        public.0[MLKEM_PUBLIC_KEY_BYTES..].copy_from_slice(&encode_point(&scalar));
        Ok(Self {
            seed,
            mlkem: MlKemPrivateKey(private),
            scalar,
            public,
        })
    }
}

impl Serializable for PrivateKey {
    type OutputSize = U32;
    fn write_exact(&self, output: &mut [u8]) {
        output.copy_from_slice(self.seed.as_ref());
    }
}

impl Deserializable for PrivateKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        Self::from_seed(Zeroizing::new(
            input.try_into().map_err(|_| HpkeError::ValidationError)?,
        ))
    }
}

impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.seed.as_ref().ct_eq(other.seed.as_ref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl Serializable for PublicKey {
    type OutputSize = U1665;
    fn write_exact(&self, output: &mut [u8]) {
        output.copy_from_slice(&self.0);
    }
}

impl Deserializable for PublicKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        let key = Self(input.try_into().map_err(|_| HpkeError::ValidationError)?);
        let mlkem = mlkem::MlKem1024PublicKey::try_from(&key.0[..MLKEM_PUBLIC_KEY_BYTES])
            .map_err(|_| HpkeError::ValidationError)?;
        if !mlkem::validate_public_key(&mlkem) || point(&key.0[MLKEM_PUBLIC_KEY_BYTES..]).is_none()
        {
            return Err(HpkeError::ValidationError);
        }
        Ok(key)
    }
}

#[derive(Clone)]
pub struct EncappedKey([u8; ENCAPSULATION_BYTES]);

impl Serializable for EncappedKey {
    type OutputSize = U1665;
    fn write_exact(&self, output: &mut [u8]) {
        output.copy_from_slice(&self.0);
    }
}

impl Deserializable for EncappedKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        input
            .try_into()
            .map(Self)
            .map_err(|_| HpkeError::ValidationError)
    }
}

/// `C2PRICombiner`: SHA3-256 over both secrets, the ephemeral point, the recipient's point
/// and the label.
fn combine(
    mlkem_secret: &[u8; 32],
    ecdh_secret: &[u8],
    ephemeral: &[u8],
    recipient: &[u8],
) -> SharedSecret<MlKem1024P384> {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + 48 + 2 * POINT_BYTES + LABEL.len()));
    for part in [
        mlkem_secret.as_slice(),
        ecdh_secret,
        ephemeral,
        recipient,
        LABEL,
    ] {
        input.extend_from_slice(part);
    }
    let mut shared = SharedSecret::<MlKem1024P384>::default();
    shared.0.copy_from_slice(&libcrux_sha3::sha256(&input));
    shared
}

pub struct MlKem1024P384;

impl Kem for MlKem1024P384 {
    const KEM_ID: u16 = 0x0051;
    type NSecret = U32;
    type PrivateKey = PrivateKey;
    type PublicKey = PublicKey;
    type EncappedKey = EncappedKey;

    fn sk_to_pk(private: &PrivateKey) -> PublicKey {
        private.public.clone()
    }

    fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
        // HPKE PQ LabeledDerive(ikm, "DeriveKeyPair", "", 32).
        const SUFFIX: &[u8] = b"HPKE-v1KEM\x00\x51\x00\x0dDeriveKeyPair\x00\x20";
        let mut labeled = Zeroizing::new(Vec::with_capacity(ikm.len() + SUFFIX.len()));
        labeled.extend_from_slice(ikm);
        labeled.extend_from_slice(SUFFIX);
        // The hpke crate's interface cannot fail here. The core never calls it: setup draws a
        // random seed and parses it as a private key, which returns the error.
        let private = PrivateKey::from_seed(Zeroizing::new(libcrux_sha3::shake256(&labeled)))
            .expect("a uniform P-384 scalar is in range");
        let public = Self::sk_to_pk(&private);
        (private, public)
    }

    fn decap(
        private: &PrivateKey,
        sender: Option<&PublicKey>,
        ciphertext: &EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if sender.is_some() {
            return Err(HpkeError::DecapError);
        }
        let (mlkem_ciphertext, ephemeral) = ciphertext.0.split_at(MLKEM_CIPHERTEXT_BYTES);
        let peer = point(ephemeral).ok_or(HpkeError::DecapError)?;
        let mlkem_ciphertext = mlkem::MlKem1024Ciphertext::try_from(mlkem_ciphertext)
            .map_err(|_| HpkeError::DecapError)?;
        let mlkem_secret = Zeroizing::new(mlkem::decapsulate(&private.mlkem.0, &mlkem_ciphertext));
        let ecdh_secret = diffie_hellman(&private.scalar, peer.as_affine());
        Ok(combine(
            &mlkem_secret,
            ecdh_secret.raw_secret_bytes(),
            ephemeral,
            &private.public.0[MLKEM_PUBLIC_KEY_BYTES..],
        ))
    }

    fn encap_with_rng(
        public: &PublicKey,
        sender: Option<(&PrivateKey, &PublicKey)>,
        rng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
        if sender.is_some() {
            return Err(HpkeError::EncapError);
        }
        // prepareEncapsG draws ML-KEM's 32 bytes, then the ephemeral scalar's 48.
        let mut coins = Zeroizing::new([0; 80]);
        rng.fill_bytes(coins.as_mut());
        let (mlkem_public, recipient) = public.0.split_at(MLKEM_PUBLIC_KEY_BYTES);
        let mlkem_public =
            mlkem::MlKem1024PublicKey::try_from(mlkem_public).map_err(|_| HpkeError::EncapError)?;
        let mut mlkem_coins = Zeroizing::new([0; 32]);
        mlkem_coins.copy_from_slice(&coins[..32]);
        let (mlkem_ciphertext, mlkem_secret) = mlkem::encapsulate(&mlkem_public, *mlkem_coins);
        let mlkem_secret = Zeroizing::new(mlkem_secret);
        let ephemeral = scalar(&coins[32..]).ok_or(HpkeError::EncapError)?;
        let ephemeral_point = encode_point(&ephemeral);
        let peer = point(recipient).ok_or(HpkeError::EncapError)?;
        let ecdh_secret = diffie_hellman(&ephemeral, peer.as_affine());
        let mut ciphertext = EncappedKey([0; ENCAPSULATION_BYTES]);
        ciphertext.0[..MLKEM_CIPHERTEXT_BYTES].copy_from_slice(mlkem_ciphertext.as_slice());
        ciphertext.0[MLKEM_CIPHERTEXT_BYTES..].copy_from_slice(&ephemeral_point);
        Ok((
            combine(
                &mlkem_secret,
                ecdh_secret.raw_secret_bytes(),
                &ephemeral_point,
                recipient,
            ),
            ciphertext,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::rand_core::{TryCryptoRng, TryRng, utils};
    use serde_json::Value;
    use std::convert::Infallible;

    struct Coins<'a>(&'a [u8]);
    impl TryRng for Coins<'_> {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            utils::next_word_via_fill(self)
        }
        fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
            let (used, remaining) = self.0.split_at(output.len());
            output.copy_from_slice(used);
            self.0 = remaining;
            Ok(())
        }
    }
    impl TryCryptoRng for Coins<'_> {}

    fn bytes(vector: &Value, name: &str) -> Vec<u8> {
        hex::decode(vector[name].as_str().unwrap()).unwrap()
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn hybrid_and_hpke_specification_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/mlkem1024-p384.json"))
                .unwrap();
        let kem = vectors["kem"].as_array().unwrap();
        assert_eq!(kem.len(), 10);
        for vector in kem {
            let private = PrivateKey::from_bytes(&bytes(vector, "seed")).unwrap();
            let public = MlKem1024P384::sk_to_pk(&private);
            assert_eq!(
                public.to_bytes().as_slice(),
                bytes(vector, "encapsulation_key")
            );
            assert_eq!(
                private.scalar.to_bytes().as_slice(),
                bytes(vector, "decapsulation_key_t")
            );
            let coins = bytes(vector, "randomness");
            let (shared, ciphertext) =
                MlKem1024P384::encap_with_rng(&public, None, &mut Coins(&coins)).unwrap();
            assert_eq!(
                ciphertext.to_bytes().as_slice(),
                bytes(vector, "ciphertext")
            );
            assert_eq!(shared.0.as_slice(), bytes(vector, "shared_secret"));
            assert_eq!(
                MlKem1024P384::decap(&private, None, &ciphertext).unwrap().0,
                shared.0
            );
        }
        for vector in vectors["hpke"].as_array().unwrap() {
            let (private, public) = MlKem1024P384::derive_keypair(&bytes(vector, "ikmR"));
            assert_eq!(private.to_bytes().as_slice(), bytes(vector, "skRm"));
            assert_eq!(public.to_bytes().as_slice(), bytes(vector, "pkRm"));
            let coins = bytes(vector, "ikmE");
            let (shared, ciphertext) =
                MlKem1024P384::encap_with_rng(&public, None, &mut Coins(&coins)).unwrap();
            assert_eq!(ciphertext.to_bytes().as_slice(), bytes(vector, "enc"));
            assert_eq!(shared.0.as_slice(), bytes(vector, "shared_secret"));
            assert_eq!(
                MlKem1024P384::decap(&private, None, &ciphertext).unwrap().0,
                shared.0
            );
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn agrees_with_an_independent_backend_and_rejects_points_off_the_curve() {
        use hpke::kem::MlKem1024P384 as Reference;
        type ReferenceKey = <Reference as Kem>::PrivateKey;
        type ReferenceCiphertext = <Reference as Kem>::EncappedKey;
        for byte in 0..8_u8 {
            let seed = [byte; 32];
            let private = PrivateKey::from_bytes(&seed).unwrap();
            let reference = ReferenceKey::from_bytes(&seed).unwrap();
            assert_eq!(
                private.public.to_bytes().as_slice(),
                Reference::sk_to_pk(&reference).to_bytes().as_slice()
            );
            let coins = [byte.wrapping_add(127); 80];
            let (shared, ciphertext) =
                MlKem1024P384::encap_with_rng(&private.public, None, &mut Coins(&coins)).unwrap();
            let decapsulate = |bytes: &[u8]| {
                Reference::decap(
                    &reference,
                    None,
                    &ReferenceCiphertext::from_bytes(bytes).unwrap(),
                )
                .unwrap()
                .0
            };
            assert_eq!(shared.0, decapsulate(&ciphertext.0));
            // ML-KEM rejects implicitly: a changed ciphertext gives another secret.
            for index in [0, 767, 1567] {
                let mut changed = ciphertext.clone();
                changed.0[index] ^= 1;
                let actual = MlKem1024P384::decap(&private, None, &changed).unwrap();
                assert_eq!(actual.0, decapsulate(&changed.0));
                assert_ne!(actual.0, shared.0);
            }
            // A changed coordinate leaves the curve, and neither other SEC 1 form passes.
            let mut off_curve = ciphertext.clone();
            off_curve.0[ENCAPSULATION_BYTES - 1] ^= 1;
            let mut compressed = ciphertext.clone();
            compressed.0[MLKEM_CIPHERTEXT_BYTES] = 2;
            let mut infinity = ciphertext;
            infinity.0[MLKEM_CIPHERTEXT_BYTES..].fill(0);
            for changed in [off_curve, compressed, infinity] {
                assert!(matches!(
                    MlKem1024P384::decap(&private, None, &changed),
                    Err(HpkeError::DecapError)
                ));
                let mut key = private.public.to_bytes().to_vec();
                key[MLKEM_PUBLIC_KEY_BYTES..].copy_from_slice(&changed.0[MLKEM_CIPHERTEXT_BYTES..]);
                assert!(PublicKey::from_bytes(&key).is_err());
            }
        }
    }
}
