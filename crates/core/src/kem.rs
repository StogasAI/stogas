// HPKE's KEM interface (draft-ietf-hpke-pq) for ML-KEM-1024 alone (0x0042) and for MLKEM1024-P384
// (0x0051), which joins it with ECDH on P-384 as draft-irtf-cfrg-hybrid-kems joins a KEM and a
// group. libcrux supplies ML-KEM and RustCrypto P-384. These adapters own the combiner, checked
// serialization, secret lifetimes and HPKE's labeled key derivation.
use crate::{
    curves::{POINT_BYTES, SCALAR_BYTES, ecdh, encode_point, point, scalar},
    mlkem,
};
use hpke::{Deserializable, HpkeError, Kem, Serializable, kem::SharedSecret, rand_core::CryptoRng};
use hybrid_array::typenum::{Sum, U1, U32, U64, U512, U1024};
use p384::NonZeroScalar;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The ML-KEM-1024 key, then the P-384 point.
pub const PUBLIC_KEY_BYTES: usize = mlkem::PUBLIC_KEY_BYTES + POINT_BYTES;
/// The ML-KEM-1024 ciphertext, then the ephemeral P-384 point.
pub const ENCAPSULATION_BYTES: usize = mlkem::CIPHERTEXT_BYTES + POINT_BYTES;
const LABEL: &[u8] = b"MLKEM1024-P384";

type U1568 = Sum<Sum<U1024, U512>, U32>;
type U1665 = Sum<Sum<Sum<U1024, U512>, U64>, Sum<U64, U1>>;

/// HPKE PQ's `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", N)`.
fn derive<const N: usize>(ikm: &[u8], kem_id: u16) -> Zeroizing<[u8; N]> {
    let length = u16::try_from(N).expect("a seed's size");
    let mut labeled = Zeroizing::new(Vec::with_capacity(ikm.len() + 29));
    for part in [
        ikm,
        b"HPKE-v1KEM",
        &kem_id.to_be_bytes(),
        &[0, 13],
        b"DeriveKeyPair",
        &length.to_be_bytes(),
    ] {
        labeled.extend_from_slice(part);
    }
    Zeroizing::new(libcrux_sha3::shake256(&labeled))
}

macro_rules! encoded {
    ($name:ident, $size:ty) => {
        impl Serializable for $name {
            type OutputSize = $size;
            fn write_exact(&self, output: &mut [u8]) {
                output.copy_from_slice(&self.0);
            }
        }
    };
}

#[derive(Clone)]
pub struct PrivateKey {
    seed: Zeroizing<[u8; 32]>,
    pub(crate) mlkem: mlkem::PrivateKey,
    scalar: Zeroizing<NonZeroScalar>,
    public: PublicKey,
}

impl PrivateKey {
    /// # Errors
    /// Fails when the seed's 48 bytes for P-384 are zero or not below the group order. The
    /// specification's `RandomScalar` raises an exception then, which has a chance below 2^-192.
    pub(crate) fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self, HpkeError> {
        // expandDecapsKeyG: SHAKE-256 gives ML-KEM's 64-byte seed, then the scalar's 48.
        let expanded = Zeroizing::new(
            libcrux_sha3::shake256::<{ mlkem::SEED_BYTES + SCALAR_BYTES }>(seed.as_ref()),
        );
        let scalar = scalar(&expanded[mlkem::SEED_BYTES..]).ok_or(HpkeError::ValidationError)?;
        let mut mlkem_seed = Zeroizing::new([0; mlkem::SEED_BYTES]);
        mlkem_seed.copy_from_slice(&expanded[..mlkem::SEED_BYTES]);
        let (private, mlkem_public) = mlkem::generate(&mlkem_seed);
        let mut public = PublicKey([0; PUBLIC_KEY_BYTES]);
        public.0[..mlkem::PUBLIC_KEY_BYTES].copy_from_slice(&mlkem_public);
        public.0[mlkem::PUBLIC_KEY_BYTES..].copy_from_slice(&encode_point(&scalar));
        Ok(Self {
            seed,
            mlkem: private,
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
encoded!(PublicKey, U1665);

impl PublicKey {
    const fn parts(&self) -> (&[u8; mlkem::PUBLIC_KEY_BYTES], &[u8]) {
        self.0.split_first_chunk().expect("a fixed size")
    }
}

impl Deserializable for PublicKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        let key = Self(input.try_into().map_err(|_| HpkeError::ValidationError)?);
        let (mlkem, p384) = key.parts();
        if !mlkem::valid(mlkem) || point(p384).is_none() {
            return Err(HpkeError::ValidationError);
        }
        Ok(key)
    }
}

#[derive(Clone)]
pub struct EncappedKey(pub(crate) [u8; ENCAPSULATION_BYTES]);
encoded!(EncappedKey, U1665);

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
    ecdh_secret: &[u8; SCALAR_BYTES],
    ephemeral: &[u8],
    recipient: &[u8],
) -> SharedSecret<MlKem1024P384> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        32 + SCALAR_BYTES + 2 * POINT_BYTES + LABEL.len(),
    ));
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
        // The hpke crate's interface cannot fail here. The core never calls it: setup draws a
        // random seed and parses it as a private key, which returns the error.
        let private = PrivateKey::from_seed(derive(ikm, Self::KEM_ID))
            .expect("a uniform P-384 scalar is in range");
        let public = Self::sk_to_pk(&private);
        (private, public)
    }

    fn decap(
        private: &PrivateKey,
        sender: Option<&PublicKey>,
        encapsulation: &EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if sender.is_some() {
            return Err(HpkeError::DecapError);
        }
        let (ciphertext, ephemeral) = encapsulation
            .0
            .split_first_chunk()
            .ok_or(HpkeError::DecapError)?;
        let ecdh_secret = ecdh(&private.scalar, ephemeral).ok_or(HpkeError::DecapError)?;
        Ok(combine(
            &private.mlkem.decapsulate(ciphertext),
            &ecdh_secret,
            ephemeral,
            private.public.parts().1,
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
        let mut coins = Zeroizing::new([0; 32 + SCALAR_BYTES]);
        rng.fill_bytes(coins.as_mut());
        let (mlkem_coins, ephemeral) = coins.split_first_chunk().ok_or(HpkeError::EncapError)?;
        let (mlkem_public, recipient) = public.parts();
        let (ciphertext, mlkem_secret) = mlkem::encapsulate(mlkem_public, mlkem_coins);
        let ephemeral = scalar(ephemeral).ok_or(HpkeError::EncapError)?;
        let ephemeral_point = encode_point(&ephemeral);
        let ecdh_secret = ecdh(&ephemeral, recipient).ok_or(HpkeError::EncapError)?;
        let mut encapsulation = EncappedKey([0; ENCAPSULATION_BYTES]);
        encapsulation.0[..mlkem::CIPHERTEXT_BYTES].copy_from_slice(&ciphertext);
        encapsulation.0[mlkem::CIPHERTEXT_BYTES..].copy_from_slice(&ephemeral_point);
        Ok((
            combine(&mlkem_secret, &ecdh_secret, &ephemeral_point, recipient),
            encapsulation,
        ))
    }
}

/// ML-KEM-1024 without a second algorithm.
pub struct MlKem1024;

#[derive(Clone)]
pub struct MlKemPrivateKey {
    seed: Zeroizing<[u8; mlkem::SEED_BYTES]>,
    key: mlkem::PrivateKey,
    public: MlKemPublicKey,
}

impl Serializable for MlKemPrivateKey {
    type OutputSize = U64;
    fn write_exact(&self, output: &mut [u8]) {
        output.copy_from_slice(self.seed.as_ref());
    }
}

impl Deserializable for MlKemPrivateKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        let seed = Zeroizing::new(input.try_into().map_err(|_| HpkeError::ValidationError)?);
        let (key, public) = mlkem::generate(&seed);
        Ok(Self {
            seed,
            key,
            public: MlKemPublicKey(public),
        })
    }
}

impl ConstantTimeEq for MlKemPrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.seed.as_ref().ct_eq(other.seed.as_ref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemPublicKey([u8; mlkem::PUBLIC_KEY_BYTES]);
encoded!(MlKemPublicKey, U1568);

impl Deserializable for MlKemPublicKey {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        input
            .try_into()
            .ok()
            .filter(mlkem::valid)
            .map(Self)
            .ok_or(HpkeError::ValidationError)
    }
}

#[derive(Clone)]
pub struct MlKemCiphertext([u8; mlkem::CIPHERTEXT_BYTES]);
encoded!(MlKemCiphertext, U1568);

impl Deserializable for MlKemCiphertext {
    fn from_bytes(input: &[u8]) -> Result<Self, HpkeError> {
        input
            .try_into()
            .map(Self)
            .map_err(|_| HpkeError::ValidationError)
    }
}

/// ML-KEM's secret is HPKE's shared secret.
fn shared(secret: &[u8; 32]) -> SharedSecret<MlKem1024> {
    let mut shared = SharedSecret::<MlKem1024>::default();
    shared.0.copy_from_slice(secret);
    shared
}

impl Kem for MlKem1024 {
    const KEM_ID: u16 = 0x0042;
    type NSecret = U32;
    type PrivateKey = MlKemPrivateKey;
    type PublicKey = MlKemPublicKey;
    type EncappedKey = MlKemCiphertext;

    fn sk_to_pk(private: &MlKemPrivateKey) -> MlKemPublicKey {
        private.public.clone()
    }

    fn derive_keypair(ikm: &[u8]) -> (MlKemPrivateKey, MlKemPublicKey) {
        let seed = derive::<{ mlkem::SEED_BYTES }>(ikm, Self::KEM_ID);
        let private = MlKemPrivateKey::from_bytes(seed.as_ref()).expect("a seed's size");
        let public = Self::sk_to_pk(&private);
        (private, public)
    }

    fn decap(
        private: &MlKemPrivateKey,
        sender: Option<&MlKemPublicKey>,
        ciphertext: &MlKemCiphertext,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if sender.is_some() {
            return Err(HpkeError::DecapError);
        }
        Ok(shared(&private.key.decapsulate(&ciphertext.0)))
    }

    fn encap_with_rng(
        public: &MlKemPublicKey,
        sender: Option<(&MlKemPrivateKey, &MlKemPublicKey)>,
        rng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, MlKemCiphertext), HpkeError> {
        if sender.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut coins = Zeroizing::new([0; 32]);
        rng.fill_bytes(coins.as_mut());
        let (ciphertext, secret) = mlkem::encapsulate(&public.0, &coins);
        Ok((shared(&secret), MlKemCiphertext(ciphertext)))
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

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../tests/fixtures/hpke-kems.json")).unwrap()
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn hybrid_specification_vectors() {
        let vectors = vectors();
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
    }

    fn hpke_vector<K: Kem>(vector: &Value) {
        let (private, public) = K::derive_keypair(&bytes(vector, "ikmR"));
        assert_eq!(private.to_bytes().as_slice(), bytes(vector, "skRm"));
        assert_eq!(public.to_bytes().as_slice(), bytes(vector, "pkRm"));
        let parsed = K::PublicKey::from_bytes(&bytes(vector, "pkRm")).unwrap();
        assert_eq!(parsed, public);
        let coins = bytes(vector, "ikmE");
        let (shared, encapsulation) = K::encap_with_rng(&public, None, &mut Coins(&coins)).unwrap();
        assert_eq!(encapsulation.to_bytes().as_slice(), bytes(vector, "enc"));
        assert_eq!(shared.0.as_slice(), bytes(vector, "shared_secret"));
        assert_eq!(
            K::decap(&private, None, &encapsulation).unwrap().0,
            shared.0
        );
        // Neither KEM authenticates a sender.
        assert!(K::decap(&private, Some(&public), &encapsulation).is_err());
        assert!(K::encap_with_rng(&public, Some((&private, &public)), &mut Coins(&coins)).is_err());
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn hpke_specification_vectors() {
        let vectors = vectors();
        let mut kems = Vec::new();
        for vector in vectors["hpke"].as_array().unwrap() {
            let kem: u16 = vector["kem_id"].as_str().unwrap().parse().unwrap();
            match kem {
                MlKem1024::KEM_ID => hpke_vector::<MlKem1024>(vector),
                MlKem1024P384::KEM_ID => hpke_vector::<MlKem1024P384>(vector),
                _ => panic!("unknown KEM {kem}"),
            }
            kems.push(kem);
        }
        assert_eq!(kems, [0x0042, 0x0051, 0x0042]);
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn the_hybrid_agrees_with_an_independent_backend_and_rejects_points_off_the_curve() {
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
            compressed.0[mlkem::CIPHERTEXT_BYTES] = 2;
            let mut infinity = ciphertext;
            infinity.0[mlkem::CIPHERTEXT_BYTES..].fill(0);
            for changed in [off_curve, compressed, infinity] {
                assert!(matches!(
                    MlKem1024P384::decap(&private, None, &changed),
                    Err(HpkeError::DecapError)
                ));
                let mut key = private.public.to_bytes().to_vec();
                key[mlkem::PUBLIC_KEY_BYTES..]
                    .copy_from_slice(&changed.0[mlkem::CIPHERTEXT_BYTES..]);
                assert!(PublicKey::from_bytes(&key).is_err());
            }
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn mlkem_alone_agrees_with_an_independent_backend_and_checks_public_keys() {
        use hpke::kem::MlKem1024 as Reference;
        for byte in 0..8_u8 {
            let seed = [byte; 64];
            let private = MlKemPrivateKey::from_bytes(&seed).unwrap();
            let reference = <Reference as Kem>::PrivateKey::from_bytes(&seed).unwrap();
            assert_eq!(
                private.public.to_bytes().as_slice(),
                Reference::sk_to_pk(&reference).to_bytes().as_slice()
            );
            let coins = [byte.wrapping_add(127); 32];
            let (shared, ciphertext) =
                MlKem1024::encap_with_rng(&private.public, None, &mut Coins(&coins)).unwrap();
            for index in [None, Some(0), Some(1567)] {
                let mut changed = ciphertext.clone();
                if let Some(index) = index {
                    changed.0[index] ^= 1;
                }
                let actual = MlKem1024::decap(&private, None, &changed).unwrap();
                let expected = Reference::decap(
                    &reference,
                    None,
                    &<Reference as Kem>::EncappedKey::from_bytes(&changed.0).unwrap(),
                )
                .unwrap();
                assert_eq!(actual.0, expected.0);
                assert_eq!(actual.0 == shared.0, index.is_none());
            }
            let mut unreduced = private.public.0;
            unreduced[..2].fill(0xff);
            assert!(MlKemPublicKey::from_bytes(&unreduced).is_err());
            assert!(MlKemPublicKey::from_bytes(&unreduced[1..]).is_err());
        }
    }
}
