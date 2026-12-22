//! The keys of one side for one step, and the step itself: the secret of every algorithm in the
//! key exchange, mixed into the root.

use super::{
    Error, KeyExchange, Secret, expand,
    header::{Header, HeaderCipher},
    secret,
};
use crate::{
    curves::{
        POINT_BYTES, SCALAR_BYTES, X448_BYTES, ecdh, encode_point, point, scalar, x448,
        x448_public, x448_valid,
    },
    mlkem,
};
use p384::NonZeroScalar;
use x448::StaticSecret as X448Secret;
use zeroize::Zeroizing;

/// The secrets of ML-KEM-1024, P-384, X448 and sntrup1277.
const SECRETS_BYTES: usize = 32 + SCALAR_BYTES + X448_BYTES + stogas_sntrup::SHARED_SECRET_BYTES;

/// Fills a buffer with secret random bytes.
pub(super) trait Random: FnMut(&mut [u8]) -> Result<(), Error> {}
impl<F: FnMut(&mut [u8]) -> Result<(), Error>> Random for F {}

/// The operating system's generator.
pub(super) fn system(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(bytes).map_err(|_| Error::Crypto)
}

/// One side's public keys in wire order: ML-KEM-1024, P-384, X448, then sntrup1277, as far as the
/// key exchange has them. Construction checks only their length.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct PublicKeys {
    exchange: KeyExchange,
    bytes: Box<[u8]>,
}

impl PublicKeys {
    pub fn new(exchange: KeyExchange, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != exchange.ratchet_key_bytes() {
            return Err(Error::Record);
        }
        Ok(Self {
            exchange,
            bytes: bytes.into(),
        })
    }

    pub const fn exchange(&self) -> KeyExchange {
        self.exchange
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn mlkem(&self) -> &[u8; mlkem::PUBLIC_KEY_BYTES] {
        self.bytes.first_chunk().expect("a checked length")
    }

    fn p384(&self) -> Option<&[u8]> {
        let start = mlkem::PUBLIC_KEY_BYTES;
        self.bytes.get(start..start + POINT_BYTES)
    }

    fn x448(&self) -> Option<&[u8]> {
        let start = mlkem::PUBLIC_KEY_BYTES + POINT_BYTES;
        self.bytes.get(start..start + X448_BYTES)
    }

    fn sntrup(&self) -> Option<&[u8; stogas_sntrup::PUBLIC_KEY_BYTES]> {
        self.bytes
            .get(mlkem::PUBLIC_KEY_BYTES + POINT_BYTES + X448_BYTES..)?
            .first_chunk()
    }

    /// Any bytes pass as an sntrup1277 key: nobody can compute the secret for a key that has no
    /// private one.
    pub fn validate(&self) -> Result<(), Error> {
        if mlkem::valid(self.mlkem())
            && self.p384().is_none_or(|key| point(key).is_some())
            && self.x448().is_none_or(x448_valid)
        {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

/// Fresh keys of one side. Each private part is erased when dropped.
pub struct KeyPair {
    mlkem: mlkem::PrivateKey,
    p384: Option<Zeroizing<NonZeroScalar>>,
    x448: Option<X448Secret>,
    sntrup: Option<stogas_sntrup::PrivateKey>,
    pub(super) public: PublicKeys,
}

/// What a step gives to both sides.
pub(super) struct Step {
    pub root: Secret,
    /// The root of the tree of the turn's requests or replies.
    pub secret: Secret,
    /// For the headers that the step's receiver sends next.
    pub headers: HeaderCipher,
}

impl KeyPair {
    /// # Errors
    /// Rejects unavailable secure randomness.
    pub fn generate(exchange: KeyExchange) -> Result<Self, Error> {
        Self::generate_with(exchange, &mut system)
    }

    pub(super) fn generate_with(
        exchange: KeyExchange,
        random: &mut impl Random,
    ) -> Result<Self, Error> {
        let mut public = Vec::with_capacity(exchange.ratchet_key_bytes());
        let mut seed = Zeroizing::new([0; mlkem::SEED_BYTES]);
        random(seed.as_mut())?;
        let (mlkem, key) = mlkem::generate(&seed);
        public.extend_from_slice(&key);
        let (mut p384, mut x448, mut sntrup) = (None, None, None);
        if exchange.p384() {
            let mut bytes = Zeroizing::new([0; SCALAR_BYTES]);
            random(bytes.as_mut())?;
            let secret = scalar(bytes.as_ref()).ok_or(Error::Crypto)?;
            public.extend_from_slice(&encode_point(&secret));
            p384 = Some(secret);
        }
        if exchange.full() {
            let mut bytes = Zeroizing::new([0; X448_BYTES]);
            random(bytes.as_mut())?;
            // RFC 7748 clamps the scalar when the secret is built.
            let secret = X448Secret::from(*bytes);
            public.extend_from_slice(&x448_public(&secret));
            x448 = Some(secret);
            let (secret, key) = stogas_sntrup::generate(random)?;
            public.extend_from_slice(&key);
            sntrup = Some(secret);
        }
        Ok(Self {
            mlkem,
            p384,
            x448,
            sntrup,
            public: PublicKeys::new(exchange, &public)?,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.public.as_bytes()
    }

    /// The sender's step: fresh keys, and ciphertexts for the receiver's validated keys.
    pub(super) fn send(
        root: &Secret,
        receiver: &PublicKeys,
        label: &[u8],
        random: &mut impl Random,
    ) -> Result<(Self, Box<[u8]>, Step), Error> {
        let keys = Self::generate_with(receiver.exchange, random)?;
        let mut coins = Zeroizing::new([0; 32]);
        random(coins.as_mut())?;
        let (ciphertext, secret) = mlkem::encapsulate(receiver.mlkem(), &coins);
        let mut ciphertexts = ciphertext.to_vec();
        let mut secrets = keys.secrets(&secret, receiver)?;
        if let Some(key) = receiver.sntrup() {
            let (ciphertext, secret) = stogas_sntrup::encapsulate(key, random)?;
            ciphertexts.extend_from_slice(&ciphertext);
            secrets.extend_from_slice(secret.as_ref());
        }
        let step = mix(root, secrets, &keys.public, receiver, &ciphertexts, label);
        Ok((keys, ciphertexts.into(), step))
    }

    /// The receiver's side of the step that a header brings.
    pub(super) fn receive(
        &self,
        root: &Secret,
        header: &Header,
        label: &[u8],
    ) -> Result<Step, Error> {
        header.public.validate()?;
        let (ciphertext, sntrup) = header
            .ciphertexts
            .split_first_chunk()
            .ok_or(Error::Record)?;
        let secret = self.mlkem.decapsulate(ciphertext);
        let mut secrets = self.secrets(&secret, &header.public)?;
        if let Some(key) = &self.sntrup {
            let secret = key.decapsulate(sntrup.try_into().map_err(|_| Error::Record)?);
            secrets.extend_from_slice(secret.as_ref());
        }
        Ok(mix(
            root,
            secrets,
            &header.public,
            &self.public,
            &header.ciphertexts,
            label,
        ))
    }

    /// ML-KEM's secret first, as NIST's SP 800-56C asks of a hybrid, then those of the curves. The
    /// capacity for all that a step mixes keeps the secrets in one allocation, erased on drop.
    fn secrets(&self, mlkem: &Secret, peer: &PublicKeys) -> Result<Zeroizing<Vec<u8>>, Error> {
        let exchange = self.public.exchange;
        let mut secrets = Zeroizing::new(Vec::with_capacity(
            SECRETS_BYTES + 2 * exchange.ratchet_key_bytes() + exchange.ratchet_ciphertext_bytes(),
        ));
        secrets.extend_from_slice(mlkem.as_ref());
        if let Some(secret) = &self.p384 {
            let shared = peer.p384().and_then(|key| ecdh(secret, key));
            secrets.extend_from_slice(shared.ok_or(Error::Authentication)?.as_ref());
        }
        if let Some(secret) = &self.x448 {
            let shared = peer.x448().and_then(|key| x448(secret, key));
            secrets.extend_from_slice(shared.ok_or(Error::Authentication)?.as_ref());
        }
        Ok(secrets)
    }
}

/// Mix a step into the root. Beside the secrets, the input holds the public keys of both sides and
/// the ciphertexts, ordered by role so that both ends read the same bytes, as the IETF's hybrid
/// KEM combiners do: a curve secret does not name the keys it came from, and an ML-KEM secret does
/// not commit to its ciphertext.
fn mix(
    root: &Secret,
    mut input: Zeroizing<Vec<u8>>,
    sender: &PublicKeys,
    receiver: &PublicKeys,
    ciphertexts: &[u8],
    label: &[u8],
) -> Step {
    for part in [sender.as_bytes(), receiver.as_bytes(), ciphertexts] {
        input.extend_from_slice(part);
    }
    let exchange = receiver.exchange;
    let material = expand::<96>(exchange, Some(root), &input, label);
    Step {
        root: secret(&material[..32]),
        secret: secret(&material[32..64]),
        headers: HeaderCipher::new(exchange, &material[64..]),
    }
}
