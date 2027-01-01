//! The keys of one side for one step, and the step itself: the secret of every algorithm in the
//! key exchange, mixed into the root.

use super::{
    Error, KeyExchange, Secret, expand,
    header::{Header, HeaderCipher},
    secret,
};
use crate::{
    curves::{
        SCALAR_BYTES, X448_BYTES, ecdh, encode_point, point, scalar, x448, x448_public, x448_valid,
    },
    mlkem,
};
use p384::NonZeroScalar;
#[cfg(any(feature = "gateway", test))]
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

/// The most that the secrets of one step take: those of ML-KEM-1024, X448 and sntrup1277.
const SECRETS_BYTES: usize = 32 + X448_BYTES + stogas_sntrup::SHARED_SECRET_BYTES;

/// Fills a buffer with secret random bytes.
pub trait Random: FnMut(&mut [u8]) -> Result<(), Error> {}
impl<F: FnMut(&mut [u8]) -> Result<(), Error>> Random for F {}

/// The operating system's generator.
pub fn system(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(bytes).map_err(|_| Error::Crypto)
}

/// What a secret seed gives: SHA-512 of it and a counter, with a new block for each draw.
#[cfg(any(feature = "gateway", test))]
pub fn seeded(seed: &[u8]) -> impl Random + use<> {
    let seed = Zeroizing::new(seed.to_vec());
    let mut counter = 0_u64;
    move |bytes: &mut [u8]| {
        for piece in bytes.chunks_mut(64) {
            let mut block = Zeroizing::new([0; 64]);
            Sha512::new_with_prefix(&*seed)
                .chain_update(counter.to_be_bytes())
                .finalize_into((&mut *block).into());
            piece.copy_from_slice(&block[..piece.len()]);
            counter += 1;
        }
        Ok(())
    }
}

/// One side's public keys in wire order: ML-KEM-1024, then P-384, or X448 and sntrup1277.
/// Construction checks only their length.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKeys {
    exchange: KeyExchange,
    bytes: Box<[u8]>,
}

/// The public key of each algorithm, as far as the key exchange has it.
struct Parts<'a> {
    mlkem: &'a [u8; mlkem::PUBLIC_KEY_BYTES],
    p384: Option<&'a [u8]>,
    x448: Option<&'a [u8]>,
    sntrup: Option<&'a [u8; stogas_sntrup::PUBLIC_KEY_BYTES]>,
}

impl PublicKeys {
    /// # Errors
    /// Rejects another length than the key exchange's.
    pub fn new(exchange: KeyExchange, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != exchange.public_key_bytes() {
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

    fn parts(&self) -> Parts<'_> {
        let (mlkem, rest) = self.bytes.split_first_chunk().expect("a checked length");
        let (mut p384, mut x448, mut sntrup) = (None, None, None);
        match self.exchange {
            KeyExchange::MlKem1024 => {}
            KeyExchange::MlKem1024P384 => p384 = Some(rest),
            KeyExchange::MlKem1024X448Sntrup1277 => {
                let (first, second) = rest.split_at(X448_BYTES);
                (x448, sntrup) = (Some(first), second.first_chunk());
            }
        }
        Parts {
            mlkem,
            p384,
            x448,
            sntrup,
        }
    }

    /// Any bytes pass as an sntrup1277 key: nobody can compute the secret for a key that has no
    /// private one.
    ///
    /// # Errors
    /// Rejects an ML-KEM key with a coefficient that is not reduced, and a curve's point that
    /// could fix or leak a part of the secret.
    pub fn validate(&self) -> Result<(), Error> {
        let parts = self.parts();
        if mlkem::valid(parts.mlkem)
            && parts.p384.is_none_or(|key| point(key).is_some())
            && parts.x448.is_none_or(x448_valid)
        {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

/// Fresh keys of one side. Each private part is erased when dropped.
pub struct KeyPair {
    // In boxes, as every secret: a key pair moves from its step to the session. The unused space of
    // an `Option` would also take bytes along that the stack held there.
    mlkem: Box<mlkem::PrivateKey>,
    p384: Option<Box<Zeroizing<NonZeroScalar>>>,
    x448: Option<Box<Zeroizing<[u8; X448_BYTES]>>>,
    sntrup: Option<Box<stogas_sntrup::PrivateKey>>,
    pub public: PublicKeys,
}

/// The sender's half of a step before it is mixed: fresh keys, ciphertexts for the receiver's
/// keys, and the secrets of both.
pub struct Fresh<'a> {
    pub keys: KeyPair,
    pub ciphertexts: Box<[u8]>,
    receiver: &'a PublicKeys,
    secrets: Zeroizing<Vec<u8>>,
}

/// What a step gives to both sides.
pub struct Step {
    pub(super) root: Secret,
    /// The root of the tree of the turn's requests or replies. The setup has neither, so its server
    /// shows this secret as the proof that it took the step.
    pub secret: Secret,
    /// For the headers that the step's receiver sends next.
    pub(super) headers: HeaderCipher,
}

impl KeyPair {
    /// # Errors
    /// Rejects unavailable secure randomness.
    pub fn generate(exchange: KeyExchange, random: &mut impl Random) -> Result<Self, Error> {
        let mut public = Vec::with_capacity(exchange.public_key_bytes());
        let mut seed = Zeroizing::new([0; mlkem::SEED_BYTES]);
        random(seed.as_mut())?;
        let (mlkem, key) = mlkem::generate(&seed);
        public.extend_from_slice(&key);
        let (mut p384, mut x448, mut sntrup) = (None, None, None);
        match exchange {
            KeyExchange::MlKem1024 => {}
            KeyExchange::MlKem1024P384 => {
                let mut bytes = Zeroizing::new([0; SCALAR_BYTES]);
                random(bytes.as_mut())?;
                let secret = scalar(bytes.as_ref()).ok_or(Error::Crypto)?;
                public.extend_from_slice(&encode_point(&secret));
                p384 = Some(Box::new(secret));
            }
            KeyExchange::MlKem1024X448Sntrup1277 => {
                let mut secret = Zeroizing::new([0; X448_BYTES]);
                random(secret.as_mut())?;
                public.extend_from_slice(&x448_public(&secret));
                x448 = Some(Box::new(secret));
                let (secret, key) = stogas_sntrup::generate(random)?;
                public.extend_from_slice(&key);
                sntrup = Some(Box::new(secret));
            }
        }
        Ok(Self {
            mlkem: Box::new(mlkem),
            p384,
            x448,
            sntrup,
            public: PublicKeys::new(exchange, &public)?,
        })
    }

    /// The receiver's side of a step, with the sender's keys and ciphertexts. The setup is the one
    /// step without a root before it.
    ///
    /// # Errors
    /// Rejects keys that fail validation and ciphertexts of another length.
    pub fn receive(
        &self,
        root: Option<&Secret>,
        sender: &PublicKeys,
        ciphertexts: &[u8],
        label: &[u8],
    ) -> Result<Step, Error> {
        sender.validate()?;
        let (ciphertext, sntrup) = ciphertexts.split_first_chunk().ok_or(Error::Record)?;
        let secret = self.mlkem.decapsulate(ciphertext);
        let mut secrets = self.secrets(&secret, sender)?;
        if let Some(key) = &self.sntrup {
            let secret = key.decapsulate(sntrup.try_into().map_err(|_| Error::Record)?);
            secrets.extend_from_slice(secret.as_ref());
        }
        Ok(mix(root, secrets, sender, &self.public, ciphertexts, label))
    }

    /// The receiver's side of the step that a header brings.
    pub(super) fn turn(&self, root: &Secret, header: &Header, label: &[u8]) -> Result<Step, Error> {
        self.receive(Some(root), &header.public, &header.ciphertexts, label)
    }

    /// ML-KEM's secret first, as NIST's SP 800-56C asks of a hybrid, then that of the curve. The
    /// capacity for all that a step mixes keeps the secrets in one allocation, erased on drop.
    fn secrets(&self, mlkem: &[u8; 32], peer: &PublicKeys) -> Result<Zeroizing<Vec<u8>>, Error> {
        let exchange = self.public.exchange;
        let mut secrets = Zeroizing::new(Vec::with_capacity(
            SECRETS_BYTES + 2 * exchange.public_key_bytes() + exchange.ciphertext_bytes(),
        ));
        secrets.extend_from_slice(mlkem);
        let peer = peer.parts();
        if let Some(secret) = &self.p384 {
            let shared = peer.p384.and_then(|key| ecdh(secret, key));
            secrets.extend_from_slice(shared.ok_or(Error::Authentication)?.as_ref());
        }
        if let Some(secret) = &self.x448 {
            let shared = peer.x448.and_then(|key| x448(secret, key));
            secrets.extend_from_slice(shared.ok_or(Error::Authentication)?.as_ref());
        }
        Ok(secrets)
    }
}

impl<'a> Fresh<'a> {
    /// Fresh keys, and ciphertexts for the receiver's validated keys.
    ///
    /// # Errors
    /// Rejects unavailable secure randomness.
    pub fn new(receiver: &'a PublicKeys, random: &mut impl Random) -> Result<Self, Error> {
        let keys = KeyPair::generate(receiver.exchange, random)?;
        let parts = receiver.parts();
        let mut coins = Zeroizing::new([0; 32]);
        random(coins.as_mut())?;
        let (ciphertext, secret) = mlkem::encapsulate(parts.mlkem, &coins);
        let mut ciphertexts = ciphertext.to_vec();
        let mut secrets = keys.secrets(&secret, receiver)?;
        if let Some(key) = parts.sntrup {
            let (ciphertext, secret) = stogas_sntrup::encapsulate(key, random)?;
            ciphertexts.extend_from_slice(&ciphertext);
            secrets.extend_from_slice(secret.as_ref());
        }
        Ok(Self {
            keys,
            ciphertexts: ciphertexts.into(),
            receiver,
            secrets,
        })
    }

    /// The sender's side of a step. The setup is the one step without a root before it.
    pub fn send(self, root: Option<&Secret>, label: &[u8]) -> (KeyPair, Box<[u8]>, Step) {
        let step = mix(
            root,
            self.secrets,
            &self.keys.public,
            self.receiver,
            &self.ciphertexts,
            label,
        );
        (self.keys, self.ciphertexts, step)
    }
}

/// Mix a step into the root. Beside the secrets, the input holds the public keys of both sides and
/// the ciphertexts, ordered by role so that both ends read the same bytes, as the IETF's hybrid
/// KEM combiners do: a curve secret does not name the keys it came from, and an ML-KEM secret does
/// not commit to its ciphertext.
fn mix(
    root: Option<&Secret>,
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
    let material = expand::<96>(exchange, root, &input, label);
    Step {
        root: secret(&material[..32]),
        secret: secret(&material[32..64]),
        headers: HeaderCipher::new(exchange, &material[64..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The public keys and the ciphertexts stay the same, so only a secret can differ.
    #[test]
    fn every_secret_decides_a_step() {
        type Swap = fn(&mut KeyPair, KeyPair);
        let swaps: [Swap; 4] = [
            |keys, other| keys.mlkem = other.mlkem,
            |keys, other| keys.p384 = other.p384,
            |keys, other| keys.x448 = other.x448,
            |keys, other| keys.sntrup = other.sntrup,
        ];
        for exchange in KeyExchange::ALL {
            let receiver = || KeyPair::generate(exchange, &mut seeded(b"receiver")).unwrap();
            let public = receiver().public;
            for root in [None, Some(&secret(&[9; 32]))] {
                let (sender, ciphertexts, sent) = Fresh::new(&public, &mut system)
                    .unwrap()
                    .send(root, b":Test");
                let receive = |keys: &KeyPair, root, label: &[u8]| {
                    keys.receive(root, &sender.public, &ciphertexts, label)
                        .unwrap()
                };
                let same = |step: &Step| {
                    let parts = [step.root == sent.root, step.secret == sent.secret];
                    assert_eq!(parts[0], parts[1]);
                    parts[0]
                };
                assert!(same(&receive(&receiver(), root, b":Test")));
                assert!(!same(&receive(&receiver(), root, b":Other")));
                assert!(!same(&receive(&receiver(), Some(&sent.root), b":Test")));
                for (place, swap) in swaps.iter().enumerate() {
                    let other = KeyPair::generate(exchange, &mut system).unwrap();
                    let has = [
                        true,
                        other.p384.is_some(),
                        other.x448.is_some(),
                        other.sntrup.is_some(),
                    ][place];
                    let mut keys = receiver();
                    swap(&mut keys, other);
                    assert_eq!(
                        same(&receive(&keys, root, b":Test")),
                        !has,
                        "{exchange:?} {place}"
                    );
                }
            }
        }
    }

    // They are in one buffer that never moves, and in what each algorithm works with.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_step_leaves_none_of_its_secrets_in_memory() {
        for exchange in KeyExchange::ALL {
            std::thread::spawn(move || {
                let step = |made: &mut dyn FnMut(&[u8])| {
                    let receiver = KeyPair::generate(exchange, &mut seeded(b"receiver")).unwrap();
                    let fresh = Fresh::new(&receiver.public, &mut seeded(b"sender")).unwrap();
                    made(&fresh.secrets);
                    let (sender, ciphertexts, sent) = fresh.send(None, b":Test");
                    let step = receiver.receive(None, &sender.public, &ciphertexts, b":Test");
                    assert_eq!(step.unwrap().root, sent.root);
                };
                let mut secrets = Vec::new();
                step(&mut |bytes| secrets.extend_from_slice(bytes.as_chunks().0));
                let ((), memory) = stogas_alloc_probe::keep(|| step(&mut |_| ()));
                assert!(!memory.holds_any(&secrets), "{exchange:?}");
            })
            .join()
            .unwrap();
        }
    }
}
