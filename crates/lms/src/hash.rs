//! The hash functions, and what LMS hashes with them.

use sha2::{Digest as _, Sha256, block_api::compress256};
#[cfg(feature = "shake")]
use shake::{ExtendableOutput as _, Shake256, Update as _};
use zeroize::Zeroizing;

/// A hash. One of 24 bytes is followed by zeros.
pub type Value = [u8; 32];
/// The identifier of a tree.
pub type Id = [u8; 16];

// What a hash is for. A step of a chain has the chain's number in this place, which is lower.
const ONE_TIME_KEY: [u8; 2] = [0x80; 2];
const MESSAGE: [u8; 2] = [0x81; 2];
const LEAF: [u8; 2] = [0x82; 2];
const PARENT: [u8; 2] = [0x83; 2];

/// A hash function of NIST SP 800-208.
///
/// 192 bits make keys and signatures shorter by a third to a half. They are expected to be as strong
/// as AES-192, and 256 bits as strong as AES-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashFunction {
    /// SHA-256, registered as `SHA256_M32` and `SHA256_N32`.
    Sha256,
    /// SHA-256 cut to 192 bits, registered as `SHA256_M24` and `SHA256_N24`.
    Sha256_192,
    /// SHAKE256 with 256 bits, registered as `SHAKE_M32` and `SHAKE_N32`.
    #[cfg(feature = "shake")]
    Shake256_256,
    /// SHAKE256 with 192 bits, registered as `SHAKE_M24` and `SHAKE_N24`.
    #[cfg(feature = "shake")]
    Shake256_192,
}

impl HashFunction {
    /// In the order of their registered numbers.
    pub(crate) const ALL: &[Self] = &[
        Self::Sha256,
        Self::Sha256_192,
        #[cfg(feature = "shake")]
        Self::Shake256_256,
        #[cfg(feature = "shake")]
        Self::Shake256_192,
    ];

    pub(crate) const fn bytes(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha256_192 => 24,
            #[cfg(feature = "shake")]
            Self::Shake256_256 => 32,
            #[cfg(feature = "shake")]
            Self::Shake256_192 => 24,
        }
    }

    /// The hash of a tree's identifier, a number, a purpose and what follows.
    fn hash(self, id: &Id, number: u32, purpose: [u8; 2], parts: &[&[u8]]) -> Value {
        let number = number.to_be_bytes();
        let parts = [&id[..], &number, &purpose]
            .into_iter()
            .chain(parts.iter().copied());
        let mut value: Value = match self {
            Self::Sha256 | Self::Sha256_192 => {
                let mut state = Sha256::new();
                parts.for_each(|part| sha2::Digest::update(&mut state, part));
                state.finalize().into()
            }
            #[cfg(feature = "shake")]
            Self::Shake256_256 | Self::Shake256_192 => {
                let mut state = Shake256::default();
                parts.for_each(|part| state.update(part));
                let mut value = Value::default();
                state.finalize_xof_into(&mut value);
                value
            }
        };
        value[self.bytes()..].fill(0);
        value
    }

    pub(crate) fn parent(self, id: &Id, node: u32, [left, right]: [&Value; 2]) -> Value {
        let bytes = self.bytes();
        self.hash(id, node, PARENT, &[&left[..bytes], &right[..bytes]])
    }
}

/// The key of one leaf, which signs once.
pub struct OneTimeKey<'a> {
    pub hash: HashFunction,
    pub id: &'a Id,
    pub leaf: u32,
}

impl OneTimeKey<'_> {
    pub fn message(&self, randomizer: &Value, message: &[u8]) -> Value {
        let randomizer = &randomizer[..self.hash.bytes()];
        self.hash
            .hash(self.id, self.leaf, MESSAGE, &[randomizer, message])
    }

    /// The leaf's node in its tree, from the last value of each chain.
    pub fn node(&self, node: u32, ends: &[u8]) -> Value {
        let key = self.hash.hash(self.id, self.leaf, ONE_TIME_KEY, &[ends]);
        self.hash
            .hash(self.id, node, LEAF, &[&key[..self.hash.bytes()]])
    }

    /// Take these steps of a chain.
    pub fn walk(&self, chain: u16, steps: impl Iterator<Item = u8>, value: &mut Value) {
        let bytes = self.hash.bytes();
        match self.hash {
            // Each step hashes at most 55 bytes, which SHA-256's padding completes to one block. So
            // the block is laid out once, which saves over a quarter of the time.
            HashFunction::Sha256 | HashFunction::Sha256_192 => {
                let end = 23 + bytes;
                let mut block = Zeroizing::new([0; 64]);
                block[..16].copy_from_slice(self.id);
                block[16..20].copy_from_slice(&self.leaf.to_be_bytes());
                block[20..22].copy_from_slice(&chain.to_be_bytes());
                block[end] = 0x80;
                block[56..].copy_from_slice(&(8 * end as u64).to_be_bytes());
                for step in steps {
                    block[22] = step;
                    block[23..end].copy_from_slice(&value[..bytes]);
                    let mut state = SHA256_START;
                    compress256(&mut state, core::slice::from_ref(&*block));
                    for (bytes, word) in value[..bytes].as_chunks_mut::<4>().0.iter_mut().zip(state)
                    {
                        *bytes = word.to_be_bytes();
                    }
                }
            }
            #[cfg(feature = "shake")]
            HashFunction::Shake256_256 | HashFunction::Shake256_192 => {
                for step in steps {
                    let chain = chain.to_be_bytes();
                    *value = self
                        .hash
                        .hash(self.id, self.leaf, chain, &[&[step], &value[..bytes]]);
                }
            }
        }
    }
}

/// SHA-256's initial state.
const SHA256_START: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
