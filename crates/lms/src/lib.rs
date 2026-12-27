//! Hash-based signatures of a key that lives in the memory of one process: HSS/LMS with SHA-256
//! ([RFC 8554], [NIST SP 800-208]).
//!
//! A forger has to break SHA-256, which no quantum computer is known to do. SLH-DSA promises the
//! same for a key that may be stored and copied, and pays for that with signatures five times as
//! long that take thousands of times as long to make. An LMS key counts its signatures instead,
//! and each takes a one-time key of its own. Whoever uses one of those twice, from a restored copy
//! or in a second process, gives the key away. So a [`SigningKey`] can be neither stored nor
//! copied: it starts from fresh random bytes and ends with its process.
//!
//! ```
//! # #[cfg(feature = "signing")] {
//! # let fresh_random_bytes = || [7; stogas_lms::SECRET_BYTES];
//! let mut key = stogas_lms::SigningKey::new(&fresh_random_bytes());
//! let signature = key.sign(b"message").unwrap();
//! assert!(stogas_lms::verify(&key.public_key(), b"message", &signature));
//! # }
//! ```
//!
//! A key makes 2^35 signatures, which last more than a year at a thousand each second. They come
//! from three trees above each other. The two upper ones sign only the keys of the trees below
//! them, with the kind of one-time key that is short and slow, and the lowest one signs messages
//! with the fast kind.
//!
//! No branch and no memory address depends on a secret, and secrets are erased when dropped. The
//! crate has no `unsafe` code. Nobody has audited it.
//!
//! [RFC 8554]: https://www.rfc-editor.org/rfc/rfc8554.html
//! [NIST SP 800-208]: https://csrc.nist.gov/pubs/sp/800/208/final
#![no_std]

extern crate alloc;

#[cfg(feature = "signing")]
mod signing;

use alloc::vec::Vec;
use sha2::{Digest as _, Sha256, block_api::compress256};
use zeroize::Zeroizing;

#[cfg(feature = "signing")]
pub use signing::{SECRET_BYTES, SigningKey};

const HASH_BYTES: usize = 32;
const ID_BYTES: usize = 16;
/// Both types, the identifier and the root.
const TREE_KEY_BYTES: usize = 4 + 4 + ID_BYTES + HASH_BYTES;

const TREE_COUNT: u8 = 3;
/// The trees of a key from the top: `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W8` twice, then
/// `LMS_SHA256_M32_H15` with `LMOTS_SHA256_N32_W4`.
const TREES: [Shape; TREE_COUNT as usize] =
    [Shape::new(10, 8), Shape::new(10, 8), Shape::new(15, 4)];

pub const PUBLIC_KEY_BYTES: usize = 4 + TREE_KEY_BYTES;
pub const SIGNATURE_BYTES: usize = signature_bytes(&TREES);

// What a hash is for. A step of a chain has the chain's number in this place, which is lower.
const ONE_TIME_KEY: [u8; 2] = [0x80; 2];
const MESSAGE: [u8; 2] = [0x81; 2];
const LEAF: [u8; 2] = [0x82; 2];
const PARENT: [u8; 2] = [0x83; 2];

type Hash = [u8; HASH_BYTES];
type Id = [u8; ID_BYTES];

/// The parameters of one tree.
#[derive(Clone, Copy)]
struct Shape {
    /// The tree has a leaf, which is a one-time key, for each of 2^`height` signatures.
    height: u8,
    /// The bits that each chain of a one-time key signs, 4 or 8.
    width: u8,
}

impl Shape {
    const fn new(height: u8, width: u8) -> Self {
        Self { height, width }
    }

    const fn leaves(self) -> u32 {
        1 << self.height
    }

    const fn chains(self) -> usize {
        if self.width == 8 { 34 } else { 67 }
    }

    /// The number of steps in a chain, which is also the highest digit.
    const fn steps(self) -> u8 {
        u8::MAX >> (8 - self.width)
    }

    /// The registered numbers of the tree's parameters and of the one-time key's.
    const fn types(self) -> [[u8; 4]; 2] {
        let one_time_key = if self.width == 8 { 4 } else { 3 };
        [[0, 0, 0, self.height / 5 + 4], [0, 0, 0, one_time_key]]
    }

    const fn signature_bytes(self) -> usize {
        4 + 4 + (1 + self.chains() + self.height as usize) * HASH_BYTES + 4
    }

    /// How many steps a signature of `hash` takes in each chain. The last chains sign a checksum,
    /// which falls when another digit rises. Anyone can take further steps and nobody a step back,
    /// so no digit of a signature can change.
    fn digits(self, hash: &Hash) -> Vec<u8> {
        let split = |bytes: &[u8]| -> Vec<u8> {
            if self.width == 8 {
                bytes.to_vec()
            } else {
                let halves = |byte: &u8| [byte >> 4, byte & 15];
                bytes.iter().flat_map(halves).collect()
            }
        };
        let mut digits = split(hash);
        let left = |digit: &u8| u16::from(self.steps() - digit);
        let checksum: u16 = digits.iter().map(left).sum();
        digits.extend(split(&(checksum << (8 - self.width)).to_be_bytes()));
        digits.truncate(self.chains());
        digits
    }

    /// `None` unless `signature` is one of `message` under the tree's `key`.
    fn verify(self, mut key: &[u8], message: &[u8], mut signature: &[u8]) -> Option<()> {
        let [tree_type, key_type] = self.types();
        if take(&mut key)? != tree_type || take(&mut key)? != key_type {
            return None;
        }
        let id = take(&mut key)?;
        let leaf = u32::from_be_bytes(take(&mut signature)?);
        if leaf >= self.leaves() || take(&mut signature)? != key_type {
            return None;
        }
        let one_time = OneTimeKey { id: &id, leaf };
        let hash = one_time.message(&take(&mut signature)?, message);
        let mut ends = one_time.hash(ONE_TIME_KEY);
        for (chain, digit) in (0..).zip(self.digits(&hash)) {
            let mut value = take(&mut signature)?;
            one_time.walk(chain, digit..self.steps(), &mut value);
            ends.update(value);
        }
        if take(&mut signature)? != tree_type {
            return None;
        }
        let mut node = self.leaves() + leaf;
        let mut hash = leaf_node(&id, node, ends);
        while node > 1 {
            let sibling = take(&mut signature)?;
            let children = if node.is_multiple_of(2) {
                [&hash, &sibling]
            } else {
                [&sibling, &hash]
            };
            node /= 2;
            hash = parent_node(&id, node, children);
        }
        (key == hash && signature.is_empty()).then_some(())
    }
}

const fn signature_bytes(trees: &[Shape]) -> usize {
    let mut bytes = 4 + (trees.len() - 1) * TREE_KEY_BYTES;
    let mut tree = 0;
    while tree < trees.len() {
        bytes += trees[tree].signature_bytes();
        tree += 1;
    }
    bytes
}

/// Whether `signature` is one of `message` under `public_key`.
#[must_use]
pub fn verify(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    verify_trees(&TREES, public_key, message, signature).is_some()
}

/// Each tree signs the key of the one below it, and the lowest the message.
fn verify_trees<'a>(
    trees: &[Shape],
    mut key: &'a [u8],
    message: &'a [u8],
    mut signature: &'a [u8],
) -> Option<()> {
    let count = u32::try_from(trees.len()).ok()?;
    if take(&mut key)? != count.to_be_bytes() || take(&mut signature)? != (count - 1).to_be_bytes()
    {
        return None;
    }
    for (tree, below) in trees.iter().zip((0..trees.len()).rev()) {
        let (part, rest) = signature.split_at_checked(tree.signature_bytes())?;
        let signed;
        (signed, signature) = if below > 0 {
            rest.split_at_checked(TREE_KEY_BYTES)?
        } else {
            (message, rest)
        };
        tree.verify(key, signed, part)?;
        key = signed;
    }
    signature.is_empty().then_some(())
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*taken)
}

/// The key of one leaf, which signs once.
struct OneTimeKey<'a> {
    id: &'a Id,
    leaf: u32,
}

impl OneTimeKey<'_> {
    fn hash(&self, purpose: [u8; 2]) -> Sha256 {
        hash(self.id, self.leaf, purpose)
    }

    fn message(&self, randomizer: &Hash, message: &[u8]) -> Hash {
        self.hash(MESSAGE)
            .chain_update(randomizer)
            .chain_update(message)
            .finalize()
            .into()
    }

    /// Take these steps of a chain. Each hashes 55 bytes, which SHA-256's padding completes to one
    /// block, so the block is laid out once.
    fn walk(&self, chain: u16, steps: impl Iterator<Item = u8>, value: &mut Hash) {
        let mut block = Zeroizing::new([0; 64]);
        block[..16].copy_from_slice(self.id);
        block[16..20].copy_from_slice(&self.leaf.to_be_bytes());
        block[20..22].copy_from_slice(&chain.to_be_bytes());
        block[55] = 0x80;
        block[62..].copy_from_slice(&(55_u16 * 8).to_be_bytes());
        for step in steps {
            block[22] = step;
            block[23..55].copy_from_slice(value);
            // SHA-256's initial state.
            let mut state = [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ];
            compress256(&mut state, core::slice::from_ref(&*block));
            for (bytes, word) in value.as_chunks_mut::<4>().0.iter_mut().zip(state) {
                *bytes = word.to_be_bytes();
            }
        }
    }
}

fn hash(id: &Id, number: u32, purpose: [u8; 2]) -> Sha256 {
    Sha256::new()
        .chain_update(id)
        .chain_update(number.to_be_bytes())
        .chain_update(purpose)
}

/// `ends` has taken the last value of each chain.
fn leaf_node(id: &Id, node: u32, ends: Sha256) -> Hash {
    hash(id, node, LEAF)
        .chain_update(ends.finalize())
        .finalize()
        .into()
}

fn parent_node(id: &Id, node: u32, [left, right]: [&Hash; 2]) -> Hash {
    hash(id, node, PARENT)
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}
