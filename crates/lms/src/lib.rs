//! Hash-based signatures that are meant to resist quantum computers: LMS and HSS
//! ([RFC 8554], [RFC 9858], [NIST SP 800-208]).
//!
//! A forger has to break the hash function, which no quantum computer is known to do. The price is
//! that a private key makes a limited number of signatures, and each takes a one-time key of its
//! own. Whoever signs two messages with one of those, from a restored copy or in a second process,
//! gives the key away. So a [`SigningKey`] can be neither stored nor copied: it starts from fresh
//! random bytes, lives in the memory of one process and ends with it. A [`VerifyingKey`] checks the
//! signatures of any implementation.
//!
//! ```
//! use stogas_lms::{HashFunction, Height::*, SigningKey, Tree, Width::*};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // The upper tree signs the keys of the lower ones, whose 1,024 leaves sign a message each.
//! let trees = [Tree { height: H5, width: W8 }, Tree { height: H10, width: W4 }];
//! let mut key = SigningKey::generate(HashFunction::Sha256, trees, getrandom::fill)?;
//! let signature = key.sign(b"message").ok_or("the key is used up")?;
//! key.verifying_key().verify(b"message", &signature)?;
//! # Ok(())
//! # }
//! ```
//!
//! A key has one to eight trees above each other. The lowest one signs messages, and each other one
//! signs the keys of the trees below it, so the numbers of their leaves multiply. HSS is the name
//! for several trees and LMS for one. This crate reads and writes the format of HSS for both: a
//! public key is the number of trees and then the LMS key of the top one, and a signature starts
//! with the number of trees below that. Put four bytes `00 00 00 01` before a plain LMS key and four
//! zeros before its signature to check it.
//!
//! No branch and no memory address depends on a secret, and secrets are erased when dropped. The
//! crate has no `unsafe` code. Nobody has audited it.
//!
//! [RFC 8554]: https://www.rfc-editor.org/rfc/rfc8554.html
//! [RFC 9858]: https://www.rfc-editor.org/rfc/rfc9858.html
//! [NIST SP 800-208]: https://csrc.nist.gov/pubs/sp/800/208/final
#![no_std]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

mod hash;
mod private;

use alloc::vec::Vec;
use core::fmt;

use hash::{Id, OneTimeKey, Value};

pub use hash::HashFunction;
pub use private::{SECRET_BYTES, SigningKey};

/// The most trees that a key can have above each other.
pub const MAX_TREES: usize = 8;

/// The parameters of one tree. `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W8`, for example, is
/// [`HashFunction::Sha256`] with [`Height::H10`] and [`Width::W8`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tree {
    pub height: Height,
    pub width: Width,
}

/// The height of a tree, which has 2^height leaves. Each leaf is a one-time key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Height {
    H5,
    H10,
    H15,
    H20,
    H25,
}

/// How many bits of a hash each chain of a one-time key signs. A larger number makes a signature
/// shorter and takes longer: 8 bits need half the bytes of 4 and eight times the hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    W1,
    W2,
    W4,
    W8,
}

/// Why a key or a signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not exactly one public key with registered parameters.
    PublicKey,
    /// The signature is not one of this message under this key.
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PublicKey => "invalid LMS public key",
            Self::Signature => "LMS signature verification failed",
        })
    }
}

impl core::error::Error for Error {}

/// A public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    trees: u32,
    top: TreeKey,
}

impl VerifyingKey {
    /// Read the public key of HSS: the number of trees and the key of the top one.
    ///
    /// # Errors
    /// Rejects parameters that are not registered, and any other length than theirs.
    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, Error> {
        let read = |bytes: &mut &[u8]| {
            let trees = u32::from_be_bytes(take(bytes)?);
            let top = TreeKey::read(bytes)?;
            (bytes.is_empty() && matches!(trees as usize, 1..=MAX_TREES))
                .then_some(Self { trees, top })
        };
        read(&mut bytes).ok_or(Error::PublicKey)
    }

    /// What [`Self::from_bytes`] reads.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.trees.to_be_bytes().to_vec();
        self.top.write(&mut bytes);
        bytes
    }

    /// Check that `signature` is one of `message`.
    ///
    /// # Errors
    /// Rejects every other signature, also one whose trees do not all use the hash function of this
    /// key, which NIST SP 800-208 forbids.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.authenticates(message, signature)
            .ok_or(Error::Signature)
    }

    fn authenticates(&self, message: &[u8], mut signature: &[u8]) -> Option<()> {
        let below = u32::from_be_bytes(take(&mut signature)?);
        if below != self.trees - 1 {
            return None;
        }
        let mut key = self.top.clone();
        for _ in 0..below {
            let part = signature.split_off(..key.shape.signature_bytes())?;
            let mut signed = signature.split_off(..key.shape.key_bytes())?;
            key.authenticates(signed, part)?;
            let next = TreeKey::read(&mut signed)?;
            if next.shape.hash != key.shape.hash {
                return None;
            }
            key = next;
        }
        key.authenticates(message, signature)
    }
}

/// How many bytes a signature of a key with these trees has.
#[must_use]
pub const fn signature_bytes(hash: HashFunction, trees: &[Tree]) -> usize {
    let mut bytes = 4;
    let mut index = 0;
    while index < trees.len() {
        let shape = Shape {
            hash,
            tree: trees[index],
        };
        bytes += shape.signature_bytes();
        if index > 0 {
            bytes += shape.key_bytes();
        }
        index += 1;
    }
    bytes
}

/// A tree's parameters and the hash function that all trees of its key share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    hash: HashFunction,
    tree: Tree,
}

impl Shape {
    /// The registered numbers of the tree's parameters and of its one-time keys'.
    const fn types(self) -> [[u8; 4]; 2] {
        let hash = self.hash as u32;
        [
            (5 + 5 * hash + self.tree.height as u32).to_be_bytes(),
            (1 + 4 * hash + self.tree.width as u32).to_be_bytes(),
        ]
    }

    fn from_types(types: [[u8; 4]; 2]) -> Option<Self> {
        const HEIGHTS: [Height; 5] = [
            Height::H5,
            Height::H10,
            Height::H15,
            Height::H20,
            Height::H25,
        ];
        const WIDTHS: [Width; 4] = [Width::W1, Width::W2, Width::W4, Width::W8];
        let [tree, one_time] = types.map(|number| u32::from_be_bytes(number) as usize);
        let tree = tree.checked_sub(5)?;
        let shape = Self {
            hash: *HashFunction::ALL.get(tree / 5)?,
            tree: Tree {
                height: HEIGHTS[tree % 5],
                width: WIDTHS[one_time.checked_sub(1)? % 4],
            },
        };
        // The one-time keys use the hash function of the tree.
        (shape.types() == types).then_some(shape)
    }

    const fn height(self) -> usize {
        5 + 5 * self.tree.height as usize
    }

    const fn leaves(self) -> u32 {
        1 << self.height()
    }

    const fn width(self) -> usize {
        1 << self.tree.width as usize
    }

    /// The number of steps in a chain, which is also the highest digit.
    const fn steps(self) -> u8 {
        u8::MAX >> (8 - self.width())
    }

    /// How many digits a hash has, and how many the checksum over them.
    const fn digits(self) -> [usize; 2] {
        let digits = 8 * self.hash.bytes() / self.width();
        let bits = (digits * self.steps() as usize).ilog2() as usize + 1;
        [digits, bits.div_ceil(self.width())]
    }

    /// Each digit has a chain.
    const fn chains(self) -> usize {
        let [hash, checksum] = self.digits();
        hash + checksum
    }

    const fn key_bytes(self) -> usize {
        4 + 4 + size_of::<Id>() + self.hash.bytes()
    }

    const fn signature_bytes(self) -> usize {
        4 + 4 + (1 + self.chains() + self.height()) * self.hash.bytes() + 4
    }

    /// How many steps a signature of `hash` takes in each chain. The last chains sign a checksum,
    /// which falls when another digit rises. Anyone can take further steps and nobody a step back,
    /// so no digit of a signature can change.
    fn split(self, hash: &Value) -> Vec<u8> {
        let (width, steps) = (self.width(), self.steps());
        let split = |bytes: &[u8], digits: &mut Vec<u8>| {
            for byte in bytes {
                digits.extend((0..8 / width).rev().map(|at| byte >> (at * width) & steps));
            }
        };
        let mut digits = Vec::with_capacity(self.chains() + 16);
        split(&hash[..self.hash.bytes()], &mut digits);
        let checksum: u16 = digits.iter().map(|digit| u16::from(steps - digit)).sum();
        // The checksum's digits come first in its two bytes.
        let unused = 16 - self.digits()[1] * width;
        split(&(checksum << unused).to_be_bytes(), &mut digits);
        digits.truncate(self.chains());
        digits
    }

    /// Take a hash or the end of a chain.
    fn take(self, input: &mut &[u8]) -> Option<Value> {
        let mut value = Value::default();
        let bytes = self.hash.bytes();
        value[..bytes].copy_from_slice(input.split_off(..bytes)?);
        Some(value)
    }
}

/// The public key of one tree.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TreeKey {
    shape: Shape,
    id: Id,
    root: Value,
}

impl TreeKey {
    fn read(input: &mut &[u8]) -> Option<Self> {
        let shape = Shape::from_types([take(input)?, take(input)?])?;
        Some(Self {
            shape,
            id: take(input)?,
            root: shape.take(input)?,
        })
    }

    fn write(&self, output: &mut Vec<u8>) {
        output.extend(self.shape.types().as_flattened());
        output.extend(self.id);
        output.extend(&self.root[..self.shape.hash.bytes()]);
    }

    /// `None` unless `signature` is one of `message` under this key alone.
    fn authenticates(&self, message: &[u8], mut signature: &[u8]) -> Option<()> {
        let shape = self.shape;
        let [tree_type, one_time_type] = shape.types();
        let leaf = u32::from_be_bytes(take(&mut signature)?);
        if leaf >= shape.leaves() || take(&mut signature)? != one_time_type {
            return None;
        }
        let one_time = OneTimeKey {
            hash: shape.hash,
            id: &self.id,
            leaf,
        };
        let randomizer = shape.take(&mut signature)?;
        let mut ends = Vec::with_capacity(shape.chains() * shape.hash.bytes());
        for (chain, digit) in (0..).zip(shape.split(&one_time.message(&randomizer, message))) {
            let mut value = shape.take(&mut signature)?;
            one_time.walk(chain, digit..shape.steps(), &mut value);
            ends.extend(&value[..shape.hash.bytes()]);
        }
        if take(&mut signature)? != tree_type {
            return None;
        }
        let mut node = shape.leaves() + leaf;
        let mut hash = one_time.node(node, &ends);
        while node > 1 {
            let sibling = shape.take(&mut signature)?;
            let children = if node.is_multiple_of(2) {
                [&hash, &sibling]
            } else {
                [&sibling, &hash]
            };
            node /= 2;
            hash = shape.hash.parent(&self.id, node, children);
        }
        (hash == self.root && signature.is_empty()).then_some(())
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*taken)
}
