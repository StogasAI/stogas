//! The private key, which counts its signatures.

use alloc::{vec, vec::Vec};
use core::iter;

use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

use crate::{
    HashFunction, MAX_TREES, Shape, Tree, TreeKey, VerifyingKey,
    hash::{Id, OneTimeKey, Value},
};

/// The random bytes that a key starts from.
pub const SECRET_BYTES: usize = 32;
/// The number that a leaf's randomizer has in place of a chain's, as in SP 800-208.
const RANDOMIZER: u16 = 0xfffd;
/// The step before a chain's first, which makes its start from the tree's seed.
const START: u8 = 0xff;

/// A private key, which counts its signatures.
///
/// It exists only in this process and cannot be saved, exported or copied, so it signs nothing
/// twice with one of its one-time keys. A fork copies it all the same, and so does a virtual
/// machine that is restored from a snapshot of its memory. Generate a new key there.
pub struct SigningKey {
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    /// From the top.
    levels: Vec<Level>,
}

/// One level of the key, which signs with one tree after another.
struct Level {
    tree: PrivateTree,
    /// Gets a leaf with each signature of `tree`, so it is complete once that one is used up, and
    /// no signature waits for a whole tree. The top tree has none, and the key ends with it.
    next: Option<PrivateTree>,
    /// The signature of the tree above over this tree's key, and that key.
    certificate: Vec<u8>,
}

impl SigningKey {
    /// Make a key with these trees, from the top. `random` has to fill its buffer with uniform
    /// secret bytes that never make another key.
    ///
    /// This makes the first tree of each level whole. The README says how long that takes. The
    /// feature `std` spreads the work over all processors.
    ///
    /// # Errors
    /// Returns the error of `random`.
    pub fn generate<E, const TREES: usize>(
        hash: HashFunction,
        trees: [Tree; TREES],
        random: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        const {
            assert!(
                0 < TREES && TREES <= MAX_TREES,
                "a key has one to eight trees"
            );
        }
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        random(secret.as_mut_slice())?;
        let mut levels: Vec<Level> = Vec::with_capacity(TREES);
        for (level, tree) in (0..).zip(trees) {
            let shape = Shape { hash, tree };
            let tree = PrivateTree::new(&secret, shape, level, 0).complete();
            let certificate = levels
                .last_mut()
                .map_or_else(Vec::new, |above| above.certify(&tree));
            levels.push(Level {
                tree,
                next: (level > 0).then(|| PrivateTree::new(&secret, shape, level, 1)),
                certificate,
            });
        }
        Ok(Self { secret, levels })
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            trees: self.trees(),
            top: self.levels[0].tree.key(),
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "A key has at most eight trees."
    )]
    const fn trees(&self) -> u32 {
        self.levels.len() as u32
    }

    /// Sign a message, or return `None` once the key has made all of its signatures.
    #[must_use]
    pub fn sign(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        let lowest = self.levels.len() - 1;
        self.renew(lowest)?;
        let mut signature = (self.trees() - 1).to_be_bytes().to_vec();
        for level in &self.levels {
            signature.extend(&level.certificate);
        }
        self.levels[lowest].sign(message, &mut signature);
        Some(signature)
    }

    /// Put the next tree in the place of one that is used up.
    fn renew(&mut self, level: usize) -> Option<()> {
        let tree = &self.levels[level].tree;
        if tree.used < tree.shape.leaves() {
            return Some(());
        }
        // The key ends as well before a number could repeat, which takes 2^32 trees of one level.
        let after = tree.number.checked_add(2)?;
        self.levels[level].next.as_ref()?;
        self.renew(level - 1)?;
        let used = &self.levels[level].tree;
        let new = PrivateTree::new(&self.secret, used.shape, used.level, after);
        let tree = self.levels[level].next.replace(new)?;
        self.levels[level].certificate = self.levels[level - 1].certify(&tree);
        self.levels[level].tree = tree;
        Some(())
    }
}

impl Level {
    fn sign(&mut self, message: &[u8], signature: &mut Vec<u8>) {
        self.tree.sign(message, signature);
        if let Some(next) = &mut self.next {
            next.grow();
        }
    }

    fn certify(&mut self, below: &PrivateTree) -> Vec<u8> {
        let mut key = Vec::new();
        below.key().write(&mut key);
        let mut certificate = Vec::new();
        self.sign(&key, &mut certificate);
        certificate.extend(key);
        certificate
    }
}

/// One tree with its secrets. It can sign once it has all of its leaves.
struct PrivateTree {
    shape: Shape,
    /// Its place in the key: the level from the top, and the number of trees before it there.
    level: u8,
    number: u32,
    id: Id,
    seed: Zeroizing<Value>,
    /// The root is at 1, the children of `n` at `2n` and `2n + 1`, and the leaves last.
    nodes: Vec<Value>,
    grown: u32,
    used: u32,
}

impl PrivateTree {
    /// The tree at this place of the key. Its parameters and place give it its secrets, so neither two
    /// trees nor two keys of other parameters made from one secret share any.
    fn new(secret: &[u8; SECRET_BYTES], shape: Shape, level: u8, number: u32) -> Self {
        let secrets = Zeroizing::new(<[u8; 64]>::from(
            Sha512::new()
                .chain_update(b"stogas.lms-tree.v1\0")
                .chain_update(secret)
                .chain_update(shape.types().as_flattened())
                .chain_update([level])
                .chain_update(number.to_be_bytes())
                .finalize(),
        ));
        let (seed, id) = secrets.split_at(size_of::<Value>());
        let mut tree = Self {
            shape,
            level,
            number,
            id: Id::default(),
            seed: Zeroizing::default(),
            nodes: vec![Value::default(); 2 << shape.height()],
            grown: 0,
            used: 0,
        };
        let bytes = shape.hash.bytes();
        tree.seed[..bytes].copy_from_slice(&seed[..bytes]);
        tree.id.copy_from_slice(&id[..size_of::<Id>()]);
        tree
    }

    fn key(&self) -> TreeKey {
        TreeKey {
            shape: self.shape,
            id: self.id,
            root: self.nodes[1],
        }
    }

    const fn one_time_key(&self, leaf: u32) -> OneTimeKey<'_> {
        OneTimeKey {
            hash: self.shape.hash,
            id: &self.id,
            leaf,
        }
    }

    fn leaf(&self, leaf: u32) -> Value {
        let (shape, one_time) = (self.shape, self.one_time_key(leaf));
        let mut ends = Vec::with_capacity(shape.chains() * shape.hash.bytes());
        for chain in (0..).take(shape.chains()) {
            let steps = iter::once(START).chain(0..shape.steps());
            ends.extend(&self.walk(&one_time, chain, steps)[..shape.hash.bytes()]);
        }
        one_time.node(shape.leaves() + leaf, &ends)
    }

    fn join_children(&mut self, node: u32) {
        let left = 2 * node as usize;
        let children = [&self.nodes[left], &self.nodes[left + 1]];
        self.nodes[node as usize] = self.shape.hash.parent(&self.id, node, children);
    }

    /// Add the next leaf, and each node above it that now has both children.
    fn grow(&mut self) {
        let mut node = self.shape.leaves() + self.grown;
        self.nodes[node as usize] = self.leaf(self.grown);
        while node > 1 && !node.is_multiple_of(2) {
            node /= 2;
            self.join_children(node);
        }
        self.grown += 1;
    }

    /// The tree with all of its leaves at once.
    fn complete(mut self) -> Self {
        let leaves = self.shape.leaves();
        let mut nodes = core::mem::take(&mut self.nodes);
        in_shares(&mut nodes[leaves as usize..], |first, share| {
            for (leaf, node) in (first..).zip(share) {
                *node = self.leaf(leaf);
            }
        });
        self.nodes = nodes;
        for node in (1..leaves).rev() {
            self.join_children(node);
        }
        self.grown = leaves;
        self
    }

    /// Sign with the next leaf, which has to exist.
    fn sign(&mut self, message: &[u8], signature: &mut Vec<u8>) {
        let leaf = self.used;
        // Counted before anything is made with it, so no failure can leave the leaf for another
        // message.
        self.used += 1;
        let (shape, one_time) = (self.shape, self.one_time_key(leaf));
        let bytes = shape.hash.bytes();
        let [tree_type, one_time_type] = shape.types();
        let randomizer = self.walk(&one_time, RANDOMIZER, iter::once(START));
        signature.reserve(shape.signature_bytes());
        signature.extend(leaf.to_be_bytes());
        signature.extend(one_time_type);
        signature.extend(&randomizer[..bytes]);
        for (chain, digit) in (0..).zip(shape.split(&one_time.message(&randomizer, message))) {
            let steps = iter::once(START).chain(0..digit);
            signature.extend(&self.walk(&one_time, chain, steps)[..bytes]);
        }
        signature.extend(tree_type);
        let mut node = shape.leaves() + leaf;
        while node > 1 {
            signature.extend(&self.nodes[node as usize ^ 1][..bytes]);
            node /= 2;
        }
    }

    /// The value that a chain reaches from the tree's seed.
    fn walk(&self, key: &OneTimeKey<'_>, chain: u16, steps: impl Iterator<Item = u8>) -> Value {
        let mut value = *self.seed;
        key.walk(chain, steps, &mut value);
        value
    }
}

/// Let `work` fill every share of the values, each of which starts at the number it gets. Each
/// processor takes a share, or one takes all where the platform has no threads.
#[cfg(feature = "std")]
fn in_shares(values: &mut [Value], work: impl Fn(u32, &mut [Value]) + Sync) {
    use std::thread;

    let threads = thread::available_parallelism().map_or(1, usize::from);
    let share = values.len().div_ceil(threads);
    let mut shares = (0..).step_by(share).zip(values.chunks_mut(share));
    let own = shares.next();
    let work = &work;
    thread::scope(|scope| {
        for (first, share) in shares {
            scope.spawn(move || work(first, share));
        }
        if let Some((first, share)) = own {
            work(first, share);
        }
    });
}

#[cfg(not(feature = "std"))]
fn in_shares(values: &mut [Value], work: impl Fn(u32, &mut [Value])) {
    work(0, values);
}

#[cfg(all(test, feature = "shake"))]
mod tests;
