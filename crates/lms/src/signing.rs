//! The private key, which counts its signatures.

extern crate std;

use alloc::{boxed::Box, vec, vec::Vec};
use core::iter;
use sha2::{Digest as _, Sha512};
use std::thread;
use zeroize::Zeroizing;

use crate::{
    HASH_BYTES, Hash, ID_BYTES, Id, ONE_TIME_KEY, OneTimeKey, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
    Shape, TREE_COUNT, TREE_KEY_BYTES, TREES, leaf_node, parent_node,
};

/// The random bytes that a key starts from.
pub const SECRET_BYTES: usize = 32;
/// The number that a leaf's randomizer has in place of a chain's, as in SP 800-208.
const RANDOMIZER: u16 = 0xfffd;
/// The step before a chain's first, which makes its start from the tree's seed.
const START: u8 = 0xff;

/// A private key that counts its signatures.
pub struct SigningKey {
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    /// From the top.
    levels: Vec<Level>,
}

struct Level {
    tree: Tree,
    /// Gets a leaf with each signature of `tree`, so it is complete once that one is used up, and
    /// no signature waits for a whole tree. The top tree has none, and the key ends with it.
    next: Option<Tree>,
    /// The signature of the tree above over this tree's key, and that key.
    certificate: Vec<u8>,
}

impl SigningKey {
    /// Make a key from fresh random bytes, which must never make another one. This keeps all
    /// processors busy, for two to three seconds of one. The caller erases its copy of the bytes.
    #[must_use]
    pub fn new(secret: &[u8; SECRET_BYTES]) -> Self {
        Self::with_trees(&TREES, secret)
    }

    fn with_trees(trees: &[Shape], secret: &[u8; SECRET_BYTES]) -> Self {
        let mut levels: Vec<Level> = Vec::with_capacity(trees.len());
        for (level, &shape) in (0..).zip(trees) {
            let tree = Tree::new(secret, shape, level, 0).complete();
            let certificate = levels
                .last_mut()
                .map_or_else(Vec::new, |above| above.certify(&tree));
            levels.push(Level {
                tree,
                next: (level > 0).then(|| Tree::new(secret, shape, level, 1)),
                certificate,
            });
        }
        Self {
            secret: Zeroizing::new(*secret),
            levels,
        }
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut key = [0; PUBLIC_KEY_BYTES];
        key[3] = TREE_COUNT;
        key[4..].copy_from_slice(&self.levels[0].tree.key());
        key
    }

    /// Sign a message, or return `None` once the key has made all of its signatures.
    pub fn sign(&mut self, message: &[u8]) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
        self.sign_bytes(message)?.into_boxed_slice().try_into().ok()
    }

    fn sign_bytes(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        let lowest = self.levels.len() - 1;
        self.renew(lowest)?;
        let mut signature = u32::try_from(lowest).ok()?.to_be_bytes().to_vec();
        for level in &self.levels {
            signature.extend(&level.certificate);
        }
        self.levels[lowest].sign(message, &mut signature);
        Some(signature)
    }

    /// Put the next tree in the place of one that is used up.
    fn renew(&mut self, level: usize) -> Option<()> {
        let current = &mut self.levels[level];
        if current.tree.used < current.tree.shape.leaves() {
            return Some(());
        }
        let tree = current.next.take()?;
        let next = Tree::new(&self.secret, tree.shape, tree.level, tree.number + 1);
        self.renew(level - 1)?;
        let certificate = self.levels[level - 1].certify(&tree);
        self.levels[level] = Level {
            tree,
            next: Some(next),
            certificate,
        };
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

    fn certify(&mut self, below: &Tree) -> Vec<u8> {
        let key = below.key();
        let mut certificate = Vec::new();
        self.sign(&key, &mut certificate);
        certificate.extend(key);
        certificate
    }
}

/// One tree. It can sign once it has all of its leaves.
struct Tree {
    shape: Shape,
    /// Its place in the key: the level from the top, and the number of trees before it there.
    level: u8,
    number: u32,
    id: Id,
    seed: Zeroizing<Hash>,
    /// The root is at 1, the children of `n` at `2n` and `2n + 1`, and the leaves last.
    nodes: Vec<Hash>,
    grown: u32,
    used: u32,
}

impl Tree {
    /// The tree at this place of the key. Its place alone gives it its secrets, so none repeats.
    fn new(secret: &[u8; SECRET_BYTES], shape: Shape, level: u8, number: u32) -> Self {
        let secrets = Zeroizing::new(<[u8; 64]>::from(
            Sha512::new()
                .chain_update(b"stogas.lms-tree.v1\0")
                .chain_update(secret)
                .chain_update([level])
                .chain_update(number.to_be_bytes())
                .finalize(),
        ));
        let mut seed = Zeroizing::new([0; HASH_BYTES]);
        seed.copy_from_slice(&secrets[..HASH_BYTES]);
        let mut id = [0; ID_BYTES];
        id.copy_from_slice(&secrets[HASH_BYTES..][..ID_BYTES]);
        Self {
            shape,
            level,
            number,
            id,
            seed,
            nodes: vec![[0; HASH_BYTES]; 2 << shape.height],
            grown: 0,
            used: 0,
        }
    }

    fn key(&self) -> [u8; TREE_KEY_BYTES] {
        let mut key = [0; TREE_KEY_BYTES];
        let [tree_type, key_type] = self.shape.types();
        key[..4].copy_from_slice(&tree_type);
        key[4..8].copy_from_slice(&key_type);
        key[8..24].copy_from_slice(&self.id);
        key[24..].copy_from_slice(&self.nodes[1]);
        key
    }

    fn leaf(&self, leaf: u32) -> Hash {
        let one_time = OneTimeKey { id: &self.id, leaf };
        let mut ends = one_time.hash(ONE_TIME_KEY);
        for chain in (0..).take(self.shape.chains()) {
            let steps = iter::once(START).chain(0..self.shape.steps());
            ends.update(self.walk(&one_time, chain, steps));
        }
        leaf_node(&self.id, self.shape.leaves() + leaf, ends)
    }

    fn join_children(&mut self, node: u32) {
        let left = 2 * node as usize;
        let children = [&self.nodes[left], &self.nodes[left + 1]];
        self.nodes[node as usize] = parent_node(&self.id, node, children);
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
        let threads = thread::available_parallelism().map_or(1, usize::from);
        let share = (leaves as usize).div_ceil(threads);
        let mut hashes = vec![[0; HASH_BYTES]; leaves as usize];
        thread::scope(|scope| {
            for (first, hashes) in (0..leaves).step_by(share).zip(hashes.chunks_mut(share)) {
                let tree = &self;
                scope.spawn(move || {
                    for (leaf, hash) in (first..).zip(hashes) {
                        *hash = tree.leaf(leaf);
                    }
                });
            }
        });
        self.nodes[leaves as usize..].copy_from_slice(&hashes);
        for node in (1..leaves).rev() {
            self.join_children(node);
        }
        self.grown = leaves;
        self
    }

    /// Sign with the next leaf, which has to exist.
    fn sign(&mut self, message: &[u8], signature: &mut Vec<u8>) {
        let one_time = OneTimeKey {
            id: &self.id,
            leaf: self.used,
        };
        // Counted before anything is made with it, so no failure can leave the leaf for another
        // message.
        self.used += 1;
        let [tree_type, key_type] = self.shape.types();
        let randomizer = self.walk(&one_time, RANDOMIZER, iter::once(START));
        let hash = one_time.message(&randomizer, message);
        signature.extend(one_time.leaf.to_be_bytes());
        signature.extend(key_type);
        signature.extend(randomizer);
        for (chain, digit) in (0..).zip(self.shape.digits(&hash)) {
            signature.extend(self.walk(&one_time, chain, iter::once(START).chain(0..digit)));
        }
        signature.extend(tree_type);
        let mut node = self.shape.leaves() + one_time.leaf;
        while node > 1 {
            signature.extend(self.nodes[node as usize ^ 1]);
            node /= 2;
        }
    }

    /// The value that a chain reaches from the tree's seed.
    fn walk(&self, one_time: &OneTimeKey<'_>, chain: u16, steps: impl Iterator<Item = u8>) -> Hash {
        let mut value = *self.seed;
        one_time.walk(chain, steps, &mut value);
        value
    }
}

#[cfg(test)]
mod tests;
