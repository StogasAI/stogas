//! The keys of one turn's requests, or of its replies, as the leaves of a binary tree.
//!
//! A node derives its two children, and nothing derives a node from its children or its sibling.
//! Whoever uses a leaf therefore erases the nodes above it and keeps the others beside the path:
//! they give every other leaf, and never this one again. It is the construction of Goldreich,
//! Goldwasser and Micali, used as a puncturable pseudorandom function.

use super::{HeapSecret, KeyExchange, Secret, expand, heap_secret};
use std::collections::BTreeMap;

/// The height bounds how often one header key encrypts, which enters the tested GCM usage bound,
/// and the requests that can wait for the first reply of their turn.
const HEIGHT: u8 = 20;
pub const TURN_REQUESTS: u64 = 1 << HEIGHT;

/// The secret of a leaf is the key of one message.
#[derive(Clone)]
pub struct Node {
    secret: HeapSecret,
    height: u8,
}

impl Node {
    pub fn root(secret: &Secret) -> Self {
        Self {
            secret: heap_secret(secret.as_ref()),
            height: HEIGHT,
        }
    }

    /// How many leaves the node has.
    pub const fn leaves(&self) -> u64 {
        1 << self.height
    }

    /// The two halves of a node above the leaves.
    fn halves(&self, exchange: KeyExchange) -> [Self; 2] {
        let children = expand::<64>(exchange, None, self.secret.as_slice(), b":Tree");
        [&children[..32], &children[32..]].map(|secret| Self {
            secret: heap_secret(secret),
            height: self.height - 1,
        })
    }

    /// The key at an offset, and the nodes that give every other one, each with its offset.
    pub fn find(&self, exchange: KeyExchange, offset: u64) -> (HeapSecret, Vec<(u64, Self)>) {
        debug_assert!(offset < self.leaves());
        let mut others = Vec::with_capacity(self.height.into());
        let mut node = self.clone();
        let mut start = 0;
        while node.height > 0 {
            let [left, right] = node.halves(exchange);
            let middle = start + left.leaves();
            if offset < middle {
                others.push((middle, right));
                node = left;
            } else {
                others.push((start, left));
                node = right;
                start = middle;
            }
        }
        (node.secret, others)
    }
}

/// The unused keys of a turn, by the first place of each node.
pub struct Leaves(BTreeMap<u64, Node>);

impl Leaves {
    pub fn new(secret: &Secret) -> Self {
        Self(BTreeMap::from([(0, Node::root(secret))]))
    }

    /// The key at a place, which this uses up.
    pub fn take(&mut self, exchange: KeyExchange, place: u64) -> Option<HeapSecret> {
        let (&start, node) = self.0.range(..=place).next_back()?;
        if place - start >= node.leaves() {
            return None;
        }
        let (key, others) = node.find(exchange, place - start);
        self.0.remove(&start);
        self.0.extend(
            others
                .into_iter()
                .map(|(offset, node)| (start + offset, node)),
        );
        Some(key)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::secret, *};
    use std::collections::BTreeSet;

    const EXCHANGE: KeyExchange = KeyExchange::MlKem1024;

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn every_place_has_its_own_key_whatever_was_used_before() {
        let root = secret(&[7; 32]);
        let mut leaves = Leaves::new(&root);
        let mut seen = BTreeSet::new();
        for place in 0..300 {
            let key = leaves.take(EXCHANGE, place).unwrap();
            let (found, others) = Node::root(&root).find(EXCHANGE, place);
            assert_eq!(key, found);
            assert_eq!(others.len(), usize::from(HEIGHT));
            assert!(seen.insert(**key));
            // In order, one node at each height stays at most.
            assert!(leaves.0.len() <= usize::from(HEIGHT));
        }
        // Another root gives other keys.
        let other = Node::root(&secret(&[8; 32])).find(EXCHANGE, 0).0;
        assert!(seen.insert(**other));
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn a_used_leaf_leaves_nodes_that_give_every_other_leaf_and_never_it() {
        let node = Node {
            secret: heap_secret(&[9; 32]),
            height: 5,
        };
        let all: Vec<_> = (0..32)
            .map(|offset| node.find(EXCHANGE, offset).0)
            .collect();
        // Use every leaf in an order that jumps around, and check what stays after each.
        let mut leaves = Leaves(BTreeMap::from([(0, node)]));
        let mut unused: Vec<u64> = (0..32).map(|step| step * 11 % 32).collect();
        while let Some(place) = unused.pop() {
            let key = leaves.take(EXCHANGE, place).unwrap();
            assert_eq!(key, all[usize::try_from(place).unwrap()]);
            assert!(leaves.take(EXCHANGE, place).is_none());
            let covered: Vec<u64> = leaves
                .0
                .iter()
                .flat_map(|(start, node)| *start..*start + node.leaves())
                .collect();
            let mut expected = unused.clone();
            expected.sort_unstable();
            assert_eq!(covered, expected);
        }
        assert!(leaves.0.is_empty());
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn a_turn_ends_after_its_last_leaf() {
        let mut leaves = Leaves::new(&secret(&[7; 32]));
        assert!(leaves.take(EXCHANGE, TURN_REQUESTS).is_none());
        assert!(leaves.take(EXCHANGE, TURN_REQUESTS - 1).is_some());
        assert!(leaves.take(EXCHANGE, TURN_REQUESTS).is_none());
    }
}
