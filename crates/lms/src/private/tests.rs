use super::*;
use crate::{Height, Width, signature_bytes, take};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    string::String,
};

const HEIGHTS: [Height; 5] = [
    Height::H5,
    Height::H10,
    Height::H15,
    Height::H20,
    Height::H25,
];
const WIDTHS: [Width; 4] = [Width::W1, Width::W2, Width::W4, Width::W8];
/// The smallest tree, for tests that use whole keys up.
const SMALL: Tree = Tree {
    height: Height::H5,
    width: Width::W4,
};

fn key<const TREES: usize>(hash: HashFunction, trees: [Tree; TREES], secret: u8) -> SigningKey {
    let fill = |bytes: &mut [u8]| {
        bytes.fill(secret);
        Ok::<_, Infallible>(())
    };
    let Ok(key) = SigningKey::generate(hash, trees, fill);
    key
}

#[derive(Deserialize)]
struct Vectors {
    keys: Vec<Key>,
    cases: Vec<Case>,
}
/// A key of one tree with its secrets.
#[derive(Deserialize)]
struct Key {
    public_key: String,
    #[serde(flatten)]
    secrets: Secrets,
}
#[derive(Deserialize)]
struct Case {
    source: String,
    public_key: String,
    message: String,
    signatures: Vec<String>,
    #[serde(default)]
    secrets: Vec<Secrets>,
}
#[derive(Deserialize)]
struct Secrets {
    id: String,
    seed: String,
}

fn bytes(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

impl Secrets {
    /// The tree that these secrets make, which has to have this public key.
    fn tree(&self, expected: &TreeKey) -> PrivateTree {
        let mut tree = PrivateTree::new(&[0; SECRET_BYTES], expected.shape, 0, 0);
        let seed = bytes(&self.seed);
        assert_eq!(seed.len(), expected.shape.hash.bytes());
        tree.seed[..seed.len()].copy_from_slice(&seed);
        tree.id = bytes(&self.id).try_into().unwrap();
        let tree = tree.complete();
        assert_eq!(tree.key(), *expected);
        tree
    }
}

/// Where another implementation publishes the secrets of a tree, its key and its signatures come out
/// the same here.
#[test]
fn keys_and_signatures_are_those_of_other_implementations() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../../tests/fixtures/lms.json")).unwrap();
    for key in &vectors.keys {
        let public = VerifyingKey::from_bytes(&bytes(&key.public_key)).unwrap();
        key.secrets.tree(&public.top);
    }
    let mut signed = BTreeMap::<_, u32>::new();
    for case in vectors.cases.iter().filter(|case| !case.secrets.is_empty()) {
        let public = VerifyingKey::from_bytes(&bytes(&case.public_key)).unwrap();
        let mut trees = BTreeMap::new();
        for signature in &case.signatures {
            let signature = bytes(signature);
            let uses = uses(&public, &bytes(&case.message), &signature);
            for (secrets, one) in case.secrets.iter().zip(uses) {
                let tree = trees
                    .entry(one.key.id)
                    .or_insert_with(|| secrets.tree(&one.key));
                tree.used = one.leaf;
                let mut own = Vec::new();
                tree.sign(&one.message, &mut own);
                assert!(own == one.signature, "{}", case.source);
                *signed.entry(&case.source[..5]).or_default() += 1;
            }
        }
    }
    assert_eq!(
        signed,
        BTreeMap::from([("Botan", 3), ("Cisco", 16), ("RFC 8", 2), ("RFC 9", 4)])
    );
}

/// A tree's part in a signature of the whole key.
struct Use {
    key: TreeKey,
    leaf: u32,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn uses(public: &VerifyingKey, message: &[u8], mut signature: &[u8]) -> Vec<Use> {
    let trees = u32::from_be_bytes(take(&mut signature).unwrap());
    let mut key = public.top.clone();
    let mut uses = Vec::new();
    for _ in 0..trees {
        let part = signature.split_off(..key.shape.signature_bytes()).unwrap();
        let below = signature.split_off(..key.shape.key_bytes()).unwrap();
        let next = TreeKey::read(&mut &*below).unwrap();
        uses.push(Use::new(key, below, part));
        key = next;
    }
    uses.push(Use::new(key, message, signature));
    uses
}

impl Use {
    fn new(key: TreeKey, message: &[u8], signature: &[u8]) -> Self {
        Self {
            key,
            leaf: u32::from_be_bytes(signature[..4].try_into().unwrap()),
            message: message.to_vec(),
            signature: signature.to_vec(),
        }
    }
}

/// Signs until the key ends or `limit` is reached, and checks that no one-time key signs two
/// different messages.
fn use_up<const TREES: usize>(trees: [Tree; TREES], limit: u32) -> (SigningKey, u32) {
    let mut key = key(HashFunction::Sha256, trees, 3);
    let public = key.verifying_key();
    let mut seen = BTreeMap::new();
    let mut signed = 0;
    while signed < limit {
        let message = signed.to_be_bytes();
        let Some(signature) = key.sign(&message) else {
            break;
        };
        public.verify(&message, &signature).unwrap();
        for one in uses(&public, &message, &signature) {
            let first = seen
                .entry((one.key.id, one.leaf))
                .or_insert_with(|| one.message.clone());
            assert_eq!(*first, one.message);
        }
        signed += 1;
    }
    (key, signed)
}

#[test]
fn a_key_uses_every_leaf_once_and_then_ends() {
    let (mut one, signed) = use_up([SMALL], u32::MAX);
    assert_eq!(signed, 32);
    let (mut two, signed) = use_up([SMALL; 2], u32::MAX);
    assert_eq!(signed, 32 * 32);
    for _ in 0..3 {
        assert_eq!(one.sign(b"one more"), None);
        assert_eq!(two.sign(b"one more"), None);
    }
    // The middle tree's last leaf certifies a tree, and the next one's first the tree after it.
    let (key, signed) = use_up([SMALL; 3], 2 * 32 * 32 + 1);
    assert_eq!(signed, 2 * 32 * 32 + 1);
    let numbers: Vec<_> = key.levels.iter().map(|level| level.tree.number).collect();
    assert_eq!(numbers, [0, 2, 64]);
}

/// A tree's number gives it its secrets, so a key ends instead of using one again.
#[test]
fn a_key_ends_before_a_number_of_a_tree_repeats() {
    let mut key = key(HashFunction::Sha256, [SMALL; 2], 3);
    let lower = &mut key.levels[1].tree;
    (lower.number, lower.used) = (u32::MAX - 1, 32);
    assert_eq!(key.sign(b"message"), None);
    assert_eq!(key.sign(b"message"), None);
}

#[test]
fn no_two_trees_share_a_secret() {
    let mut seen = BTreeSet::new();
    let mut count = 0;
    for &hash in HashFunction::ALL {
        for (height, width) in [Height::H5, Height::H10]
            .into_iter()
            .flat_map(|height| WIDTHS.map(|width| (height, width)))
        {
            let shape = Shape {
                hash,
                tree: Tree { height, width },
            };
            for secret in [[1; SECRET_BYTES], [2; SECRET_BYTES]] {
                for level in 0..3 {
                    for number in [0, 1, 255, 256, u32::MAX] {
                        let tree = PrivateTree::new(&secret, shape, level, number);
                        seen.insert(tree.id.to_vec());
                        seen.insert(tree.seed[..hash.bytes()].to_vec());
                        count += 2;
                    }
                }
            }
        }
    }
    assert_eq!(seen.len(), count);
}

/// Someone who holds a signature can take further steps in its chains, which has to break the
/// checksum.
#[test]
fn a_signature_of_a_higher_hash_cannot_be_derived() {
    for &hash in HashFunction::ALL {
        for width in WIDTHS {
            let shape = Shape {
                hash,
                tree: Tree {
                    height: Height::H5,
                    width,
                },
            };
            for fill in [0, 0x12, 0xff] {
                let mut value = Value::default();
                value[..hash.bytes()].fill(fill);
                let digits = shape.split(&value);
                assert_eq!(digits.len(), shape.chains());
                assert!(digits.iter().all(|digit| *digit <= shape.steps()));
                for byte in 0..hash.bytes() {
                    let mut other = value;
                    other[byte] ^= 1;
                    let moved = shape.split(&other);
                    let lower = |a: &[u8], b: &[u8]| a.iter().zip(b).any(|(a, b)| a < b);
                    assert!(lower(&digits, &moved) && lower(&moved, &digits));
                }
            }
        }
    }
}

/// The numbers and sizes that RFC 8554 and RFC 9858 list.
#[test]
fn parameters_are_the_registered_ones() {
    // For each width: the chains, and the signature of a one-time key.
    let long = [(265, 8516), (133, 4292), (67, 2180), (34, 1124)];
    let short = [(200, 4828), (101, 2452), (51, 1252), (26, 652)];
    let mut numbers = [BTreeSet::new(), BTreeSet::new()];
    for (&hash, sizes) in HashFunction::ALL.iter().zip([long, short, long, short]) {
        for (width, (chains, one_time)) in WIDTHS.into_iter().zip(sizes) {
            for (height, levels) in HEIGHTS.into_iter().zip([5, 10, 15, 20, 25]) {
                let tree = Tree { height, width };
                let shape = Shape { hash, tree };
                assert_eq!((shape.chains(), shape.height()), (chains, levels));
                assert_eq!(shape.leaves(), 1 << levels);
                let bytes = 4 + one_time + 4 + levels * hash.bytes();
                assert_eq!(shape.signature_bytes(), bytes);
                assert_eq!(signature_bytes(hash, &[tree]), 4 + bytes);
                assert_eq!(Shape::from_types(shape.types()), Some(shape));
                for (numbers, number) in numbers.iter_mut().zip(shape.types()) {
                    numbers.insert(u32::from_be_bytes(number));
                }
            }
        }
    }
    let known = u32::try_from(HashFunction::ALL.len()).unwrap();
    let [trees, one_time] = numbers.map(Vec::from_iter);
    assert_eq!(trees, Vec::from_iter(5..5 + 5 * known));
    assert_eq!(one_time, Vec::from_iter(1..=4 * known));
    // Every other number, and every pair of two hash functions.
    for tree in (0..40).chain([0x0100_0005, u32::MAX]) {
        for one_time in (0..40).chain([0x0100_0001, u32::MAX]) {
            let known = (5..5 + 5 * known).contains(&tree)
                && (1..=4 * known).contains(&one_time)
                && (tree - 5) / 5 == (one_time - 1) / 4;
            let types = [tree, one_time].map(u32::to_be_bytes);
            assert_eq!(Shape::from_types(types).is_some(), known);
        }
    }
}
