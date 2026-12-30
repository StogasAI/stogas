use super::*;
use crate::signing::lms::{signature_bytes, verify, verify_trees};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Small trees with the fast one-time keys, for tests that use whole keys up.
const SMALL: Shape = Shape::new(5, 4);

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../../tests/fixtures/lms-rfc8554.json"
    ))
    .unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

/// The tree with these secrets, which a key would derive.
fn tree(shape: Shape, id: Id, seed: Hash) -> Tree {
    Tree {
        id,
        seed: Zeroizing::new(seed),
        ..Tree::new(&[0; SECRET_BYTES], shape, 0, 0)
    }
    .complete()
}

#[test]
fn the_vectors_of_the_standard_verify() {
    let vectors = vectors();
    let shapes = [[Shape::new(5, 8); 2], [Shape::new(10, 4), Shape::new(5, 8)]];
    for (case, shapes) in vectors["cases"].as_array().unwrap().iter().zip(shapes) {
        let [key, message, signature] =
            ["public_key", "message", "signature"].map(|field| bytes(&case[field]));
        assert_eq!(signature.len(), signature_bytes(&shapes));
        assert!(verify_trees(&shapes, &key, &message, &signature).is_some());
        assert!(accepted_elsewhere(&key, &message, &signature));
        assert!(verify_trees(&shapes, &key, &message[1..], &signature).is_none());
        for (shape, tree_key) in shapes
            .iter()
            .zip([&key[4..], signed_key(shapes, &signature)])
        {
            assert_eq!(tree_key[..8], shape.types().concat());
        }
    }
    let secrets = vectors["cases"][1]["trees"].as_array().unwrap();
    for (secrets, (shape, expected)) in secrets.iter().zip([
        (
            shapes[1][0],
            &bytes(&vectors["cases"][1]["public_key"])[4..],
        ),
        (
            shapes[1][1],
            signed_key(shapes[1], &bytes(&vectors["cases"][1]["signature"])),
        ),
    ]) {
        let [id, seed] = ["id", "seed"].map(|field| bytes(&secrets[field]));
        let tree = tree(shape, id.try_into().unwrap(), seed.try_into().unwrap());
        assert_eq!(tree.key(), expected);
    }
}

/// The key of the second tree in a signature of two.
fn signed_key(shapes: [Shape; 2], signature: &[u8]) -> &[u8] {
    &signature[4 + shapes[0].signature_bytes()..][..TREE_KEY_BYTES]
}

/// Another implementation, which reads any parameters of the standard.
fn accepted_elsewhere(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    hbs_lms::verify::<hbs_lms::Sha256_256>(message, signature, public).is_ok()
}

#[test]
fn a_key_signs_with_its_three_trees() {
    let mut key = SigningKey::new(&[7; SECRET_BYTES]);
    let public = key.public_key();
    assert_eq!(public, SigningKey::new(&[7; SECRET_BYTES]).public_key());
    assert_ne!(public, SigningKey::new(&[8; SECRET_BYTES]).public_key());
    let messages = [&b""[..], b"message", b"message", &[0xff; 1000]];
    let signatures = messages.map(|message| key.sign(message).unwrap());
    let lowest = SIGNATURE_BYTES - TREES[2].signature_bytes();
    for (index, (message, signature)) in (0..).zip(messages.iter().zip(&signatures)) {
        assert!(verify(&public, message, signature));
        assert!(!verify(&public, b"another message", signature));
        assert!(accepted_elsewhere(&public, message, &signature[..]));
        assert!(!accepted_elsewhere(
            &public,
            b"another message",
            &signature[..]
        ));
        // The upper trees sign the lower ones once, and each message takes a leaf of its own.
        assert_eq!(signature[..lowest], signatures[0][..lowest]);
        assert_eq!(leaf(&signature[lowest..]), index);
    }
}

fn leaf(signature: &[u8]) -> u32 {
    u32::from_be_bytes(signature[..4].try_into().unwrap())
}

/// The tree and the leaf of each one-time key that a signature uses, and what it signs.
fn uses(trees: &[Shape], public: &[u8], message: &[u8], signature: &[u8]) -> Vec<Use> {
    let mut rest = &signature[4..];
    let mut tree_key = &public[4..];
    let mut uses = Vec::new();
    for (tree, below) in trees.iter().zip((0..trees.len()).rev()) {
        let (part, after) = rest.split_at(tree.signature_bytes());
        let (signed, after) = if below > 0 {
            after.split_at(TREE_KEY_BYTES)
        } else {
            (message, after)
        };
        uses.push((tree_key.to_vec(), leaf(part), signed.to_vec()));
        (tree_key, rest) = (signed, after);
    }
    uses
}
type Use = (Vec<u8>, u32, Vec<u8>);

/// Signs until the key ends or `limit` is reached, and checks that no one-time key signs two
/// different messages.
fn use_up(trees: &[Shape], limit: u32) -> (SigningKey, u32) {
    let mut key = SigningKey::with_trees(trees, &[3; SECRET_BYTES]);
    let public = key.public_key();
    let mut public = public.to_vec();
    public[3] = u8::try_from(trees.len()).unwrap();
    let mut seen = BTreeMap::new();
    let mut signed = 0;
    while signed < limit {
        let message = signed.to_be_bytes();
        let Some(signature) = key.sign_bytes(&message) else {
            break;
        };
        verify_trees(trees, &public, &message, &signature).unwrap();
        assert!(!signed.is_multiple_of(101) || accepted_elsewhere(&public, &message, &signature));
        for (tree, leaf, what) in uses(trees, &public, &message, &signature) {
            assert_eq!(
                *seen.entry((tree, leaf)).or_insert_with(|| what.clone()),
                what
            );
        }
        signed += 1;
    }
    (key, signed)
}

#[test]
fn a_key_uses_every_leaf_once_and_then_ends() {
    for (trees, signatures) in [(&[SMALL][..], 32), (&[SMALL; 2], 32 * 32)] {
        let (mut key, signed) = use_up(trees, u32::MAX);
        assert_eq!(signed, signatures);
        for _ in 0..3 {
            assert!(key.sign_bytes(b"one more").is_none());
        }
    }
    // The middle tree's last leaf certifies a tree, and the next one's first the tree after it.
    let trees = [SMALL; 3];
    let (key, signed) = use_up(&trees, 2 * 32 * 32 + 1);
    assert_eq!(signed, 2 * 32 * 32 + 1);
    let numbers: Vec<_> = key.levels.iter().map(|level| level.tree.number).collect();
    assert_eq!(numbers, [0, 2, 64]);
}

#[test]
fn no_two_trees_of_a_key_share_a_secret() {
    let mut seen = BTreeSet::new();
    for secret in [[1; SECRET_BYTES], [2; SECRET_BYTES]] {
        for level in 0..3 {
            for number in [0, 1, 255, 256, u32::MAX] {
                let tree = Tree::new(&secret, SMALL, level, number);
                assert!(seen.insert(tree.id.to_vec()));
                assert!(seen.insert(tree.seed.to_vec()));
            }
        }
    }
}

#[test]
fn every_byte_counts() {
    let trees = [SMALL, SMALL];
    let mut key = SigningKey::with_trees(&trees, &[5; SECRET_BYTES]);
    let mut public = key.public_key().to_vec();
    public[3] = 2;
    let signature = key.sign_bytes(b"message").unwrap();
    let accepts = |public: &[u8], message: &[u8], signature: &[u8]| {
        verify_trees(&trees, public, message, signature).is_some()
    };
    assert!(accepts(&public, b"message", &signature));
    for (offset, bit) in (0..signature.len()).zip((0..8).cycle()) {
        let mut changed = signature.clone();
        changed[offset] ^= 1 << bit;
        assert!(
            !accepts(&public, b"message", &changed),
            "signature byte {offset}"
        );
    }
    for offset in 0..public.len() {
        let mut changed = public.clone();
        changed[offset] ^= 0x80;
        assert!(
            !accepts(&changed, b"message", &signature),
            "key byte {offset}"
        );
    }
    for length in [0, 3, 4, 7, 8, 100, signature.len() - 1] {
        assert!(!accepts(&public, b"message", &signature[..length]));
    }
    assert!(!accepts(
        &public,
        b"message",
        &[&signature[..], &[0]].concat()
    ));
    assert!(!accepts(
        &public[..public.len() - 1],
        b"message",
        &signature
    ));
    assert!(!accepts(
        &[&public[..], &[0]].concat(),
        b"message",
        &signature
    ));
    // The key of the lower tree on its own is no key of the whole.
    let lower = [&[0, 0, 0, 2], signed_key(trees, &signature)].concat();
    assert!(!accepts(&lower, b"message", &signature));
}

/// Someone who holds a signature can take further steps in its chains, which has to break the
/// checksum.
#[test]
fn a_signature_of_a_higher_digest_cannot_be_derived() {
    for shape in [SMALL, Shape::new(5, 8)] {
        let steps = shape.steps();
        for hash in [[0; HASH_BYTES], [0x12; HASH_BYTES], [0xff; HASH_BYTES]] {
            let digits = shape.digits(&hash);
            assert_eq!(digits.len(), shape.chains());
            assert!(digits.iter().all(|digit| *digit <= steps));
            for byte in 0..HASH_BYTES {
                let mut other = hash;
                other[byte] ^= 1;
                let moved = shape.digits(&other);
                let lower = |a: &[u8], b: &[u8]| a.iter().zip(b).any(|(a, b)| a < b);
                assert!(lower(&digits, &moved) && lower(&moved, &digits));
            }
        }
    }
}

#[test]
fn the_registered_types_are_those_of_the_standard() {
    let types = |height, width| Shape::new(height, width).types().map(u32::from_be_bytes);
    assert_eq!(types(5, 4), [5, 3]);
    assert_eq!(types(10, 8), [6, 4]);
    assert_eq!(types(15, 4), [7, 3]);
    assert_eq!(SIGNATURE_BYTES, 5688);
    assert_eq!(PUBLIC_KEY_BYTES, 60);
    assert_eq!(TREES.iter().map(|tree| tree.height).sum::<u8>(), 35);
}
