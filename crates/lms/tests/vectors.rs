use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{collections::BTreeMap, convert::Infallible};
use stogas_lms::{
    Error, HashFunction,
    Height::{H5, H10},
    SigningKey, Tree, VerifyingKey,
    Width::{W1, W2, W4, W8},
    signature_bytes,
};

const HASHES: [HashFunction; 4] = [
    HashFunction::Sha256,
    HashFunction::Sha256_192,
    HashFunction::Shake256_256,
    HashFunction::Shake256_192,
];

#[derive(Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    source: String,
    valid: bool,
    public_key: String,
    message: String,
    signatures: Vec<String>,
    note: Option<String>,
}

fn bytes(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

fn accepts(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|key| key.verify(message, signature).is_ok())
}

/// The other implementation knows the numbers of SHA-256 with 256 bits.
fn accepted_elsewhere(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    hbs_lms::verify::<hbs_lms::Sha256_256>(message, signature, public).is_ok()
}

fn key<const TREES: usize>(hash: HashFunction, trees: [Tree; TREES]) -> SigningKey {
    let fill = |bytes: &mut [u8]| {
        bytes.fill(5);
        Ok::<_, Infallible>(())
    };
    let Ok(key) = SigningKey::generate(hash, trees, fill);
    key
}

#[test]
fn signatures_of_other_implementations_verify() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../tests/fixtures/lms.json")).unwrap();
    let mut counts = BTreeMap::<_, u32>::new();
    for case in vectors.cases {
        let [public, message] = [&case.public_key, &case.message].map(|text| bytes(text));
        for signature in &case.signatures {
            let signature = bytes(signature);
            let what = format!("{} {:?}", case.source, case.note);
            assert_eq!(accepts(&public, &message, &signature), case.valid, "{what}");
            *counts.entry(case.valid).or_default() += 1;
            if !case.valid {
                continue;
            }
            let mut other = message.clone();
            other.push(0);
            assert!(!accepts(&public, &other, &signature), "{what}");
            assert!(!accepts(&public, &message, &signature[1..]), "{what}");
            assert!(
                !accepts(&public, &message, &[&signature[..], &[0]].concat()),
                "{what}"
            );
            let key = VerifyingKey::from_bytes(&public).unwrap();
            assert_eq!(key.to_bytes(), public, "{what}");
        }
    }
    assert_eq!(counts, BTreeMap::from([(false, 18), (true, 81)]));
}

#[test]
fn every_kind_of_key_signs() {
    for hash in HASHES {
        for width in [W1, W2, W4, W8] {
            let upper = Tree { height: H5, width };
            let lower = Tree {
                height: H10,
                width: W2,
            };
            check(hash, [upper]);
            check(hash, [upper, lower]);
        }
    }
    let small = Tree {
        height: H5,
        width: W4,
    };
    check(HashFunction::Sha256, [small; 8]);
}

fn check<const TREES: usize>(hash: HashFunction, trees: [Tree; TREES]) {
    let mut key = key(hash, trees);
    let public = key.verifying_key().to_bytes();
    for message in [&b""[..], b"message", b"message", &[0xff; 1000]] {
        let signature = key.sign(message).unwrap();
        assert_eq!(signature.len(), signature_bytes(hash, &trees));
        assert!(accepts(&public, message, &signature));
        assert!(!accepts(&public, b"another message", &signature));
        if hash == HashFunction::Sha256 {
            assert!(accepted_elsewhere(&public, message, &signature));
        }
    }
}

#[test]
fn every_byte_counts() {
    for hash in HASHES {
        let tree = Tree {
            height: H5,
            width: W4,
        };
        let mut key = key(hash, [tree; 2]);
        let public = key.verifying_key().to_bytes();
        let signature = key.sign(b"message").unwrap();
        for (offset, bit) in (0..signature.len()).zip((0..8).cycle()) {
            let mut changed = signature.clone();
            changed[offset] ^= 1 << bit;
            assert!(!accepts(&public, b"message", &changed), "byte {offset}");
        }
        for (offset, bit) in (0..public.len()).zip((0..8).cycle()) {
            let mut changed = public.clone();
            changed[offset] ^= 1 << bit;
            assert!(!accepts(&changed, b"message", &signature), "byte {offset}");
        }
        for length in (0..signature.len()).step_by(7) {
            assert!(!accepts(&public, b"message", &signature[..length]));
        }
        for length in 0..public.len() {
            assert_eq!(
                VerifyingKey::from_bytes(&public[..length]),
                Err(Error::PublicKey)
            );
        }
        assert!(VerifyingKey::from_bytes(&[&public[..], &[0]].concat()).is_err());
    }
}

/// A tree's key is valid on its own, so the number of trees in the public key has to say where a
/// signature ends.
#[test]
fn a_part_of_a_key_or_signature_does_not_stand_for_the_whole() {
    let tree = Tree {
        height: H5,
        width: W4,
    };
    let mut key = key(HashFunction::Sha256, [tree; 2]);
    let public = key.verifying_key().to_bytes();
    let signature = key.sign(b"message").unwrap();
    let upper = &signature[4..signature_bytes(HashFunction::Sha256, &[tree])];
    let (lower_key, lower) = signature[4 + upper.len()..].split_at(56);
    let number = u32::to_be_bytes;
    assert!(accepts(&public, b"message", &signature));
    // The upper tree signed the lower one's key, and the lower one the message.
    let upper = [&number(0)[..], upper].concat();
    assert!(accepts(
        &[&number(1)[..], &public[4..]].concat(),
        lower_key,
        &upper
    ));
    assert!(!accepts(&public, lower_key, &upper));
    let lower = [&number(0)[..], lower].concat();
    assert!(accepts(
        &[&number(1)[..], lower_key].concat(),
        b"message",
        &lower
    ));
    assert!(!accepts(&public, b"message", &lower));
    for trees in [0, 1, 3, 8, 9, 1 << 24, u32::MAX] {
        let public = [&number(trees)[..], &public[4..]].concat();
        assert_eq!(
            VerifyingKey::from_bytes(&public).is_ok(),
            matches!(trees, 1..=8)
        );
        assert!(!accepts(&public, b"message", &signature));
    }
}

/// NIST SP 800-208 section 4 allows one hash function for all trees of a key.
#[test]
fn trees_with_two_hash_functions_do_not_verify() {
    let tree = Tree {
        height: H5,
        width: W8,
    };
    let mut upper = key(HashFunction::Sha256, [tree]);
    let mut lower = key(HashFunction::Shake256_256, [tree]);
    let mut same = key(HashFunction::Sha256, [tree]);
    let mut join = |lower: &mut SigningKey| {
        let lower_key = lower.verifying_key().to_bytes();
        let certificate = upper.sign(&lower_key[4..]).unwrap();
        let signature = lower.sign(b"message").unwrap();
        let one = 1_u32.to_be_bytes();
        [
            &one[..],
            &certificate[4..],
            &lower_key[4..],
            &signature[4..],
        ]
        .concat()
    };
    let signatures = [join(&mut same), join(&mut lower)];
    let mut public = upper.verifying_key().to_bytes();
    public[3] = 2;
    let accepted = signatures.map(|signature| accepts(&public, b"message", &signature));
    assert_eq!(accepted, [true, false]);
}

#[test]
fn a_failing_random_source_makes_no_key() {
    let trees = [Tree {
        height: H5,
        width: W8,
    }];
    let made = SigningKey::generate(HashFunction::Sha256, trees, |_| Err("no randomness"));
    assert_eq!(made.err(), Some("no randomness"));
}
