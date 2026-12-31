#![no_main]
//! Our LMS and HSS against another implementation, which must agree on every signature with SHA-256,
//! and against the rule that only the signature which was made verifies. The first byte picks one
//! of the keys, and the second what the changes apply to: its public key, the message or the
//! signature. The changes can also take the place of the key and the signature.

use std::{convert::Infallible, sync::LazyLock};

use libfuzzer_sys::fuzz_target;
use stogas_lms::{HashFunction, Height::H5, SigningKey, Tree, VerifyingKey, Width};

/// A public key, a message and its signature.
type Signed = [Vec<u8>; 3];

static SIGNED: LazyLock<Vec<Signed>> = LazyLock::new(|| {
    let mut signed = Vec::new();
    for hash in [
        HashFunction::Sha256,
        HashFunction::Sha256_192,
        HashFunction::Shake256_256,
        HashFunction::Shake256_192,
    ] {
        for width in [Width::W1, Width::W2, Width::W4, Width::W8] {
            let tree = Tree { height: H5, width };
            signed.push(sign(hash, [tree]));
            signed.push(sign(hash, [tree; 2]));
        }
    }
    signed
});

fn sign<const TREES: usize>(hash: HashFunction, trees: [Tree; TREES]) -> Signed {
    let fill = |bytes: &mut [u8]| {
        bytes.fill(7);
        Ok::<_, Infallible>(())
    };
    let Ok(mut key) = SigningKey::generate(hash, trees, fill);
    let message = b"message".to_vec();
    // The first leaf of all has zeros for its number.
    let signature = (0..6).filter_map(|_| key.sign(&message)).last().unwrap();
    [key.verifying_key().to_bytes(), message, signature]
}

fuzz_target!(|data: &[u8]| {
    let &[choice, part, ref changes @ ..] = data else {
        return;
    };
    let original = &SIGNED[usize::from(choice) % SIGNED.len()];
    let mut changed = original.clone();
    match part % 4 {
        3 => {
            let (key, signature) = changes.split_at(original[0].len().min(changes.len()));
            changed[0] = key.to_vec();
            changed[2] = signature.to_vec();
        }
        part => {
            let bytes = &mut changed[usize::from(part)];
            for &[high, low, value] in changes.as_chunks::<3>().0 {
                let at = usize::from(u16::from_be_bytes([high, low]));
                match bytes.get_mut(at) {
                    Some(byte) => *byte = value,
                    // A place behind the end makes the bytes longer or shorter.
                    None if value > 127 => bytes.push(value),
                    None => bytes.truncate(at % (bytes.len() + 1)),
                }
            }
        }
    }
    let [public, message, signature] = &changed;
    let accepted = VerifyingKey::from_bytes(public).is_ok_and(|key| {
        assert_eq!(&key.to_bytes(), public);
        key.verify(message, signature).is_ok()
    });
    assert_eq!(accepted, changed == *original);
    // The other implementation knows the numbers of SHA-256 with 256 bits, which have one byte.
    if public
        .get(4..12)
        .is_some_and(|types| matches!(types, [0, 0, 0, 5..=9, 0, 0, 0, 1..=4]))
    {
        let elsewhere = hbs_lms::verify::<hbs_lms::Sha256_256>(message, signature, public).is_ok();
        assert_eq!(accepted, elsewhere);
    }
});
