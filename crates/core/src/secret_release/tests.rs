use super::*;
use crate::{curves::X448_BYTES, mlkem};
use serde_json::{Value, json};

const BOOT: [u8; 64] = [66; 64];

/// What an independent implementation sealed, from the random bytes of the sender's seed.
fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/boot-provisioning-v1.json"
    ))
    .unwrap()
}

fn seed(vector: &Value, name: &str) -> Vec<u8> {
    hex::decode(vector[name].as_str().unwrap()).unwrap()
}

fn recipient(seed: u8) -> (Recipient, Vec<u8>) {
    let recipient = Recipient::from_seed(&[seed; 32]).unwrap();
    let public = URL_SAFE_NO_PAD.decode(recipient.public_key()).unwrap();
    (recipient, public)
}

fn bytes(envelope: &Value) -> Vec<u8> {
    serde_json::to_vec(envelope).unwrap()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_delivery_matches_an_independent_implementation() {
    let vector = vector();
    let recipient = Recipient::from_seed(&seed(&vector, "seed_hex").try_into().unwrap()).unwrap();
    let plaintext = recipient.open(&BOOT, &bytes(&vector["sealed"])).unwrap();
    let opened: Value = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(opened, vector["plaintext"]);
    let sealed = seal_provisioning_with(
        &URL_SAFE_NO_PAD.decode(recipient.public_key()).unwrap(),
        &BOOT,
        &plaintext,
        &mut seeded(&seed(&vector, "sender_seed_hex")),
    )
    .unwrap();
    assert_eq!(serde_json::to_value(sealed).unwrap(), vector["sealed"]);
}

#[test]
fn a_delivery_opens_for_its_boot_and_gateway_alone() {
    let (recipient, public) = recipient(1);
    let sealed = seal_provisioning(&public, &BOOT, b"secrets").unwrap();
    let sealed = serde_json::to_value(sealed).unwrap();
    let open = |envelope: &Value| recipient.open(&BOOT, &bytes(envelope));
    assert_eq!(open(&sealed).unwrap().as_slice(), b"secrets");
    let authentication = |result| matches!(result, Err(Error::Authentication));
    let input = |result| matches!(result, Err(Error::InvalidInput(_)));
    // Another gateway, and another boot, also when the envelope names it.
    let (other, _) = super::tests::recipient(2);
    assert!(authentication(other.open(&BOOT, &bytes(&sealed))));
    assert!(input(recipient.open(&[1; 64], &bytes(&sealed))));
    let mut moved = sealed.clone();
    moved["boot_sha512"] = json!(hex::encode([1; 64]));
    assert!(authentication(recipient.open(&[1; 64], &bytes(&moved))));
    // Every part of what the sender sent, at its first and last byte: its three public keys, the two
    // ciphertexts, and the message with its tag.
    let field = |name: &str| {
        URL_SAFE_NO_PAD
            .decode(sealed[name].as_str().unwrap())
            .unwrap()
    };
    let with = |name: &str, bytes: &[u8]| {
        let mut changed = sealed.clone();
        changed[name] = json!(URL_SAFE_NO_PAD.encode(bytes));
        open(&changed)
    };
    let keys = field("encapsulated_key");
    let mut start = 0;
    for size in [
        mlkem::PUBLIC_KEY_BYTES,
        X448_BYTES,
        stogas_sntrup::PUBLIC_KEY_BYTES,
        mlkem::CIPHERTEXT_BYTES,
        stogas_sntrup::CIPHERTEXT_BYTES,
    ] {
        for place in [start, start + size - 1] {
            let mut changed = keys.clone();
            changed[place] ^= 1;
            assert!(
                authentication(with("encapsulated_key", &changed)),
                "{place}"
            );
        }
        start += size;
    }
    assert_eq!(start, keys.len());
    let message = field("ciphertext");
    for place in [0, message.len() - 17, message.len() - 16, message.len() - 1] {
        let mut changed = message.clone();
        changed[place] ^= 1;
        assert!(authentication(with("ciphertext", &changed)), "{place}");
    }
    // Other sizes, down to nothing.
    for changed in [&keys[..keys.len() - 1], &[keys.as_slice(), &[0]].concat()] {
        assert!(authentication(with("encapsulated_key", changed)));
    }
    assert!(input(with(
        "encapsulated_key",
        &keys[..PUBLIC_KEY_BYTES - 1]
    )));
    assert!(input(with("encapsulated_key", &[])));
    for changed in [&message[..message.len() - 1], &message[..15], &[]] {
        assert!(authentication(with("ciphertext", changed)));
    }
    // The sender's keys must be sound too: a point of low order would take X448 out of the secret.
    let mut weak = keys;
    weak[mlkem::PUBLIC_KEY_BYTES..][..X448_BYTES].fill(0);
    assert!(authentication(with("encapsulated_key", &weak)));
    // The envelope itself.
    for (name, value) in [
        ("schema", json!("stogas.boot-provisioning.v2")),
        ("ciphertext", json!("A".repeat(2 * MAX_SECRET_BYTES))),
        ("ciphertext", json!("not base64url=")),
        ("ciphertext", Value::Null),
        ("extra", json!(true)),
    ] {
        let mut changed = sealed.clone();
        changed[name] = value;
        assert!(input(open(&changed)), "{name}");
    }
    assert!(input(recipient.open(&BOOT, b"")));
    assert!(input(recipient.open(&BOOT, br#"{"schema":1,"schema":1}"#)));
}

#[test]
fn each_delivery_has_keys_of_its_own_and_a_bounded_size() {
    let (recipient, public) = recipient(1);
    let seal = |size: usize| seal_provisioning(&public, &BOOT, &vec![7; size]);
    let (first, second) = (seal(100).unwrap(), seal(100).unwrap());
    assert_ne!(first.encapsulated_key, second.encapsulated_key);
    assert_ne!(first.ciphertext, second.ciphertext);
    let largest = serde_json::to_vec(&seal(MAX_SECRET_BYTES).unwrap()).unwrap();
    let opened = recipient.open(&BOOT, &largest).unwrap();
    assert_eq!(opened.as_slice(), vec![7; MAX_SECRET_BYTES]);
    for size in [0, MAX_SECRET_BYTES + 1] {
        assert!(matches!(seal(size), Err(Error::InvalidInput(_))), "{size}");
    }
}

#[test]
fn control_seals_to_sound_keys_only() {
    let (_, public) = recipient(1);
    let seal = |public: &[u8]| seal_provisioning(public, &BOOT, b"secrets");
    seal(&public).unwrap();
    // A coefficient of ML-KEM's key that is not reduced, and X448's points of low order.
    let mut unreduced = public.clone();
    unreduced[..2].fill(0xff);
    let mut weak = [public.clone(), public.clone()];
    for (key, byte) in weak.iter_mut().zip([0, 1]) {
        key[mlkem::PUBLIC_KEY_BYTES..][..X448_BYTES].fill(0);
        key[mlkem::PUBLIC_KEY_BYTES] = byte;
    }
    let [zero, one] = weak;
    for changed in [
        &[],
        &public[1..],
        &[public.as_slice(), &[0]].concat(),
        &unreduced,
        &zero,
        &one,
    ] {
        assert!(matches!(seal(changed), Err(Error::InvalidInput(_))));
    }
}

// Whoever reads the memory of either side later finds neither the keys nor the secrets there.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_finished_delivery_leaves_none_of_its_keys_in_memory() {
    let vector = vector();
    let (of_gateway, of_control) = (seed(&vector, "seed_hex"), seed(&vector, "sender_seed_hex"));
    let mut drawn = [vec![0; 1 << 15], vec![0; 1 << 15]];
    seeded(&of_gateway)(&mut drawn[0]).unwrap();
    seeded(&of_control)(&mut drawn[1]).unwrap();
    let drawn = drawn.concat();
    let secrets = drawn.as_chunks().0;
    let (recipient, memory) = stogas_alloc_probe::keep(|| {
        let recipient = Recipient::from_seed(&of_gateway.try_into().unwrap()).unwrap();
        let public = URL_SAFE_NO_PAD.decode(recipient.public_key()).unwrap();
        let random = &mut seeded(&of_control);
        let sealed = seal_provisioning_with(&public, &BOOT, b"the boot's only secrets", random);
        let sealed = serde_json::to_vec(&sealed.unwrap()).unwrap();
        let opened = recipient.open(&BOOT, &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"the boot's only secrets");
        Box::new(recipient)
    });
    assert!(memory.holds_any(secrets), "the gateway's keys are in use");
    let (plaintext, _) = b"the boot's only secrets".split_first_chunk().unwrap();
    assert!(!memory.holds_any(&[*plaintext]));
    drop(recipient);
    assert!(!memory.holds_any(secrets));
}
