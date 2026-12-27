#![no_main]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::OnceLock;
use stogas_core::signing::{PublicKey, SIGNATURE_BYTES, Signature};

/// A key, its signature of a message, and that message.
struct Signed {
    key: Value,
    signature: Value,
    message: Vec<u8>,
    parts: [&'static str; 4],
}

fuzz_target!(|data: &[u8]| {
    // Keys and signatures as documents and session evidence hold them.
    let _ = serde_json::from_slice::<PublicKey>(data);
    let _ = serde_json::from_slice::<Signature>(data);
    if let Ok(bytes) = <&[u8; SIGNATURE_BYTES]>::try_from(data)
        && let Ok(signature) = Signature::from_bytes(bytes)
    {
        assert_eq!(&signature.to_bytes(), bytes);
    }

    // The first byte chooses a stored key's signature or a gateway's, and a part of it or of its
    // key, or the message. Every three bytes after it change one byte of that.
    let Some((&choice, changes)) = data.split_first() else {
        return;
    };
    static VALID: OnceLock<[Signed; 2]> = OnceLock::new();
    let valid = &VALID.get_or_init(|| {
        let read = |text| serde_json::from_str::<Value>(text).unwrap();
        let stored = read(include_str!(
            "../../tests/fixtures/signature-openssl-v1.json"
        ));
        let gateway = read(include_str!("../../tests/fixtures/log-batch-v1.json"));
        [
            Signed {
                key: stored["public_key"].clone(),
                signature: stored["signature"].clone(),
                message: stored["message"].as_str().unwrap().into(),
                parts: ["mldsa87", "ecdsa_p384", "ed448", "slhdsa_sha2_256s"],
            },
            Signed {
                key: gateway["public_key"].clone(),
                signature: gateway["batch"]["signature"].clone(),
                message: hex::decode(gateway["message"].as_str().unwrap()).unwrap(),
                parts: ["mldsa87", "ecdsa_p384", "ed448", "hss_lms"],
            },
        ]
    })[usize::from(choice >> 7)];
    let mut keys = valid.key.clone();
    let mut parts = valid.signature.clone();
    let mut message = valid.message.clone();
    let part = valid.parts[usize::from(choice & 3)];
    let (original, changed) = match choice >> 2 & 31 {
        0 => edit(&mut keys[part], changes),
        1 => edit(&mut parts[part], changes),
        _ => {
            let original = message.clone();
            change(&mut message, changes);
            (original, message.clone())
        }
    };
    let (Ok(keys), Ok(parts)) = (
        serde_json::from_value::<PublicKey>(keys),
        serde_json::from_value::<Signature>(parts),
    ) else {
        assert_ne!(original, changed);
        return;
    };
    // No other key, signature or message passes, so a signature has one form.
    assert_eq!(
        keys.verify_lasting(&message, &parts).is_ok(),
        original == changed
    );
});

/// Change the bytes that a base64 text holds, and return them from before and after.
fn edit(text: &mut Value, changes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let original = STANDARD.decode(text.as_str().unwrap()).unwrap();
    let mut changed = original.clone();
    change(&mut changed, changes);
    *text = STANDARD.encode(&changed).into();
    (original, changed)
}

fn change(bytes: &mut [u8], changes: &[u8]) {
    for &[high, low, value] in changes.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([high, low])) % bytes.len();
        bytes[at] = value;
    }
}
