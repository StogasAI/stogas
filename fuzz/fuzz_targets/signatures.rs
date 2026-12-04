#![no_main]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use stogas_core::signing;

fuzz_target!(|data: &[u8]| {
    let _ = signing::public_key_from_spki(data);
    let _ = signing::mldsa::public_key_from_spki(data);

    // Retain a valid starting point as well as arbitrary encodings. Shared
    // conformance vectors own the bytes; the corpus only needs a short marker.
    static VALID: OnceLock<Vec<u8>> = OnceLock::new();
    let mut candidate;
    let data = if data.first() == Some(&b'S') {
        candidate = VALID
            .get_or_init(|| {
                let fixture: serde_json::Value = serde_json::from_str(include_str!(
                    "../../tests/fixtures/mldsa87-ecdsa-p384-remote-v1.json"
                ))
                .unwrap();
                let field =
                    |value: &serde_json::Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
                let vector = &fixture["vectors"][1];
                let spki = field(&fixture["public_key"]);
                [
                    signing::public_key_from_spki(&spki).unwrap().to_vec(),
                    field(&vector["signature"]),
                    field(&vector["message"]),
                ]
                .concat()
            })
            .clone();
        for mutation in data[1..].chunks_exact(3) {
            let offset =
                usize::from(u16::from_be_bytes([mutation[0], mutation[1]])) % candidate.len();
            candidate[offset] = mutation[2];
        }
        candidate.as_slice()
    } else {
        data
    };

    // Exercise the signature decoder beyond its length check.
    let mut public = [0; signing::PUBLIC_KEY_BYTES];
    let key_len = data.len().min(public.len());
    public[..key_len].copy_from_slice(&data[..key_len]);
    let rest = &data[key_len..];
    // The ECDSA part's header gives the signature's length; a damaged header leaves the longest.
    let signature_len = signing::signature_length(rest)
        .unwrap_or_else(|| rest.len().min(signing::MAX_SIGNATURE_BYTES));
    let (signature, message) = rest.split_at(signature_len);
    let _ = signing::verify(&public, message, signature);
});
