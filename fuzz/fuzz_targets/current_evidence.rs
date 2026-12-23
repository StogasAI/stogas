#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use stogas_core::{
    authority::{Environment, RootKey},
    evidence::Verifier,
};

fuzz_target!(|data: &[u8]| {
    static FIXTURE: OnceLock<(RootKey, Vec<u8>, i64)> = OnceLock::new();
    let (root, evidence, now) = FIXTURE.get_or_init(|| {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        (
            serde_json::from_value(fixture["root"].clone()).unwrap(),
            serde_json::to_vec(&fixture["evidence"]).unwrap(),
            fixture["verified_at_ms"].as_i64().unwrap(),
        )
    });
    let new_verifier = || Verifier::new(Environment::Staging, root.clone()).unwrap();
    let mut verifier = new_verifier();
    verifier.refresh(evidence, *now).unwrap();
    let candidate = if data.first() == Some(&b'S') {
        let mut candidate = evidence.clone();
        for &[high, low, value] in data[1..].as_chunks::<3>().0 {
            let offset = usize::from(u16::from_be_bytes([high, low])) % candidate.len();
            candidate[offset] = value;
        }
        candidate
    } else {
        data.to_vec()
    };
    let _ = verifier.refresh(&candidate, *now);
    // An examination finds a failure in exactly what a verifier without a past rejects.
    let examined = verifier
        .examine(&candidate, *now, |_| {})
        .is_ok_and(|examination| examination.failures.is_empty());
    assert_eq!(examined, new_verifier().refresh(&candidate, *now).is_ok());
    // A rejected candidate must not make later valid input panic or corrupt retained state.
    let _ = verifier.refresh(evidence, *now);
});
