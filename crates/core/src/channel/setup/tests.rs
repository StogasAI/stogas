use super::*;
use crate::{
    channel::{Kind, ratchet::test_support::stream},
    curves::{POINT_BYTES, X448_BYTES},
    mlkem,
};
use serde::Deserialize;
use std::cell::Cell;

#[path = "../../../../../tests/support/evidence.rs"]
mod evidence;

/// What an independent implementation made from the random bytes of each side's seed.
#[derive(Deserialize)]
struct Vector {
    exchange: String,
    client_seed_hex: String,
    server_seed_hex: String,
    hello_hex: String,
    response_hex: String,
    start_hex: String,
}

/// Where the public keys begin in a hello and in a response.
const HELLO_KEYS: usize = HEADER_BYTES + 1;
const RESPONSE_KEYS: usize = HEADER_BYTES + 32 + 4;

fn vectors() -> [Vector; 3] {
    #[derive(Deserialize)]
    struct Fixture {
        setups: [Vector; 3],
    }
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/channel-setup.json"
    ))
    .unwrap();
    fixture.setups
}

fn unhex(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

impl Vector {
    fn exchange(&self) -> KeyExchange {
        self.exchange.parse().unwrap()
    }

    fn response(&self) -> Vec<u8> {
        unhex(&self.response_hex)
    }

    fn pending(&self) -> PendingSetup {
        let mut random = stream(&unhex(&self.client_seed_hex));
        PendingSetup::new_with(Environment::Production, self.exchange(), &mut random).unwrap()
    }

    fn prepared(&self) -> PreparedServerSetup {
        prepare_server_setup_with(
            Environment::Production,
            &unhex(&self.hello_hex),
            600,
            &Sha512::digest(br#"{"fixture":"synthetic boot record"}"#).into(),
            &mut stream(&unhex(&self.server_seed_hex)),
        )
        .unwrap()
    }
}

#[expect(clippy::unnecessary_wraps, reason = "An appraisal can fail.")]
const fn accept(_: &SessionEvidence<'_>) -> Result<(), crate::Error> {
    Ok(())
}

/// The server's real entry point answers a fresh hello; the evidence is synthetic.
fn exchanged(exchange: KeyExchange) -> (PendingSetup, PreparedServerSetup, Vec<u8>) {
    let pending = PendingSetup::new(Environment::Production, exchange).unwrap();
    let boot = br#"{"fixture":"key exchange"}"#;
    let prepared = prepare_server_setup(
        Environment::Production,
        pending.hello(),
        600,
        &Sha512::digest(boot).into(),
    )
    .unwrap();
    let mut response = prepared.response_prefix.clone();
    response.extend_from_slice(&evidence::framed(boot, &prepared.transcript));
    (pending, prepared, response)
}

fn exchange_records(client: &ClientSession, server: &mut ServerSession) {
    let mut request = client.request().unwrap();
    let mut start = request.seal(Kind::Metadata, b"credentials").unwrap();
    let (_, mut writer, metadata) = server
        .accept_start(request.number(), &mut start, 0)
        .unwrap();
    assert_eq!(metadata, b"credentials");
    let mut start = writer.seal(Kind::Metadata, b"status=200").unwrap();
    assert_eq!(request.open(&mut start).unwrap().1, b"status=200");
}

// Both sides make every byte that the independent implementation made from the same random ones,
// and read its first request.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn setups_match_an_independent_implementation() {
    for (vector, exchange) in vectors().iter().zip(KeyExchange::ALL) {
        assert_eq!(vector.exchange(), exchange);
        let (mut setup, mut prepared) = (vector.pending(), vector.prepared());
        assert_eq!(hex::encode(setup.hello()), vector.hello_hex);
        let response = vector.response();
        let prefix = &response[..exchange.server_prefix_bytes() + 32];
        assert_eq!(prepared.response_prefix, prefix);
        let id = setup.inspect(&response).unwrap().session_id;
        assert_eq!(id, prepared.session_id);
        let checks = Cell::new(0);
        let client = setup
            .complete(&response, |evidence| {
                assert_eq!(
                    evidence.boot_document,
                    br#"{"fixture":"synthetic boot record"}"#
                );
                assert_eq!(
                    evidence.boot_inclusion,
                    br#"{"fixture":"synthetic inclusion"}"#
                );
                checks.set(checks.get() + 1);
                // The vectors test framing and key agreement only. Production appraises the
                // hardware, the boot and the current evidence here.
                Ok(())
            })
            .unwrap();
        assert_eq!(checks.get(), 1);
        assert_eq!(*client.id(), id);
        assert_eq!(client.idle_seconds(), 600);
        let mut start = unhex(&vector.start_hex);
        let (_, _, metadata) = prepared.session.accept_start(0, &mut start, 0).unwrap();
        assert_eq!(metadata, b"credentials");
        let request = client.request().unwrap();
        let mut expected_prefix = b"STGS\x01\x03".to_vec();
        expected_prefix.extend_from_slice(&id);
        expected_prefix.extend_from_slice(&0_u64.to_be_bytes());
        assert_eq!(request.prefix().as_slice(), expected_prefix);
        exchange_records(&client, &mut vector.prepared().session);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn every_key_exchange_establishes_a_session_that_carries_a_request() {
    for exchange in KeyExchange::ALL {
        let (mut pending, mut prepared, response) = exchanged(exchange);
        assert_eq!(pending.hello().len(), exchange.client_setup_bytes());
        assert_eq!(KeyExchange::of_hello(pending.hello()), Some(exchange));
        assert_eq!(
            prepared.response_prefix.len(),
            exchange.server_prefix_bytes() + 32
        );
        assert_eq!(exchange.name().parse(), Ok(exchange));
        let client = pending.complete(&response, accept).unwrap();
        exchange_records(&client, &mut prepared.session);
    }
    assert_eq!("mlkem768".parse::<KeyExchange>(), Err(()));
}

#[test]
fn a_gateway_on_another_platform_asks_for_a_newer_version() {
    for exchange in KeyExchange::ALL {
        let (mut pending, _, response) = exchanged(exchange);
        // The evidence follows the prefix, the confirmation and its own length.
        let start = exchange.server_prefix_bytes() + 32 + 4;
        assert_eq!(&response[start..start + 8], b"\x07sev_snp");
        for (name, code) in [(b"tdx_1_5", Some("newer_format")), (b"SEV_SNP", None)] {
            let mut changed = response.clone();
            changed[start + 1..start + 8].copy_from_slice(name);
            let error = pending
                .complete(&changed, |_| panic!("evidence of another platform"))
                .err()
                .unwrap();
            match error {
                SetupError::Appraisal(error) => assert_eq!(Some(error.code()), code),
                SetupError::Evidence(_) => assert_eq!(code, None),
                error => panic!("{error}"),
            }
        }
        // The refusal keeps the pending setup, as any evidence failure does.
        pending.complete(&response, accept).unwrap();
    }
}

#[test]
fn a_change_to_any_field_of_the_response_ends_the_setup() {
    for vector in vectors() {
        let exchange = vector.exchange();
        let response = vector.response();
        let prefix = exchange.server_prefix_bytes();
        // The quote covers the prefix: the header, the session ID, the idle time, the keys and the
        // ciphertexts, at the first and last byte of each part.
        let ciphertexts = RESPONSE_KEYS + exchange.public_key_bytes();
        let ends = [
            1,
            HEADER_BYTES,
            HEADER_BYTES + 32,
            RESPONSE_KEYS,
            RESPONSE_KEYS + mlkem::PUBLIC_KEY_BYTES,
            RESPONSE_KEYS + mlkem::PUBLIC_KEY_BYTES + X448_BYTES,
            ciphertexts,
            ciphertexts + mlkem::CIPHERTEXT_BYTES,
            prefix,
        ];
        for place in ends
            .into_iter()
            .flat_map(|end| [end - 1, end])
            .filter(|place| *place < prefix)
        {
            let mut changed = response.clone();
            changed[place] ^= 1;
            let result = vector
                .pending()
                .complete(&changed, |_| panic!("evidence of a changed setup"));
            assert!(result.is_err(), "{exchange:?} {place}");
        }
        // The confirmation proves that the server has the root.
        for place in prefix..prefix + 32 {
            let mut changed = response.clone();
            changed[place] ^= 1;
            assert!(matches!(
                vector.pending().complete(&changed, accept),
                Err(SetupError::Protocol(Error::Authentication))
            ));
        }
        let rejected = vector.pending().complete(&response, |_| {
            Err(crate::Error::Node("fixture policy rejection".into()))
        });
        assert!(
            matches!(rejected, Err(SetupError::Verification(crate::Error::Node(message))) if message == "fixture policy rejection")
        );
        // The answer to one hello fits no other.
        let fresh = PendingSetup::new(Environment::Production, exchange).unwrap();
        assert_ne!(fresh.hello(), vector.pending().hello());
        assert!(fresh.inspect(&response).is_err());
    }
}

// Whoever changes the hello on its way gets an honest answer to the changed one, with evidence
// that is genuine. It belongs to another session, also where both keys give the same secret.
#[test]
fn a_change_to_any_field_of_the_hello_ends_the_setup() {
    for exchange in KeyExchange::ALL {
        let boot = br#"{"fixture":"key exchange"}"#;
        let (mut pending, _, response) = exchanged(exchange);
        let hello = pending.hello().to_vec();
        let mut answered = 0;
        for place in [
            HEADER_BYTES - 1,
            HEADER_BYTES,
            HELLO_KEYS,
            HELLO_KEYS + mlkem::PUBLIC_KEY_BYTES - 1,
            hello.len() - 1,
        ] {
            let mut changed = hello.clone();
            changed[place] ^= 1;
            let Ok(prepared) = prepare_server_setup(
                Environment::Production,
                &changed,
                600,
                &Sha512::digest(boot).into(),
            ) else {
                continue;
            };
            let mut response = prepared.response_prefix;
            response.extend_from_slice(&evidence::framed(boot, &prepared.transcript));
            assert!(matches!(
                pending.complete(&response, accept),
                Err(SetupError::Binding(_))
            ));
            answered += 1;
        }
        // The server refuses another message, environment or size, and a point off the curve.
        assert!((1..=3).contains(&answered), "{exchange:?} {answered}");
        pending.complete(&response, accept).unwrap();
    }
}

#[test]
fn setup_rejects_truncated_extended_and_oversized_evidence() {
    for vector in vectors() {
        let exchange = vector.exchange();
        let response = vector.response();
        let setup = vector.pending();
        for length in 0..response.len() {
            assert!(
                setup.inspect(&response[..length]).is_err(),
                "accepted {length} bytes"
            );
        }
        let mut changed = response.clone();
        changed.push(0);
        assert!(setup.inspect(&changed).is_err());
        let prefix = exchange.server_prefix_bytes();
        changed = response;
        changed[prefix + 32..prefix + 36].fill(255);
        assert!(setup.inspect(&changed).is_err());
        assert!(
            setup
                .inspect(&vec![0; exchange.max_server_setup_bytes() + 1])
                .is_err()
        );
    }
}

#[test]
fn evidence_recovery_keeps_setup_but_completion_never_reuses_its_secret() {
    for vector in vectors() {
        let response = vector.response();
        let mut setup = vector.pending();
        let hello = setup.hello().to_vec();
        assert!(
            setup
                .complete(&response, |_| Err(crate::Error::Node(
                    "missing evidence".into()
                )))
                .is_err()
        );
        assert_eq!(setup.hello(), hello);
        let session = setup.complete(&response, accept).unwrap();
        assert!(matches!(
            setup.complete(&response, accept),
            Err(SetupError::Protocol(Error::Closed))
        ));
        assert!(session.request().is_ok());
        let mut bad_confirmation = response.clone();
        bad_confirmation[vector.exchange().server_prefix_bytes()] ^= 1;
        let mut setup = vector.pending();
        for (response, expected) in [
            (&bad_confirmation, Error::Authentication),
            (&response, Error::Closed),
        ] {
            assert!(matches!(
                setup.complete(response, accept),
                Err(SetupError::Protocol(error)) if error == expected
            ));
        }
    }
}

// Whoever reads the client's memory later finds nothing there of the keys that read the setup.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_finished_setup_leaves_none_of_its_keys_in_memory() {
    for vector in vectors() {
        std::thread::spawn(move || {
            let mut drawn = vec![0; 1 << 15];
            stream(&unhex(&vector.client_seed_hex))(&mut drawn).unwrap();
            let secrets = drawn.as_chunks().0;
            let response = vector.response();
            let (mut setup, memory) = stogas_alloc_probe::keep(|| Box::new(vector.pending()));
            assert!(memory.holds_any(secrets), "the keys");
            let session = setup.complete(&response, accept).unwrap();
            assert!(!memory.holds_any(secrets), "{}", vector.exchange);
            drop((setup, session));
        })
        .join()
        .unwrap();
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn setup_recipient_policy_matches_wycheproof_p384_points() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/wycheproof/ecdh_secp384r1_ecpoint_test.json"
    ))
    .unwrap();
    let [_, vector, _] = vectors();
    let mut hello = unhex(&vector.hello_hex);
    let start = hello.len() - POINT_BYTES;
    let (mut accepted, mut refused) = (0, 0);
    for group in cases["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let public = hex::decode(case["public"].as_str().unwrap()).unwrap();
            // A hello has room for the uncompressed form only.
            if public.len() != POINT_BYTES {
                continue;
            }
            hello[start..].copy_from_slice(&public);
            let result = prepare_server_setup(Environment::Production, &hello, 600, &[0; 64]);
            if case["result"] == "invalid" {
                assert!(matches!(result, Err(Error::Record)), "{}", case["tcId"]);
                refused += 1;
            } else {
                assert!(result.is_ok(), "{}", case["tcId"]);
                accepted += 1;
            }
        }
    }
    assert!(accepted > 700 && refused > 0, "{accepted} {refused}");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn setup_recipient_policy_matches_wycheproof_mlkem_encapsulation_keys() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/wycheproof/mlkem_1024_encaps_test.json"
    ))
    .unwrap();
    for (vector, exchange) in vectors().iter().zip(KeyExchange::ALL) {
        let original = unhex(&vector.hello_hex);
        for group in cases["testGroups"].as_array().unwrap() {
            for case in group["tests"].as_array().unwrap() {
                // A valid key costs a whole setup.
                if case["result"] != "invalid" && exchange != KeyExchange::MlKem1024 {
                    continue;
                }
                let public = hex::decode(case["ek"].as_str().unwrap()).unwrap();
                let hello = [
                    &original[..HELLO_KEYS],
                    &public,
                    &original[HELLO_KEYS + mlkem::PUBLIC_KEY_BYTES..],
                ]
                .concat();
                // Coefficients that are not reduced and bad lengths are refused.
                let result = prepare_server_setup(Environment::Production, &hello, 600, &[0; 64]);
                if case["result"] == "invalid" {
                    assert!(matches!(result, Err(Error::Record)), "{}", case["tcId"]);
                } else {
                    assert!(result.is_ok(), "{}", case["tcId"]);
                }
            }
        }
    }
}

#[cfg(feature = "staging")]
#[test]
fn incompatible_setup_is_rejected_even_with_genuine_hardware_evidence() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap();
    let now = fixture["verified_at_ms"].as_i64().unwrap();
    let mut verifier = crate::evidence::Verifier::new(
        Environment::Staging,
        serde_json::from_value(fixture["root"].clone()).unwrap(),
    )
    .unwrap();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&fixture["evidence"]).unwrap(), now)
        .unwrap();
    // The immutable v1 capture has genuine hardware evidence, but cannot
    // authorize the current key schedule. Native certificate verification is unchanged.
    for exchange in KeyExchange::ALL {
        let mut pending = PendingSetup::new(Environment::Staging, exchange).unwrap();
        pending.hello = URL_SAFE_NO_PAD
            .decode(fixture["e2ee"]["hello"].as_str().unwrap())
            .unwrap();
        let response = URL_SAFE_NO_PAD
            .decode(fixture["e2ee"]["response"].as_str().unwrap())
            .unwrap();
        assert!(matches!(
            pending.check_evidence(&response, &snapshot, now),
            Err(SetupError::Protocol(Error::Record))
        ));
        assert!(
            pending
                .complete_verified(&response, &snapshot, now)
                .is_err()
        );
    }
    let certificate = URL_SAFE_NO_PAD
        .decode(fixture["certificate"].as_str().unwrap())
        .unwrap();
    let challenge = hex::decode(fixture["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let native = snapshot
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    assert_ne!(native.boot().hardware().node_id(), "");
}

/// The answer of a dishonest server, whose hardware quotes whatever prefix it sends.
fn requoted(pending: &PendingSetup, prefix: &[u8]) -> Vec<u8> {
    let boot = br#"{"fixture":"key exchange"}"#;
    let transcript = transcript_hash(pending.hello(), prefix, &Sha512::digest(boot).into());
    [prefix, &[0; 32], &evidence::framed(boot, &transcript)].concat()
}

// A point of low order would give the all-zero secret whatever the other side's key is. The
// prime and the next value stand for the same two points under another encoding.
#[test]
fn both_sides_refuse_public_keys_that_fail_validation() {
    let mut one = [0; X448_BYTES];
    one[0] = 1;
    let mut prime = [0xff; X448_BYTES];
    prime[28] = 0xfe;
    let mut after_prime = [0xff; X448_BYTES];
    after_prime[..28].fill(0);
    let zero = [0; X448_BYTES];
    let largest = [0xff; X448_BYTES];
    let curve = mlkem::PUBLIC_KEY_BYTES;
    let mut cases: Vec<(KeyExchange, usize, &[u8])> = KeyExchange::ALL
        .map(|exchange| (exchange, 0, [0xff, 0xff].as_slice()))
        .into();
    // Zeros after the first byte are a point off the curve.
    cases.push((KeyExchange::MlKem1024P384, curve + 1, &[0; POINT_BYTES - 1]));
    for point in [&zero, &one, &prime, &after_prime, &largest] {
        cases.push((KeyExchange::MlKem1024X448Sntrup1277, curve, point));
    }
    for (exchange, place, bytes) in cases {
        let (mut pending, prepared, _) = exchanged(exchange);
        let mut hello = pending.hello().to_vec();
        hello[HELLO_KEYS + place..][..bytes.len()].copy_from_slice(bytes);
        assert_eq!(
            prepare_server_setup(Environment::Production, &hello, 600, &[0; 64]).err(),
            Some(Error::Record)
        );
        let mut prefix = prepared.response_prefix[..exchange.server_prefix_bytes()].to_vec();
        prefix[RESPONSE_KEYS + place..][..bytes.len()].copy_from_slice(bytes);
        assert!(matches!(
            pending.complete(&requoted(&pending, &prefix), accept),
            Err(SetupError::Protocol(Error::Authentication))
        ));
    }
}

// Hardware evidence of a changed ciphertext does not help a server that has another secret.
#[test]
fn a_changed_ciphertext_fails_the_confirmation() {
    for exchange in KeyExchange::ALL {
        let ciphertexts = RESPONSE_KEYS + exchange.public_key_bytes();
        for place in [ciphertexts, exchange.server_prefix_bytes() - 1] {
            let (mut pending, prepared, _) = exchanged(exchange);
            let mut prefix = prepared.response_prefix[..exchange.server_prefix_bytes()].to_vec();
            prefix[place] ^= 1;
            let mut response = requoted(&pending, &prefix);
            let confirmation = prefix.len()..prefix.len() + 32;
            response[confirmation.clone()].copy_from_slice(&prepared.response_prefix[confirmation]);
            assert!(matches!(
                pending.complete(&response, accept),
                Err(SetupError::Protocol(Error::Authentication))
            ));
        }
    }
}

// The version byte is the only part that names the key exchange.
#[test]
fn a_message_of_one_key_exchange_is_refused_as_another() {
    for (number, exchange) in (1_u8..).zip(KeyExchange::ALL) {
        let (pending, _, response) = exchanged(exchange);
        assert_eq!(pending.hello()[4], number);
        assert_eq!(response[4], number);
        for (other_number, other) in (1_u8..).zip(KeyExchange::ALL) {
            if other == exchange {
                continue;
            }
            let other_pending = PendingSetup::new(Environment::Production, other).unwrap();
            assert!(other_pending.inspect(&response).is_err());
            let mut renamed = response.clone();
            renamed[4] = other_number;
            assert!(other_pending.inspect(&renamed).is_err());
            assert!(pending.inspect(&renamed).is_err());
            // A hello under another number has the wrong size.
            let mut renamed = pending.hello().to_vec();
            renamed[4] = other_number;
            assert_eq!(
                prepare_server_setup(Environment::Production, &renamed, 600, &[0; 64]).err(),
                Some(Error::Record)
            );
            // Without the keys that it has more, it is a hello of ML-KEM-1024 alone. The answer to
            // it does not fit what the client sent.
            if other == KeyExchange::MlKem1024 {
                renamed.truncate(other.client_setup_bytes());
                let prepared =
                    prepare_server_setup(Environment::Production, &renamed, 600, &[0; 64]).unwrap();
                let mut response = prepared.response_prefix.clone();
                response.extend_from_slice(&evidence::framed(b"", &prepared.transcript));
                assert!(pending.inspect(&response).is_err());
            }
        }
        for number in [0, 4, u8::MAX] {
            let mut unknown = pending.hello().to_vec();
            unknown[4] = number;
            assert_eq!(KeyExchange::of_hello(&unknown), None);
        }
    }
}

// A session that is idle from the start is a broken server, and the client stops at setup
// instead of failing at its first request.
#[test]
fn a_zero_idle_time_is_refused_by_both_sides() {
    for exchange in KeyExchange::ALL {
        let (pending, _, response) = exchanged(exchange);
        assert!(matches!(
            prepare_server_setup(Environment::Production, pending.hello(), 0, &[0; 64]),
            Err(Error::Record)
        ));
        let mut changed = response.clone();
        changed[38..42].fill(0);
        assert!(SetupEvidence::parse(&changed, exchange).is_err());
        assert!(SetupEvidence::parse(&response, exchange).is_ok());
    }
}
