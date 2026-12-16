use super::*;
use crate::channel::{Kind, ServerSession};
use serde::Deserialize;
use std::cell::Cell;

const CLIENT_SETUP_BYTES: usize = KeyExchange::MlKem1024P384.client_setup_bytes();
const SERVER_PREFIX_BYTES: usize = KeyExchange::MlKem1024P384.server_prefix_bytes();
const MAX_SERVER_SETUP_BYTES: usize = KeyExchange::MlKem1024P384.max_server_setup_bytes();

#[derive(Deserialize)]
struct Fixture {
    #[serde(rename = "seed_hex")]
    seed: String,
    #[serde(rename = "hello_hex")]
    hello: String,
    #[serde(rename = "response_hex")]
    response: String,
    #[serde(rename = "root_hex")]
    root: String,
    initial_private_hex: String,
    #[serde(default, rename = "frodokem_private_key_hex")]
    frodo_private_key: String,
    #[serde(default, rename = "frodokem_shared_secret_hex")]
    frodo_secret: String,
    #[serde(default, rename = "x448_client_private_key_hex")]
    x448_private_key: String,
    #[serde(default, rename = "x448_shared_secret_hex")]
    x448_secret: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/channel-setup.json"
    ))
    .unwrap()
}

fn pending(vector: &Fixture) -> PendingSetup {
    PendingSetup {
        private_key: Some(
            <MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(
                &hex::decode(&vector.seed).unwrap(),
            )
            .unwrap(),
        ),
        second: None,
        hello: hex::decode(&vector.hello).unwrap(),
        environment: Environment::Production,
        exchange: KeyExchange::MlKem1024P384,
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn setup_recipient_policy_matches_wycheproof_p384_points() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/wycheproof/ecdh_secp384r1_ecpoint_test.json"
    ))
    .unwrap();
    let mut hello = hex::decode(fixture().hello).unwrap();
    let (mut accepted, mut refused) = (0, 0);
    for group in cases["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let public = hex::decode(case["public"].as_str().unwrap()).unwrap();
            // A hello has room for the uncompressed form only.
            if public.len() != kem::POINT_BYTES {
                continue;
            }
            hello[CLIENT_SETUP_BYTES - kem::POINT_BYTES..].copy_from_slice(&public);
            let result = prepare_server_setup(Environment::Production, &hello, 600, 120, &[0; 64]);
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
    let original = hex::decode(fixture().hello).unwrap();
    for group in cases["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let public = hex::decode(case["ek"].as_str().unwrap()).unwrap();
            let hello = [
                &original[..HEADER_BYTES + 1 + 32],
                &public,
                &original[CLIENT_SETUP_BYTES - kem::POINT_BYTES..],
            ]
            .concat();
            // Exercise setup's parsing/encapsulation boundary separately from
            // the ratchet, including coefficient overflow and bad lengths.
            let result = prepare_server_setup(Environment::Production, &hello, 600, 120, &[0; 64]);
            if case["result"] == "invalid" {
                assert!(matches!(result, Err(Error::Record)), "{}", case["tcId"]);
            } else {
                assert!(result.is_ok(), "{}", case["tcId"]);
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
    let mut pending = PendingSetup {
        private_key: Some(<MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(&[7; 32]).unwrap()),
        hello: URL_SAFE_NO_PAD
            .decode(fixture["e2ee"]["hello"].as_str().unwrap())
            .unwrap(),
        environment: Environment::Staging,
        second: None,
        exchange: KeyExchange::MlKem1024P384,
    };
    let response = URL_SAFE_NO_PAD
        .decode(fixture["e2ee"]["response"].as_str().unwrap())
        .unwrap();
    assert!(matches!(
        pending.check_evidence(&response, &snapshot, now),
        Err(SetupError::Protocol(Error::Record))
    ));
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
    assert!(
        pending
            .complete_verified(&response, &snapshot, now)
            .is_err()
    );
}

#[test]
fn go_setup_matches_rust_exporter_and_session_keys() {
    let vector = fixture();
    let response = hex::decode(&vector.response).unwrap();
    let mut setup = pending(&vector);
    let parsed = setup.inspect(&response).unwrap();
    let id = parsed.session_id;
    assert_eq!((parsed.idle_seconds, parsed.lifetime_seconds), (600, 120));
    let checks = Cell::new(0);
    let mut session = setup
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
            // This fixture intentionally tests framing and key agreement only.
            // Production supplies hardware, boot and current evidence verification here.
            Ok(())
        })
        .unwrap();
    assert_eq!(checks.get(), 1);
    assert_eq!(*session.id(), id);
    assert_eq!(session.idle_seconds(), 600);
    assert_eq!(session.lifetime_seconds(), 120);
    let root: [u8; 32] = hex::decode(vector.root).unwrap().try_into().unwrap();
    let mut request = session.request().unwrap();
    let mut expected_prefix = b"STGS\x01\x03".to_vec();
    expected_prefix.extend_from_slice(&id);
    expected_prefix.extend_from_slice(&0_u64.to_be_bytes());
    assert_eq!(request.prefix().as_slice(), expected_prefix);
    let initial = crate::channel::ratchet::InitialKey::from_bytes(
        KeyExchange::MlKem1024P384.suite(),
        Zeroizing::new(
            hex::decode(vector.initial_private_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    );
    let mut server = ServerSession::new(Zeroizing::new(root), id, initial);
    let mut encoded = request.seal(Kind::Metadata, b"credentials").unwrap();
    let (_, mut response, metadata) = server
        .accept_start(request.number(), &mut encoded, 0)
        .unwrap();
    assert_eq!(metadata, b"credentials");
    let mut encoded = response.seal(Kind::Metadata, b"status=200").unwrap();
    assert_eq!(request.open(&mut encoded, 0).unwrap().1, b"status=200");
}

#[test]
fn setup_checks_binding_possession_and_policy_before_session_release() {
    let vector = fixture();
    let response = hex::decode(&vector.response).unwrap();
    // Each server field that affects the exchange is authenticated by the quote: the header, the
    // session ID, the idle time, the lifetime, the encapsulation and the ratchet key.
    for index in [0, 4, 5, 6, 37, 38, 41, 42, 45, 46, PREFIX_START_BYTES - 1]
        .into_iter()
        .chain(SERVER_PREFIX_BYTES - 32..SERVER_PREFIX_BYTES)
    {
        let mut changed = response.clone();
        changed[index] ^= 1;
        let calls = Cell::new(0);
        assert!(
            pending(&vector)
                .complete(&changed, |_| {
                    calls.set(calls.get() + 1);
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(calls.get(), 0);
    }
    for index in 0..32 {
        let mut changed = response.clone();
        changed[SERVER_PREFIX_BYTES + index] ^= 1;
        assert!(matches!(
            pending(&vector).complete(&changed, |_| Ok(())),
            Err(SetupError::Protocol(Error::Authentication))
        ));
    }
    let rejected = pending(&vector).complete(&response, |_| {
        Err(crate::Error::Node("fixture policy rejection".into()))
    });
    assert!(
        matches!(rejected, Err(SetupError::Verification(crate::Error::Node(message))) if message == "fixture policy rejection")
    );
    let fresh = PendingSetup::new(Environment::Production, KeyExchange::MlKem1024P384).unwrap();
    assert_eq!(fresh.hello().len(), CLIENT_SETUP_BYTES);
    assert_ne!(fresh.hello(), pending(&vector).hello());
    assert!(fresh.inspect(&response).is_err());
    let mut wrong_key = pending(&vector);
    wrong_key.private_key =
        Some(<MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(&[99; 32]).unwrap());
    assert!(wrong_key.complete(&response, |_| Ok(())).is_err());
}

#[test]
fn setup_rejects_truncated_extended_and_oversized_evidence() {
    let vector = fixture();
    let response = hex::decode(&vector.response).unwrap();
    let setup = pending(&vector);
    for length in 0..response.len() {
        assert!(
            setup.inspect(&response[..length]).is_err(),
            "accepted {length} bytes"
        );
    }
    let mut changed = response.clone();
    changed.push(0);
    assert!(setup.inspect(&changed).is_err());
    changed = response;
    changed[SERVER_PREFIX_BYTES + 32..SERVER_PREFIX_BYTES + 36].fill(255);
    assert!(setup.inspect(&changed).is_err());
    assert!(setup.inspect(&vec![0; MAX_SERVER_SETUP_BYTES + 1]).is_err());
}

#[test]
fn evidence_recovery_keeps_setup_but_completion_never_reuses_its_secret() {
    let vector = fixture();
    let response = hex::decode(&vector.response).unwrap();
    let mut setup = pending(&vector);
    let hello = setup.hello().to_vec();
    assert!(
        setup
            .complete(&response, |_| Err(crate::Error::Node(
                "missing evidence".into()
            )))
            .is_err()
    );
    assert_eq!(setup.hello(), hello);
    let mut session = setup.complete(&response, |_| Ok(())).unwrap();
    assert!(matches!(
        setup.complete(&response, |_| Ok(())),
        Err(SetupError::Protocol(Error::Closed))
    ));
    assert!(session.request().is_ok());
    let mut bad_confirmation = response.clone();
    bad_confirmation[SERVER_PREFIX_BYTES] ^= 1;
    let mut setup = pending(&vector);
    assert!(matches!(
        setup.complete(&bad_confirmation, |_| Ok(())),
        Err(SetupError::Protocol(Error::Authentication))
    ));
    assert!(matches!(
        setup.complete(&response, |_| Ok(())),
        Err(SetupError::Protocol(Error::Closed))
    ));
}

#[path = "../../../../../tests/support/evidence.rs"]
mod evidence;

// The server's real entry point answers a fresh hello; the evidence is synthetic.
fn exchanged(exchange: KeyExchange) -> (PendingSetup, PreparedServerSetup, Vec<u8>) {
    let pending = PendingSetup::new(Environment::Production, exchange).unwrap();
    let boot = br#"{"fixture":"key exchange"}"#;
    let prepared = prepare_server_setup(
        Environment::Production,
        pending.hello(),
        600,
        120,
        &Sha512::digest(boot).into(),
    )
    .unwrap();
    let mut response = prepared.response_prefix.clone();
    response.extend_from_slice(&evidence::framed(boot, &prepared.transcript));
    (pending, prepared, response)
}

#[test]
fn every_key_exchange_establishes_a_session_that_carries_a_request() {
    for exchange in KeyExchange::ALL {
        let (mut pending, mut prepared, response) = exchanged(exchange);
        assert_eq!(pending.hello().len(), exchange.client_setup_bytes());
        assert_eq!(
            prepared.response_prefix.len(),
            exchange.server_prefix_bytes() + 32
        );
        assert_eq!(exchange.name().parse(), Ok(exchange));
        let mut client = pending.complete(&response, |_| Ok(())).unwrap();
        assert_eq!(
            (client.idle_seconds(), client.lifetime_seconds()),
            (600, 120)
        );
        let mut request = client.request().unwrap();
        let mut start = request.seal(Kind::Metadata, b"metadata").unwrap();
        // The request carries a ratchet header of the key exchange's suite.
        assert_eq!(
            usize::from(u16::from_be_bytes([start[4], start[5]])),
            exchange.suite().header_bytes()
        );
        let (_, _, metadata) = prepared
            .session
            .accept_start(request.number(), &mut start, 0)
            .unwrap();
        assert_eq!(metadata, b"metadata");
    }
}

#[test]
fn each_secret_of_the_second_exchange_decides_the_session_keys() {
    let sizes = FRODO.params();
    assert_eq!(
        (
            sizes.encryption_key_length,
            sizes.ciphertext_length,
            sizes.shared_secret_length
        ),
        (FRODO_PUBLIC_KEY_BYTES, FRODO_CIPHERTEXT_BYTES, 32)
    );
    // Another FrodoKEM or X448 private key gives another secret under the same transcript, and
    // MLKEM1024-P384 alone no longer confirms the exchange.
    for replace_frodo in [true, false] {
        let (mut pending, _, response) = exchanged(KeyExchange::MlKem1024P384FrodoKem1344X448);
        let (frodo, x448) = pending.second.take().unwrap();
        pending.second = Some(if replace_frodo {
            (
                Zeroizing::new(FRODO.generate_keypair(&mut UnwrapErr(SysRng)).1),
                x448,
            )
        } else {
            (frodo, x448_secret().unwrap())
        });
        assert!(matches!(
            pending.complete(&response, |_| Ok(())),
            Err(SetupError::Protocol(Error::Authentication))
        ));
    }
}

// A point of low order would give the all-zero secret whatever the other side's key is. The
// library refuses such a key when it parses it, and the check of the result stays behind that.
// The prime and the next value stand for the same two points, and the library takes them.
#[test]
fn an_x448_key_of_low_order_or_not_below_the_prime_is_refused_by_both_sides() {
    let exchange = KeyExchange::MlKem1024P384FrodoKem1344X448;
    let mut one = [0; X448_BYTES];
    one[0] = 1;
    let mut prime = [0xff; X448_BYTES];
    prime[28] = 0xfe;
    let mut after_prime = [0xff; X448_BYTES];
    after_prime[..28].fill(0);
    for point in [
        [0_u8; X448_BYTES],
        one,
        prime,
        after_prime,
        [0xff; X448_BYTES],
    ] {
        let (mut pending, _, mut response) = exchanged(exchange);
        let mut hello = pending.hello().to_vec();
        let end = hello.len();
        hello[end - X448_BYTES..].copy_from_slice(&point);
        assert!(matches!(
            prepare_server_setup(Environment::Production, &hello, 600, 120, &[0; 64]),
            Err(Error::Record | Error::Authentication)
        ));
        let prefix = exchange.server_prefix_bytes();
        response[prefix - X448_BYTES..prefix].copy_from_slice(&point);
        // The quoted transcript refuses the changed prefix first, so finish runs directly.
        let parsed = SetupEvidence::parse(&response, exchange).unwrap();
        assert!(matches!(
            pending.finish(&parsed),
            Err(SetupError::Protocol(Error::Record | Error::Authentication))
        ));
    }
}

#[test]
fn a_message_of_one_key_exchange_is_refused_as_another() {
    let (first, _, first_response) = exchanged(KeyExchange::MlKem1024P384);
    let (second, _, second_response) = exchanged(KeyExchange::MlKem1024P384FrodoKem1344X448);
    assert!(first.inspect(&second_response).is_err());
    assert!(second.inspect(&first_response).is_err());
    for (hello, other) in [(first.hello(), 2), (second.hello(), 1)] {
        let mut renamed = hello.to_vec();
        renamed[4] = other;
        assert!(matches!(
            prepare_server_setup(Environment::Production, &renamed, 600, 120, &[0; 64]),
            Err(Error::Record)
        ));
    }
    // Without the keys of its second exchange, the second hello is the first one under another
    // number.
    let mut stripped = second.hello()[..KeyExchange::MlKem1024P384.client_setup_bytes()].to_vec();
    stripped[4] = 1;
    let prepared =
        prepare_server_setup(Environment::Production, &stripped, 600, 120, &[0; 64]).unwrap();
    let mut response = prepared.response_prefix.clone();
    response.extend_from_slice(&evidence::framed(b"", &prepared.transcript));
    assert!(second.inspect(&response).is_err());
}

// The FrodoKEM team's own vector fixes the FrodoKEM part and RFC 7748's the X448 part, and Go's
// standard library derived the fixture's pre-shared key and root from RFC 9180's pre-shared key
// mode, so this test holds the whole key exchange to results that this code did not produce.
#[test]
fn second_exchange_setup_matches_the_official_vectors_and_an_independent_root() {
    let vector: Fixture = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/channel-setup-frodokem-x448.json"
    ))
    .unwrap();
    let exchange = KeyExchange::MlKem1024P384FrodoKem1344X448;
    let response = hex::decode(&vector.response).unwrap();
    let frodo = || {
        FRODO
            .decryption_key_from_bytes(hex::decode(&vector.frodo_private_key).unwrap())
            .unwrap()
    };
    let ciphertext =
        exchange.ratchet_key_end()..exchange.ratchet_key_end() + FRODO_CIPHERTEXT_BYTES;
    let x448_private = || {
        X448Secret::from(
            <[u8; X448_BYTES]>::try_from(hex::decode(&vector.x448_private_key).unwrap()).unwrap(),
        )
    };
    assert_eq!(
        hex::encode(
            x448(
                &x448_private(),
                &response[ciphertext.end..exchange.server_prefix_bytes()]
            )
            .unwrap()
            .as_slice()
        ),
        vector.x448_secret
    );
    let (secret, _) = FRODO
        .decapsulate(
            &frodo(),
            &FRODO
                .ciphertext_from_bytes(&response[ciphertext.clone()])
                .unwrap(),
        )
        .unwrap();
    assert_eq!(hex::encode(secret.value()), vector.frodo_secret);
    let pending = || PendingSetup {
        private_key: Some(
            <MlKem1024P384 as hpke::Kem>::PrivateKey::from_bytes(
                &hex::decode(&vector.seed).unwrap(),
            )
            .unwrap(),
        ),
        second: Some((Zeroizing::new(frodo()), x448_private())),
        hello: hex::decode(&vector.hello).unwrap(),
        environment: Environment::Production,
        exchange,
    };
    let mut session = pending().complete(&response, |_| Ok(())).unwrap();
    let root: [u8; 32] = hex::decode(&vector.root).unwrap().try_into().unwrap();
    let initial = crate::channel::ratchet::InitialKey::from_bytes(
        exchange.suite(),
        Zeroizing::new(
            hex::decode(&vector.initial_private_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    );
    let mut server = ServerSession::new(Zeroizing::new(root), *session.id(), initial);
    let mut request = session.request().unwrap();
    let mut start = request.seal(Kind::Metadata, b"credentials").unwrap();
    let (_, _, metadata) = server
        .accept_start(request.number(), &mut start, 0)
        .unwrap();
    assert_eq!(metadata, b"credentials");
    // The quoted transcript holds the ciphertext and the X448 key, so the network cannot replace
    // either.
    for index in [ciphertext.start, ciphertext.end] {
        let mut changed = response.clone();
        changed[index] ^= 1;
        assert!(pending().complete(&changed, |_| Ok(())).is_err());
    }
}

// A session that admits no request, or that is idle from the start, is a broken server, and
// the client stops at setup instead of failing at its first request.
#[test]
fn a_zero_idle_time_or_lifetime_is_refused_by_both_sides() {
    for exchange in KeyExchange::ALL {
        let (pending, _, response) = exchanged(exchange);
        for (idle, lifetime) in [(0, 120), (600, 0)] {
            assert!(matches!(
                prepare_server_setup(
                    Environment::Production,
                    pending.hello(),
                    idle,
                    lifetime,
                    &[0; 64]
                ),
                Err(Error::Record)
            ));
        }
        for field in [38, 42] {
            let mut changed = response.clone();
            changed[field..field + 4].fill(0);
            assert!(SetupEvidence::parse(&changed, exchange).is_err());
        }
        assert!(SetupEvidence::parse(&response, exchange).is_ok());
    }
}
