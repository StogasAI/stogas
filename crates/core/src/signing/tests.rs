use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Vector {
    seed: String,
    public_key: String,
    spki: String,
    message: String,
    signature: String,
    context: String,
    context_signature: String,
    rekor_spki: String,
    rekor_signature: String,
}

fn vector() -> Vector {
    serde_json::from_str(include_str!("../../../../tests/fixtures/mldsa87-v1.json")).unwrap()
}

fn bytes(value: &str) -> Vec<u8> {
    hex::decode(value).unwrap()
}

fn base64(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seeds(&[[seed; SEED_BYTES]; 2])
}

fn wycheproof(name: &str) -> Value {
    let path = format!(
        "{}/../../tests/fixtures/wycheproof/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    value
        .get(name)
        .map_or_else(Vec::new, |hex| bytes(hex.as_str().unwrap()))
}

#[test]
fn mldsa_verification_matches_every_wycheproof_case() {
    let suite = wycheproof("mldsa_87_verify_test.json");
    let mut cases = 0;
    for group in suite["testGroups"].as_array().unwrap() {
        let public = field(group, "publicKey");
        for case in group["tests"].as_array().unwrap() {
            let verified = mldsa::verify(
                &public,
                &field(case, "msg"),
                &field(case, "ctx"),
                &field(case, "sig"),
            );
            assert_eq!(verified.is_ok(), case["result"] == "valid", "{case}");
            cases += 1;
        }
    }
    assert_eq!(cases, 241);
}

#[test]
fn mldsa_signing_and_external_mu_match_every_wycheproof_case() {
    let suite = wycheproof("mldsa_87_sign_seed_test.json");
    let (mut signed, mut representatives) = (0, 0);
    for group in suite["testGroups"].as_array().unwrap() {
        // The key type takes exactly 32 bytes of seed, so the three wrong lengths do not apply.
        let Ok(seed) = <[u8; SEED_BYTES]>::try_from(field(group, "privateSeed")) else {
            continue;
        };
        let key = mldsa::SigningKey::from_seed(&seed);
        assert_eq!(key.public_key().as_slice(), field(group, "publicKey"));
        for case in group["tests"].as_array().unwrap() {
            // Cases without a message sign a bare mu, which only a remote signer does.
            if case.get("msg").is_none() {
                continue;
            }
            let (message, context) = (field(case, "msg"), field(case, "ctx"));
            let randomness = <[u8; 32]>::try_from(field(case, "rnd")).unwrap_or([0; 32]);
            let signature = key.sign_with_randomness(&message, &context, &randomness);
            if case["result"] == "valid" {
                assert_eq!(signature.unwrap().as_slice(), field(case, "sig"), "{case}");
            } else {
                assert!(signature.is_err(), "{case}");
            }
            signed += 1;
            if case.get("mu").is_some() {
                let mu = mldsa::message_representative(key.public_key(), &message, &context);
                assert_eq!(mu.unwrap().as_slice(), field(case, "mu"), "{case}");
                representatives += 1;
            }
        }
    }
    assert_eq!((signed, representatives), (76, 75));
}

#[test]
fn strict_ed25519_matches_every_wycheproof_case() {
    let suite = wycheproof("ed25519_test.json");
    let mut cases = 0;
    for group in suite["testGroups"].as_array().unwrap() {
        let public = bytes(group["publicKey"]["pk"].as_str().unwrap());
        for case in group["tests"].as_array().unwrap() {
            let verified = verify_ed25519(&public, &field(case, "msg"), &field(case, "sig"));
            assert_eq!(verified.is_ok(), case["result"] == "valid", "{case}");
            cases += 1;
        }
    }
    assert_eq!(cases, 151);
}

#[test]
fn remote_signing_input_matches_separate_openbao_transit_keys() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/mldsa87-ed25519-remote-v1.json"
    ))
    .unwrap();
    let spki = base64(&fixture["public_key"]);
    let key = public_key_from_spki(&spki).unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let message = base64(&vector["message"]);
        let input = remote_signing_input(key, &message).unwrap();
        assert_eq!(input.mldsa_mu.as_slice(), base64(&vector["mldsa_mu"]));
        assert_eq!(
            input.ed25519_message.as_slice(),
            base64(&vector["ed25519_message"])
        );
        verify(key, &message, &base64(&vector["signature"])).unwrap();
    }
    assert!(matches!(
        remote_signing_input(&key[1..], b""),
        Err(Error::Length)
    ));
    assert!(matches!(
        remote_signing_input(key, &vec![0; crate::MAX_INPUT_BYTES + 1]),
        Err(Error::TooLarge)
    ));
}

#[test]
fn both_components_must_verify_under_their_own_keys() {
    let (key, other) = (key(7), key(8));
    let public = key.public_key();
    let message = b"document";
    let signature = key.sign(message).unwrap();
    verify(public, message, &signature).unwrap();
    assert!(verify(public, b"another document", &signature).is_err());
    let foreign = other.sign(message).unwrap();
    let (mut mldsa_swapped, mut ed25519_swapped) = (signature, signature);
    mldsa_swapped[..mldsa::SIGNATURE_BYTES].copy_from_slice(&foreign[..mldsa::SIGNATURE_BYTES]);
    ed25519_swapped[mldsa::SIGNATURE_BYTES..].copy_from_slice(&foreign[mldsa::SIGNATURE_BYTES..]);
    let mut mixed_key = *public;
    mixed_key[mldsa::PUBLIC_KEY_BYTES..]
        .copy_from_slice(&other.public_key()[mldsa::PUBLIC_KEY_BYTES..]);
    for (public, signature) in [
        (public, &mldsa_swapped),
        (public, &ed25519_swapped),
        (&mixed_key, &signature),
    ] {
        assert!(matches!(
            verify(public, message, signature),
            Err(Error::Verification)
        ));
    }
    for offset in [
        0,
        1000,
        mldsa::SIGNATURE_BYTES - 1,
        mldsa::SIGNATURE_BYTES,
        SIGNATURE_BYTES - 1,
    ] {
        let mut changed = signature;
        changed[offset] ^= 1;
        assert!(verify(public, message, &changed).is_err());
    }
    // The ML-DSA component is bound to the composite label and cannot be reused
    // as a pure ML-DSA signature over the representative or the message.
    let (mldsa_key, mldsa_signature) = (
        &public[..mldsa::PUBLIC_KEY_BYTES],
        &signature[..mldsa::SIGNATURE_BYTES],
    );
    assert!(mldsa::verify(mldsa_key, &representative(message), &[], mldsa_signature).is_err());
    assert!(mldsa::verify(mldsa_key, message, &[], mldsa_signature).is_err());
    for (public, signature) in [
        (&public[1..], &signature[..]),
        (&[public.as_slice(), &[0]].concat()[..], &signature[..]),
        (&public[..], &signature[1..]),
        (&public[..], &[signature.as_slice(), &[0]].concat()[..]),
    ] {
        assert!(matches!(
            verify(public, message, signature),
            Err(Error::Length)
        ));
    }
}

#[test]
fn strict_ed25519_rejects_a_small_order_key_that_lax_verification_accepts() {
    use ed25519_dalek::Verifier as _;
    let key = key(9);
    let message = b"document";
    let signature = key.sign(message).unwrap();
    // The identity point with R = identity and S = 0 satisfies the cofactorless
    // equation for every message.
    let identity = [[1].as_slice(), &[0; 31]].concat();
    let forged = [identity.as_slice(), &[0; 32]].concat();
    let weak = VerifyingKey::try_from(identity.as_slice()).unwrap();
    assert!(
        weak.verify(message, &Signature::from_slice(&forged).unwrap())
            .is_ok()
    );
    let public = [&key.public_key()[..mldsa::PUBLIC_KEY_BYTES], &identity].concat();
    let signature = [&signature[..mldsa::SIGNATURE_BYTES], &forged].concat();
    assert!(matches!(
        verify(&public, message, &signature),
        Err(Error::Verification)
    ));
}

#[test]
fn hedged_signatures_differ_only_in_the_ml_dsa_component() {
    let key = key(7);
    let (first, second) = (key.sign(b"").unwrap(), key.sign(b"").unwrap());
    assert_ne!(
        first[..mldsa::SIGNATURE_BYTES],
        second[..mldsa::SIGNATURE_BYTES]
    );
    assert_eq!(
        first[mldsa::SIGNATURE_BYTES..],
        second[mldsa::SIGNATURE_BYTES..]
    );
    verify(key.public_key(), b"", &first).unwrap();
    verify(key.public_key(), b"", &second).unwrap();
}

#[test]
fn accepts_only_the_one_spki_encoding_of_a_composite_key() {
    let key = key(7);
    let encoded = key.public_key_spki();
    assert_eq!(public_key_from_spki(&encoded).unwrap(), key.public_key());
    // The outer sequence, the algorithm sequence, the object identifier and the bit string
    // each state the length of what follows them.
    assert_eq!(encoded.len(), 33 + PUBLIC_KEY_BYTES);
    assert_eq!(
        usize::from(u16::from_be_bytes([encoded[2], encoded[3]])),
        encoded.len() - 4
    );
    assert_eq!((encoded[5], encoded[7]), (22, 20));
    assert_eq!(
        usize::from(u16::from_be_bytes([encoded[30], encoded[31]])),
        1 + PUBLIC_KEY_BYTES
    );
    // The same key under the IETF composite of ML-DSA-65 with Ed25519, and under pure ML-DSA-87.
    let ietf = [
        hex::decode("30820a51300a06082b060105050706300382 0a4100".replace(' ', "")).unwrap(),
        key.public_key().to_vec(),
    ]
    .concat();
    assert!(matches!(public_key_from_spki(&ietf), Err(Error::PublicKey)));
    let pure = bytes(&vector().spki);
    assert!(public_key_from_spki(&pure).is_err());
    assert!(mldsa::public_key_from_spki(&encoded).is_err());
    for changed in 0..SPKI_PREFIX.len() {
        let mut other = encoded.clone();
        other[changed] ^= 1;
        assert!(public_key_from_spki(&other).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(matches!(
        public_key_from_spki(&trailing),
        Err(Error::Length)
    ));
    assert!(public_key_from_spki(&encoded[..encoded.len() - 1]).is_err());
}

#[test]
fn imports_rfc9881_example_mldsa87_public_key() {
    // Independent published encoding, not an output of our Go/Rust codecs:
    // https://www.rfc-editor.org/rfc/rfc9881.html#appendix-C.2
    let encoded = include_bytes!("../../../../tests/fixtures/rfc9881-mldsa87-spki.der");
    assert_eq!(encoded.len(), 2614);
    assert_eq!(mldsa::public_key_from_spki(encoded).unwrap().len(), 2592);
    assert!(mldsa::public_key_from_spki(&encoded[..2612]).is_err());
    // An ML-DSA-65 key keeps its own identifier and length.
    let mut other = encoded.to_vec();
    other[16] = 0x12;
    assert!(mldsa::public_key_from_spki(&other).is_err());
}

#[test]
fn pure_mldsa_and_rekor_submissions_match_independent_go_keys_and_signatures() {
    let v = vector();
    let key = mldsa::SigningKey::from_seed(&bytes(&v.seed).try_into().unwrap());
    assert_eq!(key.public_key().as_slice(), bytes(&v.public_key));
    assert_eq!(
        mldsa::public_key_from_spki(&bytes(&v.spki)).unwrap(),
        key.public_key()
    );
    // Transit signs Rekor submissions with Go's ECDSA, so a Go signature must log unchanged.
    let submission: Value = serde_json::from_str(
        &stogas_sigstore::prepare_document_submission(
            &bytes(&v.message),
            &bytes(&v.rekor_spki),
            &bytes(&v.rekor_signature),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        base64(&submission["hashedRekordRequestV002"]["signature"]["content"]),
        bytes(&v.rekor_signature)
    );
    let message = bytes(&v.message);
    for (context, expected) in [
        ("", &v.signature),
        (v.context.as_str(), &v.context_signature),
    ] {
        let signature = key
            .sign_with_randomness(&message, context.as_bytes(), &[0; 32])
            .unwrap();
        assert_eq!(signature.as_slice(), bytes(expected));
        mldsa::verify(key.public_key(), &message, context.as_bytes(), &signature).unwrap();
    }
    let signature = bytes(&v.signature);
    assert!(mldsa::verify(key.public_key(), &message, v.context.as_bytes(), &signature).is_err());
    assert!(matches!(
        mldsa::verify(key.public_key(), &message, &[3; 256], &signature),
        Err(Error::Context)
    ));
    assert!(matches!(key.sign(b"", &[3; 256]), Err(Error::Context)));
}
