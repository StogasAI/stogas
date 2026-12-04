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
    SigningKey::from_secrets(&[seed; SEED_BYTES], &[seed; ECDSA_SECRET_BYTES]).unwrap()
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
fn ecdsa_matches_every_wycheproof_case_and_refuses_the_higher_s() {
    use p384::elliptic_curve::scalar::IsHigh as _;
    let suite = wycheproof("ecdsa_secp384r1_sha384_test.json");
    let (mut cases, mut accepted, mut high) = (0, 0, 0);
    for group in suite["testGroups"].as_array().unwrap() {
        let public = bytes(group["publicKey"]["uncompressed"].as_str().unwrap());
        for case in group["tests"].as_array().unwrap() {
            let digest = Sha384::digest(field(case, "msg"));
            let signature = field(case, "sig");
            let verified = verify_ecdsa(&public, &digest, &signature).is_ok();
            cases += 1;
            if case["result"] != "valid" {
                assert!(!verified, "{case}");
                continue;
            }
            // A valid signature has a twin with the other s. Only the lower one passes, so a
            // signature that verifies cannot be rewritten into another that does.
            let parsed = p384::ecdsa::Signature::from_der(&signature).unwrap();
            let lower = parsed.normalize_s().to_der();
            assert_eq!(verified, !bool::from(parsed.s().is_high()), "{case}");
            verify_ecdsa(&public, &digest, lower.as_bytes()).unwrap();
            accepted += usize::from(verified);
            high += usize::from(!verified);
        }
    }
    assert_eq!((cases, accepted + high), (504, 194));
    assert!(accepted > 0 && high > 0);
}

#[test]
fn remote_signing_input_matches_separate_openbao_transit_keys() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/mldsa87-ecdsa-p384-remote-v1.json"
    ))
    .unwrap();
    let spki = base64(&fixture["public_key"]);
    let key = public_key_from_spki(&spki).unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let message = base64(&vector["message"]);
        let input = remote_signing_input(key, &message).unwrap();
        assert_eq!(input.mldsa_mu.as_slice(), base64(&vector["mldsa_mu"]));
        assert_eq!(
            input.ecdsa_digest.as_slice(),
            base64(&vector["ecdsa_digest"])
        );
        // Transit returns either s, and the joined signature holds the lower one.
        let (mldsa, ecdsa) = (
            base64(&vector["mldsa_signature"]),
            base64(&vector["ecdsa_signature"]),
        );
        let signature = join_remote_signature(key, &message, &mldsa, &ecdsa).unwrap();
        assert_eq!(signature, base64(&vector["signature"]));
        verify(key, &message, &signature).unwrap();
        assert!(matches!(
            join_remote_signature(key, b"another message", &mldsa, &ecdsa),
            Err(Error::Verification)
        ));
        assert!(matches!(
            join_remote_signature(key, &message, &mldsa[1..], &ecdsa),
            Err(Error::Length)
        ));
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
    assert_eq!(signature_length(&signature), Some(signature.len()));
    verify(public, message, &signature).unwrap();
    assert!(verify(public, b"another document", &signature).is_err());
    let foreign = other.sign(message).unwrap();
    let mldsa_swapped = [
        &foreign[..mldsa::SIGNATURE_BYTES],
        &signature[mldsa::SIGNATURE_BYTES..],
    ]
    .concat();
    let ecdsa_swapped = [
        &signature[..mldsa::SIGNATURE_BYTES],
        &foreign[mldsa::SIGNATURE_BYTES..],
    ]
    .concat();
    let mut mixed_key = *public;
    mixed_key[mldsa::PUBLIC_KEY_BYTES..]
        .copy_from_slice(&other.public_key()[mldsa::PUBLIC_KEY_BYTES..]);
    for (public, signature) in [
        (public, &mldsa_swapped),
        (public, &ecdsa_swapped),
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
        mldsa::SIGNATURE_BYTES + 1,
        signature.len() - 1,
    ] {
        let mut changed = signature.clone();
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
        (&public[..], &signature[..mldsa::SIGNATURE_BYTES]),
        (&public[..], &vec![0; MAX_SIGNATURE_BYTES + 1][..]),
    ] {
        assert!(matches!(
            verify(public, message, signature),
            Err(Error::Length)
        ));
    }
}

#[test]
fn the_ecdsa_part_has_one_accepted_encoding() {
    use p384::elliptic_curve::scalar::IsHigh as _;
    let key = key(9);
    let message = b"document";
    let signature = key.sign(message).unwrap();
    let (mldsa_part, ecdsa_part) = signature.split_at(mldsa::SIGNATURE_BYTES);
    let parsed = p384::ecdsa::Signature::from_der(ecdsa_part).unwrap();
    assert!(!bool::from(parsed.s().is_high()));
    // The other s verifies as plain ECDSA, and the composite refuses it.
    let (r, s) = parsed.split_scalars();
    let higher = p384::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    assert!(bool::from(higher.s().is_high()));
    let twin = [mldsa_part, higher.to_der().as_bytes()].concat();
    assert!(matches!(
        verify(key.public_key(), message, &twin),
        Err(Error::Verification)
    ));
    assert_eq!(
        join_remote_signature(
            key.public_key(),
            message,
            mldsa_part,
            higher.to_der().as_bytes()
        )
        .unwrap(),
        signature
    );
    // A byte after the signature, and the two integers without their sequence.
    let trailing = [signature.as_slice(), &[0]].concat();
    assert!(verify(key.public_key(), message, &trailing).is_err());
    let raw = [mldsa_part, parsed.to_bytes().as_slice()].concat();
    assert!(verify(key.public_key(), message, &raw).is_err());
    assert_eq!(signature_length(&trailing), Some(signature.len()));
    assert_eq!(signature_length(&signature[..signature.len() - 1]), None);
    assert_eq!(signature_length(&raw), None);
    // The compressed form of the same point is not this algorithm's key.
    let point =
        p384::PublicKey::from_sec1_bytes(&key.public_key()[mldsa::PUBLIC_KEY_BYTES..]).unwrap();
    let compressed = p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&point, true);
    let digest = Sha384::digest(representative(message));
    assert!(verify_ecdsa(compressed.as_bytes(), &digest, ecdsa_part).is_err());
    assert!(matches!(
        SigningKey::from_secrets(&[1; 32], &[0; 48]),
        Err(Error::Secret)
    ));
    assert!(matches!(
        SigningKey::from_secrets(&[1; 32], &[0xff; 48]),
        Err(Error::Secret)
    ));
}

#[test]
fn hedged_signatures_differ_in_both_components() {
    let key = key(7);
    let (first, second) = (key.sign(b"").unwrap(), key.sign(b"").unwrap());
    assert_ne!(
        first[..mldsa::SIGNATURE_BYTES],
        second[..mldsa::SIGNATURE_BYTES]
    );
    assert_ne!(
        first[mldsa::SIGNATURE_BYTES..],
        second[mldsa::SIGNATURE_BYTES..]
    );
    verify(key.public_key(), b"", &first).unwrap();
    verify(key.public_key(), b"", &second).unwrap();
}

#[test]
fn verifies_the_rfc_10073_example_key_and_signature() {
    // https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E, id-MLDSA87-ECDSA-P384-SHA512.
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/rfc10073-mldsa87-ecdsa-p384.json"
    ))
    .unwrap();
    let (public, message, signature) = (
        base64(&vector["pk"]),
        base64(&vector["m"]),
        base64(&vector["s"]),
    );
    assert_eq!(public.len(), PUBLIC_KEY_BYTES);
    // The RFC's signer wrote the s that it computed. This verifier takes the lower one, which
    // every RFC 10073 verifier also accepts.
    let (mldsa_part, ecdsa_part) = signature.split_at(mldsa::SIGNATURE_BYTES);
    let lower = p384::ecdsa::Signature::from_der(ecdsa_part)
        .unwrap()
        .normalize_s();
    verify(
        &public,
        &message,
        &[mldsa_part, lower.to_der().as_bytes()].concat(),
    )
    .unwrap();
    // The signature with the RFC's other context does not verify with the empty one.
    assert!(verify(&public, &message, &base64(&vector["sWithContext"])).is_err());
    // The certificate holds the key in the same SubjectPublicKeyInfo that this module writes.
    let certificate = base64(&vector["x5c"]);
    let spki = [SPKI_PREFIX.as_slice(), &public].concat();
    assert!(certificate.windows(spki.len()).any(|window| window == spki));
    assert_eq!(public_key_from_spki(&spki).unwrap().as_slice(), public);
    // The private key is the ML-DSA seed, then RFC 5915's ECPrivateKey, whose scalar is the
    // 48 bytes after its 7-byte header.
    let private = base64(&vector["sk"]);
    let key = SigningKey::from_secrets(
        private[..32].try_into().unwrap(),
        private[32 + 7..32 + 7 + 48].try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(key.public_key().as_slice(), public);
}

#[test]
fn accepts_only_the_spki_encoding_of_this_composite_key() {
    let key = key(7);
    let encoded = key.public_key_spki();
    assert_eq!(public_key_from_spki(&encoded).unwrap(), key.public_key());
    assert_eq!(encoded.len(), SPKI_PREFIX.len() + PUBLIC_KEY_BYTES);
    // The same key under RFC 10073's P-521 pair, and under pure ML-DSA-87.
    let mut p521 = encoded.clone();
    p521[15] = 54;
    assert!(matches!(public_key_from_spki(&p521), Err(Error::PublicKey)));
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
    assert!(public_key_from_spki(&trailing).is_err());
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
