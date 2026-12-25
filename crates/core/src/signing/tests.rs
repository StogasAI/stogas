use super::*;
use serde_json::{Value, json};
use std::sync::OnceLock;

fn fixture(name: &str) -> Value {
    let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map_or_else(Vec::new, |text| hex::decode(text).unwrap())
}

/// A signer whose secrets are all bytes of `seed`. The guest that produced the recorded samples
/// used 42.
pub fn signer(seed: u8) -> &'static SigningKey {
    static SIGNERS: [OnceLock<SigningKey>; 256] = [const { OnceLock::new() }; 256];
    SIGNERS[usize::from(seed)]
        .get_or_init(|| SigningKey::from_secrets(&[seed; SECRET_BYTES]).unwrap())
}

/// Every case of a test suite, with its group.
fn cases(suite: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    suite["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| {
            let tests = group["tests"].as_array().unwrap();
            tests.iter().map(move |case| (group, case))
        })
}

#[test]
fn mldsa_verification_matches_wycheproof() {
    let suite = fixture("wycheproof/mldsa_87_verify_test.json");
    let mut checked = 0;
    for (group, case) in cases(&suite) {
        // This module signs without a context, so cases with one do not apply.
        if !field(case, "ctx").is_empty() {
            continue;
        }
        let verified = mldsa::verify(
            &field(group, "publicKey"),
            &field(case, "msg"),
            &field(case, "sig"),
        );
        assert_eq!(verified.is_ok(), case["result"] == "valid", "{case}");
        checked += 1;
    }
    assert_eq!(checked, 234);
}

#[test]
fn mldsa_signing_matches_wycheproof() {
    let suite = fixture("wycheproof/mldsa_87_sign_seed_test.json");
    let mut checked = 0;
    for (group, case) in cases(&suite) {
        // The key type takes exactly 32 bytes of seed, and every message is signed whole and
        // without a context.
        let Ok(seed) = <[u8; mldsa::SEED_BYTES]>::try_from(field(group, "privateSeed")) else {
            continue;
        };
        if case.get("msg").is_none() || !field(case, "ctx").is_empty() {
            continue;
        }
        let key = mldsa::SigningKey::from_seed(&seed);
        assert_eq!(key.public_key().as_slice(), field(group, "publicKey"));
        let randomness = <[u8; 32]>::try_from(field(case, "rnd")).unwrap_or([0; 32]);
        let signature = key
            .sign_with_randomness(&field(case, "msg"), &randomness)
            .unwrap();
        assert_eq!(case["result"], "valid");
        assert_eq!(signature.as_slice(), field(case, "sig"), "{case}");
        checked += 1;
    }
    assert_eq!(checked, 72);
}

#[test]
fn ecdsa_matches_wycheproof_and_refuses_the_higher_s() {
    let suite = fixture("wycheproof/ecdsa_secp384r1_sha384_test.json");
    let (mut checked, mut accepted, mut higher) = (0, 0, 0);
    for (group, case) in cases(&suite) {
        let public = ecdsa_key(&field(&group["publicKey"], "uncompressed")).unwrap();
        let digest = Sha384::digest(field(case, "msg"));
        let der = field(case, "sig");
        let verified = ecdsa_signature(&der)
            .is_ok_and(|signature| public.verify_prehash(&digest, &signature).is_ok());
        checked += 1;
        if case["result"] != "valid" {
            assert!(!verified, "{case}");
            continue;
        }
        // A valid signature has a twin with the other s, and only the lower one passes.
        let parsed = ecdsa::Signature::from_der(&der).unwrap();
        let is_higher = bool::from(parsed.s().is_high());
        assert_eq!(verified, !is_higher, "{case}");
        public
            .verify_prehash(&digest, &parsed.normalize_s())
            .unwrap();
        accepted += usize::from(!is_higher);
        higher += usize::from(is_higher);
    }
    assert_eq!((checked, accepted, higher), (504, 105, 89));
}

#[test]
fn ed448_matches_wycheproof() {
    let suite = fixture("wycheproof/ed448_test.json");
    let mut checked = 0;
    for (group, case) in cases(&suite) {
        let public = ed448_key(&field(&group["publicKey"], "pk")).unwrap();
        let verified = ed448_signature(&field(case, "sig"))
            .is_ok_and(|signature| public.verify_raw(&signature, &field(case, "msg")).is_ok());
        assert_eq!(verified, case["result"] == "valid", "{case}");
        checked += 1;
    }
    assert_eq!(checked, 87);
}

#[test]
fn ed448_keys_have_one_encoding() {
    let public = *signer(7).public_key().ed448.as_bytes();
    assert_eq!(
        ed448_key(&public).unwrap().as_bytes().as_slice(),
        &public[..]
    );
    // The seven bits beside the sign are zero.
    for bit in 0..7 {
        let mut other = public;
        other[56] ^= 1 << bit;
        assert!(ed448_key(&other).is_err(), "bit {bit}");
    }
    // The field's prime is 2^448 - 2^224 - 1. The coordinates 0, 1 and p - 1 belong to points of
    // small order, and p, p + 1 and beyond are other encodings of small coordinates.
    let prime: Vec<u8> = (0..56)
        .map(|index| if index == 28 { 0xfe } else { 0xff })
        .collect();
    for (low, prime) in [(0_u8, false), (1, false), (0, true)]
        .into_iter()
        .chain((1..=40).map(|low| (low, true)))
        .map(|(low, add)| (low, if add { prime.clone() } else { vec![0; 56] }))
    {
        let mut encoded = prime;
        let mut carry = low;
        for byte in &mut encoded {
            let (sum, overflow) = byte.overflowing_add(carry);
            *byte = sum;
            carry = u8::from(overflow);
        }
        for sign in [0, 0x80] {
            let point = [encoded.as_slice(), &[sign]].concat();
            assert!(ed448_key(&point).is_err(), "{}", hex::encode(point));
        }
    }
}

#[test]
fn slhdsa_matches_the_vectors_of_nist() {
    let suite = fixture("slhdsa-sha2-256s.json");
    for vector in suite["keys"].as_array().unwrap() {
        let seeds = field(vector, "seeds");
        let key: slh_dsa::SigningKey<Sha2_256s> =
            slh_dsa::SigningKey::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]);
        assert_eq!(
            key.as_ref().to_bytes().as_slice(),
            field(vector, "public_key")
        );
    }
    for vector in suite["signatures"].as_array().unwrap() {
        let key =
            slh_dsa::SigningKey::<Sha2_256s>::try_from(field(vector, "private_key").as_slice())
                .unwrap();
        let randomness = Some(field(vector, "randomness")).filter(|bytes| !bytes.is_empty());
        let message = field(vector, "message");
        let signature = key
            .try_sign_with_context(&message, &[], randomness.as_deref())
            .unwrap();
        assert_eq!(
            sha2::Sha512::digest(signature.to_bytes()).as_slice(),
            field(vector, "signature_sha512")
        );
        key.as_ref()
            .try_verify_with_context(&message, &[], &signature)
            .unwrap();
    }
}

#[test]
fn openssl_makes_the_same_keys_and_signatures() {
    let vector = fixture("signature-openssl-v1.json");
    let key = SigningKey::from_secrets(&field(&vector, "secrets").try_into().unwrap()).unwrap();
    assert_eq!(json!(key.public_key()), vector["public_key"]);
    let signature = Signature::deserialize(&vector["signature"]).unwrap();
    assert_eq!(json!(signature), vector["signature"]);
    let message = vector["message"].as_str().unwrap().as_bytes();
    key.public_key()
        .verify_lasting(message, &signature)
        .unwrap();
}

#[test]
fn every_part_must_verify_under_its_own_key() {
    let (key, other) = (signer(7), signer(8));
    let public = key.public_key();
    let message = b"document";
    let signature = key.sign_lasting(message).unwrap();
    public.verify_lasting(message, &signature).unwrap();
    assert!(public.verify(b"another document", &signature).is_err());
    assert!(!public.overlaps(other.public_key()) && public.overlaps(public));
    // Without its SLH-DSA part it still verifies, but not as a lasting record.
    let short = signature.without_slhdsa();
    assert!(signature.is_lasting() && !short.is_lasting());
    public.verify(message, &short).unwrap();
    assert!(matches!(
        public.verify_lasting(message, &short),
        Err(Error::Verification)
    ));
    // Each part replaced by the other signer's, whose own key accepts it.
    let foreign = other.sign_lasting(message).unwrap();
    for part in ["mldsa87", "ecdsa_p384", "ed448", "slhdsa_sha2_256s"] {
        let mut mixed = json!(signature);
        mixed[part] = json!(foreign)[part].clone();
        let mixed = Signature::deserialize(mixed).unwrap();
        assert!(
            matches!(public.verify(message, &mixed), Err(Error::Verification)),
            "{part}"
        );
        let mut keys = json!(public);
        keys[part] = json!(other.public_key())[part].clone();
        let keys = PublicKey::deserialize(keys).unwrap();
        assert!(keys.verify(message, &signature).is_err(), "{part}");
        assert!(keys.verify(message, &mixed).is_ok(), "{part}");
        assert!(keys.overlaps(public) && keys.overlaps(other.public_key()));
    }
    // A bit of each region of each part.
    let mut bytes = signature.to_bytes();
    for offset in [0, 100, 3000, 4626, 4627, 4675, 4722, 4723, 4779, 4780, 4835] {
        bytes[offset] ^= 1;
        assert!(
            Signature::from_bytes(&bytes)
                .and_then(|changed| public.verify(message, &changed))
                .is_err(),
            "{offset}"
        );
        bytes[offset] ^= 1;
    }
    assert_eq!(Signature::from_bytes(&bytes).unwrap(), short);
    // The randomizer, the few-time trees and the layers of the hypertree.
    for offset in [0, 32, 11_300, 11_328, 20_000, SLHDSA_SIGNATURE_BYTES - 1] {
        let mut changed = signature.clone();
        changed.slhdsa_sha2_256s.as_mut().unwrap()[offset] ^= 1;
        assert!(public.verify(message, &changed).is_err(), "{offset}");
    }
}

type Edit = fn(&str) -> Value;

#[test]
fn json_has_one_encoding() {
    let key = signer(9);
    let signature = json!(key.sign_lasting(b"document").unwrap());
    let public = json!(key.public_key());
    assert_eq!(
        json!(Signature::deserialize(&signature).unwrap()),
        signature
    );
    assert_eq!(json!(PublicKey::deserialize(&public).unwrap()), public);
    let parts = ["mldsa87", "ecdsa_p384", "ed448", "slhdsa_sha2_256s"];
    let edits: [(&str, Edit); 7] = [
        ("another alphabet", |text| {
            json!(text.replace(['+', '/'], "-").replace("==", "="))
        }),
        ("a line break", |text| json!(format!("{text}\n"))),
        ("one byte more", |text| {
            let mut bytes = STANDARD.decode(text).unwrap();
            bytes.push(0);
            json!(STANDARD.encode(bytes))
        }),
        ("one byte less", |text| {
            let mut bytes = STANDARD.decode(text).unwrap();
            bytes.pop();
            json!(STANDARD.encode(bytes))
        }),
        ("nothing", |_| json!("")),
        ("null", |_| Value::Null),
        ("a number", |_| json!(1)),
    ];
    for part in parts {
        for (name, edit) in edits {
            // The SLH-DSA part may be absent, and null says the same.
            let absent = part == "slhdsa_sha2_256s" && name == "null";
            let mut changed = signature.clone();
            changed[part] = edit(signature[part].as_str().unwrap());
            // The edit may leave text without the replaced characters as it was.
            let refused = changed[part] != signature[part] && !absent;
            assert_eq!(
                Signature::deserialize(&changed).is_err(),
                refused,
                "{name} in the signature's {part}"
            );
            let mut changed = public.clone();
            changed[part] = edit(public[part].as_str().unwrap());
            assert_eq!(
                PublicKey::deserialize(&changed).is_err(),
                changed[part] != public[part],
                "{name} in the key's {part}"
            );
        }
        let mut without = public.clone();
        without.as_object_mut().unwrap().remove(part);
        assert!(PublicKey::deserialize(&without).is_err());
        let mut without = signature.clone();
        without.as_object_mut().unwrap().remove(part);
        assert_eq!(
            Signature::deserialize(&without).is_err(),
            part != "slhdsa_sha2_256s"
        );
        // A key of another algorithm.
        let mut swapped = public.clone();
        swapped[part] = public[if part == "ed448" { "mldsa87" } else { "ed448" }].clone();
        assert!(PublicKey::deserialize(&swapped).is_err());
    }
    for extra in ["key_id", "ecdsa_p521"] {
        let mut changed = signature.clone();
        changed[extra] = json!("name");
        assert!(Signature::deserialize(&changed).is_err(), "{extra}");
        let mut changed = public.clone();
        changed[extra] = json!("name");
        assert!(PublicKey::deserialize(&changed).is_err(), "{extra}");
    }
}

#[test]
fn ecdsa_has_one_accepted_signature_and_one_key_encoding() {
    let key = signer(9);
    let message = b"document";
    let signature = key.sign(message).unwrap();
    // The other s verifies as plain ECDSA, and no encoding here accepts it.
    let (r, s) = signature.ecdsa_p384.split_scalars();
    let higher = ecdsa::Signature::from_scalars(r, -*s).unwrap();
    key.public_key()
        .ecdsa_p384
        .verify_prehash(&Sha384::digest(message), &higher)
        .unwrap();
    let mut encoded = json!(signature);
    encoded["ecdsa_p384"] = json!(STANDARD.encode(higher.to_der()));
    assert!(Signature::deserialize(&encoded).is_err());
    let mut bytes = signature.to_bytes();
    bytes[mldsa::SIGNATURE_BYTES..][..ECDSA_SIGNATURE_BYTES].copy_from_slice(&higher.to_bytes());
    assert!(matches!(
        Signature::from_bytes(&bytes),
        Err(Error::Encoding)
    ));
    // Zero and values beyond the order.
    for value in [0, 0xff] {
        bytes[mldsa::SIGNATURE_BYTES..][..ECDSA_SIGNATURE_BYTES].fill(value);
        assert!(Signature::from_bytes(&bytes).is_err());
    }
    // The compressed form of the same point is not this key's encoding.
    let point = key.public_key().ecdsa_p384.to_sec1_point(true);
    assert!(ecdsa_key(point.as_bytes()).is_err());
    let mut off_curve = key
        .public_key()
        .ecdsa_p384
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    off_curve[96] ^= 1;
    assert!(ecdsa_key(&off_curve).is_err());
    for scalar in [0, 0xff] {
        let mut secrets = [1; SECRET_BYTES];
        secrets[32..80].fill(scalar);
        assert!(matches!(
            SigningKey::from_secrets(&secrets),
            Err(Error::Secret)
        ));
    }
}

#[test]
fn signatures_take_fresh_randomness() {
    let key = signer(7);
    let (first, second) = (
        key.sign_lasting(b"").unwrap(),
        key.sign_lasting(b"").unwrap(),
    );
    assert_ne!(first.mldsa87, second.mldsa87);
    assert_ne!(first.ecdsa_p384, second.ecdsa_p384);
    assert_ne!(first.slhdsa_sha2_256s, second.slhdsa_sha2_256s);
    // RFC 8032 derives everything from the key and the message.
    assert_eq!(first.ed448, second.ed448);
    key.public_key().verify_lasting(b"", &first).unwrap();
    key.public_key().verify_lasting(b"", &second).unwrap();
}

/// A broken random source that gives the same bytes each time.
struct Stuck;

impl getrandom::rand_core::TryRng for Stuck {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        bytes.fill(0);
        Ok(())
    }
}

impl getrandom::rand_core::TryCryptoRng for Stuck {}

#[test]
fn a_stuck_random_source_repeats_no_secret_number() {
    let key = signer(7);
    // Two signatures with the same `r` come from the same secret number and reveal the key.
    let r = |message: &[u8]| {
        let signature: ecdsa::Signature = key
            .ecdsa_p384
            .sign_prehash_with_rng(&mut Stuck, &Sha384::digest(message))
            .unwrap();
        key.public_key()
            .ecdsa_p384
            .verify_prehash(&Sha384::digest(message), &signature)
            .unwrap();
        signature.r().to_bytes()
    };
    assert_ne!(r(b"first"), r(b"second"));
    // Ed448 encodes its point first, from the key and the message alone.
    let point = |message: &[u8]| *key.ed448.sign_raw(message).r_bytes();
    assert_ne!(point(b"first"), point(b"second"));
}

#[test]
fn a_faulty_signer_gives_no_lasting_signature() {
    let secrets = [7; SECRET_BYTES];
    let faults: [fn(&mut SigningKey, SigningKey); 4] = [
        |key, other| key.mldsa87 = other.mldsa87,
        |key, other| key.ecdsa_p384 = other.ecdsa_p384,
        |key, other| key.ed448 = other.ed448,
        |key, other| key.slhdsa_sha2_256s = other.slhdsa_sha2_256s,
    ];
    for (part, fault) in faults.into_iter().enumerate() {
        let mut key = SigningKey::from_secrets(&secrets).unwrap();
        let mut changed = secrets;
        // The first byte of each algorithm's secret.
        changed[[0, 32, 80, 137][part]] ^= 1;
        fault(&mut key, SigningKey::from_secrets(&changed).unwrap());
        assert!(
            matches!(key.sign_lasting(b"document"), Err(Error::Verification)),
            "{part}"
        );
    }
}

#[test]
fn joins_the_parts_of_remote_signers() {
    let key = signer(7);
    let public = key.public_key();
    let message = b"document";
    let signature = key.sign_lasting(message).unwrap();
    let join = |ecdsa: &ecdsa::Signature, message: &[u8]| {
        public.join(
            message,
            signature.mldsa87.as_slice(),
            ecdsa.to_der().as_bytes(),
            &signature.ed448.to_bytes(),
            signature.slhdsa_sha2_256s.as_ref().unwrap().as_slice(),
        )
    };
    // A remote signer returns either s, and the joined signature holds the lower one.
    let (r, s) = signature.ecdsa_p384.split_scalars();
    let higher = ecdsa::Signature::from_scalars(r, -*s).unwrap();
    for ecdsa in [&signature.ecdsa_p384, &higher] {
        assert_eq!(join(ecdsa, message).unwrap(), signature);
    }
    assert!(matches!(
        join(&higher, b"another document"),
        Err(Error::Verification)
    ));
    for lengths in [[4626, 114, 29_792], [4627, 113, 29_792], [4627, 114, 0]] {
        assert!(matches!(
            public.join(
                message,
                &signature.mldsa87[..lengths[0]],
                signature.ecdsa_p384.to_der().as_bytes(),
                &signature.ed448.to_bytes()[..lengths[1]],
                &signature.slhdsa_sha2_256s.as_ref().unwrap()[..lengths[2]],
            ),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn imports_the_mldsa_key_of_rfc_9881() {
    // https://www.rfc-editor.org/rfc/rfc9881.html#appendix-C.2
    let encoded = fixture_bytes("rfc9881-mldsa87-spki.der");
    assert_eq!(encoded.len(), 2614);
    assert_eq!(mldsa::public_key_from_spki(&encoded).unwrap().len(), 2592);
    assert!(mldsa::public_key_from_spki(&encoded[..2613]).is_err());
    assert!(mldsa::public_key_from_spki(&[encoded.as_slice(), &[0]].concat()).is_err());
    // An ML-DSA-65 key keeps its own identifier and length.
    let mut other = encoded;
    other[16] = 0x12;
    assert!(mldsa::public_key_from_spki(&other).is_err());
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
