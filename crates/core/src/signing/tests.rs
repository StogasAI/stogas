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

/// A gateway's signer whose secrets are all bytes of `seed`. The guest that produced the recorded
/// samples used 42.
pub fn signer(seed: u8) -> &'static SigningKey {
    static SIGNERS: [OnceLock<SigningKey>; 256] = [const { OnceLock::new() }; 256];
    SIGNERS[usize::from(seed)]
        .get_or_init(|| SigningKey::from_secrets(&[seed; SECRET_BYTES]).unwrap())
}

/// A signer like the root and online keys, whose fourth part is SLH-DSA. Their own signer is
/// outside this repository.
pub struct StoredKey {
    first: FirstKeys,
    slhdsa_sha2_256s: slh_dsa::SigningKey<Sha2_256s>,
    public: PublicKey,
}

/// The secrets of the first three keys, then SLH-DSA's two secret seeds and its public one.
const STORED_SECRET_BYTES: usize = FIRST_SECRET_BYTES + 96;

impl StoredKey {
    fn from_secrets(secrets: &[u8; STORED_SECRET_BYTES]) -> Self {
        let (first, seeds) = secrets.split_at(FIRST_SECRET_BYTES);
        let first = FirstKeys::from_secrets(first.try_into().unwrap()).unwrap();
        let slhdsa_sha2_256s: slh_dsa::SigningKey<Sha2_256s> =
            slh_dsa::SigningKey::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]);
        let key = HashKey::SlhDsa(slhdsa_sha2_256s.as_ref().to_bytes().into());
        Self {
            public: first.public_key(key),
            first,
            slhdsa_sha2_256s,
        }
    }

    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.first.sign(message).unwrap()
    }

    pub fn sign_lasting(&self, message: &[u8]) -> Signature {
        let part = self
            .slhdsa_sha2_256s
            .try_sign_with_context(message, &[], None)
            .unwrap();
        Signature {
            hashes: Some(HashSignature::SlhDsa(boxed(&part.to_bytes()).unwrap())),
            ..self.sign(message)
        }
    }
}

/// A stored signer whose secrets are all bytes of `seed`.
pub fn stored(seed: u8) -> &'static StoredKey {
    static SIGNERS: [OnceLock<StoredKey>; 256] = [const { OnceLock::new() }; 256];
    SIGNERS[usize::from(seed)].get_or_init(|| StoredKey::from_secrets(&[seed; STORED_SECRET_BYTES]))
}

type Sign = Box<dyn Fn(&[u8]) -> Signature>;

/// A gateway's signer and a stored one, which share the first three keys: the name of the fourth
/// part, the public key, and what signs with all four.
fn signers(seed: u8) -> [(&'static str, &'static PublicKey, Sign); 2] {
    let (gateway, stored) = (signer(seed), stored(seed));
    [
        (
            "hss_lms",
            gateway.public_key(),
            Box::new(|message| gateway.sign_lasting(message).unwrap()),
        ),
        (
            "slhdsa_sha2_256s",
            stored.public_key(),
            Box::new(|message| stored.sign_lasting(message)),
        ),
    ]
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
    let key = StoredKey::from_secrets(&field(&vector, "secrets").try_into().unwrap());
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
    let message = b"document";
    for ((last, public, sign), (_, other, sign_other)) in signers(7).into_iter().zip(signers(8)) {
        let signature = sign(message);
        public.verify_lasting(message, &signature).unwrap();
        assert!(public.verify(b"another document", &signature).is_err());
        assert!(!public.overlaps(other) && public.overlaps(public));
        // Without its fourth part it still verifies, but not as a lasting record.
        let short = signature.without_hashes();
        assert!(signature.is_lasting() && !short.is_lasting());
        public.verify(message, &short).unwrap();
        assert!(matches!(
            public.verify_lasting(message, &short),
            Err(Error::Verification)
        ));
        // Each part replaced by the other signer's, whose own key accepts it.
        let foreign = sign_other(message);
        for part in ["mldsa87", "ecdsa_p384", "ed448", last] {
            let mut mixed = json!(signature);
            mixed[part] = json!(foreign)[part].clone();
            let mixed = Signature::deserialize(mixed).unwrap();
            assert!(
                matches!(public.verify(message, &mixed), Err(Error::Verification)),
                "{part}"
            );
            let mut keys = json!(public);
            keys[part] = json!(other)[part].clone();
            let keys = PublicKey::deserialize(keys).unwrap();
            assert!(keys.verify(message, &signature).is_err(), "{part}");
            assert!(keys.verify(message, &mixed).is_ok(), "{part}");
            assert!(keys.overlaps(public) && keys.overlaps(other));
        }
        // A bit of each region of the first three parts.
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
        // And of the fourth: SLH-DSA's randomizer, few-time trees and layers, and each of the
        // three trees of HSS/LMS.
        let part = STANDARD
            .decode(json!(signature)[last].as_str().unwrap())
            .unwrap();
        for tenth in 0..=10 {
            let mut changed = part.clone();
            changed[tenth * (part.len() - 1) / 10] ^= 1;
            let mut document = json!(signature);
            document[last] = json!(STANDARD.encode(changed));
            let changed = Signature::deserialize(document).unwrap();
            assert!(public.verify(message, &changed).is_err(), "{last} {tenth}");
        }
    }
}

#[test]
fn the_fourth_part_has_the_kind_of_its_key() {
    let message = b"document";
    let [(_, gateway, sign), (_, stored, sign_stored)] = signers(7);
    let (counted, stateless) = (sign(message), sign_stored(message));
    // Both signers hold the same first three keys, so only the kind differs.
    gateway
        .verify(message, &stateless.without_hashes())
        .unwrap();
    stored.verify(message, &counted.without_hashes()).unwrap();
    for (key, signature) in [(gateway, &stateless), (stored, &counted)] {
        assert!(matches!(
            key.verify(message, signature),
            Err(Error::Verification)
        ));
        assert!(matches!(
            key.verify_lasting(message, signature),
            Err(Error::Verification)
        ));
    }
    // A key has one kind, and a signature at most one.
    let mut key = json!(gateway);
    key["slhdsa_sha2_256s"] = json!(stored)["slhdsa_sha2_256s"].clone();
    assert!(PublicKey::deserialize(&key).is_err());
    let mut signature = json!(counted);
    signature["slhdsa_sha2_256s"] = json!(stateless)["slhdsa_sha2_256s"].clone();
    assert!(Signature::deserialize(&signature).is_err());
}

#[test]
fn concurrent_signatures_use_different_one_time_keys() {
    let key = &SigningKey::from_secrets(&[11; SECRET_BYTES]).unwrap();
    let used = &std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for thread in 0..8_u8 {
            scope.spawn(move || {
                for number in 0..25 {
                    let message = [thread, number];
                    let signature = key.sign_lasting(&message).unwrap();
                    key.public_key()
                        .verify_lasting(&message, &signature)
                        .unwrap();
                    let Some(HashSignature::HssLms(part)) = signature.hashes else {
                        panic!("a gateway signs with HSS/LMS");
                    };
                    // The signature of the lowest tree comes last and starts with its leaf.
                    let lowest = 4 + 4 + (1 + 67 + 15) * 32 + 4;
                    let leaf: [u8; 4] = part[part.len() - lowest..][..4].try_into().unwrap();
                    used.lock().unwrap().push(leaf);
                }
            });
        }
    });
    let mut leaves = used.lock().unwrap().clone();
    leaves.sort_unstable();
    assert_eq!(
        leaves,
        (0..200_u32).map(u32::to_be_bytes).collect::<Vec<_>>()
    );
}

type Edit = fn(&str) -> Value;

#[test]
fn json_has_one_encoding() {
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
    for (last, public, sign) in signers(9) {
        let signature = json!(sign(b"document"));
        let public = json!(public);
        assert_eq!(
            json!(Signature::deserialize(&signature).unwrap()),
            signature
        );
        assert_eq!(json!(PublicKey::deserialize(&public).unwrap()), public);
        for part in ["mldsa87", "ecdsa_p384", "ed448", last] {
            for (name, edit) in edits {
                // A signature's fourth part may be absent, and null says the same.
                let absent = part == last && name == "null";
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
            assert_eq!(Signature::deserialize(&without).is_err(), part != last);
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
    // Each takes a one-time key of its own.
    assert_ne!(first.hashes, second.hashes);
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
            .first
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
    let point = |message: &[u8]| *key.first.ed448.sign_raw(message).r_bytes();
    assert_ne!(point(b"first"), point(b"second"));
}

#[test]
fn joins_the_parts_of_remote_signers() {
    let key = stored(7);
    let public = key.public_key();
    let message = b"document";
    let signature = key.sign_lasting(message);
    let Some(HashSignature::SlhDsa(slhdsa)) = &signature.hashes else {
        panic!("a stored key signs with SLH-DSA");
    };
    let join = |ecdsa: &ecdsa::Signature, message: &[u8]| {
        public.join(
            message,
            signature.mldsa87.as_slice(),
            ecdsa.to_der().as_bytes(),
            &signature.ed448.to_bytes(),
            slhdsa.as_slice(),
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
                &slhdsa[..lengths[2]],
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
