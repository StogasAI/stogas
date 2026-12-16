use super::*;
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem1024};

fn cases(name: &str) -> Vec<serde_json::Value> {
    let source = match name {
        "keygen" => include_str!(
            "../../../../../../tests/fixtures/wycheproof/mlkem_1024_keygen_seed_test.json"
        ),
        "encap" => {
            include_str!("../../../../../../tests/fixtures/wycheproof/mlkem_1024_encaps_test.json")
        }
        "decap" => include_str!("../../../../../../tests/fixtures/wycheproof/mlkem_1024_test.json"),
        "ecdh" => include_str!(
            "../../../../../../tests/fixtures/wycheproof/ecdh_secp384r1_ecpoint_test.json"
        ),
        _ => unreachable!(),
    };
    let value: serde_json::Value = serde_json::from_str(source).unwrap();
    value["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["tests"].as_array().unwrap().iter().cloned())
        .collect()
}
fn bytes(case: &serde_json::Value, name: &str) -> Vec<u8> {
    hex::decode(case[name].as_str().unwrap()).unwrap()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn full_mlkem_matches_independent_rustcrypto_and_every_ciphertext_mutation() {
    for counter in 0..32u8 {
        let seed = Zeroizing::new([counter; 32]);
        let coins = [counter.wrapping_add(1); 32];
        let key = KeyPair::from_seed(Suite::P384MlKem1024, &seed);
        let material = expand::<112>(Suite::P384MlKem1024, None, seed.as_ref(), b":KeyGeneration");
        let kem_seed: [u8; 64] = material[48..].try_into().unwrap();
        let reference = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(kem_seed.into());
        assert_eq!(
            &key.public.0[POINT_BYTES..],
            reference.encapsulation_key().to_bytes().as_slice()
        );
        let (ciphertext, secret) = key.public.encapsulate(coins).unwrap();
        let (expected_ct, expected_secret) = reference
            .encapsulation_key()
            .encapsulate_deterministic(&coins.into());
        assert_eq!(ciphertext.as_slice(), expected_ct.as_slice());
        assert_eq!(secret.as_slice(), expected_secret.as_slice());
        assert_eq!(key.decapsulate(&ciphertext), secret);
        if counter == 0 {
            for index in 0..CIPHERTEXT_BYTES {
                let mut changed = expected_ct;
                changed[index] ^= 1;
                assert_eq!(
                    key.decapsulate(&changed.as_slice().try_into().unwrap())
                        .as_slice(),
                    reference.decapsulate(&changed).as_slice()
                );
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn wycheproof_full_mlkem_seed_encapsulation_decapsulation_and_implicit_rejection() {
    let valid_dh = KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([3; 32])).public;
    for case in cases("keygen") {
        let pair = kem::generate_key_pair(bytes(&case, "seed").try_into().unwrap());
        assert_eq!(pair.sk().as_slice(), bytes(&case, "dk"), "{}", case["tcId"]);
        assert_eq!(pair.pk().as_slice(), bytes(&case, "ek"), "{}", case["tcId"]);
    }
    for case in cases("encap") {
        let ek = bytes(&case, "ek");
        if ek.len() != 1568 {
            assert_eq!(case["result"], "invalid");
            continue;
        }
        let mut public = valid_dh.clone();
        public.0[POINT_BYTES..].copy_from_slice(&ek);
        if case["result"] == "invalid" {
            assert!(public.validate().is_err(), "{}", case["tcId"]);
            continue;
        }
        public.validate().unwrap();
        let (ct, secret) = public
            .encapsulate(bytes(&case, "m").try_into().unwrap())
            .unwrap();
        assert_eq!(ct.as_slice(), bytes(&case, "c"), "{}", case["tcId"]);
        assert_eq!(secret.as_slice(), bytes(&case, "K"), "{}", case["tcId"]);
    }
    for case in cases("decap") {
        let Ok(seed) = <[u8; 64]>::try_from(bytes(&case, "seed")) else {
            assert_eq!(case["result"], "invalid");
            continue;
        };
        let Ok(ct) = <[u8; CIPHERTEXT_BYTES]>::try_from(bytes(&case, "c")) else {
            assert_eq!(case["result"], "invalid");
            continue;
        };
        let (private, _) = kem::generate_key_pair(seed).into_parts();
        let mut pair = KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([3; 32]));
        pair.kem = PrivateKem(private);
        let actual = pair.decapsulate(&ct);
        if case["result"] == "invalid" {
            assert_ne!(actual.as_slice(), bytes(&case, "K"), "{}", case["tcId"]);
        } else {
            assert_eq!(actual.as_slice(), bytes(&case, "K"), "{}", case["tcId"]);
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn wycheproof_p384_agreement_and_refused_points() {
    let mut key = KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([3; 32]));
    let (mut agreed, mut refused) = (0, 0);
    for case in cases("ecdh") {
        // Wycheproof writes the private key as an integer, at times with a sign byte or
        // without leading zeros.
        let private = bytes(&case, "private");
        let private = &private[private.len().saturating_sub(48)..];
        let mut scalar = [0; 48];
        scalar[48 - private.len()..].copy_from_slice(private);
        key.dh = crate::kem::scalar(&scalar).unwrap();
        let encoded = bytes(&case, "public");
        let mut remote = key.public.clone();
        if encoded.len() != POINT_BYTES {
            // The compressed form, the point at infinity and truncated encodings.
            assert!(point(&encoded).is_none(), "{}", case["tcId"]);
            refused += 1;
            continue;
        }
        remote.0[..POINT_BYTES].copy_from_slice(&encoded);
        let result = key.agree(&remote);
        if case["result"] == "invalid" {
            assert!(remote.validate().is_err(), "{}", case["tcId"]);
            assert!(
                matches!(result, Err(Error::Authentication)),
                "{}",
                case["tcId"]
            );
            refused += 1;
        } else {
            remote.validate().unwrap();
            assert_eq!(
                result.unwrap().p384.as_slice(),
                bytes(&case, "shared"),
                "{}",
                case["tcId"]
            );
            agreed += 1;
        }
    }
    assert_eq!(agreed + refused, 790);
    assert!(agreed > 700 && refused >= 18);
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn x448_turn_keys_agree_and_refuse_small_subgroup_points() {
    let suite = Suite::P384X448MlKem1024;
    let one = KeyPair::from_seed(suite, &Zeroizing::new([3; 32]));
    let other = KeyPair::from_seed(suite, &Zeroizing::new([4; 32]));
    assert_eq!(one.public.as_bytes().len(), suite.public_key_bytes());
    // The X448 secret is the expansion's last 56 bytes, clamped by RFC 7748.
    let material = expand::<KEY_GENERATION_BYTES>(suite, None, &[3; 32], b":KeyGeneration");
    let scalar: [u8; X448_BYTES] = material[112..].try_into().unwrap();
    assert_eq!(
        one.public.x448().unwrap(),
        X448PublicKey::from(&X448Secret::from(scalar)).as_bytes()
    );
    one.public.validate().unwrap();
    let (forward, backward) = (
        one.agree(&other.public).unwrap(),
        other.agree(&one.public).unwrap(),
    );
    assert_eq!(forward.p384, backward.p384);
    assert_eq!(forward.x448.as_deref(), backward.x448.as_deref());
    assert!(forward.x448.is_some());
    // The registered suite's keys are the same as before X448 existed: its expansion is a prefix.
    assert!(
        KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([3; 32]))
            .agree(&KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([4; 32])).public)
            .unwrap()
            .x448
            .is_none()
    );
    // The points of small order are 0, 1 and p - 1, and p and p + 1 encode the first two again.
    let mut p_minus_one = [0xff; X448_BYTES];
    p_minus_one[0] = 0xfe;
    p_minus_one[28] = 0xfe;
    let mut p = [0xff; X448_BYTES];
    p[28] = 0xfe;
    let mut p_plus_one = [0xff; X448_BYTES];
    p_plus_one[..28].fill(0);
    let mut one_point = [0; X448_BYTES];
    one_point[0] = 1;
    for small in [[0; X448_BYTES], one_point, p_minus_one, p, p_plus_one] {
        let mut remote = other.public.clone();
        remote.0[POINT_BYTES + MLKEM_PUBLIC_KEY_BYTES..].copy_from_slice(&small);
        assert!(matches!(remote.validate(), Err(Error::Authentication)));
        assert!(matches!(one.agree(&remote), Err(Error::Authentication)));
    }
    // Keys of the other suite's size never parse, and parsed keys never mix suites.
    assert!(
        PublicKeys::new(
            suite,
            &one.public.as_bytes()[..suite.public_key_bytes() - 1]
        )
        .is_err()
    );
    assert!(PublicKeys::new(Suite::P384MlKem1024, one.public.as_bytes()).is_err());
    let registered = KeyPair::from_seed(Suite::P384MlKem1024, &Zeroizing::new([5; 32]));
    assert!(matches!(one.agree(&registered.public), Err(Error::Record)));
    assert!(matches!(registered.agree(&one.public), Err(Error::Record)));
}

#[test]
fn only_canonical_x448_coordinates_pass() {
    let mut p = [0xff; X448_BYTES];
    p[28] = 0xfe;
    let mut below = p;
    below[0] = 0xfe;
    assert!(canonical(&below));
    assert!(canonical(&[0; X448_BYTES]));
    assert!(!canonical(&p));
    assert!(!canonical(&[0xff; X448_BYTES]));
    let mut high = [0; X448_BYTES];
    high[55] = 0xff;
    assert!(canonical(&high));
}
