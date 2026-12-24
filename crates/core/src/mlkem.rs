//! ML-KEM-1024 (FIPS 203) from libcrux, for sessions and for sealed boot secrets.

use libcrux_ml_kem::mlkem1024 as mlkem;
use zeroize::{Zeroize as _, Zeroizing};

pub const SEED_BYTES: usize = 64;
pub const PUBLIC_KEY_BYTES: usize = 1568;
pub const CIPHERTEXT_BYTES: usize = 1568;

/// An expanded private key, erased when dropped. It comes only from a seed of our own, so it needs
/// no check.
#[derive(Clone)]
pub struct PrivateKey(pub(crate) mlkem::MlKem1024PrivateKey);

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.0[0..mlkem::MlKem1024PrivateKey::len()].zeroize();
    }
}

/// The key pair of 64 uniform bytes, which FIPS 203 calls d and z.
pub fn generate(seed: &[u8; SEED_BYTES]) -> (PrivateKey, [u8; PUBLIC_KEY_BYTES]) {
    let (private, public) = mlkem::generate_key_pair(*seed).into_parts();
    (PrivateKey(private), *public.as_slice())
}

/// FIPS 203's check of a public key: each coefficient is below the modulus.
pub fn valid(public: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    mlkem::validate_public_key(&public.into())
}

/// A shared secret and its ciphertext, for a public key that passed [`valid`].
pub fn encapsulate(
    public: &[u8; PUBLIC_KEY_BYTES],
    coins: &[u8; 32],
) -> ([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>) {
    let (ciphertext, secret) = mlkem::encapsulate(&public.into(), *coins);
    (*ciphertext.as_slice(), Zeroizing::new(secret))
}

impl PrivateKey {
    /// The shared secret. A changed ciphertext gives another one, without an error.
    pub fn decapsulate(&self, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(mlkem::decapsulate(&self.0, &ciphertext.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Decapsulate as _, KeyExport as _, MlKem1024};

    fn cases(source: &str) -> Vec<serde_json::Value> {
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
    fn agrees_with_another_implementation_on_every_ciphertext_mutation() {
        for counter in 0..32_u8 {
            let seed = [counter; SEED_BYTES];
            let coins = [counter.wrapping_add(1); 32];
            let (private, public) = generate(&seed);
            let reference = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed.into());
            assert_eq!(public, reference.encapsulation_key().to_bytes().as_slice());
            let (ciphertext, secret) = encapsulate(&public, &coins);
            let (expected_ciphertext, expected_secret) = reference
                .encapsulation_key()
                .encapsulate_deterministic(&coins.into());
            assert_eq!(ciphertext, expected_ciphertext.as_slice());
            assert_eq!(*secret, expected_secret.as_slice());
            assert_eq!(private.decapsulate(&ciphertext), secret);
            if counter == 0 {
                for index in 0..CIPHERTEXT_BYTES {
                    let mut changed = ciphertext;
                    changed[index] ^= 1;
                    assert_eq!(
                        *private.decapsulate(&changed),
                        reference.decapsulate(&changed.into()).as_slice()
                    );
                }
            }
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn wycheproof_key_generation_encapsulation_and_implicit_rejection() {
        for case in cases(include_str!(
            "../../../tests/fixtures/wycheproof/mlkem_1024_keygen_seed_test.json"
        )) {
            let (private, public) = generate(&bytes(&case, "seed").try_into().unwrap());
            assert_eq!(
                private.0.as_slice().as_ref(),
                bytes(&case, "dk").as_slice(),
                "{}",
                case["tcId"]
            );
            assert_eq!(public.as_slice(), bytes(&case, "ek"), "{}", case["tcId"]);
        }
        for case in cases(include_str!(
            "../../../tests/fixtures/wycheproof/mlkem_1024_encaps_test.json"
        )) {
            let Ok(public) = bytes(&case, "ek").try_into() else {
                assert_eq!(case["result"], "invalid");
                continue;
            };
            assert_eq!(
                valid(&public),
                case["result"] != "invalid",
                "{}",
                case["tcId"]
            );
            if valid(&public) {
                let (ciphertext, secret) =
                    encapsulate(&public, &bytes(&case, "m").try_into().unwrap());
                assert_eq!(ciphertext.as_slice(), bytes(&case, "c"), "{}", case["tcId"]);
                assert_eq!(secret.as_slice(), bytes(&case, "K"), "{}", case["tcId"]);
            }
        }
        for case in cases(include_str!(
            "../../../tests/fixtures/wycheproof/mlkem_1024_test.json"
        )) {
            let (Ok(seed), Ok(ciphertext)) = (
                bytes(&case, "seed").try_into(),
                bytes(&case, "c").try_into(),
            ) else {
                assert_eq!(case["result"], "invalid");
                continue;
            };
            let secret = generate(&seed).0.decapsulate(&ciphertext);
            assert_eq!(
                secret.as_slice() == bytes(&case, "K"),
                case["result"] != "invalid",
                "{}",
                case["tcId"]
            );
        }
    }
}
