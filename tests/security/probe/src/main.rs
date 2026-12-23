//! Dynamic secret-taint check for the optimized native primitive paths.
//! Run under Valgrind memcheck with --error-exitcode=99 --track-origins=yes.
//! Requires Valgrind headers (VALGRIND_INCLUDE optionally overrides /usr/include).
//! Also build with RUSTFLAGS='--cfg aes_backend="soft"' to inspect portable AES.
//! This detects executed secret-dependent branches/addresses, not speculative,
//! instruction-latency, power, browser-JIT or unexecuted-path leakage.
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut as _, KeyInit as _},
};
use frodo_kem::dynamic::Algorithm::FrodoKem1344Aes as FRODO;
use getrandom::SysRng;
use hpke::rand_core::UnwrapErr;
use libcrux_ml_kem::mlkem1024;
use std::hint::black_box;

extern crate sha2 as sha2_v11;

// The production crate exports no test hooks, so its private modules are compiled in here. The
// probe uses a part of each.
#[allow(dead_code)]
#[path = "../../../../crates/core/src/curves.rs"]
mod curves;
#[allow(dead_code)]
#[path = "../../../../crates/core/src/kem.rs"]
mod kem;
#[allow(dead_code)]
#[path = "../../../../crates/core/src/mlkem.rs"]
mod mlkem;
mod records;
mod setup;

unsafe extern "C" {
    fn stogas_taint(bytes: *mut u8, length: usize);
    fn stogas_public(bytes: *mut u8, length: usize);
    fn stogas_under_valgrind() -> u32;
}
fn secret(bytes: &mut [u8]) {
    // SAFETY: the client request changes only Valgrind's shadow metadata for
    // this live allocation; actual bytes stay initialized and valid.
    unsafe { stogas_taint(bytes.as_mut_ptr(), bytes.len()) }
}
fn public(bytes: &mut [u8]) {
    // SAFETY: this live output is deliberately declassified at the test boundary.
    unsafe { stogas_public(bytes.as_mut_ptr(), bytes.len()) }
}
/// The bytes of a value that holds no pointers, to mark the whole value.
fn bytes_of<T>(value: &mut T) -> &mut [u8] {
    // SAFETY: the value is live, initialized and exclusively borrowed for the slice's lifetime.
    unsafe { std::slice::from_raw_parts_mut(std::ptr::from_mut(value).cast(), size_of::<T>()) }
}
fn main() {
    assert_ne!(
        unsafe { stogas_under_valgrind() },
        0,
        "run this probe under Valgrind"
    );
    let case = std::env::args()
        .nth(1)
        .expect("aes|hkdf|records|mlkem|frodokem|sntrup|x448|hybrid|p384|ed448|control");
    match case.as_str() {
        "aes" => {
            let mut key = [42; 32];
            secret(&mut key);
            let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
            for size in [0, 1, 15, 16, 17, 7211, 65515] {
                let mut body = vec![0; size];
                let mut tag = cipher
                    .encrypt_inout_detached(
                        &[0; 12].into(),
                        b"public associated data",
                        body.as_mut_slice().into(),
                    )
                    .unwrap();
                public(&mut body);
                public(&mut tag);
                black_box((body, tag));
            }
            public(&mut key);
        }
        "hkdf" => {
            let mut key = [42; 32];
            secret(&mut key);
            let mut output = [0; 96];
            hkdf::Hkdf::<sha2::Sha512>::new(Some(&key), &[3; 64])
                .expand(
                    b"stogas.e2ee.ratchet.v1/mlkem1024-p384:Requests",
                    &mut output,
                )
                .unwrap();
            public(&mut output);
            public(&mut key);
            black_box(output);
        }
        "mlkem" => {
            let pair = mlkem1024::generate_key_pair([3; 64]);
            let (ciphertext, expected) = mlkem1024::encapsulate(pair.public_key(), [4; 32]);
            let (mut key, _) = pair.into_parts();
            // Only the secret polynomial vector and implicit-rejection secret
            // are tainted. The embedded public key and its hash are public.
            secret(&mut key[..1536]);
            secret(&mut key[3136..3168]);
            let mut actual = mlkem1024::decapsulate(&key, &ciphertext);
            public(&mut actual);
            assert_eq!(actual, expected);
            for index in [0, 31, 767, 1567] {
                let mut changed = *ciphertext.as_slice();
                changed[index] ^= 1;
                let mut output = mlkem1024::decapsulate(&key, &changed.into());
                public(&mut output);
                black_box(output);
            }
            public(&mut key[..3168]);
        }
        "frodokem" => {
            // The client of a setup with FrodoKEM decapsulates. The key is the rejection secret,
            // the public key, the secret matrix and the public key's hash; only the two secret
            // parts are tainted.
            let (private_key, public_key) = FRODO.generate_keypair_from_rng(&mut UnwrapErr(SysRng));
            let (ciphertext, expected) = FRODO
                .encapsulate_with_rng(&public_key, &mut UnwrapErr(SysRng))
                .unwrap();
            let mut bytes = private_key.value().to_vec();
            let matrix = 32 + public_key.value().len();
            secret(&mut bytes[..32]);
            secret(&mut bytes[matrix..matrix + 21_504]);
            let key = FRODO.decryption_key_from_bytes(&bytes).unwrap();
            let actual = FRODO.decapsulate(&key, &ciphertext).unwrap();
            let mut actual = actual.value().to_vec();
            public(&mut actual);
            assert_eq!(actual, expected.value());
            // A changed ciphertext takes the implicit rejection path.
            for index in [0, 21_503, 21_695] {
                let mut changed = ciphertext.value().to_vec();
                changed[index] ^= 1;
                let changed = FRODO.ciphertext_from_bytes(&changed).unwrap();
                let rejected = FRODO.decapsulate(&key, &changed).unwrap();
                let mut rejected = rejected.value().to_vec();
                public(&mut rejected);
                black_box(rejected);
            }
            public(&mut bytes);
        }
        "sntrup" => {
            // Every random byte is tainted, so the private key and the message are too. The
            // suppression file allows the one branch that key generation takes on them.
            let random = |bytes: &mut [u8]| {
                getrandom::fill(bytes)?;
                secret(bytes);
                Ok::<_, getrandom::Error>(())
            };
            let (key, mut own) = stogas_sntrup::generate(random).unwrap();
            public(&mut own);
            let (mut ciphertext, mut expected) = stogas_sntrup::encapsulate(&own, random).unwrap();
            public(&mut ciphertext);
            public(expected.as_mut());
            let mut actual = key.decapsulate(&ciphertext);
            public(actual.as_mut());
            assert_eq!(actual, expected);
            // A changed ciphertext or confirmation takes the implicit rejection path.
            for index in [0, 1814, 1815, 1846] {
                let mut changed = ciphertext;
                changed[index] ^= 1;
                let mut rejected = key.decapsulate(&changed);
                public(rejected.as_mut());
                assert_ne!(rejected, expected);
            }
        }
        "x448" => {
            // Both sides of a setup and of a turn make a public key from a fresh secret and
            // multiply the peer's key by it.
            let mut bytes = [42; 56];
            secret(&mut bytes);
            let key = x448::StaticSecret::from(bytes);
            let mut own = *x448::PublicKey::from(&key).as_bytes();
            public(&mut own);
            black_box(own);
            let peer = x448::PublicKey::from(&x448::StaticSecret::from([7; 56]));
            let mut shared = *key.diffie_hellman(&peer).as_bytes();
            public(&mut shared);
            black_box(shared);
        }
        "ed448" => {
            // The scalar and each signature's secret number come from the seed.
            for byte in [0, 42, 255] {
                let mut seed = [byte; 57];
                secret(&mut seed);
                let key = ed448_goldilocks::SigningKey::try_from(seed.as_slice()).unwrap();
                let mut own = *key.verifying_key().as_bytes();
                public(&mut own);
                let mut signature = key.sign_raw(b"a public message").to_bytes();
                public(&mut signature);
                let own = ed448_goldilocks::VerifyingKey::from_bytes(&own).unwrap();
                let signature = ed448_goldilocks::Signature::from_slice(&signature).unwrap();
                own.verify_raw(&signature, b"a public message").unwrap();
            }
        }
        "control" => {
            let mut key = [1; 32];
            secret(&mut key);
            // Deliberately leaks a secret bit; the runner must reject this.
            if black_box(key[0]) & 1 == 1 {
                for _ in 0..1000 {
                    black_box(42);
                }
            }
            public(&mut key);
        }
        "records" => records::audit(),
        "hybrid" => setup::audit(),
        "p384" => {
            use p384::{
                ProjectivePoint, Scalar,
                elliptic_curve::{
                    Group as _,
                    ops::{Invert, Reduce},
                    point::AffineCoordinates as _,
                },
            };
            let peer = curves::encode_point(&curves::scalar(&[9; 48]).unwrap());
            for byte in [1, 42, 127, 254] {
                // Setup and every ratchet turn multiply the peer's point by a secret scalar.
                let mut scalar = curves::scalar(&[byte; 48]).unwrap();
                secret(bytes_of(&mut *scalar));
                let mut shared = curves::ecdh(&scalar, &peer).unwrap();
                public(shared.as_mut());
                // A key pair's public point comes from the generator's precomputed table.
                let mut own = ProjectivePoint::mul_by_generator(&**scalar).to_affine();
                public(bytes_of(&mut own));
                // ECDSA with this scalar as the key, in the steps of the signer: the nonce's
                // point, its inverse, and the signature's second value. The signer draws its
                // nonce again when one is outside the order, and refuses a zero value, which
                // are public facts about a signature and stay out of this probe.
                let mut nonce = curves::scalar(&[byte ^ 0x5a; 48]).unwrap();
                secret(bytes_of(&mut *nonce));
                let x = ProjectivePoint::mul_by_generator(&**nonce).to_affine().x();
                let r = <Scalar as Reduce<p384::FieldBytes>>::reduce(&x);
                let digest = <Scalar as Reduce<p384::FieldBytes>>::reduce(&[7; 48].into());
                // The signer unwraps the inverse of its nonzero nonce, a check that never
                // fails, so only that check becomes public here and the inverse stays secret.
                let mut inverse = Invert::invert(&**nonce);
                public(bytes_of(&mut inverse));
                let mut inverse = inverse.unwrap();
                secret(bytes_of(&mut inverse));
                let mut s = inverse * (digest + r * **scalar);
                let mut r = r;
                public(bytes_of(&mut r));
                public(bytes_of(&mut s));
                public(bytes_of(&mut *scalar));
                public(bytes_of(&mut *nonce));
                black_box((shared, own, r, s));
            }
        }
        _ => panic!("unknown probe"),
    }
}
