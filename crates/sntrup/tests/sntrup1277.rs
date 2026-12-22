use aes::{
    Aes256,
    cipher::{BlockCipherEncrypt as _, KeyInit as _},
};
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use std::convert::Infallible;
use stogas_sntrup::{encapsulate, generate};

/// NIST's AES-256 CTR DRBG, from which the submission's vectors draw.
struct Drbg {
    key: [u8; 32],
    counter: u128,
}

impl Drbg {
    fn new(seed: &[u8]) -> Self {
        let mut drbg = Self {
            key: [0; 32],
            counter: 0,
        };
        drbg.update(seed.try_into().unwrap());
        drbg
    }

    fn block(&mut self) -> [u8; 16] {
        self.counter = self.counter.wrapping_add(1);
        let mut block = self.counter.to_be_bytes().into();
        Aes256::new(&self.key.into()).encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, input: [u8; 48]) {
        let mut state = [self.block(), self.block(), self.block()].concat();
        for (state, input) in state.iter_mut().zip(input) {
            *state ^= input;
        }
        self.key = state[..32].try_into().unwrap();
        self.counter = u128::from_be_bytes(state[32..].try_into().unwrap());
    }

    fn draw(&mut self, output: &mut [u8]) {
        for chunk in output.chunks_mut(16) {
            chunk.copy_from_slice(&self.block()[..chunk.len()]);
        }
        self.update([0; 48]);
    }

    /// The submission draws each random word on its own, which this crate asks for together.
    #[expect(clippy::unnecessary_wraps, reason = "A generator can fail.")]
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Infallible> {
        let size = if output.len() == 4 * 1277 {
            4
        } else {
            output.len()
        };
        for draw in output.chunks_mut(size) {
            self.draw(draw);
        }
        Ok(())
    }
}

#[test]
fn a_failure_of_the_generator_is_returned() {
    let public = generate(|bytes| Drbg::new(&[7; 48]).fill(bytes)).unwrap().1;
    // The draws of a key pair are g, f and the secret for refused ciphertexts.
    for fail_at in 0..3 {
        let mut drbg = Drbg::new(&[7; 48]);
        let mut draws = 0;
        let result = generate(|bytes| {
            draws += 1;
            if draws > fail_at {
                return Err("no entropy");
            }
            drbg.fill(bytes).unwrap();
            Ok(())
        });
        assert!(matches!(result, Err("no entropy")));
        assert_eq!(draws, fail_at + 1);
    }
    assert!(matches!(
        encapsulate(&public, |_| Err("no entropy")),
        Err("no entropy")
    ));
}

#[test]
fn the_submissions_vectors() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/sntrup1277.json")).unwrap();
    let vectors = fixture["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 10);
    for vector in vectors {
        let text = |name: &str| vector[name].as_str().unwrap();
        let mut drbg = Drbg::new(&hex::decode(text("seed")).unwrap());
        let (private, public) = generate(|bytes| drbg.fill(bytes)).unwrap();
        let (ciphertext, secret) = encapsulate(&public, |bytes| drbg.fill(bytes)).unwrap();
        assert_eq!(
            hex::encode(Sha512::digest(public)),
            text("public_key_sha512")
        );
        assert_eq!(
            hex::encode(Sha512::digest(ciphertext)),
            text("ciphertext_sha512")
        );
        assert_eq!(hex::encode(*secret), text("shared_secret"));
        assert_eq!(private.decapsulate(&ciphertext), secret);
        // The last 32 bytes confirm the message, and a change to them is refused as well.
        for (place, refused) in [0, ciphertext.len() - 1].into_iter().zip(0..) {
            let mut changed = ciphertext;
            changed[place] ^= 1;
            assert_eq!(
                hex::encode(*private.decapsulate(&changed)),
                vector["refused"][refused].as_str().unwrap()
            );
        }
    }
}
