#![no_main]
//! Our sntrup1277 against another implementation, which must agree on valid, changed and arbitrary
//! input. The first byte picks key generation, a public key or a ciphertext, and whether changes
//! apply to a valid one or to a string of equal bytes. The next 32 bytes seed every random draw,
//! and the rest are the changes.

use std::{convert::Infallible, sync::LazyLock};

use libfuzzer_sys::fuzz_target;
use rand_core::{TryCryptoRng, TryRng, utils};
use sha2::{Digest as _, Sha512};
use sntrup::sntrup1277::{Ciphertext, DecapsulationKey, EncapsulationKey, generate_key};
use stogas_sntrup::{CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES, PrivateKey, encapsulate, generate};

/// One stream of bytes for both, whatever the size of their draws.
#[derive(Clone)]
struct Stream {
    seed: [u8; 32],
    block: [u8; 64],
    drawn: u64,
}

impl Stream {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            block: [0; 64],
            drawn: 0,
        }
    }

    fn fill(&mut self, output: &mut [u8]) -> Result<(), Infallible> {
        for byte in output {
            let place = (self.drawn % 64) as usize;
            if place == 0 {
                self.block = Sha512::new()
                    .chain_update(self.seed)
                    .chain_update(self.drawn.to_be_bytes())
                    .finalize()
                    .into();
            }
            *byte = self.block[place];
            self.drawn += 1;
        }
        Ok(())
    }
}

impl TryRng for Stream {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Infallible> {
        self.fill(output)
    }
}
impl TryCryptoRng for Stream {}

/// A key pair of both, which takes far longer to make than a ciphertext.
static KEYS: LazyLock<Keys> = LazyLock::new(|| keys(&mut Stream::new([0; 32])));

struct Keys {
    private: PrivateKey,
    public: [u8; PUBLIC_KEY_BYTES],
    other: DecapsulationKey,
}

fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Some((&seed, changes)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let mut stream = Stream::new(seed);
    let filler = [None, Some(0), Some(255), Some(seed[0])][usize::from(choice >> 2 & 3)];
    match choice & 3 {
        0 => decapsulated(&keys(&mut stream), &mut stream, None, changes),
        1 => {
            let mut key = filler.map_or(KEYS.public, |byte| [byte; PUBLIC_KEY_BYTES]);
            change(&mut key, changes);
            encapsulated(&key, &mut stream);
        }
        _ => decapsulated(&KEYS, &mut stream, filler, changes),
    }
});

fn keys(stream: &mut Stream) -> Keys {
    let mut same = stream.clone();
    let (private, public) = generate(|bytes| stream.fill(bytes)).unwrap();
    let (other_public, other) = generate_key(&mut same);
    assert_eq!(public.as_slice(), other_public.as_ref());
    Keys {
        private,
        public,
        other,
    }
}

fn encapsulated(
    key: &[u8; PUBLIC_KEY_BYTES],
    stream: &mut Stream,
) -> ([u8; CIPHERTEXT_BYTES], [u8; 32]) {
    let mut same = stream.clone();
    let (ciphertext, secret) = encapsulate(key, |bytes| stream.fill(bytes)).unwrap();
    let other = EncapsulationKey::try_from(key.as_slice()).unwrap();
    let (other_ciphertext, other_secret) = other.encapsulate(&mut same);
    assert_eq!(ciphertext.as_slice(), other_ciphertext.as_ref());
    assert_eq!(secret.as_slice(), other_secret.as_ref());
    (ciphertext, *secret)
}

fn decapsulated(keys: &Keys, stream: &mut Stream, filler: Option<u8>, changes: &[u8]) {
    let (sent, secret) = encapsulated(&keys.public, stream);
    let mut ciphertext = filler.map_or(sent, |byte| [byte; CIPHERTEXT_BYTES]);
    change(&mut ciphertext, changes);
    let opened = keys.private.decapsulate(&ciphertext);
    let other = Ciphertext::try_from(ciphertext.as_slice()).unwrap();
    assert_eq!(opened.as_slice(), keys.other.decapsulate(&other).as_ref());
    // Every byte counts, so only the ciphertext that was sent gives the secret.
    assert_eq!(*opened == secret, ciphertext == sent);
}

/// Each 3 bytes of `changes` set one byte: a 2-byte offset, then the value.
fn change(bytes: &mut [u8], changes: &[u8]) {
    for &[high, low, value] in changes.as_chunks::<3>().0 {
        let offset = usize::from(u16::from_be_bytes([high, low])) % bytes.len();
        bytes[offset] = value;
    }
}
