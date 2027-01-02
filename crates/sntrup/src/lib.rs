//! Streamlined NTRU Prime with the parameters of `sntrup1277`, a key encapsulation mechanism (KEM)
//! that is designed to resist quantum computers. This is [the submission of October 2020][spec].
//!
//! Use it together with ML-KEM, not in its place, and derive your key from both shared secrets. Both
//! algorithms rest on lattice problems. The ring of NTRU Prime has none of the subfields and
//! symmetries of ML-KEM's ring, so an attack on those leaves NTRU Prime standing.
//!
//! ```
//! # fn main() -> Result<(), getrandom::Error> {
//! let (private, public) = stogas_sntrup::generate(getrandom::fill)?;
//! let (ciphertext, sent) = stogas_sntrup::encapsulate(&public, getrandom::fill)?;
//! assert_eq!(private.decapsulate(&ciphertext), sent);
//! # Ok(())
//! # }
//! ```
//!
//! No branch and no memory address depends on a secret. Key generation shows only how many
//! candidates it discarded, which says nothing about the key. Secrets are erased when dropped.
//! The crate has no `unsafe` code. Nobody has audited it.
//!
//! [spec]: https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf
#![no_std]

extern crate alloc;

mod encoding;
mod inverse;
mod ring;
mod sample;

use alloc::{boxed::Box, vec::Vec};
use ring::{modulo_3, modulo_q, multiply};
use sha2::{Digest as _, Sha512};
use subtle::{ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::{Zeroize, Zeroizing};

/// The degree of the polynomials.
const P: usize = 1277;
/// The prime that coefficients are reduced by.
const Q: i32 = 7879;
/// The number of coefficients of a short polynomial that are not zero.
const W: usize = 492;
/// The largest coefficient modulo `Q`, a multiple of 3.
const HALF: i32 = (Q - 1) / 2;

const HASH_BYTES: usize = 32;
const SMALL_BYTES: usize = P.div_ceil(4);
/// A public key's coefficients are below this once they start at zero.
const KEY_LIMIT: u32 = Q.cast_unsigned();
/// A ciphertext's coefficients are multiples of 3, which leaves a third of the values.
const ROUNDED_LIMIT: u32 = KEY_LIMIT / 3 + 1;
const ROUNDED_BYTES: usize = encoding::length(ROUNDED_LIMIT);

pub const PUBLIC_KEY_BYTES: usize = encoding::length(KEY_LIMIT);
pub const CIPHERTEXT_BYTES: usize = ROUNDED_BYTES + HASH_BYTES;
pub const SHARED_SECRET_BYTES: usize = HASH_BYTES;

/// A secret array stays in one allocation, which is erased when dropped.
type Secret<T, const N: usize> = Box<Zeroizing<[T; N]>>;

fn zeros<T: Copy + Default + Zeroize, const N: usize>() -> Secret<T, N> {
    Box::new(Zeroizing::new([T::default(); N]))
}

struct PublicKey {
    h: Box<[i16; P]>,
    hash: [u8; HASH_BYTES],
}

/// A private key, with the public key that belongs to it.
pub struct PrivateKey {
    f: Secret<i8, P>,
    /// 1/g modulo 3.
    g_inverse: Secret<i8, P>,
    /// Takes the message's place in the secret of a ciphertext that is not valid.
    rejection: Secret<u8, SMALL_BYTES>,
    public: PublicKey,
}

/// Make a key pair. `random` has to fill each buffer that it gets with uniform secret bytes.
///
/// # Errors
/// Returns the error of `random`.
pub fn generate<E>(
    mut random: impl FnMut(&mut [u8]) -> Result<(), E>,
) -> Result<(PrivateKey, [u8; PUBLIC_KEY_BYTES]), E> {
    let (g, g_inverse) = loop {
        let g = sample::small(&mut random)?;
        let (inverse, exists) = inverse::modulo_3(&g);
        if exists {
            break (g, inverse);
        }
    };
    let f = sample::short(&mut random)?;
    let mut rejection = zeros();
    random(rejection.as_mut_slice())?;

    let mut h = Box::new([0; P]);
    let quotient = multiply(&inverse::triple_modulo_q(&f), &g);
    for (h, x) in h.iter_mut().zip(quotient.iter()) {
        *h = modulo_q(*x);
    }
    let mut encoded = [0; PUBLIC_KEY_BYTES];
    let mut values: Vec<_> = h
        .iter()
        .map(|h| (i32::from(*h) + HALF).cast_unsigned())
        .collect();
    encoding::encode(&mut values, KEY_LIMIT, &mut encoded);
    let public = PublicKey {
        h,
        hash: hash(4, &[&encoded]),
    };
    Ok((
        PrivateKey {
            f,
            g_inverse,
            rejection,
            public,
        },
        encoded,
    ))
}

/// Make a shared secret, and the ciphertext that carries it to the holder of the private key.
///
/// Any bytes pass as a public key. `random` has to fill its buffer with uniform secret bytes.
///
/// # Errors
/// Returns the error of `random`.
pub fn encapsulate<E>(
    public: &[u8; PUBLIC_KEY_BYTES],
    random: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; SHARED_SECRET_BYTES]>), E> {
    let message = sample::short(random)?;
    let mut h = Box::new([0; P]);
    for (h, value) in h.iter_mut().zip(encoding::decode(public, KEY_LIMIT)) {
        *h = modulo_q(value.cast_signed() - HALF);
    }
    let public = PublicKey {
        h,
        hash: hash(4, &[public]),
    };
    let (ciphertext, message) = encrypt(&message, &public);
    let secret = session(1, &message, &ciphertext);
    Ok((ciphertext, secret))
}

impl PrivateKey {
    /// The shared secret of a ciphertext.
    ///
    /// A ciphertext that was not made for this key gives a secret that nobody else can compute,
    /// and neither the result nor the time shows that it was refused.
    #[must_use]
    pub fn decapsulate(
        &self,
        ciphertext: &[u8; CIPHERTEXT_BYTES],
    ) -> Zeroizing<[u8; SHARED_SECRET_BYTES]> {
        let (expected, mut message) = encrypt(&self.decrypt(ciphertext), &self.public);
        let valid = expected.ct_eq(ciphertext);
        for (message, rejection) in message.iter_mut().zip(self.rejection.iter()) {
            message.conditional_assign(rejection, !valid);
        }
        session(valid.unwrap_u8(), &message, ciphertext)
    }

    fn decrypt(&self, ciphertext: &[u8; CIPHERTEXT_BYTES]) -> Secret<i8, P> {
        let mut c = [0; P];
        let rounded = encoding::decode(&ciphertext[..ROUNDED_BYTES], ROUNDED_LIMIT);
        for (c, value) in c.iter_mut().zip(rounded) {
            *c = modulo_q(3 * (3 * value.cast_signed() - HALF));
        }
        let mut e = zeros();
        for (e, x) in e.iter_mut().zip(multiply(&c, &self.f).iter()) {
            *e = i16::from(modulo_3(i32::from(modulo_q(*x))));
        }
        let mut message = zeros();
        for (r, x) in message.iter_mut().zip(multiply(&e, &self.g_inverse).iter()) {
            *r = modulo_3(*x);
        }
        // A fixed message replaces one of another weight, which no sender encrypts.
        let weight: u32 = message.iter().map(|r| u32::from(r.unsigned_abs())).sum();
        let other = !u64::from(weight).ct_eq(&(W as u64));
        for (i, r) in message.iter_mut().enumerate() {
            r.conditional_assign(&i8::from(i < W), other);
        }
        message
    }
}

/// The ciphertext of a short message, and the message's bytes.
fn encrypt(
    message: &[i8; P],
    public: &PublicKey,
) -> ([u8; CIPHERTEXT_BYTES], Secret<u8, SMALL_BYTES>) {
    let mut encoded = zeros::<u8, SMALL_BYTES>();
    for (byte, four) in encoded.iter_mut().zip(message.chunks(4)) {
        for (i, r) in four.iter().enumerate() {
            *byte |= (r + 1).cast_unsigned() << (2 * i);
        }
    }
    let mut values = zeros::<u32, P>();
    for (value, x) in values.iter_mut().zip(multiply(&public.h, message).iter()) {
        // The nearest third of a number below `Q`: adding 1 rounds it, and the product with
        // (2^17 + 1) / 3 divides without an instruction whose time could vary.
        let x = (i32::from(modulo_q(*x)) + HALF).cast_unsigned();
        *value = ((x + 1) * 43_691) >> 17;
    }
    let mut ciphertext = [0; CIPHERTEXT_BYTES];
    let (rounded, confirmation) = ciphertext.split_at_mut(ROUNDED_BYTES);
    encoding::encode(values.as_mut_slice(), ROUNDED_LIMIT, rounded);
    confirmation.copy_from_slice(&hash(2, &[&hash(3, &[encoded.as_slice()]), &public.hash]));
    (ciphertext, encoded)
}

fn session(
    valid: u8,
    message: &[u8; SMALL_BYTES],
    ciphertext: &[u8; CIPHERTEXT_BYTES],
) -> Zeroizing<[u8; SHARED_SECRET_BYTES]> {
    let message = Zeroizing::new(hash(3, &[message]));
    Zeroizing::new(hash(valid, &[message.as_slice(), ciphertext]))
}

/// The first half of SHA-512, over a prefix for each use and the parts.
fn hash(prefix: u8, parts: &[&[u8]]) -> [u8; HASH_BYTES] {
    let mut hash = Sha512::new_with_prefix([prefix]);
    for part in parts {
        hash.update(part);
    }
    let mut output = [0; HASH_BYTES];
    output.copy_from_slice(&hash.finalize()[..HASH_BYTES]);
    output
}
