//! X448, the Montgomery ladder of RFC 7748 (section 5), over fiat-crypto's field arithmetic. That
//! arithmetic is proven correct, and no branch or address in it depends on a value. The `x448`
//! crate stands on generic arithmetic and takes twice as long, and four times in WebAssembly.

#[cfg(target_pointer_width = "32")]
use fiat_crypto::p448_solinas_32 as field;
#[cfg(target_pointer_width = "64")]
use fiat_crypto::p448_solinas_64 as field;

use field::{
    fiat_p448_add, fiat_p448_carry_mul, fiat_p448_carry_square, fiat_p448_from_bytes,
    fiat_p448_loose_field_element as Loose, fiat_p448_sub, fiat_p448_tight_field_element as Tight,
    fiat_p448_to_bytes,
};
use subtle::{Choice, ConditionallySelectable as _};
use zeroize::Zeroizing;

pub const BYTES: usize = 56;

/// Each limb holds 56 bits of a machine's 64, or 28 of its 32.
const LIMBS: usize = 448 / (usize::BITS as usize / 8 * 7);

/// The product of a secret scalar, which the RFC clamps, and the point with the coordinate `u`.
/// Both are little-endian.
pub fn multiply(scalar: &[u8; BYTES], u: &[u8; BYTES]) -> Zeroizing<[u8; BYTES]> {
    let mut scalar = Zeroizing::new(*scalar);
    scalar[0] &= 0xfc;
    scalar[BYTES - 1] |= 0x80;

    let x1 = tight(|x1| fiat_p448_from_bytes(x1, u));
    let (mut x2, mut z2, mut x3, mut z3) = (small(1), small(0), x1, small(1));
    let (x1, a24) = (relax(&x1), relax(&small(39_081)));
    let mut swapped = 0;
    for position in (0..448).rev() {
        let bit = scalar[position / 8] >> (position % 8) & 1;
        let swap = Choice::from(swapped ^ bit);
        swapped = bit;
        <[_; LIMBS]>::conditional_swap(&mut x2.0, &mut x3.0, swap);
        <[_; LIMBS]>::conditional_swap(&mut z2.0, &mut z3.0, swap);

        let (a, b) = (add(&x2, &z2), sub(&x2, &z2));
        let (aa, bb) = (square(&a), square(&b));
        let e = sub(&aa, &bb);
        let da = mul(&sub(&x3, &z3), &a);
        let cb = mul(&add(&x3, &z3), &b);
        x3 = square(&add(&da, &cb));
        z3 = mul(&x1, &relax(&square(&sub(&da, &cb))));
        x2 = mul(&relax(&aa), &relax(&bb));
        z2 = mul(&e, &add(&aa, &mul(&a24, &e)));
    }
    // A clamped scalar ends in a zero bit, so there is nothing left to swap back.
    let mut product = Zeroizing::new([0; BYTES]);
    fiat_p448_to_bytes(&mut product, &mul(&relax(&x2), &relax(&invert(&z2))));
    product
}

/// The inverse of a value, or zero for zero: its power p - 2, which is
/// (2^223 - 1) 2^225 + (2^222 - 1) 2^2 + 1. The exponent of each `x` is that many ones.
fn invert(x1: &Tight) -> Tight {
    // The exponent of `high` with as many zeros after it, plus that of `low`.
    let join = |high: &Tight, zeros: usize, low: &Tight| {
        let power = (0..zeros).fold(*high, |power, _| square(&relax(&power)));
        mul(&relax(&power), &relax(low))
    };
    let x2 = join(x1, 1, x1);
    let x3 = join(&x2, 1, x1);
    let x6 = join(&x3, 3, &x3);
    let x9 = join(&x6, 3, &x3);
    let x18 = join(&x9, 9, &x9);
    let x19 = join(&x18, 1, x1);
    let x37 = join(&x19, 18, &x18);
    let x74 = join(&x37, 37, &x37);
    let x111 = join(&x74, 37, &x37);
    let x222 = join(&x111, 111, &x111);
    let x223 = join(&x222, 1, x1);
    join(&join(&x223, 223, &x222), 2, x1)
}

fn tight(write: impl FnOnce(&mut Tight)) -> Tight {
    let mut element = Tight([0; LIMBS]);
    write(&mut element);
    element
}

fn loose(write: impl FnOnce(&mut Loose)) -> Loose {
    let mut element = Loose([0; LIMBS]);
    write(&mut element);
    element
}

fn small(value: u16) -> Tight {
    tight(|element| element.0[0] = value.into())
}

const fn relax(value: &Tight) -> Loose {
    Loose(value.0)
}

fn add(left: &Tight, right: &Tight) -> Loose {
    loose(|sum| fiat_p448_add(sum, left, right))
}

fn sub(left: &Tight, right: &Tight) -> Loose {
    loose(|difference| fiat_p448_sub(difference, left, right))
}

fn mul(left: &Loose, right: &Loose) -> Tight {
    tight(|product| fiat_p448_carry_mul(product, left, right))
}

fn square(value: &Loose) -> Tight {
    tight(|square| fiat_p448_carry_square(square, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Section 5.2: each product becomes the next scalar, and that scalar the next coordinate.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn a_thousand_products_in_a_row_match_rfc_7748() {
        let (mut scalar, mut u) = ([0; BYTES], [0; BYTES]);
        (scalar[0], u[0]) = (5, 5);
        for round in 1..=1_000 {
            (scalar, u) = (*multiply(&scalar, &u), scalar);
            if round == 1 {
                assert_eq!(
                    hex::encode(scalar),
                    "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a\
                     4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
                );
            }
        }
        assert_eq!(
            hex::encode(scalar),
            "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4\
             af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
        );
    }
}
