//! Inverses by Bernstein and Yang's division steps (<https://eprint.iacr.org/2019/266>).
//!
//! `f` starts as x^P - x - 1 and `g` as the input, both with their coefficients reversed. A step
//! removes the constant term of `g` and divides `g` by x, after it swapped the two when that keeps
//! their degrees falling. `v` and `r` go through the same steps, so in the end `v` divided by the
//! constant term of `f` is the inverse, reversed. The number of steps is fixed and a mask swaps,
//! so nothing depends on the input.
//!
//! `g` moves down one place in each step and `v` moves up. Here their windows move instead.

#![expect(
    clippy::cast_possible_truncation,
    reason = "Every value fits the smaller type, as the comments on its bounds say."
)]

use crate::{P, Q, Secret, ring::modulo_q, zeros};

const STEPS: usize = 2 * P - 1;

/// Negates `delta` and gives all ones when a step swaps, which is when `delta` is positive and
/// the constant term of `g` is not zero. Then counts the step.
const fn swap(delta: &mut i32, constant: i32) -> i32 {
    let swap = -*delta >> 31 & (constant | -constant) >> 31;
    *delta = (*delta ^ swap) - swap + 1;
    swap
}

// Modulo Q.

/// The compiler turns a loop over this many coefficients into vector instructions.
const LANES: usize = 16;
type Lanes = [i16; LANES];
const PADDED: usize = P.next_multiple_of(LANES);
/// 1 / Q modulo 2^16. Each round doubles the number of its correct bits, from 3.
const Q_INVERSE: i16 = {
    let q = Q as i16;
    let mut inverse = q;
    let mut bits = 3;
    while bits < 16 {
        inverse = inverse.wrapping_mul(2_i16.wrapping_sub(q.wrapping_mul(inverse)));
        bits *= 2;
    }
    inverse
};

/// 1 / 3`input` modulo `Q`, where every polynomial but zero has an inverse.
pub fn triple_modulo_q(input: &[i8; P]) -> Secret<i16, P> {
    let mut f = zeros::<i16, { 1 + PADDED }>();
    let mut g = zeros::<i16, { STEPS + LANES }>();
    let mut v = zeros::<i16, { STEPS + LANES }>();
    let mut r = zeros::<i16, PADDED>();
    (f[0], f[P - 1], f[P]) = (1, -1, -1);
    for (g, input) in g.iter_mut().zip(input.iter().rev()) {
        *g = i16::from(*input);
    }
    r[0] = reciprocal(3);
    let mut delta = 1;
    for step in 0..STEPS {
        let (g, v) = (&mut g[step..], &mut v[STEPS - 1 - step..]);
        let (f0, g0) = (modulo_q(f[0].into()), modulo_q(g[0].into()));
        let mask = swap(&mut delta, g0.into()) as i16;
        let change = mask & (f0 ^ g0);
        let (f0, g0) = (f0 ^ change, g0 ^ change);
        f[0] = f0;
        // The steps that remain read no higher coefficient, and none so far wrote a higher one.
        let remaining = (STEPS - 1 - step).min(P);
        let written = (step + 1).min(P);
        eliminate(mask, f0, g0, &mut f[1..], &mut g[1..], remaining);
        eliminate(mask, f0, g0, v, r.as_mut_slice(), written);
    }
    let scale = i32::from(reciprocal(modulo_q(f[0].into())));
    let mut inverse = zeros::<i16, P>();
    for (to, v) in inverse.iter_mut().zip(v[..P].iter().rev()) {
        *to = modulo_q(scale * i32::from(*v));
    }
    inverse
}

/// Swaps `a` and `b` where the mask is set, and then sets `b` to (f0 b - g0 a) / 2^16 modulo `Q`.
/// Both polynomials of a pair lose the same power of two, which leaves their quotient unchanged.
fn eliminate(mask: i16, f0: i16, g0: i16, a: &mut [i16], b: &mut [i16], count: usize) {
    let factors = [
        f0,
        f0.wrapping_mul(Q_INVERSE),
        g0,
        g0.wrapping_mul(Q_INVERSE),
    ];
    let chunks = count.div_ceil(LANES);
    let (a, _) = a.as_chunks_mut();
    let (b, _) = b.as_chunks_mut();
    lanes(
        mask,
        &factors.map(|factor| [factor; LANES]),
        &mut a[..chunks],
        &mut b[..chunks],
    );
}

// Out of line, the compiler sees that the factors fit in 16 bits, but not that all are equal. It
// then uses 16-bit multiplications, which halves the time.
#[inline(never)]
fn lanes(mask: i16, [f0, f1, g0, g1]: &[Lanes; 4], a: &mut [Lanes], b: &mut [Lanes]) {
    for (a, b) in a.iter_mut().zip(b) {
        for i in 0..LANES {
            let change = mask & (a[i] ^ b[i]);
            let (x, y) = (a[i] ^ change, b[i] ^ change);
            a[i] = x;
            b[i] = montgomery(y, f0[i], f1[i]) - montgomery(x, g0[i], g1[i]);
        }
    }
}

/// x * y / 2^16 modulo `Q`, for |y| at most `Q` / 2 and `scaled` = y / `Q` modulo 2^16. The result
/// is at most |x| / 16 + `Q` / 2, so the difference of two stays below 9,000 in every step.
const fn montgomery(x: i16, y: i16, scaled: i16) -> i16 {
    high(x, y) - high(x.wrapping_mul(scaled), Q as i16)
}

const fn high(x: i16, y: i16) -> i16 {
    ((x as i32 * y as i32) >> 16) as i16
}

/// 1 / x modulo `Q`, as x^(Q - 2).
fn reciprocal(x: i16) -> i16 {
    let (mut result, mut power) = (1, i32::from(x));
    let mut exponent = Q - 2;
    while exponent > 0 {
        if exponent % 2 == 1 {
            result = i32::from(modulo_q(result * power));
        }
        power = i32::from(modulo_q(power * power));
        exponent /= 2;
    }
    modulo_q(result)
}

// Modulo 3.

const WORDS: usize = (P + 1).div_ceil(64);

/// A polynomial with coefficients modulo 3, one bit for each: which are 1 and which are -1.
struct Bits {
    plus: Secret<u64, WORDS>,
    minus: Secret<u64, WORDS>,
}

impl Bits {
    fn new(coefficients: impl IntoIterator<Item = i8>) -> Self {
        let mut bits = Self {
            plus: zeros(),
            minus: zeros(),
        };
        for (i, x) in coefficients.into_iter().enumerate() {
            let x = x.cast_unsigned();
            bits.plus[i / 64] |= u64::from(x & !(x >> 1) & 1) << (i % 64);
            bits.minus[i / 64] |= u64::from(x >> 7) << (i % 64);
        }
        bits
    }

    fn get(&self, i: usize) -> i8 {
        let bit = |words: &[u64; WORDS]| (words[i / 64] >> (i % 64) & 1) as i8;
        bit(&self.plus) - bit(&self.minus)
    }

    /// Multiply by x.
    fn up(&mut self) {
        for words in [&mut self.plus, &mut self.minus] {
            for i in (1..WORDS).rev() {
                words[i] = words[i] << 1 | words[i - 1] >> 63;
            }
            words[0] <<= 1;
        }
    }

    /// Divide by x.
    fn down(&mut self) {
        for words in [&mut self.plus, &mut self.minus] {
            for i in 1..WORDS {
                words[i - 1] = words[i - 1] >> 1 | words[i] << 63;
            }
            words[WORDS - 1] >>= 1;
        }
    }
}

/// 1 / `input` modulo 3, and whether it exists: the input can share a factor with x^P - x - 1.
pub fn modulo_3(input: &[i8; P]) -> (Secret<i8, P>, bool) {
    let mut f = Bits::new((0..=P).map(|i| if i == 0 { 1 } else { -i8::from(i >= P - 1) }));
    let mut g = Bits::new(input.iter().rev().copied());
    let mut v = Bits::new([]);
    let mut r = Bits::new([1]);
    let mut delta = 1;
    for _ in 0..STEPS {
        v.up();
        let (f0, g0) = (f.get(0), g.get(0));
        let mask = i64::from(swap(&mut delta, g0.into())).cast_unsigned();
        // Adding -f0 g0 times the other polynomial removes the constant term.
        let factor = i64::from(-f0 * g0);
        eliminate_bits(mask, factor, &mut f, &mut g);
        eliminate_bits(mask, factor, &mut v, &mut r);
        g.down();
    }
    // The last constant term of `f` is 1 or -1, which is its own inverse.
    let sign = f.get(0);
    let mut inverse = zeros::<i8, P>();
    for (i, to) in inverse.iter_mut().enumerate() {
        *to = sign * v.get(P - 1 - i);
    }
    (inverse, delta == 0)
}

/// Swaps `a` and `b` where the mask is set, and then adds `factor` times `a` to `b`.
fn eliminate_bits(mask: u64, factor: i64, a: &mut Bits, b: &mut Bits) {
    let same = (-(factor & !(factor >> 1) & 1)).cast_unsigned();
    let opposite = (factor >> 1).cast_unsigned();
    for i in 0..WORDS {
        let change = mask & (a.plus[i] ^ b.plus[i]);
        let (a_plus, b_plus) = (a.plus[i] ^ change, b.plus[i] ^ change);
        let change = mask & (a.minus[i] ^ b.minus[i]);
        let (a_minus, b_minus) = (a.minus[i] ^ change, b.minus[i] ^ change);
        (a.plus[i], a.minus[i]) = (a_plus, a_minus);
        let plus = a_plus & same | a_minus & opposite;
        let minus = a_minus & same | a_plus & opposite;
        // Addition modulo 3 of two such pairs of bits.
        let both = (b_plus | minus) ^ (b_minus | plus);
        b.plus[i] = (b_minus | minus) ^ both;
        b.minus[i] = (b_plus | plus) ^ both;
    }
}
