//! Arithmetic in Z[x] / (x^P - x - 1) and with its coefficients.

#![expect(
    clippy::cast_possible_truncation,
    reason = "A representative nearest to zero fits the smaller type."
)]

use crate::{P, Q, Secret, zeros};

/// The representative of `x` modulo `Q` that is nearest to zero, for |x| below 2^26.
pub fn modulo_q(x: i32) -> i16 {
    nearest::<{ Q as i64 }>(x) as i16
}

/// The representative of `x` modulo 3 that is nearest to zero, for |x| below 2^26.
pub fn modulo_3(x: i32) -> i8 {
    nearest::<3>(x) as i8
}

/// Subtracts the multiple of an odd `M` that is nearest to `x`. The reciprocal is off by at most
/// 1/2, so the scaled quotient is off by less than 2^25 / 2^40. The quotient itself is at least
/// 1 / 2M away from the halves where rounding changes, which is more than 2^-15 for M below 2^14.
fn nearest<const M: i64>(x: i32) -> i32 {
    let reciprocal = const { ((1 << 40) + M / 2) / M };
    let x = i64::from(x);
    let quotient = (x * reciprocal + (1 << 39)) >> 40;
    (x - quotient * M) as i32
}

/// The product before any reduction. Each sum has at most 2P terms of at most `Q` / 2.
pub fn multiply(f: &[i16; P], g: &[i8; P]) -> Secret<i32, P> {
    let mut reversed = zeros::<i16, P>();
    for (to, g) in reversed.iter_mut().zip(g.iter().rev()) {
        *to = i16::from(*g);
    }
    let sum = |f: &[i16], g: &[i16]| -> i32 {
        f.iter()
            .zip(g)
            .map(|(f, g)| i32::from(*f) * i32::from(*g))
            .sum()
    };
    let mut product = zeros::<i32, P>();
    for (i, x) in product.iter_mut().enumerate() {
        *x = sum(&f[..=i], &reversed[P - 1 - i..]);
    }
    for i in 0..P - 1 {
        // x^(P + i) = x^(i + 1) + x^i
        let high = sum(&f[i + 1..], &reversed[..P - 1 - i]);
        product[i] += high;
        product[i + 1] += high;
    }
    product
}
