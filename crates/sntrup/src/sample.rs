//! Random polynomials with small coefficients.

use crate::{P, Secret, W, zeros};

fn words<E>(random: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Secret<u32, P>, E> {
    let mut words = zeros::<u32, P>();
    let mut bytes = zeros::<[u8; 4], P>();
    random(bytes.as_flattened_mut())?;
    for (word, bytes) in words.iter_mut().zip(bytes.iter()) {
        *word = u32::from_le_bytes(*bytes);
    }
    Ok(words)
}

/// Independent coefficients, each -1, 0 or 1.
pub fn small<E>(random: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Secret<i8, P>, E> {
    let mut small = zeros::<i8, P>();
    for (to, word) in small.iter_mut().zip(words(random)?.iter()) {
        *to = tag(((word & 0x3fff_ffff) * 3) >> 30);
    }
    Ok(small)
}

/// `W` coefficients of -1 or 1 at random places, and zeros elsewhere. Each coefficient is the low
/// two bits of a random number, and sorting the numbers shuffles the coefficients.
pub fn short<E>(random: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Secret<i8, P>, E> {
    let mut words = words(random)?;
    for (i, word) in words.iter_mut().enumerate() {
        *word = if i < W { *word & !1 } else { *word & !3 | 1 };
    }
    sort(&mut words);
    let mut short = zeros::<i8, P>();
    for (to, word) in short.iter_mut().zip(words.iter()) {
        *to = tag(word & 3);
    }
    Ok(short)
}

const fn tag(bits: u32) -> i8 {
    bits.to_le_bytes()[0].cast_signed() - 1
}

/// Batcher's merge exchange (Knuth, volume 3, algorithm 5.2.2M). The pairs that it compares
/// depend only on how many numbers there are.
fn sort(words: &mut [u32; P]) {
    let top = P.next_power_of_two() / 2;
    let mut block = top;
    while block > 0 {
        order(words, 0, block, block);
        let mut distance = top;
        while distance > block {
            order(words, block, distance, block);
            distance /= 2;
        }
        block /= 2;
    }
}

/// Put the numbers at `i + low` and `i + high` in order, for each `i` whose bit `block` is zero.
fn order(words: &mut [u32; P], low: usize, high: usize, block: usize) {
    for start in (0..P - high).step_by(2 * block) {
        let (left, right) = words.split_at_mut(start + high);
        for (a, b) in left[start + low..].iter_mut().zip(right).take(block) {
            // All ones when b < a, from the borrow of b - a.
            let less = *b ^ ((*b ^ *a) | (b.wrapping_sub(*a) ^ *a));
            let swap = (less.cast_signed() >> 31).cast_unsigned() & (*a ^ *b);
            *a ^= swap;
            *b ^= swap;
        }
    }
}
