//! The specification's encoding of `P` numbers below one limit.
//!
//! It joins neighbors into one number, level by level. A joined number gives up its low bytes
//! while its limit is not below 2^14. Limits are public, and so are the bytes that `decode` reads.

use crate::P;
use alloc::{vec, vec::Vec};

const JOINABLE: u32 = 1 << 14;

pub const fn length(limit: u32) -> usize {
    let mut limits = [limit; P];
    let (mut count, mut bytes) = (P, 0);
    while count > 1 {
        let mut pair = 0;
        while pair < count / 2 {
            let mut limit = limits[2 * pair] * limits[2 * pair + 1];
            while limit >= JOINABLE {
                limit = limit.div_ceil(256);
                bytes += 1;
            }
            limits[pair] = limit;
            pair += 1;
        }
        if count % 2 == 1 {
            limits[pair] = limits[count - 1];
        }
        count = count.div_ceil(2);
    }
    let mut limit = limits[0];
    while limit > 1 {
        limit = limit.div_ceil(256);
        bytes += 1;
    }
    bytes
}

/// Write the numbers, and use their memory for the joined ones.
pub fn encode(values: &mut [u32], limit: u32, output: &mut [u8]) {
    let mut output = output.iter_mut();
    let mut write = |value: &mut u32, limit: &mut u32| {
        if let Some(byte) = output.next() {
            *byte = value.to_le_bytes()[0];
        }
        *value >>= 8;
        *limit = limit.div_ceil(256);
    };
    let mut limits = vec![limit; values.len()];
    let mut count = values.len();
    while count > 1 {
        for pair in 0..count / 2 {
            let mut value = values[2 * pair] + limits[2 * pair] * values[2 * pair + 1];
            let mut limit = limits[2 * pair] * limits[2 * pair + 1];
            while limit >= JOINABLE {
                write(&mut value, &mut limit);
            }
            (values[pair], limits[pair]) = (value, limit);
        }
        if count % 2 == 1 {
            (values[count / 2], limits[count / 2]) = (values[count - 1], limits[count - 1]);
        }
        count = count.div_ceil(2);
    }
    while limits[0] > 1 {
        write(&mut values[0], &mut limits[0]);
    }
}

/// Read `P` numbers. Bytes that `encode` never writes give numbers below the limit too.
pub fn decode(bytes: &[u8], limit: u32) -> Vec<u32> {
    read(bytes, &[limit; P])
}

fn read(mut bytes: &[u8], limits: &[u32]) -> Vec<u32> {
    if let [limit] = limits {
        let value = bytes
            .iter()
            .rev()
            .fold(0, |value, byte| (value << 8) | u32::from(*byte));
        return vec![value % limit];
    }
    let (pairs, single) = limits.as_chunks::<2>();
    // Every joined pair gave up its low bytes before the next level was written.
    let mut low = Vec::with_capacity(pairs.len());
    let mut joined = Vec::with_capacity(pairs.len() + 1);
    for pair in pairs {
        let (mut value, mut shift, mut limit) = (0, 0, pair[0] * pair[1]);
        while let (true, [byte, rest @ ..]) = (limit >= JOINABLE, bytes) {
            value |= u32::from(*byte) << shift;
            shift += 8;
            limit = limit.div_ceil(256);
            bytes = rest;
        }
        low.push((value, shift));
        joined.push(limit);
    }
    joined.extend_from_slice(single);
    let high = read(bytes, &joined);
    let mut values = Vec::with_capacity(limits.len());
    for ((pair, (low, shift)), high) in pairs.iter().zip(low).zip(&high) {
        let value = low + (high << shift);
        values.extend([value % pair[0], value / pair[0] % pair[1]]);
    }
    if !single.is_empty() {
        values.extend(high.last());
    }
    values
}
