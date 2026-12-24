use stogas_core::channel::KeyExchange;

/// The key exchange that the length of an input picks. The others change only the size of the
/// ratchet's header, and under the sanitizer their turns take ten and two hundred times as long,
/// so only a few lengths pick them.
pub const fn picked(input: &[u8]) -> KeyExchange {
    match input.len() {
        64 => KeyExchange::MlKem1024X448Sntrup1277,
        65..=128 => KeyExchange::MlKem1024P384,
        _ => KeyExchange::MlKem1024,
    }
}
