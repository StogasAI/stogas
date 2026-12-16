//! Double Ratchet with encrypted headers and a complete key exchange in every turn: P-384 with
//! ML-KEM-1024, and X448 beside them in key exchange 2.
//!
//! State transitions follow PQ2HE; the wire encoding and domain-separated KDFs
//! are Stogas-specific. No sparse KEM fragments or protocol negotiation.

use super::Error;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

mod header;
mod keys;
mod peer;

pub(super) use keys::x448;
pub use peer::{InitialKey, Peer};

// These are one bound: outstanding starts, replay distance, and retained keys.
pub const MAX_SKIPPED_KEYS: usize = 256;
pub const SKIPPED_KEY_LIFETIME_MS: u64 = 60_000;
// Caps encryption usage per header key; ServerSession also caps cumulative
// authentication work. Both enter the tested GCM usage bound.
pub(super) const MAX_CHAIN_MESSAGES: u64 = 1 << 24;
/// The largest header of any suite, which bounds the wire size of a request or response.
pub const MAX_HEADER_BYTES: usize = Suite::P384X448MlKem1024.header_bytes();
type Secret = Zeroizing<[u8; 32]>;

/// The exchanges of each turn. The setup's key exchange selects the suite: key exchange 1 keeps
/// the registered pair alone, and key exchange 2 adds X448, as its setup does. Each suite has its
/// own label in every derivation and header, so the two never share a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    P384MlKem1024,
    P384X448MlKem1024,
}

impl Suite {
    pub const ALL: [Self; 2] = [Self::P384MlKem1024, Self::P384X448MlKem1024];

    pub(super) const fn protocol(self) -> &'static [u8] {
        match self {
            Self::P384MlKem1024 => b"stogas.e2ee.pqdr.v1_P384_MLKEM1024_HKDFSHA512_AES256GCM",
            Self::P384X448MlKem1024 => {
                b"stogas.e2ee.pqdr.v1_P384_X448_MLKEM1024_HKDFSHA512_AES256GCM"
            }
        }
    }

    const fn x448(self) -> bool {
        matches!(self, Self::P384X448MlKem1024)
    }

    /// The uncompressed P-384 point, the ML-KEM-1024 key, then the X448 key of key exchange 2.
    #[must_use]
    pub const fn public_key_bytes(self) -> usize {
        keys::POINT_BYTES
            + keys::MLKEM_PUBLIC_KEY_BYTES
            + if self.x448() { keys::X448_BYTES } else { 0 }
    }

    #[must_use]
    pub const fn header_bytes(self) -> usize {
        header::header_bytes(self)
    }
}

fn expand<const N: usize>(
    suite: Suite,
    salt: Option<&[u8]>,
    input: &[u8],
    label: &[u8],
) -> Zeroizing<[u8; N]> {
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(salt, input)
        .expand_multi_info(&[suite.protocol(), label], output.as_mut())
        .expect("fixed HKDF outputs are within SHA-512 bounds");
    output
}

fn secret(bytes: &[u8]) -> Secret {
    let mut result = Zeroizing::new([0; 32]);
    result.copy_from_slice(bytes);
    result
}

// Growing vectors and tree nodes move their values without erasing old slots.
// Container-held secrets need fixed allocations; only their pointers may move.
type HeapSecret = Box<Zeroizing<[u8; 32]>>;

#[expect(
    clippy::unnecessary_box_returns,
    reason = "The fixed heap allocation prevents container moves from copying secret bytes."
)]
fn heap_secret(secret: &[u8; 32]) -> HeapSecret {
    let mut owned = Box::new(Zeroizing::new([0; 32]));
    owned.copy_from_slice(secret);
    owned
}

// Admission deadlines apply to delayed request starts. Response keys belong
// to outstanding request owners, which can legitimately wait much longer.
#[derive(Clone, Copy)]
pub(super) enum Retention {
    Timed,
    Owned,
}

impl Retention {
    const fn deadline(self, now: u64) -> Option<u64> {
        match self {
            Self::Timed => Some(now.saturating_add(SKIPPED_KEY_LIFETIME_MS)),
            Self::Owned => None,
        }
    }
}
