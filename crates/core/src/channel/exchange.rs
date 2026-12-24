//! The algorithms that a session's keys come from.

use crate::{
    attestation::evidence::MAX_EVIDENCE_BYTES,
    curves::{POINT_BYTES, X448_BYTES},
    mlkem,
};
use std::str::FromStr;

pub(super) const HEADER_BYTES: usize = 6;
pub(super) const CLIENT_MESSAGE: u8 = 1;
pub(super) const SERVER_MESSAGE: u8 = 2;

/// The key exchange of a session, which its setup and every turn of its ratchet run anew.
///
/// The secret of each algorithm enters the same key derivation, so the session stays private
/// while one of them holds, and an algorithm more never weakens it. The two smaller ones are for a
/// caller whose rules allow only certain algorithms.
///
/// A number in the header of both setup messages names the key exchange, so a message has that
/// exchange's exact size. The client chooses, and the transcript that every session key derives
/// from holds the choice, so nobody between the two ends can change it. Add a key exchange as a new
/// number and remove one by refusing its number.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeyExchange {
    /// ML-KEM-1024 alone, as the NSA's CNSA 2.0 prescribes.
    MlKem1024,
    /// ML-KEM-1024 with ECDH on P-384. NIST has standardized both, and Europe's agencies ask for
    /// such a pair.
    MlKem1024P384,
    /// ML-KEM-1024 with X448 and `sntrup1277`, which no agency designed. The three rest on
    /// different problems: `sntrup1277` has none of the structure of ML-KEM's lattices, and X448 is
    /// an elliptic curve. It is the default: a transport that names no key exchange gets the widest
    /// margin.
    #[default]
    MlKem1024X448Sntrup1277,
}

impl KeyExchange {
    pub const ALL: [Self; 3] = [
        Self::MlKem1024,
        Self::MlKem1024P384,
        Self::MlKem1024X448Sntrup1277,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem1024 => "mlkem1024",
            Self::MlKem1024P384 => "mlkem1024-p384",
            Self::MlKem1024X448Sntrup1277 => "mlkem1024-x448-sntrup1277",
        }
    }

    /// The label of every derivation and ratchet header, so that two exchanges share no key.
    pub(super) const fn protocol(self) -> &'static [u8] {
        match self {
            Self::MlKem1024 => b"stogas.e2ee.ratchet.v1/mlkem1024",
            Self::MlKem1024P384 => b"stogas.e2ee.ratchet.v1/mlkem1024-p384",
            Self::MlKem1024X448Sntrup1277 => b"stogas.e2ee.ratchet.v1/mlkem1024-x448-sntrup1277",
        }
    }

    /// The number that names it in the header of both setup messages.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::MlKem1024 => 1,
            Self::MlKem1024P384 => 2,
            Self::MlKem1024X448Sntrup1277 => 3,
        }
    }

    #[must_use]
    pub fn of_number(number: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|exchange| exchange.number() == number)
    }

    pub(super) const fn header(self, message: u8) -> [u8; HEADER_BYTES] {
        [b'S', b'T', b'G', b'S', self.number(), message]
    }

    /// One side's public keys: ML-KEM-1024, then P-384, or X448 and sntrup1277.
    #[must_use]
    pub const fn public_key_bytes(self) -> usize {
        mlkem::PUBLIC_KEY_BYTES
            + match self {
                Self::MlKem1024 => 0,
                Self::MlKem1024P384 => POINT_BYTES,
                Self::MlKem1024X448Sntrup1277 => X448_BYTES + stogas_sntrup::PUBLIC_KEY_BYTES,
            }
    }

    /// The ciphertexts for the other side's keys: ML-KEM-1024, then sntrup1277.
    pub(super) const fn ciphertext_bytes(self) -> usize {
        mlkem::CIPHERTEXT_BYTES
            + match self {
                Self::MlKem1024 | Self::MlKem1024P384 => 0,
                Self::MlKem1024X448Sntrup1277 => stogas_sntrup::CIPHERTEXT_BYTES,
            }
    }

    /// The header, the environment and the client's public keys.
    #[must_use]
    pub const fn client_setup_bytes(self) -> usize {
        HEADER_BYTES + 1 + self.public_key_bytes()
    }

    /// The header, the session ID, the idle seconds, the server's public keys and its ciphertexts.
    pub(super) const fn server_prefix_bytes(self) -> usize {
        HEADER_BYTES + 32 + 4 + self.public_key_bytes() + self.ciphertext_bytes()
    }

    /// The prefix, the confirmation, and the evidence after its length.
    #[must_use]
    pub const fn max_server_setup_bytes(self) -> usize {
        self.server_prefix_bytes() + 32 + 4 + MAX_EVIDENCE_BYTES
    }

    /// The key exchange that a hello names, when the hello has that exchange's size.
    #[must_use]
    pub fn of_hello(hello: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|exchange| {
            hello.len() == exchange.client_setup_bytes()
                && hello[..HEADER_BYTES] == exchange.header(CLIENT_MESSAGE)
        })
    }
}

impl FromStr for KeyExchange {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|exchange| exchange.name() == name)
            .ok_or(())
    }
}
