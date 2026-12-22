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
pub(super) const FRODO_PUBLIC_KEY_BYTES: usize = 21_520;
pub(super) const FRODO_CIPHERTEXT_BYTES: usize = 21_696;

/// The key exchange of a session: of its setup, and of each turn of its ratchet.
///
/// The secret of each algorithm enters the same key derivation, so the session stays private
/// while one of them holds, and an algorithm more never weakens it. An algorithm fewer is for a
/// caller whose rules allow only certain ones, or that needs smaller messages.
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
    /// ML-KEM-1024, P-384 and X448, with `FrodoKEM-1344` in the setup and `sntrup1277` in every turn.
    /// NIST standardized neither X448 nor the last two, which avoid the structured lattices of
    /// ML-KEM. It is the default: a transport that names no key exchange gets the widest margin.
    #[default]
    Full,
}

impl KeyExchange {
    pub const ALL: [Self; 3] = [Self::MlKem1024, Self::MlKem1024P384, Self::Full];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem1024 => "mlkem1024",
            Self::MlKem1024P384 => "mlkem1024-p384",
            Self::Full => "mlkem1024-p384-x448-frodokem1344-sntrup1277",
        }
    }

    pub(super) const fn p384(self) -> bool {
        !matches!(self, Self::MlKem1024)
    }

    /// Whether it has the algorithms that NIST did not standardize.
    pub(super) const fn full(self) -> bool {
        matches!(self, Self::Full)
    }

    /// The label of every derivation and ratchet header, so that two exchanges share no key.
    pub(super) const fn protocol(self) -> &'static [u8] {
        match self {
            Self::MlKem1024 => b"stogas.e2ee.ratchet.v1/mlkem1024",
            Self::MlKem1024P384 => b"stogas.e2ee.ratchet.v1/mlkem1024-p384",
            Self::Full => b"stogas.e2ee.ratchet.v1/mlkem1024-p384-x448-frodokem1344-sntrup1277",
        }
    }

    /// The number that names it in the header of both setup messages.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::MlKem1024 => 1,
            Self::MlKem1024P384 => 2,
            Self::Full => 3,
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

    /// The setup's HPKE public key, which has the size of its encapsulation.
    pub(super) const fn hpke_bytes(self) -> usize {
        mlkem::PUBLIC_KEY_BYTES + if self.p384() { POINT_BYTES } else { 0 }
    }

    /// A turn's public keys: ML-KEM-1024, P-384, X448, then sntrup1277.
    #[must_use]
    pub const fn ratchet_key_bytes(self) -> usize {
        self.hpke_bytes()
            + if self.full() {
                X448_BYTES + stogas_sntrup::PUBLIC_KEY_BYTES
            } else {
                0
            }
    }

    /// A turn's ciphertexts: ML-KEM-1024, then sntrup1277.
    pub(super) const fn ratchet_ciphertext_bytes(self) -> usize {
        mlkem::CIPHERTEXT_BYTES
            + if self.full() {
                stogas_sntrup::CIPHERTEXT_BYTES
            } else {
                0
            }
    }

    /// The header, the environment, the challenge and the HPKE public key, then the `FrodoKEM` and
    /// X448 public keys of a second exchange.
    #[must_use]
    pub const fn client_setup_bytes(self) -> usize {
        self.hello_hpke_end()
            + if self.full() {
                FRODO_PUBLIC_KEY_BYTES + X448_BYTES
            } else {
                0
            }
    }

    pub(super) const fn hello_hpke_end(self) -> usize {
        HEADER_BYTES + 1 + 32 + self.hpke_bytes()
    }

    /// The header, the session ID, the idle seconds and the encapsulation, then the ratchet's
    /// first public keys, then what answers a second exchange: a `FrodoKEM` ciphertext and an X448
    /// public key.
    pub(super) const fn server_prefix_bytes(self) -> usize {
        self.ratchet_key_end()
            + if self.full() {
                FRODO_CIPHERTEXT_BYTES + X448_BYTES
            } else {
                0
            }
    }

    pub(super) const fn encapsulation_end(self) -> usize {
        HEADER_BYTES + 32 + 4 + self.hpke_bytes()
    }

    pub(super) const fn ratchet_key_end(self) -> usize {
        self.encapsulation_end() + self.ratchet_key_bytes()
    }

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
