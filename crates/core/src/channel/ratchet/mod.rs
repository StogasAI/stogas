//! The ratchet of a session: every turn has fresh keys, and its requests arrive in any order.
//!
//! The first request of a turn brings fresh public keys of the client and ciphertexts for the
//! server's newest keys. The first reply answers with fresh keys and ciphertexts of the server.
//! Each of the two steps mixes its secrets into the root, which then gives the step's keys:
//!
//! - The client's step gives the keys of the turn's requests, and the key that encrypts the
//!   headers of the replies.
//! - The server's step gives the keys of the turn's replies, and the key that encrypts the headers
//!   of the next turn's requests.
//!
//! The client's first request after a reply opens the next turn. All requests before a reply
//! belong to one turn.
//!
//! This is the Double Ratchet with encrypted headers and a KEM beside its key agreement, as in
//! `SimpleX`'s `PQDR`, with one change for requests that travel side by side: the keys of a turn's
//! requests, and those of its replies, are the leaves of a tree and not the links of a chain. A
//! message that overtakes others costs a path of the tree, however many it overtakes, and a used
//! key still leaves nothing behind that could derive it again. A request and its reply have the
//! same place in the two trees, so a reply needs no number of its own.

use super::{Error, KeyExchange};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

mod client;
mod header;
mod keys;
mod server;
mod tree;

pub use client::{Client, Reply};
pub use keys::KeyPair;
pub use server::Server;
pub use tree::TURN_REQUESTS;

/// How long a request can arrive after a later one.
pub const DELAY_MS: u64 = 60_000;
/// The requests of a session, and the starts that its server authenticates, forged ones included.
/// Both enter the tested GCM usage bound of the headers.
pub const MAX_SESSION_REQUESTS: u64 = 1 << 30;
/// The unused keys that the server keeps at most, in nodes of the two trees. Requests that arrive
/// in a random order need about a third as many as there are requests under way.
const MAX_UNUSED: usize = 2_048;
/// The largest header, which bounds the wire size of a request or response.
pub const MAX_HEADER_BYTES: usize = header_bytes(KeyExchange::Full);

/// Each header of a session has the same size, in both directions.
pub const fn header_bytes(exchange: KeyExchange) -> usize {
    header::header_bytes(exchange)
}

type Secret = Zeroizing<[u8; 32]>;

/// The header and the message key of a request or reply that is to be sent.
pub struct Outgoing {
    pub header: Vec<u8>,
    pub secret: HeapSecret,
}

fn expand<const N: usize>(
    exchange: KeyExchange,
    salt: Option<&Secret>,
    input: &[u8],
    label: &[u8],
) -> Zeroizing<[u8; N]> {
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha512>::new(salt.map(|salt| salt.as_slice()), input)
        .expand_multi_info(&[exchange.protocol(), label], output.as_mut())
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
fn heap_secret(bytes: &[u8]) -> HeapSecret {
    let mut owned = Box::new(Zeroizing::new([0; 32]));
    owned.copy_from_slice(bytes);
    owned
}

/// The root of the session, and the header key of its first turn's requests.
fn initial(exchange: KeyExchange, setup: &Secret) -> (Secret, header::HeaderCipher) {
    let material = expand::<64>(exchange, None, setup.as_ref(), b":Initialization");
    (
        secret(&material[..32]),
        header::HeaderCipher::new(exchange, &material[32..]),
    )
}

#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod vectors;
