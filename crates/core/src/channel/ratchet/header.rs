//! Fixed-width encrypted headers. Every message of an open turn carries the complete public keys
//! and ciphertexts of its side's step, so any message of the turn can arrive first. The visible
//! request number is the standard 96-bit GCM nonce: each header key belongs to one direction of
//! one turn, which uses each request number at most once.

use super::{Error, KeyExchange, Secret, keys::PublicKeys, secret};
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut as _, KeyInit as _},
};
use zeroize::Zeroizing;

const TAG_BYTES: usize = 16;

const fn fields_bytes(exchange: KeyExchange) -> usize {
    exchange.public_key_bytes() + exchange.ciphertext_bytes() + 8
}

pub(super) const fn header_bytes(exchange: KeyExchange) -> usize {
    fields_bytes(exchange) + TAG_BYTES
}

/// One side's step of a turn, as the other side needs it.
#[derive(Clone)]
pub(super) struct Header {
    pub public: PublicKeys,
    pub ciphertexts: Box<[u8]>,
    /// The number of the turn's first request.
    pub first: u64,
}

/// It keeps the key as it is, like every secret, and expands it for each header, which takes less
/// than a microsecond.
#[derive(Clone)]
pub(super) struct HeaderCipher {
    key: Secret,
    exchange: KeyExchange,
}

fn nonce(request: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&request.to_be_bytes());
    nonce
}

impl HeaderCipher {
    pub fn new(exchange: KeyExchange, key: &[u8]) -> Self {
        Self {
            key: secret(key),
            exchange,
        }
    }

    fn aead(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.key.as_slice()).expect("fixed AES-256 key size")
    }

    pub fn seal(&self, header: &Header, request: u64) -> Result<Vec<u8>, Error> {
        let mut sealed = Vec::with_capacity(header_bytes(self.exchange));
        sealed.extend_from_slice(header.public.as_bytes());
        sealed.extend_from_slice(&header.ciphertexts);
        sealed.extend_from_slice(&header.first.to_be_bytes());
        let tag = self
            .aead()
            .encrypt_inout_detached(
                &nonce(request).into(),
                self.exchange.protocol(),
                sealed.as_mut_slice().into(),
            )
            .map_err(|_| Error::Crypto)?;
        sealed.extend_from_slice(&tag);
        Ok(sealed)
    }

    pub fn open(&self, sealed: &[u8], request: u64) -> Result<Header, Error> {
        let (fields, tag) = sealed
            .split_at_checked(fields_bytes(self.exchange))
            .ok_or(Error::Record)?;
        let mut fields = Zeroizing::new(fields.to_vec());
        self.aead()
            .decrypt_inout_detached(
                &nonce(request).into(),
                self.exchange.protocol(),
                fields.as_mut_slice().into(),
                tag.try_into().map_err(|_| Error::Record)?,
            )
            .map_err(|_| Error::Authentication)?;
        let (public, rest) = fields.split_at(self.exchange.public_key_bytes());
        let (ciphertexts, first) = rest.split_at(self.exchange.ciphertext_bytes());
        Ok(Header {
            public: PublicKeys::new(self.exchange, public)?,
            ciphertexts: ciphertexts.into(),
            first: u64::from_be_bytes(first.try_into().map_err(|_| Error::Record)?),
        })
    }
}
