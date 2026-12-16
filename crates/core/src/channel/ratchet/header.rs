//! Fixed-width encrypted headers. Every message carries the complete public
//! keys and the complete KEM ciphertext of its turn, so no padding is needed. The
//! visible request number is the standard 96-bit GCM nonce: each header key belongs
//! to one direction, which uses each request number at most once.

use super::{
    Error, Secret, Suite,
    keys::{CIPHERTEXT_BYTES, PublicKeys},
};
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut as _, KeyInit as _},
};
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

const fn fields_bytes(suite: Suite) -> usize {
    suite.public_key_bytes() + CIPHERTEXT_BYTES + 16
}

pub(super) const fn header_bytes(suite: Suite) -> usize {
    fields_bytes(suite) + 16
}

fn nonce(request: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&request.to_be_bytes());
    nonce
}

pub(super) struct HeaderCipher {
    aead: Aes256Gcm,
    suite: Suite,
}

impl HeaderCipher {
    pub fn new(suite: Suite, key: &Secret) -> Self {
        Self {
            aead: Aes256Gcm::new_from_slice(key.as_ref()).expect("fixed AES-256 key size"),
            suite,
        }
    }

    pub fn seal(&self, header: &Header, request: u64) -> Result<Vec<u8>, Error> {
        let mut plaintext = header.encode();
        let tag = self
            .aead
            .encrypt_inout_detached(
                &nonce(request).into(),
                self.suite.protocol(),
                plaintext.as_mut_slice().into(),
            )
            .map_err(|_| Error::Crypto)?;
        let mut output = Vec::with_capacity(header_bytes(self.suite));
        output.extend_from_slice(&plaintext);
        output.extend_from_slice(&tag);
        Ok(output)
    }

    pub fn open(&self, encoded: &[u8], request: u64) -> Result<Header, Error> {
        let fields = fields_bytes(self.suite);
        if encoded.len() != header_bytes(self.suite) {
            return Err(Error::Record);
        }
        let mut plaintext = Zeroizing::new(encoded[..fields].to_vec());
        self.aead
            .decrypt_inout_detached(
                &nonce(request).into(),
                self.suite.protocol(),
                plaintext.as_mut_slice().into(),
                encoded[fields..].try_into().map_err(|_| Error::Record)?,
            )
            .map_err(|_| Error::Authentication)?;
        Header::decode(self.suite, &plaintext)
    }
}

#[derive(Clone)]
pub(super) struct Header {
    pub public: PublicKeys,
    pub ciphertext: [u8; CIPHERTEXT_BYTES],
    pub previous: u64,
    pub number: u64,
}

impl Header {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            self.public.as_bytes().len() + CIPHERTEXT_BYTES + 16,
        ));
        bytes.extend_from_slice(self.public.as_bytes());
        bytes.extend_from_slice(&self.ciphertext);
        bytes.extend_from_slice(&self.previous.to_be_bytes());
        bytes.extend_from_slice(&self.number.to_be_bytes());
        bytes
    }

    fn decode(suite: Suite, bytes: &[u8]) -> Result<Self, Error> {
        let keys = suite.public_key_bytes();
        let (public, rest) = bytes.split_at_checked(keys).ok_or(Error::Record)?;
        let (ciphertext, counters) = rest
            .split_at_checked(CIPHERTEXT_BYTES)
            .ok_or(Error::Record)?;
        let counters: &[u8; 16] = counters.try_into().map_err(|_| Error::Record)?;
        Ok(Self {
            public: PublicKeys::new(suite, public)?,
            ciphertext: ciphertext.try_into().map_err(|_| Error::Record)?,
            previous: u64::from_be_bytes(counters[..8].try_into().map_err(|_| Error::Record)?),
            number: u64::from_be_bytes(counters[8..].try_into().map_err(|_| Error::Record)?),
        })
    }

    /// Identifies the turn: every header of one turn carries the same keys, ciphertext and
    /// previous count.
    pub fn turn(&self) -> [u8; 64] {
        let mut hash = Sha512::new();
        hash.update(self.public.as_bytes());
        hash.update(self.ciphertext);
        hash.update(self.previous.to_be_bytes());
        hash.finalize().into()
    }
}
