//! Content digests and salted commitments.
//!
//! A receipt binds the request and the response by meaning rather than by bytes: each side is
//! hashed in its RFC 8785 form, so whitespace, key order and how a stream was cut into events
//! do not change it. Each digest is then committed under its own salt, random or derived from the
//! client's proof key, which only the client holds. Without that salt, nobody holding a receipt or
//! a log can confirm a guessed prompt by hashing it, and a client can reveal one side's salt
//! without the other's.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use memchr::memchr2;
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use std::io::{self, BufWriter, Write};
use zeroize::Zeroizing;

use crate::canonical_json;

/// SHA-512, because the client chooses what is hashed: a collision would let it claim either
/// of two contents, and SHA-512 keeps collisions out of reach where SHA-256 offers half as much.
pub const DIGEST_BYTES: usize = 64;
pub const SALT_BYTES: usize = 32;
/// SHA-512 as well, so that a receipt and a request record rest on one hash function.
pub const COMMITMENT_BYTES: usize = 64;
const COMMITMENT_DOMAIN: &[u8] = b"stogas.receipt.v1.commitment";
const SALT_DOMAIN: &[u8] = b"stogas.receipt.v1.salt";
/// The largest integer that every JSON reader holds exactly (RFC 7493, section 2.2).
const MAX_EXACT_INTEGER: &[u8] = b"9007199254740991";

pub type ContentDigest = [u8; DIGEST_BYTES];
pub type Salt = [u8; SALT_BYTES];
pub type Commitment = [u8; COMMITMENT_BYTES];

/// The digests that a receipt commits a response to.
///
/// The last event of a Responses stream repeats the whole response, so nothing in that response
/// tells whether the events before it are the ones that the gateway sent. They have a digest of
/// their own. The events of every other stream add up to its response, and a buffered response has
/// none.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseDigest {
    pub response: ContentDigest,
    pub events: Option<ContentDigest>,
}

impl ResponseDigest {
    /// Reads the form that bindings pass on: the response's 64 bytes, and after them the 64 of a
    /// Responses stream's events.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (response, events) = bytes.split_first_chunk()?;
        Some(Self {
            response: *response,
            events: if events.is_empty() {
                None
            } else {
                Some(events.try_into().ok()?)
            },
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &self.response[..],
            self.events.as_ref().map_or(&[], |events| &events[..]),
        ]
        .concat()
    }
}

/// The digest of a buffered response.
impl From<ContentDigest> for ResponseDigest {
    fn from(response: ContentDigest) -> Self {
        Self {
            response,
            events: None,
        }
    }
}

/// What a commitment is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Request,
    Response,
    /// The events of a Responses stream, which hide under the response's salt.
    Events,
}

impl Side {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Request => b"request",
            Self::Response => b"response",
            Self::Events => b"events",
        }
    }

    /// The error for content that differs from what `holder` signs, which is a receipt or a
    /// record. A stream's events are checked after the response that they end with, so that one is
    /// right.
    pub(crate) fn mismatch(self, holder: &str) -> String {
        match self {
            Self::Request => {
                format!(
                    "the request does not match the {holder}. The gateway received a different one"
                )
            }
            Self::Response => {
                format!(
                    "the response does not match the {holder}. The gateway sent a different one"
                )
            }
            Self::Events => format!(
                "the stream's events do not match the {holder}, but its final response does"
            ),
        }
    }
}

impl core::fmt::Display for Side {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Events => "stream's events",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CanonicalError {
    #[error("the JSON is not an object, or an object repeats a key")]
    Json,
    /// RFC 8785 writes every number as a double, so two such integers could share one form.
    #[error("the JSON has an integer outside -9007199254740991 to 9007199254740991")]
    Integer,
}

/// The request as the client sent it, without the top-level `encryption_keys`, whose secrets
/// never reach the provider and must not be revealed to prove the request.
///
/// # Errors
/// Rejects anything but one JSON object without duplicate keys and with exact integers.
pub fn request_digest(body: &[u8]) -> Result<ContentDigest, CanonicalError> {
    let mut value = parse_object(body)?;
    if let Value::Object(object) = &mut value {
        object.remove("encryption_keys");
    }
    digest(&value)
}

/// A buffered response, without the top-level `stogas` object that carries its receipt. A saved
/// canonical response, such as the one a stream assembles to, has no `stogas` object and hashes
/// the same.
///
/// # Errors
/// Rejects anything but one JSON object without duplicate keys and with exact integers.
pub fn response_digest(body: &[u8]) -> Result<ContentDigest, CanonicalError> {
    let mut value = parse_object(body)?;
    if let Value::Object(object) = &mut value {
        object.remove("stogas");
    }
    digest(&value)
}

/// # Errors
/// Rejects numbers that RFC 8785 cannot write, which a parsed value can still hold.
pub fn digest(value: &Value) -> Result<ContentDigest, CanonicalError> {
    let mut hash = Sha512::new();
    update(&mut hash, value).map_err(|_| CanonicalError::Json)?;
    Ok(hash.finalize().into())
}

/// Continues a hash with a value's canonical form. The text goes straight into the hash, because
/// a second copy of a long conversation would double what its receipt needs of memory.
pub(crate) fn update(hash: &mut Sha512, value: &Value) -> io::Result<()> {
    struct Hashing<'a>(&'a mut Sha512);
    impl Write for Hashing<'_> {
        fn write(&mut self, text: &[u8]) -> io::Result<usize> {
            self.0.update(text);
            Ok(text.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = BufWriter::new(Hashing(hash));
    canonical_json::write(&mut output, value)?;
    output.flush()
}

/// The digest of a list that is read one value at a time: that of the JSON array which holds the
/// values in order.
#[derive(Debug, Default)]
pub(super) struct ListHash(Option<Sha512>);

impl ListHash {
    /// # Errors
    /// Rejects numbers that RFC 8785 cannot write, as [`digest`] does.
    pub(super) fn push(&mut self, value: &Value) -> Result<(), CanonicalError> {
        let hash = match &mut self.0 {
            Some(hash) => {
                hash.update(b",");
                hash
            }
            empty => empty.insert(Sha512::new_with_prefix(b"[")),
        };
        update(hash, value).map_err(|_| CanonicalError::Json)
    }

    /// The digest, or nothing when the list has no value.
    pub(super) fn finish(self) -> Option<ContentDigest> {
        self.0.map(|hash| hash.chain_update(b"]").finalize().into())
    }
}

/// The value that a receipt signs for one side. Its salt makes it reveal nothing about the
/// content, and the side keeps one commitment from passing as another.
#[must_use]
pub fn commitment(side: Side, salt: &Salt, digest: &ContentDigest) -> Commitment {
    Sha512::new()
        .chain_update(COMMITMENT_DOMAIN)
        .chain_update([0])
        .chain_update(side.label())
        .chain_update([0])
        .chain_update(salt)
        .chain_update(digest)
        .finalize()
        .into()
}

/// The commitments that a receipt signs and that the request's record holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Commitments {
    pub request: Commitment,
    pub response: Commitment,
    /// Only for a Responses stream.
    pub events: Option<Commitment>,
}

impl Commitments {
    #[must_use]
    pub fn new(
        [request_salt, response_salt]: &[Salt; 2],
        request: &ContentDigest,
        response: &ResponseDigest,
    ) -> Self {
        Self {
            request: commitment(Side::Request, request_salt, request),
            response: commitment(Side::Response, response_salt, &response.response),
            events: response
                .events
                .map(|events| commitment(Side::Events, response_salt, &events)),
        }
    }
}

/// A client's secret that the gateway derives each request's salts from, in place of random ones.
///
/// Its holder derives them again for any request that it sent with the key, so the commitments in
/// the request's record prove its content without the receipt.
#[derive(Clone)]
pub struct ProofKey(Zeroizing<[u8; PROOF_KEY_BYTES]>);
pub const PROOF_KEY_BYTES: usize = 32;

impl ProofKey {
    /// A new key from the system's random source.
    ///
    /// # Errors
    /// The system has no random source.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut key = Zeroizing::new([0; PROOF_KEY_BYTES]);
        getrandom::fill(key.as_mut())?;
        Ok(Self(key))
    }

    /// Reads a key in its only form, 32 bytes as unpadded base64url.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok()?);
        let mut key = Zeroizing::new([0; PROOF_KEY_BYTES]);
        (decoded.len() == PROOF_KEY_BYTES).then(|| {
            key.copy_from_slice(&decoded);
            Self(key)
        })
    }

    /// The key in its only form, as `Stogas-Proof-Key` sends it.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0.as_slice()))
    }

    /// The salts that the key gives one request: HKDF-SHA512 of the key, with
    /// `stogas.receipt.v1.salt`, a zero byte, the request ID, a zero byte and the side as its
    /// info. The ID must have the form that the gateway writes, 36 lowercase characters, because
    /// another form of the same ID would give other salts.
    #[must_use]
    pub fn salts(&self, request_id: &str) -> Option<[Salt; 2]> {
        let canonical = request_id.len() == 36
            && request_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            });
        if !canonical {
            return None;
        }
        let hkdf = Hkdf::<Sha512>::new(None, self.0.as_slice());
        let mut salts = [[0; SALT_BYTES]; 2];
        for (side, salt) in [Side::Request, Side::Response].into_iter().zip(&mut salts) {
            hkdf.expand_multi_info(
                &[SALT_DOMAIN, &[0], request_id.as_bytes(), &[0], side.label()],
                salt,
            )
            .ok()?;
        }
        Some(salts)
    }
}

impl std::fmt::Debug for ProofKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ProofKey(..)")
    }
}

/// Read one JSON object as a receipt reads content: without duplicate keys or invalid Unicode,
/// and with exact integers.
///
/// # Errors
/// Rejects anything else.
pub fn parse_object(bytes: &[u8]) -> Result<Value, CanonicalError> {
    let value = parse(bytes)?;
    if !value.is_object() {
        return Err(CanonicalError::Json);
    }
    Ok(value)
}

/// The deepest nesting that the gateway admits in a request, so that every request it admits
/// can carry a receipt.
const MAX_DEPTH: usize = 128;

/// One JSON value, read strictly, whose integers RFC 8785 writes exactly.
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, CanonicalError> {
    let value = crate::strict_json::from_slice_nested(bytes, MAX_DEPTH)
        .map_err(|_| CanonicalError::Json)?;
    // The parsed value cannot tell an integer beyond 2^64 from a float, so read the tokens.
    check_integers(bytes)?;
    Ok(value)
}

/// Rejects an integer token beyond the exact range. A token with a fraction or an exponent is
/// a double to every provider, so RFC 8785's double form already means the same number.
/// The input is valid JSON, so strings end and escapes are complete.
fn check_integers(bytes: &[u8]) -> Result<(), CanonicalError> {
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'"' => {
                index += 1;
                while let Some(ahead) = memchr2(b'"', b'\\', &bytes[index..]) {
                    let escape = bytes[index + ahead] == b'\\';
                    index += ahead + 1 + usize::from(escape);
                    if !escape {
                        break;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = index;
                while bytes.get(index).is_some_and(|byte| {
                    matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                }) {
                    index += 1;
                }
                let token = &bytes[start..index];
                if !token.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
                    let digits = token.strip_prefix(b"-").unwrap_or(token);
                    if digits.len() > MAX_EXACT_INTEGER.len()
                        || digits.len() == MAX_EXACT_INTEGER.len() && digits > MAX_EXACT_INTEGER
                    {
                        return Err(CanonicalError::Integer);
                    }
                }
            }
            _ => index += 1,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
