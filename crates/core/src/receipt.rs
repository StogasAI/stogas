//! One signature over salted content commitments and the canonical Stogas metadata bag.
//!
//! The gateway signs `stogas.receipt.v1`, a zero byte, the request commitment, the response
//! commitment, for a Responses stream also the commitment to its events, and the SHA-512 of the
//! RFC 8785 metadata bag without `receipt` and `salts`. Each commitment hides its side's content
//! digest under a salt that only the client receives (see [`canonical`]), so a receipt proves
//! either side without revealing the other.

use serde::{Deserialize, Serialize};

use crate::canonical_json;
use crate::evidence::boot::VerifiedBoot;
use crate::format::FormatError;
use crate::signing::{PublicKey, Signature};

pub mod canonical;
mod chat;
mod events;
pub(crate) mod http;
mod messages;

pub use canonical::{
    CanonicalError, Commitment, Commitments, ContentDigest, ResponseDigest, Salt, Side,
    request_digest, response_digest,
};
pub use events::{ResponseContent, StreamContent, is_error};

pub const SCHEMA: &str = "stogas.receipt.v1";
pub const MAX_BYTES: usize = 15 * 1024;
// The largest `stogas` object that a gateway can write: the caller's part of the largest request
// record, with its receipt and salts.
pub const MAX_METADATA_BYTES: usize = 96 * 1024;
pub const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024 + MAX_METADATA_BYTES + 16;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the receipt is malformed")]
    Invalid,
    #[error("the response is an error, which has no receipt")]
    Failed,
    #[error("{}", .0.mismatch("receipt"))]
    Content(Side),
    #[error("the {0} cannot be verified. The `stogas` object has no {0} salt")]
    Salt(Side),
    #[error("the receipt is from a different gateway boot")]
    Identity,
    #[error("the receipt's signature is not valid. The gateway did not sign this `stogas` object")]
    Signature,
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    #[error(transparent)]
    Format(#[from] FormatError),
}

impl Error {
    /// Stable reason for bindings; callers never classify failures by parsing display text.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid_receipt",
            Self::Failed => "failed_response",
            Self::Content(_) => "receipt_content",
            Self::Salt(_) => "receipt_salt",
            Self::Identity => "receipt_identity",
            Self::Signature => "receipt_signature",
            Self::Canonical(CanonicalError::Json) => "invalid_content",
            Self::Canonical(CanonicalError::Integer) => "inexact_integer",
            Self::Format(error) => error.code(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: String,
    pub boot_sha512: String,
    pub request_commitment: String,
    pub response_commitment: String,
    /// Only for a Responses stream, whose last event alone holds the response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_commitment: Option<String>,
    pub signature: Signature,
}

/// The salts that the receipt commits each side under, as lowercase hex. The response's hides a
/// Responses stream's events too.
///
/// The gateway returns both and keeps neither. To prove one side, share the bag with only that
/// side's salt: the other side's commitment then reveals nothing, not even whether a guess is
/// right.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Salts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

/// A receipt and the salts it was signed with, as the gateway returns them.
#[derive(Debug, Serialize)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub salts: Salts,
}

/// This confirms metadata, and each side whose content was checked, under an appraised boot
/// key. It does not renew the boot's authorization or establish when inference ran.
#[derive(Debug, Serialize)]
pub struct VerifiedReceipt {
    pub node_id: String,
    pub boot_sha512: String,
    pub request_commitment: String,
    pub response_commitment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_commitment: Option<String>,
    /// Whether the request was checked against its commitment, rather than left hidden.
    pub request_verified: bool,
    pub response_verified: bool,
    /// Only for a Responses stream. A caller who has just its response leaves the events unchecked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_verified: Option<bool>,
}

impl Receipt {
    /// # Errors
    /// Rejects malformed/ambiguous JSON, unknown fields and oversized receipts.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let value = crate::strict_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        crate::format::check(&value, SCHEMA)?;
        serde_json::from_value(value).map_err(|_| Error::Invalid)
    }

    /// Verify using the retained request appraisal or an independently verified historical
    /// boot. Each side given checks the caller's own digest of that side's content; a side left
    /// out stays hidden and is signed only as its commitment.
    ///
    /// # Errors
    /// Rejects altered content, boot references, schema, keys or signatures, and a checked
    /// side whose salt is missing.
    pub fn verify(
        &self,
        boot: &VerifiedBoot,
        request: Option<&ContentDigest>,
        response: Option<&ResponseDigest>,
        salts: &Salts,
        metadata: &serde_json::Value,
    ) -> Result<VerifiedReceipt, Error> {
        self.verify_key(
            &boot.record().report_data.signing_public_key,
            boot.document_sha512(),
            request,
            response,
            salts,
            &metadata_digest(metadata)?,
        )?;
        Ok(VerifiedReceipt {
            node_id: boot.hardware().node_id().to_owned(),
            boot_sha512: self.boot_sha512.clone(),
            request_commitment: self.request_commitment.clone(),
            response_commitment: self.response_commitment.clone(),
            events_commitment: self.events_commitment.clone(),
            request_verified: request.is_some(),
            response_verified: response.is_some(),
            events_verified: self
                .events_commitment
                .as_ref()
                .map(|_| response.is_some_and(|response| response.events.is_some())),
        })
    }

    fn verify_key(
        &self,
        public_key: &PublicKey,
        boot: &[u8; 64],
        request: Option<&ContentDigest>,
        response: Option<&ResponseDigest>,
        salts: &Salts,
        metadata: &[u8; 64],
    ) -> Result<(), Error> {
        if self.schema != SCHEMA {
            return Err(Error::Invalid);
        }
        if self.boot_sha512 != hex::encode(boot) {
            return Err(Error::Identity);
        }
        let commitments = Commitments::parse(
            &self.request_commitment,
            &self.response_commitment,
            self.events_commitment.as_deref(),
        )?;
        // The signature comes first, so that an error about content speaks of a genuine receipt.
        public_key
            .verify(&message(&commitments, metadata), &self.signature)
            .map_err(|_| Error::Signature)?;
        commitments.check(request, response, salts)
    }
}

impl Commitments {
    /// Reads commitments from the lowercase hex of a receipt or a record.
    pub(crate) fn parse(
        request: &str,
        response: &str,
        events: Option<&str>,
    ) -> Result<Self, Error> {
        Ok(Self {
            request: decode_hex(request)?,
            response: decode_hex(response)?,
            events: events.map(decode_hex).transpose()?,
        })
    }

    /// Checks the caller's own digests, each under the salt of its side. A stream's events have to
    /// match a commitment of their own, so the receipt of a response that was not streamed cannot
    /// vouch for events that somebody made up around it.
    pub(crate) fn check(
        &self,
        request: Option<&ContentDigest>,
        response: Option<&ResponseDigest>,
        salts: &Salts,
    ) -> Result<(), Error> {
        for (side, digest, salt, commitment) in [
            (Side::Request, request, &salts.request, Some(self.request)),
            (
                Side::Response,
                response.map(|response| &response.response),
                &salts.response,
                Some(self.response),
            ),
            (
                Side::Events,
                response.and_then(|response| response.events.as_ref()),
                &salts.response,
                self.events,
            ),
        ] {
            let Some(digest) = digest else { continue };
            let salt = decode_hex(salt.as_deref().ok_or(Error::Salt(side))?)?;
            if commitment != Some(canonical::commitment(side, &salt, digest)) {
                return Err(Error::Content(side));
            }
        }
        Ok(())
    }
}

/// What the signature covers. A message with the commitment to a stream's events is 64 bytes
/// longer than one without it, so taking the events' commitment out of a receipt breaks its
/// signature.
pub(crate) fn message(commitments: &Commitments, metadata: &[u8; 64]) -> Vec<u8> {
    let events = commitments.events.as_ref().map_or(&[][..], |events| events);
    [
        SCHEMA.as_bytes(),
        b"\0",
        &commitments.request,
        &commitments.response,
        events,
        metadata,
    ]
    .concat()
}

/// The complete metadata bag is authenticated, excluding the receipt and its salts.
#[derive(Debug, Serialize)]
pub struct VerifiedMetadata {
    /// The bag as received, including the receipt but not the salts.
    pub metadata: serde_json::Value,
    pub receipt: VerifiedReceipt,
}

/// Content digests and the final metadata bag, read before the signing boot is appraised.
/// Nothing here is authenticated until `verify` succeeds.
pub struct Signed {
    metadata: serde_json::Value,
    request: Option<ContentDigest>,
    response: Option<ResponseDigest>,
}

impl Signed {
    /// Read a buffered response whose body carries its `stogas` bag.
    ///
    /// # Errors
    /// Rejects malformed or oversized responses and metadata, and an error, which has no bag.
    pub fn buffered(request: Option<ContentDigest>, body: &[u8]) -> Result<Self, Error> {
        if body.len() > MAX_BUFFERED_BYTES {
            return Err(Error::Invalid);
        }
        let mut value = canonical::parse_object(body)?;
        let metadata = value
            .as_object_mut()
            .and_then(|object| object.remove("stogas"))
            .filter(serde_json::Value::is_object);
        let Some(metadata) = metadata else {
            return Err(if is_error(&value) {
                Error::Failed
            } else {
                Error::Invalid
            });
        };
        let response = canonical::digest(&value)?;
        Self::new(request, metadata, Some(response.into()))
    }

    /// Pair a detached final `stogas` bag with content digests computed locally. A side
    /// without a digest stays hidden.
    ///
    /// # Errors
    /// Rejects malformed or oversized metadata.
    pub fn detached(
        request: Option<ContentDigest>,
        metadata: &[u8],
        response: Option<ResponseDigest>,
    ) -> Result<Self, Error> {
        if metadata.len() > MAX_METADATA_BYTES {
            return Err(Error::Invalid);
        }
        let metadata = crate::strict_json::from_slice(metadata).map_err(|_| Error::Invalid)?;
        Self::new(request, metadata, response)
    }

    fn new(
        request: Option<ContentDigest>,
        metadata: serde_json::Value,
        response: Option<ResponseDigest>,
    ) -> Result<Self, Error> {
        if !metadata.is_object() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            metadata,
            request,
            response,
        })
    }

    /// The boot the receipt names, for locating its archived evidence. `verify`
    /// rejects the receipt unless the appraised boot is this exact document.
    #[must_use]
    pub fn boot_sha512(&self) -> Option<&str> {
        self.metadata.pointer("/receipt/boot_sha512")?.as_str()
    }

    /// The bag as received, salts included, for writing a proof that reveals chosen sides.
    #[must_use]
    pub const fn metadata(&self) -> &serde_json::Value {
        &self.metadata
    }

    /// # Errors
    /// Rejects malformed receipts, changed content and incorrect signatures.
    pub fn verify(self, boot: &VerifiedBoot) -> Result<VerifiedMetadata, Error> {
        let mut metadata = self.metadata;
        let object = metadata.as_object_mut().ok_or(Error::Invalid)?;
        let salts: Salts = match object.remove("salts") {
            Some(salts) => serde_json::from_value(salts).map_err(|_| Error::Invalid)?,
            None => Salts::default(),
        };
        let receipt = object.get("receipt").ok_or(Error::Invalid)?;
        let receipt = Receipt::parse(&serde_json::to_vec(receipt).map_err(|_| Error::Invalid)?)?;
        let receipt = receipt.verify(
            boot,
            self.request.as_ref(),
            self.response.as_ref(),
            &salts,
            &metadata,
        )?;
        Ok(VerifiedMetadata { metadata, receipt })
    }
}

/// Verify a buffered response and its appended bag against the request's digest.
///
/// # Errors
/// Rejects malformed/oversized responses and incorrect signatures or content.
pub fn verify_buffered(
    boot: &VerifiedBoot,
    request: &ContentDigest,
    body: &[u8],
) -> Result<VerifiedMetadata, Error> {
    Signed::buffered(Some(*request), body)?.verify(boot)
}

/// Streaming verification. The terminal delimiter is withheld until `finish`.
pub struct Stream {
    request: ContentDigest,
    body: http::SseBody,
}

/// SSE framing guard for encrypted responses even when receipts were not requested.
///
/// Release the terminal delimiter only after authenticated record completion and outer EOF. The
/// authenticated end proves that the gateway ended the stream, so a stream may also end between
/// events without a terminal event, as the gateway ends one after an error event.
pub struct StreamCompletion(http::SseBody);
impl Default for StreamCompletion {
    fn default() -> Self {
        Self(http::SseBody::transport())
    }
}
impl StreamCompletion {
    /// # Errors
    /// Rejects malformed or post-terminal SSE framing.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        self.0.push(bytes)
    }
    /// Whether the stream ended with a terminal event, whose delimiter the caller now releases.
    /// The caller must first authenticate record completion and EOF.
    ///
    /// # Errors
    /// Rejects a stream that ended inside an event.
    pub fn finish(self) -> Result<bool, Error> {
        self.0.ended()
    }
}
impl Stream {
    #[must_use]
    pub fn new(request: ContentDigest) -> Self {
        Self {
            request,
            body: http::SseBody::new(),
        }
    }
    /// # Errors
    /// Rejects malformed, repeated, misplaced or oversized stream metadata, and events that
    /// do not assemble to a response.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        self.body.push(bytes)
    }
    /// The caller must authenticate transport EOF, then append `\n\n` only after this returns the
    /// verified bag. A stream that the gateway ended with an error event has none, and the client
    /// has already read all of it.
    ///
    /// # Errors
    /// Rejects incomplete streams, changed content and invalid receipt signatures.
    pub fn finish(self, boot: &VerifiedBoot) -> Result<Option<VerifiedMetadata>, Error> {
        let (metadata, content) = match self.body.finish() {
            Ok(signed) => signed,
            Err(Error::Failed) => return Ok(None),
            Err(error) => return Err(error),
        };
        let signed = Signed::detached(Some(self.request), &metadata, Some(content.digest()?))?;
        signed.verify(boot).map(Some)
    }
}

/// The response that a complete saved stream carries, as its receipt signs it, and the stream's
/// `stogas` bag. Write the response out to share it as a proof.
///
/// # Errors
/// Rejects incomplete or malformed streams, and one that ended with an error.
pub fn stream_response(saved: &[u8]) -> Result<(ResponseContent, Vec<u8>), Error> {
    let mut body = http::SseBody::new();
    body.push(&sent(saved))?;
    let (metadata, content) = body.finish()?;
    Ok((content, metadata))
}

/// A saved stream with the line ends that the gateway sent. Windows tools write CRLF, and a shell
/// drops the last line ends of what it keeps in a variable. An event's JSON holds neither.
fn sent(saved: &[u8]) -> Vec<u8> {
    let mut sent = Vec::with_capacity(saved.len() + 2);
    for line in saved.trim_ascii_end().split(|byte| *byte == b'\n') {
        sent.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        sent.push(b'\n');
    }
    sent.push(b'\n');
    sent
}

/// The response that a complete saved stream carries, as a request record commits it, whether
/// or not the stream has a receipt.
///
/// # Errors
/// Rejects incomplete or malformed streams, and one that ended with an error.
pub fn stream_content(saved: &[u8]) -> Result<ResponseContent, Error> {
    let mut content = StreamContent::default();
    let sent = sent(saved);
    let mut rest = &sent[..];
    while !rest.is_empty() {
        let end = rest
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .ok_or(Error::Invalid)?;
        content.push(&rest[..end + 2])?;
        rest = &rest[end + 2..];
    }
    content.finish()
}

/// Verify a detached final `stogas` bag against content digests computed locally. A side
/// without a digest stays hidden.
///
/// # Errors
/// Rejects malformed metadata, changed content and invalid signatures.
pub fn verify_metadata(
    bytes: &[u8],
    boot: &VerifiedBoot,
    request: Option<&ContentDigest>,
    response: Option<&ResponseDigest>,
) -> Result<VerifiedMetadata, Error> {
    Signed::detached(request.copied(), bytes, response.copied())?.verify(boot)
}

/// SHA-512 of the RFC 8785 bag without its receipt and salts. Part of the bag, such as the policy
/// hashes, comes from what customers wrote, so its hash resists collisions at ML-DSA-87's level.
pub(crate) fn metadata_digest(metadata: &serde_json::Value) -> Result<[u8; 64], Error> {
    use sha2::{Digest as _, Sha512};
    let mut metadata = metadata.clone();
    let object = metadata.as_object_mut().ok_or(Error::Invalid)?;
    object.remove("receipt");
    object.remove("salts");
    let canonical = canonical_json::to_vec(&metadata).map_err(|_| Error::Invalid)?;
    if canonical.len() > MAX_METADATA_BYTES {
        return Err(Error::Invalid);
    }
    Ok(Sha512::digest(canonical).into())
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], Error> {
    crate::lower_hex(value).ok_or(Error::Invalid)
}

#[cfg(test)]
mod tests;
