use super::{
    Direction, Error, Kind,
    cipher::{Cipher, SoftwareCipher},
};
mod keys;
use core::marker::PhantomData;
use keys::Keys;
use zeroize::{Zeroize as _, Zeroizing};

pub const MAX_RECORD_BYTES: usize = 64 * 1024;
const TAG_BYTES: usize = 16;
/// A record's length, its kind and its tag. The first record of a request and of a response has a
/// header too.
pub const RECORD_OVERHEAD: usize = 4 + 1 + TAG_BYTES;
pub const MAX_RECORD_PLAINTEXT: usize = MAX_RECORD_BYTES - RECORD_OVERHEAD;
pub(super) const MAX_RECORDS: u64 = 1 << 24;
pub(super) const MAX_REQUEST_BODY: u64 = 128 * 1024 * 1024;
pub(super) const MAX_RESPONSE_BODY: u64 = 64 * 1024 * 1024;
// Only the last record of a request's body may be short, so uploads cannot multiply per-record key
// work with tiny records: metadata, full records and completion.
const MAX_REQUEST_RECORDS: u64 = MAX_REQUEST_BODY.div_ceil(MAX_RECORD_PLAINTEXT as u64) + 2;
pub const MAX_REQUEST_WIRE_BYTES: u64 =
    super::session::REQUEST_PREFIX_BYTES as u64 + MAX_REQUEST_RECORDS * MAX_RECORD_BYTES as u64;
// Padding completes a size to whole blocks or adds up to a sixteenth of it: first to each piece of
// a response and then to all of them together.
const MAX_RESPONSE_PADDED: u64 =
    MAX_RESPONSE_BODY + MAX_RESPONSE_BODY / 16 + MAX_RECORDS * REPLY_BLOCK;
pub const MAX_RESPONSE_WIRE_BYTES: u64 = MAX_RESPONSE_PADDED
    + MAX_RESPONSE_PADDED / 16
    + MAX_RECORDS * RECORD_OVERHEAD as u64
    + MAX_RECORD_BYTES as u64;

/// The blocks of metadata.
const METADATA_BLOCK: u64 = 512;
/// The blocks of each piece of a reply. An event with one token is shorter than a block on every
/// interface, so the records of a stream have one size whatever its tokens are.
const REPLY_BLOCK: u64 = 512;
/// The blocks of a request's body. No larger power of two leaves a short request, with the keys of
/// a new turn, within the ten packets that a connection sends before its first answer.
const REQUEST_BLOCK: u64 = 4096;

/// The size that padding gives to content of this one: a whole number of blocks, or of the steps
/// of Padmé (<https://doi.org/10.2478/popets-2019-0056>) where those are larger.
fn padded(size: u64, block: u64) -> u64 {
    let Some(exponent) = size.checked_ilog2() else {
        return 0;
    };
    let step = 1 << exponent.saturating_sub(exponent.max(1).ilog2() + 1);
    size.next_multiple_of(step.max(block))
}

/// The size that padding gives to the body of a request, in a session and over attested TLS.
#[must_use]
pub fn padded_request(size: usize) -> usize {
    usize::try_from(padded(size as u64, REQUEST_BLOCK)).unwrap_or(size)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Before the single metadata record; a response may first send records without content.
    Metadata,
    Body,
    /// After the last content of a request; only padding and completion may follow.
    Padding,
    /// After a record of a request's body that was not full; only completion may follow.
    Tail,
    Finished,
    Failed,
}

// One owner per direction. No Clone implementation: replaying a chain state
// would reuse its record key and nonce.
pub(super) struct Records<C: Cipher = SoftwareCipher> {
    keys: Option<Keys>,
    cipher: PhantomData<C>,
    header: Option<Vec<u8>>,
    pub(super) sequence: u64,
    pub(super) body_bytes: u64,
    /// The content and padding of the body so far.
    pub(super) padded_bytes: u64,
    /// The part of the body that no short content has ended yet, which the sender completes
    /// together.
    piece_bytes: u64,
    direction: Direction,
    pub(super) phase: Phase,
}

impl<C: Cipher> Records<C> {
    pub(super) fn new(
        secret: &[u8; 32],
        session_id: &[u8; 32],
        number: u64,
        direction: Direction,
        header: Vec<u8>,
    ) -> Result<Self, Error> {
        Ok(Self::from_keys(
            Keys::new(secret, session_id, number, direction)?,
            direction,
            Some(header),
        ))
    }

    const fn from_keys(keys: Keys, direction: Direction, header: Option<Vec<u8>>) -> Self {
        Self {
            keys: Some(keys),
            cipher: PhantomData,
            header,
            sequence: 0,
            body_bytes: 0,
            padded_bytes: 0,
            piece_bytes: 0,
            direction,
            phase: Phase::Metadata,
        }
    }

    fn next_key(&mut self) -> Result<(Zeroizing<[u8; 32]>, [u8; 12]), Error> {
        self.keys.as_mut().ok_or(Error::Closed)?.next(self.sequence)
    }

    pub(super) fn authenticate_start<'a>(
        secret: &[u8; 32],
        session_id: &[u8; 32],
        number: u64,
        direction: Direction,
        encoded: &'a mut [u8],
    ) -> Result<(Self, Kind, &'a [u8]), Error> {
        let offset = start_header(encoded)?.len() + 6;
        let mut records = Self::from_keys(
            Keys::new(secret, session_id, number, direction)?,
            direction,
            None,
        );
        let (key, nonce) = records.next_key()?;
        let (aad, sealed) = encoded.split_at_mut(offset);
        // Authenticate synchronously before committing the shared ratchet.
        // This first key is consumed here, never imported into the async backend.
        if let Err(error) = SoftwareCipher::from_key(key)?.decrypt_now(nonce, aad, sealed) {
            sealed.zeroize();
            return Err(error);
        }
        let (kind, plaintext) = records.accept_open(sealed)?;
        Ok((records, kind, plaintext))
    }

    pub(super) async fn seal_async(
        &mut self,
        kind: Kind,
        content: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut operation = Operation::new(self);
        let mut wire = Vec::new();
        for (kind, content, zeros) in operation.records.with_padding(kind, content) {
            let mut encoded = operation.records.encode(kind, content, zeros)?;
            let offset = operation.records.prefix_size(&encoded)?;
            let (key, nonce) = operation.records.next_key()?;
            let (prefix, plaintext) = encoded.split_at_mut(offset);
            let tag = C::from_key(key)?.encrypt(nonce, prefix, plaintext).await?;
            operation.records.advance(kind, content.len(), zeros);
            append(&mut wire, &mut encoded, &tag);
        }
        operation.completed = true;
        Ok(wire)
    }

    pub(super) async fn open_async<'a>(
        &mut self,
        encoded: &'a mut [u8],
    ) -> Result<(Kind, &'a [u8]), Error> {
        let mut operation = Operation::new(self);
        let offset = operation.records.check_encoded(encoded)?;
        let (key, nonce) = operation.records.next_key()?;
        let (prefix, sealed) = encoded.split_at_mut(offset);
        if let Err(error) = C::from_key(key)?.decrypt(nonce, prefix, sealed).await {
            sealed.zeroize();
            return Err(error);
        }
        let result = operation.records.accept_open(sealed)?;
        operation.completed = true;
        Ok(result)
    }

    fn encode(
        &self,
        kind: Kind,
        content: &[u8],
        zeros: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.check(kind, content.len(), zeros)?;
        let header = if self.sequence == 0 {
            Some(self.header.as_deref().ok_or(Error::Closed)?)
        } else {
            None
        };
        let length = RECORD_OVERHEAD + header.map_or(0, |header| 2 + header.len()) + content.len();
        let length = length + zeros;
        if length > MAX_RECORD_BYTES {
            return Err(Error::Limit);
        }
        let mut encoded = Zeroizing::new(Vec::with_capacity(length));
        let size = u32::try_from(length).map_err(|_| Error::Limit)?;
        encoded.extend_from_slice(&size.to_be_bytes());
        if let Some(header) = header {
            let length = u16::try_from(header.len()).map_err(|_| Error::Limit)?;
            encoded.extend_from_slice(&length.to_be_bytes());
            encoded.extend_from_slice(header);
        }
        encoded.extend_from_slice(content);
        encoded.push(kind as u8);
        encoded.resize(length - TAG_BYTES, 0);
        Ok(encoded)
    }

    /// The records that carry this content, each with how many zeros end it, as in TLS 1.3, so that
    /// sizes tell little about content. What a side sends at once is completed together: the whole
    /// body of a request, and each piece of a reply, up to its first record that is not full. The
    /// end of a message completes the size of all its pieces. Zeros that a record has no room for
    /// go into records of their own.
    fn with_padding<'a>(
        &self,
        kind: Kind,
        content: &'a [u8],
    ) -> impl Iterator<Item = (Kind, &'a [u8], usize)> + use<'a, C> {
        let size = content.len() as u64;
        let block = match self.direction {
            Direction::Request => REQUEST_BLOCK,
            Direction::Response => REPLY_BLOCK,
        };
        let header = self.header.as_ref().map_or(0, |header| 2 + header.len());
        let room = MAX_RECORD_PLAINTEXT.saturating_sub(header + content.len());
        let missing =
            |bytes, block| usize::try_from(padded(bytes, block) - bytes).unwrap_or(usize::MAX);
        let (before, own, after) = match kind {
            // The header can leave less room than this, and metadata is one record.
            Kind::Metadata => (0, missing(size, METADATA_BLOCK).min(room), 0),
            Kind::Data if content.len() < MAX_RECORD_PLAINTEXT => {
                let zeros = missing(self.piece_bytes + size, block);
                (0, zeros.min(room), zeros.saturating_sub(room))
            }
            Kind::Finished => (missing(self.padded_bytes, block), 0, 0),
            Kind::Data | Kind::Padding => (0, 0, 0),
        };
        padding_records(before)
            .chain([(kind, content, own)])
            .chain(padding_records(after))
    }

    fn prefix_size(&self, encoded: &[u8]) -> Result<usize, Error> {
        if self.sequence == 0 {
            let length = u16::from_be_bytes(
                encoded
                    .get(4..6)
                    .ok_or(Error::Record)?
                    .try_into()
                    .map_err(|_| Error::Record)?,
            ) as usize;
            if !header_size(length) || encoded.len() < 6 + length + 1 {
                return Err(Error::Record);
            }
            Ok(6 + length)
        } else {
            Ok(4)
        }
    }

    fn check_encoded(&self, encoded: &[u8]) -> Result<usize, Error> {
        if matches!(self.phase, Phase::Finished | Phase::Failed) {
            return Err(Error::Closed);
        }
        if self.sequence >= MAX_RECORDS {
            return Err(Error::Limit);
        }
        if encoded.len() < RECORD_OVERHEAD || record_size(&encoded[..4])? != encoded.len() {
            return Err(Error::Record);
        }
        let offset = self.prefix_size(encoded)?;
        if encoded.len() < offset + 17 {
            return Err(Error::Record);
        }
        Ok(offset)
    }

    fn accept_open<'a>(&mut self, sealed: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        let length = sealed.len() - TAG_BYTES;
        let plaintext = &mut sealed[..length];
        match self.read_plaintext(plaintext) {
            Ok((kind, size)) => {
                self.advance(kind, size, length - 1 - size);
                Ok((kind, &plaintext[..size]))
            }
            Err(error) => {
                plaintext.zeroize();
                Err(error)
            }
        }
    }

    /// The kind of an authentic record, which is its last byte that is not zero, and the size of
    /// the content before it.
    fn read_plaintext(&self, plaintext: &[u8]) -> Result<(Kind, usize), Error> {
        let size = plaintext
            .iter()
            .rposition(|byte| *byte != 0)
            .ok_or(Error::Record)?;
        let kind = Kind::try_from(plaintext[size])?;
        self.check(kind, size, plaintext.len() - 1 - size)?;
        Ok((kind, size))
    }

    pub(super) fn complete(&mut self) -> Result<(), Error> {
        if self.phase == Phase::Finished {
            Ok(())
        } else {
            Err(self.fail(Error::Truncated))
        }
    }

    pub(super) fn close(&mut self) {
        self.phase = Phase::Failed;
        self.keys = None;
    }

    fn fail(&mut self, error: Error) -> Error {
        self.close();
        error
    }

    fn check(&self, kind: Kind, size: usize, zeros: usize) -> Result<(), Error> {
        if matches!(self.phase, Phase::Finished | Phase::Failed) {
            return Err(Error::Closed);
        }
        if self.sequence >= MAX_RECORDS || size > MAX_RECORD_PLAINTEXT {
            return Err(Error::Limit);
        }
        let in_order = match kind {
            Kind::Metadata => self.phase == Phase::Metadata && size != 0,
            Kind::Data => self.phase == Phase::Body && size != 0,
            Kind::Padding => {
                size == 0
                    && (self.direction == Direction::Response
                        || matches!(self.phase, Phase::Body | Phase::Padding))
            }
            Kind::Finished => self.phase != Phase::Metadata && size == 0,
        };
        if !in_order {
            return Err(Error::Record);
        }
        let (bytes, limit) = match self.direction {
            // The padding of an upload counts too, because it costs the server the same work.
            Direction::Request => (self.padded_bytes + zeros as u64, MAX_REQUEST_BODY),
            Direction::Response => (self.body_bytes, MAX_RESPONSE_BODY),
        };
        if bytes.saturating_add(size as u64) > limit {
            return Err(Error::Limit);
        }
        Ok(())
    }

    fn advance(&mut self, kind: Kind, size: usize, zeros: usize) {
        self.header = None;
        self.sequence += 1;
        match kind {
            Kind::Metadata => self.phase = Phase::Body,
            Kind::Data | Kind::Padding => {
                let full = size == MAX_RECORD_PLAINTEXT;
                self.body_bytes += size as u64;
                self.padded_bytes += (size + zeros) as u64;
                self.piece_bytes = if full {
                    self.piece_bytes + size as u64
                } else {
                    0
                };
                if self.direction == Direction::Request {
                    self.phase = if full {
                        Phase::Body
                    } else if size + zeros == MAX_RECORD_PLAINTEXT {
                        Phase::Padding
                    } else {
                        Phase::Tail
                    };
                }
            }
            Kind::Finished => {
                self.phase = Phase::Finished;
                self.keys = None;
            }
        }
    }
}

/// Records without content that hold this many zeros.
fn padding_records<'a>(zeros: usize) -> impl Iterator<Item = (Kind, &'a [u8], usize)> {
    let last = zeros % MAX_RECORD_PLAINTEXT;
    (0..zeros / MAX_RECORD_PLAINTEXT)
        .map(|_| MAX_RECORD_PLAINTEXT)
        .chain((last != 0).then_some(last))
        .map(|zeros| (Kind::Padding, [].as_slice(), zeros))
}

/// Appends a record to those of the same call. One alone, as almost always, is not copied.
fn append(wire: &mut Vec<u8>, encoded: &mut Vec<u8>, tag: &[u8]) {
    encoded.extend_from_slice(tag);
    if wire.is_empty() {
        *wire = std::mem::take(encoded);
    } else {
        wire.append(encoded);
    }
}

impl Records<SoftwareCipher> {
    /// The record of this content, and with it any records that its padding needs.
    pub(super) fn seal(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        let mut operation = Operation::new(self);
        let mut wire = Vec::new();
        for (kind, content, zeros) in operation.records.with_padding(kind, content) {
            let mut encoded = operation.records.encode(kind, content, zeros)?;
            let offset = operation.records.prefix_size(&encoded)?;
            let (key, nonce) = operation.records.next_key()?;
            let (prefix, plaintext) = encoded.split_at_mut(offset);
            let tag = SoftwareCipher::from_key(key)?.encrypt_now(nonce, prefix, plaintext)?;
            operation.records.advance(kind, content.len(), zeros);
            append(&mut wire, &mut encoded, &tag);
        }
        operation.completed = true;
        Ok(wire)
    }

    pub(super) fn open<'a>(&mut self, encoded: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        let mut operation = Operation::new(self);
        let offset = operation.records.check_encoded(encoded)?;
        let (key, nonce) = operation.records.next_key()?;
        let (prefix, sealed) = encoded.split_at_mut(offset);
        if let Err(error) = SoftwareCipher::from_key(key)?.decrypt_now(nonce, prefix, sealed) {
            sealed.zeroize();
            return Err(error);
        }
        let result = operation.records.accept_open(sealed)?;
        operation.completed = true;
        Ok(result)
    }
}

// Dropping an unfinished async operation permanently closes the direction. A
// cancelled operation can never retry its nonce under the same key.
struct Operation<'a, C: Cipher> {
    records: &'a mut Records<C>,
    completed: bool,
}

impl<'a, C: Cipher> Operation<'a, C> {
    const fn new(records: &'a mut Records<C>) -> Self {
        Self {
            records,
            completed: false,
        }
    }
}

impl<C: Cipher> Drop for Operation<'_, C> {
    fn drop(&mut self) {
        if !self.completed {
            self.records.close();
        }
    }
}

impl<C: Cipher> Drop for Records<C> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Validate the complete encoded length before allocating or reading a body.
///
/// # Errors
/// Rejects non-four-byte prefixes and lengths outside the fixed wire bounds.
pub fn record_size(prefix: &[u8]) -> Result<usize, Error> {
    let value = u32::from_be_bytes(prefix.try_into().map_err(|_| Error::Record)?) as usize;
    if !(RECORD_OVERHEAD..=MAX_RECORD_BYTES).contains(&value) {
        return Err(Error::Record);
    }
    Ok(value)
}

// The framing accepts the header size of any key exchange; the session's ratchet then requires the
// size of its own before it reads the header.
fn header_size(length: usize) -> bool {
    super::KeyExchange::ALL
        .into_iter()
        .any(|exchange| super::ratchet::header_bytes(exchange) == length)
}

pub(super) fn start_header(encoded: &[u8]) -> Result<&[u8], Error> {
    if encoded.len() < 6 || record_size(&encoded[..4])? != encoded.len() {
        return Err(Error::Record);
    }
    let length = u16::from_be_bytes([encoded[4], encoded[5]]) as usize;
    if !header_size(length) || encoded.len() < 6 + length + 17 {
        return Err(Error::Record);
    }
    Ok(&encoded[6..6 + length])
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
