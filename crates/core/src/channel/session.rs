use super::{
    Direction, Error, KeyExchange, Kind,
    cipher::{Cipher, SoftwareCipher},
    ratchet::{Client, Reply},
    record::{Records, start_header},
};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize as _, Zeroizing};

const REQUEST_HEADER: &[u8] = b"STGS\x01\x03";
pub const REQUEST_PREFIX_BYTES: usize = REQUEST_HEADER.len() + 32 + 8;

/// A verified E2EE session. Any number of requests can be under way at once, and each encrypts
/// and reads its response independently.
pub struct ClientSession {
    client: Option<Arc<Mutex<Client>>>,
    id: [u8; 32],
    idle_seconds: u32,
}

impl ClientSession {
    // Only the verified setup path constructs sessions in production.
    pub(crate) fn new(
        root: &Zeroizing<[u8; 32]>,
        id: [u8; 32],
        idle_seconds: u32,
        exchange: KeyExchange,
        server_key: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            client: Some(Arc::new(Mutex::new(Client::new(
                exchange, root, server_key,
            )?))),
            id,
            idle_seconds,
        })
    }

    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Authenticated server hint. The transport tracks elapsed idle time and
    /// renews before unsent work; the hint does not promise continued reachability.
    #[must_use]
    pub const fn idle_seconds(&self) -> u32 {
        self.idle_seconds
    }

    /// Begin a request with a number of its own. An abandoned number is never reused.
    ///
    /// # Errors
    /// Returns `Limit` when the session has no number left, which asks for a new session, and
    /// `Closed` after disposal.
    pub fn request(&self) -> Result<ClientRequest, Error> {
        self.request_with::<SoftwareCipher>()
    }

    /// Begin the same request with a platform AES-GCM backend.
    ///
    /// # Errors
    /// Fails as [`request`](Self::request) does.
    pub fn request_with<C: Cipher>(&self) -> Result<ClientRequest<C>, Error> {
        let client = self.client.as_ref().ok_or(Error::Closed)?;
        let (number, request, reply) = Client::request(client)?;
        Ok(ClientRequest {
            writer: RequestEncoder {
                session_id: self.id,
                number,
                records: Records::new(
                    &request.secret,
                    &self.id,
                    number,
                    Direction::Request,
                    request.header,
                )?,
            },
            reader: ResponseReader {
                reply: Some(reply),
                session_id: self.id,
                number,
                records: None,
                failed: false,
            },
        })
    }

    /// Reject new requests and erase the session's keys. A request that is under way keeps only
    /// what its own response needs.
    pub fn close(&mut self) {
        self.client = None;
    }
}

/// One request with unique directional keys and one owner of each record state.
pub struct ClientRequest<C: Cipher = SoftwareCipher> {
    writer: RequestEncoder<C>,
    reader: ResponseReader<C>,
}

/// The request half can upload while the independent response half receives an
/// early rejection. Neither half can clone or reset its encryption counters.
pub struct RequestEncoder<C: Cipher = SoftwareCipher> {
    session_id: [u8; 32],
    number: u64,
    records: Records<C>,
}

pub(super) struct ResponseReader<C: Cipher = SoftwareCipher> {
    reply: Option<Reply>,
    session_id: [u8; 32],
    number: u64,
    records: Option<Records<C>>,
    failed: bool,
}

impl<C: Cipher> ClientRequest<C> {
    /// Separate upload and response ownership without copying keys or counters.
    #[must_use]
    pub fn split(self) -> (RequestEncoder<C>, super::ResponseDecoder<C>) {
        (
            self.writer,
            super::ResponseDecoder::from_reader(self.reader),
        )
    }

    #[must_use]
    pub fn prefix(&self) -> [u8; REQUEST_PREFIX_BYTES] {
        self.writer.prefix()
    }

    #[must_use]
    pub const fn number(&self) -> u64 {
        self.writer.number
    }

    /// # Errors
    /// Invalid ordering, exhausted bounds or prior failure close the writer.
    pub async fn seal_async(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.writer.seal_async(kind, content).await
    }

    /// # Errors
    /// Invalid authentication, order or bounds permanently close the decoder.
    pub async fn open_async<'a>(
        &mut self,
        encoded: &'a mut [u8],
    ) -> Result<(Kind, &'a [u8]), Error> {
        self.reader.open_async(encoded).await
    }

    /// # Errors
    /// Returns Truncated if completion was missing or any record failed.
    pub fn complete(&mut self) -> Result<(), Error> {
        self.reader.complete()
    }
}

impl<C: Cipher> RequestEncoder<C> {
    /// Fixed dispatch prefix. Its identity/number select the cryptographic key;
    /// the gateway authenticates the first record before trusting either value.
    #[must_use]
    pub fn prefix(&self) -> [u8; REQUEST_PREFIX_BYTES] {
        let mut prefix = [0; REQUEST_PREFIX_BYTES];
        prefix[..REQUEST_HEADER.len()].copy_from_slice(REQUEST_HEADER);
        prefix[REQUEST_HEADER.len()..REQUEST_HEADER.len() + 32].copy_from_slice(&self.session_id);
        prefix[REQUEST_HEADER.len() + 32..].copy_from_slice(&self.number.to_be_bytes());
        prefix
    }
    /// Encode metadata, body bytes or completion without bulk base64.
    ///
    /// # Errors
    /// Invalid ordering, exhausted bounds or prior failure close the writer.
    pub async fn seal_async(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.records.seal_async(kind, content).await
    }
}

impl<C: Cipher> ResponseReader<C> {
    pub async fn open_async<'a>(
        &mut self,
        encoded: &'a mut [u8],
    ) -> Result<(Kind, &'a [u8]), Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if self.records.is_none() {
            return self.start(encoded);
        }
        self.records
            .as_mut()
            .ok_or(Error::Closed)?
            .open_async(encoded)
            .await
    }

    fn start<'a>(&mut self, encoded: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        // A first record that fails closes this reader. It takes no step of the session, so the
        // replies to other requests stay readable.
        self.failed = true;
        let reply = self.reply.take().ok_or(Error::Closed)?;
        let header = start_header(encoded)?.to_vec();
        let (records, kind, content) = reply.receive(&header, |secret| {
            Records::authenticate_start(
                secret,
                &self.session_id,
                self.number,
                Direction::Response,
                encoded,
            )
        })?;
        self.records = Some(records);
        self.failed = false;
        Ok((kind, content))
    }

    pub fn complete(&mut self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        let Some(records) = self.records.as_mut() else {
            self.failed = true;
            self.reply = None;
            return Err(Error::Truncated);
        };
        records.complete()
    }
}

impl ClientRequest<SoftwareCipher> {
    /// # Errors
    /// Invalid ordering, exhausted bounds or prior failure close the writer.
    pub fn seal(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.writer.seal(kind, content)
    }

    /// # Errors
    /// Invalid authentication, order or bounds permanently close the decoder.
    pub fn open<'a>(&mut self, encoded: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        self.reader.open(encoded)
    }
}

impl RequestEncoder<SoftwareCipher> {
    /// # Errors
    /// Invalid ordering, exhausted bounds or prior failure close the writer.
    pub fn seal(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.records.seal(kind, content)
    }
}

impl ResponseReader<SoftwareCipher> {
    pub(super) fn open<'a>(&mut self, encoded: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if self.records.is_none() {
            return self.start(encoded);
        }
        self.records.as_mut().ok_or(Error::Closed)?.open(encoded)
    }
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        self.close();
        self.id.zeroize();
    }
}
