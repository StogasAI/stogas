use super::{
    Direction, Error, Kind,
    ratchet::{KeyPair, MAX_SESSION_REQUESTS, Server},
    record::{Records, start_header},
};
use zeroize::Zeroizing;

/// Server-side request admission. The caller serializes access to this owner;
/// accepted requests have independent upload and response cipher owners.
pub struct ServerSession {
    ratchet: Option<Server>,
    id: [u8; 32],
    /// The starts that the session still authenticates. Forged ones count, because this bounds how
    /// often its header keys are tried and is not a rate limit.
    remaining_starts: u64,
}

impl ServerSession {
    /// Construct from the root exported by the authenticated server setup.
    pub(super) fn new(root: &Zeroizing<[u8; 32]>, id: [u8; 32], keys: KeyPair) -> Self {
        Self {
            ratchet: Some(Server::new(root, keys)),
            id,
            remaining_starts: MAX_SESSION_REQUESTS,
        }
    }

    /// Whether this start opens a turn of the ratchet, whose key exchange takes milliseconds where
    /// any other start takes microseconds. A server that many clients share can so limit how many
    /// key exchanges run at once. A start that is malformed or forged opens none.
    #[must_use]
    pub fn opens_turn(&self, number: u64, encoded: &[u8]) -> bool {
        self.ratchet.as_ref().is_some_and(|ratchet| {
            start_header(encoded).is_ok_and(|header| ratchet.opens_turn(number, header))
        })
    }

    /// Authenticate the first record before consuming a request number or key.
    /// The returned plaintext borrows the caller's record buffer.
    ///
    /// # Errors
    /// Rejects replayed, late, malformed and forged records, and any start of a closed session.
    pub fn accept_start<'a>(
        &mut self,
        number: u64,
        encoded: &'a mut [u8],
        now_ms: u64,
    ) -> Result<(ServerReader, ServerWriter, &'a [u8]), Error> {
        let ratchet = self.ratchet.as_mut().ok_or(Error::Closed)?;
        let header = start_header(encoded)?.to_vec();
        self.remaining_starts = self.remaining_starts.checked_sub(1).ok_or(Error::Closed)?;
        // A request's first record can only be its metadata.
        let result = ratchet.accept(number, &header, now_ms, |secret| {
            Records::authenticate_start(secret, &self.id, number, Direction::Request, encoded)
        });
        if self.remaining_starts == 0 {
            self.close();
        }
        let ((incoming, _, metadata), reply) = result?;
        let outgoing = Records::new(
            &reply.secret,
            &self.id,
            number,
            Direction::Response,
            reply.header,
        )?;
        Ok((ServerReader(incoming), ServerWriter(outgoing), metadata))
    }

    /// Erase the keys of requests that would now arrive too late.
    pub fn expire(&mut self, now_ms: u64) {
        if let Some(ratchet) = &mut self.ratchet {
            ratchet.expire(now_ms);
        }
    }

    /// Erase session secrets. Already admitted requests retain their own keys.
    pub fn close(&mut self) {
        self.ratchet = None;
    }
}

/// The independently owned request-body cipher.
pub struct ServerReader(Records);

impl ServerReader {
    /// # Errors
    /// Authentication, framing or order failure permanently closes this reader.
    pub fn open<'a>(&mut self, encoded: &'a mut [u8]) -> Result<(Kind, &'a [u8]), Error> {
        self.0.open(encoded)
    }
    /// # Errors
    /// A missing authenticated terminal record is a truncated upload.
    pub fn complete(&mut self) -> Result<(), Error> {
        self.0.complete()
    }
    pub fn close(&mut self) {
        self.0.close();
    }
}

/// The independently owned response-body cipher.
pub struct ServerWriter(Records);

impl ServerWriter {
    /// # Errors
    /// Invalid framing, order or usage bounds permanently close this writer.
    pub fn seal(&mut self, kind: Kind, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(kind, content)
    }
    pub fn close(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::{
        ClientRequest, ClientSession, KeyExchange,
        ratchet::{Client, DELAY_MS, header_bytes},
        record::Phase,
    };
    use std::sync::{Arc, Mutex};

    fn sessions(exchange: KeyExchange) -> (ClientSession, ServerSession) {
        let (root, id) = (Zeroizing::new([1; 32]), [2; 32]);
        let keys = KeyPair::generate(exchange).unwrap();
        let client = ClientSession::new(&root, id, 600, exchange, keys.public_key()).unwrap();
        (client, ServerSession::new(&root, id, keys))
    }

    fn start(client: &ClientSession, metadata: &[u8]) -> (ClientRequest, Vec<u8>) {
        let mut request = client.request().unwrap();
        let start = request.seal(Kind::Metadata, metadata).unwrap();
        (request, start)
    }

    fn respond(request: &mut ClientRequest, writer: &mut ServerWriter) {
        for (kind, content) in [
            (Kind::Metadata, b"status=200".as_slice()),
            (Kind::Data, b"response"),
            (Kind::Finished, b""),
        ] {
            let mut record = writer.seal(kind, content).unwrap();
            assert_eq!(request.open(&mut record).unwrap(), (kind, content));
        }
        request.complete().unwrap();
    }

    fn upload(request: &mut ClientRequest, reader: &mut ServerReader) {
        for (kind, content) in [(Kind::Data, b"body".as_slice()), (Kind::Finished, b"")] {
            let mut record = request.seal(kind, content).unwrap();
            assert_eq!(reader.open(&mut record).unwrap(), (kind, content));
        }
        reader.complete().unwrap();
    }

    #[test]
    fn every_authentication_counts_and_the_last_one_closes_only_the_session() {
        let (client, mut server) = sessions(KeyExchange::MlKem1024P384);
        let (mut request, mut original) = start(&client, b"metadata");
        server.remaining_starts = 3;
        // A record without a header costs no authentication.
        assert!(server.accept_start(0, &mut [], 0).is_err());
        assert_eq!(server.remaining_starts, 3);
        for place in [6 + 31, original.len() - 1] {
            let mut forged = original.clone();
            forged[place] ^= 1;
            assert!(matches!(
                server.accept_start(0, &mut forged, 0),
                Err(Error::Authentication)
            ));
        }
        assert_eq!(server.remaining_starts, 1);
        let (mut reader, mut writer, _) = server.accept_start(0, &mut original.clone(), 0).unwrap();
        assert_eq!(server.remaining_starts, 0);
        assert!(server.ratchet.is_none());
        assert!(matches!(
            server.accept_start(0, &mut original, 0),
            Err(Error::Closed)
        ));
        upload(&mut request, &mut reader);
        respond(&mut request, &mut writer);

        // A forged start can be the last one as well.
        let (client, mut server) = sessions(KeyExchange::MlKem1024P384);
        let (_, mut encoded) = start(&client, b"metadata");
        *encoded.last_mut().unwrap() ^= 1;
        server.remaining_starts = 1;
        for expected in [Error::Authentication, Error::Closed] {
            assert_eq!(
                server.accept_start(0, &mut encoded.clone(), 0).err(),
                Some(expected)
            );
        }
        assert!(server.ratchet.is_none());
    }

    #[test]
    fn a_change_to_any_part_of_a_start_uses_up_nothing() {
        for exchange in KeyExchange::ALL {
            let (client, mut server) = sessions(exchange);
            let (_, mut original) = start(&client, b"metadata");
            let header = header_bytes(exchange);
            // The two lengths, the header's fields and tag, the sealed kind and content, the tag.
            let places = (0..8)
                .chain([6 + header / 2, 6 + header - 1])
                .chain(6 + header..original.len());
            for place in places {
                let mut changed = original.clone();
                changed[place] ^= 1;
                assert!(server.accept_start(0, &mut changed, 0).is_err(), "{place}");
            }
            for length in [0, 5, 6, 6 + header, 6 + header + 17, original.len() - 1] {
                let mut truncated = original[..length].to_vec();
                assert!(server.accept_start(0, &mut truncated, 0).is_err());
            }
            for number in [1, u64::MAX] {
                assert!(
                    server
                        .accept_start(number, &mut original.clone(), 0)
                        .is_err()
                );
            }
            let mut start = original.clone();
            let (_, _, metadata) = server.accept_start(0, &mut start, 0).unwrap();
            assert_eq!(metadata, b"metadata");
            assert!(server.accept_start(0, &mut original, 0).is_err());
        }
    }

    #[test]
    fn an_authentic_start_without_metadata_takes_no_step() {
        let (root, id) = (Zeroizing::new([1; 32]), [2; 32]);
        let keys = KeyPair::generate(KeyExchange::MlKem1024).unwrap();
        let client = Client::new(KeyExchange::MlKem1024, &root, keys.public_key()).unwrap();
        let (_, sent, _) = Client::request(&Arc::new(Mutex::new(client))).unwrap();
        let mut server = ServerSession::new(&root, id, keys);
        for (phase, kind, content, expected) in [
            (
                Phase::Body,
                Kind::Data,
                b"body".as_slice(),
                Some(Error::Record),
            ),
            (Phase::Body, Kind::Finished, b"", Some(Error::Record)),
            (Phase::Metadata, Kind::Metadata, b"metadata", None),
        ] {
            let mut records: Records = Records::new(
                &sent.secret,
                &id,
                0,
                Direction::Request,
                sent.header.clone(),
            )
            .unwrap();
            records.phase = phase;
            let mut start = records.seal(kind, content).unwrap();
            assert_eq!(server.accept_start(0, &mut start, 0).err(), expected);
        }
    }

    #[test]
    fn a_late_start_is_refused_and_streams_outlive_both_sessions() {
        let (mut client, mut server) = sessions(KeyExchange::MlKem1024P384);
        let (_, mut late) = start(&client, b"late");
        let (mut delayed, mut in_time) = start(&client, b"in time");
        let (mut request, mut newest) = start(&client, b"newest");
        let (mut reader, mut writer, metadata) = server.accept_start(2, &mut newest, 0).unwrap();
        assert_eq!(metadata, b"newest");
        let (_, mut second, metadata) = server.accept_start(1, &mut in_time, DELAY_MS - 1).unwrap();
        assert_eq!(metadata, b"in time");
        assert!(server.accept_start(0, &mut late, DELAY_MS).is_err());
        client.close();
        server.close();
        assert!(matches!(client.request(), Err(Error::Closed)));
        upload(&mut request, &mut reader);
        respond(&mut request, &mut writer);
        respond(&mut delayed, &mut second);
    }

    #[test]
    fn hundreds_of_parallel_streams_authenticate_across_turns() {
        for exchange in KeyExchange::ALL {
            let (client, mut server) = sessions(exchange);
            for round in 0..5_u8 {
                let started: Vec<_> = (0..64)
                    .map(|index| (start(&client, &[round, index]), [round, index]))
                    .collect();
                let mut admitted = Vec::new();
                for ((request, mut start), expected) in started.into_iter().rev() {
                    let (reader, writer, metadata) = server
                        .accept_start(request.number(), &mut start, round.into())
                        .unwrap();
                    assert_eq!(metadata, expected);
                    admitted.push((request, reader, writer));
                }
                for (mut request, mut reader, mut writer) in admitted.into_iter().rev() {
                    upload(&mut request, &mut reader);
                    respond(&mut request, &mut writer);
                }
            }
        }
    }
}
