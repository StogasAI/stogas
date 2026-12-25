#[path = "async_tests.rs"]
mod async_tests;

use super::{
    ClientSession, Direction, Error, KeyExchange, Kind, ServerSession,
    ratchet::test_support::random_setup, record::Records, record_size,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    root_hex: String,
    header_hex: String,
    session_id_hex: String,
    streams: Vec<Stream>,
    invalid_firsts: Vec<InvalidFirst>,
}

#[derive(Deserialize)]
struct InvalidFirst {
    direction: u8,
    encoded_hex: String,
}

#[derive(Deserialize)]
struct Stream {
    number: String,
    direction: u8,
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    kind: u8,
    plaintext_hex: String,
    encoded_hex: String,
}

fn fixture() -> Vector {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/channel-records.json"
    ))
    .unwrap()
}

fn header() -> Vec<u8> {
    hex::decode(fixture().header_hex).unwrap()
}

fn sessions_of(exchange: KeyExchange) -> (ClientSession, ServerSession) {
    let ([client, server], keys) = random_setup(exchange);
    let public = keys.public.clone();
    (
        ClientSession::new(client, [2; 32], 600, public),
        ServerSession::new(server, [2; 32], keys),
    )
}

/// For tests that any key exchange passes alike. sntrup1277 is very slow in a build that counts
/// coverage.
fn sessions() -> (ClientSession, ServerSession) {
    sessions_of(KeyExchange::MlKem1024P384)
}

fn response_records(
    server: &mut ServerSession,
    request: &mut super::ClientRequest,
) -> super::ServerWriter {
    let mut start = request.seal(Kind::Metadata, b"request").unwrap();
    server
        .accept_start(request.number(), &mut start, 0)
        .unwrap()
        .1
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn records_match_independent_vectors() {
    let fixture = fixture();
    let root: [u8; 32] = hex::decode(fixture.root_hex).unwrap().try_into().unwrap();
    let id: [u8; 32] = hex::decode(fixture.session_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    for stream in fixture.streams {
        let direction = if stream.direction == 1 {
            Direction::Request
        } else {
            Direction::Response
        };
        let number = stream.number.parse().unwrap();
        let mut encoder = Records::new(&root, &id, number, direction, header()).unwrap();
        let mut decoder = Records::new(&root, &id, number, direction, header()).unwrap();
        for record in stream.records {
            let kind = Kind::try_from(record.kind).unwrap();
            let plaintext = hex::decode(record.plaintext_hex).unwrap();
            let mut expected = hex::decode(record.encoded_hex).unwrap();
            assert_eq!(encoder.seal(kind, &plaintext).unwrap(), expected);
            assert_eq!(record_size(&expected[..4]).unwrap(), expected.len());
            assert_eq!(
                decoder.open(&mut expected).unwrap(),
                (kind, plaintext.as_slice())
            );
        }
        assert_eq!(decoder.complete(), Ok(()));
        assert_eq!(decoder.open(&mut [0; 21]), Err(Error::Closed));
        assert_eq!(decoder.complete(), Err(Error::Truncated));
    }
    for invalid in fixture.invalid_firsts {
        let direction = if invalid.direction == 1 {
            Direction::Request
        } else {
            Direction::Response
        };
        let mut decoder = Records::new(&root, &id, 0, direction, header()).unwrap();
        assert_eq!(
            decoder.open(&mut hex::decode(invalid.encoded_hex).unwrap()),
            Err(Error::Record)
        );
        assert_eq!(decoder.complete(), Err(Error::Truncated));
    }
}

#[test]
fn record_body_count_and_size_boundaries_close_exhausted_state() {
    use super::record::{MAX_RECORD_PLAINTEXT, MAX_RECORDS, MAX_REQUEST_BODY, MAX_RESPONSE_BODY};
    for (direction, limit) in [
        (Direction::Request, MAX_REQUEST_BODY),
        (Direction::Response, MAX_RESPONSE_BODY),
    ] {
        let mut encoder = Records::new(&[1; 32], &[2; 32], 0, direction, header()).unwrap();
        let mut decoder = Records::new(&[1; 32], &[2; 32], 0, direction, header()).unwrap();
        let mut metadata = encoder.seal(Kind::Metadata, b"headers").unwrap();
        decoder.open(&mut metadata).unwrap();
        let mut largest = encoder
            .seal(Kind::Data, &vec![42; MAX_RECORD_PLAINTEXT])
            .unwrap();
        assert_eq!(
            decoder.open(&mut largest).unwrap().1.len(),
            MAX_RECORD_PLAINTEXT
        );
        let full = MAX_RECORD_PLAINTEXT as u64;
        for records in [&mut encoder, &mut decoder] {
            records.body_bytes = limit - full;
            records.padded_bytes = limit - full;
        }
        let mut last = encoder
            .seal(Kind::Data, &vec![1; MAX_RECORD_PLAINTEXT])
            .unwrap();
        decoder.open(&mut last).unwrap();
        // A peer ignoring its body bound can still emit an authentic record.
        encoder.body_bytes = 0;
        encoder.padded_bytes = 0;
        let mut excess = encoder.seal(Kind::Data, &[2]).unwrap();
        assert_eq!(decoder.open(&mut excess), Err(Error::Limit));
        assert_eq!(decoder.complete(), Err(Error::Truncated));
        encoder.sequence = MAX_RECORDS;
        assert_eq!(encoder.seal(Kind::Finished, &[]), Err(Error::Limit));
        assert_eq!(encoder.seal(Kind::Finished, &[]), Err(Error::Closed));
    }
    let mut encoder = Records::new(&[1; 32], &[2; 32], 0, Direction::Request, header()).unwrap();
    assert_eq!(
        encoder.seal(Kind::Metadata, &vec![0; MAX_RECORD_PLAINTEXT + 1]),
        Err(Error::Limit)
    );
    for size in [0_u32, 20, 65537, u32::MAX] {
        assert_eq!(record_size(&size.to_be_bytes()), Err(Error::Record));
    }
    assert_eq!(record_size(&[0; 3]), Err(Error::Record));
}

#[test]
fn only_the_final_request_data_record_may_be_short() {
    use super::record::MAX_RECORD_PLAINTEXT;
    let full = vec![1; MAX_RECORD_PLAINTEXT];
    let pair = |direction| {
        (
            Records::new(&[1; 32], &[2; 32], 0, direction, header()).unwrap(),
            Records::new(&[1; 32], &[2; 32], 0, direction, header()).unwrap(),
        )
    };
    let (mut encoder, mut decoder) = pair(Direction::Request);
    for (kind, content) in [
        (Kind::Metadata, b"headers".as_slice()),
        (Kind::Data, &full),
        (Kind::Data, b"tail"),
        (Kind::Finished, b""),
    ] {
        decoder
            .open(&mut encoder.seal(kind, content).unwrap())
            .unwrap();
    }
    decoder.complete().unwrap();

    let (mut encoder, mut decoder) = pair(Direction::Request);
    for (kind, content) in [
        (Kind::Metadata, b"headers".as_slice()),
        (Kind::Data, b"short"),
    ] {
        decoder
            .open(&mut encoder.seal(kind, content).unwrap())
            .unwrap();
    }
    assert_eq!(encoder.seal(Kind::Data, b"more"), Err(Error::Record));
    // An authentic record from a peer that ignores the rule is rejected too.
    let (mut peer, _) = pair(Direction::Request);
    for (kind, content) in [(Kind::Metadata, b"headers".as_slice()), (Kind::Data, &full)] {
        peer.seal(kind, content).unwrap();
    }
    let mut excess = peer.seal(Kind::Data, b"more").unwrap();
    assert_eq!(decoder.open(&mut excess), Err(Error::Record));
    assert_eq!(decoder.complete(), Err(Error::Truncated));

    // Responses stream short records.
    let (mut encoder, mut decoder) = pair(Direction::Response);
    for (kind, content) in [
        (Kind::Metadata, b"headers".as_slice()),
        (Kind::Data, b"one"),
        (Kind::Data, b"two"),
        (Kind::Finished, b""),
    ] {
        decoder
            .open(&mut encoder.seal(kind, content).unwrap())
            .unwrap();
    }
    decoder.complete().unwrap();
}

#[test]
fn record_mutation_order_and_truncation_fail_closed() {
    let fixture = fixture();
    let root: [u8; 32] = hex::decode(fixture.root_hex).unwrap().try_into().unwrap();
    let id: [u8; 32] = hex::decode(fixture.session_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let mut first = hex::decode(&fixture.streams[0].records[0].encoded_hex).unwrap();
    for index in 0..first.len() {
        let mut decoder = Records::new(&root, &id, 0, Direction::Request, header()).unwrap();
        let mut mutated = first.clone();
        mutated[index] ^= 1;
        assert!(decoder.open(&mut mutated).is_err());
        assert_eq!(decoder.open(&mut first.clone()), Err(Error::Closed));
    }
    for length in 0..first.len() {
        let mut decoder = Records::new(&root, &id, 0, Direction::Request, header()).unwrap();
        assert!(decoder.open(&mut first[..length].to_vec()).is_err());
    }
    let mut decoder = Records::new(&root, &id, 0, Direction::Request, header()).unwrap();
    let mut second = hex::decode(&fixture.streams[0].records[1].encoded_hex).unwrap();
    assert!(decoder.open(&mut second).is_err());
    let mut decoder = Records::new(&root, &id, 0, Direction::Request, header()).unwrap();
    decoder.open(&mut first.clone()).unwrap();
    assert_eq!(decoder.open(&mut first.clone()), Err(Error::Authentication));
    let mut decoder = Records::new(&root, &id, 0, Direction::Request, header()).unwrap();
    decoder.open(&mut first).unwrap();
    assert_eq!(decoder.complete(), Err(Error::Truncated));
}

#[test]
fn abandoned_and_failed_requests_leave_the_session_as_it_was() {
    let (mut session, mut server) = sessions();
    // Far more requests than any window of the past allowed, and none of them is answered.
    for number in 0..2_000 {
        assert_eq!(session.request().unwrap().number(), number);
    }
    let mut invalid = session.request().unwrap();
    let mut truncated = session.request().unwrap();
    let mut late = response_records(&mut server, &mut truncated);
    // Arbitrary bytes close their own request only.
    assert!(invalid.open(&mut [0; 21]).is_err());
    assert_eq!(invalid.open(&mut [0; 21]), Err(Error::Closed));
    assert_eq!(invalid.complete(), Err(Error::Closed));
    assert_eq!(truncated.complete(), Err(Error::Truncated));
    assert_eq!(
        truncated.open(&mut late.seal(Kind::Metadata, b"late").unwrap()),
        Err(Error::Closed),
    );
    assert_eq!(truncated.complete(), Err(Error::Closed));
    let mut answered = session.request().unwrap();
    assert_eq!(answered.number(), 2_002);
    let mut response = response_records(&mut server, &mut answered);
    let mut metadata = response.seal(Kind::Metadata, b"status=200").unwrap();
    assert_eq!(answered.open(&mut metadata).unwrap().1, b"status=200");
    session.close();
    assert!(matches!(session.request(), Err(Error::Closed)));
}

#[test]
fn a_request_under_way_reads_its_response_after_the_session_closed() {
    for exchange in KeyExchange::ALL {
        let (mut session, mut server) = sessions_of(exchange);
        let mut admitted = session.request().unwrap();
        session.close();
        let mut response = response_records(&mut server, &mut admitted);
        let mut metadata = response.seal(Kind::Metadata, b"status=200").unwrap();
        assert_eq!(admitted.open(&mut metadata).unwrap().1, b"status=200");
        let mut end = response.seal(Kind::Finished, &[]).unwrap();
        admitted.open(&mut end).unwrap();
        assert_eq!(admitted.complete(), Ok(()));
    }
}

#[test]
fn split_request_preserves_independent_owners_during_early_response() {
    let (mut session, mut server_session) = sessions();
    let (mut upload, mut response) = session.request().unwrap().split();
    let mut encoded = upload.seal(Kind::Metadata, b"credentials").unwrap();
    let (mut incoming, mut server, metadata) =
        server_session.accept_start(0, &mut encoded, 0).unwrap();
    assert_eq!(metadata, b"credentials");
    let rejection = server.seal(Kind::Metadata, b"status=429").unwrap();
    response
        .push(&rejection, |kind, bytes| {
            assert_eq!(kind, Kind::Metadata);
            assert_eq!(bytes, b"status=429");
            Ok(())
        })
        .unwrap();
    session.close();
    // The admitted directions outlive both session owners.
    server_session.close();
    drop(response);
    let mut encoded = upload.seal(Kind::Data, b"body").unwrap();
    assert_eq!(incoming.open(&mut encoded).unwrap().1, b"body");
    let mut encoded = upload.seal(Kind::Finished, &[]).unwrap();
    assert_eq!(incoming.open(&mut encoded).unwrap().0, Kind::Finished);
    assert_eq!(incoming.complete(), Ok(()));
    assert_eq!(upload.seal(Kind::Data, b"late"), Err(Error::Closed));
}

#[test]
fn response_stream_accepts_all_fragment_boundaries_and_rejects_every_truncation() {
    let vector = fixture();
    let stream = vector
        .streams
        .iter()
        .find(|stream| stream.direction == 2 && stream.number == "0")
        .unwrap();
    let exchange = || {
        let (session, mut server) = sessions_of(KeyExchange::MlKem1024);
        let mut request = session.request().unwrap();
        let mut peer = response_records(&mut server, &mut request);
        let encoded: Vec<u8> = stream
            .records
            .iter()
            .flat_map(|record| {
                peer.seal(
                    Kind::try_from(record.kind).unwrap(),
                    &hex::decode(&record.plaintext_hex).unwrap(),
                )
                .unwrap()
            })
            .collect();
        (super::ResponseDecoder::new(request), encoded)
    };
    let length = exchange().1.len();
    let expected: Vec<_> = stream
        .records
        .iter()
        .map(|record| {
            (
                Kind::try_from(record.kind).unwrap(),
                hex::decode(&record.plaintext_hex).unwrap(),
            )
        })
        .collect();
    for split in 0..=length {
        let (mut reader, encoded) = exchange();
        let mut events = Vec::new();
        let mut receive = |kind, data: &[u8]| {
            events.push((kind, data.to_vec()));
            Ok(())
        };
        reader.push(&encoded[..split], &mut receive).unwrap();
        reader.push(&[], &mut receive).unwrap();
        reader.push(&encoded[split..], &mut receive).unwrap();
        reader.finish().unwrap();
        assert_eq!(events, expected, "split {split}");
    }
    let (mut reader, encoded) = exchange();
    for byte in &encoded {
        reader.push(&[*byte], |_, _| Ok(())).unwrap();
    }
    reader.finish().unwrap();
    for length in 0..length {
        let (mut reader, encoded) = exchange();
        reader.push(&encoded[..length], |_, _| Ok(())).unwrap();
        assert_eq!(reader.finish(), Err(Error::Truncated), "length {length}");
    }
    for split_extra in [false, true] {
        let (mut reader, encoded) = exchange();
        let result = if split_extra {
            reader.push(&encoded, |_, _| Ok(())).unwrap();
            reader.push(&[0], |_, _| Ok(()))
        } else {
            reader.push(&[encoded.as_slice(), &[0]].concat(), |_, _| Ok(()))
        };
        assert_eq!(result, Err(Error::Record));
        assert_eq!(reader.finish(), Err(Error::Closed));
    }
}

#[test]
fn response_stream_bad_lengths_tags_and_consumer_errors_permanently_close_it() {
    let vector = fixture();
    let first = vector
        .streams
        .iter()
        .find(|stream| stream.direction == 2 && stream.number == "0")
        .unwrap();
    let record = &first.records[0];
    let exchange = || {
        let (session, mut server) = sessions_of(KeyExchange::MlKem1024);
        let mut request = session.request().unwrap();
        let mut peer = response_records(&mut server, &mut request);
        let encoded = peer
            .seal(
                Kind::try_from(record.kind).unwrap(),
                &hex::decode(&record.plaintext_hex).unwrap(),
            )
            .unwrap();
        (super::ResponseDecoder::new(request), encoded)
    };
    for length in [0_u32, 20, 65537, u32::MAX] {
        let (mut reader, first) = exchange();
        assert_eq!(
            reader.push(&length.to_be_bytes(), |_, _| panic!(
                "invalid length emitted data"
            )),
            Err(Error::Record)
        );
        assert_eq!(
            reader.push(&first, |_, _| panic!("failed decoder revived")),
            Err(Error::Closed)
        );
    }
    let (mut reader, mut corrupted) = exchange();
    *corrupted.last_mut().unwrap() ^= 1;
    assert_eq!(
        reader.push(&corrupted, |_, _| panic!(
            "unauthenticated plaintext escaped"
        )),
        Err(Error::Authentication)
    );
    assert_eq!(reader.finish(), Err(Error::Closed));
    let (mut reader, first) = exchange();
    assert_eq!(
        reader.push(&first, |_, _| Err(Error::Record)),
        Err(Error::Record)
    );
    assert_eq!(
        reader.push(&first, |_, _| panic!("consumer failure was ignored")),
        Err(Error::Closed)
    );
}

#[test]
fn response_stream_reuses_one_record_buffer_across_large_and_small_records() {
    let (session, mut server) = sessions();
    let mut request = session.request().unwrap();
    let mut encoder = response_records(&mut server, &mut request);
    let mut reader = super::ResponseDecoder::new(request);
    for (kind, data) in [
        (Kind::Metadata, vec![b'm'; 16 * 1024]),
        (Kind::Data, vec![b'd'; super::MAX_RECORD_PLAINTEXT]),
        (Kind::Padding, vec![]),
        (Kind::Data, b"small".to_vec()),
        (Kind::Finished, vec![]),
    ] {
        let wire = encoder.seal(kind, &data).unwrap();
        let mut events = Vec::new();
        for fragment in wire.chunks(517) {
            reader
                .push(fragment, |kind, plaintext| {
                    events.push((kind, plaintext.to_vec()));
                    Ok(())
                })
                .unwrap();
        }
        // The size of the whole message is completed before its end.
        if kind == Kind::Finished {
            assert_eq!(events.remove(0), (Kind::Padding, vec![]));
        }
        assert_eq!(events, [(kind, data)]);
    }
    reader.finish().unwrap();
}

#[test]
fn a_response_that_starts_after_many_later_turns_is_readable() {
    let (mut session, mut server) = sessions();
    let mut pending = session.request().unwrap();
    let mut delayed = response_records(&mut server, &mut pending);
    for round in 1..=80 {
        let mut request = session.request().unwrap();
        let mut start = request.seal(Kind::Metadata, b"request").unwrap();
        let (_, mut response, _) = server
            .accept_start(request.number(), &mut start, round * 1_000)
            .unwrap();
        let mut metadata = response.seal(Kind::Metadata, b"quick").unwrap();
        request.open(&mut metadata).unwrap();
        let mut end = response.seal(Kind::Finished, b"").unwrap();
        request.open(&mut end).unwrap();
        request.complete().unwrap();
    }
    server.expire(180_000);
    session.close();
    server.close();
    let mut metadata = delayed.seal(Kind::Metadata, b"late inference").unwrap();
    assert_eq!(pending.open(&mut metadata).unwrap().1, b"late inference");
    let mut end = delayed.seal(Kind::Finished, b"").unwrap();
    pending.open(&mut end).unwrap();
    pending.complete().unwrap();
}
