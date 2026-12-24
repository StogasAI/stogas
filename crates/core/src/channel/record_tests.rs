use super::*;
use crate::channel::{KeyExchange, ratchet};

fn records(direction: Direction) -> Records {
    let header = vec![1; ratchet::header_bytes(KeyExchange::MlKem1024P384)];
    Records::new(&[1; 32], &[2; 32], 42, direction, header).unwrap()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One matrix applies each invalid record to both sealing and opening."
)]
fn authentic_invalid_grammar_and_usage_bounds_permanently_close_both_directions() {
    for (direction, started, body, sequence, kind, data, expected) in [
        (
            Direction::Request,
            false,
            0,
            0,
            Kind::Metadata,
            vec![],
            Error::Record,
        ),
        (
            Direction::Request,
            false,
            0,
            0,
            Kind::Data,
            vec![1],
            Error::Record,
        ),
        (
            Direction::Request,
            false,
            0,
            0,
            Kind::Finished,
            vec![],
            Error::Record,
        ),
        (
            Direction::Request,
            false,
            0,
            0,
            Kind::Keepalive,
            vec![],
            Error::Record,
        ),
        (
            Direction::Response,
            true,
            0,
            1,
            Kind::Metadata,
            vec![1],
            Error::Record,
        ),
        (
            Direction::Response,
            true,
            0,
            1,
            Kind::Data,
            vec![],
            Error::Record,
        ),
        (
            Direction::Response,
            true,
            0,
            1,
            Kind::Finished,
            vec![1],
            Error::Record,
        ),
        (
            Direction::Response,
            true,
            0,
            1,
            Kind::Keepalive,
            vec![1],
            Error::Record,
        ),
        (
            Direction::Response,
            true,
            0,
            1,
            Kind::Data,
            vec![1; MAX_RECORD_PLAINTEXT + 1],
            Error::Limit,
        ),
        (
            Direction::Request,
            true,
            MAX_REQUEST_BODY,
            1,
            Kind::Data,
            vec![1],
            Error::Limit,
        ),
        (
            Direction::Response,
            true,
            MAX_RESPONSE_BODY,
            1,
            Kind::Data,
            vec![1],
            Error::Limit,
        ),
        (
            Direction::Response,
            true,
            u64::MAX,
            1,
            Kind::Data,
            vec![1],
            Error::Limit,
        ),
        (
            Direction::Response,
            true,
            0,
            MAX_RECORDS,
            Kind::Keepalive,
            vec![],
            Error::Limit,
        ),
    ] {
        let mut encoder = records(direction);
        let mut decoder = records(direction);
        for state in [&mut encoder, &mut decoder] {
            state.phase = if started {
                Phase::Body
            } else {
                Phase::Metadata
            };
            state.sequence = sequence;
            state.body_bytes = body;
        }
        let mut prefix = vec![0; 4];
        if sequence == 0 {
            let header = encoder.header.as_ref().unwrap();
            prefix.extend_from_slice(&u16::try_from(header.len()).unwrap().to_be_bytes());
            prefix.extend_from_slice(header);
        }
        let size = prefix.len() + 1 + data.len() + 16;
        prefix[..4].copy_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
        let mut plaintext = [data.clone(), vec![kind as u8]].concat();
        let (key, nonce) = encoder.next_key().unwrap();
        let tag = SoftwareCipher::from_key(key)
            .unwrap()
            .encrypt_now(nonce, &prefix, &mut plaintext)
            .unwrap();
        let mut wire = [prefix, plaintext, tag.to_vec()].concat();
        assert_eq!(encoder.seal(kind, &data).as_ref(), Err(&expected));
        let expected = if wire.len() > MAX_RECORD_BYTES {
            Error::Record
        } else {
            expected
        };
        assert_eq!(decoder.open(&mut wire), Err(expected));
        assert!(encoder.keys.is_none());
        assert!(decoder.keys.is_none());
        assert_eq!(encoder.seal(Kind::Keepalive, &[]), Err(Error::Closed));
        assert_eq!(decoder.complete(), Err(Error::Truncated));
    }
}

#[test]
fn padding_completes_content_to_the_next_size_of_a_small_set() {
    for (size, block, expected) in [
        (0, BLOCK, 0),
        (1, BLOCK, 512),
        (512, BLOCK, 512),
        (513, BLOCK, 1_024),
        (8_193, BLOCK, 8_704),
        // Padmé's steps grow past a block here: a sixteenth of the largest power of two within the
        // size, and a thirty-second from 64 KiB on.
        (16_385, BLOCK, 17_408),
        (1, BODY_BLOCK, 4_096),
        (4_097, BODY_BLOCK, 8_192),
        (65_537, BODY_BLOCK, 69_632),
        (1_048_577, BODY_BLOCK, 1_081_344),
        (MAX_REQUEST_BODY, BODY_BLOCK, MAX_REQUEST_BODY),
    ] {
        assert_eq!(padded(size, block), expected, "{size}");
    }
    // Each size grows by less than a block or a sixteenth, and never beyond a larger size's.
    let mut previous = 0;
    for size in (1..200_000).chain((200_000..MAX_REQUEST_BODY).step_by(99_991)) {
        for block in [BLOCK, BODY_BLOCK] {
            let grown = padded(size, block) - size;
            assert!(grown < block || grown * 16 < size, "{size}");
        }
        let next = padded(size, BODY_BLOCK);
        assert!(next >= previous);
        previous = next;
    }
}

/// The lengths of the records that carry these contents after the metadata record.
fn lengths(direction: Direction, contents: &[&[u8]]) -> Vec<usize> {
    let (mut encoder, mut decoder) = (records(direction), records(direction));
    let mut send = |kind, content: &[u8]| {
        let mut wire = encoder.seal(kind, content).unwrap();
        let length = wire.len();
        assert_eq!(record_size(&wire[..4]), Ok(length));
        assert_eq!(decoder.open(&mut wire).unwrap(), (kind, content));
        length
    };
    send(Kind::Metadata, b"metadata");
    let lengths = contents
        .iter()
        .map(|content| send(Kind::Data, content))
        .collect();
    assert_eq!(send(Kind::Finished, &[]), RECORD_OVERHEAD);
    lengths
}

#[test]
fn padding_matches_an_independent_implementation() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/channel-records.json"
    ))
    .unwrap();
    for vector in vectors["bodies"].as_array().unwrap() {
        let direction = if vector["direction"] == 1 {
            Direction::Request
        } else {
            Direction::Response
        };
        let body = vec![7; usize::try_from(vector["size"].as_u64().unwrap()).unwrap()];
        let contents: Vec<&[u8]> = body.chunks(MAX_RECORD_PLAINTEXT).collect();
        assert_eq!(
            serde_json::json!(lengths(direction, &contents)),
            vector["record_lengths"],
            "{}",
            vector["size"]
        );
    }
}

#[test]
fn a_request_shows_only_the_padded_size_of_its_whole_body() {
    let full = vec![7; MAX_RECORD_PLAINTEXT];
    for (body, padded) in [(1, 4_096), (4_095, 4_096), (4_096, 4_096), (4_097, 8_192)] {
        assert_eq!(
            lengths(Direction::Request, &[&full[..body]]),
            [RECORD_OVERHEAD + padded]
        );
    }
    // The last record completes the size of all records together, in the steps for that size.
    for last in [1, 20, 10_000, 32_000] {
        let sizes = lengths(Direction::Request, &[&full, &full, &full[..last]]);
        let total = 2 * MAX_RECORD_PLAINTEXT + last;
        assert_eq!(sizes[..2], [MAX_RECORD_BYTES; 2]);
        assert_eq!(
            sizes[2] - RECORD_OVERHEAD,
            last + (total.next_multiple_of(4_096) - total)
        );
    }
    // A body whose next size lies beyond a record ends in a full one.
    assert_eq!(
        lengths(Direction::Request, &[&full[..MAX_RECORD_PLAINTEXT - 1]]),
        [MAX_RECORD_BYTES]
    );
    assert_eq!(lengths(Direction::Request, &[&full]), [MAX_RECORD_BYTES]);
}

#[test]
fn a_short_request_travels_in_the_packets_that_a_connection_sends_first() {
    // RFC 6928 allows ten packets of 1,460 bytes. HTTP and TLS add less than 1 KB.
    let first_packets = 10 * 1_460 - 1_024;
    let size = |block| {
        let headers = super::super::session::REQUEST_PREFIX_BYTES
            + 2
            + ratchet::header_bytes(KeyExchange::MlKem1024X448Sntrup1277);
        (headers + 3 * RECORD_OVERHEAD) as u64 + padded(1, BLOCK) + padded(1, block)
    };
    assert!(size(BODY_BLOCK) <= first_packets);
    assert!(size(2 * BODY_BLOCK) > first_packets);
}

#[test]
fn the_records_of_a_stream_have_one_size_whatever_its_tokens_are() {
    let events: Vec<Vec<u8>> = [1, 17, 200, 511, 512].map(|size| vec![9; size]).into();
    let events: Vec<&[u8]> = events.iter().map(Vec::as_slice).collect();
    assert_eq!(
        lengths(Direction::Response, &events),
        [RECORD_OVERHEAD + 512; 5]
    );
    let page = vec![9; 40_000];
    assert_eq!(
        lengths(Direction::Response, &[&page[..513], &page]),
        [RECORD_OVERHEAD + 1_024, RECORD_OVERHEAD + 40_960]
    );
}

#[test]
fn metadata_is_padded_within_the_room_that_the_header_leaves() {
    let length = |size| {
        let mut wire = records(Direction::Request)
            .seal(Kind::Metadata, &vec![7; size])
            .unwrap();
        let length = wire.len();
        let mut decoder = records(Direction::Request);
        assert_eq!(decoder.open(&mut wire).unwrap().1.len(), size);
        length
    };
    let framing = RECORD_OVERHEAD + 2 + ratchet::header_bytes(KeyExchange::MlKem1024P384);
    assert_eq!(length(1), framing + 512);
    assert_eq!(length(600), framing + 1_024);
    let room = MAX_RECORD_BYTES - framing;
    assert_eq!(length(room - 1), MAX_RECORD_BYTES);
    assert_eq!(length(room), MAX_RECORD_BYTES);
}

#[test]
fn content_may_end_in_zeros_and_padding_holds_nothing_else() {
    let mut encoder = records(Direction::Response);
    let mut decoder = records(Direction::Response);
    for (kind, content) in [
        (Kind::Metadata, [0; 9].as_slice()),
        (Kind::Data, &[5, 3, 0, 0]),
        (Kind::Data, &[0]),
        (Kind::Finished, &[]),
    ] {
        let mut wire = encoder.seal(kind, content).unwrap();
        assert_eq!(decoder.open(&mut wire).unwrap(), (kind, content));
    }

    // Authentic plaintexts whose last byte other than zero names no kind.
    for plaintext in [vec![0], vec![0; 512], vec![1, 2, 0, 9], vec![1, 0, 5, 0, 0]] {
        let (mut encoder, mut decoder) =
            (records(Direction::Response), records(Direction::Response));
        for state in [&mut encoder, &mut decoder] {
            state.phase = Phase::Body;
            state.sequence = 1;
        }
        let size = u32::try_from(4 + plaintext.len() + TAG_BYTES).unwrap();
        let (prefix, mut sealed) = (size.to_be_bytes(), plaintext);
        let (key, nonce) = encoder.next_key().unwrap();
        let tag = SoftwareCipher::from_key(key)
            .unwrap()
            .encrypt_now(nonce, &prefix, &mut sealed)
            .unwrap();
        let mut wire = [prefix.to_vec(), sealed, tag.to_vec()].concat();
        assert_eq!(decoder.open(&mut wire), Err(Error::Record));
        assert!(
            wire[4..wire.len() - TAG_BYTES]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert!(decoder.keys.is_none());
    }
}

#[test]
fn response_keepalives_preserve_body_budget_and_completion_and_release_keys() {
    let mut encoder = records(Direction::Response);
    let mut decoder = records(Direction::Response);
    for kind in [
        Kind::Keepalive,
        Kind::Keepalive,
        Kind::Metadata,
        Kind::Keepalive,
        Kind::Finished,
    ] {
        let content = if kind == Kind::Metadata {
            b"metadata".as_slice()
        } else {
            &[]
        };
        assert_eq!(
            decoder
                .open(&mut encoder.seal(kind, content).unwrap())
                .unwrap(),
            (kind, content)
        );
    }
    assert_eq!(decoder.body_bytes, 0);
    assert_eq!(decoder.sequence, 5);
    assert_eq!(decoder.complete(), Ok(()));
    assert!(encoder.keys.is_none());
    assert!(decoder.keys.is_none());
}

#[test]
fn every_key_context_component_is_required_and_first_header_has_one_encoding() {
    let mut encoder = records(Direction::Request);
    let header = encoder.header.as_ref().unwrap().clone();
    let wire = encoder.seal(Kind::Metadata, b"credentials").unwrap();
    for (key, id, number, direction) in [
        ([3; 32], [2; 32], 42, Direction::Request),
        ([1; 32], [3; 32], 42, Direction::Request),
        ([1; 32], [2; 32], 43, Direction::Request),
        ([1; 32], [2; 32], 42, Direction::Response),
    ] {
        let mut decoder = Records::new(&key, &id, number, direction, header.clone()).unwrap();
        assert_eq!(decoder.open(&mut wire.clone()), Err(Error::Authentication));
    }
    // Each length is either no key exchange's header size or that of another one, which moves the
    // boundary of the authenticated prefix.
    let sizes = KeyExchange::ALL.map(ratchet::header_bytes);
    let own = ratchet::header_bytes(KeyExchange::MlKem1024P384);
    for length in [0, 24, 26, usize::from(u16::MAX)]
        .into_iter()
        .chain(
            sizes
                .into_iter()
                .flat_map(|size| [size - 1, size, size + 1]),
        )
        .filter(|length| *length != own)
    {
        let length = u16::try_from(length).unwrap();
        let mut changed = wire.clone();
        changed[4..6].copy_from_slice(&length.to_be_bytes());
        assert!(records(Direction::Request).open(&mut changed).is_err());
    }
}
