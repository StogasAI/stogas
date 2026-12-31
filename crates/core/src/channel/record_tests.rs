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
            Kind::Padding,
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
            Kind::Padding,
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
            Kind::Padding,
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
            state.padded_bytes = body;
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
        assert_eq!(encoder.seal(Kind::Padding, &[]), Err(Error::Closed));
        assert_eq!(decoder.complete(), Err(Error::Truncated));
    }
}

#[test]
fn padding_completes_content_to_the_next_size_of_a_small_set() {
    for (size, block, expected) in [
        (0, REPLY_BLOCK, 0),
        (1, REPLY_BLOCK, 512),
        (512, REPLY_BLOCK, 512),
        (513, REPLY_BLOCK, 1_024),
        (8_193, REPLY_BLOCK, 8_704),
        // Padmé's steps grow past a block here: a sixteenth of the largest power of two within the
        // size, and a thirty-second from 64 KiB on.
        (16_385, REPLY_BLOCK, 17_408),
        (1, REQUEST_BLOCK, 4_096),
        (4_097, REQUEST_BLOCK, 8_192),
        (65_537, REQUEST_BLOCK, 69_632),
        (1_048_577, REQUEST_BLOCK, 1_081_344),
        (MAX_REQUEST_BODY, REQUEST_BLOCK, MAX_REQUEST_BODY),
    ] {
        assert_eq!(padded(size, block), expected, "{size}");
    }
    // Without blocks the rule is Padmé, so it gives the sizes that other implementations of Padmé
    // test: the reference in Go (dedis/purb), mls-rs and Borg.
    for (size, expected) in [
        (0, 0),
        (1, 1),
        (9, 10),
        (67, 72),
        (74, 80),
        (100, 104),
        (1_000, 1_024),
        (10_000, 10_240),
        (50_000, 51_200),
        (100_000, 100_352),
        (1_000_000, 1_015_808),
        (5_000_000, 5_111_808),
        (10_000_000, 10_223_616),
        (100_000_000, 100_663_296),
        (1_000_000_000, 1_006_632_960),
        (441_181_141, 444_596_224),
        (942_823_001, 956_301_312),
        (1_017_891_638, 1_023_410_176),
        (1_045_008_200, 1_056_964_608),
        (2_068_479_553, 2_080_374_784),
        (2_096_246_256, 2_113_929_216),
        (2_523_113_277, 2_550_136_832),
        (3_011_885_937, 3_019_898_880),
        (3_212_797_841, 3_221_225_472),
        (3_886_482_937, 3_892_314_112),
    ] {
        assert_eq!(padded(size, 1), expected, "{size}");
    }
    // Each size grows by less than a block or a sixteenth, and never beyond a larger size's.
    let mut previous = 0;
    for size in (1..200_000).chain((200_000..MAX_REQUEST_BODY).step_by(99_991)) {
        for block in [REPLY_BLOCK, REQUEST_BLOCK] {
            let grown = padded(size, block) - size;
            assert!(grown < block || grown * 16 < size, "{size}");
        }
        let next = padded(size, REQUEST_BLOCK);
        assert!(next >= previous);
        previous = next;
    }
}

/// The lengths of the records that follow the metadata of a message with these contents.
fn lengths(direction: Direction, contents: &[&[u8]]) -> Vec<usize> {
    let (mut encoder, mut decoder) = (records(direction), records(direction));
    let mut metadata = encoder.seal(Kind::Metadata, b"metadata").unwrap();
    decoder.open(&mut metadata).unwrap();
    let mut lengths = Vec::new();
    let end = [(Kind::Finished, b"".as_slice())];
    for (kind, content) in contents
        .iter()
        .map(|content| (Kind::Data, *content))
        .chain(end)
    {
        let mut wire = encoder.seal(kind, content).unwrap();
        let mut rest = wire.as_mut_slice();
        let mut opened = Vec::new();
        while !rest.is_empty() {
            let length = record_size(&rest[..4]).unwrap();
            let (record, following) = rest.split_at_mut(length);
            rest = following;
            let (kind, content) = decoder.open(record).unwrap();
            opened.push((kind, content.to_vec()));
            lengths.push(length);
        }
        // The padding of a piece follows its content, and that of the whole precedes the end.
        let own = if kind == Kind::Finished {
            opened.pop().unwrap()
        } else {
            opened.remove(0)
        };
        assert_eq!(own, (kind, content.to_vec()));
        assert!(
            opened
                .iter()
                .all(|record| *record == (Kind::Padding, Vec::new()))
        );
    }
    decoder.complete().unwrap();
    assert_eq!(lengths.pop(), Some(RECORD_OVERHEAD));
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
        let lengths = [lengths(direction, &contents), vec![RECORD_OVERHEAD]].concat();
        assert_eq!(
            serde_json::json!(lengths),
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
    // What the last record has no room for follows in another without content, so bodies with the
    // same padded size look the same however they fill their records.
    for body in [MAX_RECORD_PLAINTEXT - 1, MAX_RECORD_PLAINTEXT] {
        assert_eq!(
            lengths(Direction::Request, &[&full[..body]]),
            [
                MAX_RECORD_BYTES,
                RECORD_OVERHEAD + 65_536 - MAX_RECORD_PLAINTEXT
            ]
        );
    }
    assert_eq!(
        lengths(Direction::Request, &[&full, &full[..21]]),
        [
            MAX_RECORD_BYTES,
            RECORD_OVERHEAD + 65_536 - MAX_RECORD_PLAINTEXT
        ]
    );
}

/// What a side sends at once shows only its size in Padmé's steps, however its last record is
/// filled. Here a step is the thirty-second part of the largest power of two within the size.
#[test]
fn padding_hides_the_size_of_a_large_message() {
    let step = 128 * 1024;
    let shown = |direction, body: usize| {
        let body = vec![7; body];
        let contents: Vec<&[u8]> = body.chunks(MAX_RECORD_PLAINTEXT).collect();
        lengths(direction, &contents)
    };
    for direction in [Direction::Request, Direction::Response] {
        let smallest = shown(direction, 32 * step + 1);
        let content: usize = smallest.iter().map(|length| length - RECORD_OVERHEAD).sum();
        assert_eq!(content, 33 * step);
        // At most the last record of a request is not full.
        assert!(
            smallest
                .iter()
                .rev()
                .skip(1)
                .all(|length| *length == MAX_RECORD_BYTES)
        );
        for body in [32 * step + 40_000, 33 * step - 1, 33 * step] {
            assert_eq!(shown(direction, body), smallest, "{body}");
        }
        assert_ne!(shown(direction, 33 * step + 1), smallest);
    }
}

#[test]
fn the_end_of_a_long_stream_hides_how_many_events_it_had() {
    let total = |events: usize| {
        lengths(Direction::Response, &vec![b"event".as_slice(); events])
            .iter()
            .map(|length| length - RECORD_OVERHEAD)
            .sum::<usize>()
    };
    // Up to 32 blocks a step is one block, and here it is 32.
    assert_eq!([1, 32, 33].map(total), [512, 32 * 512, 34 * 512]);
    assert_eq!(
        [1_025, 1_056, 1_057].map(total),
        [1_056 * 512, 1_056 * 512, 1_088 * 512]
    );
}

/// A record as an authentic peer could send it, whatever it holds.
fn sealed(sender: &mut Records, mut plaintext: Vec<u8>) -> Vec<u8> {
    let length = u32::try_from(4 + plaintext.len() + TAG_BYTES).unwrap();
    let (key, nonce) = sender.next_key().unwrap();
    let tag = SoftwareCipher::from_key(key)
        .unwrap()
        .encrypt_now(nonce, &length.to_be_bytes(), &mut plaintext)
        .unwrap();
    sender.sequence += 1;
    [&length.to_be_bytes()[..], &plaintext, &tag].concat()
}

fn plaintext(kind: Kind, content: &[u8], zeros: usize) -> Vec<u8> {
    [content, &[kind as u8], &vec![0; zeros]].concat()
}

#[test]
fn nothing_but_padding_and_completion_follows_the_end_of_a_request_body() {
    let full = vec![7; MAX_RECORD_PLAINTEXT];
    let room = MAX_RECORD_PLAINTEXT;
    // Two records after the metadata, each with its kind, content and zeros, and whether the second
    // is accepted.
    for (first, second, accepted) in [
        // After full data comes more data, padding or completion.
        ((Kind::Data, &full[..], 0), (Kind::Data, &full[..], 0), true),
        ((Kind::Data, &full, 0), (Kind::Padding, b"", 9), true),
        ((Kind::Data, &full, 0), (Kind::Finished, b"", 0), true),
        // Padding ends the content, and goes on for as long as each record is full.
        (
            (Kind::Data, b"a", room - 1),
            (Kind::Padding, b"", room),
            true,
        ),
        ((Kind::Data, b"a", room - 1), (Kind::Data, b"a", 0), false),
        ((Kind::Padding, b"", room), (Kind::Padding, b"", 0), true),
        ((Kind::Padding, b"", room), (Kind::Data, b"a", 0), false),
        // Whatever it holds, a record that is not full is the last one of the body.
        ((Kind::Data, b"a", room - 2), (Kind::Padding, b"", 0), false),
        ((Kind::Data, b"a", 0), (Kind::Data, b"a", 0), false),
        ((Kind::Data, b"a", 0), (Kind::Finished, b"", 0), true),
        (
            (Kind::Padding, b"", room - 1),
            (Kind::Padding, b"", 0),
            false,
        ),
        ((Kind::Padding, b"", 0), (Kind::Finished, b"", 0), true),
        // Padding holds nothing.
        ((Kind::Data, &full, 0), (Kind::Padding, b"a", 0), false),
    ] {
        let (mut sender, mut receiver) = (records(Direction::Request), records(Direction::Request));
        let mut metadata = sender.seal(Kind::Metadata, b"metadata").unwrap();
        receiver.open(&mut metadata).unwrap();
        for ((kind, content, zeros), accepted) in [(first, true), (second, accepted)] {
            let mut wire = sealed(&mut sender, plaintext(kind, content, zeros));
            let expected = if accepted {
                Ok((kind, content))
            } else {
                Err(Error::Record)
            };
            assert_eq!(receiver.open(&mut wire), expected);
        }
    }
}

#[test]
fn the_padding_of_a_request_counts_against_its_limit_and_that_of_a_reply_does_not() {
    for (direction, limit, expected) in [
        (Direction::Request, MAX_REQUEST_BODY, Err(Error::Limit)),
        (Direction::Response, MAX_RESPONSE_BODY, Ok(())),
    ] {
        for (zeros, expected) in [(100, Ok(())), (101, expected)] {
            let (mut sender, mut receiver) = (records(direction), records(direction));
            for state in [&mut sender, &mut receiver] {
                state.phase = Phase::Body;
                state.sequence = 1;
                state.body_bytes = limit - 100;
                state.padded_bytes = limit - 100;
            }
            let mut wire = sealed(&mut sender, plaintext(Kind::Padding, b"", zeros));
            assert_eq!(receiver.open(&mut wire).map(|_| ()), expected);
        }
    }
    // The largest body needs no padding, so its sender never meets the limit.
    let mut sender = records(Direction::Request);
    sender.seal(Kind::Metadata, b"metadata").unwrap();
    sender.piece_bytes = MAX_REQUEST_BODY - 5;
    sender.padded_bytes = MAX_REQUEST_BODY - 5;
    assert_eq!(
        sender.seal(Kind::Data, b"12345").unwrap().len(),
        RECORD_OVERHEAD + 5
    );
    assert_eq!(
        sender.seal(Kind::Finished, &[]).unwrap().len(),
        RECORD_OVERHEAD
    );
}

#[test]
fn a_short_request_travels_in_the_packets_that_a_connection_sends_first() {
    // RFC 6928 allows ten packets of 1,460 bytes. HTTP and TLS add less than 1 KB.
    let first_packets = 10 * 1_460 - 1_024;
    let size = |block| {
        let headers = super::super::session::REQUEST_PREFIX_BYTES
            + 2
            + ratchet::header_bytes(KeyExchange::MlKem1024X448Sntrup1277);
        (headers + 3 * RECORD_OVERHEAD) as u64 + padded(1, REPLY_BLOCK) + padded(1, block)
    };
    assert!(size(REQUEST_BLOCK) <= first_packets);
    assert!(size(2 * REQUEST_BLOCK) > first_packets);
}

#[test]
fn the_records_of_a_stream_have_one_size_whatever_its_tokens_are() {
    let events: Vec<Vec<u8>> = [1, 17, 200, 511, 512].map(|size| vec![9; size]).into();
    let events: Vec<&[u8]> = events.iter().map(Vec::as_slice).collect();
    assert_eq!(
        lengths(Direction::Response, &events),
        [RECORD_OVERHEAD + 512; 5]
    );
    // The end completes all of them together: 41,984 bytes to a step of 2,048.
    let page = vec![9; 40_000];
    assert_eq!(
        lengths(Direction::Response, &[&page[..513], &page]),
        [1_024, 40_960, 1_024].map(|size| RECORD_OVERHEAD + size)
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
        let mut wire = sealed(&mut encoder, plaintext);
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
fn records_without_content_may_come_at_any_time_in_a_reply() {
    let mut encoder = records(Direction::Response);
    let mut decoder = records(Direction::Response);
    for kind in [
        Kind::Padding,
        Kind::Padding,
        Kind::Metadata,
        Kind::Padding,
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
