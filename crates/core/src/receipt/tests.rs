use super::*;
use serde_json::{Value, json};

/// The gateway says that it is still working, and completes the size of what it writes with
/// spaces before it. Both are comments.
const WAITING: &[u8] = b": STOGAS PROCESSING\n\n";
const PADDING: &[u8] = b":   \n:  \n\n";

#[test]
fn unsigned_sse_cannot_release_completion_before_transport_finishes() {
    for terminal in [
        b"data: [DONE]\n\n".as_slice(),
        b"event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n",
        b"event: response.incomplete\ndata: {\"type\":\"response.incomplete\"}\n\n",
        b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ] {
        let parts = [
            PADDING,
            WAITING,
            PADDING,
            b"data: hello\n\n".as_slice(),
            PADDING,
            terminal,
        ];
        let wire = parts.concat();
        for split in 0..=wire.len() {
            let mut guard = StreamCompletion::default();
            let output = [
                guard.push(&wire[..split]).unwrap().concat(),
                guard.push(&wire[split..]).unwrap().concat(),
            ]
            .concat();
            assert_eq!(output, wire[..wire.len() - 2]);
            assert!(guard.finish().unwrap());
        }
        // A stream may end between events, as after an error event, and nowhere else.
        let between_events: Vec<usize> = (0..parts.len())
            .map(|count| parts[..count].concat().len())
            .collect();
        for end in 0..wire.len() {
            let mut guard = StreamCompletion::default();
            let output = guard.push(&wire[..end]).unwrap().concat();
            if between_events.contains(&end) {
                assert_eq!(output, wire[..end]);
                assert!(!guard.finish().unwrap());
            } else {
                assert!(guard.finish().is_err(), "ended at {end}");
            }
        }
        for after in [b"extra".as_slice(), PADDING] {
            let mut guard = StreamCompletion::default();
            guard.push(&wire).unwrap();
            assert!(guard.push(after).is_err());
            assert!(guard.finish().is_err());
        }
    }
}

#[test]
fn released_events_do_not_keep_the_whole_read_allocated() {
    // Each event that a server packs into one read is released on its own. Had each kept the
    // read's buffer, one megabyte of tiny events would hold gigabytes.
    let wire = [
        b"data: a\n\n".repeat(10_000).as_slice(),
        b"data: [DONE]\n\n",
    ]
    .concat();
    let mut guard = StreamCompletion::default();
    let events = guard.push(&wire).unwrap();
    assert_eq!(events.concat(), wire[..wire.len() - 2]);
    assert!(events.iter().map(Vec::capacity).sum::<usize>() <= 2 * wire.len());
    assert!(guard.finish().unwrap());
}

struct Sample {
    receipt: Receipt,
    key: PublicKey,
    boot: [u8; 64],
    request: ContentDigest,
    response: ResponseDigest,
    salts: Salts,
    metadata: [u8; 64],
    vector: Value,
}

fn sample() -> Sample {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/content-receipt-v1.json"
    ))
    .unwrap();
    let receipt = Receipt::parse(&serde_json::to_vec(&vector["receipt"]).unwrap()).unwrap();
    let request = request_digest(vector["request"].as_str().unwrap().as_bytes()).unwrap();
    let response = response_digest(vector["response"].as_str().unwrap().as_bytes()).unwrap();
    // The sample's digests let another implementation check its RFC 8785 and SHA-512 steps.
    assert_eq!(hex::encode(request), vector["request_digest"]);
    assert_eq!(hex::encode(response), vector["response_digest"]);
    Sample {
        key: serde_json::from_value(vector["public_key"].clone()).unwrap(),
        boot: decode_hex(&receipt.boot_sha512).unwrap(),
        salts: serde_json::from_value(vector["salts"].clone()).unwrap(),
        metadata: metadata_digest(&vector["metadata"]).unwrap(),
        receipt,
        request,
        response: response.into(),
        vector,
    }
}

impl Sample {
    fn check(
        &self,
        request: Option<&ContentDigest>,
        response: Option<&ResponseDigest>,
        salts: &Salts,
    ) -> Result<(), Error> {
        self.receipt.verify_key(
            &self.key,
            &self.boot,
            request,
            response,
            salts,
            &self.metadata,
        )
    }
}

#[test]
fn the_receipt_sample_proves_each_side_under_its_own_salt() {
    let sample = sample();
    let (request, response) = (Some(&sample.request), Some(&sample.response));
    sample.check(request, response, &sample.salts).unwrap();
    // Either side, or neither, can be left unchecked, and then needs no salt.
    let request_only = Salts {
        request: sample.salts.request.clone(),
        response: None,
    };
    let response_only = Salts {
        request: None,
        response: sample.salts.response.clone(),
    };
    sample.check(request, None, &request_only).unwrap();
    sample.check(None, response, &response_only).unwrap();
    sample.check(None, None, &Salts::default()).unwrap();
    assert!(matches!(
        sample.check(request, response, &response_only),
        Err(Error::Salt(Side::Request))
    ));
    assert!(matches!(
        sample.check(request, response, &request_only),
        Err(Error::Salt(Side::Response))
    ));
    // Each commitment binds its side, its salt and its content.
    assert!(matches!(
        sample.check(
            Some(&sample.response.response),
            Some(&sample.request.into()),
            &sample.salts
        ),
        Err(Error::Content(Side::Request))
    ));
    let swapped = Salts {
        request: sample.salts.response.clone(),
        response: sample.salts.request.clone(),
    };
    assert!(matches!(
        sample.check(request, response, &swapped),
        Err(Error::Content(Side::Request))
    ));
    let mut changed = sample.request;
    changed[63] ^= 1;
    assert!(matches!(
        sample.check(Some(&changed), None, &sample.salts),
        Err(Error::Content(Side::Request))
    ));
    let uppercase = Salts {
        request: sample.salts.request.as_deref().map(str::to_uppercase),
        response: None,
    };
    assert!(matches!(
        sample.check(request, None, &uppercase),
        Err(Error::Invalid)
    ));
}

#[test]
fn a_receipt_in_a_later_version_of_its_format_is_newer() {
    let mut receipt = sample().vector["receipt"].clone();
    receipt["schema"] = json!("stogas.receipt.v2");
    let error = Receipt::parse(&serde_json::to_vec(&receipt).unwrap()).unwrap_err();
    assert_eq!(error.code(), "newer_format");
}

#[test]
fn the_receipt_sample_binds_its_metadata_boot_and_key() {
    let sample = sample();
    let (request, response) = (Some(&sample.request), Some(&sample.response));
    let check = |receipt: &Receipt, key: &PublicKey, boot: &[u8; 64], metadata: &[u8; 64]| {
        receipt.verify_key(key, boot, request, response, &sample.salts, metadata)
    };
    // The bag's own receipt and salts are not part of what it signs.
    let mut bag = sample.vector["metadata"].clone();
    bag["receipt"] = sample.vector["receipt"].clone();
    bag["salts"] = sample.vector["salts"].clone();
    assert_eq!(metadata_digest(&bag).unwrap(), sample.metadata);
    bag["provider"]["instance"] = json!("substituted");
    assert!(matches!(
        check(
            &sample.receipt,
            &sample.key,
            &sample.boot,
            &metadata_digest(&bag).unwrap()
        ),
        Err(Error::Signature)
    ));
    assert!(matches!(
        check(&sample.receipt, &sample.key, &[0; 64], &sample.metadata),
        Err(Error::Identity)
    ));
    let other = crate::signing::tests::signer(7).public_key();
    assert!(matches!(
        check(&sample.receipt, other, &sample.boot, &sample.metadata),
        Err(Error::Signature)
    ));
    for field in [
        "schema",
        "boot_sha512",
        "request_commitment",
        "response_commitment",
    ] {
        let mut changed = sample.vector["receipt"].clone();
        changed[field] = json!("invalid");
        let receipt = Receipt::parse(&serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(
            check(&receipt, &sample.key, &sample.boot, &sample.metadata).is_err(),
            "{field}"
        );
    }
    // A receipt holds all three parts.
    for part in ["mldsa87", "ecdsa_p384", "hss_lms"] {
        let mut short = sample.vector["receipt"].clone();
        let signature = short["signature"].as_object_mut().unwrap();
        signature.remove(part).unwrap();
        assert!(Receipt::parse(&serde_json::to_vec(&short).unwrap()).is_err());
    }
    let mut changed = sample.vector["receipt"].clone();
    changed["signature"] = json!("invalid");
    assert!(Receipt::parse(&serde_json::to_vec(&changed).unwrap()).is_err());
    let raw = serde_json::to_string(&sample.vector["receipt"]).unwrap();
    assert!(Receipt::parse(raw.replacen('{', "{\"schema\":\"other\",", 1).as_bytes()).is_err());
    assert!(Receipt::parse(raw.replacen('{', "{\"salts\":{},", 1).as_bytes()).is_err());
    assert!(Receipt::parse(&[b' '; MAX_BYTES + 1]).is_err());
}

/// The sample's Responses stream, whose last event holds the whole response.
#[test]
fn the_streamed_sample_binds_every_event() {
    let sample = sample();
    let stream = &sample.vector["stream"];
    let (content, bag) = stream_response(stream["body"].as_str().unwrap().as_bytes()).unwrap();
    let digest = content.digest().unwrap();
    let events = digest.events.unwrap();
    assert_eq!(hex::encode(digest.response), stream["response_digest"]);
    assert_eq!(hex::encode(events), stream["events_digest"]);
    let bag: Value = serde_json::from_slice(&bag).unwrap();
    assert_eq!(metadata_digest(&bag).unwrap(), sample.metadata);
    let check = |receipt: &Value, response: &ResponseDigest| {
        Receipt::parse(&serde_json::to_vec(receipt).unwrap())
            .unwrap()
            .verify_key(
                &sample.key,
                &sample.boot,
                Some(&sample.request),
                Some(response),
                &sample.salts,
                &sample.metadata,
            )
    };
    let signed = &bag["receipt"];
    check(signed, &digest).unwrap();
    // A caller who kept only the response checks that alone.
    check(signed, &digest.response.into()).unwrap();
    let with = |events| ResponseDigest {
        response: digest.response,
        events: Some(events),
    };
    let mut changed = events;
    changed[0] ^= 1;
    assert!(matches!(
        check(signed, &with(changed)),
        Err(Error::Content(Side::Events))
    ));
    // A receipt that lost its commitment to the events is not the signed one, whether or not the
    // caller has events.
    let mut without = signed.clone();
    without
        .as_object_mut()
        .unwrap()
        .remove("events_commitment")
        .unwrap();
    for response in [digest, digest.response.into()] {
        assert!(matches!(check(&without, &response), Err(Error::Signature)));
    }
    // The three commitments are not interchangeable, although two share a salt.
    let mut moved = signed.clone();
    moved["events_commitment"] = signed["response_commitment"].clone();
    assert!(matches!(
        check(&moved, &with(digest.response)),
        Err(Error::Signature)
    ));
    // The receipt of the buffered sample has no events to vouch for.
    assert!(matches!(
        sample.check(
            Some(&sample.request),
            Some(&ResponseDigest {
                events: Some(events),
                ..sample.response
            }),
            &sample.salts
        ),
        Err(Error::Content(Side::Events))
    ));
}

#[test]
fn a_response_digest_is_64_bytes_and_128_with_its_events() {
    let bytes: Vec<u8> = (0..128).collect();
    let buffered = ResponseDigest::from_bytes(&bytes[..64]).unwrap();
    assert_eq!((buffered.response[63], buffered.events), (63, None));
    assert_eq!(buffered.to_bytes(), bytes[..64]);
    let streamed = ResponseDigest::from_bytes(&bytes).unwrap();
    assert_eq!(streamed.response, buffered.response);
    assert_eq!(streamed.events.unwrap()[0], 64);
    assert_eq!(streamed.to_bytes(), bytes);
    for length in [0, 63, 65, 127] {
        assert_eq!(
            ResponseDigest::from_bytes(&bytes[..length]),
            None,
            "{length}"
        );
    }
    assert_eq!(ResponseDigest::from_bytes(&[0; 129]), None);
}

#[cfg(feature = "staging")]
mod hardware {
    use super::*;
    use crate::signing::tests::signer;

    const SALTS: [Salt; 2] = [[0x11; 32], [0x22; 32]];

    fn peer() -> crate::evidence::VerifiedSession {
        let mut sample = crate::evidence::hardware::load();
        let snapshot = sample.snapshot();
        sample.session(&snapshot).unwrap()
    }

    /// The bag that the hardware sample's boot key signs for this content.
    fn bag(boot: &VerifiedBoot, request: &ContentDigest, response: &Value) -> Value {
        signed_bag(boot, request, &canonical::digest(response).unwrap().into())
    }

    fn signed_bag(
        boot: &VerifiedBoot,
        request: &ContentDigest,
        response: &ResponseDigest,
    ) -> Value {
        let commitments = Commitments::new(&SALTS, request, response);
        let metadata = json!({"billed_cost_usd": "0.01"});
        let message = message(&commitments, &metadata_digest(&metadata).unwrap());
        // The guest that produced the hardware sample had public secrets.
        let key = signer(42);
        assert_eq!(
            *key.public_key(),
            boot.record().report_data.signing_public_key
        );
        json!({
            "billed_cost_usd": "0.01",
            "receipt": Receipt {
                schema: SCHEMA.into(),
                boot_sha512: hex::encode(boot.document_sha512()),
                request_commitment: hex::encode(commitments.request),
                response_commitment: hex::encode(commitments.response),
                events_commitment: commitments.events.map(hex::encode),
                signature: key.sign(&message).unwrap(),
            },
            "salts": {"request": hex::encode(SALTS[0]), "response": hex::encode(SALTS[1])},
        })
    }

    fn request() -> ContentDigest {
        request_digest(br#"{"messages":[{"role":"user","content":"hello"}]}"#).unwrap()
    }

    #[test]
    fn buffered_responses_verify_by_meaning_under_the_original_hardware_key() {
        let peer = peer();
        let request = request();
        let content = json!({"choices": [], "usage": {"output_tokens": 2}});
        let mut bag = bag(peer.boot(), &request, &content);
        let encode = |content: &str, bag: &Value| {
            format!("{},\"stogas\":{}}}", &content[..content.len() - 1], bag).into_bytes()
        };
        let compact = r#"{"choices":[],"usage":{"output_tokens":2}}"#;
        let result = verify_buffered(peer.boot(), &request, &encode(compact, &bag)).unwrap();
        assert_eq!(result.receipt.node_id, peer.boot().hardware().node_id());
        assert!(result.receipt.request_verified && result.receipt.response_verified);
        // Only a Responses stream has events to speak of.
        assert_eq!(result.receipt.events_verified, None);
        // The verified bag keeps its receipt but never its salts.
        assert!(result.metadata.get("receipt").is_some() && result.metadata.get("salts").is_none());
        // Whitespace and key order are not content.
        let reformatted = "{ \"usage\" : { \"output_tokens\" : 2.0 } ,\n \"choices\" : [ ] }";
        verify_buffered(peer.boot(), &request, &encode(reformatted, &bag)).unwrap();
        let changed = compact.replace("output_tokens\":2", "output_tokens\":3");
        assert!(matches!(
            verify_buffered(peer.boot(), &request, &encode(&changed, &bag)),
            Err(Error::Content(Side::Response))
        ));
        assert!(matches!(
            verify_buffered(peer.boot(), &[0; 64], &encode(compact, &bag)),
            Err(Error::Content(Side::Request))
        ));
        bag["billed_cost_usd"] = json!("0.02");
        assert!(matches!(
            verify_buffered(peer.boot(), &request, &encode(compact, &bag)),
            Err(Error::Signature)
        ));
        bag["billed_cost_usd"] = json!("0.01");
        bag["receipt"]["boot_sha512"] = json!("00".repeat(64));
        assert!(matches!(
            verify_buffered(peer.boot(), &request, &encode(compact, &bag)),
            Err(Error::Identity)
        ));
        assert!(verify_buffered(peer.boot(), &request, b"{}").is_err());
        assert!(verify_buffered(peer.boot(), &request, br#"{"stogas":[]}"#).is_err());
    }

    #[test]
    fn a_proof_without_one_salt_shows_the_other_side_and_hides_this_one() {
        let peer = peer();
        let request = request();
        let content = json!({"choices": [], "id": "chatcmpl-1"});
        let mut bag = bag(peer.boot(), &request, &content);
        bag["salts"].as_object_mut().unwrap().remove("request");
        let bytes = serde_json::to_vec(&bag).unwrap();
        let response = canonical::digest(&content).unwrap().into();
        let verified = verify_metadata(&bytes, peer.boot(), None, Some(&response)).unwrap();
        assert!(!verified.receipt.request_verified && verified.receipt.response_verified);
        assert_eq!(
            verified.receipt.request_commitment,
            bag["receipt"]["request_commitment"]
        );
        assert!(matches!(
            verify_metadata(&bytes, peer.boot(), Some(&request), Some(&response)),
            Err(Error::Salt(Side::Request))
        ));
    }

    fn chat_events(pieces: &[&str]) -> Vec<Vec<u8>> {
        let mut events = vec![
            format!(
                "data: {}\n\n",
                json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1,
                       "model": "m", "choices": [{"index": 0, "delta": {"role": "assistant"}}]})
            )
            .into_bytes(),
        ];
        for piece in pieces {
            events.push(
                format!(
                    "data: {}\n\n",
                    json!({"object": "chat.completion.chunk",
                           "choices": [{"index": 0, "delta": {"content": piece}}]})
                )
                .into_bytes(),
            );
        }
        events.push(
            format!(
                "data: {}\n\n",
                json!({"object": "chat.completion.chunk",
                       "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
            )
            .into_bytes(),
        );
        events
    }

    fn completion() -> Value {
        json!({"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "m",
               "choices": [{"index": 0, "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "Hello there"}}]})
    }

    fn wire(events: &[Vec<u8>], bag: &Value, terminal: &[u8]) -> Vec<u8> {
        let mut wire = [PADDING, WAITING].concat();
        for event in events {
            wire.extend([PADDING, event, WAITING].concat());
        }
        [&wire, PADDING, &signed_end(bag, terminal)].concat()
    }

    /// The chunk that carries a Chat Completions stream's bag.
    fn receipt_chunk(bag: &Value) -> Vec<u8> {
        let chunk = json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1,
                           "model": "m", "choices": [], "stogas": bag});
        format!("data: {chunk}\n\n").into_bytes()
    }

    /// The end of a stream as the gateway sends it: the bag in one more chunk before `[DONE]`,
    /// or on the terminal event of a Responses or Messages stream.
    fn signed_end(bag: &Value, terminal: &[u8]) -> Vec<u8> {
        if terminal == b"data: [DONE]\n\n" {
            return [&receipt_chunk(bag), PADDING, terminal].concat();
        }
        let (name, data) = std::str::from_utf8(terminal)
            .unwrap()
            .trim_end()
            .split_once("\ndata: ")
            .unwrap();
        let mut event: Value = serde_json::from_str(data).unwrap();
        event["stogas"] = bag.clone();
        format!("{name}\ndata: {event}\n\n").into_bytes()
    }

    #[test]
    fn a_chat_stream_signs_its_assembled_completion_however_it_was_chunked() {
        let peer = peer();
        let request = request();
        let bag = bag(peer.boot(), &request, &completion());
        let terminal = b"data: [DONE]\n\n";
        for pieces in [
            vec!["Hello there"],
            vec!["Hel", "lo", " there"],
            vec!["H", "e", "l", "l", "o", " ", "t", "h", "e", "r", "e"],
        ] {
            let chunked = wire(&chat_events(&pieces), &bag, terminal);
            let mut stream = Stream::new(request);
            let released = stream.push(&chunked).unwrap().concat();
            assert_eq!(released, chunked[..chunked.len() - 2]);
            let verified = stream.finish(peer.boot()).unwrap().unwrap();
            assert!(verified.receipt.response_verified);
            let (content, metadata) = stream_response(&chunked).unwrap();
            assert_eq!(content, completion().into());
            assert_eq!(metadata, serde_json::to_vec(&bag).unwrap());
            // A request record commits the same response, whether or not the stream has its
            // receipt.
            assert_eq!(stream_content(&chunked).unwrap(), completion().into());
            let unsigned = [chat_events(&pieces).concat(), terminal.to_vec()].concat();
            assert_eq!(stream_content(&unsigned).unwrap(), completion().into());
            assert!(stream_response(&unsigned).is_err());
            // Cut inside its last event.
            assert!(stream_content(&unsigned[..unsigned.len() - 3]).is_err());
        }
        // A file may have the line ends of Windows, or none at its end.
        let saved = wire(&chat_events(&["Hel", "lo there"]), &bag, terminal);
        let windows = String::from_utf8(saved.clone())
            .unwrap()
            .replace('\n', "\r\n");
        for saved in [
            windows.as_bytes(),
            windows.trim_end().as_bytes(),
            saved.trim_ascii_end(),
            &[&saved[..], b"\n"].concat(),
        ] {
            let (content, metadata) = stream_response(saved).unwrap();
            assert_eq!(content, completion().into());
            assert_eq!(metadata, serde_json::to_vec(&bag).unwrap());
            assert_eq!(stream_content(saved).unwrap(), completion().into());
        }
        // Every read boundary gives the same response and bag.
        let split_wire = wire(&chat_events(&["Hel", "lo there"]), &bag, terminal);
        for split in 0..=split_wire.len() {
            let mut stream = Stream::new(request);
            let mut released = stream.push(&split_wire[..split]).unwrap().concat();
            released.extend(stream.push(&split_wire[split..]).unwrap().concat());
            assert_eq!(released, split_wire[..split_wire.len() - 2]);
            let (metadata, content) = stream.body.finish().unwrap();
            assert_eq!(metadata, serde_json::to_vec(&bag).unwrap());
            assert_eq!(content, completion().into());
        }
        let other = wire(&chat_events(&["Hello their"]), &bag, terminal);
        let mut stream = Stream::new(request);
        stream.push(&other).unwrap();
        assert!(matches!(
            stream.finish(peer.boot()),
            Err(Error::Content(Side::Response))
        ));
    }

    /// One event of a Responses stream, or of a Messages stream.
    fn named_event(value: &Value) -> Vec<u8> {
        format!(
            "event: {}\ndata: {value}\n\n",
            value["type"].as_str().unwrap()
        )
        .into_bytes()
    }

    /// The events of a Responses stream that ends with this status.
    fn responses_events(status: &str) -> [Value; 4] {
        [
            json!({"type": "response.created", "sequence_number": 0}),
            json!({"type": "response.output_text.delta", "sequence_number": 1, "delta": "H"}),
            json!({"type": "response.output_text.delta", "sequence_number": 2, "delta": "i"}),
            json!({"type": format!("response.{status}"), "sequence_number": 3,
                   "response": {"id": "resp_1", "object": "response", "status": status,
                                "output": [{"type": "message", "role": "assistant",
                                            "content": [{"type": "output_text", "text": "Hi"}]}]}}),
        ]
    }

    fn responses_wire(events: &[Value], bag: &Value) -> Vec<u8> {
        let (terminal, before) = events.split_last().unwrap();
        let before: Vec<_> = before.iter().map(named_event).collect();
        wire(&before, bag, &named_event(terminal))
    }

    fn checked_stream(
        peer: &crate::evidence::VerifiedSession,
        sent: &[u8],
    ) -> Result<VerifiedReceipt, Error> {
        let mut stream = Stream::new(request());
        stream.push(sent)?;
        Ok(stream.finish(peer.boot())?.unwrap().receipt)
    }

    #[test]
    fn a_responses_stream_signs_its_response_and_every_event() {
        let peer = peer();
        let request = request();
        for status in ["completed", "incomplete"] {
            let events = responses_events(status);
            let digest = ResponseDigest {
                response: canonical::digest(&events[3]["response"]).unwrap(),
                events: Some(canonical::digest(&json!(events)).unwrap()),
            };
            let bag = signed_bag(peer.boot(), &request, &digest);
            let sent = responses_wire(&events, &bag);
            let receipt = checked_stream(&peer, &sent).unwrap();
            assert!(receipt.response_verified);
            assert_eq!(receipt.events_verified, Some(true));
            let (content, _) = stream_response(&sent).unwrap();
            assert_eq!(content.response, events[3]["response"]);
            assert_eq!(content.digest().unwrap(), digest);
            // Comments, key order and whitespace carry no meaning.
            let reordered = String::from_utf8(sent.clone())
                .unwrap()
                .replace(
                    r#""sequence_number":1,"type":"response.output_text.delta""#,
                    r#""type" : "response.output_text.delta", "sequence_number":1.0"#,
                )
                .replace(": STOGAS PROCESSING\n\n", "");
            assert_ne!(reordered.as_bytes(), sent);
            checked_stream(&peer, reordered.as_bytes()).unwrap();

            // The final response alone still proves itself, and says that its events were not
            // checked.
            let mut buffered = events[3]["response"].clone();
            buffered["stogas"] = bag;
            let receipt = verify_buffered(peer.boot(), &request, buffered.to_string().as_bytes())
                .unwrap()
                .receipt;
            assert!(receipt.response_verified);
            assert_eq!(receipt.events_verified, Some(false));
        }
    }

    /// Nobody can change, drop, add or reorder an event, although the last one repeats the whole
    /// response unchanged.
    #[test]
    fn a_responses_stream_with_other_events_fails() {
        let peer = peer();
        let request = request();
        let events = responses_events("completed");
        let digest = ResponseDigest {
            response: canonical::digest(&events[3]["response"]).unwrap(),
            events: Some(canonical::digest(&json!(events)).unwrap()),
        };
        let bag = signed_bag(peer.boot(), &request, &digest);
        let mut changed = events.clone();
        changed[1]["delta"] = json!("Z");
        let mut renamed = events.clone();
        renamed[2]["type"] = json!("response.refusal.delta");
        let mut renumbered = events.clone();
        renumbered[3]["sequence_number"] = json!(4);
        let mut swapped = events.clone();
        swapped.swap(1, 2);
        let dropped = [&events[..1], &events[2..]].concat();
        let mut added = events.to_vec();
        added.insert(
            1,
            json!({"type": "response.output_text.delta", "delta": "No. "}),
        );
        for altered in [
            &changed[..],
            &renamed,
            &renumbered,
            &swapped,
            &dropped,
            &added,
            &events[3..],
        ] {
            assert!(
                matches!(
                    checked_stream(&peer, &responses_wire(altered, &bag)),
                    Err(Error::Content(Side::Events))
                ),
                "{altered:?}"
            );
        }
        let mut other = events.clone();
        other[3]["response"]["id"] = json!("resp_2");
        assert!(matches!(
            checked_stream(&peer, &responses_wire(&other, &bag)),
            Err(Error::Content(Side::Response))
        ));
        // An event whose name and type differ would show a client what its receipt does not say.
        let misnamed = String::from_utf8(responses_wire(&events, &bag))
            .unwrap()
            .replacen(
                "event: response.output_text.delta",
                "event: response.refusal.delta",
                1,
            );
        assert!(checked_stream(&peer, misnamed.as_bytes()).is_err());
        // The receipt of a buffered response vouches for no events around it.
        let bag = signed_bag(peer.boot(), &request, &digest.response.into());
        assert!(matches!(
            checked_stream(&peer, &responses_wire(&events, &bag)),
            Err(Error::Content(Side::Events))
        ));
    }

    #[test]
    fn a_messages_stream_signs_its_assembled_message_however_it_was_cut() {
        let peer = peer();
        let request = request();
        let event = |value: Value| named_event(&value);
        let events = |pieces: &[&str]| {
            let mut events = vec![
                event(
                    json!({"type": "message_start", "message": {"id": "msg_1", "type": "message",
                             "role": "assistant", "model": "m", "content": [], "stop_reason": null,
                             "usage": {"input_tokens": 3, "output_tokens": 1}}}),
                ),
                event(json!({"type": "content_block_start", "index": 0,
                             "content_block": {"type": "text", "text": ""}})),
            ];
            for piece in pieces {
                events.push(event(json!({"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": piece}})));
            }
            events.push(event(json!({"type": "content_block_stop", "index": 0})));
            events.push(event(
                json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                     "usage": {"output_tokens": 4}}),
            ));
            events
        };
        let message = json!({"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                             "content": [{"type": "text", "text": "Hello there"}],
                             "stop_reason": "end_turn",
                             "usage": {"input_tokens": 3, "output_tokens": 4}});
        let bag = bag(peer.boot(), &request, &message);
        let terminal = b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        for pieces in [vec!["Hello there"], vec!["Hel", "lo", " there"]] {
            let sent = wire(&events(&pieces), &bag, terminal);
            let mut stream = Stream::new(request);
            let released = stream.push(&sent).unwrap().concat();
            assert_eq!(released, sent[..sent.len() - 2]);
            assert!(
                stream
                    .finish(peer.boot())
                    .unwrap()
                    .unwrap()
                    .receipt
                    .response_verified
            );
            assert_eq!(stream_response(&sent).unwrap().0, message.clone().into());
        }
        let other = wire(&events(&["Hello their"]), &bag, terminal);
        let mut stream = Stream::new(request);
        stream.push(&other).unwrap();
        assert!(matches!(
            stream.finish(peer.boot()),
            Err(Error::Content(Side::Response))
        ));
        // A stream that ends without its receipt is refused, and so is a second bag.
        let unsigned = [events(&["Hello there"]).concat(), terminal.to_vec()].concat();
        assert!(Stream::new(request).push(&unsigned).is_err());
        let twice = format!(
            "event: message_stop\ndata: {{\"type\":\"message_stop\",\"stogas\":{bag},\"stogas\":{bag}}}\n\n"
        );
        let repeated = [events(&["Hello there"]).concat(), twice.into_bytes()].concat();
        assert!(Stream::new(request).push(&repeated).is_err());
    }

    /// The gateway ends a stream whose request failed with an error event, which the client has to
    /// get whole, and signs nothing.
    #[test]
    fn a_stream_that_ended_with_an_error_has_no_receipt() {
        let peer = peer();
        let error = json!({"type": "error", "error": {"message": "overloaded"}});
        let chat = [
            chat_events(&["Hel", "lo"]).concat(),
            b"data: {\"error\":{\"message\":\"overloaded\"}}\n\n".to_vec(),
        ]
        .concat();
        let responses = [
            named_event(&responses_events("completed")[0]),
            named_event(&error),
            named_event(&json!({"type": "response.failed", "response": {"status": "failed"}})),
        ]
        .concat();
        let messages = [
            named_event(&json!({"type": "message_start", "message": {"content": []}})),
            named_event(&error),
        ]
        .concat();
        for sent in [chat, responses, messages] {
            let mut stream = Stream::new(request());
            assert_eq!(stream.push(&sent).unwrap().concat(), sent);
            assert!(stream.finish(peer.boot()).unwrap().is_none());
            assert!(matches!(stream_response(&sent), Err(Error::Failed)));
            assert!(matches!(stream_content(&sent), Err(Error::Failed)));
            // Without the error, the stream ended early.
            let cut = sent.windows(2).position(|pair| pair == b"\n\n").unwrap() + 2;
            let mut stream = Stream::new(request());
            stream.push(&sent[..cut]).unwrap();
            assert!(matches!(stream.finish(peer.boot()), Err(Error::Invalid)));
        }
        let buffered = br#"{"error":{"message":"overloaded"}}"#;
        assert!(matches!(
            verify_buffered(peer.boot(), &request(), buffered),
            Err(Error::Failed)
        ));
        // OpenAI's successful responses have an error that is null.
        assert!(matches!(
            verify_buffered(peer.boot(), &request(), br#"{"error":null}"#),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn a_stream_rejects_injected_misplaced_and_truncated_events() {
        let peer = peer();
        let request = request();
        let bag = bag(peer.boot(), &request, &completion());
        let events = chat_events(&["Hello there"]);
        let terminal = b"data: [DONE]\n\n".as_slice();
        let comment = receipt_chunk(&bag);
        let sent = wire(&events, &bag, terminal);
        for injected in [
            b": STOGAS PROCESSING\ndata: injected\n\n".as_slice(),
            b": unrelated\ndata: injected\n\n",
            b"id: 1\ndata: {}\n\n",
            b"event: response.created\ndata: {}\n\n",
        ] {
            let mut stream = Stream::new(request);
            let pushed = stream.push(&[injected, &events.concat(), &comment, terminal].concat());
            assert!(pushed.is_err() || stream.finish(peer.boot()).is_err());
        }
        for length in 0..sent.len() {
            let mut stream = Stream::new(request);
            if stream.push(&sent[..length]).is_ok() {
                assert!(stream.finish(peer.boot()).is_err());
            }
        }
        for bad in [
            [&sent[..], b"trailing"].concat(),
            [&sent[..], PADDING].concat(),
            [&events.concat()[..], &comment, &comment, terminal].concat(),
            [&events.concat()[..], &comment, &events[0], terminal].concat(),
            [&events.concat()[..], terminal].concat(),
            // The chunk that carries the bag carries nothing else.
            [
                &events.concat()[..],
                &String::from_utf8(comment.clone())
                    .unwrap()
                    .replace(
                        r#""choices":[]"#,
                        r#""choices":[{"index":0,"delta":{"content":"!"}}]"#,
                    )
                    .into_bytes(),
                terminal,
            ]
            .concat(),
            [
                &events.concat()[..],
                &String::from_utf8(comment.clone())
                    .unwrap()
                    .replace(
                        r#""choices":[]"#,
                        r#""choices":[],"usage":{"total_tokens":1}"#,
                    )
                    .into_bytes(),
                terminal,
            ]
            .concat(),
        ] {
            let mut stream = Stream::new(request);
            assert!(stream.push(&bad).is_err());
            assert!(stream.push(terminal).is_err());
            assert!(stream.finish(peer.boot()).is_err());
        }
    }
}

#[test]
fn a_proof_key_gives_each_request_and_side_its_own_salt() {
    let text = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let key = canonical::ProofKey::parse(text).unwrap();
    assert_eq!(*key.encode(), text);
    assert_eq!(format!("{key:?}"), "ProofKey(..)");
    let id = "01a2624f-4401-720f-ad6e-f2c93855ba3f";
    // RFC 5869 HKDF-SHA512, computed independently with Python's hmac and hashlib.
    let [request, response] = key.salts(id).unwrap();
    assert_eq!(
        hex::encode(request),
        "5139b7c4f84ae0f837ce94690130838c2eabed453ddad0bdc8f922c5036378d6"
    );
    assert_eq!(
        hex::encode(response),
        "ddb30e44d3a10425d2db4a019441271da92198944d6668890a7dab641f4771f0"
    );
    let next = key.salts("01a2624f-4401-720f-ad6e-f2c93855ba40").unwrap();
    assert!(next != [request, response] && next[0] != next[1]);
    // Another form of the same ID would give other salts, so only the gateway's form gives any.
    for other in [
        "01A2624F-4401-720F-AD6E-F2C93855BA3F",
        "01a2624f4401720fad6ef2c93855ba3f",
        "01a2624f-4401-720f-ad6e-f2c93855ba3",
        "",
    ] {
        assert_eq!(key.salts(other), None);
    }
}

#[test]
fn a_proof_key_is_32_bytes_in_unpadded_base64url() {
    for text in [
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8A",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+",
        " AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "",
    ] {
        assert!(canonical::ProofKey::parse(text).is_none(), "{text}");
    }
    let generated = canonical::ProofKey::generate().unwrap();
    let again = canonical::ProofKey::parse(&generated.encode()).unwrap();
    assert_eq!(again.encode(), generated.encode());
    assert_ne!(
        canonical::ProofKey::generate().unwrap().encode(),
        generated.encode()
    );
}
