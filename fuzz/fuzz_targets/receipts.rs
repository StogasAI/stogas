#![no_main]

#[path = "../../tests/support/hardware.rs"]
mod hardware;

use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use stogas_core::{
    evidence::VerifiedSession,
    receipt::{
        ContentDigest, Receipt, ResponseDigest, Signed, Stream, StreamCompletion, StreamContent,
        canonical, request_digest, response_digest, stream_response,
    },
};

/// The recorded gateway, and the request whose receipts of it the seeds carry.
static SAMPLE: LazyLock<(VerifiedSession, ContentDigest)> = LazyLock::new(|| {
    let mut gateway = hardware::load();
    let snapshot = gateway.snapshot();
    let receipts: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/content-receipt-v1.json")).unwrap();
    let request = receipts["request"].as_str().unwrap();
    (
        gateway.session(&snapshot).unwrap(),
        request_digest(request.as_bytes()).unwrap(),
    )
});

/// The bytes that a response stream released, and whether its last blank line still waits for its
/// reader's result, or `None` when it refused the stream. A refused stream may have released a
/// different prefix, which callers discard.
type Outcome = Option<(Vec<u8>, bool)>;

fn receipt_stream(wire: &[u8], piece: usize) -> Outcome {
    let (gateway, request) = &*SAMPLE;
    let mut stream = Stream::new(*request);
    let mut released = Vec::new();
    for bytes in wire.chunks(piece) {
        released.extend(stream.push(bytes).ok()?.concat());
    }
    let verified = stream.finish(gateway.boot()).ok()?;
    Some((released, verified.is_some()))
}

fn transport_stream(wire: &[u8], piece: usize) -> Outcome {
    let mut stream = StreamCompletion::default();
    let mut released = Vec::new();
    for bytes in wire.chunks(piece) {
        released.extend(stream.push(bytes).ok()?.concat());
    }
    let ended = stream.finish().ok()?;
    Some((released, ended))
}

/// The digest that a verifier reads from a saved stream, one event at a time.
fn event_digest(wire: &[u8]) -> Option<ResponseDigest> {
    let mut content = StreamContent::default();
    let mut rest = wire;
    while !rest.is_empty() {
        let end = rest
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .map_or(rest.len(), |at| at + 2);
        content.push(&rest[..end]).ok()?;
        rest = &rest[end..];
    }
    content.digest().ok()
}

fuzz_target!(|data: &[u8]| {
    let _ = Receipt::parse(data);
    let _ = Signed::buffered(Some([7; 64]), data).map(|signed| signed.boot_sha512().map(str::len));
    for events in [None, Some([8; 64])] {
        let response = ResponseDigest {
            response: [9; 64],
            events,
        };
        let _ = Signed::detached(Some([7; 64]), data, Some(response))
            .map(|signed| signed.boot_sha512().is_some());
    }
    let _ = (request_digest(data), response_digest(data));

    // A shared proof writes content back out as JSON, which must keep its digest.
    if let Ok(value) = canonical::parse_object(data)
        && let Ok(digest) = canonical::digest(&value)
    {
        let written = serde_json::to_vec_pretty(&value).unwrap();
        let reread = canonical::parse_object(&written)
            .ok()
            .and_then(|value| canonical::digest(&value).ok());
        assert_eq!(
            reread,
            Some(digest),
            "writing content out changed its digest"
        );
    }

    // The network splits a response anywhere, so a stream must accept the same bytes, and
    // release the same bytes, whether they arrive at once or in pieces of any size.
    let Some((&piece, wire)) = data.split_first() else {
        return;
    };
    let piece = usize::from(piece.max(1));
    for read in [receipt_stream, transport_stream] {
        let outcome = read(wire, wire.len().max(1));
        assert_eq!(
            read(wire, piece),
            outcome,
            "reading {piece} bytes at a time changed the outcome"
        );
        // The client of an accepted stream reads all of it, an error event included.
        if let Some((mut released, waits)) = outcome {
            if waits {
                released.extend_from_slice(b"\n\n");
            }
            assert_eq!(released, wire, "the client read another stream");
        }
    }
    // A verifier that reads a saved stream event by event finds what the client read.
    if let Ok((content, _)) = stream_response(wire) {
        assert_eq!(
            event_digest(wire),
            content.digest().ok(),
            "reading events one at a time found another response or other events"
        );
    }
});
