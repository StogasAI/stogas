use super::*;
use futures_util::stream;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha512};
use std::{sync::LazyLock, time::Duration};
use stogas_core::receipt::{
    ContentDigest, ResponseDigest,
    canonical::{self, Commitments},
};
use stogas_core::signing::{SECRET_BYTES, SigningKey};

fn peer() -> Arc<VerifiedSession> {
    let mut hardware = crate::evidence_client::tests::hardware::load();
    let snapshot = hardware.snapshot();
    Arc::new(hardware.session(&snapshot).unwrap())
}
const SALTS: [canonical::Salt; 2] = [[0x11; 32], [0x22; 32]];

/// The bag that the hardware sample's boot key signs for this content, with no other metadata.
fn metadata(peer: &VerifiedSession, request: &ContentDigest, response: &ResponseDigest) -> Vec<u8> {
    static KEY: LazyLock<SigningKey> =
        LazyLock::new(|| SigningKey::from_secrets(&[42; SECRET_BYTES]).unwrap());
    let commitments = Commitments::new(&SALTS, request, response);
    let events = commitments.events.as_ref();
    let digest: [u8; 64] = Sha512::digest(b"{}").into();
    let message = [
        receipt::SCHEMA.as_bytes(),
        b"\0",
        &commitments.request,
        &commitments.response,
        events.map_or(&[], |events| &events[..]),
        &digest,
    ]
    .concat();
    let mut receipt = json!({
        "schema": receipt::SCHEMA,
        "boot_sha512": hex::encode(peer.boot().document_sha512()),
        "request_commitment": hex::encode(commitments.request),
        "response_commitment": hex::encode(commitments.response),
        "signature": KEY.sign(&message).unwrap(),
    });
    if let Some(events) = events {
        receipt["events_commitment"] = hex::encode(events).into();
    }
    serde_json::to_vec(&json!({
        "receipt": receipt,
        "salts": {"request": hex::encode(SALTS[0]), "response": hex::encode(SALTS[1])},
    }))
    .unwrap()
}
fn request() -> ContentDigest {
    receipt::request_digest(br#"{"model":"openai/gpt-5.5"}"#).unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn buffered_receipts_use_original_hardware_identity_before_returning_success() {
    let peer = peer();
    let request = request();
    let content = br#"{"choices":[]}"#;
    let digest = receipt::response_digest(content).unwrap();
    let receipt = metadata(&peer, &request, &digest.into());
    let wire = [
        &content[..content.len() - 1],
        b",\"stogas\":",
        &receipt,
        b"}",
    ]
    .concat();
    let verified = verify(
        Response::new(Body::from(wire.clone())),
        Arc::clone(&peer),
        request,
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(
        to_bytes(verified.into_body(), usize::MAX).await.unwrap(),
        wire
    );
    assert!(matches!(
        verify(
            Response::new(Body::from(wire)),
            Arc::clone(&peer),
            [0; 64],
            deadline()
        )
        .await,
        Err(Error::Receipt(_))
    ));
    let failed = Response::builder()
        .status(429)
        .body(Body::from("limited"))
        .unwrap();
    assert_eq!(
        to_bytes(
            verify(failed, peer, request, deadline())
                .await
                .unwrap()
                .into_body(),
            usize::MAX
        )
        .await
        .unwrap(),
        "limited"
    );
}

#[tokio::test]
async fn terminal_delimiter_requires_eof_and_valid_receipt_without_repeating_the_request() {
    let peer = peer();
    let request = request();
    let completion = json!({"object": "chat.completion", "choices": []});
    let digest = canonical::digest(&completion).unwrap();
    let receipt = metadata(&peer, &request, &digest.into());
    // Comments of spaces pad each event, and nothing follows the last one.
    let padding = b":  \n: \n\n".as_slice();
    let wire = [
        padding,
        br#"data: {"object":"chat.completion.chunk","choices":[]}"#,
        b"\n\n",
        padding,
        b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"stogas\":",
        receipt.as_slice(),
        b"}\n\n",
        padding,
        b"data: [DONE]\n\n",
    ]
    .concat();
    for (body, digest, valid) in [
        (wire.clone(), request, true),
        (wire.clone(), [0; 64], false),
        (wire[..wire.len() - 1].to_vec(), request, false),
        ([wire.as_slice(), b"injected"].concat(), request, false),
        ([wire.as_slice(), padding].concat(), request, false),
    ] {
        let source = stream::iter(
            body.into_iter()
                .map(|byte| Ok::<_, std::io::Error>(Bytes::from(vec![byte]))),
        );
        let response = Response::builder()
            .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
            .body(Body::from_stream(source))
            .unwrap();
        let result = verify(response, Arc::clone(&peer), digest, deadline())
            .await
            .unwrap();
        let collected = to_bytes(result.into_body(), usize::MAX).await;
        if valid {
            assert_eq!(collected.unwrap(), wire);
        } else {
            assert!(collected.is_err());
        }
    }
}

/// A request can fail after its stream began. Its client gets the error and the stream's end, and no
/// failure of a receipt that the gateway never sent.
#[tokio::test]
async fn a_stream_that_ended_with_an_error_reaches_its_client_whole() {
    let chunk = "data: {\"object\":\"chat.completion.chunk\",\"choices\":[]}\n\n";
    let error = "data: {\"error\":{\"message\":\"overloaded\"}}\n\n";
    for (wire, whole) in [
        (format!("{chunk}{error}"), true),
        (
            format!(
                "event: response.created\ndata: {{\"type\":\"response.created\"}}\n\nevent: error\n{error}event: response.failed\ndata: {{}}\n\n"
            ),
            true,
        ),
        (
            format!(
                "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"content\":[]}}}}\n\nevent: error\n{error}"
            ),
            true,
        ),
        (chunk.into(), false),
        (format!("{chunk}{}", error.trim_end()), false),
    ] {
        let response = Response::builder()
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from(wire.clone()))
            .unwrap();
        let verified = verify(response, peer(), request(), deadline())
            .await
            .unwrap();
        let read = to_bytes(verified.into_body(), usize::MAX).await;
        match read {
            Ok(read) => assert!(whole && read == wire, "{wire}"),
            Err(error) => assert!(!whole, "{error}: {wire}"),
        }
    }
}

/// The last event of a Responses stream repeats the whole response, so a delta that the network
/// changed shows only in the receipt's commitment to the events. The client then gets no end of its
/// stream.
#[tokio::test]
async fn a_changed_event_of_a_responses_stream_withholds_its_end() {
    let peer = peer();
    let request = request();
    let event = |value: &Value| {
        format!(
            "event: {}\ndata: {value}\n\n",
            value["type"].as_str().unwrap()
        )
    };
    let sent = [
        json!({"type": "response.created", "sequence_number": 0, "response": {"id": "resp_1"}}),
        json!({"type": "response.output_text.delta", "sequence_number": 1, "delta": "Hello"}),
    ]
    .map(|value| event(&value))
    .concat();
    let mut completed = json!({
        "type": "response.completed",
        "sequence_number": 2,
        "response": {"id": "resp_1", "output": [{"text": "Hello"}]},
    });
    let digest = receipt::stream_content(format!("{sent}{}", event(&completed)).as_bytes())
        .unwrap()
        .digest()
        .unwrap();
    completed["stogas"] = serde_json::from_slice(&metadata(&peer, &request, &digest)).unwrap();
    let last = event(&completed);
    for (before, valid) in [
        (sent.clone(), true),
        (sent.replace("Hello", "Howdy"), false),
    ] {
        let wire = format!("{before}{last}");
        let response = Response::builder()
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from(wire.clone()))
            .unwrap();
        let verified = verify(response, Arc::clone(&peer), request, deadline())
            .await
            .unwrap();
        let read = to_bytes(verified.into_body(), usize::MAX).await;
        if valid {
            assert_eq!(read.unwrap(), wire);
        } else {
            read.unwrap_err();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_body_deadline_and_cancellation_release_retained_attestation() {
    for cancel in [false, true] {
        let peer = peer();
        let baseline = Arc::strong_count(&peer);
        let source = stream::pending::<Result<Bytes, std::io::Error>>();
        let response = Response::builder()
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(source))
            .unwrap();
        let mut response = verify(response, Arc::clone(&peer), [0; 64], deadline())
            .await
            .unwrap();
        assert_eq!(Arc::strong_count(&peer), baseline + 1);
        if !cancel {
            assert!(response.body_mut().frame().await.unwrap().is_err());
            assert_eq!(Arc::strong_count(&peer), baseline);
        }
        drop(response);
        assert_eq!(Arc::strong_count(&peer), baseline);
    }
}
