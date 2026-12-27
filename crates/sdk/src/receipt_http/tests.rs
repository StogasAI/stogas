use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::stream;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha512};
use std::{sync::LazyLock, time::Duration};
use stogas_core::receipt::{
    ContentDigest,
    canonical::{self, Side},
};
use stogas_core::signing::{SECRET_BYTES, SigningKey};
use stogas_core::{authority::Environment, evidence};

fn peer() -> Arc<VerifiedSession> {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap();
    let mut verifier = evidence::Verifier::new(
        Environment::Staging,
        serde_json::from_value(fixture["root"].clone()).unwrap(),
    )
    .unwrap();
    let now = fixture["verified_at_ms"].as_i64().unwrap();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&fixture["evidence"]).unwrap(), now)
        .unwrap();
    Arc::new(
        snapshot
            .verify_native_certificate(
                &URL_SAFE_NO_PAD
                    .decode(fixture["certificate"].as_str().unwrap())
                    .unwrap(),
                hex::decode(fixture["challenge"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                now,
            )
            .unwrap(),
    )
}
const SALTS: [canonical::Salt; 2] = [[0x11; 32], [0x22; 32]];

/// The bag that the hardware sample's boot key signs for this content, with no other metadata.
fn metadata(peer: &VerifiedSession, request: &ContentDigest, response: &ContentDigest) -> Vec<u8> {
    static KEY: LazyLock<SigningKey> =
        LazyLock::new(|| SigningKey::from_secrets(&[42; SECRET_BYTES]).unwrap());
    let commitments = [
        canonical::commitment(Side::Request, &SALTS[0], request),
        canonical::commitment(Side::Response, &SALTS[1], response),
    ];
    let digest: [u8; 64] = Sha512::digest(b"{}").into();
    let message = [
        receipt::SCHEMA.as_bytes(),
        b"\0",
        &commitments[0],
        &commitments[1],
        &digest,
    ]
    .concat();
    serde_json::to_vec(&json!({
        "receipt": {
            "schema": receipt::SCHEMA,
            "boot_sha512": hex::encode(peer.boot().document_sha512()),
            "request_commitment": hex::encode(commitments[0]),
            "response_commitment": hex::encode(commitments[1]),
            "signature": KEY.sign_lasting(&message).unwrap(),
        },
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
    let receipt = metadata(&peer, &request, &receipt::response_digest(content).unwrap());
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
    let receipt = metadata(&peer, &request, &canonical::digest(&completion).unwrap());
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
