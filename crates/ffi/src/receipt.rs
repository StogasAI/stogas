//! The content digests that a receipt commits to, for the gateway that signs them and the
//! clients that check them. Status: 0 success, 1 not one JSON object or event that a receipt
//! can commit to, 3 an integer that a double cannot hold exactly, 255 panic (discard the owner).

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    slice,
};
use stogas_core::receipt::{
    self, CanonicalError, Commitments, ContentDigest, ResponseDigest, Salt, StreamContent,
    canonical::{COMMITMENT_BYTES, DIGEST_BYTES, ProofKey},
};

/// The largest request body that the gateway admits.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

/// A stream's events, read into the response that its receipt signs.
pub struct StogasStreamContent(Option<StreamContent>);

/// The length of a proof key's text: 32 bytes in unpadded base64.
const PROOF_KEY_TEXT_BYTES: usize = 43;

fn status(operation: impl FnOnce() -> Result<(), u32>) -> u32 {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
        Err(_) => 255,
    }
}

const fn code(error: &receipt::Error) -> u32 {
    match error {
        receipt::Error::Canonical(CanonicalError::Integer) => 3,
        _ => 1,
    }
}

/// # Safety
/// Non-null pointers address `len` readable bytes for the call.
const unsafe fn input<'a>(data: *const u8, len: usize, maximum: usize) -> Result<&'a [u8], u32> {
    if len > maximum || (data.is_null() && len > 0) {
        return Err(1);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: the caller supplies a readable allocation of this length.
    Ok(unsafe { slice::from_raw_parts(data, len) })
}

/// # Safety
/// The output is null or addresses 64 writable bytes.
unsafe fn write(output: *mut u8, digest: &ContentDigest) -> Result<(), u32> {
    // SAFETY: the caller supplies 64 writable bytes.
    let output = unsafe { output.cast::<[u8; DIGEST_BYTES]>().as_mut() }.ok_or(1_u32)?;
    *output = *digest;
    Ok(())
}

/// Write the 64-byte digest of a request body as its receipt commits it: the RFC 8785 form of
/// the body without its top-level `encryption_keys`.
///
/// # Safety
/// The body addresses its readable length; the digest addresses 64 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_receipt_request_digest(
    body: *const u8,
    body_len: usize,
    digest: *mut u8,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies a readable body and a writable digest.
        unsafe {
            let body = input(body, body_len, MAX_REQUEST_BYTES)?;
            let value = receipt::request_digest(body)
                .map_err(|error| code(&receipt::Error::Canonical(error)))?;
            write(digest, &value)
        }
    })
}

/// Write the 64-byte digest of a buffered response body as its receipt commits it: the RFC 8785
/// form of the body without its top-level `stogas` bag.
///
/// # Safety
/// The body addresses its readable length; the digest addresses 64 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_receipt_response_digest(
    body: *const u8,
    body_len: usize,
    digest: *mut u8,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies a readable body and a writable digest.
        unsafe {
            let body = input(body, body_len, receipt::MAX_BUFFERED_BYTES)?;
            let value = receipt::response_digest(body)
                .map_err(|error| code(&receipt::Error::Canonical(error)))?;
            write(digest, &value)
        }
    })
}

/// Write the two 32-byte salts, request first, that a proof key gives a request.
///
/// The key is its text, 32 bytes as unpadded base64url, as `Stogas-Proof-Key` sends it. The
/// request ID has the form that the gateway writes, 36 lowercase characters. Returns 1 for any
/// other key and 2 for any other request ID.
///
/// # Safety
/// The key and the request ID address their readable lengths; the salts address 64 writable
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_receipt_proof_salts(
    key: *const u8,
    key_len: usize,
    request_id: *const u8,
    request_id_len: usize,
    salts: *mut u8,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies a readable key and ID and writable salts.
        unsafe {
            let key = std::str::from_utf8(input(key, key_len, PROOF_KEY_TEXT_BYTES)?)
                .ok()
                .and_then(ProofKey::parse)
                .ok_or(1_u32)?;
            let request_id = input(request_id, request_id_len, 36).map_err(|_| 2_u32)?;
            let derived = std::str::from_utf8(request_id)
                .ok()
                .and_then(|request_id| key.salts(request_id))
                .ok_or(2_u32)?;
            let output = salts.cast::<[Salt; 2]>().as_mut().ok_or(1_u32)?;
            *output = derived;
            Ok(())
        }
    })
}

/// Write the commitments of content digests under their salts, as a receipt signs them and a
/// request record holds them.
///
/// Each has 64 bytes: the request's, the response's and, when the response digest has 128 bytes, that
/// of its stream's events.
///
/// # Safety
/// The salts and the request digest address 64 readable bytes; the response digest addresses its
/// readable length; the commitments address 64 writable bytes more than that length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_receipt_commitments(
    salts: *const u8,
    request_digest: *const u8,
    response_digest: *const u8,
    response_digest_len: usize,
    commitments: *mut u8,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies readable salts and digests and writable commitments.
        unsafe {
            let salts = salts.cast::<[Salt; 2]>().as_ref().ok_or(1_u32)?;
            let request = request_digest
                .cast::<ContentDigest>()
                .as_ref()
                .ok_or(1_u32)?;
            let response = input(response_digest, response_digest_len, 2 * DIGEST_BYTES)?;
            let response = ResponseDigest::from_bytes(response).ok_or(1_u32)?;
            let signed = Commitments::new(salts, request, &response);
            if commitments.is_null() {
                return Err(1);
            }
            let written = [Some(signed.request), Some(signed.response), signed.events];
            for (index, commitment) in written.into_iter().flatten().enumerate() {
                commitments
                    .add(index * COMMITMENT_BYTES)
                    .copy_from_nonoverlapping(commitment.as_ptr(), COMMITMENT_BYTES);
            }
            Ok(())
        }
    })
}

/// Start reading a stream's events. Free the reader with `stogas_stream_content_free`.
#[unsafe(no_mangle)]
pub extern "C" fn stogas_stream_content_new() -> *mut StogasStreamContent {
    Box::into_raw(Box::new(StogasStreamContent(
        Some(StreamContent::default()),
    )))
}

/// Read one complete event as it was sent, with or without its closing blank line.
///
/// A block of comments, such as a keepalive, changes nothing, and neither does the `stogas`
/// object of the stream's last events. After a failure the reader rejects every later call.
///
/// # Safety
/// The reader is live and used by one thread at a time; the event addresses its readable
/// length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_stream_content_push(
    content: *mut StogasStreamContent,
    event: *const u8,
    event_len: usize,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies a live reader and a readable event.
        let (content, event) = unsafe {
            (
                content.as_mut().ok_or(1_u32)?,
                input(event, event_len, receipt::MAX_BUFFERED_BYTES)?,
            )
        };
        let reader = content.0.as_mut().ok_or(1_u32)?;
        reader.push(event).map_err(|error| {
            content.0 = None;
            code(&error)
        })
    })
}

/// Write the digest of the response that the complete stream carries, and its length.
///
/// It has 64 bytes, or 128 for a Responses stream, whose events have a digest of their own after the
/// response's. The reader then rejects every later call.
///
/// # Safety
/// The reader is live and used by one thread at a time; the digest addresses 128 writable bytes and
/// the length is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_stream_content_digest(
    content: *mut StogasStreamContent,
    digest: *mut u8,
    digest_len: *mut usize,
) -> u32 {
    status(|| {
        // SAFETY: the caller supplies a live reader.
        let content = unsafe { content.as_mut() }.ok_or(1_u32)?;
        let value = content
            .0
            .take()
            .ok_or(1_u32)?
            .digest()
            .map_err(|error| code(&error))?
            .to_bytes();
        if digest.is_null() || digest_len.is_null() {
            return Err(1);
        }
        // SAFETY: the caller supplies 128 writable bytes, which hold both digests, and a writable
        // length.
        unsafe {
            digest.copy_from_nonoverlapping(value.as_ptr(), value.len());
            digest_len.write(value.len());
        }
        Ok(())
    })
}

/// # Safety
/// The reader is null or live, and is released exactly once after its last use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stogas_stream_content_free(content: *mut StogasStreamContent) {
    if !content.is_null() {
        // SAFETY: the pointer came from `stogas_stream_content_new` and is released once.
        drop(unsafe { Box::from_raw(content) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    fn request(body: &[u8]) -> (u32, [u8; DIGEST_BYTES]) {
        let mut digest = [0; DIGEST_BYTES];
        // SAFETY: both buffers are live for the call.
        let status = unsafe {
            stogas_receipt_request_digest(body.as_ptr(), body.len(), digest.as_mut_ptr())
        };
        (status, digest)
    }

    #[test]
    fn digests_report_why_content_cannot_be_committed() {
        let (status, digest) = request(br#"{"b":1,"encryption_keys":{"k":"v"},"a":"x"}"#);
        assert_eq!(status, 0);
        assert_eq!(
            digest,
            receipt::request_digest(br#"{"a":"x","b":1}"#).unwrap()
        );
        assert_eq!(request(br#"{"seed":9007199254740993}"#).0, 3);
        assert_eq!(request(b"[]").0, 1);
        assert_eq!(request(br#"{"a":1,"a":2}"#).0, 1);
        // SAFETY: a null body with a length and a null output are rejected before any access.
        unsafe {
            assert_eq!(
                stogas_receipt_request_digest(ptr::null(), 1, [0; 64].as_mut_ptr()),
                1
            );
            assert_eq!(
                stogas_receipt_request_digest(b"{}".as_ptr(), 2, ptr::null_mut()),
                1
            );
        }
        let mut digest = [0; DIGEST_BYTES];
        let body = br#"{"id":"r","stogas":{"receipt":{}}}"#;
        // SAFETY: both buffers are live for the call.
        let status = unsafe {
            stogas_receipt_response_digest(body.as_ptr(), body.len(), digest.as_mut_ptr())
        };
        assert_eq!(status, 0);
        assert_eq!(digest, receipt::response_digest(br#"{"id":"r"}"#).unwrap());
    }

    #[test]
    fn a_proof_key_derives_salts_that_commit_both_sides() {
        let key = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let id = b"01a2624f-4401-720f-ad6e-f2c93855ba3f";
        let mut salts = [[0; 32]; 2];
        let (request, response) = ([7; 64], [8; 128]);
        let commit = |response_len| {
            let mut commitments = [[0; 64]; 3];
            // SAFETY: every buffer is live and as long as the call reads or writes.
            let status = unsafe {
                stogas_receipt_commitments(
                    [[1; 32], [2; 32]].as_flattened().as_ptr(),
                    request.as_ptr(),
                    response.as_ptr(),
                    response_len,
                    commitments.as_flattened_mut().as_mut_ptr(),
                )
            };
            (status, commitments)
        };
        // SAFETY: every buffer is live for its call and as long as the call reads or writes.
        unsafe {
            let derive = |key: &[u8], id: &[u8], salts: *mut u8| {
                stogas_receipt_proof_salts(key.as_ptr(), key.len(), id.as_ptr(), id.len(), salts)
            };
            assert_eq!(derive(key, id, salts.as_flattened_mut().as_mut_ptr()), 0);
            let parsed = ProofKey::parse(std::str::from_utf8(key).unwrap()).unwrap();
            assert_eq!(
                salts,
                parsed
                    .salts("01a2624f-4401-720f-ad6e-f2c93855ba3f")
                    .unwrap()
            );
            // A key that the client sent wrong and an ID that the gateway formed wrong differ.
            for other in [
                &key[..42],
                b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                b"",
            ] {
                assert_eq!(derive(other, id, [0; 64].as_mut_ptr()), 1);
            }
            assert_eq!(
                derive(key, &id.to_ascii_uppercase(), [0; 64].as_mut_ptr()),
                2
            );
            assert_eq!(derive(key, &[b'0'; 37], [0; 64].as_mut_ptr()), 2);
            assert_eq!(derive(key, id, ptr::null_mut()), 1);
            assert_eq!(
                stogas_receipt_proof_salts(
                    ptr::null(),
                    43,
                    id.as_ptr(),
                    id.len(),
                    [0; 64].as_mut_ptr()
                ),
                1
            );
        }
        let expected = Commitments::new(
            &[[1; 32], [2; 32]],
            &request,
            &ResponseDigest::from_bytes(&response).unwrap(),
        );
        let signed = [
            expected.request,
            expected.response,
            expected.events.unwrap(),
        ];
        assert_eq!(commit(128), (0, signed));
        // A response without events of its own has two commitments, and the third stays unwritten.
        assert_eq!(commit(64), (0, [signed[0], signed[1], [0; 64]]));
        for length in [0, 63, 127, 129] {
            assert_eq!(commit(length), (1, [[0; 64]; 3]), "{length}");
        }
    }

    #[test]
    fn a_stream_reader_digests_its_response_once_and_stops_at_its_first_error() {
        let events: [&[u8]; 2] = [
            b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[]}\n\n",
            b"data: [DONE]\n\n",
        ];
        let expected = receipt::canonical::digest(
            &serde_json::json!({"object": "chat.completion", "choices": []}),
        )
        .unwrap();
        let content = stogas_stream_content_new();
        let mut digest = [0; 2 * DIGEST_BYTES];
        let mut length = 0;
        // SAFETY: the reader is live until it is freed, and each buffer for its call.
        unsafe {
            for event in events {
                assert_eq!(
                    stogas_stream_content_push(content, event.as_ptr(), event.len()),
                    0
                );
            }
            assert_eq!(
                stogas_stream_content_digest(content, digest.as_mut_ptr(), &raw mut length),
                0
            );
            assert_eq!(digest[..length], expected);
            assert_eq!(
                stogas_stream_content_digest(content, digest.as_mut_ptr(), &raw mut length),
                1
            );
            assert_eq!(
                stogas_stream_content_push(content, events[1].as_ptr(), events[1].len()),
                1
            );
            stogas_stream_content_free(content);
        }
        let content = stogas_stream_content_new();
        let integer =
            b"data: {\"object\":\"chat.completion.chunk\",\"created\":9007199254740993}\n\n";
        // SAFETY: the reader is live until it is freed, and each buffer for its call.
        unsafe {
            assert_eq!(
                stogas_stream_content_push(content, integer.as_ptr(), integer.len()),
                3
            );
            assert_eq!(
                stogas_stream_content_push(content, events[0].as_ptr(), events[0].len()),
                1
            );
            assert_eq!(
                stogas_stream_content_digest(content, digest.as_mut_ptr(), &raw mut length),
                1
            );
            stogas_stream_content_free(content);
            stogas_stream_content_free(ptr::null_mut());
        }
    }

    #[test]
    fn a_responses_streams_digest_holds_its_events_after_its_response() {
        let event = br#"event: response.completed
data: {"type":"response.completed","response":{"id":"resp_1"}}

"#;
        let content = stogas_stream_content_new();
        let mut digest = [0; 2 * DIGEST_BYTES];
        let mut length = 0;
        // SAFETY: the reader is live until it is freed, and each buffer for its call.
        unsafe {
            assert_eq!(
                stogas_stream_content_push(content, event.as_ptr(), event.len()),
                0
            );
            assert_eq!(
                stogas_stream_content_digest(content, digest.as_mut_ptr(), &raw mut length),
                0
            );
            stogas_stream_content_free(content);
        }
        assert_eq!(length, digest.len());
        let of = |value| receipt::canonical::digest(&value).unwrap();
        let response = serde_json::json!({"id": "resp_1"});
        assert_eq!(digest[..DIGEST_BYTES], of(response.clone()));
        assert_eq!(
            digest[DIGEST_BYTES..],
            of(serde_json::json!([{"type": "response.completed", "response": response}]))
        );
    }
}
