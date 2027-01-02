//! Verify optional content receipts while retaining the request's original attestation.
use axum::{
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Response, header::CONTENT_TYPE},
};
use futures_util::{StreamExt as _, stream};
use std::{collections::VecDeque, sync::Arc};
use stogas_core::{evidence::VerifiedSession, receipt};
use tokio::time::{Instant, timeout_at};

const MAX_RESPONSE_BYTES: usize = stogas_core::receipt::MAX_BUFFERED_BYTES;

/// The `Stogas-Metadata` value that asks for this receipt format.
pub const METADATA_VERSION: &str = "v1";

/// Whether a request asks for metadata, or `None` for any other header value.
pub fn requests_metadata(headers: &HeaderMap) -> Option<bool> {
    let mut values = headers.get_all("stogas-metadata").iter();
    match (values.next(), values.next()) {
        (None, None) => Some(false),
        (Some(value), None) if value == METADATA_VERSION => Some(true),
        _ => None,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("timed out waiting for the response. The request may have run")]
    Deadline,
    #[error("could not read the response: {0}. The request may have run")]
    Body(#[from] axum::Error),
    #[error("the receipt could not be verified: {0}. The request ran and was not sent again")]
    Receipt(#[from] receipt::Error),
}

/// This function has no request sender. Evidence refresh cannot replay inference.
pub async fn verify(
    response: Response<Body>,
    peer: Arc<VerifiedSession>,
    request: receipt::ContentDigest,
    deadline: Instant,
) -> Result<Response<Body>, Error> {
    if !response.status().is_success() {
        return Ok(response);
    }
    let streaming = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
        });
    let (parts, body) = response.into_parts();
    if !streaming {
        let bytes = timeout_at(deadline, to_bytes(body, MAX_RESPONSE_BYTES))
            .await
            .map_err(|_| Error::Deadline)??;
        receipt::verify_buffered(peer.boot(), &request, &bytes)?;
        return Ok(Response::from_parts(parts, Body::from(bytes)));
    }
    let state = StreamState {
        source: body.into_data_stream(),
        receipt: Some(receipt::Stream::new(request)),
        pending: VecDeque::new(),
        peer,
        deadline,
    };
    Ok(Response::from_parts(
        parts,
        Body::from_stream(stream::unfold(Some(state), |state| async move {
            let mut state = state?;
            match state.next().await {
                Ok(Some(bytes)) => Some((Ok::<_, Error>(bytes), Some(state))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        })),
    ))
}

struct StreamState {
    source: axum::body::BodyDataStream,
    receipt: Option<receipt::Stream>,
    pending: VecDeque<Bytes>,
    peer: Arc<VerifiedSession>,
    deadline: Instant,
}
impl StreamState {
    async fn next(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(Error::Deadline);
            }
            if let Some(bytes) = self.pending.pop_front() {
                return Ok(Some(bytes));
            }
            let Some(receipt) = &mut self.receipt else {
                return Ok(None);
            };
            if let Some(bytes) = timeout_at(self.deadline, self.source.next())
                .await
                .map_err(|_| Error::Deadline)?
            {
                self.pending
                    .extend(receipt.push(&bytes?)?.into_iter().map(Bytes::from));
            } else {
                let receipt = self.receipt.take().ok_or(receipt::Error::Invalid)?;
                // The final SSE event becomes visible only after authenticated EOF. A stream that
                // ended with an error event has no receipt, and holds nothing back.
                let verified = receipt.finish(self.peer.boot())?;
                return Ok(verified.map(|_| Bytes::from_static(b"\n\n")));
            }
        }
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
