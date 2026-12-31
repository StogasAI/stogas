//! HTTP carriage for an already verified binary session. No inference is retried.
use crate::{
    encrypted_setup::CONTENT_TYPE,
    https::{self, HttpsClient},
    network::UnderWay,
};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header},
};
use futures_util::stream;
use serde_json::{Map, Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use stogas_core::channel::{
    self, ClientRequest, Kind, MAX_RECORD_BYTES, MAX_RECORD_PLAINTEXT, ResponseDecoder,
};
use tokio::time::{Instant, timeout_at};
use url::Url;

const MAX_METADATA_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

/// The requests that one HTTP/2 connection carries at once: the least that RFC 9113 recommends a
/// server to allow. A gateway allows more, but a proxy before it may not.
pub const CONNECTION_REQUESTS: usize = 100;

/// The HTTPS connections that carry the requests of one session, as many as those under way need.
///
/// An HTTPS client keeps one HTTP/2 connection to a server, where a request past the server's limit
/// would wait for another one to end. So each client carries only as many as every server allows.
/// Over HTTP/1.1 a client opens a connection for each request, and the first carries all.
pub struct Carriage(Mutex<Vec<HttpsClient>>);

impl Carriage {
    pub fn new(client: HttpsClient) -> Self {
        Self(Mutex::new(vec![client]))
    }

    /// A client with room for a request, and what that request holds until it ends.
    pub fn client(&self) -> (HttpsClient, UnderWay) {
        let mut clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // The oldest client comes first, so that later ones go idle and lose their connections once
        // the load falls.
        let free =
            (clients.iter()).position(|client| client.pulse().requests() < CONNECTION_REQUESTS);
        let index = free.unwrap_or_else(|| {
            clients[0].beside().map_or(0, |client| {
                clients.push(client);
                clients.len() - 1
            })
        });
        let client = clients[index].clone();
        // Counted before the next request asks for room.
        let under_way = client.pulse().request();
        drop(clients);
        (client, under_way)
    }

    /// Whether a connection stopped answering.
    pub fn is_silent(&self) -> bool {
        let clients = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        clients.iter().any(HttpsClient::is_silent)
    }
}

/// The gateway authenticated this request and refused it without processing it.
/// It refuses its other sessions too, so the request may go once to another.
#[derive(Clone, Copy)]
pub struct Refused;

struct ResponseMetadata {
    status: StatusCode,
    headers: HeaderMap,
    refused: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid encrypted request metadata; request was not sent")]
    Request,
    #[error("encrypted request deadline expired; request was not sent")]
    NotSentDeadline,
    #[error("encrypted response deadline expired; the request may have run")]
    Deadline,
    #[error("encrypted HTTP failed; the request may have run: {0}")]
    Http(#[from] https::Error),
    #[error(
        "the gateway or a reverse proxy answered with HTTP {} and no encryption; the request may have run",
        .0.as_u16()
    )]
    Response(StatusCode),
    #[error("invalid encrypted response metadata; the request may have run")]
    Metadata,
    #[error("encrypted record failed; the request may have run: {0}")]
    Record(#[from] channel::Error),
    #[error("encrypted SSE completion failed; delivery is incomplete: {0}")]
    Completion(#[from] stogas_core::receipt::Error),
}

/// Encrypt metadata before creating the outer request. The carriage holds no application
/// credentials and follows no redirects.
///
/// # Errors
/// Invalid input fails before submission. Once HTTP begins, errors are execution-unknown;
/// even an outer 503 is not proof that an earlier arrival never ran.
pub async fn send(
    carriage: &Carriage,
    endpoint: Url,
    node_id: &str,
    exchange: ClientRequest,
    request: Request<Bytes>,
    deadline: Instant,
) -> Result<Response<Body>, Error> {
    let metadata = request_metadata(&request)?;
    let node_id = HeaderValue::from_str(node_id).map_err(|_| Error::Request)?;
    if Instant::now() >= deadline {
        return Err(Error::NotSentDeadline);
    }
    let (mut encoder, decoder) = exchange.split();
    let mut start = encoder.prefix().to_vec();
    start.extend(
        encoder
            .seal(Kind::Metadata, &metadata)
            .map_err(|_| Error::Request)?,
    );
    let (http, under_way) = carriage.client();
    let cancelled = Arc::new(AtomicBool::new(false));
    let upload = Upload {
        encoder,
        start,
        body: request.into_body(),
        finished: false,
        cancelled: Arc::clone(&cancelled),
        deadline,
    };
    let guard = CancelUpload(cancelled);
    let body = https::stream(stream::unfold(Some(upload), |state| async {
        let mut state = state?;
        match state.next() {
            Ok(Some(bytes)) => Some((Ok(bytes), Some(state))),
            Ok(None) => None,
            Err(error) => Some((Err(error), None)),
        }
    }));
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    headers.insert(header::ACCEPT, HeaderValue::from_static(CONTENT_TYPE));
    headers.insert("stogas-node-id", node_id);
    let response = timeout_at(deadline, http.fetch(Method::POST, &endpoint, headers, body))
        .await
        .map_err(|_| Error::Deadline)??;
    if response.status() != StatusCode::OK
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            != Some(CONTENT_TYPE)
    {
        return Err(Error::Response(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|length| length > channel::MAX_RESPONSE_WIRE_BYTES)
    {
        return Err(channel::Error::Limit.into());
    }
    let mut state = Incoming {
        source: response,
        decoder: Some(decoder),
        input: Bytes::new(),
        pending: VecDeque::new(),
        metadata: None,
        completion: None,
        body_allowed: false,
        deadline,
        upload: guard,
        _under_way: under_way,
    };
    while state.metadata.is_none() && state.decoder.is_some() {
        state.advance().await?;
    }
    let metadata = state.metadata.take().ok_or(Error::Metadata)?;
    let body = if state.body_allowed {
        Body::from_stream(stream::unfold(Some(state), |state| async {
            let mut state = state?;
            match state.next().await {
                Ok(Some(bytes)) => Some((Ok::<_, Error>(bytes), Some(state))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        }))
    } else {
        // Even a 204 must authenticate completion and reject any body or trailing bytes.
        while state.decoder.is_some() {
            state.advance().await?;
        }
        Body::empty()
    };
    let mut response = Response::new(body);
    *response.status_mut() = metadata.status;
    *response.headers_mut() = metadata.headers;
    if metadata.refused {
        response.extensions_mut().insert(Refused);
    }
    Ok(response)
}

/// Whether the path answers a GET: the limits of the request's key, or the public catalog, which is
/// the root, one part by its SHA-512, the model list and one model by its name.
pub fn is_read(path: &str) -> bool {
    matches!(path, "/v1/key/limits" | "/v1/catalog" | "/v1/models")
        || path
            .strip_prefix("/v1/models/")
            .is_some_and(|name| !name.is_empty())
        || path
            .strip_prefix("/v1/catalog/parts/")
            .is_some_and(|digest| {
                digest.len() == 128
                    && digest
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
}

fn request_metadata(request: &Request<Bytes>) -> Result<Vec<u8>, Error> {
    let path = request.uri().path();
    if request.uri().query().is_some()
        || request.body().len() > MAX_REQUEST_BYTES
        || !((request.method() == "POST"
            && matches!(
                path,
                "/v1/chat/completions"
                    | "/v1/responses"
                    | "/v1/messages"
                    | "/v1/policies/validate"
                    | "/v1/policies/simulate"
                    | "/v1/byok/check"
                    | "/v1/key/options"
            ))
            || (request.body().is_empty()
                && ((request.method() == "GET" && is_read(path))
                    || (request.method() == "DELETE" && path == "/v1/session"))))
    {
        return Err(Error::Request);
    }
    let mut headers = Map::new();
    for (name, value) in request.headers() {
        if name == header::CONTENT_LENGTH {
            continue;
        }
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "expect"
                | "stogas-node-id"
                | "forwarded"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-proto"
        ) || headers.contains_key(name.as_str())
        {
            return Err(Error::Request);
        }
        headers.insert(
            name.as_str().to_owned(),
            Value::String(value.to_str().map_err(|_| Error::Request)?.to_owned()),
        );
    }
    let bytes = serde_json::to_vec(
        &json!({"method":request.method().as_str(),"path":path,"headers":headers}),
    )
    .map_err(|_| Error::Request)?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(Error::Request);
    }
    Ok(bytes)
}

struct Upload {
    encoder: channel::RequestEncoder,
    /// What precedes the body, until the first piece takes it.
    start: Vec<u8>,
    body: Bytes,
    finished: bool,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}
impl Upload {
    /// The next piece to send. The start and the end of a request go out with a piece of its body,
    /// so a small request is one HTTP/2 frame.
    fn next(&mut self) -> Result<Option<Bytes>, Error> {
        if self.finished || self.cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        let mut piece = std::mem::take(&mut self.start);
        if !self.body.is_empty() {
            let content = self
                .body
                .split_to(self.body.len().min(MAX_RECORD_PLAINTEXT));
            append(&mut piece, self.encoder.seal(Kind::Data, &content)?);
        }
        if self.body.is_empty() {
            self.finished = true;
            append(&mut piece, self.encoder.seal(Kind::Finished, &[])?);
        }
        Ok(Some(Bytes::from(piece)))
    }
}
/// Adds `records` to `piece`, without a copy when it is empty.
fn append(piece: &mut Vec<u8>, records: Vec<u8>) {
    if piece.is_empty() {
        *piece = records;
    } else {
        piece.extend(records);
    }
}
struct CancelUpload(Arc<AtomicBool>);
impl CancelUpload {
    fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
}
impl Drop for CancelUpload {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct Incoming {
    source: https::Response,
    decoder: Option<ResponseDecoder>,
    input: Bytes,
    pending: VecDeque<Bytes>,
    metadata: Option<ResponseMetadata>,
    completion: Option<stogas_core::receipt::StreamCompletion>,
    body_allowed: bool,
    deadline: Instant,
    upload: CancelUpload,
    /// Counts this request on the connection that carries it.
    _under_way: UnderWay,
}
impl Incoming {
    async fn advance(&mut self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if self.input.is_empty() {
            if let Some(bytes) = timeout_at(self.deadline, self.source.chunk())
                .await
                .map_err(|_| Error::Deadline)??
            {
                self.input = bytes;
            } else {
                self.decoder
                    .take()
                    .ok_or(Error::Metadata)?
                    .finish()
                    .map_err(Error::from)?;
                if let Some(completion) = self.completion.take()
                    && completion.finish()?
                {
                    self.pending.push_back(Bytes::from_static(b"\n\n"));
                }
                return Ok(());
            }
        }
        let bytes = self.input.split_to(self.input.len().min(MAX_RECORD_BYTES));
        let mut metadata_error = false;
        self.decoder
            .as_mut()
            .ok_or(Error::Metadata)?
            .push(&bytes, |kind, bytes| {
                match kind {
                    Kind::Metadata => {
                        if let Ok(metadata) = response_metadata(bytes) {
                            self.body_allowed =
                                !matches!(metadata.status.as_u16(), 204 | 205 | 304);
                            if metadata
                                .headers
                                .get(header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| {
                                    v.split(';').next().is_some_and(|v| {
                                        v.trim().eq_ignore_ascii_case("text/event-stream")
                                    })
                                })
                            {
                                self.completion =
                                    Some(stogas_core::receipt::StreamCompletion::default());
                            }
                            self.metadata = Some(metadata);
                        } else {
                            metadata_error = true;
                            return Err(channel::Error::Record);
                        }
                    }
                    Kind::Data if !self.body_allowed => return Err(channel::Error::Record),
                    Kind::Data => {
                        if let Some(completion) = &mut self.completion {
                            self.pending.extend(
                                completion
                                    .push(bytes)
                                    .map_err(|_| channel::Error::Record)?
                                    .into_iter()
                                    .map(Bytes::from),
                            );
                        } else {
                            self.pending.push_back(Bytes::copy_from_slice(bytes));
                        }
                    }
                    // The gateway needs no more of the request, and an HTTP/1.1 connection carries
                    // the next one only after its end.
                    Kind::Finished => self.upload.cancel(),
                    Kind::Padding => {}
                }
                Ok(())
            })
            .map_err(|error| {
                if metadata_error {
                    Error::Metadata
                } else {
                    Error::Record(error)
                }
            })
    }
    async fn next(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(Error::Deadline);
            }
            if let Some(bytes) = self.pending.pop_front() {
                return Ok(Some(bytes));
            }
            if self.decoder.is_none() {
                return Ok(None);
            }
            self.advance().await?;
        }
    }
}

/// The response headers that the encrypted channel passes to the caller, in lower case.
const RESPONSE_HEADERS: [&str; 7] = [
    "content-type",
    "content-encoding",
    "cache-control",
    "retry-after",
    "x-should-retry",
    "x-request-id",
    "request-id",
];

fn response_metadata(bytes: &[u8]) -> Result<ResponseMetadata, Error> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(Error::Metadata);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Error::Metadata)?;
    let object = value.as_object().ok_or(Error::Metadata)?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "status" | "headers" | "refused"))
    {
        return Err(Error::Metadata);
    }
    let refused = match object.get("refused") {
        None => false,
        Some(Value::Bool(value)) => *value,
        _ => return Err(Error::Metadata),
    };
    let status = object
        .get("status")
        .and_then(Value::as_u64)
        .filter(|v| (200..=599).contains(v))
        .ok_or(Error::Metadata)?;
    let status = StatusCode::from_u16(u16::try_from(status).map_err(|_| Error::Metadata)?)
        .map_err(|_| Error::Metadata)?;
    let values = object
        .get("headers")
        .and_then(Value::as_object)
        .ok_or(Error::Metadata)?;
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        // Only these headers reach the caller. A recipient ignores a header that it does not know,
        // as HTTP's own recipients do, so a gateway can send a new one without breaking clients.
        let Some(name) = RESPONSE_HEADERS
            .iter()
            .find(|known| name.eq_ignore_ascii_case(known))
            .map(|known| HeaderName::from_static(known))
        else {
            continue;
        };
        if headers.contains_key(&name) {
            return Err(Error::Metadata);
        }
        let value = HeaderValue::from_str(value.as_str().ok_or(Error::Metadata)?)
            .map_err(|_| Error::Metadata)?;
        headers.insert(name, value);
    }
    Ok(ResponseMetadata {
        status,
        headers,
        refused,
    })
}

#[cfg(test)]
pub mod tests;
