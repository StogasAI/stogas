use crate::{
    ProofKey, TransportOptions, encrypted_client,
    encrypted_http::is_catalog_read,
    evidence_client::{self, EvidenceClient},
    http2_pool, native_http,
    network::SETUP_BUDGET,
    upstream::{self, Upstream},
};
use anyhow::{Context as _, Result, bail};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::any,
};
use futures_util::{StreamExt as _, stream};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use std::{
    collections::HashSet,
    fmt,
    future::Future,
    io::Read as _,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Weak, mpsc::SyncSender},
    time::Duration,
};
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};
use url::Url;
use zeroize::Zeroizing;

const REQUEST_BUDGET: Duration = Duration::from_hours(1);
const CLOSE_BUDGET: Duration = Duration::from_secs(5);
/// The largest request body that the proxy reads, and that it decodes: the most that the gateway
/// decodes.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

/// Gives the API key to send with a request. The proxy asks it for every request, so it can
/// return an access token that it renews before the token expires.
#[derive(Clone)]
pub struct CredentialSource(Arc<CredentialFn>);
type CredentialFn =
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>>> + Send>> + Send + Sync;
impl CredentialSource {
    pub fn new<F, Fut>(source: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Zeroizing<String>>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(source())))
    }
}
impl fmt::Debug for CredentialSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialSource")
    }
}

pub struct ServeConfig {
    options: TransportOptions,
    upstream: Url,
    listen: SocketAddr,
    expected_host: String,
    control_capability: String,
    client_capability: String,
    browser_origin: Option<String>,
    /// The `encryption_keys` member that requests without one receive.
    encryption_keys: Option<Zeroizing<String>>,
    /// The API key that every request is sent with, in place of the client's.
    credential: Option<CredentialSource>,
    /// The proof key that inference requests without one are sent with.
    proof_key: Option<ProofKey>,
    /// Whether the URLs print as one JSON object.
    json: bool,
}
impl ServeConfig {
    pub fn new(
        options: &TransportOptions,
        listen: &str,
        browser_origin: Option<&str>,
    ) -> Result<Self> {
        let upstream = upstream::origin(options)?;
        let listen: SocketAddr = listen.parse().context("invalid listen address")?;
        if !listen.ip().is_loopback() {
            bail!("serve listener must use a loopback address");
        }
        Ok(Self {
            options: options.clone(),
            upstream,
            listen,
            expected_host: listen.to_string(),
            control_capability: random_capability()?,
            client_capability: random_capability()?,
            browser_origin: browser_origin.map(secure_browser_origin).transpose()?,
            encryption_keys: options.encryption_keys.member(),
            credential: None,
            proof_key: None,
            json: false,
        })
    }
    /// Sends the source's API key with every request, in place of the one that the client sends.
    #[must_use]
    pub fn with_credential(mut self, source: Option<CredentialSource>) -> Self {
        self.credential = source;
        self
    }
    /// Sends the proof key as `Stogas-Proof-Key` with each inference request that sends none.
    #[must_use]
    pub fn with_proof_key(mut self, key: Option<ProofKey>) -> Self {
        self.proof_key = key;
        self
    }
    /// Prints the URLs as one JSON object, for a program that starts the endpoint and reads them.
    #[must_use]
    pub const fn with_json(mut self, json: bool) -> Self {
        self.json = json;
        self
    }
    fn base_url(&self) -> String {
        format!("{}/v1", self.anthropic_base_url())
    }
    /// The base URL for Anthropic's clients, which add `/v1` themselves.
    fn anthropic_base_url(&self) -> String {
        format!("http://{}/{}", self.expected_host, self.client_capability)
    }
    fn refresh_url(&self) -> String {
        format!("http://{}{}", self.expected_host, self.refresh_path())
    }
    fn refresh_path(&self) -> String {
        format!("/_stogas/{}/refresh", self.control_capability)
    }
}

struct ProxyState {
    config: ServeConfig,
    evidence: Arc<EvidenceClient>,
    upstream: Upstream,
}
impl ProxyState {
    async fn new(config: ServeConfig) -> Result<Self> {
        let environment = config.options.environment;
        let evidence = Arc::new(EvidenceClient::new(
            environment,
            environment.stogas_root()?,
            config.options.network()?,
            config.options.requirements.clone(),
        )?);
        evidence
            .refresh(Instant::now() + evidence.network().patient(SETUP_BUDGET))
            .await?;
        let upstream = Upstream::new(&config.options, &config.upstream, Arc::clone(&evidence))?;
        Ok(Self {
            config,
            evidence,
            upstream,
        })
    }
    async fn close(&self, deadline: Instant) {
        self.upstream.close(deadline).await;
    }
}

pub struct EmbeddedEndpoints {
    pub base_url: String,
    pub evidence: Weak<EvidenceClient>,
    pub runtime: tokio::runtime::Handle,
}
pub async fn serve(
    config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    run(config, shutdown, None).await
}
/// Refreshes the evidence now, within the first evidence's budget, and reports whether the
/// verified evidence changed.
pub async fn refresh(evidence: &EvidenceClient) -> Result<bool, evidence_client::Error> {
    let original = evidence.current()?;
    let snapshot = evidence
        .refresh(Instant::now() + evidence.network().patient(SETUP_BUDGET))
        .await?;
    Ok(original.is_none_or(|old| old.evidence_sha256() != snapshot.evidence_sha256()))
}

pub async fn serve_embedded(
    config: ServeConfig,
    shutdown: oneshot::Receiver<()>,
    ready: SyncSender<Result<EmbeddedEndpoints>>,
) -> Result<()> {
    run(
        config,
        async {
            let _ = shutdown.await;
        },
        Some(ready),
    )
    .await
}
async fn run(
    mut config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
    ready: Option<SyncSender<Result<EmbeddedEndpoints>>>,
) -> Result<()> {
    let initialized = async {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        config.listen = address;
        config.expected_host = address.to_string();
        Ok::<_, anyhow::Error>((listener, Arc::new(ProxyState::new(config).await?)))
    }
    .await;
    let (listener, state) = match initialized {
        Ok(value) => value,
        Err(error) => {
            if let Some(ready) = ready {
                let _ = ready.send(Err(error));
                return Ok(());
            }
            return Err(error);
        }
    };
    if let Some(ready) = ready {
        if ready
            .send(Ok(EmbeddedEndpoints {
                base_url: state.config.base_url(),
                evidence: Arc::downgrade(&state.evidence),
                runtime: tokio::runtime::Handle::current(),
            }))
            .is_err()
        {
            return Ok(());
        }
    } else {
        // `println!` would panic when the reader of standard output has gone.
        use std::io::Write as _;
        let (openai, anthropic, refresh) = (
            state.config.base_url(),
            state.config.anthropic_base_url(),
            state.config.refresh_url(),
        );
        if state.config.json {
            let urls = serde_json::json!({
                "openai_base_url": openai,
                "anthropic_base_url": anthropic,
                "evidence_refresh_url": refresh,
            });
            writeln!(std::io::stdout(), "{urls}")?;
        } else {
            writeln!(
                std::io::stdout(),
                "OpenAI base URL: {openai}\nAnthropic base URL: {anthropic}\nEvidence refresh URL: {refresh}"
            )?;
        }
    }
    let app = Router::new()
        .fallback(any(proxy_request))
        .with_state(Arc::clone(&state));
    let (stop, stopped) = oneshot::channel();
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .into_future();
    tokio::pin!(server);
    tokio::pin!(shutdown);
    tokio::select! {
        result = &mut server => result?,
        () = &mut shutdown => {
            let _ = stop.send(());
            let deadline = Instant::now() + CLOSE_BUDGET;
            tokio::join!(state.close(deadline), async { let _ = timeout_at(deadline, &mut server).await; });
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Failure {
    status: StatusCode,
    phase: &'static str,
    submission: &'static str,
    reason: &'static str,
    message: String,
}
impl Failure {
    fn before(status: StatusCode, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            phase: "request",
            submission: "not_sent",
            reason,
            message: message.into(),
        }
    }
    fn evidence(error: &crate::evidence_client::Error) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            phase: "setup",
            submission: "not_sent",
            reason: error.code(),
            message: error.to_string(),
        }
    }
    fn native(error: &native_http::Error) -> Self {
        let submitted = matches!(
            &error,
            native_http::Error::Receipt(_)
                | native_http::Error::Pool(
                    http2_pool::Error::ResponseDeadline
                        | http2_pool::Error::Request {
                            not_sent: false,
                            ..
                        }
                )
        );
        Self {
            status: StatusCode::BAD_GATEWAY,
            phase: if submitted { "response" } else { "setup" },
            submission: if submitted {
                "execution_unknown"
            } else {
                "not_sent"
            },
            reason: error.code(),
            message: error.to_string(),
        }
    }
    fn encrypted(error: &encrypted_client::Error) -> Self {
        let submitted = matches!(
            &error,
            encrypted_client::Error::Receipt(_)
                | encrypted_client::Error::Http(
                    encrypted_http::Error::Deadline
                        | encrypted_http::Error::Http(_)
                        | encrypted_http::Error::Response
                        | encrypted_http::Error::Metadata
                        | encrypted_http::Error::Record(_)
                )
        );
        Self {
            status: StatusCode::BAD_GATEWAY,
            phase: if submitted { "response" } else { "setup" },
            submission: if submitted {
                "execution_unknown"
            } else {
                "not_sent"
            },
            reason: error.code(),
            message: error.to_string(),
        }
    }
}
use crate::encrypted_http;

async fn proxy_request(State(state): State<Arc<ProxyState>>, request: Request) -> Response {
    let browser = browser_access(&state.config, &request);
    let mut response = match proxy_request_inner(&state, request).await {
        Ok(response) => response,
        Err(error) => Response::builder().status(error.status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(serde_json::json!({"error":{"type":"stogas_transport_error","message":error.message,"code":error.reason,"stogas":{"phase":error.phase,"submission":error.submission,"reason":error.reason}}}).to_string()))
            .unwrap_or_else(|_| Response::new(Body::empty())),
    };
    if let Some(origin) = browser {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        response
            .headers_mut()
            .append(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}
#[derive(Debug)]
enum Route {
    Refresh,
    /// A browser's preflight for a path that takes this method.
    Preflight(Method),
    /// A request that the gateway answers, with its path there.
    Gateway(String),
}
fn route(config: &ServeConfig, request: &Request) -> Result<Route, Failure> {
    if request.headers().get_all(header::HOST).iter().count() != 1
        || request
            .headers()
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            != Some(config.expected_host.as_str())
    {
        return Err(Failure::before(
            StatusCode::MISDIRECTED_REQUEST,
            "invalid_host",
            "invalid Host header",
        ));
    }
    // The gateway ignores a catalog read's query, such as the `limit` that Anthropic's SDKs add to
    // a model list, and reads the `beta=true` that they add to a Messages request from their beta
    // methods as no query. The proxy sends neither, since E2EE carries no query.
    if let Some(query) = request.uri().query()
        && !client_path(config, request).is_some_and(|path| {
            is_catalog_read(path) || (path == "/v1/messages" && query == "beta=true")
        })
    {
        return Err(Failure::before(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "query parameters are not supported",
        ));
    }
    let origin = request.headers().get(header::ORIGIN);
    if request.uri().path() == config.refresh_path() {
        if request.method() != Method::POST || origin.is_some() {
            return Err(Failure::before(
                StatusCode::METHOD_NOT_ALLOWED,
                "invalid_refresh",
                "invalid refresh request",
            ));
        }
        return Ok(Route::Refresh);
    }
    let browser = match origin {
        None => false,
        Some(origin)
            if request.headers().get_all(header::ORIGIN).iter().count() == 1
                && config
                    .browser_origin
                    .as_deref()
                    .is_none_or(|allowed| origin == allowed) =>
        {
            true
        }
        Some(_) => {
            return Err(Failure::before(
                StatusCode::FORBIDDEN,
                "invalid_origin",
                "browser origin is not allowed",
            ));
        }
    };
    let path = client_path(config, request)
        .ok_or_else(|| Failure::before(StatusCode::NOT_FOUND, "invalid_path", "invalid base URL"))?
        .to_owned();
    // A catalog read is a GET; every other supported path takes a POST.
    let method = if is_catalog_read(&path) {
        Method::GET
    } else if matches!(
        path.as_str(),
        "/v1/chat/completions"
            | "/v1/responses"
            | "/v1/messages"
            | "/v1/policies/validate"
            | "/v1/policies/simulate"
            | "/v1/policies/reach"
    ) {
        Method::POST
    } else {
        return Err(Failure::before(
            StatusCode::NOT_FOUND,
            "unsupported_path",
            "only chat completions, responses, messages, policy validation, routing simulation and catalog reads are supported",
        ));
    };
    if request.method() == Method::OPTIONS && browser {
        return Ok(Route::Preflight(method));
    }
    if request.method() != method {
        return Err(Failure::before(
            StatusCode::METHOD_NOT_ALLOWED,
            "unsupported_method",
            if method == Method::GET {
                "catalog reads require GET"
            } else {
                "inference requires POST"
            },
        ));
    }
    Ok(Route::Gateway(path))
}

async fn proxy_request_inner(
    state: &ProxyState,
    request: Request,
) -> Result<Response<Body>, Failure> {
    match route(&state.config, &request)? {
        Route::Refresh => {
            let changed = refresh(&state.evidence)
                .await
                .map_err(|error| Failure::evidence(&error))?;
            Ok(Response::builder()
                .status(if changed {
                    StatusCode::OK
                } else {
                    StatusCode::NO_CONTENT
                })
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .unwrap_or_else(|_| Response::new(Body::empty())))
        }
        Route::Preflight(method) => browser_preflight(&request, &method)
            .map_err(|(status, message)| Failure::before(status, "invalid_preflight", message)),
        Route::Gateway(path) => forward_request(state, request, &path).await,
    }
}

async fn forward_request(
    state: &ProxyState,
    request: Request,
    path: &str,
) -> Result<Response<Body>, Failure> {
    let deadline = Instant::now() + REQUEST_BUDGET;
    let (mut parts, body) = request.into_parts();
    let body = timeout_at(deadline, to_bytes(body, MAX_REQUEST_BYTES))
        .await
        .map_err(|_| {
            Failure::before(
                StatusCode::REQUEST_TIMEOUT,
                "deadline",
                "request upload deadline expired",
            )
        })?
        .map_err(|_| {
            Failure::before(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_body",
                "request body exceeds its byte limit or was interrupted",
            )
        })?;
    remove_local_request_headers(&mut parts.headers);
    if let Some(source) = &state.config.credential {
        set_credential(&mut parts.headers, source).await?;
    }
    if let Some(key) = &state.config.proof_key {
        add_proof_key(&mut parts.headers, key, path);
    }
    let mut url = state.config.upstream.clone();
    url.set_path(path);
    parts.uri = url.as_str().parse().map_err(|_| {
        Failure::before(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "invalid upstream URI",
        )
    })?;
    let body = match &state.config.encryption_keys {
        Some(member) if opens_encrypted_parts(path) => {
            with_encryption_keys(&mut parts.headers, body, member)
        }
        _ => body,
    };
    let request = Request::from_parts(parts, body);
    let response = match &state.upstream {
        Upstream::Tls(client) => client
            .send(request, deadline)
            .await
            .map_err(|error| Failure::native(&error))?,
        Upstream::E2ee(client) => client
            .send(request, deadline)
            .await
            .map_err(|error| Failure::encrypted(&error))?,
    };
    let (mut parts, body) = response.into_parts();
    let names: Vec<_> = parts
        .headers
        .keys()
        .filter(|name| is_hop_by_hop(name) || **name == header::SET_COOKIE)
        .cloned()
        .collect();
    for name in names {
        parts.headers.remove(name);
    }
    let source = body.into_data_stream();
    let body = Body::from_stream(stream::unfold(Some(source), move |source| async move {
        let mut source = source?;
        match timeout_at(deadline, source.next()).await {
            Ok(Some(Ok(bytes))) => Some((Ok::<_, std::io::Error>(bytes), Some(source))),
            Ok(Some(Err(error))) => Some((Err(std::io::Error::other(error)), None)),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "response deadline expired; execution is unknown",
                )),
                None,
            )),
        }
    }));
    Ok(Response::from_parts(parts, body))
}
/// Removes the headers that describe only the client's connection to this proxy.
fn remove_local_request_headers(headers: &mut HeaderMap) {
    let hop_headers: HashSet<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|name| name.trim().to_ascii_lowercase()))
        .collect();
    let names: Vec<_> = headers
        .keys()
        .filter(|name| {
            is_hop_by_hop(name)
                || is_local_browser_header(name)
                || **name == header::HOST
                || **name == header::CONTENT_LENGTH
                || hop_headers.contains(name.as_str())
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}
/// Replaces the client's API key with the source's, so a client needs none of its own. The key
/// goes in `Authorization`, and every other header that the gateway reads a key from goes, since
/// the gateway refuses two different keys.
async fn set_credential(headers: &mut HeaderMap, source: &CredentialSource) -> Result<(), Failure> {
    let failure = |message: String| Failure::before(StatusCode::BAD_GATEWAY, "credential", message);
    let credential = (source.0)()
        .await
        .map_err(|error| failure(format!("{error:#}")))?;
    let mut value =
        HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", credential.as_str())))
            .map_err(|_| failure("the API key has characters that a header cannot carry".into()))?;
    value.set_sensitive(true);
    for name in ["api-key", "x-api-key", "x-goog-api-key"] {
        headers.remove(name);
    }
    headers.insert(header::AUTHORIZATION, value);
    Ok(())
}

/// Whether a request to the path is an inference request, which a receipt and a request record
/// can prove.
fn is_inference(path: &str) -> bool {
    matches!(
        path,
        "/v1/chat/completions" | "/v1/responses" | "/v1/messages"
    )
}

/// Whether a request to the path opens encrypted parts with the transport's keys. Routing
/// simulation takes labels, and a catalog read sends no body.
fn opens_encrypted_parts(path: &str) -> bool {
    is_inference(path) || path == "/v1/policies/validate"
}

/// Sends the proof key with an inference request that sends none of its own.
fn add_proof_key(headers: &mut HeaderMap, key: &ProofKey, path: &str) {
    const PROOF_KEY: HeaderName = HeaderName::from_static("stogas-proof-key");
    if !is_inference(path) || headers.contains_key(PROOF_KEY) {
        return;
    }
    let mut value =
        HeaderValue::from_str(&key.encode()).expect("unpadded base64url is a header value");
    value.set_sensitive(true);
    headers.insert(PROOF_KEY, value);
}

/// Adds the transport's `encryption_keys` to a JSON object that has none, after decoding a body
/// that the client compressed in a way that the gateway accepts. A body that gains them goes
/// uncompressed. Any other goes as the client sent it, so the gateway answers for a body that it
/// cannot read or that is no JSON object.
fn with_encryption_keys(headers: &mut HeaderMap, body: Bytes, member: &str) -> Bytes {
    let mut codings = headers.get_all(header::CONTENT_ENCODING).iter();
    let keyed = match (codings.next(), codings.next()) {
        (None, _) => with_member(&body, member),
        (Some(coding), None) => coding
            .to_str()
            .ok()
            .and_then(|coding| decoded(&coding.trim().to_ascii_lowercase(), &body))
            .and_then(|decoded| with_member(&decoded, member)),
        // The gateway refuses more than one coding.
        _ => None,
    };
    let Some(keyed) = keyed else {
        return body;
    };
    headers.remove(header::CONTENT_ENCODING);
    keyed
}

/// The JSON object with `member` first, or `None` for a body that is no JSON object or that sends
/// its own `encryption_keys`. It reads only the member names, so the rest of the body keeps the
/// client's bytes.
fn with_member(body: &[u8], member: &str) -> Option<Bytes> {
    let members = serde_json::from_slice::<Members>(body).ok()?;
    let open = body.iter().position(|byte| *byte == b'{')?;
    if members.keys {
        return None;
    }
    let mut joined = Vec::with_capacity(body.len() + member.len() + 1);
    joined.extend_from_slice(&body[..=open]);
    joined.extend_from_slice(member.as_bytes());
    if members.any {
        joined.push(b',');
    }
    joined.extend_from_slice(&body[open + 1..]);
    Some(joined.into())
}

/// A body compressed with one of the codings that the gateway accepts, decoded up to the size
/// that the gateway decodes, or `None` when it cannot be.
fn decoded(coding: &str, body: &[u8]) -> Option<Vec<u8>> {
    match coding {
        // Concatenated gzip members decode as one body, as Go's reader decodes them.
        "gzip" => read_limited(flate2::read::MultiGzDecoder::new(body)),
        // HTTP's deflate is the zlib format.
        "deflate" => read_limited(flate2::read::ZlibDecoder::new(body)),
        "br" => read_limited(brotli_decompressor::Decompressor::new(body, 4096)),
        "zstd" => zstd_frames(body),
        _ => None,
    }
}

fn read_limited(reader: impl std::io::Read) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut output)
        .ok()?;
    (output.len() <= MAX_REQUEST_BYTES).then_some(output)
}

/// Decodes every Zstandard frame in turn and skips skippable frames, as the gateway does.
fn zstd_frames(mut input: &[u8]) -> Option<Vec<u8>> {
    use ruzstd::decoding::{
        FrameDecoder, StreamingDecoder,
        errors::{FrameDecoderError, ReadFrameHeaderError},
    };
    let mut decoder = FrameDecoder::new();
    let mut output = Vec::new();
    while !input.is_empty() {
        let frame = match StreamingDecoder::new_with_decoder(&mut input, &mut decoder) {
            Ok(frame) => frame,
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => {
                input = input.get(usize::try_from(length).ok()?..)?;
                continue;
            }
            Err(_) => return None,
        };
        let room = MAX_REQUEST_BYTES - output.len();
        frame.take(room as u64 + 1).read_to_end(&mut output).ok()?;
        if output.len() > MAX_REQUEST_BYTES {
            return None;
        }
    }
    Some(output)
}

/// What a JSON object's member names say: whether it has any, and whether one is
/// `encryption_keys`.
struct Members {
    any: bool,
    keys: bool,
}

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Names;
        impl<'de> Visitor<'de> for Names {
            type Value = Members;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Members {
                    any: false,
                    keys: false,
                };
                while let Some(name) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    members.any = true;
                    members.keys |= name == "encryption_keys";
                }
                Ok(members)
            }
        }
        deserializer.deserialize_map(Names)
    }
}
fn is_local_browser_header(name: &HeaderName) -> bool {
    name == header::ORIGIN || name.as_str().starts_with("access-control-")
}
fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
fn secure_browser_origin(value: &str) -> Result<String> {
    let url = Url::parse(value).context("invalid browser origin")?;
    let loopback_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        });
    if (url.scheme() != "https" && !loopback_http)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        bail!("browser origin must be an HTTPS origin or an HTTP loopback origin");
    }
    Ok(url.origin().ascii_serialization())
}

fn random_capability() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).context("random number generation failed")?;
    Ok(hex::encode(bytes))
}

fn browser_preflight(
    request: &Request,
    allowed: &Method,
) -> Result<Response<Body>, (StatusCode, &'static str)> {
    let method = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Method::from_bytes(value.as_bytes()).ok())
        .ok_or((StatusCode::BAD_REQUEST, "invalid browser preflight"))?;
    if method != allowed {
        return Err((
            StatusCode::METHOD_NOT_ALLOWED,
            "browser method is not allowed",
        ));
    }
    if let Some(headers) = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
    {
        let headers = headers
            .to_str()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid browser preflight"))?;
        if headers.len() > 2_048
            || headers.split(',').any(|name| {
                let name = name.trim();
                name.is_empty()
                    || HeaderName::from_bytes(name.as_bytes()).is_err()
                    || matches!(
                        name.to_ascii_lowercase().as_str(),
                        "cookie" | "host" | "origin"
                    )
            })
        {
            return Err((StatusCode::BAD_REQUEST, "invalid browser preflight"));
        }
    }

    let mut response = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            format!("{allowed}, OPTIONS"),
        )
        .header(header::ACCESS_CONTROL_MAX_AGE, "600");
    if let Some(headers) = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
    {
        response = response.header(header::ACCESS_CONTROL_ALLOW_HEADERS, headers);
    }
    if request
        .headers()
        .get("access-control-request-private-network")
        == Some(&HeaderValue::from_static("true"))
    {
        response = response.header("access-control-allow-private-network", "true");
    }
    Ok(response
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty())))
}

/// The API path after the client capability, such as `/v1/responses`.
fn client_path<'a>(config: &ServeConfig, request: &'a Request) -> Option<&'a str> {
    request
        .uri()
        .path()
        .strip_prefix('/')?
        .strip_prefix(config.client_capability.as_str())
        .filter(|path| path.starts_with("/v1/"))
}

/// The CORS origin for a web page that uses the printed URL: any page, or only the configured
/// origin. The URL's random part is the credential, and the endpoint holds no API key of its
/// own. A page without that part gets no CORS headers, so it cannot read even an error.
fn browser_access(config: &ServeConfig, request: &Request) -> Option<HeaderValue> {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let origin = origins.next()?;
    if origins.next().is_some() || client_path(config, request).is_none() {
        return None;
    }
    let Some(allowed) = config.browser_origin.as_deref() else {
        return Some(HeaderValue::from_static("*"));
    };
    (origin == allowed).then(|| origin.clone())
}

#[cfg(test)]
mod tests;
