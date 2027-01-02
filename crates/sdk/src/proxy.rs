use crate::{
    ProofKey, SavedKeys, TransportOptions, encrypted_client,
    encrypted_http::is_read,
    evidence_client::{self, EvidenceClient},
    http2_pool, native_http,
    network::SETUP_BUDGET,
    upstream::{self, Upstream},
    workload::{Renewing, Workload},
};
use anyhow::{Context as _, Result, bail};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::any,
    serve::{Listener, ListenerExt as _},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{StreamExt as _, stream};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    io::Read as _,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError, Weak, mpsc::SyncSender},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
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

pub struct ServeConfig {
    options: TransportOptions,
    upstream: Url,
    listen: SocketAddr,
    expected_host: String,
    control_capability: String,
    client_capability: String,
    browser_origin: Option<String>,
    /// The `encryption_keys` member that requests without one receive.
    encryption_keys: Option<Arc<Zeroizing<String>>>,
    /// The keys that requests without `encryption_keys` also receive, by the organization of the
    /// API key that each sends.
    saved_keys: Option<SavedMembers>,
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
            bail!("the listen address must be a loopback address, such as 127.0.0.1:0");
        }
        Ok(Self {
            options: options.clone(),
            upstream,
            listen,
            expected_host: listen.to_string(),
            control_capability: random_capability()?,
            client_capability: random_capability()?,
            browser_origin: browser_origin.map(secure_browser_origin).transpose()?,
            encryption_keys: options.encryption_keys.member().map(Arc::new),
            saved_keys: None,
            proof_key: None,
            json: false,
        })
    }
    /// Also sends each request that sends no `encryption_keys` with the saved keys of the
    /// organization whose API key it sends.
    pub fn with_saved_keys(mut self, keys: Option<SavedKeys>) -> Result<Self> {
        if keys.is_some() && self.options.workload_identity.is_some() {
            bail!("saved encryption keys cannot be used with a workload identity");
        }
        self.saved_keys = keys.map(|keys| SavedMembers {
            keys,
            members: Mutex::default(),
        });
        Ok(self)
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

/// The saved keys of each organization, as the `encryption_keys` member of its requests.
struct SavedMembers {
    keys: SavedKeys,
    /// The member of each organization whose request needed it.
    members: Mutex<HashMap<String, Arc<Zeroizing<String>>>>,
}
impl SavedMembers {
    /// The `encryption_keys` member for a request with an API key of the organization: the
    /// transport's keys with the organization's saved keys, read when its first request needs
    /// them. A read that fails is tried again with the next request.
    async fn member(
        &self,
        transport: &crate::EncryptionKeys,
        organization: String,
    ) -> Result<Option<Arc<Zeroizing<String>>>, Failure> {
        let members = || self.members.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(member) = members().get(&organization) {
            return Ok(Some(Arc::clone(member)));
        }
        let missing = |message: String| {
            Failure::before(StatusCode::BAD_REQUEST, "encryption_key_required", message)
        };
        let saved = self
            .keys
            .read(organization.clone())
            .await
            .map_err(missing)?;
        let keys = transport.joined(saved).map_err(|label| {
            missing(format!(
                "a saved encryption key has the same label as a key of this transport: {label}"
            ))
        })?;
        let Some(member) = keys.member() else {
            return Ok(None);
        };
        Ok(Some(Arc::clone(
            members()
                .entry(organization)
                .or_insert_with(|| Arc::new(member)),
        )))
    }
}

struct ProxyState {
    config: ServeConfig,
    evidence: Arc<EvidenceClient>,
    upstream: Upstream,
    /// The access token that every request is sent with, in place of the client's API key.
    workload: Option<Arc<Renewing>>,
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
        Self::start(config, evidence).await
    }
    /// Starts once the evidence is verified. The first connection opens meanwhile, and what is
    /// wrong with it is for the first request to report.
    async fn start(config: ServeConfig, evidence: Arc<EvidenceClient>) -> Result<Self> {
        let environment = config.options.environment;
        let upstream = Upstream::new(&config.options, &config.upstream, Arc::clone(&evidence))?;
        let deadline = Instant::now() + evidence.network().patient(SETUP_BUDGET);
        // The evidence goes first, so that the connection waits for it and does not ask too.
        let (loaded, ()) =
            tokio::join!(evidence.refresh(deadline), async { upstream.open_first() });
        loaded?;
        // The evidence's route, so the token endpoint takes the onion address that it named.
        let workload = config
            .options
            .workload_identity
            .clone()
            .map(|identity| Workload::new(environment, identity, evidence.network().clone()))
            .transpose()?
            .map(Renewing::new);
        Ok(Self {
            config,
            evidence,
            upstream,
            workload,
        })
    }
    async fn close(&self, deadline: Instant) {
        self.upstream.close(deadline).await;
    }
}

pub struct EmbeddedEndpoints {
    pub base_url: String,
    pub anthropic_base_url: String,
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
    Ok(original.is_none_or(|old| old.evidence_sha512() != snapshot.evidence_sha512()))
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

/// Listens for applications. Each part of a reply goes to them at once. By default, the system holds
/// a small part back until the application has acknowledged the one before, 40 ms later on Linux.
async fn listen(
    address: SocketAddr,
) -> std::io::Result<impl Listener<Io = TcpStream, Addr = SocketAddr>> {
    let listener = TcpListener::bind(address).await?;
    Ok(listener.tap_io(|connection| {
        let _ = connection.set_nodelay(true);
    }))
}

async fn run(
    mut config: ServeConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
    ready: Option<SyncSender<Result<EmbeddedEndpoints>>>,
) -> Result<()> {
    let initialized = async {
        let listener = listen(config.listen).await?;
        let address = listener.local_addr()?;
        config.listen = address;
        config.expected_host = address.to_string();
        // Boxed, because the whole run would hold the size of its start otherwise.
        let state = Box::pin(ProxyState::new(config)).await?;
        Ok::<_, anyhow::Error>((listener, Arc::new(state)))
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
                anthropic_base_url: state.config.anthropic_base_url(),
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
    /// A call to the gateway that failed, before the request was sent or after.
    const fn gateway(submitted: bool, reason: &'static str, message: String) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            phase: if submitted { "response" } else { "setup" },
            submission: if submitted {
                "execution_unknown"
            } else {
                "not_sent"
            },
            reason,
            message,
        }
    }
    fn evidence(error: &crate::evidence_client::Error) -> Self {
        Self::gateway(false, error.code(), error.to_string())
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
        Self::gateway(submitted, error.code(), error.to_string())
    }
    fn encrypted(error: &encrypted_client::Error) -> Self {
        let submitted = matches!(
            &error,
            encrypted_client::Error::Receipt(_)
                | encrypted_client::Error::Http(
                    encrypted_http::Error::Deadline
                        | encrypted_http::Error::Http(_)
                        | encrypted_http::Error::Response(_)
                        | encrypted_http::Error::Metadata
                        | encrypted_http::Error::Record(_)
                )
        );
        Self::gateway(submitted, error.code(), error.to_string())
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
    // The gateway ignores a read's query, such as the `limit` that Anthropic's SDKs add to a model
    // list, and reads the `beta=true` that they add to a Messages request from their beta methods
    // as no query. The proxy sends neither, since E2EE carries no query.
    if let Some(query) = request.uri().query()
        && !client_path(config, request)
            .is_some_and(|path| is_read(path) || (path == "/v1/messages" && query == "beta=true"))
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
                "refresh requires POST and no Origin header",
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
    // A read is a GET; every other supported path takes a POST.
    let method = if is_read(&path) {
        Method::GET
    } else if matches!(
        path.as_str(),
        "/v1/chat/completions"
            | "/v1/responses"
            | "/v1/messages"
            | "/v1/policies/validate"
            | "/v1/policies/simulate"
            | "/v1/key/options"
    ) {
        Method::POST
    } else {
        return Err(Failure::before(
            StatusCode::NOT_FOUND,
            "unsupported_path",
            "this path is not supported. Use chat completions, responses, messages, policy \
             validation, routing simulation, a key's limits or the catalog",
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
                "this path requires GET"
            } else {
                "this path requires POST"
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
                "timed out reading the request body",
            )
        })?
        .map_err(|_| {
            Failure::before(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_body",
                "the request body is too large or was interrupted",
            )
        })?;
    remove_local_request_headers(&mut parts.headers);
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
    let body = if opens_encrypted_parts(path) {
        add_encryption_keys(&state.config, &mut parts.headers, body).await?
    } else {
        body
    };
    let request = Request::from_parts(parts, body);
    let send = |request| async move {
        match &state.upstream {
            Upstream::Tls(client) => client
                .send(request, deadline)
                .await
                .map_err(|error| Failure::native(&error)),
            Upstream::E2ee(client) => client
                .send(request, deadline)
                .await
                .map_err(|error| Failure::encrypted(&error)),
        }
    };
    let response = match &state.workload {
        Some(workload) => send_as_workload(workload, request, send).await?,
        None => send(request).await?,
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
                    "timed out waiting for the response. The request may have run",
                )),
                None,
            )),
        }
    }));
    Ok(Response::from_parts(parts, body))
}

/// Sends the request with the workload's access token, and once more with another token when the
/// gateway refuses the first. The gateway checks the credential before anything else, so a request
/// that it answers with 401 did nothing.
async fn send_as_workload<F: Future<Output = Result<Response<Body>, Failure>>>(
    workload: &Arc<Renewing>,
    mut request: Request<Bytes>,
    send: impl Fn(Request<Bytes>) -> F,
) -> Result<Response<Body>, Failure> {
    let token = workload.token().await.map_err(|error| {
        Failure::before(StatusCode::BAD_GATEWAY, "credential", error.to_string())
    })?;
    set_credential(request.headers_mut(), &token)?;
    let response = send(request.clone()).await?;
    if response.status() != StatusCode::UNAUTHORIZED {
        return Ok(response);
    }
    let Some(token) = workload.replacement(&token).await else {
        return Ok(response);
    };
    drop(response);
    set_credential(request.headers_mut(), &token)?;
    send(request).await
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
/// Replaces the client's API key with `credential`, so a client needs none of its own. The key
/// goes in `Authorization`, and every other header that the gateway reads a key from goes, since
/// the gateway refuses two different keys.
fn set_credential(headers: &mut HeaderMap, credential: &str) -> Result<(), Failure> {
    let mut value = HeaderValue::from_str(&Zeroizing::new(format!("Bearer {credential}")))
        .map_err(|_| {
            Failure::before(
                StatusCode::BAD_GATEWAY,
                "credential",
                "the access token has characters that an HTTP header cannot have",
            )
        })?;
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

/// Adds `encryption_keys` to a request that sends none: the transport's keys, with the saved keys
/// of the organization whose API key the request sends. It reads the saved keys only for a body
/// that takes them.
async fn add_encryption_keys(
    config: &ServeConfig,
    headers: &mut HeaderMap,
    body: Bytes,
) -> Result<Bytes, Failure> {
    let saved = config
        .saved_keys
        .as_ref()
        .zip(api_key_organization(headers));
    if saved.is_none() && config.encryption_keys.is_none() {
        return Ok(body);
    }
    let Some(object) = keyless(headers, &body) else {
        return Ok(body);
    };
    let member = match saved {
        Some((saved, organization)) => {
            saved
                .member(&config.options.encryption_keys, organization)
                .await?
        }
        None => config.encryption_keys.clone(),
    };
    Ok(member.map_or(body, |member| with_keys(headers, &object, &member)))
}

/// Adds the transport's `encryption_keys` to a JSON object that has none, as
/// [`add_encryption_keys`] does without saved keys.
#[cfg(test)]
fn with_encryption_keys(headers: &mut HeaderMap, body: Bytes, member: &str) -> Bytes {
    keyless(headers, &body).map_or(body, |object| with_keys(headers, &object, member))
}

/// A JSON object without `encryption_keys` of its own, decoded from a coding that the gateway
/// accepts.
struct Keyless {
    body: Bytes,
    /// Where the object opens.
    open: usize,
    /// Whether it has members.
    any: bool,
}

/// The body as a JSON object that can take `encryption_keys`, after decoding a body that the
/// client compressed in a way that the gateway accepts, or `None` for a body that sends its own,
/// is no JSON object or cannot be decoded. Such a body goes as the client sent it, so the gateway
/// answers for it. It reads only the member names, so the rest of the body keeps the client's
/// bytes.
fn keyless(headers: &HeaderMap, body: &Bytes) -> Option<Keyless> {
    let mut codings = headers.get_all(header::CONTENT_ENCODING).iter();
    let body = match (codings.next(), codings.next()) {
        (None, _) => body.clone(),
        (Some(coding), None) => coding
            .to_str()
            .ok()
            .and_then(|coding| decoded(&coding.trim().to_ascii_lowercase(), body))?
            .into(),
        // The gateway refuses more than one coding.
        _ => return None,
    };
    let members = serde_json::from_slice::<Members>(&body).ok()?;
    let open = body.iter().position(|byte| *byte == b'{')?;
    (!members.keys).then_some(Keyless {
        body,
        open,
        any: members.any,
    })
}

/// The object with `member` first. It goes uncompressed.
fn with_keys(headers: &mut HeaderMap, object: &Keyless, member: &str) -> Bytes {
    let Keyless { body, open, any } = object;
    let mut joined = Vec::with_capacity(body.len() + member.len() + 1);
    joined.extend_from_slice(&body[..=*open]);
    joined.extend_from_slice(member.as_bytes());
    if *any {
        joined.push(b',');
    }
    joined.extend_from_slice(&body[open + 1..]);
    headers.remove(header::CONTENT_ENCODING);
    joined.into()
}

/// The organization of the Stogas API key that the request sends, from the key's payload: the
/// headers that the gateway reads a key from, in its order. The gateway checks the key, so a key
/// that names another organization only gets that organization's keys sent to the gateway, which
/// then refuses the key.
fn api_key_organization(headers: &HeaderMap) -> Option<String> {
    const PREFIX: &str = "sk_stogas_v1_";
    // The format version, then the key's ID, then its organization's.
    const ORGANIZATION: std::ops::Range<usize> = 20..36;
    const LENGTH: usize = 108;
    let key = ["authorization", "api-key", "x-api-key", "x-goog-api-key"]
        .iter()
        .find_map(|name| {
            let value = headers.get(*name)?.to_str().ok()?.trim();
            if *name != "authorization" {
                return Some(value);
            }
            let (scheme, token) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        })?;
    let payload = Zeroizing::new(URL_SAFE_NO_PAD.decode(key.strip_prefix(PREFIX)?).ok()?);
    if payload.len() != LENGTH || payload[..4] != [0, 0, 0, 1] {
        return None;
    }
    let organization = &payload[ORGANIZATION];
    if organization.iter().all(|byte| *byte == 0) {
        return None;
    }
    let hex = hex::encode(organization);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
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
