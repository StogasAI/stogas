use super::*;
use axum::{Router, body::to_bytes, http::Version, routing::post};
use sha2::{Digest as _, Sha512};
use std::{sync::atomic::AtomicUsize, time::Duration};
use stogas_core::{authority::Environment, channel::setup::PendingSetup};
use tokio::{sync::Notify, task::JoinSet};

mod clients;

#[path = "../../../../tests/support/channel.rs"]
mod channel_fixture;

// These tests exercise HTTP carriage against the real server implementation.
// Independent primitive and wire interoperability lives in the core/Go suites.
// sntrup1277 is very slow in a build that counts coverage, and some tests have
// deadlines, so the key exchange is one without it.
pub fn session() -> (channel::ClientSession, channel::ServerSession) {
    channel_fixture::session(channel::KeyExchange::MlKem1024P384)
}

pub type SharedServer = Arc<std::sync::Mutex<channel::ServerSession>>;

pub fn shared(server: channel::ServerSession) -> SharedServer {
    Arc::new(std::sync::Mutex::new(server))
}

pub struct Records {
    session: SharedServer,
    number: u64,
    reader: Option<channel::ServerReader>,
    writer: Option<channel::ServerWriter>,
}
impl Records {
    pub(crate) fn new(session: &SharedServer, number: u64) -> Self {
        Self {
            session: Arc::clone(session),
            number,
            reader: None,
            writer: None,
        }
    }
    pub(crate) fn seal(&mut self, kind: Kind, content: &[u8]) -> Vec<u8> {
        self.writer.as_mut().unwrap().seal(kind, content).unwrap()
    }
    pub(crate) fn open(&mut self, record: &[u8]) -> (Kind, Vec<u8>) {
        let mut encoded = record.to_vec();
        if let Some(reader) = self.reader.as_mut() {
            let (kind, plain) = reader.open(&mut encoded).unwrap();
            (kind, plain.to_vec())
        } else {
            let (reader, writer, plain) = self
                .session
                .lock()
                .unwrap()
                .accept_start(self.number, &mut encoded, 0)
                .unwrap();
            self.reader = Some(reader);
            self.writer = Some(writer);
            (Kind::Metadata, plain.to_vec())
        }
    }
    fn from_request(session: &SharedServer, wire: &[u8]) -> Self {
        let mut records = Self::new(
            session,
            u64::from_be_bytes(wire[38..46].try_into().unwrap()),
        );
        let size = channel::record_size(&wire[46..50]).unwrap();
        records.open(&wire[46..46 + size]);
        records
    }
}

/// Trusts no certificate. The fixture servers use plain HTTP on loopback.
fn tls() -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth()
}
/// The SDK's own carriage.
fn http() -> Carriage {
    Carriage::new(HttpsClient::new(crate::network::Network::direct(), tls()))
}
/// An application's own HTTP client, which calls the local fixtures.
fn caller() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
pub struct Server {
    pub(crate) endpoint: Url,
    task: tokio::task::JoinHandle<()>,
}
impl Server {
    pub(crate) async fn new(app: Router) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!(
            "http://{}/v1/session",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        Self {
            endpoint,
            task: tokio::spawn(async move {
                let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
                axum::serve(listener, app).await.unwrap();
            }),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An evidence client that holds `evidence`, signed under the recorded hardware session's root,
/// as its snapshot. Its origin answers only this first download.
#[cfg(feature = "staging")]
pub async fn evidence_client(
    evidence: &Value,
) -> (
    Arc<crate::evidence_client::EvidenceClient>,
    Arc<stogas_core::evidence::Snapshot>,
) {
    use axum::routing::get;
    let evidence = serde_json::to_vec(evidence).unwrap();
    let origin = Server::new(Router::new().route(
        "/evidence",
        get(move || {
            let evidence = evidence.clone();
            async move { evidence }
        }),
    ))
    .await;
    let endpoint = origin.endpoint.join("/evidence").unwrap();
    let client = Arc::new(
        crate::evidence_client::EvidenceClient::from_parts(
            HttpsClient::public(crate::network::Network::direct()).unwrap(),
            [endpoint.clone(), endpoint],
            Environment::Staging,
            serde_json::from_value(hardware_fixture()["root"].clone()).unwrap(),
        )
        .unwrap(),
    );
    let snapshot = client.refresh(deadline()).await.unwrap();
    (client, snapshot)
}

#[cfg(feature = "staging")]
fn hardware_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap()
}

/// The recorded hardware session: an evidence client holding the fixture's snapshot, and the
/// session that snapshot appraised. Requests check their session against current evidence.
#[cfg(feature = "staging")]
pub async fn hardware_session() -> (
    Arc<crate::evidence_client::EvidenceClient>,
    Arc<stogas_core::evidence::Snapshot>,
    Arc<stogas_core::evidence::VerifiedSession>,
) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let fixture = hardware_fixture();
    let (evidence, snapshot) = evidence_client(&fixture["evidence"]).await;
    let session = snapshot
        .verify_native_certificate(
            &URL_SAFE_NO_PAD
                .decode(fixture["certificate"].as_str().unwrap())
                .unwrap(),
            hex::decode(fixture["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            fixture["verified_at_ms"].as_i64().unwrap(),
        )
        .unwrap();
    (evidence, snapshot, Arc::new(session))
}

#[tokio::test]
async fn acknowledged_response_waits_for_provider_status_and_preserves_retry_headers() {
    for (status, refused) in [(200, false), (429, false), (503, false), (503, true)] {
        let (session, server) = session();
        let server = shared(server);
        let provider = Arc::new(Notify::new());
        let acknowledged = Arc::new(Notify::new());
        let (waiting, sent) = (Arc::clone(&provider), Arc::clone(&acknowledged));
        let server = Server::new(Router::new().route(
            "/v1/session",
            post(move |request: Request<Body>| {
                let (waiting, sent) = (Arc::clone(&waiting), Arc::clone(&sent));
                async move {
                    let wire = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();
                    let mut records = Records::from_request(&server, &wire);
                    let ack = records.seal(Kind::Padding, &[]);
                    let metadata = serde_json::to_vec(&json!({
                        "status": status,
                        "refused": refused,
                        "headers": {"content-type": "application/json", "retry-after": "7", "x-should-retry": "false", "cache-control": "no-store", "x-request-id": "01a2624f-4401-720f-ad6e-f2c93855ba3f"}
                    })).unwrap();
                    let (output, receiver) = tokio::sync::mpsc::channel(1);
                    tokio::spawn(async move {
                        output.send(Ok::<_, std::io::Error>(ack)).await.unwrap();
                        sent.notify_one();
                        waiting.notified().await;
                        for (kind, bytes) in [
                            (Kind::Padding, &[][..]),
                            (Kind::Metadata, metadata.as_slice()),
                            (Kind::Data, br#"{"message":"provider result"}"#.as_slice()),
                            (Kind::Finished, &[][..]),
                        ] {
                            output.send(Ok(records.seal(kind, bytes))).await.unwrap();
                        }
                    });
                    Response::builder().header(header::CONTENT_TYPE, CONTENT_TYPE)
                        .body(Body::from_stream(stream::unfold(receiver, |mut receiver| async {
                            receiver.recv().await.map(|item| (item, receiver))
                        }))).unwrap()
                }
            }),
        )).await;
        let endpoint = server.endpoint.clone();
        let exchange = session.request().unwrap();
        let mut sending = tokio::spawn(async move {
            send(
                &http(),
                endpoint,
                "owner",
                exchange,
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .body(Bytes::from_static(br#"{"stream":true}"#))
                    .unwrap(),
                deadline(),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), acknowledged.notified())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut sending)
                .await
                .is_err(),
            "an acknowledgement must not expose an HTTP status"
        );
        provider.notify_one();
        let response = sending.await.unwrap().unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.extensions().get::<Refused>().is_some(), refused);
        assert_eq!(response.headers()[header::RETRY_AFTER], "7");
        assert_eq!(response.headers()["x-should-retry"], "false");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()["x-request-id"],
            "01a2624f-4401-720f-ad6e-f2c93855ba3f"
        );
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            br#"{"message":"provider result"}"#.as_slice()
        );
    }
}

#[tokio::test]
async fn binary_upload_streams_bounded_records_and_authenticates_fragmented_response() {
    let (session, server) = session();
    let id = *session.id();
    let server = shared(server);
    let request_body = Bytes::from(vec![33; 3 * MAX_RECORD_PLAINTEXT + 13]);
    let expected = request_body.clone();
    let app = Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| {
            let expected = expected.clone();
            async move {
                assert_eq!(request.headers()["stogas-node-id"], "owner");
                assert!(!request.headers().contains_key("authorization"));
                let wire = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();
                assert_eq!(&wire[..6], b"STGS\x01\x03");
                assert_eq!(&wire[6..38], &id);
                assert_eq!(&wire[38..46], &0_u64.to_be_bytes());
                let mut records = Records::new(&server, 0);
                let mut input = &wire[46..];
                let mut data = Vec::new();
                let mut kinds = Vec::new();
                while !input.is_empty() {
                    let length = channel::record_size(&input[..4]).unwrap();
                    let (kind, bytes) = records.open(&input[..length]);
                    kinds.push(kind);
                    match kind {
                        Kind::Metadata => {
                            let value: Value = serde_json::from_slice(&bytes).unwrap();
                            assert_eq!(value["headers"]["authorization"], "Bearer inside");
                            assert_eq!(value["path"], "/v1/chat/completions");
                            assert!(value["headers"].get("content-length").is_none());
                        }
                        Kind::Data => data.extend_from_slice(&bytes),
                        Kind::Finished => assert_eq!(bytes, b""),
                        Kind::Padding => panic!("unexpected padding of an upload"),
                    }
                    input = &input[length..];
                }
                assert_eq!(data, expected);
                assert_eq!(
                    kinds,
                    [
                        Kind::Metadata,
                        Kind::Data,
                        Kind::Data,
                        Kind::Data,
                        Kind::Data,
                        Kind::Finished
                    ]
                );
                let wire = [
                    records.seal(Kind::Padding, &[]),
                    records.seal(
                        Kind::Metadata,
                        br#"{"status":200,"headers":{"Content-Type":"text/plain"}}"#,
                    ),
                    records.seal(Kind::Data, b"verified content"),
                    records.seal(Kind::Finished, &[]),
                ]
                .concat();
                Response::builder()
                    .header(header::CONTENT_TYPE, CONTENT_TYPE)
                    .body(Body::from_stream(stream::iter(wire.into_iter().map(
                        |byte| Ok::<_, std::io::Error>(Bytes::from(vec![byte])),
                    ))))
                    .unwrap()
            }
        }),
    );
    let server = Server::new(app).await;
    let request = Request::post("/v1/chat/completions")
        .header("authorization", "Bearer inside")
        .header("content-length", request_body.len())
        .body(request_body)
        .unwrap();
    let response = send(
        &http(),
        server.endpoint.clone(),
        "owner",
        session.request().unwrap(),
        request,
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain");
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        "verified content"
    );
}

#[tokio::test]
async fn short_requests_have_one_size_whatever_they_ask_and_of_which_api() {
    let (session, server) = session();
    let server = shared(server);
    let sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let arrived = Arc::clone(&sizes);
    let server = Server::new(Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| {
            let (server, arrived) = (Arc::clone(&server), Arc::clone(&arrived));
            async move {
                assert!(!request.headers().contains_key(header::CONTENT_LENGTH));
                let wire = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();
                arrived.lock().unwrap().push(wire.len());
                let mut records = Records::from_request(&server, &wire);
                let wire = [
                    records.seal(Kind::Metadata, br#"{"status":200,"headers":{}}"#),
                    records.seal(Kind::Finished, &[]),
                ]
                .concat();
                Response::builder()
                    .header(header::CONTENT_TYPE, CONTENT_TYPE)
                    .body(Body::from(wire))
                    .unwrap()
            }
        }),
    ))
    .await;
    let http = http();
    for (path, length) in [
        ("/v1/responses", 1),
        ("/v1/chat/completions", 1_000),
        ("/v1/messages", 4_096),
        ("/v1/responses", 4_097),
    ] {
        let request = Request::post(path)
            .header("authorization", "Bearer inside")
            .body(Bytes::from(vec![b'a'; length]))
            .unwrap();
        let exchange = session.request().unwrap();
        let endpoint = server.endpoint.clone();
        let response = send(&http, endpoint, "owner", exchange, request, deadline())
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let sizes = sizes.lock().unwrap();
    assert_eq!(sizes[1..], [sizes[0], sizes[0], sizes[0] + 4_096]);
}

/// Holds every request until `release` lets it finish, and counts what arrived.
#[derive(Clone)]
struct Held {
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    release: Arc<tokio::sync::Semaphore>,
}
impl Held {
    fn new() -> Self {
        Self {
            connections: Arc::default(),
            requests: Arc::default(),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }
    async fn arrive(&self) {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.release.acquire().await.unwrap().forget();
    }
    /// Sends one request, then `count` more at once, and returns once all of them wait at the
    /// server.
    async fn fill(
        &self,
        carriage: &Arc<Carriage>,
        endpoint: &Url,
        count: usize,
    ) -> JoinSet<Version> {
        let request = || {
            let (carriage, endpoint) = (Arc::clone(carriage), endpoint.clone());
            async move {
                let (http, _under_way) = carriage.client();
                let response =
                    http.fetch(Method::POST, &endpoint, HeaderMap::new(), https::empty());
                let response = response.await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                response.version()
            }
        };
        let before = self.requests.load(Ordering::SeqCst);
        self.release.add_permits(1);
        request().await;
        let mut running = JoinSet::new();
        for _ in 0..count {
            running.spawn(request());
        }
        let arrived = || self.requests.load(Ordering::SeqCst) - before - 1;
        let waited = tokio::time::timeout(Duration::from_secs(20), async {
            while arrived() < count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        assert!(
            waited.await.is_ok() && arrived() == count,
            "{} of {count} requests arrived at once, over {} connections",
            arrived(),
            self.connections.load(Ordering::SeqCst)
        );
        running
    }
    /// Lets `running` finish and returns the one HTTP version that they used.
    async fn finish(&self, running: JoinSet<Version>) -> Version {
        self.release.add_permits(running.len());
        let versions = running.join_all().await;
        assert!(versions.iter().all(|version| *version == versions[0]));
        versions[0]
    }
    /// Serves over TLS with the lowest limit that RFC 9113 recommends, for as long as the task
    /// lives.
    async fn serve(&self) -> (Url, Arc<Carriage>, JoinSet<()>) {
        let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("https://{}/v1/session", listener.local_addr().unwrap());
        let held = self.clone();
        let mut serving = JoinSet::new();
        serving.spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, held) = (acceptor.clone(), held.clone());
                held.connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let answer = hyper::service::service_fn(move |request: http::Request<_>| {
                        let held = held.clone();
                        async move {
                            http_body_util::BodyExt::collect(request.into_body()).await?;
                            held.arrive().await;
                            Ok::<_, hyper::Error>(Response::new(https::empty()))
                        }
                    });
                    let mut server = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    server.http2().max_concurrent_streams(100);
                    let _ = server
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), answer)
                        .await;
                });
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(key.cert.der().clone()).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let http = HttpsClient::new(crate::network::Network::direct(), tls);
        let carriage = Arc::new(Carriage::new(http));
        (Url::parse(&endpoint).unwrap(), carriage, serving)
    }
}

#[tokio::test]
async fn requests_past_the_limit_of_one_http2_connection_open_another() {
    let held = Held::new();
    let (endpoint, carriage, _serving) = held.serve().await;
    let running = held.fill(&carriage, &endpoint, 250).await;
    // The requests that started at once opened no more connections than they needed.
    assert_eq!(held.connections.load(Ordering::SeqCst), 3);
    assert_eq!(held.finish(running).await, Version::HTTP_2);
    // The first connection takes the next requests, so the others go idle.
    let (client, _under_way) = carriage.client();
    let first = &carriage.0.lock().unwrap()[0];
    assert!(Arc::ptr_eq(client.pulse(), first.pulse()));
}

#[tokio::test]
async fn an_http1_server_gets_a_connection_for_each_request_from_one_client() {
    let held = Held::new();
    let server = held.clone();
    let server = Server::new(Router::new().route(
        "/v1/session",
        post(move || {
            let server = server.clone();
            async move { server.arrive().await }
        }),
    ))
    .await;
    let carriage = Arc::new(http());
    let running = held.fill(&carriage, &server.endpoint, 250).await;
    assert_eq!(carriage.0.lock().unwrap().len(), 1);
    assert_eq!(held.finish(running).await, Version::HTTP_11);
}

/// An HTTP/1.1 connection carries the next request only after the end of this one, so the rest of a
/// refused upload would hold it for nothing.
#[tokio::test]
async fn a_complete_reply_ends_the_rest_of_its_upload() {
    use futures_util::StreamExt as _;
    const UPLOAD: usize = 32 << 20;
    let (session, server) = session();
    let server = shared(server);
    let received = Arc::new(AtomicUsize::new(0));
    let total = Arc::clone(&received);
    let server = Server::new(Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| async move {
            let mut upload = request.into_body().into_data_stream();
            let mut start = Vec::new();
            while start.len() < 50
                || start.len() < 46 + channel::record_size(&start[46..50]).unwrap()
            {
                start.extend(upload.next().await.unwrap().unwrap());
            }
            let mut records = Records::from_request(&server, &start);
            let reply = [
                records.seal(Kind::Metadata, br#"{"status":429,"headers":{}}"#),
                records.seal(Kind::Data, b"refused"),
                records.seal(Kind::Finished, &[]),
            ]
            .concat();
            let end = async move {
                let mut bytes = start.len();
                while let Some(piece) = upload.next().await {
                    bytes += piece.expect("the client broke its upload off").len();
                }
                total.store(bytes, Ordering::SeqCst);
                Ok::<_, std::io::Error>(Bytes::new())
            };
            Response::builder()
                .header(header::CONTENT_TYPE, CONTENT_TYPE)
                .body(Body::from_stream(
                    stream::once(async { Ok(Bytes::from(reply)) }).chain(stream::once(end)),
                ))
                .unwrap()
        }),
    ))
    .await;
    let request = Request::post("/v1/responses")
        .body(Bytes::from(vec![0; UPLOAD]))
        .unwrap();
    let exchange = session.request().unwrap();
    let endpoint = server.endpoint.clone();
    let response = send(&http(), endpoint, "owner", exchange, request, deadline())
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        "refused"
    );
    let received = received.load(Ordering::SeqCst);
    assert!(
        0 < received && received < UPLOAD,
        "{received} bytes arrived"
    );
}

#[tokio::test]
async fn failures_never_return_successful_eof_or_repeat_submission() {
    for case in [
        "truncated",
        "trailing",
        "tag",
        "metadata",
        "empty-body",
        "outer-429",
        "outer-503",
        "outer-type",
        "stall",
    ] {
        let (session, server) = session();
        let server = shared(server);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let status = match case {
            "outer-429" => StatusCode::TOO_MANY_REQUESTS,
            "outer-503" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::OK,
        };
        let app = Router::new().route(
            "/v1/session",
            post(move |request: Request<Body>| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    let incoming = to_bytes(request.into_body(), 65536).await.unwrap();
                    let mut records = Records::from_request(&server, &incoming);
                    let metadata: &[u8] = match case {
                        "metadata" => br#"{"status":200,"headers":{"content-type":1}}"#,
                        "empty-body" => br#"{"status":204,"headers":{}}"#,
                        _ => br#"{"status":200,"headers":{}}"#,
                    };
                    let mut wire = records.seal(Kind::Metadata, metadata);
                    wire.extend(records.seal(Kind::Data, b"content"));
                    if case != "truncated" {
                        wire.extend(records.seal(Kind::Finished, &[]));
                    }
                    if case == "trailing" {
                        wire.push(0);
                    }
                    if case == "tag" {
                        *wire.last_mut().unwrap() ^= 1;
                    }
                    let body = if case == "stall" {
                        use futures_util::StreamExt as _;
                        Body::from_stream(
                            stream::once(async { Ok::<_, std::io::Error>(Bytes::from(wire)) })
                                .chain(stream::pending()),
                        )
                    } else {
                        Body::from(wire)
                    };
                    Response::builder()
                        .status(status)
                        .header(
                            header::CONTENT_TYPE,
                            if case == "outer-type" {
                                "text/html"
                            } else {
                                CONTENT_TYPE
                            },
                        )
                        .body(body)
                        .unwrap()
                }
            }),
        );
        let server = Server::new(app).await;
        let request = Request::post("/v1/responses")
            .body(Bytes::from_static(b"{}"))
            .unwrap();
        let limit = deadline();
        let result = send(
            &http(),
            server.endpoint.clone(),
            "owner",
            session.request().unwrap(),
            request,
            limit,
        )
        .await;
        if case == "stall" {
            let response = result.expect("stalled body must return metadata before the deadline");
            // Start the deadline check only after TCP submission and metadata arrive.
            tokio::time::pause();
            tokio::time::advance(limit - Instant::now() + Duration::from_millis(1)).await;
            assert!(to_bytes(response.into_body(), 1024).await.is_err());
            tokio::time::resume();
        } else if case.starts_with("outer-") {
            let refused = matches!(result, Err(Error::Response(got)) if got == status);
            assert!(refused, "case {case}");
        } else if let Ok(response) = result {
            assert!(
                to_bytes(response.into_body(), 1024).await.is_err(),
                "case {case}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "case {case}");
    }
}

#[test]
fn metadata_rejects_transport_overrides_and_unsupported_paths_before_submission() {
    for (method, path, headers) in [
        ("GET", "/v1/responses", vec![]),
        ("POST", "/v1/responses?query=x", vec![]),
        ("POST", "/v1/files", vec![]),
        ("POST", "/v1/responses", vec![("stogas-node-id", "forged")]),
        (
            "POST",
            "/v1/responses",
            vec![("authorization", "a"), ("authorization", "b")],
        ),
    ] {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        assert!(request_metadata(&request.body(Bytes::new()).unwrap()).is_err());
    }
    // A read is a GET without content.
    let part = format!("/v1/catalog/parts/{}", "0a".repeat(64));
    for path in [
        "/v1/key/limits",
        "/v1/catalog",
        "/v1/models",
        "/v1/models/provider%3Aopenai%20gpt-5.5",
        part.as_str(),
    ] {
        let read = |method: &str, body: &'static [u8]| {
            let request = Request::builder().method(method).uri(path);
            request_metadata(&request.body(Bytes::from_static(body)).unwrap())
        };
        assert!(read("GET", b"").is_ok());
        assert!(read("GET", b"{}").is_err());
        assert!(read("POST", b"").is_err());
    }
    for path in [
        "/v1/models/".to_owned(),
        "/v1/catalog/parts/".to_owned(),
        format!("/v1/catalog/parts/{}", "0A".repeat(64)),
        format!("/v1/catalog/parts/{}", "0a".repeat(32)),
    ] {
        let request = Request::builder().method("GET").uri(path);
        assert!(request_metadata(&request.body(Bytes::new()).unwrap()).is_err());
    }
    for metadata in [
        br#"{"status":100,"headers":{}}"#.as_slice(),
        br#"{"status":200,"headers":{"Content-Type":"a","content-type":"b"}}"#,
        br#"{"status":200,"headers":{},"extra":true}"#,
        br#"{"status":503,"headers":{},"refused":"true"}"#,
        br#"{"status":503,"headers":{},"refused":null}"#,
        br#"{"status":503,"headers":{},"closing":true}"#,
    ] {
        assert!(response_metadata(metadata).is_err());
    }
    // A header that the client does not know stays out, so a gateway can add one without breaking
    // the clients that came before it.
    let metadata = response_metadata(
        br#"{"status":200,"headers":{"Content-Type":"application/json","X-Added-Later":"1","not a name":"2"}}"#,
    )
    .unwrap();
    assert_eq!(metadata.headers.len(), 1);
    assert_eq!(metadata.headers["content-type"], "application/json");
    // The client's own HTTP library decodes a compressed answer, so it learns of the encoding.
    let metadata =
        response_metadata(br#"{"status":200,"headers":{"Content-Encoding":"gzip"}}"#).unwrap();
    assert_eq!(metadata.headers["content-encoding"], "gzip");
}

// External client serializers use this test-only HTTP bridge. Production clients
// always call complete_verified; this fixture pins synthetic boot bytes instead.
async fn client_fixture_proxy<F, Fut>(acquire: F, endpoint: Url, node_id: String) -> Server
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<channel::ClientRequest, Response<Body>>> + Send,
{
    let http = Arc::new(http());
    let mut capability = [0_u8; 32];
    getrandom::fill(&mut capability).unwrap();
    let prefix = format!("/{}", hex::encode(capability));
    let route = format!("{prefix}/{{*path}}");
    let app = Router::new().route(
        &route,
        axum::routing::any(move |request: Request<Body>| {
            let acquire = acquire.clone();
            let endpoint = endpoint.clone();
            let node_id = node_id.clone();
            let http = Arc::clone(&http);
            let prefix = prefix.clone();
            async move {
                let (mut parts, body) = request.into_parts();
                parts.uri = parts
                    .uri
                    .path()
                    .strip_prefix(&prefix)
                    .unwrap()
                    .parse()
                    .unwrap();
                for name in [header::HOST, header::CONNECTION, header::TRANSFER_ENCODING] {
                    parts.headers.remove(name);
                }
                let bytes = to_bytes(body, MAX_REQUEST_BYTES).await.unwrap();
                let exchange = match acquire().await {
                    Ok(exchange) => exchange,
                    Err(response) => return response,
                };
                send(
                    &http,
                    endpoint,
                    &node_id,
                    exchange,
                    Request::from_parts(parts, bytes),
                    Instant::now() + Duration::from_mins(1),
                )
                .await
                .unwrap_or_else(|_| {
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"error":{"message":"encrypted transport failed","type":"transport_error"}}"#))
                        .unwrap()
                })
            }
        }),
    );
    let mut server = Server::new(app).await;
    server
        .endpoint
        .set_path(&format!("{}/v1", route.trim_end_matches("/{*path}")));
    server
}

async fn client_fixture_request(
    endpoint: Url,
    fixture: Value,
) -> Result<channel::ClientRequest, Response<Body>> {
    let mut pending =
        PendingSetup::new(Environment::Production, channel::KeyExchange::MlKem1024P384).unwrap();
    let response = caller()
        .post(endpoint.clone())
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .body(pending.hello().to_vec())
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap();
    if response.status() != StatusCode::OK {
        let status = response.status();
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        let body = response.bytes().await.unwrap();
        let mut response = Response::builder().status(status);
        if let Some(content_type) = content_type {
            response = response.header(header::CONTENT_TYPE, content_type);
        }
        return Err(response.body(Body::from(body)).unwrap());
    }
    let response = response.bytes().await.unwrap();
    assert!(response.len() <= channel::KeyExchange::MlKem1024P384.max_server_setup_bytes());
    let session = pending
        .complete(&response, |evidence| {
            assert_eq!(
                hex::encode(Sha512::digest(evidence.boot_document)),
                fixture["document_sha512"]
            );
            assert_eq!(evidence.boot_inclusion, b"{}");
            Ok(())
        })
        .unwrap();
    Ok(session.request().unwrap())
}

#[tokio::test]
async fn open_source_client_compatibility_proxy() {
    use base64::Engine as _;
    if let Ok(upstream) = std::env::var("STOGAS_E2EE_TEST_UPSTREAM") {
        let endpoint = Url::parse(&upstream).unwrap().join("/v1/session").unwrap();
        assert_eq!(endpoint.scheme(), "http");
        assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
        let fixture: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/node-boot-v1.json"))
                .unwrap();
        let report = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(fixture["record"]["report"].as_str().unwrap())
            .unwrap();
        let node_id =
            stogas_core::attestation::snp_node_id(report[0x140..0x160].try_into().unwrap());
        // Serializer conformance does not own session reuse. Acquire for each request
        // so an idle test bridge cannot retain a server session between long suites.
        let acquire = {
            let endpoint = endpoint.clone();
            move || client_fixture_request(endpoint.clone(), fixture.clone())
        };
        let proxy = client_fixture_proxy(acquire, endpoint, node_id).await;
        println!("STOGAS_E2EE_TEST_BASE_URL={}", proxy.endpoint);
        tokio::task::spawn_blocking(|| {
            use std::io::Read as _;
            std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
        })
        .await
        .unwrap();
        drop(proxy);
        return;
    }

    // Exercise real encrypted carriage and capability routing without the external
    // Go fixture; an ordinary test run must not silently skip this test.
    let (session, server) = session();
    let server = shared(server);
    let peer = Server::new(Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| async move {
            let wire = to_bytes(request.into_body(), 65536).await.unwrap();
            let mut request_records = Records::new(
                &server,
                u64::from_be_bytes(wire[38..46].try_into().unwrap()),
            );
            let size = channel::record_size(&wire[46..50]).unwrap();
            let (kind, metadata) = request_records.open(&wire[46..46 + size]);
            assert_eq!(kind, Kind::Metadata);
            let metadata: Value = serde_json::from_slice(&metadata).unwrap();
            assert_eq!(metadata["headers"]["authorization"], "Bearer fixture");
            assert!(metadata["headers"].get("host").is_none());
            let mut records = request_records;
            // The answer names the path that arrived.
            let path = serde_json::to_vec(&metadata["path"]).unwrap();
            Response::builder()
                .header(header::CONTENT_TYPE, CONTENT_TYPE)
                .body(Body::from(
                    [
                        records.seal(
                            Kind::Metadata,
                            br#"{"status":200,"headers":{"Content-Type":"application/json"}}"#,
                        ),
                        records.seal(Kind::Data, &path),
                        records.seal(Kind::Finished, &[]),
                    ]
                    .concat(),
                ))
                .unwrap()
        }),
    ))
    .await;
    let session = Arc::new(std::sync::Mutex::new(session));
    let proxy = client_fixture_proxy(
        move || std::future::ready(Ok(session.lock().unwrap().request().unwrap())),
        peer.endpoint.clone(),
        "owner".into(),
    )
    .await;
    for path in ["/v1/chat/completions", "/v1/messages"] {
        let response = caller()
            .post(format!(
                "{}{}",
                proxy.endpoint,
                path.trim_start_matches("/v1")
            ))
            .header(header::AUTHORIZATION, "Bearer fixture")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), format!("\"{path}\""));
    }
    assert_eq!(
        caller()
            .post(proxy.endpoint.join("/v1/chat/completions").unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn sse_that_ends_after_an_error_event_ends_without_a_terminal_event() {
    use http_body_util::BodyExt as _;
    // The gateway ends a stream after a provider's error with the error event and no terminal
    // event. Its finished record proves the end, so the body ends as the gateway sent it.
    for event in [
        b"data: {\"error\":{\"message\":\"overloaded\"}}\n\n".as_slice(),
        b"event: error\ndata: {\"type\":\"error\"}\n\n",
    ] {
        let (session, server) = session();
        let server = shared(server);
        let app = Router::new().route(
            "/v1/session",
            post(move |request: Request<Body>| async move {
                let incoming = to_bytes(request.into_body(), 65536).await.unwrap();
                let mut records = Records::from_request(&server, &incoming);
                let wire = [
                    records.seal(
                        Kind::Metadata,
                        br#"{"status":200,"headers":{"Content-Type":"text/event-stream"}}"#,
                    ),
                    records.seal(Kind::Data, &[b"data: hello\n\n".as_slice(), event].concat()),
                    records.seal(Kind::Finished, &[]),
                ]
                .concat();
                Response::builder()
                    .header(header::CONTENT_TYPE, CONTENT_TYPE)
                    .body(Body::from(wire))
                    .unwrap()
            }),
        );
        let server = Server::new(app).await;
        let response = send(
            &http(),
            server.endpoint.clone(),
            "owner",
            session.request().unwrap(),
            Request::post("/v1/chat/completions")
                .body(Bytes::from_static(b"{}"))
                .unwrap(),
            deadline(),
        )
        .await
        .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, [b"data: hello\n\n".as_slice(), event].concat());
    }
}

#[tokio::test]
async fn sse_terminal_waits_for_authenticated_completion_without_receipt_opt_in() {
    use http_body_util::BodyExt as _;
    for fault in ["none", "truncated", "tag", "trailing", "stall"] {
        let (session, server) = session();
        let server = shared(server);
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let gate = Arc::clone(&release);
        let app = Router::new().route(
            "/v1/session",
            post(move |request: Request<Body>| {
                let gate = Arc::clone(&gate);
                async move {
                    let incoming = to_bytes(request.into_body(), 65536).await.unwrap();
                    let mut records = Records::from_request(&server, &incoming);
                    let initial = [
                        records.seal(
                            Kind::Metadata,
                            br#"{"status":200,"headers":{"Content-Type":"text/event-stream"}}"#,
                        ),
                        records.seal(Kind::Data, b"data: hello\n\ndata: [DONE]\n\n"),
                    ]
                    .concat();
                    let mut terminal = records.seal(Kind::Finished, &[]);
                    if fault == "tag" {
                        *terminal.last_mut().unwrap() ^= 1;
                    }
                    if fault == "truncated" {
                        terminal.clear();
                    }
                    if fault == "trailing" {
                        terminal.push(0);
                    }
                    let body = stream::unfold(Some((initial, terminal, gate)), |state| async {
                        let (initial, terminal, gate) = state?;
                        if !initial.is_empty() {
                            return Some((
                                Ok::<_, std::io::Error>(Bytes::from(initial)),
                                Some((Vec::new(), terminal, gate)),
                            ));
                        }
                        let _permit = gate.acquire().await.unwrap();
                        if terminal.is_empty() {
                            return None;
                        }
                        Some((Ok(Bytes::from(terminal)), None))
                    });
                    Response::builder()
                        .header(header::CONTENT_TYPE, CONTENT_TYPE)
                        .body(Body::from_stream(body))
                        .unwrap()
                }
            }),
        );
        let server = Server::new(app).await;
        let limit = deadline();
        let response = send(
            &http(),
            server.endpoint.clone(),
            "owner",
            session.request().unwrap(),
            Request::post("/v1/chat/completions")
                .body(Bytes::from_static(b"{}"))
                .unwrap(),
            limit,
        )
        .await
        .unwrap();
        let mut body = response.into_body();
        let mut before = Vec::new();
        while !before.ends_with(b"[DONE]") {
            before.extend_from_slice(&body.frame().await.unwrap().unwrap().into_data().unwrap());
        }
        assert_eq!(before, b"data: hello\n\ndata: [DONE]");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), body.frame())
                .await
                .is_err()
        );
        if fault == "stall" {
            // The terminal record never comes, so the deadline ends the body: skip to it.
            tokio::time::pause();
            tokio::time::advance(limit - Instant::now() + Duration::from_millis(1)).await;
        } else {
            release.add_permits(1);
        }
        let completion = body.frame().await.unwrap();
        if fault == "stall" {
            tokio::time::resume();
        }
        if fault == "none" {
            assert_eq!(completion.unwrap().into_data().unwrap(), b"\n\n".as_slice());
            assert!(body.frame().await.is_none());
        } else {
            assert!(
                completion.is_err(),
                "{fault} released a successful terminal event"
            );
        }
    }
}
