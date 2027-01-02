use super::*;
use crate::{
    encrypted_setup::CONTENT_TYPE,
    native_http::{self, Channel},
    native_tls,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Request, Response},
    routing::{get, post},
};
use futures_util::stream;
use hardware::Hardware;
use rustls::{
    ServerConfig, crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024, pki_types::PrivatePkcs8KeyDer,
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    mem::take,
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use stogas_core::attestation::{TLS_EXPORTER_LABEL, evidence::MAX_EVIDENCE_BYTES};
use tokio::{
    io::DuplexStream,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

use crate::encrypted_http::tests::channel_fixture::evidence as synthetic;

#[path = "../../../../tests/support/hardware.rs"]
pub mod hardware;

#[derive(Clone)]
struct Reply {
    body: Bytes,
    etag: &'static str,
    status: StatusCode,
    encoding: Option<&'static str>,
    delay: Duration,
}

/// The two evidence hosts.
struct Origins {
    replies: RwLock<[Reply; 2]>,
    /// What each host serves as the file of any boot.
    boots: RwLock<[Reply; 2]>,
    requests: Mutex<Vec<(usize, Option<String>)>>,
    /// The name of each boot's file that a host was asked for.
    files: Mutex<Vec<(usize, String)>>,
}

pub struct Server {
    state: Arc<Origins>,
    origins: [Url; 2],
    _hosts: JoinSet<()>,
}

async fn evidence_handler(
    State((state, index)): State<(Arc<Origins>, usize)>,
    headers: HeaderMap,
) -> Response<Body> {
    let etag = headers
        .get(IF_NONE_MATCH)
        .map(|v| v.to_str().unwrap().to_owned());
    state.requests.lock().unwrap().push((index, etag));
    let reply = state.replies.read().unwrap()[index].clone();
    answer(reply, &headers).await
}

async fn boot_handler(
    State((state, index)): State<(Arc<Origins>, usize)>,
    Path(file): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    state.files.lock().unwrap().push((index, file));
    let reply = state.boots.read().unwrap()[index].clone();
    answer(reply, &headers).await
}

async fn answer(reply: Reply, headers: &HeaderMap) -> Response<Body> {
    tokio::time::sleep(reply.delay).await;
    if reply.status != StatusCode::OK {
        return Response::builder()
            .status(reply.status)
            .body(Body::empty())
            .unwrap();
    }
    if headers
        .get(IF_NONE_MATCH)
        .is_some_and(|etag| etag == reply.etag)
    {
        Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap()
    } else {
        let mut response = Response::builder()
            .header(ETAG, reply.etag)
            .header("content-length", reply.body.len());
        if let Some(encoding) = reply.encoding {
            assert!(
                headers["accept-encoding"]
                    .to_str()
                    .unwrap()
                    .contains(encoding)
            );
            response = response.header("content-encoding", encoding);
        }
        response.body(Body::from(reply.body)).unwrap()
    }
}

impl Server {
    /// Hosts that have these copies of the evidence, and no boot's file.
    async fn new(replies: [Reply; 2]) -> Self {
        let state = Arc::new(Origins {
            replies: RwLock::new(replies),
            boots: RwLock::new([status(StatusCode::NOT_FOUND), status(StatusCode::NOT_FOUND)]),
            requests: Mutex::default(),
            files: Mutex::default(),
        });
        let mut hosts = JoinSet::new();
        let mut host = async |index| {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = Router::new()
                .route("/evidence", get(evidence_handler))
                .route("/ledger/boots/{file}", get(boot_handler))
                .with_state((Arc::clone(&state), index));
            hosts.spawn(async move { axum::serve(listener, app).await.unwrap() });
            Url::parse(&format!("http://{address}/evidence")).unwrap()
        };
        let origins = [host(0).await, host(1).await];
        Self {
            state,
            origins,
            _hosts: hosts,
        }
    }

    /// Hosts with what a client needs of the recorded gateway: the evidence and its file.
    async fn recorded(hardware: &Hardware) -> Self {
        let server = Self::new(both(reply(hardware.evidence.clone(), "\"recorded\""))).await;
        server.serve_boots(both(boot_file(hardware)));
        server
    }

    fn serve(&self, replies: [Reply; 2]) {
        *self.state.replies.write().unwrap() = replies;
    }

    fn serve_boots(&self, boots: [Reply; 2]) {
        *self.state.boots.write().unwrap() = boots;
    }

    /// Both hosts answer a request for evidence this long after it came.
    pub fn answer_after(&self, delay: Duration) {
        for reply in &mut *self.state.replies.write().unwrap() {
            reply.delay = delay;
        }
    }

    /// Which hosts were asked for a boot's file since the last call.
    fn asked(&self) -> Vec<usize> {
        let files = take(&mut *self.state.files.lock().unwrap());
        files.into_iter().map(|(index, _)| index).collect()
    }

    /// A client of these origins, for the tests that are not about its delays. `NO_PROXY` names the
    /// origins, so it connects to them directly, but with a proxied route's patience: a busy
    /// machine that verifies slowly does not start the replica.
    fn client(&self, root: RootKey) -> Arc<EvidenceClient> {
        let proxy = Some("http://proxy.example.test:3128");
        let network = Network::bypassing(Environment::Staging, proxy, false, "127.0.0.1");
        self.client_over(network.unwrap(), root)
    }

    fn client_over(&self, network: Network, root: RootKey) -> Arc<EvidenceClient> {
        let mut client = EvidenceClient::new(Environment::Staging, root, network, None).unwrap();
        client.origins.clone_from(&self.origins);
        client.clock = recorded_at;
        Arc::new(client)
    }
}

/// The time of the recording, so that no certificate in it expires while it is in use here.
#[allow(
    clippy::unnecessary_wraps,
    reason = "Every clock of the client can fail."
)]
fn recorded_at() -> Result<i64, Error> {
    static AT: LazyLock<i64> = LazyLock::new(|| hardware::load().now);
    Ok(*AT)
}

/// Both origins serving the fixture evidence, or both answering `status` instead, and a client
/// that reads them.
pub async fn serving(status: StatusCode) -> (Server, Arc<EvidenceClient>) {
    let (root, document) = fixture();
    let server = Server::new(both(Reply {
        status,
        ..reply(signed(&document), "\"fixture\"")
    }))
    .await;
    let client = server.client(root);
    (server, client)
}

/// A client that holds `evidence`, whose hosts answer nothing more.
pub async fn holding(evidence: &Value) -> (Arc<EvidenceClient>, Arc<Snapshot>) {
    let server = Server::new(both(reply(hardware::bytes(evidence), "\"held\""))).await;
    let client = server.client_over(Network::direct(), fixture().0);
    let snapshot = client.refresh(deadline()).await.unwrap();
    (client, snapshot)
}

/// That client with the evidence of the recorded gateway, and the gateway's verified session.
pub async fn hardware_session() -> (Arc<EvidenceClient>, Arc<Snapshot>, Arc<VerifiedSession>) {
    let hardware = hardware::load();
    let (client, snapshot) = holding(&hardware.fixture["evidence"]).await;
    let session = hardware.session(&snapshot).unwrap();
    (client, snapshot, Arc::new(session))
}

fn fixture() -> (RootKey, Value) {
    let fixture = hardware::load().fixture;
    (
        serde_json::from_value(fixture["root"].clone()).unwrap(),
        fixture["evidence"]["document"].clone(),
    )
}

/// Attaches the logged proof of the fixture evidence or of an edited variant.
fn signed(document: &Value) -> Vec<u8> {
    let proofs: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/evidence-proofs-v1.json"
    ))
    .unwrap();
    let digest = stogas_core::authority::payload_sha512(document).unwrap();
    let proof = &proofs["proofs"][&digest];
    assert!(
        proof.is_object(),
        "missing logged evidence fixture {digest}"
    );
    serde_json::to_vec(&json!({
        "document": document,
        "signature": proof["signature"],
        "inclusion": proof["inclusion"]
    }))
    .unwrap()
}

fn reply(body: impl Into<Bytes>, etag: &'static str) -> Reply {
    Reply {
        body: body.into(),
        etag,
        status: StatusCode::OK,
        encoding: None,
        delay: Duration::ZERO,
    }
}
fn both(reply: Reply) -> [Reply; 2] {
    [reply.clone(), reply]
}
fn status(status: StatusCode) -> Reply {
    Reply {
        status,
        ..reply(Bytes::new(), "")
    }
}
fn boot_file(hardware: &Hardware) -> Reply {
    let file = hardware::bytes(&hardware.fixture["boot_archive"]);
    compressed_reply(&file, "", "br")
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn compressed_reply(body: &[u8], etag: &'static str, encoding: &'static str) -> Reply {
    use std::io::Write;
    let bytes = match encoding {
        "gzip" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(body).unwrap();
            encoder.finish().unwrap()
        }
        "br" => {
            let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 1, 22);
            encoder.write_all(body).unwrap();
            encoder.into_inner()
        }
        _ => panic!("unsupported test encoding"),
    };
    Reply {
        encoding: Some(encoding),
        ..reply(bytes, etag)
    }
}

#[tokio::test]
async fn compression_cannot_bypass_the_decoded_evidence_limit() {
    let (root, _) = fixture();
    for encoding in ["br", "gzip"] {
        let oversized =
            compressed_reply(&vec![b' '; MAX_INPUT_BYTES + 1], "\"oversized\"", encoding);
        assert!(oversized.body.len() < MAX_INPUT_BYTES);
        let server = Server::new([oversized.clone(), oversized]).await;
        let client = server.client(root.clone());
        assert!(matches!(
            client.refresh(deadline()).await,
            Err(Error::TooLarge)
        ));
        assert!(client.current().unwrap().is_none());
        assert!(
            client
                .acquisition
                .lock()
                .await
                .representations
                .iter()
                .all(Option::is_none)
        );
    }
}

#[tokio::test]
async fn stale_success_falls_through_to_replica_and_etags_never_cross_origins() {
    let (root, mut latest) = fixture();
    let target = stogas_core::authority::payload_sha512(
        &latest["catalogs"].as_array().unwrap().last().unwrap()["document"],
    )
    .unwrap();
    let mut old = latest.clone();
    old["catalogs"].as_array_mut().unwrap().pop();
    latest["revision"] = json!(2);
    let server = Server::new([
        reply(signed(&old), "\"r2-old\""),
        reply(signed(&latest), "\"aws-new\""),
    ])
    .await;
    let client = server.client(root);
    let original = client.refresh(deadline()).await.unwrap();
    assert!(original.catalog(&target).is_none());
    let required = target.clone();
    let updated = client
        .recover(deadline(), move |snapshot| {
            snapshot
                .catalog(&required)
                .ok_or_else(|| stogas_core::authority::Error::NotApproved("catalog").into())
                .map(|_| ())
        })
        .await
        .unwrap();
    assert!(updated.catalog(&target).is_some());
    assert!(original.catalog(&target).is_none());
    client.refresh(deadline()).await.unwrap();
    assert_eq!(
        *server.state.requests.lock().unwrap(),
        vec![
            (0, None),
            (0, Some("\"r2-old\"".into())),
            (1, None),
            (0, Some("\"r2-old\"".into())),
            (1, Some("\"aws-new\"".into())),
        ]
    );
}

#[tokio::test]
async fn a_slow_primary_starts_the_replica_after_the_hedge_delay() {
    let (root, document) = fixture();
    let server = Server::new([
        Reply {
            delay: Duration::from_secs(4),
            ..reply(signed(&document), "\"r2\"")
        },
        reply(signed(&document), "\"aws\""),
    ])
    .await;
    let client = server.client_over(Network::direct(), root);
    let started = Instant::now();
    client.refresh(deadline()).await.unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= HEDGE_DELAY && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    // The replica's answer is cached for its own origin, and the next refresh tries the primary
    // without a conditional header it never received.
    server.state.replies.write().unwrap()[0].delay = Duration::ZERO;
    client.refresh(deadline()).await.unwrap();
    assert_eq!(
        *server.state.requests.lock().unwrap(),
        vec![(0, None), (1, None), (0, None)]
    );
}

#[tokio::test]
async fn concurrent_recovery_shares_success_and_failed_recovery_has_one_cooldown() {
    let (root, document) = fixture();
    let server = Server::new([
        reply(signed(&document), "\"one\""),
        reply(signed(&document), "\"two\""),
    ])
    .await;
    let client = server.client(root);
    let first = client.recover(deadline(), |_| Ok(()));
    let second = client.recover(deadline(), |_| Ok(()));
    let (first, second) = tokio::join!(first, second);
    assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
    assert_eq!(server.state.requests.lock().unwrap().len(), 1);
    let missing = |_: &Snapshot| Err(stogas_core::authority::Error::NotApproved("gateway").into());
    assert!(matches!(
        client.recover(deadline(), missing).await,
        Err(Error::Verification(_))
    ));
    assert_eq!(server.state.requests.lock().unwrap().len(), 3);
    assert!(matches!(
        client.recover(deadline(), missing).await,
        Err(Error::Cooldown)
    ));
    // A different request whose check succeeds keeps using accepted state during cooldown.
    assert!(client.recover(deadline(), |_| Ok(())).await.is_ok());
    assert_eq!(server.state.requests.lock().unwrap().len(), 3);
    // Whoever refreshes explicitly gets an answer at once, whether that fails or not.
    let replies = [StatusCode::SERVICE_UNAVAILABLE; 2].map(|status| Reply {
        status,
        ..reply(Bytes::new(), "")
    });
    let working = std::mem::replace(&mut *server.state.replies.write().unwrap(), replies);
    for sent in [5, 7] {
        assert!(matches!(
            client.refresh(deadline()).await,
            Err(Error::Http(StatusCode::SERVICE_UNAVAILABLE))
        ));
        assert_eq!(server.state.requests.lock().unwrap().len(), sent);
    }
    *server.state.replies.write().unwrap() = working;
    client.refresh(deadline()).await.unwrap();
    assert_eq!(server.state.requests.lock().unwrap().len(), 8);
}

#[tokio::test]
async fn bad_or_oversized_delivery_preserves_snapshot_and_never_caches_the_candidate_etag() {
    let (root, document) = fixture();
    for hostile in [b"{malformed".to_vec(), vec![b' '; MAX_INPUT_BYTES + 1]] {
        let server = Server::new([
            reply(signed(&document), "\"good\""),
            reply(signed(&document), "\"backup\""),
        ])
        .await;
        let client = server.client(root.clone());
        let accepted = client.refresh(deadline()).await.unwrap();
        *server.state.replies.write().unwrap() = [
            reply(hostile, "\"bad\""),
            Reply {
                body: Bytes::new(),
                etag: "",
                status: StatusCode::SERVICE_UNAVAILABLE,
                encoding: None,
                delay: Duration::ZERO,
            },
        ];
        assert!(client.refresh(deadline()).await.is_err());
        assert!(Arc::ptr_eq(&accepted, &client.current().unwrap().unwrap()));
        assert_eq!(
            client.acquisition.lock().await.representations[0]
                .as_ref()
                .unwrap()
                .etag
                .as_ref()
                .unwrap(),
            "\"good\""
        );
    }
}

#[tokio::test]
async fn canceling_the_waiter_does_not_release_the_running_verification_permit() {
    let cpu = Arc::new(Semaphore::new(1));
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let task = tokio::spawn(run_cpu(Arc::clone(&cpu), move || {
        started.send(()).unwrap();
        blocked.recv().unwrap();
        Ok(())
    }));
    running.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(cpu.available_permits(), 0);
    release.send(()).unwrap();
    let permit = timeout_at(deadline(), cpu.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(permit);
    assert_eq!(cpu.available_permits(), 1);
}

/// What a server that is no gateway answers to the request for its proof.
#[derive(Clone)]
enum Claim {
    /// Evidence that nobody signed, for the connection itself and from this boot.
    Evidence([u8; 64]),
    /// Such evidence for another connection.
    Another([u8; 64]),
    Http(StatusCode, &'static str, Bytes),
    /// It closes the connection.
    Nothing,
    /// It never answers.
    Silence,
}

/// Servers that speak TLS and HTTP/2 as a gateway does. Each connection leads to the next one, and
/// then to nobody.
struct Impostors {
    claims: Mutex<VecDeque<Claim>>,
    /// What each was asked, once its connection has ended.
    peers: Mutex<Vec<JoinHandle<Vec<String>>>>,
    tls: TlsAcceptor,
}

impl Impostors {
    fn new(claims: impl IntoIterator<Item = Claim>) -> Arc<Self> {
        let certificate = rcgen::generate_simple_self_signed(vec!["api.example.test".into()]);
        let certificate = certificate.unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![SECP384R1MLKEM1024];
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(Self {
            claims: Mutex::new(claims.into_iter().collect()),
            peers: Mutex::default(),
            tls: TlsAcceptor::from(Arc::new(config)),
        })
    }

    fn dial(&self) -> std::io::Result<DuplexStream> {
        let claim = self.claims.lock().unwrap().pop_front();
        let claim = claim.ok_or(std::io::ErrorKind::ConnectionRefused)?;
        let (client, socket) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(impersonate(self.tls.clone(), socket, claim));
        self.peers.lock().unwrap().push(peer);
        Ok(client)
    }

    /// Everything that the servers were asked.
    async fn asked(&self) -> Vec<Vec<String>> {
        let peers = take(&mut *self.peers.lock().unwrap());
        futures_util::future::try_join_all(peers).await.unwrap()
    }
}

async fn impersonate(tls: TlsAcceptor, socket: DuplexStream, claim: Claim) -> Vec<String> {
    let Ok(stream) = tls.accept(socket).await else {
        return Vec::new();
    };
    let connection = stream.get_ref().1;
    let exported = connection
        .export_keying_material([0; 64], TLS_EXPORTER_LABEL, None)
        .unwrap();
    let (mut asked, mut unanswered) = (Vec::new(), Vec::new());
    let Ok(mut connection) = h2::server::handshake(stream).await else {
        return asked;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (request, body) = request.into_parts();
        let (method, url, headers) = (request.method, request.uri, request.headers);
        let empty = body.is_end_stream();
        asked.push(format!("{method} {url} {headers:?} {empty}"));
        let (status, content, body) = match claim.clone() {
            Claim::Evidence(boot) => (
                StatusCode::OK,
                CONTENT_TYPE,
                synthetic::of_tls(&boot, &exported).into(),
            ),
            Claim::Another(boot) => (
                StatusCode::OK,
                CONTENT_TYPE,
                synthetic::of_tls(&boot, &[7; 64]).into(),
            ),
            Claim::Http(status, content, body) => (status, content, body),
            Claim::Nothing => break,
            Claim::Silence => {
                unanswered.push(respond);
                continue;
            }
        };
        let response = Response::builder()
            .status(status)
            .header("content-type", content);
        let response = response.body(()).unwrap();
        let mut stream = respond.send_response(response, false).unwrap();
        stream.send_data(body, true).unwrap();
    }
    asked
}

/// Sends a request with secrets over attested TLS, and returns why that failed.
async fn attempt(client: &Arc<EvidenceClient>, servers: &Arc<Impostors>) -> native_http::Error {
    let endpoint = Url::parse("https://api.example.test/v1/session").unwrap();
    let servers = Arc::clone(servers);
    let pool = native_http::Client::new(
        Arc::clone(client),
        native_tls::Connector::new(&endpoint, SECP384R1MLKEM1024).unwrap(),
        move || {
            let servers = Arc::clone(&servers);
            async move { servers.dial() }
        },
        std::num::NonZeroUsize::MIN,
        Duration::from_secs(15),
    );
    let request = Request::post("https://api.example.test/v1/chat/completions")
        .header("authorization", "Bearer secret")
        .body(Bytes::from_static(b"a secret prompt"))
        .unwrap();
    let error = pool.send(request, deadline()).await.err().unwrap();
    pool.close(deadline()).await.unwrap();
    error
}

/// A file that reads like that of a gateway's boot, which nobody approved, and the digest that
/// names it. Each release gives another boot.
fn unapproved_boot(release: u8) -> ([u8; 64], Vec<u8>) {
    let vector: Value =
        serde_json::from_str(include_str!("../../../../tests/fixtures/node-boot-v1.json")).unwrap();
    let mut boot = vector["record"].clone();
    boot["gateway_release_id"] = json!(hex::encode([release; 64]));
    let file = hardware::bytes(&json!({
        "document": {
            "schema": "stogas.node-registration.v1",
            "boot": boot,
            "evidence_sha512": "0".repeat(128),
        },
        "signature": hardware::load().fixture["boot_archive"]["signature"],
        "inclusion": {},
    }));
    (*BootArchive::parse(&file).unwrap().boot_sha512(), file)
}

/// The code with which a client refuses these servers, the number of them that it asked for their
/// proof alone, and the hosts that it asked for the file of a boot.
async fn refusal(
    (server, client): &(Server, Arc<EvidenceClient>),
    claims: Vec<Claim>,
) -> (&'static str, usize, Vec<usize>) {
    let servers = Impostors::new(claims);
    let error = attempt(client, &servers).await;
    let asked = servers.asked().await;
    let question = r#"GET https://api.example.test/v1/session {"accept": "application/vnd.stogas.session"} true"#;
    assert_eq!(asked, vec![vec![question]; asked.len()], "{error}");
    (error.code(), asked.len(), server.asked())
}

#[tokio::test]
async fn attested_tls_asks_for_the_proof_while_the_first_evidence_loads() {
    let parties = serving(StatusCode::OK).await;
    parties.0.answer_after(Duration::from_secs(1));
    // The proof of another connection ends the setup before any evidence has arrived.
    let (boot, _) = unapproved_boot(1);
    let refused = refusal(&parties, vec![Claim::Another(boot)]).await;
    assert_eq!(refused, ("invalid_attestation", 1, vec![]));
    assert!(parties.1.current().unwrap().is_none());

    // Without evidence the setup ends too, though the server still owes its proof. In the pause
    // after that, nobody is asked.
    let parties = serving(StatusCode::SERVICE_UNAVAILABLE).await;
    parties.0.answer_after(Duration::from_secs(1));
    for asked in [1, 0] {
        let refused = refusal(&parties, vec![Claim::Silence]).await;
        assert_eq!(refused, ("evidence_unavailable", asked, vec![]));
    }
}

#[tokio::test]
async fn a_server_that_is_no_gateway_is_asked_for_its_proof_alone() {
    let parties = serving(StatusCode::OK).await;
    let (server, client) = &parties;
    client.refresh(deadline()).await.unwrap();
    let (boot, file) = unapproved_boot(1);
    let undelivered = "setup_delivery_failed";
    let proof = |status, size| Claim::Http(status, CONTENT_TYPE, vec![0; size].into());
    let page = |status| Claim::Http(status, "text/html", "<html></html>".into());
    for (claim, code) in [
        // Newer evidence cannot change that the proof is of another connection.
        (Claim::Another(boot), "invalid_attestation"),
        (proof(StatusCode::OK, 12_000), "invalid_attestation"),
        (proof(StatusCode::OK, MAX_EVIDENCE_BYTES + 1), undelivered),
        (proof(StatusCode::BAD_REQUEST, 0), undelivered),
        (page(StatusCode::OK), undelivered),
        (page(StatusCode::NOT_FOUND), undelivered),
    ] {
        assert_eq!(refusal(&parties, vec![claim]).await, (code, 1, vec![]));
    }
    // The proof is of this connection. Either no host has the file of the boot that it names, or
    // nobody approved that boot.
    for (hosted, code, hosts) in [
        (
            status(StatusCode::NOT_FOUND),
            "evidence_unavailable",
            vec![0, 1],
        ),
        (reply(file, ""), "invalid_evidence", vec![0]),
    ] {
        server.serve_boots(both(hosted));
        let refused = refusal(&parties, vec![Claim::Evidence(boot)]).await;
        assert_eq!(refused, (code, 1, hosts));
    }
    // One that has no room, or that the connection is lost with, gets one more try.
    let busy = Claim::Http(StatusCode::SERVICE_UNAVAILABLE, "text/plain", Bytes::new());
    for (claims, code) in [
        (vec![busy.clone(); 3], undelivered),
        (vec![Claim::Nothing; 3], undelivered),
        (vec![busy, Claim::Another(boot)], "invalid_attestation"),
    ] {
        assert_eq!(refusal(&parties, claims).await, (code, 2, vec![]));
    }
}

#[tokio::test]
async fn the_file_of_a_boot_comes_from_the_first_host_that_has_it() {
    let (root, _) = fixture();
    let (boot_sha512, file) = unapproved_boot(1);
    let good = || compressed_reply(&file, "", "br");
    let mut incomplete: Value = serde_json::from_slice(&file).unwrap();
    let signature = incomplete["signature"].as_object_mut().unwrap();
    signature.remove("slhdsa_sha2_256s").unwrap();
    let oversized = vec![b' '; MAX_ARCHIVE_BYTES + 1];
    for failure in [
        status(StatusCode::NOT_FOUND),
        status(StatusCode::SERVICE_UNAVAILABLE),
        reply(file[..file.len() - 1].to_vec(), ""),
        reply(unapproved_boot(2).1, ""),
        reply(hardware::bytes(&incomplete), ""),
        reply(oversized.clone(), ""),
        compressed_reply(&oversized, "", "br"),
        compressed_reply(&oversized, "", "gzip"),
    ] {
        let server = Server::new(both(status(StatusCode::NOT_FOUND))).await;
        let client = server.client(root.clone());
        server.serve_boots(both(failure.clone()));
        assert!(client.boot(boot_sha512).await.is_err());
        let name = format!("{}.json", hex::encode(boot_sha512));
        assert_eq!(
            take(&mut *server.state.files.lock().unwrap()),
            [(0, name.clone()), (1, name)]
        );
        // A failure is not kept, so the next setup asks again, and a file is.
        server.serve_boots([failure, good()]);
        let boot = client.boot(boot_sha512).await.unwrap();
        assert_eq!(boot.boot_sha512(), &boot_sha512);
        assert_eq!(server.asked(), [0, 1]);
        assert!(Arc::ptr_eq(&boot, &client.boot(boot_sha512).await.unwrap()));
        assert_eq!(server.asked(), [0; 0]);
    }
    // A slow host costs the hedge delay alone.
    let server = Server::new(both(status(StatusCode::NOT_FOUND))).await;
    server.serve_boots([
        Reply {
            delay: Duration::from_secs(4),
            ..good()
        },
        good(),
    ]);
    let client = server.client_over(Network::direct(), root);
    let started = Instant::now();
    client.boot(boot_sha512).await.unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= HEDGE_DELAY && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    assert_eq!(server.asked(), [0, 1]);
}

#[tokio::test]
async fn one_download_serves_every_setup_and_the_last_gateways_stay_known() {
    let server = Server::new(both(status(StatusCode::NOT_FOUND))).await;
    let client = server.client(fixture().0);
    let mut files: Vec<_> = (0..).take(KEPT_BOOTS + 1).map(unapproved_boot).collect();
    let (first, file) = files.remove(0);
    server.serve_boots(both(Reply {
        delay: Duration::from_millis(50),
        ..reply(file.clone(), "")
    }));
    let loaded = futures_util::future::join_all((0..20).map(|_| client.boot(first))).await;
    assert!(loaded.into_iter().all(|boot| boot.is_ok()));
    assert_eq!(server.asked(), [0]);
    // As many other gateways leave it no room, so it is asked for again, and the last one is not.
    let (last, _) = files[files.len() - 1];
    for (boot_sha512, file) in files {
        client.boot(first).await.unwrap();
        server.serve_boots(both(reply(file, "")));
        client.boot(boot_sha512).await.unwrap();
    }
    assert_eq!(server.asked(), vec![0; KEPT_BOOTS]);
    server.serve_boots(both(reply(file, "")));
    client.boot(last).await.unwrap();
    client.boot(first).await.unwrap();
    assert_eq!(server.asked(), [0]);
}

/// Verify the recorded gateway as if it had just answered.
async fn verify(
    client: &Arc<EvidenceClient>,
    hardware: &Hardware,
    deadline: Instant,
) -> Result<(Arc<Snapshot>, Arc<VerifiedSession>), Error> {
    let answer = async { Ok::<_, Error>(((), hardware.channel())) };
    let ((), snapshot, session) = client.verify_channel(deadline, answer).await?;
    Ok((snapshot, session))
}

/// A client that verified the recorded gateway, and its connection to it. What the hosts were
/// asked for that is forgotten.
async fn connected(server: &Server, hardware: &Hardware) -> (Arc<EvidenceClient>, Channel) {
    let client = server.client(fixture().0);
    client.refresh(deadline()).await.unwrap();
    let (snapshot, session) = verify(&client, hardware, deadline()).await.unwrap();
    server.state.requests.lock().unwrap().clear();
    assert_eq!(server.asked(), [0]);
    (client, Channel::new(snapshot, session))
}

#[tokio::test]
async fn a_new_client_verifies_a_gateway_with_evidence_and_its_file_from_either_host() {
    let hardware = hardware::load();
    // Evidence after a rotation of the online key still lists the key that signed the file.
    let evidence = include_bytes!("../../../../tests/fixtures/hardware-session-rotated-v1.json");
    for lost in [None, Some(0), Some(1)] {
        let mut replies = [
            compressed_reply(evidence, "\"r2\"", "br"),
            compressed_reply(evidence, "\"aws\"", "gzip"),
        ];
        let mut boots = both(boot_file(&hardware));
        if let Some(lost) = lost {
            replies[lost].status = StatusCode::SERVICE_UNAVAILABLE;
            boots[lost].status = StatusCode::SERVICE_UNAVAILABLE;
        }
        let server = Server::new(replies).await;
        server.serve_boots(boots);
        let client = server.client(fixture().0);
        let current = client.refresh(deadline()).await.unwrap();
        let (snapshot, session) = verify(&client, &hardware, deadline()).await.unwrap();
        assert!(Arc::ptr_eq(&snapshot, &current));
        assert_eq!(
            session.boot().document_sha512(),
            hardware.archive.boot_sha512()
        );
        let hosts = if lost == Some(0) { vec![0, 1] } else { vec![0] };
        assert_eq!(server.asked(), hosts);
        let asked = take(&mut *server.state.requests.lock().unwrap());
        assert!(asked.into_iter().map(|(index, _)| index).eq(hosts));
    }
}

#[tokio::test]
async fn a_gateway_that_current_evidence_refuses_is_verified_with_newer_evidence() {
    let hardware = hardware::load();
    let (root, document) = fixture();
    // Evidence from before it listed the certificate of the gateway's processor.
    let mut old = document.clone();
    old["platforms"]["sev_snp"]["vendor_collateral"] = json!([]);
    let mut new = document;
    new["revision"] = json!(2);
    let server = Server::new(both(reply(signed(&old), "\"old\""))).await;
    server.serve_boots(both(boot_file(&hardware)));
    let client = server.client(root);
    client.refresh(deadline()).await.unwrap();
    let verify = || verify(&client, &hardware, deadline());
    // While no host has newer evidence, the refusal stands, and a pause follows.
    assert!(matches!(
        verify().await,
        Err(Error::Recovery { acquisition, .. }) if matches!(*acquisition, Error::Verification(_))
    ));
    server.serve(both(reply(signed(&new), "\"new\"")));
    assert!(matches!(
        verify().await,
        Err(Error::Recovery { acquisition, .. }) if matches!(*acquisition, Error::Cooldown)
    ));
    client.acquisition.lock().await.retry_after = None;
    let (snapshot, _) = verify().await.unwrap();
    assert!(Arc::ptr_eq(&snapshot, &client.current().unwrap().unwrap()));
    // Each attempt used the file that the first one downloaded.
    assert_eq!(server.asked(), [0]);
}

#[tokio::test]
async fn an_altered_file_of_the_gateway_opens_no_session() {
    let hardware = hardware::load();
    let server = Server::recorded(&hardware).await;
    let mut altered = hardware.fixture["boot_archive"].clone();
    altered["document"]["evidence_sha512"] = json!("0".repeat(128));
    server.serve_boots(both(reply(hardware::bytes(&altered), "")));
    let client = server.client(fixture().0);
    client.refresh(deadline()).await.unwrap();
    let refused = verify(&client, &hardware, deadline()).await;
    assert!(matches!(
        refused,
        Err(Error::Recovery { verification, .. }) if verification.code() == "invalid_evidence"
    ));
}

#[tokio::test]
async fn warm_appraisal_reuses_context_and_rotation_preserves_inflight_snapshot() {
    let hardware = hardware::load();
    let server = Server::recorded(&hardware).await;
    let (client, channel) = connected(&server, &hardware).await;
    let original = channel.prepare(&client, deadline()).await.unwrap();
    let occupied_cpu = client.cpu.acquire().await.unwrap();
    let reused = channel.prepare(&client, deadline()).await.unwrap();
    assert!(Arc::ptr_eq(&original, &reused));
    drop(occupied_cpu);

    let rotated = include_bytes!("../../../../tests/fixtures/hardware-session-rotated-v1.json");
    server.serve(both(reply(&rotated[..], "\"rotation\"")));
    let updated = client.refresh(deadline()).await.unwrap();
    assert!(original.snapshot.require_current_keys().is_err());
    let first = channel.prepare(&client, deadline());
    let second = channel.prepare(&client, deadline());
    let (first, second) = tokio::join!(first, second);
    let first = first.unwrap();
    assert!(Arc::ptr_eq(&first, &second.unwrap()));
    assert!(Arc::ptr_eq(&first.snapshot, &updated));
    assert!(!Arc::ptr_eq(&first, &original));
    assert_eq!(
        first.session.boot().document_sha512(),
        original.session.boot().document_sha512()
    );
    assert!(
        original
            .snapshot
            .gateway(&original.session.boot().record().gateway_release_id)
            .is_some()
    );
    assert_eq!(server.state.requests.lock().unwrap().len(), 1);
    // The session keeps the gateway's file.
    assert_eq!(server.asked(), [0; 0]);
}

#[tokio::test]
async fn warm_rejection_preserves_cause_and_old_requests_without_reusing_stale_evidence() {
    let hardware = hardware::load();
    let server = Server::recorded(&hardware).await;
    let (client, channel) = connected(&server, &hardware).await;
    let retained = channel.prepare(&client, deadline()).await.unwrap();
    // A ready cached channel must still honor an already-expired caller budget.
    // Tokio may poll a ready future before observing its timeout.
    let expired = async || {
        let prepared = channel.prepare(&client, Instant::now()).await;
        let error = crate::native_http::Error::Evidence(Error::Deadline);
        assert_eq!(
            prepared.err().map(|error| error.to_string()),
            Some(error.to_string())
        );
    };
    expired().await;
    assert!(matches!(
        verify(&client, &hardware, Instant::now()).await,
        Err(Error::Deadline)
    ));
    // Both hosts still serve the evidence from before the gateway's release was withdrawn.
    let withdrawn = withdrawal(&hardware.fixture["evidence"]["document"]);
    let withdrawn = client
        .verifier
        .lock()
        .unwrap()
        .refresh(&withdrawn, hardware.now)
        .unwrap();
    *client.current.write().unwrap() = Some(Arc::clone(&withdrawn));
    for _ in 0..2 {
        assert!(matches!(
            channel.prepare(&client, deadline()).await,
            Err(crate::native_http::Error::Evidence(Error::Recovery {
                verification: evidence::Error::Authority(
                    stogas_core::authority::Error::NotApproved("gateway")
                ),
                ..
            }))
        ));
    }
    assert_eq!(server.state.requests.lock().unwrap().len(), 2);
    assert!(Arc::ptr_eq(&client.current().unwrap().unwrap(), &withdrawn));
    assert!(
        retained
            .snapshot
            .gateway(&retained.session.boot().record().gateway_release_id)
            .is_some()
    );
    expired().await;
    assert_eq!(server.state.requests.lock().unwrap().len(), 2);
}

/// Makes the client's last download as old as `age`.
fn set_age(client: &EvidenceClient, age: Duration) {
    *client.checked.lock().unwrap() = Some(SystemTime::now() - age);
}

/// The hardware fixture's evidence one revision later, without its gateway release.
fn withdrawal(document: &Value) -> Vec<u8> {
    let mut document = document.clone();
    document["revision"] = json!(document["revision"].as_u64().unwrap() + 1);
    document["gateways"] = json!([]);
    signed(&document)
}

#[tokio::test]
async fn a_request_asks_for_newer_evidence_after_four_minutes_and_waits_for_it_after_five() {
    let (root, document) = fixture();
    let newer = |etag| Reply {
        delay: Duration::from_millis(200),
        ..reply(withdrawal(&document), etag)
    };
    for (age, waits) in [(240, false), (300, true)] {
        let server = Server::new([0, 1].map(|_| reply(signed(&document), "\"old\""))).await;
        let client = server.client(root.clone());
        // Without a copy there is none to renew, and the caller loads the first one itself.
        client.keep_recent(deadline()).await;
        assert!(server.state.requests.lock().unwrap().is_empty());
        let old = client.refresh(deadline()).await.unwrap();
        *server.state.replies.write().unwrap() = [newer("\"new\""), newer("\"new\"")];
        set_age(&client, Duration::from_secs(230));
        client.keep_recent(deadline()).await;
        assert_eq!(server.state.requests.lock().unwrap().len(), 1);

        set_age(&client, Duration::from_secs(age));
        futures_util::future::join_all((0..20).map(|_| client.keep_recent(deadline()))).await;
        let current = client.current().unwrap().unwrap();
        assert_eq!(!Arc::ptr_eq(&current, &old), waits, "{age} seconds");
        // Whoever comes next waits for the download that is under way, and one is enough for all.
        set_age(&client, Duration::from_secs(300));
        client.keep_recent(deadline()).await;
        let current = client.current().unwrap().unwrap();
        assert!(!Arc::ptr_eq(&current, &old));
        let requests = server.state.requests.lock().unwrap().clone();
        assert_eq!(requests[1], (0, Some("\"old\"".into())));
        assert!(requests.len() <= 3, "{requests:?}");

        // An unchanged copy counts as checked, and a clock that moved back shows no recent check.
        let asked = requests.len();
        client.keep_recent(deadline()).await;
        assert_eq!(server.state.requests.lock().unwrap().len(), asked);
        *client.checked.lock().unwrap() = Some(SystemTime::now() + Duration::from_secs(3600));
        client.keep_recent(deadline()).await;
        assert_eq!(server.state.requests.lock().unwrap().len(), asked + 1);
        assert!(Arc::ptr_eq(&client.current().unwrap().unwrap(), &current));
    }
}

#[tokio::test]
async fn a_check_that_fails_or_takes_over_a_second_leaves_the_copy_in_use() {
    let (root, document) = fixture();
    let failing = || Reply {
        status: StatusCode::SERVICE_UNAVAILABLE,
        ..reply(vec![], "")
    };
    let server = Server::new([reply(signed(&document), "\"old\""), failing()]).await;
    let client = server.client_over(Network::direct(), root);
    let old = client.refresh(deadline()).await.unwrap();
    server.state.requests.lock().unwrap().clear();
    let hour = Duration::from_secs(3600);
    *server.state.replies.write().unwrap() = [failing(), failing()];
    set_age(&client, hour);
    client.keep_recent(deadline()).await;
    assert_eq!(server.state.requests.lock().unwrap().len(), 2);
    assert!(Arc::ptr_eq(&client.current().unwrap().unwrap(), &old));
    // The failure counts as the last check, so an outage costs one attempt in four minutes.
    client.keep_recent(deadline()).await;
    assert_eq!(server.state.requests.lock().unwrap().len(), 2);

    let slow = || Reply {
        delay: Duration::from_millis(1500),
        ..reply(withdrawal(&document), "\"new\"")
    };
    *server.state.replies.write().unwrap() = [slow(), slow()];
    set_age(&client, hour);
    let started = Instant::now();
    // The caller's own deadline counts too.
    client
        .keep_recent(started + Duration::from_millis(100))
        .await;
    assert!(started.elapsed() < Duration::from_millis(900));
    let started = Instant::now();
    client.keep_recent(deadline()).await;
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert!(Arc::ptr_eq(&client.current().unwrap().unwrap(), &old));
    // The download goes on for later requests.
    client.keep_recent(deadline()).await;
    assert!(!Arc::ptr_eq(&client.current().unwrap().unwrap(), &old));
}

#[tokio::test]
async fn a_request_after_a_pause_refuses_a_gateway_whose_release_was_withdrawn() {
    let hardware = hardware::load();
    let server = Server::recorded(&hardware).await;
    let (client, channel) = connected(&server, &hardware).await;
    let withdrawn = withdrawal(&hardware.fixture["evidence"]["document"]);
    server.serve(both(reply(withdrawn, "\"withdrawn\"")));
    set_age(&client, Duration::from_secs(200));
    channel.prepare(&client, deadline()).await.unwrap();
    assert!(server.state.requests.lock().unwrap().is_empty());
    set_age(&client, Duration::from_secs(300));
    let refused = channel.prepare(&client, deadline()).await;
    assert!(refused.is_err_and(|error| error.refuses_gateway()));
}

/// A new client asks the evidence hosts and the gateway at once. Its setup needs both, and ends as
/// soon as one fails. In the pause after the evidence failed, the gateway is not asked again.
#[tokio::test]
async fn the_gateway_answers_a_setup_while_the_first_evidence_loads() {
    use crate::encrypted_setup::{self, CONTENT_TYPE, Error};
    use stogas_core::channel::KeyExchange::MlKem1024;

    for status in [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE] {
        let (origins, evidence) = serving(status).await;
        origins.answer_after(Duration::from_secs(1));
        let setups = Arc::new(AtomicUsize::new(0));
        let (client, asked) = (Arc::clone(&evidence), Arc::clone(&setups));
        let gateway = Router::new().route(
            "/",
            post(async move || {
                asked.fetch_add(1, Ordering::SeqCst);
                assert!(client.current().unwrap().is_none());
                Response::builder()
                    .header("content-type", CONTENT_TYPE)
                    .body(if status == StatusCode::OK {
                        Body::from("no answer of a gateway")
                    } else {
                        Body::from_stream(stream::pending::<Result<Bytes, std::io::Error>>())
                    })
                    .unwrap()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, gateway).await.unwrap() });
        let connect = async || {
            let endpoint = Url::parse(&format!("http://{address}/")).unwrap();
            let (http, environment) = (evidence.client.clone(), Environment::Staging);
            encrypted_setup::connect(
                &evidence,
                &http,
                endpoint,
                environment,
                MlKem1024,
                deadline(),
            )
            .await
            .err()
            .unwrap()
        };
        let error = connect().await;
        assert_eq!(setups.load(Ordering::SeqCst), 1);
        if status == StatusCode::OK {
            assert!(matches!(error, Error::Setup(_)), "{error}");
            assert!(evidence.current().unwrap().is_none());
        } else {
            assert!(matches!(error, Error::Evidence(_)), "{error}");
            let error = connect().await;
            assert!(matches!(error, Error::Evidence(super::Error::Cooldown)));
            assert_eq!(setups.load(Ordering::SeqCst), 1);
        }
        task.abort();
    }
}

/// The gateway is asked, and its file downloaded, while the first evidence loads. Only a route to the
/// onion address, which the evidence names, has nowhere to connect before.
#[tokio::test]
async fn a_gateway_and_its_file_arrive_while_the_first_evidence_loads() {
    let hardware = hardware::load();
    let server = Server::recorded(&hardware).await;
    server.answer_after(Duration::from_secs(1));
    let client = |onion| {
        let proxy = Some("socks5h://127.0.0.1:9050");
        let network = Network::bypassing(Environment::Staging, proxy, onion, "127.0.0.1");
        server.client_over(network.unwrap(), fixture().0)
    };
    for onion in [false, true] {
        let client = client(onion);
        let knew = || client.current().unwrap().is_some();
        let ask = async { Ok::<_, Error>((knew(), hardware.channel())) };
        let file = async {
            while server.asked().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            knew()
        };
        let (verified, before_file) = tokio::join!(client.verify_channel(deadline(), ask), file);
        assert_eq!((verified.unwrap().0, before_file), (onion, onion));
    }
    server.serve(both(status(StatusCode::SERVICE_UNAVAILABLE)));
    let (client, mut asked) = (client(true), false);
    let ask = async {
        asked = true;
        Ok::<_, Error>(((), hardware.channel()))
    };
    let failed = client.verify_channel(deadline(), ask).await;
    assert!(matches!(failed, Err(Error::Http(_))) && !asked);
}

#[tokio::test]
async fn encrypted_setup_bounds_delivery_and_never_recovers_invalid_protocol_data() {
    use crate::encrypted_setup::{self, CONTENT_TYPE, Error};
    use stogas_core::channel::KeyExchange::MlKem1024P384;

    let (root, document) = fixture();
    let origins = Server::new([
        reply(signed(&document), "\"evidence\""),
        reply(vec![], "unused"),
    ])
    .await;
    let evidence = origins.client(root);
    evidence.refresh(deadline()).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let app = Router::new().route(
        "/{scenario}",
        post(move |Path(case): Path<String>, request: Request<Body>| {
            let observed = Arc::clone(&observed);
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                assert!(!request.headers().contains_key("authorization"));
                assert!(!request.headers().contains_key("stogas-node-id"));
                assert_eq!(request.headers()["content-type"], CONTENT_TYPE);
                let hello = to_bytes(request.into_body(), MlKem1024P384.client_setup_bytes())
                    .await
                    .unwrap();
                assert_eq!(hello.len(), MlKem1024P384.client_setup_bytes());
                assert_eq!(&hello[..6], b"STGS\x02\x01");
                let mut response = Response::builder().header("content-type", CONTENT_TYPE);
                let max = MlKem1024P384.max_server_setup_bytes();
                let body = match case.as_str() {
                    "status" => {
                        response = response.status(502);
                        Body::empty()
                    }
                    "type" => {
                        response = Response::builder().header("content-type", "text/html");
                        Body::from("an edge error")
                    }
                    "length" => Body::from(vec![0; max + 1]),
                    "chunked" => Body::from_stream(stream::iter([
                        Ok::<_, std::io::Error>(Bytes::from(vec![0; max])),
                        Ok(Bytes::from_static(b"x")),
                    ])),
                    "malformed" => Body::from("invalid setup"),
                    "stall" => {
                        Body::from_stream(stream::pending::<Result<Bytes, std::io::Error>>())
                    }
                    _ => panic!("unknown test case"),
                };
                response.body(body).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = evidence.client.clone();
    let connect = |case: &str, deadline| {
        let url = Url::parse(&format!("http://{address}/{case}")).unwrap();
        encrypted_setup::connect(
            &evidence,
            &http,
            url,
            Environment::Staging,
            MlKem1024P384,
            deadline,
        )
    };
    for case in ["status", "type", "length", "chunked", "malformed", "stall"] {
        let limit = if case == "stall" {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(5)
        };
        let result = connect(case, Instant::now() + limit).await;
        match case {
            "malformed" => assert!(matches!(result, Err(Error::Setup(_)))),
            // The same absolute deadline also bounds setup-key generation. On
            // a busy runner it may expire there before HTTP starts.
            "stall" => assert!(
                matches!(
                    result,
                    Err(Error::Deadline | Error::Evidence(super::Error::Deadline))
                ),
                "unexpected setup result: {:?}",
                result.err()
            ),
            "status" => assert!(matches!(result, Err(Error::Response(got)) if got == 502)),
            _ => assert!(matches!(result, Err(Error::Response(got)) if got == 200)),
        }
    }
    let calls_before_expired_setup = calls.load(Ordering::SeqCst);
    assert!((5..=6).contains(&calls_before_expired_setup));
    assert_eq!(
        origins.state.requests.lock().unwrap().len(),
        1,
        "bad protocol data must not fetch evidence"
    );
    let result = connect("malformed", Instant::now()).await;
    assert!(matches!(result, Err(Error::Deadline)));
    assert_eq!(calls.load(Ordering::SeqCst), calls_before_expired_setup);
    task.abort();
}

/// What one origin does with each request of an acquisition case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behavior {
    /// Serves evidence that satisfies the caller's check.
    Fresh,
    /// Serves verified evidence without what the caller's check needs.
    Stale,
    Corrupt,
    Unavailable,
    Missing,
    Oversized,
    /// Answers 304 whether or not the client holds this origin's copy.
    Unmodified,
    /// Closes each connection before reading a request.
    Dropped,
    /// Serves fresh evidence after the hedge delay.
    Slow,
    /// Never answers within an origin's budget.
    Hung,
}

const BEHAVIORS: [Behavior; 10] = [
    Behavior::Fresh,
    Behavior::Stale,
    Behavior::Corrupt,
    Behavior::Unavailable,
    Behavior::Missing,
    Behavior::Oversized,
    Behavior::Unmodified,
    Behavior::Dropped,
    Behavior::Slow,
    Behavior::Hung,
];
const SLOW: Duration = Duration::from_secs(2);

/// The two verified revisions that origins serve. Only the latest has the required catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Edition {
    Old,
    Latest,
}

impl Edition {
    const fn etag(self) -> &'static str {
        match self {
            Self::Old => "\"old\"",
            Self::Latest => "\"latest\"",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Verification,
    Http(StatusCode),
    TooLarge,
    MissingRepresentation,
    Delivery,
    Deadline,
    Cooldown,
}

impl Failure {
    fn of(error: &Error) -> Self {
        match error {
            Error::Verification(_) => Self::Verification,
            Error::Http(status) => Self::Http(*status),
            Error::TooLarge => Self::TooLarge,
            Error::MissingRepresentation => Self::MissingRepresentation,
            Error::Delivery(_) => Self::Delivery,
            Error::Deadline => Self::Deadline,
            Error::Cooldown => Self::Cooldown,
            other => panic!("unexpected acquisition error: {other}"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Case {
    origins: [Behavior; 2],
    /// A recovery whose check needs the latest edition, or else an explicit refresh.
    check: bool,
    /// The client already holds the old edition from the primary.
    warm: bool,
}

/// What an acquisition must leave behind, from a model of the hedged race between the origins.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    result: Result<Edition, Failure>,
    /// The entity tag the client keeps for each origin's conditional requests: that of the
    /// last copy from it that verified, whether or not it satisfied the caller.
    cached: [Option<String>; 2],
    /// Each request an origin receives, with its conditional header.
    requests: Vec<(usize, Option<String>)>,
    current: Option<Edition>,
}

type Answer = (Duration, Result<Edition, Failure>, Result<Edition, Failure>);

impl Case {
    /// When an origin answers after it starts, the verified edition it delivers, and whether
    /// that edition satisfies the caller.
    fn answer(self, index: usize) -> Answer {
        let held = (self.warm && index == 0).then_some(Edition::Old);
        let (after, delivered) = match self.origins[index] {
            Behavior::Fresh => (Duration::ZERO, Ok(Edition::Latest)),
            Behavior::Stale => (Duration::ZERO, Ok(Edition::Old)),
            Behavior::Corrupt => (Duration::ZERO, Err(Failure::Verification)),
            Behavior::Unavailable => (
                Duration::ZERO,
                Err(Failure::Http(StatusCode::SERVICE_UNAVAILABLE)),
            ),
            Behavior::Missing => (Duration::ZERO, Err(Failure::Http(StatusCode::NOT_FOUND))),
            Behavior::Oversized => (Duration::ZERO, Err(Failure::TooLarge)),
            Behavior::Unmodified => (Duration::ZERO, held.ok_or(Failure::MissingRepresentation)),
            Behavior::Dropped => (Duration::ZERO, Err(Failure::Delivery)),
            Behavior::Slow => (SLOW, Ok(Edition::Latest)),
            Behavior::Hung => (ORIGIN_BUDGET, Err(Failure::Deadline)),
        };
        let satisfied = match delivered {
            Ok(Edition::Old) if self.check => Err(Failure::Verification),
            other => other,
        };
        (after, delivered, satisfied)
    }

    /// The outcome, and when the call returns after it starts.
    fn expected(self) -> (Outcome, Duration) {
        let (after, delivered, primary) = self.answer(0);
        // The replica starts when the primary fails or at the hedge delay, whichever is first.
        let replica_start =
            (primary.is_err() || after >= HEDGE_DELAY).then(|| after.min(HEDGE_DELAY));
        let mut answers = vec![(after, 0, delivered, primary)];
        if let Some(start) = replica_start {
            let (after, delivered, satisfied) = self.answer(1);
            answers.push((start + after, 1, delivered, satisfied));
        }
        // Stable, so a primary that fails at once is handled before the replica it starts.
        answers.sort_by_key(|answer| answer.0);
        let held = self.warm.then(|| Edition::Old.etag().to_owned());
        let mut cached = [held.clone(), None];
        let mut current = self.warm.then_some(Edition::Old);
        let mut outcome = None;
        for (at, index, delivered, satisfied) in answers {
            // Verified evidence becomes current unless the client holds a newer revision.
            if let Ok(edition) = delivered {
                current = current.max(Some(edition));
                cached[index] = Some(edition.etag().to_owned());
            }
            // Refused evidence says more than an origin without an answer, whichever came last.
            let result = match (outcome, satisfied) {
                (Some((_, refused @ Err(Failure::Verification))), Err(_)) => refused,
                _ => satisfied.map(|edition| (index, edition)),
            };
            outcome = Some((at, result));
            if satisfied.is_ok() {
                break;
            }
        }
        let (elapsed, result) = outcome.unwrap();
        let mut requests = vec![];
        if self.origins[0] != Behavior::Dropped {
            requests.push((0, held));
        }
        if replica_start.is_some() && self.origins[1] != Behavior::Dropped {
            requests.push((1, None));
        }
        let outcome = Outcome {
            result: result.map(|(_, edition)| edition),
            cached,
            requests,
            current,
        };
        (outcome, elapsed)
    }
}

/// Everything a case needs, shared by all cases.
#[derive(Clone)]
struct Editions {
    root: RootKey,
    old: Bytes,
    latest: Bytes,
    oversized: Bytes,
    target: Arc<str>,
    dropping: Url,
}

impl Editions {
    fn new() -> Self {
        let (root, mut latest) = fixture();
        let target = stogas_core::authority::payload_sha512(
            &latest["catalogs"].as_array().unwrap().last().unwrap()["document"],
        )
        .unwrap();
        let mut old = latest.clone();
        old["catalogs"].as_array_mut().unwrap().pop();
        latest["revision"] = json!(2);
        // An origin that closes each connection unread. A port without a listener refuses at once
        // on Linux and macOS, but Windows retries a refused connection for two seconds.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let dropping = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            while let Ok((connection, _)) = listener.accept().await {
                drop(connection);
            }
        });
        Self {
            root,
            old: signed(&old).into(),
            latest: signed(&latest).into(),
            oversized: vec![b' '; MAX_INPUT_BYTES + 1].into(),
            target: target.into(),
            dropping,
        }
    }

    fn reply(&self, behavior: Behavior) -> Reply {
        let latest = reply(self.latest.clone(), Edition::Latest.etag());
        match behavior {
            Behavior::Fresh => latest,
            Behavior::Stale => reply(self.old.clone(), Edition::Old.etag()),
            Behavior::Corrupt => reply(&b"{malformed"[..], "\"corrupt\""),
            Behavior::Unavailable => status(StatusCode::SERVICE_UNAVAILABLE),
            Behavior::Missing => status(StatusCode::NOT_FOUND),
            Behavior::Oversized => reply(self.oversized.clone(), "\"oversized\""),
            Behavior::Unmodified | Behavior::Dropped => status(StatusCode::NOT_MODIFIED),
            Behavior::Slow => Reply {
                delay: SLOW,
                ..latest
            },
            Behavior::Hung => Reply {
                delay: Duration::from_mins(1),
                ..latest
            },
        }
    }

    fn edition(&self, snapshot: &Snapshot) -> Edition {
        if snapshot.catalog(&self.target).is_some() {
            Edition::Latest
        } else {
            Edition::Old
        }
    }

    async fn acquire(&self, client: &EvidenceClient, check: bool) -> Result<Arc<Snapshot>, Error> {
        let deadline = Instant::now() + Duration::from_secs(20);
        if !check {
            return client.refresh(deadline).await;
        }
        let target = Arc::clone(&self.target);
        client
            .recover(deadline, move |snapshot| {
                snapshot
                    .catalog(&target)
                    .map(|_| ())
                    .ok_or_else(|| stogas_core::authority::Error::NotApproved("catalog").into())
            })
            .await
    }

    /// Builds the case's origins and client, then returns a future that runs and checks it.
    async fn prepare(&self, case: Case) -> impl Future<Output = ()> + Send + use<> {
        let editions = self.clone();
        let mut parties = self.parties(case).await;
        async move {
            // A busy machine only ever adds time, so a case is late only when each run is.
            let mut late = vec![];
            while let Err(elapsed) = editions.check(case, parties).await {
                late.push(elapsed);
                assert!(late.len() < 5, "{case:?} was late each time: {late:?}");
                parties = editions.parties(case).await;
            }
        }
    }

    /// The case's origins, a client of them, and the snapshot that a warm client holds.
    async fn parties(&self, case: Case) -> (Server, Arc<EvidenceClient>, Option<Arc<Snapshot>>) {
        // Only the primary can warm the client, however long the machine takes to verify its copy.
        let warming = [Behavior::Stale, Behavior::Unavailable];
        let server = Server::new(warming.map(|behavior| self.reply(behavior))).await;
        let mut client = server.client_over(Network::direct(), self.root.clone());
        let warm = if case.warm {
            let warm = client.refresh(deadline()).await.unwrap();
            server.state.requests.lock().unwrap().clear();
            Some(warm)
        } else {
            None
        };
        *server.state.replies.write().unwrap() = case.origins.map(|behavior| self.reply(behavior));
        for (index, behavior) in case.origins.into_iter().enumerate() {
            if behavior == Behavior::Dropped {
                let client = Arc::get_mut(&mut client).unwrap();
                client.origins[index].clone_from(&self.dropping);
            }
        }
        (server, client, warm)
    }

    /// Runs the case once and checks what it leaves behind, or returns the time of a run that took
    /// too long to say anything.
    async fn check(
        &self,
        case: Case,
        (server, client, warm): (Server, Arc<EvidenceClient>, Option<Arc<Snapshot>>),
    ) -> Result<(), Duration> {
        let (expected, wait) = case.expected();
        let started = Instant::now();
        let result = self.acquire(&client, case.check).await;
        let elapsed = started.elapsed();
        assert!(elapsed >= wait, "{case:?} took {elapsed:?}, not {wait:?}");
        // A case that returns at once never waits for the hedge delay. Overlapping cases that
        // wait share the runner, so their bound leaves room for each other's verification.
        let slack = if wait.is_zero() {
            Duration::from_millis(800)
        } else {
            Duration::from_millis(1500)
        };
        if elapsed >= wait + slack {
            return Err(elapsed);
        }
        let acquisition = client.acquisition.lock().await;
        let actual = Outcome {
            result: result
                .as_ref()
                .map(|snapshot| self.edition(snapshot))
                .map_err(Failure::of),
            cached: acquisition.representations.clone().map(|representation| {
                representation
                    .and_then(|representation| representation.etag)
                    .map(|etag| etag.to_str().unwrap().to_owned())
            }),
            requests: server.state.requests.lock().unwrap().clone(),
            current: client
                .current()
                .unwrap()
                .map(|snapshot| self.edition(&snapshot)),
        };
        assert_eq!(actual, expected, "{case:?}");
        assert_eq!(
            acquisition.retry_after.is_some(),
            result.is_err(),
            "{case:?}"
        );
        drop(acquisition);
        if let Ok(snapshot) = &result {
            assert!(Arc::ptr_eq(snapshot, &client.current().unwrap().unwrap()));
            // A repeated delivery returns the very snapshot the client held.
            if let Some(warm) = &warm
                && actual.result == Ok(Edition::Old)
            {
                assert!(Arc::ptr_eq(snapshot, warm), "{case:?}");
            }
        } else {
            // A failed acquisition pauses every recovery without contacting either origin.
            let sent = server.state.requests.lock().unwrap().len();
            let again = self.acquire(&client, true).await;
            assert_eq!(
                again.map(|_| ()).map_err(|error| Failure::of(&error)),
                Err(Failure::Cooldown),
                "{case:?}"
            );
            assert_eq!(
                server.state.requests.lock().unwrap().len(),
                sent,
                "{case:?}"
            );
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pair_of_origin_behaviors_follows_the_hedged_acquisition_model() {
    let editions = Editions::new();
    let mut cases = vec![];
    for primary in BEHAVIORS {
        for replica in BEHAVIORS {
            for check in [false, true] {
                for warm in [false, true] {
                    cases.push(Case {
                        origins: [primary, replica],
                        check,
                        warm,
                    });
                }
            }
        }
    }
    let (instant, waiting): (Vec<_>, Vec<_>) = cases
        .into_iter()
        .partition(|case| case.expected().1.is_zero());
    assert_eq!((instant.len(), waiting.len()), (270, 130));
    // Cases that return at once run a few at a time, so a busy runner cannot stretch one past the
    // hedge delay.
    let permits = Arc::new(Semaphore::new(4));
    let mut running = JoinSet::new();
    for case in instant {
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        let editions = editions.clone();
        running.spawn(async move {
            editions.prepare(case).await.await;
            drop(permit);
        });
    }
    while let Some(result) = running.join_next().await {
        result.unwrap();
    }
    // Cases that wait overlap once all are ready. Their starts are spread, and similar cases
    // are spread apart, so only a few verify evidence at any moment.
    let mut preparing = JoinSet::new();
    for (index, case) in waiting.into_iter().enumerate() {
        let order = index * 37 % 130;
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        let editions = editions.clone();
        preparing.spawn(async move {
            let prepared = editions.prepare(case).await;
            drop(permit);
            (order, prepared)
        });
    }
    for (order, case) in preparing.join_all().await {
        running.spawn(async move {
            tokio::time::sleep(Duration::from_millis(60) * u32::try_from(order).unwrap()).await;
            case.await;
        });
    }
    while let Some(result) = running.join_next().await {
        result.unwrap();
    }
}
