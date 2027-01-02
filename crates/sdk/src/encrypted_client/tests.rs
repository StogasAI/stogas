use super::*;
use crate::{
    encrypted_http::tests::{Records, Server, SharedServer, session, shared},
    evidence_client::tests::hardware_session,
};
use axum::{
    Router,
    body::to_bytes,
    http::{StatusCode, header},
    routing::post,
};
use serde_json::Value;
use stogas_core::channel::Kind;

async fn fixture(sessions: usize) -> (Client, Arc<Owner>, SharedServer, Arc<RequestContext>) {
    let (evidence, snapshot, appraisal) = hardware_session().await;
    let client = Client::new(
        evidence,
        Url::parse("https://example.test/v1/session").unwrap(),
        Environment::Staging,
        KeyExchange::MlKem1024P384,
        NonZeroUsize::new(sessions).unwrap(),
    );
    let context = Arc::new(RequestContext {
        snapshot: Arc::clone(&snapshot),
        session: Arc::clone(&appraisal),
    });
    let (session, server) = session();
    let owner = Arc::new(Owner::new(
        encrypted_setup::Connection {
            session,
            snapshot,
            appraisal,
        },
        client.inner.evidence.carriage(),
        Arc::clone(&client.inner.changed),
        SystemTime::now(),
    ));
    client
        .inner
        .state
        .lock()
        .unwrap()
        .owners
        .push(Arc::clone(&owner));
    (client, owner, shared(server), context)
}
// Another session, on the named gateway, after the existing ones.
fn add_owner(
    client: &Client,
    context: &RequestContext,
    node_id: &str,
) -> (Arc<Owner>, SharedServer) {
    add_owner_over(client, context, node_id, client.inner.evidence.carriage())
}
fn add_owner_over(
    client: &Client,
    context: &RequestContext,
    node_id: &str,
    http: HttpsClient,
) -> (Arc<Owner>, SharedServer) {
    let (session, server) = session();
    let mut owner = Owner::new(
        encrypted_setup::Connection {
            session,
            snapshot: Arc::clone(&context.snapshot),
            appraisal: Arc::clone(&context.session),
        },
        http,
        Arc::clone(&client.inner.changed),
        SystemTime::now(),
    );
    node_id.clone_into(&mut owner.node_id);
    let owner = Arc::new(owner);
    let mut state = client.inner.state.lock().unwrap();
    state.owners.push(Arc::clone(&owner));
    state.spread_at = Instant::now();
    drop(state);
    (owner, shared(server))
}
/// The next request's session, and whether another one opens beside it.
fn next(client: &Client) -> (Lease, ClientRequest, Option<Opening>) {
    match client.next().unwrap() {
        Next::Send(selected, opening) => {
            let (lease, request) = *selected;
            (lease, request, opening)
        }
        _ => panic!("expected an open session"),
    }
}
fn ready(client: &Client) -> (Lease, ClientRequest) {
    let (lease, request, opening) = next(client);
    assert!(opening.is_none());
    (lease, request)
}
fn request() -> Request<Bytes> {
    Request::post("/v1/responses")
        .body(Bytes::from_static(b"{}"))
        .unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn id(owner: &Owner) -> [u8; 32] {
    *owner.state.lock().unwrap().core.id()
}

// Each session request as its session's position and node ID. `None` is a setup.
type Arrivals = Arc<std::sync::Mutex<Vec<Option<(usize, String)>>>>;

// Answers each request inside the session that sent it. `reply` receives the
// session's position and the arrival order, and returns `None` to admit the
// request or `Some(refused)` for a 503. No new session can start.
async fn gateway(
    sessions: Vec<([u8; 32], SharedServer)>,
    reply: impl Fn(usize, usize) -> Option<bool> + Clone + Send + Sync + 'static,
) -> (Server, Arrivals) {
    let arrivals = Arrivals::default();
    let observed = Arc::clone(&arrivals);
    let sessions = Arc::new(sessions);
    let server = Server::new(Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| {
            let sessions = Arc::clone(&sessions);
            let arrivals = Arc::clone(&observed);
            let reply = reply.clone();
            async move {
                let Some(node) = request.headers().get("stogas-node-id") else {
                    arrivals.lock().unwrap().push(None);
                    return Response::builder().status(503).body(Body::empty()).unwrap();
                };
                let node = node.to_str().unwrap().to_owned();
                let wire = to_bytes(request.into_body(), 65536).await.unwrap();
                let target = sessions
                    .iter()
                    .position(|(id, _)| wire[6..38] == id[..])
                    .unwrap();
                let index = {
                    let mut arrivals = arrivals.lock().unwrap();
                    arrivals.push(Some((target, node)));
                    arrivals.len() - 1
                };
                let mut records = Records::new(
                    &sessions[target].1,
                    u64::from_be_bytes(wire[38..46].try_into().unwrap()),
                );
                let mut rest = &wire[46..];
                while !rest.is_empty() {
                    let size = channel::record_size(&rest[..4]).unwrap();
                    records.open(&rest[..size]);
                    rest = &rest[size..];
                }
                let outcome = reply(target, index);
                let mut metadata = serde_json::json!({
                    "status": if outcome.is_some() { 503 } else { 200 },
                    "headers": {"retry-after": "1"},
                });
                if outcome == Some(true) {
                    metadata["refused"] = true.into();
                }
                let bytes = [
                    records.seal(Kind::Padding, &[]),
                    records.seal(Kind::Metadata, &serde_json::to_vec(&metadata).unwrap()),
                    records.seal(
                        Kind::Data,
                        if outcome.is_some() {
                            b"unavailable"
                        } else {
                            b"admitted"
                        },
                    ),
                    records.seal(Kind::Finished, &[]),
                ]
                .concat();
                Response::builder()
                    .header(header::CONTENT_TYPE, encrypted_setup::CONTENT_TYPE)
                    .body(Body::from(bytes))
                    .unwrap()
            }
        }),
    ))
    .await;
    (server, arrivals)
}

#[tokio::test]
async fn authenticated_refusal_preserves_inflight_bodies_and_only_replaces_future_work() {
    for refused in [false, true] {
        let (mut client, owner, peer, context) = fixture(1).await;
        let (server, arrivals) = gateway(vec![(id(&owner), peer)], move |_, index| {
            (index == 1).then_some(refused)
        })
        .await;
        Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
        let mut responses = Vec::new();
        for _ in 0..2 {
            let (lease, exchange) = ready(&client);
            responses.push(
                client
                    .exchange(
                        request(),
                        deadline(),
                        (lease, exchange, Arc::clone(&context)),
                    )
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            arrivals.lock().unwrap().len(),
            2,
            "inference must never be replayed"
        );
        assert_eq!(owner.state.lock().unwrap().retired, refused);
        assert_eq!(owner.state.lock().unwrap().active, 2);
        let future = client.next().unwrap();
        if refused {
            assert!(matches!(future, Next::Open(_)));
        } else {
            assert!(
                matches!(future, Next::Send(..)),
                "ordinary 503 must preserve the session"
            );
        }
        drop(future);
        let unavailable = own(responses.pop().unwrap(), None, deadline())
            .await
            .unwrap();
        assert_eq!(unavailable.status(), 503);
        assert_eq!(unavailable.headers()[header::RETRY_AFTER], "1");
        assert_eq!(
            to_bytes(unavailable.into_body(), 1024).await.unwrap(),
            "unavailable"
        );
        let admitted = own(responses.pop().unwrap(), None, deadline())
            .await
            .unwrap();
        assert_eq!(admitted.status(), 200);
        assert_eq!(
            to_bytes(admitted.into_body(), 1024).await.unwrap(),
            "admitted"
        );
        assert_eq!(owner.state.lock().unwrap().active, 0);
    }
}

#[tokio::test]
async fn a_refused_request_goes_once_to_a_session_on_another_gateway() {
    let (mut client, first, first_peer, context) = fixture(4).await;
    let (second, second_peer) = add_owner(&client, &context, &first.node_id);
    let (other, other_peer) = add_owner(&client, &context, "other");
    let (server, arrivals) = gateway(
        vec![
            (id(&first), first_peer),
            (id(&second), second_peer),
            (id(&other), other_peer),
        ],
        |session, _| (session != 2).then_some(true),
    )
    .await;
    Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
    let response = client.send(request(), deadline()).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.extensions().get::<Arc<RequestContext>>().is_some());
    assert_eq!(
        *arrivals.lock().unwrap(),
        [
            Some((0, first.node_id.clone())),
            Some((2, "other".to_owned()))
        ]
    );
    assert!(first.state.lock().unwrap().retired);
    assert!(
        second.state.lock().unwrap().retired,
        "a draining gateway refuses on each of its sessions"
    );
    assert!(!other.state.lock().unwrap().retired);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        "admitted"
    );
    drop(ready(&client));
    assert_eq!(client.inner.state.lock().unwrap().owners.len(), 1);
}

#[tokio::test]
async fn a_request_is_resent_at_most_once_and_never_after_an_ordinary_503() {
    for refused in [true, false] {
        let (mut client, first, first_peer, context) = fixture(2).await;
        let (other, other_peer) = add_owner(&client, &context, "other");
        let (server, arrivals) = gateway(
            vec![(id(&first), first_peer), (id(&other), other_peer)],
            move |_, _| Some(refused),
        )
        .await;
        Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
        let response = client.send(request(), deadline()).await.unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            "unavailable"
        );
        let mut expected = vec![Some((0, first.node_id.clone()))];
        if refused {
            expected.push(Some((1, "other".to_owned())));
        }
        assert_eq!(*arrivals.lock().unwrap(), expected);
        assert_eq!(first.state.lock().unwrap().retired, refused);
    }
}

#[tokio::test]
async fn the_refusal_stands_when_no_other_session_can_start() {
    let (mut client, owner, peer, _) = fixture(1).await;
    let (server, arrivals) = gateway(vec![(id(&owner), peer)], |_, _| Some(true)).await;
    Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
    let response = client.send(request(), deadline()).await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()[header::RETRY_AFTER], "1");
    assert!(response.extensions().get::<Arc<RequestContext>>().is_some());
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        "unavailable"
    );
    assert_eq!(
        *arrivals.lock().unwrap(),
        [Some((0, owner.node_id.clone())), None, None],
        "the resend tries one setup, twice, and sends nothing"
    );
}

#[tokio::test]
async fn one_session_takes_every_request_until_its_idle_hint() {
    let (client, owner, server, _) = fixture(1).await;
    // No reply has arrived, and nothing bounds the requests that wait for one.
    let taken = || {
        let (lease, request, _) = next(&client);
        (lease, request)
    };
    let mut requests: Vec<_> = (0..1_000).map(|_| taken()).collect();
    assert_eq!(owner.state.lock().unwrap().active, 1_000);
    let mut peer = Records::new(&server, 999);
    peer.open(&requests[999].1.seal(Kind::Metadata, b"{}").unwrap());
    requests[999]
        .1
        .open(&mut peer.seal(Kind::Padding, &[]))
        .unwrap();
    owner.state.lock().unwrap().dispatched = SystemTime::now() - Duration::from_secs(599);
    let next = taken();
    assert_eq!(next.1.number(), 1_000);
    // Each request, not each response, renews the session.
    assert!(owner.state.lock().unwrap().dispatched.elapsed().unwrap() < Duration::from_secs(1));
    owner.state.lock().unwrap().dispatched = SystemTime::now() - Duration::from_mins(10);
    // The gateway counts from the end of each request, so the client stops first,
    // even while responses still arrive on the session.
    let Next::Open(opening) = client.next().unwrap() else {
        panic!("expired owner was reused")
    };
    assert!(owner.state.lock().unwrap().retired);
    assert_eq!(client.inner.state.lock().unwrap().owners.len(), 1);
    assert!(matches!(client.next().unwrap(), Next::Wait));
    drop(opening);
    assert!(!client.inner.state.lock().unwrap().opening);
    drop(next);
    drop(requests);
    assert_eq!(owner.state.lock().unwrap().active, 0);
    assert!(matches!(client.next().unwrap(), Next::Open(_)));
    assert!(client.inner.state.lock().unwrap().owners.is_empty());
}

#[tokio::test]
async fn sessions_that_share_the_requests_open_while_all_before_them_are_busy() {
    let (client, first, _, context) = fixture(3).await;
    drop(ready(&client));
    let a = ready(&client);
    let (lease, _request, opening) = next(&client);
    assert!(Arc::ptr_eq(&lease.owner, &first));
    // One setup runs at a time, and no request waits for it.
    let opening = opening.expect("every open session was busy");
    let during = ready(&client);
    assert!(Arc::ptr_eq(&during.0.owner, &first));
    drop(opening);
    // The idle session takes the next request, so no other one opens yet.
    let (second, _) = add_owner(&client, &context, "second");
    let b = ready(&client);
    assert!(Arc::ptr_eq(&b.0.owner, &second));
    let (c, _request, opening) = next(&client);
    assert!(
        Arc::ptr_eq(&c.owner, &second),
        "the least busy session takes the request"
    );
    drop(opening.expect("a third session may share the requests"));
    let (third, _) = add_owner(&client, &context, "third");
    let held: Vec<_> = (0..9).map(|_| ready(&client)).collect();
    let mut active = [&first, &second, &third].map(|owner| owner.state.lock().unwrap().active);
    active.sort_unstable();
    assert_eq!(
        active,
        [4, 5, 5],
        "the three share the load, and a fourth never opens"
    );
    drop((a, lease, during, b, c, held));
}

#[tokio::test]
async fn a_full_session_opens_another_and_takes_every_request_until_then() {
    let (client, first, _, context) = fixture(1).await;
    let mut held: Vec<_> = (0..CONNECTION_REQUESTS).map(|_| ready(&client)).collect();
    let (lease, request, opening) = next(&client);
    assert!(Arc::ptr_eq(&lease.owner, &first));
    held.push((lease, request));
    // One setup runs at a time.
    held.push(ready(&client));
    assert_eq!(first.state.lock().unwrap().active, CONNECTION_REQUESTS + 2);
    drop(opening.expect("the only session was full"));
    let (second, _) = add_owner(&client, &context, "second");
    let mut others: Vec<_> = (0..CONNECTION_REQUESTS).map(|_| ready(&client)).collect();
    assert_eq!(second.state.lock().unwrap().active, CONNECTION_REQUESTS);
    // Both are full, and the second carries less.
    let (lease, request, opening) = next(&client);
    assert!(Arc::ptr_eq(&lease.owner, &second));
    others.push((lease, request));
    drop(opening.expect("every session was full"));
    let (third, _) = add_owner(&client, &context, "third");
    // Each has room for one request again. The oldest takes it, so that the others go idle.
    held.truncate(CONNECTION_REQUESTS - 1);
    others.truncate(CONNECTION_REQUESTS - 1);
    for owner in [&first, &second, &third] {
        let taken = ready(&client);
        assert!(Arc::ptr_eq(&taken.0.owner, owner));
        held.push(taken);
    }
    drop((held, others));
}

#[tokio::test]
async fn a_session_whose_gateway_stopped_answering_takes_no_new_request_until_it_answers() {
    use crate::https::tests::{Relay, tls_server, trusting, version};
    let server = tls_server("localhost", &[b"h2"]).await;
    let relay = Relay::new(server.address).await;
    let url = format!("https://localhost:{}/", relay.port);
    let (client, first, _, context) = fixture(1).await;
    first.retire();
    let https = trusting(crate::network::Network::direct(), &server.certificate);
    version(&https, &url).await.unwrap();
    let (owner, _) = add_owner_over(&client, &context, "node", https);
    relay.pass(false);
    let (http, _under_way) = owner.http.client();
    let under_way = tokio::spawn({
        let url = url.clone();
        async move { version(&http, &url).await }
    });
    // The server was last heard a moment ago, which a busy machine can make long.
    tokio::time::pause();
    for (waits, takes) in [(6500, true), (1100, false)] {
        tokio::time::sleep(Duration::from_millis(waits)).await;
        assert_eq!(matches!(client.next().unwrap(), Next::Send(..)), takes);
    }
    // A session through another gateway takes the requests meanwhile.
    let (other, _) = add_owner(&client, &context, "other");
    assert!(Arc::ptr_eq(&ready(&client).0.owner, &other));
    tokio::time::resume();
    relay.pass(true);
    assert_eq!(under_way.await.unwrap().unwrap(), "HTTP/2.0");
    assert!(Arc::ptr_eq(&ready(&client).0.owner, &owner));
    assert_eq!(relay.connections(), 1);
}

#[tokio::test]
async fn each_session_has_connections_of_its_own() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let peers = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&peers);
    let server = Server::new(Router::new().route(
        "/v1/session",
        post(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                observed.lock().unwrap().push(peer.port());
            },
        ),
    ))
    .await;
    let (client, first, _, context) = fixture(2).await;
    let (second, _) = add_owner(&client, &context, "second");
    for owner in [&first, &second].repeat(3) {
        let exchange = owner.state.lock().unwrap().core.request().unwrap();
        let endpoint = server.endpoint.clone();
        let sent = encrypted_http::send(
            &owner.http,
            endpoint,
            "node",
            exchange,
            request(),
            deadline(),
        );
        assert!(sent.await.is_err(), "the server answers without encryption");
    }
    let peers = std::mem::take(&mut *peers.lock().unwrap());
    assert_eq!(peers.len(), 6);
    for (index, peer) in peers.iter().enumerate() {
        let other = peers.iter().skip(1 - index % 2).step_by(2);
        assert!(other.into_iter().all(|other| other != peer), "{peers:?}");
    }
}

#[tokio::test]
async fn a_session_that_fails_to_open_beside_another_fails_no_request() {
    let (mut client, owner, peer, _) = fixture(2).await;
    let (server, arrivals) = gateway(vec![(id(&owner), peer)], |_, _| None).await;
    Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
    let first = client.send(request(), deadline()).await.unwrap();
    // The first response is still open, so another session opens beside this one.
    let second = client.send(request(), deadline()).await.unwrap();
    for response in [first, second] {
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            "admitted"
        );
    }
    timeout_at(deadline(), async {
        while client.inner.state.lock().unwrap().opening {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut arrivals = arrivals.lock().unwrap().clone();
    arrivals.sort();
    let sent = Some((0, owner.node_id.clone()));
    assert_eq!(arrivals, [None, None, sent.clone(), sent]);
    assert!(!owner.state.lock().unwrap().retired);
    // Another session tries again only after a pause, while every open one is busy.
    let held = [ready(&client), ready(&client)];
    tokio::time::pause();
    tokio::time::advance(PAUSE).await;
    drop(next(&client).2.expect("the pause is over"));
    drop(held);
}

/// The first request waits for the session that opens ahead of it, and opens its own once that
/// failed.
#[tokio::test]
async fn a_session_that_failed_to_open_ahead_leaves_the_first_request_to_open_its_own() {
    let (mut client, ..) = fixture(1).await;
    let (server, arrivals) = gateway(Vec::new(), |_, _| None).await;
    Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
    let opens = || {
        client.open_first();
        client.inner.state.lock().unwrap().opening
    };
    assert!(!opens(), "a session is open");
    client.inner.state.lock().unwrap().owners.clear();
    assert!(opens() && opens());
    let failed = client.send(request(), deadline()).await;
    assert!(matches!(failed, Err(Error::Setup(_))));
    // Two setups, each of which asked once more.
    assert_eq!(*arrivals.lock().unwrap(), vec![None; 4]);
    client.close(deadline()).await.unwrap();
    assert!(!opens(), "the client is closed");
}

#[tokio::test]
async fn sessions_that_only_finish_their_responses_do_not_hold_back_a_new_session() {
    let (client, first, _, context) = fixture(1).await;
    let streaming = ready(&client);
    first.retire();
    let Next::Open(opening) = client.next().unwrap() else {
        panic!("one retired session held back its replacement")
    };
    drop(opening);
    let (second, _) = add_owner(&client, &context, "second");
    let also_streaming = ready(&client);
    assert!(Arc::ptr_eq(&also_streaming.0.owner, &second));
    second.retire();
    // Two retired sessions still stream, and one carries the requests.
    assert_eq!(client.inner.state.lock().unwrap().owners.len(), 2);
    assert!(matches!(client.next().unwrap(), Next::Open(_)));
    drop((streaming, also_streaming));
    assert!(matches!(client.next().unwrap(), Next::Open(_)));
    assert!(client.inner.state.lock().unwrap().owners.is_empty());
}

#[tokio::test]
async fn a_session_dispatched_after_the_current_wall_time_is_not_reused() {
    let (client, owner, _, _) = fixture(1).await;
    owner.state.lock().unwrap().dispatched = SystemTime::now() + Duration::from_mins(1);
    assert!(matches!(client.next().unwrap(), Next::Open(_)));
    assert!(owner.state.lock().unwrap().retired);
    assert!(client.inner.state.lock().unwrap().owners.is_empty());
}

#[tokio::test]
async fn close_waits_for_response_owners_and_forces_only_at_deadline() {
    let (client, owner, _, context) = fixture(1).await;
    let (lease, request) = ready(&client);
    drop(request);
    let mut response = OwnedResponse {
        source: Body::from_stream(stream::pending::<Result<Bytes, std::io::Error>>())
            .into_data_stream(),
        lease,
        _context: context,
    };
    let close = client.close(Instant::now() + Duration::from_millis(50));
    let (closed, response_result) = tokio::join!(close, response.next());
    assert!(matches!(closed, Err(Error::CloseDeadline)));
    assert!(response_result.is_err());
    assert_eq!(
        owner.state.lock().unwrap().active,
        1,
        "cancel signal cannot release owned response state"
    );
    assert!(matches!(client.next(), Err(Error::Closed)));
    drop(response);
    assert_eq!(owner.state.lock().unwrap().active, 0);
    client
        .close(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
async fn graceful_close_authenticates_one_terminal_exchange_and_is_idempotent() {
    let (mut client, owner, server, _) = fixture(1).await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let node_id = owner.node_id.clone();
    let app = Router::new().route(
        "/v1/session",
        post(move |request: Request<Body>| {
            let observed = Arc::clone(&observed);
            let node_id = node_id.clone();
            async move {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                assert_eq!(request.headers()["stogas-node-id"], node_id);
                assert!(!request.headers().contains_key("authorization"));
                let wire = to_bytes(request.into_body(), 65536).await.unwrap();
                let number = u64::from_be_bytes(wire[38..46].try_into().unwrap());
                assert_eq!(number, 0);
                let mut peer = Records::new(&server, 0);
                let first = channel::record_size(&wire[46..50]).unwrap();
                let (kind, metadata) = peer.open(&wire[46..46 + first]);
                assert_eq!(kind, Kind::Metadata);
                let metadata: Value = serde_json::from_slice(&metadata).unwrap();
                assert_eq!(metadata["method"], "DELETE");
                assert_eq!(metadata["path"], "/v1/session");
                assert_eq!(peer.open(&wire[46 + first..]), (Kind::Finished, vec![]));
                let wire = [
                    peer.seal(Kind::Metadata, br#"{"status":204,"headers":{}}"#),
                    peer.seal(Kind::Finished, &[]),
                ]
                .concat();
                Response::builder()
                    .header(header::CONTENT_TYPE, encrypted_setup::CONTENT_TYPE)
                    .body(Body::from(wire))
                    .unwrap()
            }
        }),
    );
    let server = Server::new(app).await;
    Arc::get_mut(&mut client.inner).unwrap().endpoint = server.endpoint.clone();
    client
        .close(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    client
        .close(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(matches!(
        owner.state.lock().unwrap().core.request(),
        Err(channel::Error::Closed)
    ));
}

#[tokio::test]
async fn cancelled_requests_leave_the_session_and_its_open_response_usable() {
    let (client, owner, server, _) = fixture(1).await;
    let (lease, mut active) = ready(&client);
    let mut peer = Records::new(&server, 0);
    peer.open(&active.seal(Kind::Metadata, b"{}").unwrap());
    active.open(&mut peer.seal(Kind::Padding, &[])).unwrap();
    for number in 1..=1_000 {
        assert_eq!(ready(&client).1.number(), number);
    }
    let (later, mut request) = ready(&client);
    let mut after = Records::new(&server, 1_001);
    after.open(&request.seal(Kind::Metadata, b"{}").unwrap());
    request.open(&mut after.seal(Kind::Padding, &[])).unwrap();
    // A session that ended leaves the next request to a new one, and its open response finishes.
    owner.state.lock().unwrap().core.close();
    let Next::Open(_opening) = client.next().unwrap() else {
        panic!("a session that ended took a request")
    };
    assert!(owner.state.lock().unwrap().retired);
    assert_eq!(owner.state.lock().unwrap().active, 2);
    active
        .open(&mut peer.seal(Kind::Metadata, br#"{"status":200,"headers":{}}"#))
        .unwrap();
    active.open(&mut peer.seal(Kind::Finished, &[])).unwrap();
    active.complete().unwrap();
    drop((lease, active, later, request));
    assert_eq!(owner.state.lock().unwrap().active, 0);
}

#[tokio::test]
async fn a_setup_that_was_lost_or_refused_goes_once_more_over_a_new_connection() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const REFUSED: &str = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n";
    const UNKNOWN: &str = "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n";
    const HALF: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/vnd.stogas.session\r\ncontent-length: 9\r\n\r\nhalf";
    // The answers of a gateway that loses the connection before or within its first answer, or that
    // has no room for a session and leaves the connection open.
    for (answers, lost) in [
        (["", REFUSED], true),
        ([HALF, REFUSED], true),
        ([REFUSED, REFUSED], false),
        ([REFUSED, UNKNOWN], false),
        ([UNKNOWN, ""], false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, owner, _, _) = fixture(1).await;
        owner.retire();
        Arc::get_mut(&mut client.inner).unwrap().endpoint = Url::parse(&format!(
            "http://{}/v1/session",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let hellos = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&hellos);
        let server = tokio::spawn(async move {
            let mut open = Vec::new();
            for answer in answers {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let hello = loop {
                    socket.read_buf(&mut request).await.unwrap();
                    let Some(end) = request.windows(4).position(|end| end == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = std::str::from_utf8(&request[..end]).unwrap().to_lowercase();
                    let (_, length) = head.split_once("content-length: ").unwrap();
                    let length: usize = length.lines().next().unwrap().parse().unwrap();
                    if request.len() == end + 4 + length {
                        break request[end + 4..].to_vec();
                    }
                };
                received.lock().unwrap().push(hello);
                socket.write_all(answer.as_bytes()).await.unwrap();
                if !lost {
                    open.push(socket);
                }
            }
            std::future::pending::<()>().await;
            drop(open);
        });
        let error = client.send(request(), deadline()).await.err().unwrap();
        server.abort();
        let hellos = hellos.lock().unwrap();
        let last = if answers[0] == UNKNOWN {
            assert_eq!(hellos.len(), 1, "another connection changes nothing");
            answers[0]
        } else {
            assert_eq!(hellos.len(), 2);
            assert_eq!(hellos[0], hellos[1]);
            answers[1]
        };
        assert!(
            match error {
                Error::Setup(encrypted_setup::Error::Refused) => last == REFUSED,
                Error::Setup(encrypted_setup::Error::Response(status)) => {
                    last == UNKNOWN && status == StatusCode::BAD_REQUEST
                }
                _ => false,
            },
            "{error} after {answers:?}"
        );
    }
}
