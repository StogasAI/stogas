use super::*;
use crate::network::{MAX_IDLE, REPLY_WINDOW};
use http_body_util::BodyExt as _;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
    sync::{mpsc, oneshot},
};

struct Started {
    channel: usize,
    path: String,
    body: h2::RecvStream,
    response: h2::server::SendResponse<Bytes>,
}
impl Started {
    fn respond(mut self, bytes: &'static [u8], finish: bool) -> h2::SendStream<Bytes> {
        let mut stream = self
            .response
            .send_response(Response::new(()), false)
            .unwrap();
        stream.send_data(Bytes::from_static(bytes), finish).unwrap();
        stream
    }
}
enum Command {
    Goaway,
    Disconnect,
    /// Neither read nor write for this long, as when a router has forgotten the connection.
    Silence(Duration),
}
struct Harness {
    started: mpsc::UnboundedReceiver<Started>,
    commands: Arc<Mutex<Vec<mpsc::UnboundedSender<Command>>>>,
    calls: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
}
const SETUP: Duration = Duration::from_secs(15);
const HOUR: Duration = Duration::from_hours(1);
/// Takes a connection without asking who its other end is.
async fn trust<T, M>(opener: Opener, io: T, metadata: M) -> Result<(Connection, M), Error>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (connection, _) = opener.open(io).await.map_err(failed)?;
    Ok((connection, metadata))
}
fn failed(error: hyper::Error) -> Error {
    Error::Connect(Box::new(error))
}
/// A connector that never connects.
fn stuck() -> std::future::Pending<Result<(Connection, ()), Error>> {
    std::future::pending()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn harness(connections: usize, streams: u32) -> (Pool<usize>, Harness) {
    let (started_tx, started) = mpsc::unbounded_channel();
    let commands = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let connections = NonZeroUsize::new(connections).unwrap();
    let pool = Pool::new(connections, SETUP, {
        let calls = Arc::clone(&calls);
        let commands = Arc::clone(&commands);
        let live = Arc::clone(&live);
        move |_, opener| {
            let number = calls.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(1024 * 1024);
            let (command, mut command_rx) = mpsc::unbounded_channel();
            commands.lock().unwrap().push(command);
            let started = started_tx.clone();
            let live = Arc::clone(&live);
            tokio::spawn(async move {
                live.fetch_add(1, Ordering::SeqCst);
                let mut server = h2::server::Builder::new()
                    .max_concurrent_streams(streams)
                    .max_send_buffer_size(1 << 30)
                    .handshake(server)
                    .await
                    .unwrap();
                loop {
                    tokio::select! {
                        command = command_rx.recv() => match command {
                            Some(Command::Goaway) => server.graceful_shutdown(),
                            Some(Command::Silence(time)) => tokio::time::sleep(time).await,
                            Some(Command::Disconnect) | None => break,
                        },
                        request = server.accept() => match request {
                            Some(Ok((request, response))) => {
                                let (parts, body) = request.into_parts();
                                if started.send(Started { channel: number, path: parts.uri.path().to_owned(), body, response }).is_err() { break; }
                            },
                            Some(Err(_)) | None => break,
                        },
                    }
                }
                live.fetch_sub(1, Ordering::SeqCst);
            });
            trust(opener, client, number)
        }
    });
    (
        pool,
        Harness {
            started,
            commands,
            calls,
            live,
        },
    )
}
impl Harness {
    fn send(&self, channel: usize, command: Command) {
        assert!(self.commands.lock().unwrap()[channel].send(command).is_ok());
    }
}
async fn start(
    pool: &Pool<usize>,
    path: &str,
) -> tokio::task::JoinHandle<Result<Response<OwnedBody<Incoming>>, Error>> {
    let permit = pool.acquire(deadline()).await.unwrap();
    let request = Request::builder()
        .uri(format!("https://gateway.test{path}"))
        .body(Bytes::new())
        .unwrap();
    tokio::spawn(permit.send(request, deadline()))
}
/// A request that may take an hour, and the server's side of it.
async fn long_request(
    pool: &Pool<usize>,
    server: &mut Harness,
) -> (
    tokio::task::JoinHandle<Result<Response<OwnedBody<Incoming>>, Error>>,
    Started,
) {
    let permit = pool.acquire(deadline()).await.unwrap();
    let request = Request::get("https://gateway.test/long")
        .body(Bytes::new())
        .unwrap();
    let call = tokio::spawn(permit.send(request, Instant::now() + HOUR));
    (call, next(server).await)
}
/// Pretend that the first connection's last stream ended at `used`.
fn set_used(pool: &Pool<usize>, used: SystemTime) {
    *pool.inner.state.lock().unwrap().channels[0]
        .activity
        .used
        .lock()
        .unwrap() = used;
}
async fn next(harness: &mut Harness) -> Started {
    timeout_at(deadline(), harness.started.recv())
        .await
        .unwrap()
        .unwrap()
}
async fn until(mut condition: impl FnMut() -> bool) {
    timeout_at(deadline(), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn text(response: Response<OwnedBody<Incoming>>) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}
fn channels<M>(pool: &Pool<M>) -> usize {
    pool.inner.state.lock().unwrap().channels.len()
}

#[tokio::test]
async fn opens_another_connection_only_once_every_open_one_is_full() {
    let (pool, mut server) = harness(1, 2);
    let mut calls = Vec::new();
    let mut seen = Vec::new();
    // The fifth finds two full connections: no maximum holds a request back.
    for (path, channel) in [("/a", 0), ("/b", 0), ("/c", 1), ("/d", 1), ("/e", 2)] {
        calls.push(start(&pool, path).await);
        seen.push(next(&mut server).await);
        assert_eq!(seen.last().unwrap().channel, channel, "{path}");
    }
    // Headers do not release the response's stream.
    let stream = seen.remove(0).respond(b"a", false);
    let response = calls.remove(0).await.unwrap().unwrap();
    let sixth = start(&pool, "/f").await;
    seen.push(next(&mut server).await);
    assert_eq!(seen.last().unwrap().channel, 2);
    calls.push(sixth);
    drop(response);
    drop(stream);
    // The oldest connection with room serves again, so that later ones go idle.
    let permit = pool.acquire(deadline()).await.unwrap();
    assert_eq!(*permit.metadata, 0);
    drop(permit);
    assert_eq!(server.calls.load(Ordering::SeqCst), 3);
    for request in seen {
        request.respond(b"done", true);
    }
    for call in calls {
        assert_eq!(text(call.await.unwrap().unwrap()).await, "done");
    }
    pool.close(deadline()).await.unwrap();
    until(|| server.live.load(Ordering::SeqCst) == 0).await;
    assert!(matches!(pool.acquire(deadline()).await, Err(Error::Closed)));
}

#[tokio::test]
async fn replies_that_nobody_reads_hold_up_no_other() {
    let (pool, mut server) = harness(1, 100);
    let mut unread = Vec::new();
    for _ in 0..4 {
        let call = start(&pool, "/unread").await;
        let mut reply = next(&mut server).await.respond(b"", false);
        let size = REPLY_WINDOW as usize;
        reply.reserve_capacity(2 * size);
        until(|| reply.capacity() == size).await;
        reply.send_data(vec![0; size].into(), true).unwrap();
        unread.push(call.await.unwrap().unwrap());
    }
    let call = start(&pool, "/read").await;
    next(&mut server).await.respond(b"done", true);
    assert_eq!(text(call.await.unwrap().unwrap()).await, "done");
    assert_eq!(server.calls.load(Ordering::SeqCst), 1);
    for reply in unread {
        assert_eq!(text(reply).await.len(), REPLY_WINDOW as usize);
    }
}

#[tokio::test]
async fn connections_that_share_the_requests_open_while_all_before_them_are_busy() {
    let (pool, mut server) = harness(3, 100);
    let a = pool.acquire(deadline()).await.unwrap();
    // The second request waits for no connection, and one opens for those after it.
    let b = pool.acquire(deadline()).await.unwrap();
    assert_eq!((*a.metadata, *b.metadata), (0, 0));
    until(|| channels(&pool) == 2).await;
    let c = pool.acquire(deadline()).await.unwrap();
    assert_eq!(
        *c.metadata, 1,
        "the least busy connection takes the request"
    );
    assert_eq!(
        server.calls.load(Ordering::SeqCst),
        2,
        "an idle connection was left"
    );
    let d = pool.acquire(deadline()).await.unwrap();
    assert_eq!(*d.metadata, 1);
    until(|| channels(&pool) == 3).await;
    let mut held = vec![a, b, c, d];
    for _ in 0..8 {
        held.push(pool.acquire(deadline()).await.unwrap());
    }
    for number in 0..3 {
        let carried = held.iter().filter(|permit| *permit.metadata == number);
        assert_eq!(carried.count(), 4);
    }
    assert_eq!(server.calls.load(Ordering::SeqCst), 3);
    drop(held);
    pool.close(deadline()).await.unwrap();
    assert!(server.started.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_fails_to_open_beside_another_fails_no_request() {
    let calls = Arc::new(AtomicUsize::new(0));
    let pool = Pool::new(NonZeroUsize::new(2).unwrap(), SETUP, {
        let calls = Arc::clone(&calls);
        move |_, opener| {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut server = h2::server::handshake(server).await.unwrap();
                while server.accept().await.is_some() {}
            });
            async move {
                if first {
                    trust(opener, client, 0).await
                } else {
                    Err(Error::Closed)
                }
            }
        }
    });
    let mut held = vec![pool.acquire(deadline()).await.unwrap()];
    // Each failure leaves a pause before another connection tries.
    for attempts in 2..=5 {
        for _ in 0..3 {
            held.push(pool.acquire(deadline()).await.unwrap());
            until(|| !pool.inner.state.lock().unwrap().connecting).await;
            assert_eq!(calls.load(Ordering::SeqCst), attempts);
        }
        tokio::time::advance(PAUSE).await;
    }
    assert_eq!(channels(&pool), 1);
    drop(held);
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn the_first_request_takes_the_connection_that_opened_ahead_of_it() {
    let (pool, mut server) = harness(1, 1);
    pool.open_first();
    // Whether the connection is still opening or already open, nothing else opens.
    pool.open_first();
    let call = start(&pool, "/").await;
    next(&mut server).await.respond(b"done", true);
    assert_eq!(text(call.await.unwrap().unwrap()).await, "done");
    pool.open_first();
    assert_eq!(server.calls.load(Ordering::SeqCst), 1);
    pool.close(deadline()).await.unwrap();
    pool.open_first();
    until(|| server.live.load(Ordering::SeqCst) == 0).await;
    assert_eq!(server.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_connection_that_failed_to_open_ahead_fails_no_request() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (fail, failure) = oneshot::channel();
    let failure = Arc::new(Mutex::new(Some(failure)));
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, {
        let calls = Arc::clone(&calls);
        move |_, opener| {
            calls.fetch_add(1, Ordering::SeqCst);
            let failure = failure.lock().unwrap().take();
            async move {
                if let Some(failure) = failure {
                    let () = failure.await.unwrap();
                    return Err(Error::Closed);
                }
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut server = h2::server::handshake(server).await.unwrap();
                    while server.accept().await.is_some() {}
                });
                trust(opener, client, ()).await
            }
        }
    });
    pool.open_first();
    // The request that waits for the connection opens its own once that failed.
    let request = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire(deadline()).await }
    });
    until(|| calls.load(Ordering::SeqCst) == 1).await;
    fail.send(()).unwrap();
    drop(request.await.unwrap().unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn successive_goaways_finish_their_work_and_hold_back_no_request() {
    let (pool, mut server) = harness(1, 1);
    let mut requests = Vec::new();
    for number in 0..3 {
        let request = start(&pool, "/").await;
        let seen = next(&mut server).await;
        assert_eq!(seen.channel, number);
        server.commands.lock().unwrap()[number]
            .send(Command::Goaway)
            .unwrap();
        until(|| {
            pool.inner.state.lock().unwrap().channels[number]
                .activity
                .retired
                .load(Ordering::Acquire)
        })
        .await;
        requests.push((request, seen));
    }
    for (request, seen) in requests {
        seen.respond(b"finished", true);
        assert_eq!(text(request.await.unwrap().unwrap()).await, "finished");
    }
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn cancelling_the_request_that_connects_leaves_the_setup_to_one_that_waits() {
    let entered = Arc::new(AtomicUsize::new(0));
    let pool: Pool<()> = Pool::new(NonZeroUsize::MIN, SETUP, {
        let entered = Arc::clone(&entered);
        move |_, _| {
            entered.fetch_add(1, Ordering::SeqCst);
            stuck()
        }
    });
    let request = || {
        let pool = pool.clone();
        tokio::spawn(async move { pool.acquire(deadline()).await })
    };
    let owner = request();
    until(|| entered.load(Ordering::SeqCst) == 1).await;
    let follower = request();
    tokio::task::yield_now().await;
    assert_eq!(entered.load(Ordering::SeqCst), 1);
    owner.abort();
    assert!(matches!(owner.await, Err(error) if error.is_cancelled()));
    until(|| entered.load(Ordering::SeqCst) == 2).await;
    follower.abort();
    assert!(matches!(follower.await, Err(error) if error.is_cancelled()));
    assert!(!pool.inner.state.lock().unwrap().connecting);
}

#[tokio::test]
async fn disconnect_after_dispatch_is_not_replayed_and_later_request_reconnects() {
    let (pool, mut server) = harness(1, 2);
    let request = start(&pool, "/once").await;
    let seen = next(&mut server).await;
    assert!(seen.body.is_end_stream());
    server.commands.lock().unwrap()[0]
        .send(Command::Disconnect)
        .unwrap();
    assert!(matches!(
        request.await.unwrap(),
        Err(Error::Request {
            not_sent: false,
            ..
        })
    ));
    assert_eq!(server.calls.load(Ordering::SeqCst), 1);
    let next_request = start(&pool, "/later").await;
    let seen = next(&mut server).await;
    assert_eq!((seen.channel, seen.path.as_str()), (1, "/later"));
    seen.respond(b"later", true);
    next_request
        .await
        .unwrap()
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn only_a_refused_stream_is_not_sent_and_its_connection_stays_usable() {
    let (pool, mut server) = harness(1, 2);
    for (reason, not_sent) in [
        (h2::Reason::REFUSED_STREAM, true),
        (h2::Reason::INTERNAL_ERROR, false),
    ] {
        let request = start(&pool, "/reset").await;
        let mut seen = next(&mut server).await;
        seen.response.send_reset(reason);
        assert!(
            matches!(request.await.unwrap(), Err(Error::Request { not_sent: sent, .. }) if sent == not_sent),
            "{reason:?}"
        );
    }
    let later = start(&pool, "/later").await;
    let seen = next(&mut server).await;
    assert_eq!(seen.channel, 0);
    seen.respond(b"later", true);
    later
        .await
        .unwrap()
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    pool.close(deadline()).await.unwrap();
}

/// SETTINGS that allow `maximum` streams at once.
fn settings(maximum: u32) -> [u8; 15] {
    let mut frame = [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
    frame[11..].copy_from_slice(&maximum.to_be_bytes());
    frame
}

/// The other end of a connection, which reads and writes single frames.
struct Peer(DuplexStream);
impl Peer {
    async fn preface(&mut self) {
        let mut preface = [0; 24];
        self.0.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
    /// The stream of the next request, or nothing once the connection has closed.
    async fn request(&mut self) -> Option<u32> {
        loop {
            let mut header = [0; 9];
            self.0.read_exact(&mut header).await.ok()?;
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
            let mut payload = vec![0; length as usize];
            self.0.read_exact(&mut payload).await.unwrap();
            if header[3] == 1 {
                return Some(u32::from_be_bytes(header[5..].try_into().unwrap()));
            }
        }
    }
    async fn write(&mut self, frame: &[u8]) {
        self.0.write_all(frame).await.unwrap();
    }
    /// Answer a request with status 200 and nothing else.
    async fn answer(&mut self, stream: u8) {
        self.write(&[0, 0, 1, 1, 5, 0, 0, 0, stream, 0x88]).await;
    }
}

/// A pool of one connection, whose other end authenticates itself by what it answers to the first
/// request. Each connection that opens goes to the receiver.
fn authenticated_pool() -> (Pool<hyper::StatusCode>, mpsc::UnboundedReceiver<Peer>) {
    let (sockets, accepted) = mpsc::unbounded_channel();
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, move |_, opener| {
        let (client, server) = tokio::io::duplex(64 * 1024);
        sockets.send(Peer(server)).unwrap();
        async move {
            let (connection, first) = opener.open(client).await.map_err(failed)?;
            let request = Request::get("https://gateway.test/who").body(Bytes::new());
            let answer = first.send(request.unwrap()).await.map_err(failed)?;
            match answer.status() {
                hyper::StatusCode::OK => Ok((connection, answer.status())),
                _ => Err(Error::Connect("another peer".into())),
            }
        }
    });
    (pool, accepted)
}

// A connection saves a round trip when its first request does not wait for the peer's SETTINGS.
#[tokio::test]
async fn a_connection_takes_requests_once_its_peer_is_authenticated_and_allows_them() {
    let (pool, mut accepted) = authenticated_pool();
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire(deadline()).await }
    });
    let mut peer = accepted.recv().await.unwrap();
    peer.preface().await;
    assert_eq!(peer.request().await, Some(1));
    // First a peer that takes no stream yet, then its answer, then room for requests.
    peer.write(&settings(0)).await;
    peer.answer(1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!waiting.is_finished(), "the peer takes no request yet");
    peer.write(&settings(2)).await;
    let permit = waiting.await.unwrap().unwrap();
    assert_eq!(*permit.metadata, hyper::StatusCode::OK);
    let request = Request::get("https://gateway.test/").body(Bytes::new());
    let answer = tokio::spawn(permit.send(request.unwrap(), deadline()));
    assert_eq!(peer.request().await, Some(3));
    peer.answer(3).await;
    assert_eq!(answer.await.unwrap().unwrap().status(), 200);
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn a_peer_that_does_not_authenticate_itself_gets_no_request_and_loses_its_connection() {
    let (pool, mut accepted) = authenticated_pool();
    for lost in [false, true] {
        let waiting = tokio::spawn({
            let pool = pool.clone();
            async move { pool.acquire(deadline()).await.err().unwrap() }
        });
        let mut peer = accepted.recv().await.unwrap();
        peer.preface().await;
        peer.write(&settings(100)).await;
        assert_eq!(peer.request().await, Some(1));
        if lost {
            drop(peer);
            assert!(matches!(waiting.await.unwrap(), Error::Connect(_)));
        } else {
            // Status 404, and room for many requests.
            peer.write(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x8d]).await;
            assert!(matches!(waiting.await.unwrap(), Error::Connect(_)));
            assert_eq!(peer.request().await, None, "another request went out");
        }
        assert_eq!(channels(&pool), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_owes_its_first_answer_or_its_settings_ends_at_the_setups_deadline() {
    for owes_answer in [true, false] {
        let (pool, mut accepted) = authenticated_pool();
        let since = Instant::now();
        let waiting = tokio::spawn({
            let pool = pool.clone();
            async move { pool.acquire(since + HOUR).await.err().unwrap() }
        });
        let mut peer = accepted.recv().await.unwrap();
        peer.preface().await;
        assert_eq!(peer.request().await, Some(1));
        peer.write(&settings(u32::from(owes_answer))).await;
        if !owes_answer {
            peer.answer(1).await;
        }
        assert!(matches!(waiting.await.unwrap(), Error::Deadline));
        assert_eq!(since.elapsed(), SETUP);
        assert_eq!(peer.request().await, None);
        assert!(!pool.inner.state.lock().unwrap().connecting);
    }
}

// Go's server sends one GOAWAY naming the highest stream it accepted and ignores later
// streams, so a request sent while that GOAWAY is in flight was never processed.
#[tokio::test]
async fn goaway_proves_later_streams_unprocessed_and_retires_the_connection_at_once() {
    let (sockets, mut accepted) = mpsc::unbounded_channel();
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, move |_, opener| {
        let (client, server) = tokio::io::duplex(64 * 1024);
        sockets.send(Peer(server)).unwrap();
        trust(opener, client, ())
    });
    let request = |path: &'static str| {
        let pool = pool.clone();
        tokio::spawn(async move {
            let request = Request::builder()
                .uri(format!("https://gateway.test{path}"))
                .body(Bytes::new())
                .unwrap();
            pool.acquire(deadline())
                .await?
                .send(request, deadline())
                .await
        })
    };
    let kept = request("/kept");
    let mut peer = accepted.recv().await.unwrap();
    peer.preface().await;
    peer.write(&settings(2)).await;
    assert_eq!(peer.request().await, Some(1));
    let refused = request("/refused");
    assert_eq!(peer.request().await, Some(3));
    // GOAWAY with last stream 1 and NO_ERROR.
    peer.write(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
        .await;
    assert!(matches!(
        refused.await.unwrap(),
        Err(Error::Request { not_sent: true, .. })
    ));
    assert!(
        pool.inner.state.lock().unwrap().channels[0]
            .activity
            .retired
            .load(Ordering::Acquire)
    );
    // Stream 1 still completes.
    peer.answer(1).await;
    assert_eq!(kept.await.unwrap().unwrap().status(), 200);
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn a_retired_body_finishes_while_new_streams_open_one_new_connection() {
    let (pool, mut server) = harness(1, 4);
    let refused = start(&pool, "/refused").await;
    let refused_seen = next(&mut server).await;
    let open = start(&pool, "/open").await;
    let open_seen = next(&mut server).await;
    assert_eq!((refused_seen.channel, open_seen.channel), (0, 0));
    let mut refused_stream = refused_seen.respond(b"re", false);
    let refused = refused.await.unwrap().unwrap();
    refused.body().retire();
    let resent = start(&pool, "/resent").await;
    let resent_seen = next(&mut server).await;
    assert_eq!(
        resent_seen.channel, 1,
        "a retired connection takes no new streams"
    );
    assert_eq!(server.calls.load(Ordering::SeqCst), 2);
    refused_stream
        .send_data(Bytes::from_static(b"fused"), true)
        .unwrap();
    open_seen.respond(b"open", true);
    resent_seen.respond(b"resent", true);
    assert_eq!(
        refused.into_body().collect().await.unwrap().to_bytes(),
        "refused"
    );
    for (handle, body) in [(open, "open"), (resent, "resent")] {
        assert_eq!(
            handle
                .await
                .unwrap()
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
            body
        );
    }
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn close_waits_for_body_completion_then_stops_all_channels() {
    let (pool, mut server) = harness(1, 2);
    let request = start(&pool, "/active").await;
    let seen = next(&mut server).await;
    let mut stream = seen.respond(b"before", false);
    let response = request.await.unwrap().unwrap();
    let close = tokio::spawn({
        let pool = pool.clone();
        async move { pool.close(deadline()).await }
    });
    until(|| pool.inner.state.lock().unwrap().closed).await;
    assert!(matches!(pool.acquire(deadline()).await, Err(Error::Closed)));
    assert!(!close.is_finished());
    stream
        .send_data(Bytes::from_static(b"after"), true)
        .unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "beforeafter"
    );
    drop(stream);
    close.await.unwrap().unwrap();
    pool.close(deadline()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn setup_deadline_cancels_the_connector_and_does_not_leave_a_waiter() {
    let (tx, mut rx) = oneshot::channel::<()>();
    let owned = Arc::new(Mutex::new(Some(tx)));
    let pool: Pool<()> = Pool::new(NonZeroUsize::MIN, SETUP, move |_, _| {
        let ownership = owned.lock().unwrap().take();
        async move {
            let _ownership = ownership;
            stuck().await
        }
    });
    assert!(matches!(
        pool.acquire(deadline()).await,
        Err(Error::Deadline)
    ));
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    assert!(!pool.inner.state.lock().unwrap().connecting);
}

#[tokio::test]
async fn close_cancels_setup_and_prevents_a_reserved_permit_from_submitting() {
    let (pool, mut server) = harness(1, 1);
    let permit = pool.acquire(deadline()).await.unwrap();
    let close = tokio::spawn({
        let pool = pool.clone();
        async move { pool.close(deadline()).await }
    });
    until(|| pool.inner.state.lock().unwrap().closed).await;
    assert!(matches!(
        permit.send(Request::new(Bytes::new()), deadline()).await,
        Err(Error::Closed)
    ));
    close.await.unwrap().unwrap();
    assert!(server.started.try_recv().is_err());

    let pool: Pool<()> = Pool::new(NonZeroUsize::MIN, SETUP, |_, _| stuck());
    let setup = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire(deadline()).await }
    });
    until(|| pool.inner.state.lock().unwrap().connecting).await;
    pool.close(deadline()).await.unwrap();
    assert!(matches!(setup.await.unwrap(), Err(Error::Closed)));
}

#[tokio::test]
async fn close_deadline_closes_the_actual_socket_while_a_response_is_stalled() {
    let (pool, mut server) = harness(1, 1);
    let request = start(&pool, "/stalled").await;
    let seen = next(&mut server).await;
    let _stream = seen.respond(b"prefix", false);
    let response = request.await.unwrap().unwrap();
    let context = Arc::downgrade(response.extensions().get::<Arc<usize>>().unwrap());
    assert!(matches!(
        pool.close(Instant::now()).await,
        Err(Error::CloseDeadline)
    ));
    let body = response.into_body();
    drop(pool);
    assert!(
        context.upgrade().is_some(),
        "body must retain its request context after the pool is gone"
    );
    assert!(body.collect().await.is_err());
    until(|| server.live.load(Ordering::SeqCst) == 0).await;
    until(|| context.upgrade().is_none()).await;
}

#[tokio::test]
async fn a_peers_lower_limit_leaves_its_connection_to_the_streams_that_it_has() {
    // The first connection's limit follows `updates`, and any other one keeps its first.
    let (updates, receiver) = mpsc::unbounded_channel::<u32>();
    let receiver = Arc::new(Mutex::new(Some(receiver)));
    let calls = Arc::new(AtomicUsize::new(0));
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, {
        let calls = Arc::clone(&calls);
        move |_, opener| {
            let number = calls.fetch_add(1, Ordering::SeqCst);
            let mut updates = receiver
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| mpsc::unbounded_channel().1);
            let (client, mut server) = tokio::io::duplex(8192);
            tokio::spawn(async move {
                let mut preface = [0; 24];
                server.read_exact(&mut preface).await.unwrap();
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                server.write_all(&settings(2)).await.unwrap();
                let mut input = [0; 4096];
                loop {
                    tokio::select! {
                        Some(maximum) = updates.recv() => {
                            server.write_all(&settings(maximum)).await.unwrap();
                        }
                        result = server.read(&mut input) => if result.unwrap_or(0) == 0 { break; },
                    }
                }
            });
            trust(opener, client, number)
        }
    });
    let limit = |expected| {
        let pool = pool.clone();
        async move {
            until(|| {
                pool.inner.state.lock().unwrap().channels[0]
                    .activity
                    .maximum
                    .load(Ordering::Acquire)
                    == expected
            })
            .await;
        }
    };
    let a = pool.acquire(deadline()).await.unwrap();
    let b = pool.acquire(deadline()).await.unwrap();
    updates.send(1).unwrap();
    limit(1).await;
    drop(a);
    // One stream is as many as the first connection now takes.
    let c = pool.acquire(deadline()).await.unwrap();
    assert_eq!((*b.metadata, *c.metadata), (0, 1));
    updates.send(0).unwrap();
    limit(0).await;
    drop((b, c));
    assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, 1);
    updates.send(3).unwrap();
    limit(3).await;
    assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    pool.close(deadline()).await.unwrap();
}

#[tokio::test]
async fn graceful_pool_close_completes_the_tls_shutdown() {
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    let cert = rcgen::generate_simple_self_signed(vec!["gateway.test".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    let client = Arc::new(client);
    let server = Arc::new(config);
    let (finished, finish) = oneshot::channel();
    let finished = Arc::new(Mutex::new(Some(finished)));
    let clean_shutdown = Arc::new(AtomicBool::new(false));
    let observe_shutdown = Arc::clone(&clean_shutdown);
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, move |_, opener| {
        let clean_shutdown = Arc::clone(&observe_shutdown);
        let (outgoing, incoming) = tokio::io::duplex(64 * 1024);
        let finished = finished.lock().unwrap().take().unwrap();
        let server = Arc::clone(&server);
        let client = Arc::clone(&client);
        tokio::spawn(async move {
            let tls = TlsAcceptor::from(server).accept(incoming).await.unwrap();
            let mut server = h2::server::handshake(tls).await.unwrap();
            while let Some(request) = server.accept().await {
                let (_, mut response) = match request {
                    Ok(value) => value,
                    Err(error)
                        if error
                            .get_io()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe) =>
                    {
                        break;
                    }
                    Err(error) => panic!("unexpected server shutdown error: {error}"),
                };
                response.send_response(Response::new(()), true).unwrap();
            }
            finished.send(()).unwrap();
        });
        async move {
            let tls = TlsConnector::from(client)
                .connect(ServerName::try_from("gateway.test").unwrap(), outgoing)
                .await
                .map_err(|e| Error::Connect(Box::new(e)))?;
            let observed = ObserveShutdown {
                io: crate::native_tls::TrafficStream::new(tls),
                completed: clean_shutdown,
            };
            trust(opener, observed, ()).await
        }
    });
    let response = pool
        .acquire(deadline())
        .await
        .unwrap()
        .send(
            Request::builder()
                .uri("https://gateway.test/")
                .body(Bytes::new())
                .unwrap(),
            deadline(),
        )
        .await
        .unwrap();
    response.into_body().collect().await.unwrap();
    pool.close(deadline()).await.unwrap();
    timeout_at(deadline(), finish).await.unwrap().unwrap();
    assert!(
        clean_shutdown.load(Ordering::SeqCst),
        "the actual TLS stream must complete shutdown before its socket is dropped"
    );
}

struct ObserveShutdown<T> {
    io: T,
    completed: Arc<AtomicBool>,
}
impl<T: AsyncRead + Unpin> AsyncRead for ObserveShutdown<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for ObserveShutdown<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.completed.store(true, Ordering::SeqCst);
        }
        result
    }
}

#[tokio::test(start_paused = true)]
async fn long_request_deadline_does_not_extend_setup_or_restart_it_for_http2_settings() {
    let origin = Instant::now();
    let (accepted, mut sockets) = mpsc::unbounded_channel();
    let pool = Pool::new(NonZeroUsize::MIN, SETUP, move |deadline, opener| {
        assert_eq!(deadline, origin + SETUP);
        let accepted = accepted.clone();
        async move {
            tokio::time::sleep(Duration::from_secs(7)).await;
            let (client, server) = tokio::io::duplex(1024);
            accepted.send(server).unwrap();
            trust(opener, client, ()).await
        }
    });
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire(origin + Duration::from_hours(1)).await }
    });
    until(|| pool.inner.state.lock().unwrap().connecting).await;
    tokio::time::advance(Duration::from_secs(7)).await;
    let mut server = sockets.recv().await.unwrap();
    let mut preface = [0; 24];
    server.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert!(!waiting.is_finished());
    tokio::time::advance(Duration::from_secs(8)).await;
    assert!(matches!(waiting.await.unwrap(), Err(Error::Deadline)));
    {
        let state = pool.inner.state.lock().unwrap();
        assert!(!state.connecting);
        assert!(state.channels.is_empty());
        drop(state);
    }
    // The peer never sent SETTINGS. Its actual socket must still be closed on expiry.
    server.read_to_end(&mut Vec::new()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_fell_silent_fails_its_request_and_is_replaced() {
    let (pool, mut server) = harness(1, 2);
    let (call, _started) = long_request(&pool, &mut server).await;
    server.send(0, Command::Silence(HOUR));
    let since = Instant::now();
    let error = call.await.unwrap().err().unwrap();
    // Its request may have run, so nothing sends it again.
    assert!(
        matches!(
            error,
            Error::Request {
                not_sent: false,
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(since.elapsed(), PING_AFTER + network::ping_limit(SETUP));
    let (_call, started) = long_request(&pool, &mut server).await;
    assert_eq!(started.channel, 1);
    assert_eq!(channels(&pool), 1);
}

#[tokio::test(start_paused = true)]
async fn new_requests_avoid_a_connection_that_owes_an_answer_until_it_answers() {
    let (pool, mut server) = harness(1, 100);
    let (first, waiting) = long_request(&pool, &mut server).await;
    server.send(0, Command::Silence(Duration::from_millis(8500)));
    // The ping goes out after 5 seconds, and its answer has 2.5.
    tokio::time::sleep(Duration::from_millis(7400)).await;
    assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Only one more opens, though the pool shares its requests over one connection.
    for _ in 0..3 {
        assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, 1);
    }
    assert_eq!(channels(&pool), 2);
    // The request under way goes on, and the connection that answered takes the next ones again.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, 0);
    waiting.respond(b"at last", true);
    assert_eq!(text(first.await.unwrap().unwrap()).await, "at last");
}

#[tokio::test(start_paused = true)]
async fn a_rested_connection_has_the_time_of_an_answer_from_its_next_request_on() {
    let (pool, mut server) = harness(1, 100);
    let (call, started) = long_request(&pool, &mut server).await;
    started.respond(b"", true);
    text(call.await.unwrap().unwrap()).await;
    server.send(0, Command::Silence(HOUR));
    tokio::time::sleep(Duration::from_mins(1)).await;
    let request = Request::get("https://gateway.test/")
        .body(Bytes::new())
        .unwrap();
    let permit = pool.acquire(deadline()).await.unwrap();
    let _call = tokio::spawn(permit.send(request, Instant::now() + HOUR));
    for (waits, channel) in [(2400, 0), (200, 1)] {
        tokio::time::sleep(Duration::from_millis(waits)).await;
        assert_eq!(*pool.acquire(deadline()).await.unwrap().metadata, channel);
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_answer_keeps_a_connection_that_answers_pings() {
    let (pool, mut server) = harness(1, 2);
    let (call, started) = long_request(&pool, &mut server).await;
    // A connection that stalls for less than the limit, such as behind an upload, lives on.
    server.send(0, Command::Silence(PING_AFTER + SETUP));
    tokio::time::sleep(HOUR / 2).await;
    started.respond(b"at last", true);
    assert_eq!(text(call.await.unwrap().unwrap()).await, "at last");
    let (_call, started) = long_request(&pool, &mut server).await;
    assert_eq!(started.channel, 0);
}

#[tokio::test(start_paused = true)]
async fn a_connection_without_requests_sends_no_pings() {
    let (pool, mut server) = harness(1, 2);
    let (call, started) = long_request(&pool, &mut server).await;
    started.respond(b"", true);
    text(call.await.unwrap().unwrap()).await;
    // Pings without an answer would close it.
    server.send(0, Command::Silence(HOUR));
    tokio::time::sleep(HOUR + Duration::from_secs(1)).await;
    let (_call, started) = long_request(&pool, &mut server).await;
    assert_eq!(started.channel, 0);
}

#[tokio::test]
async fn a_connection_left_idle_for_minutes_of_wall_time_is_replaced() {
    let (pool, mut server) = harness(1, 2);
    let (call, started) = long_request(&pool, &mut server).await;
    // A stream under way shows that the connection works, however long ago one ended.
    set_used(&pool, SystemTime::now() - MAX_IDLE);
    let (beside, second) = long_request(&pool, &mut server).await;
    assert_eq!(second.channel, 0);
    for (call, started) in [(call, started), (beside, second)] {
        started.respond(b"", true);
        text(call.await.unwrap().unwrap()).await;
    }
    set_used(&pool, SystemTime::now() - MAX_IDLE + HOUR / 60);
    let (call, started) = long_request(&pool, &mut server).await;
    assert_eq!(
        started.channel, 0,
        "two minutes are no reason to connect again"
    );
    started.respond(b"", true);
    text(call.await.unwrap().unwrap()).await;
    // A sleeping device counts no time itself, and a clock that moved back proves nothing.
    for (used, channel) in [
        (SystemTime::now() - MAX_IDLE, 1),
        (SystemTime::now() + HOUR, 2),
    ] {
        set_used(&pool, used);
        let (call, started) = long_request(&pool, &mut server).await;
        assert_eq!(started.channel, channel);
        assert_eq!(channels(&pool), 1);
        started.respond(b"", true);
        text(call.await.unwrap().unwrap()).await;
        until(|| server.live.load(Ordering::SeqCst) == 1).await;
    }
}
