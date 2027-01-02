use super::*;
use crate::evidence_client::tests::{hardware_session, holding};
use std::{
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{io::DuplexStream, sync::mpsc};

// How one connection answers every request it receives.
#[derive(Clone, Copy)]
enum Answer {
    Admit,
    // The gateway's refusal. With `goaway` the connection then closes gracefully, as the gateway's
    // does; without it, only the client's own retirement keeps the resend off this connection.
    Refuse { goaway: bool },
    // A 503 without the gateway's refusal mark.
    Unavailable,
}

// The connection and body of each request that reached a gateway.
type Arrivals = Arc<std::sync::Mutex<Vec<(usize, Bytes)>>>;

// A client of one connection at a time on the recorded hardware session, and the number of
// connections it tried to open. Connection `n` answers with `answers[n]`; any further connection
// fails to open.
async fn client(answers: Vec<Answer>) -> (Client, Arrivals, Arc<AtomicUsize>) {
    let (evidence, snapshot, session) = hardware_session().await;
    let arrivals = Arrivals::default();
    let observed = Arc::clone(&arrivals);
    let attempts = Arc::new(AtomicUsize::new(0));
    let opened = Arc::clone(&attempts);
    let pool = Pool::new(
        NonZeroUsize::MIN,
        Duration::from_secs(15),
        move |_, opener| {
            let number = opened.fetch_add(1, Ordering::SeqCst);
            let connection = answers.get(number).map(|&answer| {
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(serve(server, number, answer, Arc::clone(&observed)));
                (
                    client,
                    Channel::new(Arc::clone(&snapshot), Arc::clone(&session)),
                )
            });
            async move {
                let (client, channel) =
                    connection.ok_or_else(|| http2_pool::Error::Connect("no gateway".into()))?;
                let (connection, _) = opener.open(client).await.unwrap();
                Ok((connection, channel))
            }
        },
    );
    (Client { evidence, pool }, arrivals, attempts)
}

async fn serve(io: DuplexStream, number: usize, answer: Answer, arrivals: Arrivals) {
    let mut connection = h2::server::handshake(io).await.unwrap();
    let (answered, mut shutdown) = mpsc::unbounded_channel();
    loop {
        tokio::select! {
            Some(()) = shutdown.recv() => connection.graceful_shutdown(),
            request = connection.accept() => {
                let Some(Ok((request, mut respond))) = request else { break };
                let arrivals = Arc::clone(&arrivals);
                let answered = answered.clone();
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while let Some(data) = body.data().await {
                        let data = data.unwrap();
                        received.extend_from_slice(&data);
                        body.flow_control().release_capacity(data.len()).unwrap();
                    }
                    arrivals.lock().unwrap().push((number, received.into()));
                    let mut response = Response::builder();
                    let content: &'static [u8] = match answer {
                        Answer::Admit => b"admitted",
                        Answer::Refuse { .. } => {
                            response = response.status(503).header("stogas-refused", "?1");
                            b"refused"
                        }
                        Answer::Unavailable => {
                            response = response.status(503);
                            b"unavailable"
                        }
                    };
                    let mut stream = respond
                        .send_response(response.body(()).unwrap(), false)
                        .unwrap();
                    stream.send_data(Bytes::from_static(content), true).unwrap();
                    if matches!(answer, Answer::Refuse { goaway: true }) {
                        answered.send(()).unwrap();
                    }
                });
            }
        }
    }
}

fn request() -> Request<Bytes> {
    Request::post("https://gateway.test/v1/responses")
        .body(Bytes::from_static(b"{\"model\":\"m\"}"))
        .unwrap()
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

async fn text(response: Response<Body>) -> Bytes {
    axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refused_request_goes_once_to_a_new_connection() {
    for goaway in [false, true] {
        let (client, arrivals, _) = client(vec![Answer::Refuse { goaway }, Answer::Admit]).await;
        let response = client.send(request(), deadline()).await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.extensions().get::<Arc<RequestContext>>().is_some());
        assert_eq!(text(response).await, "admitted");
        let body = padded(request()).into_body();
        assert_eq!(*arrivals.lock().unwrap(), [(0, body.clone()), (1, body)]);
    }
}

#[tokio::test]
async fn a_request_shows_only_its_padded_size() {
    let sizes = [
        (0, 0),
        (1, 4_096),
        (4_096, 4_096),
        (4_097, 8_192),
        (1_048_577, 1_081_344),
    ];
    let (client, arrivals, _) = client(vec![Answer::Admit]).await;
    let post = |body: Vec<u8>, compressed: bool| {
        let mut request = Request::post("https://gateway.test/v1/responses");
        if compressed {
            request = request.header(CONTENT_ENCODING, "gzip");
        }
        request.body(Bytes::from(body)).unwrap()
    };
    for (size, padded) in sizes {
        let body = vec![b'a'; size];
        client
            .send(post(body.clone(), false), deadline())
            .await
            .unwrap();
        let (_, received) = arrivals.lock().unwrap().pop().unwrap();
        assert_eq!(received.len(), padded);
        assert!(received.starts_with(&body) && received[size..].iter().all(|byte| *byte == b' '));

        client
            .send(post(body.clone(), true), deadline())
            .await
            .unwrap();
        assert_eq!(arrivals.lock().unwrap().pop().unwrap().1, body);
    }
}

#[tokio::test]
async fn a_request_is_resent_at_most_once_and_never_after_an_ordinary_503() {
    for (answers, expected) in [
        (
            vec![
                Answer::Refuse { goaway: false },
                Answer::Refuse { goaway: false },
            ],
            vec![0, 1],
        ),
        (vec![Answer::Unavailable, Answer::Admit], vec![0]),
    ] {
        let (client, arrivals, _) = client(answers).await;
        let response = client.send(request(), deadline()).await.unwrap();
        assert_eq!(response.status(), 503);
        assert_ne!(text(response).await, "admitted");
        let connections: Vec<_> = arrivals.lock().unwrap().iter().map(|(n, _)| *n).collect();
        assert_eq!(connections, expected);
    }
}

#[tokio::test]
async fn the_refusal_stands_when_no_new_connection_opens() {
    let (client, arrivals, attempts) = client(vec![Answer::Refuse { goaway: true }]).await;
    let response = client.send(request(), deadline()).await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["stogas-refused"], "?1");
    assert!(response.extensions().get::<Arc<RequestContext>>().is_some());
    assert_eq!(text(response).await, "refused");
    assert_eq!(arrivals.lock().unwrap().len(), 1);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "the resend tries one new connection and sends nothing"
    );
}

// Evidence that omits the key which signed this gateway's boot proof refuses every connection to
// it. No download answers the recovery, as when both origins still serve that evidence.
#[tokio::test]
async fn a_connection_that_current_evidence_refuses_takes_no_later_request() {
    let (mut client, arrivals, attempts) = client(vec![Answer::Admit, Answer::Admit]).await;
    let pruned: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/key-omission-v1.json"
    ))
    .unwrap();
    client.evidence = holding(&pruned["evidence"]).await.0;
    for opened in [1, 2] {
        let error = client.send(request(), deadline()).await.unwrap_err();
        assert!(error.refuses_gateway(), "{error}");
        assert_eq!(attempts.load(Ordering::SeqCst), opened);
    }
    assert!(arrivals.lock().unwrap().is_empty());
}
