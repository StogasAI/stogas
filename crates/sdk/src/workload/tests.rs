use super::*;
use axum::{Form, Json, Router, extract::State, routing::post};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU32, Ordering},
};
use tokio::{net::TcpListener, task::JoinHandle};

const KEY: &str = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f2a3b4c5d";

/// A token endpoint that counts its exchanges and answers each with `answer`'s current value.
struct Endpoint {
    origin: Url,
    exchanges: Arc<AtomicU32>,
    answer: Arc<Mutex<(StatusCode, Value)>>,
    task: JoinHandle<()>,
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Endpoint {
    async fn start() -> Self {
        type Shared = (Arc<AtomicU32>, Arc<Mutex<(StatusCode, Value)>>);
        let exchanges = Arc::new(AtomicU32::new(0));
        let answer = Arc::new(Mutex::new((StatusCode::OK, granted("first", 3600))));
        let app = Router::new()
            .route(
                "/api/auth/token",
                post(
                    |State((exchanges, answer)): State<Shared>,
                     Form(form): Form<HashMap<String, String>>| async move {
                        assert_eq!(form["grant_type"], GRANT_TYPE);
                        assert_eq!(form["subject_token_type"], SUBJECT_TOKEN_TYPE);
                        assert_eq!(form["subject_token"], "platform.token");
                        assert_eq!(form["key_id"], KEY);
                        exchanges.fetch_add(1, Ordering::SeqCst);
                        // Long enough for every waiting request to join this exchange.
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let (status, body) = answer.lock().unwrap().clone();
                        (status, Json(body))
                    },
                ),
            )
            .with_state((Arc::clone(&exchanges), Arc::clone(&answer)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        Self {
            origin,
            exchanges,
            answer,
            task: tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
        }
    }

    fn answers(&self, status: StatusCode, body: Value) {
        *self.answer.lock().unwrap() = (status, body);
    }

    fn count(&self) -> u32 {
        self.exchanges.load(Ordering::SeqCst)
    }

    /// A workload whose platform token is in a file, as a Kubernetes pod's is.
    fn workload(&self) -> (Workload, TokenFile) {
        let mut name = [0_u8; 8];
        getrandom::fill(&mut name).unwrap();
        let file =
            TokenFile(std::env::temp_dir().join(format!("stogas-identity-{}", hex::encode(name))));
        std::fs::write(&file.0, "platform.token\n").unwrap();
        let workload = Workload {
            origin: Some(self.origin.clone()),
            ..Workload::new(
                Environment::Production,
                WorkloadIdentity {
                    identity_token_file: Some(file.0.clone()),
                    ..WorkloadIdentity::new(KEY)
                },
                Network::direct(),
            )
            .unwrap()
        };
        (workload, file)
    }
}

/// A platform token's file, deleted with the test.
struct TokenFile(PathBuf);
impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn granted(token: &str, expires_in: u64) -> Value {
    json!({ "access_token": token, "token_type": "Bearer", "expires_in": expires_in })
}

#[tokio::test]
async fn reads_a_token_without_the_line_end_that_files_add() {
    let token = read_identity_token(&b"eyJhbGciOiJSUzI1NiJ9.e30.c2ln\n"[..], "the file")
        .await
        .unwrap();
    assert_eq!(token.as_str(), "eyJhbGciOiJSUzI1NiJ9.e30.c2ln");
}

#[tokio::test]
async fn refuses_an_empty_token_and_one_that_the_token_endpoint_would_not_take() {
    let empty = read_identity_token(&b" \n"[..], "the file")
        .await
        .unwrap_err();
    assert_eq!(empty.to_string(), "the file holds no token");
    let long = vec![b'a'; 16 * 1024 + 1];
    let refused = read_identity_token(&long[..], "the file")
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the token in the file is longer than 16 KiB"
    );
}

#[test]
fn an_identity_names_a_key_by_its_id_and_an_audience() {
    let refusal = |identity: WorkloadIdentity| identity.validate().unwrap_err().to_string();
    WorkloadIdentity::new(KEY).validate().unwrap();
    for id in ["", "sk_stogas_v1_secret", &KEY[1..], &format!("{KEY}0")] {
        assert!(refusal(WorkloadIdentity::new(id)).contains("api_key_id"));
    }
    assert!(
        refusal(WorkloadIdentity {
            audience: String::new(),
            ..WorkloadIdentity::new(KEY)
        })
        .contains("audience")
    );
    assert!(
        refusal(WorkloadIdentity {
            identity_token_file: Some(PathBuf::new()),
            ..WorkloadIdentity::new(KEY)
        })
        .contains("identity_token_file")
    );
    // A binding's JSON needs only the key, and no field that the SDK does not know.
    let identity: WorkloadIdentity = serde_json::from_value(json!({ "api_key_id": KEY })).unwrap();
    assert_eq!(identity, WorkloadIdentity::new(KEY));
    assert!(
        serde_json::from_value::<WorkloadIdentity>(json!({ "api_key_id": KEY, "secret": "x" }))
            .is_err()
    );
}

#[tokio::test]
async fn exchanges_the_platform_token_and_names_each_refusal() {
    let endpoint = Endpoint::start().await;
    let (workload, file) = endpoint.workload();
    let issued = workload.exchange().await.unwrap();
    assert_eq!(issued.token.as_str(), "first");
    assert_eq!(issued.expires_in, 3600);

    // OAuth's refusal, whose text cannot drive a terminal.
    endpoint.answers(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_grant", "error_description": "No identity\u{1b}[2J matches" }),
    );
    let refused = workload.exchange().await.err().unwrap();
    assert!(matches!(&refused, WorkloadError::Refused { error, .. } if error == "invalid_grant"));
    assert_eq!(
        refused.to_string(),
        "the token exchange was refused: No identity\u{fffd}[2J matches"
    );
    // A refusal before the token endpoint has the API's form.
    endpoint.answers(
        StatusCode::TOO_MANY_REQUESTS,
        json!({ "message": "Too many requests", "code": "RATE_LIMITED" }),
    );
    assert_eq!(
        workload.exchange().await.err().unwrap().to_string(),
        "the token endpoint answered 429 Too Many Requests: Too many requests"
    );
    // A token without a lifetime could never be renewed in time.
    endpoint.answers(
        StatusCode::OK,
        json!({ "access_token": "x", "token_type": "Bearer" }),
    );
    assert!(
        workload
            .exchange()
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("without its lifetime")
    );
    endpoint.answers(
        StatusCode::OK,
        json!({ "access_token": "x", "token_type": "mac", "expires_in": 60 }),
    );
    assert!(
        workload
            .exchange()
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("not a bearer token")
    );

    // A platform that gives no token fails before the endpoint.
    let before = endpoint.count();
    drop(file);
    let missing = workload.exchange().await.err().unwrap();
    assert!(matches!(missing, WorkloadError::IdentityToken(_)));
    assert_eq!(endpoint.count(), before);
}

impl Renewing {
    /// Holds `value` as a token that expires in `seconds` and renews two minutes earlier.
    fn hold(&self, value: &str, seconds: u64) {
        let now = Instant::now();
        let lifetime = Duration::from_secs(seconds);
        self.held().token = Some(Token {
            value: Zeroizing::new(value.to_owned()),
            renew: now + lifetime.saturating_sub(RENEW_BEFORE),
            stale: now + lifetime.saturating_sub(KEEP_UNTIL_BEFORE),
        });
    }

    /// How many exchanges have failed in a row, and how long the next one waits.
    fn failure(&self) -> (u32, Duration) {
        let now = Instant::now();
        self.held()
            .failure
            .as_ref()
            .map(|failure| (failure.count, failure.retry.saturating_duration_since(now)))
            .unwrap()
    }

    /// When the held token renews and when it is too old to send.
    fn times(&self) -> (Instant, Instant) {
        self.held()
            .token
            .as_ref()
            .map(|token| (token.renew, token.stale))
            .unwrap()
    }

    fn retry_now(&self) {
        self.held().failure.as_mut().unwrap().retry = Instant::now();
    }

    async fn settled(&self) {
        drop(self.exchange.lock().await);
    }
}

#[tokio::test]
async fn requests_without_a_token_share_one_exchange() {
    let endpoint = Endpoint::start().await;
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    let tokens = futures_util::future::join_all((0..20).map(|_| renewing.token())).await;
    assert!(
        tokens
            .iter()
            .all(|token| token.as_ref().unwrap().as_str() == "first")
    );
    assert_eq!(endpoint.count(), 1);
    // The token then serves without the endpoint.
    assert_eq!(renewing.token().await.unwrap().as_str(), "first");
    assert_eq!(endpoint.count(), 1);
}

#[tokio::test]
async fn a_renewal_runs_beside_the_requests_that_the_held_token_serves() {
    let endpoint = Endpoint::start().await;
    endpoint.answers(StatusCode::OK, granted("second", 3600));
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    // Within two minutes of expiry, every request gets the held token at once, and one renewal
    // starts.
    renewing.hold("held", 60);
    let started = Instant::now();
    let tokens = futures_util::future::join_all((0..20).map(|_| renewing.token())).await;
    assert!(
        tokens
            .iter()
            .all(|token| token.as_ref().unwrap().as_str() == "held")
    );
    assert!(started.elapsed() < Duration::from_millis(100));
    renewing.settled().await;
    assert_eq!(endpoint.count(), 1);
    assert_eq!(renewing.token().await.unwrap().as_str(), "second");
    assert_eq!(endpoint.count(), 1);
}

#[tokio::test]
async fn a_failed_renewal_keeps_the_token_until_it_is_stale_and_then_pauses() {
    let endpoint = Endpoint::start().await;
    endpoint.answers(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_grant", "error_description": "No identity matches" }),
    );
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    renewing.hold("held", 60);
    assert_eq!(renewing.token().await.unwrap().as_str(), "held");
    renewing.settled().await;
    assert_eq!(endpoint.count(), 1);
    // The failure puts off the next exchange, and the token still serves.
    let (count, pause) = renewing.failure();
    assert_eq!(count, 1);
    assert!(pause <= FIRST_PAUSE.mul_f64(1.25) && pause > FIRST_PAUSE / 2);
    assert_eq!(renewing.token().await.unwrap().as_str(), "held");
    renewing.settled().await;
    assert_eq!(endpoint.count(), 1);

    // Within 30 seconds of expiry the token is too old to send, and requests get the failure at
    // once until the pause ends.
    renewing.hold("held", 20);
    for _ in 0..5 {
        let refused = renewing.token().await.err().unwrap();
        assert_eq!(
            refused.to_string(),
            "the token exchange was refused: No identity matches"
        );
    }
    assert_eq!(endpoint.count(), 1);

    // After the pause, the next exchange runs, and each failure in a row doubles the pause.
    renewing.retry_now();
    assert!(renewing.token().await.is_err());
    assert_eq!(endpoint.count(), 2);
    let (count, pause) = renewing.failure();
    assert_eq!(count, 2);
    assert!(pause > FIRST_PAUSE.mul_f64(1.5));

    // A success ends the pause.
    endpoint.answers(StatusCode::OK, granted("second", 3600));
    renewing.retry_now();
    assert_eq!(renewing.token().await.unwrap().as_str(), "second");
    assert!(renewing.held().failure.is_none());
}

#[tokio::test]
async fn a_short_token_renews_in_its_last_fifth_and_serves_until_its_last_tenth() {
    let endpoint = Endpoint::start().await;
    endpoint.answers(StatusCode::OK, granted("short", 100));
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    let before = Instant::now();
    renewing.token().await.unwrap();
    let (renew, stale) = renewing.times();
    let after = Instant::now();
    // 20 seconds before expiry, and up to a quarter of that earlier.
    assert!(renew >= before + Duration::from_secs(75));
    assert!(renew <= after + Duration::from_secs(80));
    assert!(stale >= before + Duration::from_secs(90));
    assert!(stale <= after + Duration::from_secs(90));
}
