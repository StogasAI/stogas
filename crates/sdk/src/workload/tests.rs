use super::*;
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU32, Ordering},
};
use tokio::{net::TcpListener, task::JoinHandle};

const KEY: &str = "0b9a8c7d-6e5f-4a3b-9c2d-1e0f2a3b4c5d";

/// A token endpoint that counts its exchanges and answers each with `answer`'s current value.
pub struct Endpoint {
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
    pub async fn start() -> Self {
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
            // GitHub's token service for one job.
            .route(
                "/github",
                get(
                    |State((_, answer)): State<Shared>,
                     Query(query): Query<HashMap<String, String>>,
                     headers: HeaderMap| async move {
                        assert_eq!(query["job"], "1");
                        assert_eq!(query["audience"], "stogas");
                        assert_eq!(headers[header::AUTHORIZATION], "Bearer request");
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

    pub fn answers(&self, status: StatusCode, body: Value) {
        *self.answer.lock().unwrap() = (status, body);
    }

    pub fn count(&self) -> u32 {
        self.exchanges.load(Ordering::SeqCst)
    }

    /// A workload whose platform token is in a file, as a Kubernetes pod's is.
    pub fn workload(&self) -> (Workload, TokenFile) {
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
pub struct TokenFile(PathBuf);
impl Drop for TokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn granted(token: &str, expires_in: u64) -> Value {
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

    // Neither token could go in a header.
    for token in ["", "line\nbreak", "==="] {
        endpoint.answers(StatusCode::OK, granted(token, 60));
        assert_eq!(
            workload.exchange().await.err().unwrap().to_string(),
            "the token endpoint sent an unexpected response"
        );
    }

    // A platform that gives no token fails before the endpoint.
    let before = endpoint.count();
    drop(file);
    let missing = workload.exchange().await.err().unwrap();
    assert!(matches!(missing, WorkloadError::IdentityToken(_)));
    assert_eq!(endpoint.count(), before);
}

#[tokio::test]
async fn a_variable_can_hold_the_platform_s_token_after_a_named_file_and_before_github_s() {
    let mut workload = Workload::new(
        Environment::Production,
        WorkloadIdentity::new(KEY),
        Network::direct(),
    )
    .unwrap();
    let both = variables(&[
        (IDENTITY_TOKEN, "platform.token\n"),
        (GITHUB_URL, "https://127.0.0.1:1/token"),
        (GITHUB_TOKEN, "request"),
    ]);
    assert_eq!(
        workload.token_from(both).await.unwrap().as_str(),
        "platform.token"
    );
    assert_eq!(
        workload
            .token_from(variables(&[(IDENTITY_TOKEN, " ")]))
            .await
            .unwrap_err()
            .to_string(),
        "STOGAS_IDENTITY_TOKEN holds no token"
    );
    assert_eq!(
        workload.token_from(|_| None).await.unwrap_err().to_string(),
        "the workload identity needs the platform's token: name its file, set \
         STOGAS_IDENTITY_TOKEN, or in GitHub Actions give the job the `id-token: write` permission"
    );
    // A named file is the token's only source.
    let missing = std::env::temp_dir().join("stogas-identity-missing");
    workload.identity.identity_token_file = Some(missing);
    assert!(
        workload
            .token_from(both)
            .await
            .unwrap_err()
            .to_string()
            .starts_with("could not read ")
    );
}

#[tokio::test]
async fn a_github_job_requests_its_token_for_the_audience() {
    let endpoint = Endpoint::start().await;
    let (mut workload, _file) = endpoint.workload();
    workload.identity.identity_token_file = None;
    let url = endpoint.origin.join("github?job=1").unwrap();
    let job = &[(GITHUB_URL, url.as_str()), (GITHUB_TOKEN, "request")];
    endpoint.answers(
        StatusCode::OK,
        json!({ "count": 1, "value": "platform.token" }),
    );
    assert_eq!(
        workload.token_from(variables(job)).await.unwrap().as_str(),
        "platform.token"
    );
    for (status, body, message) in [
        (
            StatusCode::FORBIDDEN,
            json!({}),
            "GitHub's token service answered 403 Forbidden",
        ),
        (
            StatusCode::OK,
            json!({ "value": "" }),
            "GitHub's token service sent an unexpected response",
        ),
    ] {
        endpoint.answers(status, body);
        let refused = workload.token_from(variables(job)).await.unwrap_err();
        assert_eq!(refused.to_string(), message);
    }
}

/// An environment that holds only these variables.
fn variables<'a>(set: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + Copy + 'a {
    move |name| {
        set.iter()
            .find(|(variable, _)| *variable == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

impl Renewing {
    /// Holds `value` as a token that lasts an hour, from `age` ago.
    pub fn hold(&self, value: &str, age: Duration) {
        let now = Instant::now();
        let after = |minutes| now + Duration::from_secs_f64(60.0 * minutes).saturating_sub(age);
        self.held().token = Some(Token {
            value: Zeroizing::new(value.to_owned()),
            replace: after(1.0),
            renew: after(48.0),
            stale: after(59.5),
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
    // In the last fifth of its life, every request gets the held token at once, and one renewal
    // starts.
    renewing.hold("held", Duration::from_mins(48));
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
    renewing.hold("held", Duration::from_mins(59));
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
    renewing.hold("held", Duration::from_secs(3580));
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
async fn a_token_renews_in_its_last_fifth_and_serves_almost_until_its_end() {
    let endpoint = Endpoint::start().await;
    // How long a token lasts, when its renewal may start, up to a quarter of the last fifth early,
    // and when it is too old to send, in seconds.
    for (lifetime, earliest, latest, end) in [
        (100, 75, 80, 90),
        (300, 225, 240, 270),
        (3_600, 2_700, 2_880, 3_570),
        (86_400, 64_800, 69_120, 86_370),
    ] {
        endpoint.answers(StatusCode::OK, granted("issued", lifetime));
        let (workload, _file) = endpoint.workload();
        let renewing = Renewing::new(workload);
        let before = Instant::now();
        renewing.token().await.unwrap();
        let (renew, stale) = renewing.times();
        let after = Instant::now();
        assert!(renew >= before + Duration::from_secs(earliest));
        assert!(renew <= after + Duration::from_secs(latest));
        assert!(stale >= before + Duration::from_secs(end));
        assert!(stale <= after + Duration::from_secs(end));
    }
}

#[tokio::test]
async fn a_token_that_a_gateway_refuses_is_replaced_once_for_every_request() {
    let endpoint = Endpoint::start().await;
    endpoint.answers(StatusCode::OK, granted("second", 3600));
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    // A gateway that refuses a new token would refuse another one too.
    renewing.hold("first", Duration::ZERO);
    assert!(renewing.replacement("first").await.is_none());
    assert_eq!(renewing.token().await.unwrap().as_str(), "first");
    assert_eq!(endpoint.count(), 0);

    renewing.hold("first", REPLACE_AFTER);
    let replaced =
        futures_util::future::join_all((0..20).map(|_| renewing.replacement("first"))).await;
    assert!(
        replaced
            .iter()
            .all(|token| token.as_ref().unwrap().as_str() == "second")
    );
    // A later refusal of the first token gets the second one without another exchange.
    assert_eq!(
        renewing.replacement("first").await.unwrap().as_str(),
        "second"
    );
    assert_eq!(renewing.token().await.unwrap().as_str(), "second");
    assert_eq!(endpoint.count(), 1);
}

#[tokio::test]
async fn a_refused_token_stays_in_use_only_while_the_dashboard_gives_no_answer() {
    let endpoint = Endpoint::start().await;
    endpoint.answers(StatusCode::SERVICE_UNAVAILABLE, Value::Null);
    let (workload, _file) = endpoint.workload();
    let renewing = Renewing::new(workload);
    renewing.hold("held", REPLACE_AFTER);
    // The pause after the first failure holds for the second refusal.
    for _ in 0..2 {
        assert!(renewing.replacement("held").await.is_none());
        assert_eq!(renewing.token().await.unwrap().as_str(), "held");
        assert_eq!(endpoint.count(), 1);
    }

    // Once the dashboard says that the key trusts the workload no longer, requests say so.
    endpoint.answers(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_request", "error_description": "No identity matches" }),
    );
    renewing.retry_now();
    assert!(renewing.replacement("held").await.is_none());
    assert_eq!(
        renewing.token().await.unwrap_err().to_string(),
        "the token exchange was refused: No identity matches"
    );
    assert_eq!(endpoint.count(), 2);
}
