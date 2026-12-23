//! Workload identity, with which a workload uses an API key without storing its secret.
//!
//! A workload, such as a CI job or a Kubernetes pod, exchanges its platform's `OpenID` Connect
//! token for an access token that uses the API key (RFC 8693). A transport with a
//! [`WorkloadIdentity`] sends the access token with every request and renews it; [`Workload`]
//! runs one exchange for a program that sends the token itself.

use crate::{
    TransportError,
    https::{self, HttpsClient},
    network::Network,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use stogas_core::authority::Environment;
use tokio::io::AsyncReadExt as _;
use url::Url;
use zeroize::Zeroizing;

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const SUBJECT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The token endpoint takes platform tokens of at most 16 KiB.
const MAX_TOKEN_BYTES: u64 = 16 * 1024;
/// Far above an access token and its few fields, or GitHub's token and its count.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Holds the platform's token where the platform sets a variable, as GitLab CI does.
const IDENTITY_TOKEN: &str = "STOGAS_IDENTITY_TOKEN";
/// GitHub Actions sets these for a job with the `id-token: write` permission.
const GITHUB_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
const GITHUB_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
/// The time that the platform's token service and the token endpoint may each take directly; a
/// proxy gets more.
const REQUEST_BUDGET: Duration = Duration::from_secs(15);
/// A renewal starts this long before the access token expires, and a failed one may keep the
/// token until [`KEEP_UNTIL_BEFORE`] its expiry, the schedule of Anthropic's SDKs. A token that
/// lasts under ten minutes renews in its last fifth and serves until its last tenth.
const RENEW_BEFORE: Duration = Duration::from_mins(2);
const KEEP_UNTIL_BEFORE: Duration = Duration::from_secs(30);
/// The pause after a failed exchange, which doubles with each failure in a row up to
/// [`LONGEST_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_secs(2);
const LONGEST_PAUSE: Duration = Duration::from_mins(1);
/// A token that a gateway refuses is replaced from this age on. The gateway would refuse another
/// one as well if it refuses a younger one, and without a limit every request would exchange again.
const REPLACE_AFTER: Duration = Duration::from_mins(1);
/// Far above the 24 hours that an access token may last, and within what a clock can add.
const LONGEST_LIFETIME: Duration = Duration::from_hours(24 * 366);

/// The workload that a transport signs in as, in place of an API key's secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentity {
    /// The ID of the API key that trusts this workload.
    pub api_key_id: String,
    /// A file with the platform's token, such as a Kubernetes service account token. It is read
    /// again for every exchange, because platforms replace it. Without one, the token comes from
    /// the variable `STOGAS_IDENTITY_TOKEN`, or is requested for the job in GitHub Actions.
    #[serde(default)]
    pub identity_token_file: Option<PathBuf>,
    /// The audience of the token that is requested in GitHub Actions.
    #[serde(default = "WorkloadIdentity::default_audience")]
    pub audience: String,
}

impl WorkloadIdentity {
    /// The audience that the token of a GitHub Actions job gets when none is given.
    #[must_use]
    pub fn default_audience() -> String {
        "stogas".into()
    }

    /// The workload of the API key with this ID, with its token from the environment.
    #[must_use]
    pub fn new(api_key_id: impl Into<String>) -> Self {
        Self {
            api_key_id: api_key_id.into(),
            identity_token_file: None,
            audience: Self::default_audience(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), TransportError> {
        if !is_uuid(&self.api_key_id) {
            return Err(TransportError::options(
                "the workload identity's api_key_id must be the API key's ID, a UUID",
            ));
        }
        if self.audience.is_empty() {
            return Err(TransportError::options(
                "the workload identity's audience cannot be empty",
            ));
        }
        if self
            .identity_token_file
            .as_ref()
            .is_some_and(|file| file.as_os_str().is_empty())
        {
            return Err(TransportError::options(
                "the workload identity's identity_token_file cannot be empty",
            ));
        }
        Ok(())
    }
}

/// Whether `text` is a UUID in its canonical form of 8-4-4-4-12 hexadecimal digits.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Why a workload has no access token.
#[derive(Clone, Debug, thiserror::Error)]
pub enum WorkloadError {
    /// The platform's token could not be read or requested.
    #[error("{0}")]
    IdentityToken(String),
    /// The token endpoint refused the exchange, with OAuth's error code (RFC 6749 section 5.2).
    #[error("the token exchange was refused: {}", printable(description.as_deref().unwrap_or(error)))]
    Refused {
        error: String,
        description: Option<String>,
    },
    /// The token endpoint did not answer, or its answer was not a token.
    #[error("{0}")]
    Unavailable(String),
}

/// Server text with control characters replaced, so it cannot drive a terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

/// An access token that uses the API key until it expires.
pub struct AccessToken {
    pub token: Zeroizing<String>,
    /// Seconds from the exchange until the token expires.
    pub expires_in: u64,
}

/// A workload's way to get access tokens for one API key.
pub struct Workload {
    identity: WorkloadIdentity,
    environment: Environment,
    client: HttpsClient,
    /// The dashboard of a test, in place of the environment's.
    origin: Option<Url>,
}

impl Workload {
    /// # Errors
    /// Rejects an API key ID that is no UUID and an empty audience or file name.
    pub fn new(
        environment: Environment,
        identity: WorkloadIdentity,
        network: Network,
    ) -> Result<Self, TransportError> {
        identity.validate()?;
        Ok(Self {
            identity,
            environment,
            client: HttpsClient::public(network)
                .map_err(|error| TransportError::Local(error.into()))?,
            origin: None,
        })
    }

    /// Exchanges a fresh platform token for an access token.
    ///
    /// # Errors
    /// Fails when the platform gives no token, or the token endpoint refuses it or does not
    /// answer.
    pub async fn exchange(&self) -> Result<AccessToken, WorkloadError> {
        let subject = self.identity_token().await?;
        self.exchange_token(&subject).await
    }

    /// Exchanges `subject`, a platform token that the caller got itself, for an access token.
    ///
    /// # Errors
    /// Fails when the token endpoint refuses the token or does not answer.
    pub async fn exchange_token(&self, subject: &str) -> Result<AccessToken, WorkloadError> {
        #[derive(Deserialize)]
        struct Granted {
            access_token: String,
            token_type: String,
            expires_in: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
            error_description: Option<String>,
        }
        #[derive(Deserialize)]
        struct Problem {
            message: String,
        }
        let unavailable = |message: String| WorkloadError::Unavailable(message);
        let origin = match &self.origin {
            Some(origin) => origin.clone(),
            None => crate::app_origin(self.environment, self.client.network())
                .await
                .map_err(|error| unavailable(error.to_string()))?,
        };
        let url = origin
            .join("/api/auth/token")
            .map_err(|_| unavailable("invalid token endpoint".into()))?;
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", GRANT_TYPE),
                    ("subject_token_type", SUBJECT_TOKEN_TYPE),
                    ("subject_token", subject),
                    ("key_id", &self.identity.api_key_id),
                ])
                .finish(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(header::USER_AGENT, user_agent());
        let (status, body) = self
            .request(
                Method::POST,
                &url,
                headers,
                https::full(form.as_bytes().to_vec()),
            )
            .await
            .map_err(|problem| unavailable(format!("the token exchange {problem}")))?;
        if !status.is_success() {
            if let Ok(refusal) = serde_json::from_slice::<Refusal>(&body) {
                return Err(WorkloadError::Refused {
                    error: refusal.error,
                    description: refusal.error_description,
                });
            }
            // A refusal before the token endpoint, such as a rate limit, has the API's own form.
            return Err(unavailable(
                serde_json::from_slice::<Problem>(&body).map_or_else(
                    |_| format!("the token endpoint answered {status}"),
                    |problem| {
                        format!(
                            "the token endpoint answered {status}: {}",
                            printable(&problem.message)
                        )
                    },
                ),
            ));
        }
        let granted: Granted = serde_json::from_slice(&body)
            .ok()
            .filter(|granted: &Granted| is_bearer_token(&granted.access_token))
            .ok_or_else(|| unavailable("the token endpoint sent an unexpected response".into()))?;
        if !granted.token_type.eq_ignore_ascii_case("bearer") {
            return Err(unavailable(format!(
                "the token endpoint sent a {} token, not a bearer token",
                printable(&granted.token_type)
            )));
        }
        Ok(AccessToken {
            token: Zeroizing::new(granted.access_token),
            expires_in: granted.expires_in.ok_or_else(|| {
                unavailable("the token endpoint sent an access token without its lifetime".into())
            })?,
        })
    }

    /// The platform's token: the file's, the variable's, or GitHub's for this job.
    ///
    /// # Errors
    /// Fails when the file or the variable holds no token that the token endpoint takes, or GitHub
    /// gives none.
    pub async fn identity_token(&self) -> Result<Zeroizing<String>, WorkloadError> {
        self.token_from(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
            .await
    }

    /// [`Self::identity_token`] with the environment's variables from `variable`.
    async fn token_from(
        &self,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Zeroizing<String>, WorkloadError> {
        if let Some(path) = &self.identity.identity_token_file {
            let name = path.display().to_string();
            let file = tokio::fs::File::open(path).await.map_err(|error| {
                WorkloadError::IdentityToken(format!("could not read {name}: {error}"))
            })?;
            return read_identity_token(file, &name).await;
        }
        if let Some(token) = variable(IDENTITY_TOKEN).map(Zeroizing::new) {
            return read_identity_token(token.as_bytes(), IDENTITY_TOKEN).await;
        }
        let (Some(url), Some(token)) = (variable(GITHUB_URL), variable(GITHUB_TOKEN)) else {
            return Err(WorkloadError::IdentityToken(format!(
                "the workload identity needs the platform's token: name its file, set \
                 {IDENTITY_TOKEN}, or in GitHub Actions give the job the `id-token: write` permission"
            )));
        };
        self.github_token(&url, &token)
            .await
            .map_err(WorkloadError::IdentityToken)
    }

    /// Requests the job's token for the audience, as GitHub's `actions/core` getIDToken does. It
    /// takes the transport's route, because a runner behind a proxy reaches GitHub only through
    /// it.
    async fn github_token(&self, url: &str, token: &str) -> Result<Zeroizing<String>, String> {
        #[derive(Deserialize)]
        struct Issued {
            value: String,
        }
        let mut url =
            Url::parse(url).map_err(|_| "GitHub's token request URL is not a URL".to_owned())?;
        url.query_pairs_mut()
            .append_pair("audience", &self.identity.audience);
        let mut headers = HeaderMap::new();
        let mut value = HeaderValue::from_str(&Zeroizing::new(format!("Bearer {token}")))
            .map_err(|_| "GitHub's request token has characters that a header cannot carry")?;
        value.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, value);
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(header::USER_AGENT, user_agent());
        let (status, body) = self
            .request(Method::GET, &url, headers, https::empty())
            .await
            .map_err(|problem| format!("the request to GitHub's token service {problem}"))?;
        if !status.is_success() {
            return Err(format!("GitHub's token service answered {status}"));
        }
        let issued: Issued = serde_json::from_slice(&body)
            .ok()
            .filter(|issued: &Issued| !issued.value.is_empty())
            .ok_or("GitHub's token service sent an unexpected response")?;
        Ok(Zeroizing::new(issued.value))
    }

    /// One request within its budget. The error completes "the request …".
    async fn request(
        &self,
        method: Method,
        url: &Url,
        headers: HeaderMap,
        body: https::Body,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        let exchange = async {
            let response = self
                .client
                .fetch(method, url, headers, body)
                .await
                .map_err(|error| format!("failed: {error}"))?;
            let status = response.status();
            let body = response
                .decoded(MAX_RESPONSE_BYTES)
                .await
                .map_err(|error| format!("failed: {error}"))?;
            Ok((status, body))
        };
        tokio::time::timeout(self.client.network().patient(REQUEST_BUDGET), exchange)
            .await
            .unwrap_or_else(|_| Err("got no answer in time".into()))
    }
}

/// Whether `token` has only the characters of a bearer token (RFC 6750 section 2.1). A header could
/// not carry others.
fn is_bearer_token(token: &str) -> bool {
    let token = token.trim_end_matches('=');
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

const fn user_agent() -> HeaderValue {
    HeaderValue::from_static(concat!("stogas-sdk/", env!("CARGO_PKG_VERSION")))
}

/// Reads a platform token from `source`, which `name` describes, without the line end that files
/// add.
///
/// # Errors
/// Fails when the source cannot be read, holds no token or holds more than the token endpoint
/// takes.
pub async fn read_identity_token(
    source: impl tokio::io::AsyncRead + Unpin,
    name: &str,
) -> Result<Zeroizing<String>, WorkloadError> {
    let mut text = Zeroizing::new(String::new());
    source
        .take(MAX_TOKEN_BYTES + 1)
        .read_to_string(&mut text)
        .await
        .map_err(|error| {
            WorkloadError::IdentityToken(format!(
                "could not read the platform's token from {name}: {error}"
            ))
        })?;
    let token = text.trim();
    if token.is_empty() {
        return Err(WorkloadError::IdentityToken(format!(
            "{name} holds no token"
        )));
    }
    if text.len() as u64 > MAX_TOKEN_BYTES {
        return Err(WorkloadError::IdentityToken(format!(
            "the token in {name} is longer than 16 KiB"
        )));
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// The access token that a transport sends, renewed before it expires.
pub(crate) struct Renewing {
    workload: Workload,
    held: Mutex<Held>,
    /// Held by the one exchange that runs, so that requests share its answer.
    exchange: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct Held {
    token: Option<Token>,
    failure: Option<Failure>,
}

struct Token {
    value: Zeroizing<String>,
    /// When another token may take its place because a gateway refused it.
    replace: Instant,
    /// When a renewal may start.
    renew: Instant,
    /// When the token is too old to send.
    stale: Instant,
}

/// The last exchange failed.
struct Failure {
    error: WorkloadError,
    /// When the next exchange may start.
    retry: Instant,
    /// How many exchanges have failed in a row.
    count: u32,
}

/// What a request gets without waiting.
enum Now {
    Token(Zeroizing<String>),
    /// The token still serves, and a renewal may start.
    Renewable(Zeroizing<String>),
    Refused(WorkloadError),
    Nothing,
}

impl Renewing {
    pub(crate) fn new(workload: Workload) -> Arc<Self> {
        Arc::new(Self {
            workload,
            held: Mutex::default(),
            exchange: Arc::default(),
        })
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Now {
        let now = Instant::now();
        let held = self.held();
        let paused = held
            .failure
            .as_ref()
            .filter(|failure| now < failure.retry)
            .map(|failure| failure.error.clone());
        match held.token.as_ref().filter(|token| now < token.stale) {
            Some(token) if now < token.renew || paused.is_some() => Now::Token(token.value.clone()),
            Some(token) => Now::Renewable(token.value.clone()),
            None => paused.map_or(Now::Nothing, Now::Refused),
        }
    }

    /// The held token until its renewal time, and then a new one. A renewal runs beside the
    /// requests while the held token still serves, so it delays none of them, and a failed one
    /// keeps the token until 30 seconds before it expires: a short outage of the dashboard or the
    /// platform interrupts nothing. Without a token to send, requests wait for one exchange
    /// together. After a failed exchange, the next waits 2 seconds, then twice as long after each
    /// failure up to a minute, and requests without a token get the failure at once.
    pub(crate) async fn token(self: &Arc<Self>) -> Result<Zeroizing<String>, WorkloadError> {
        match self.now() {
            Now::Token(token) => return Ok(token),
            Now::Renewable(token) => {
                if let Ok(running) = Arc::clone(&self.exchange).try_lock_owned() {
                    let renewing = Arc::clone(self);
                    tokio::spawn(async move {
                        // A request reports the failure if the token goes stale first.
                        let _ = renewing.renew().await;
                        drop(running);
                    });
                }
                return Ok(token);
            }
            Now::Refused(error) => return Err(error),
            Now::Nothing => {}
        }
        let _running = self.exchange.lock().await;
        // The exchange that this request waited for may have answered for it.
        match self.now() {
            Now::Token(token) | Now::Renewable(token) => Ok(token),
            Now::Refused(error) => Err(error),
            Now::Nothing => self.renew().await,
        }
    }

    /// Another token to send in place of `refused`, or none. A gateway refuses a token before we
    /// expect it to expire when the key's identity was removed and added again with other values,
    /// or when the machine slept. While the token endpoint gives no answer, the held token stays
    /// in use.
    pub(crate) async fn replacement(self: &Arc<Self>, refused: &str) -> Option<Zeroizing<String>> {
        let replaced = {
            let mut held = self.held();
            match &held.token {
                Some(token) if token.value.as_str() != refused => None,
                Some(token) if Instant::now() < token.replace => return None,
                _ => held.token.take(),
            }
        };
        match self.token().await {
            Ok(token) => Some(token),
            Err(error) => {
                if !matches!(error, WorkloadError::Refused { .. }) {
                    let mut held = self.held();
                    held.token = held.token.take().or(replaced);
                }
                None
            }
        }
    }

    async fn renew(&self) -> Result<Zeroizing<String>, WorkloadError> {
        // The lifetime counts from before the exchange, so a slow answer cannot make the token
        // look younger than it is.
        let now = Instant::now();
        let issued = self.workload.exchange().await;
        match issued {
            Ok(issued) => {
                let lifetime = Duration::from_secs(issued.expires_in).min(LONGEST_LIFETIME);
                let renew_before = RENEW_BEFORE.min(lifetime / 5);
                // Up to a quarter earlier, so that workloads which started together do not all
                // renew in the same second.
                let renew_before = renew_before + renew_before.mul_f64(0.25 * random());
                *self.held() = Held {
                    token: Some(Token {
                        value: issued.token.clone(),
                        replace: now + REPLACE_AFTER,
                        renew: now + lifetime.saturating_sub(renew_before),
                        stale: now + lifetime.saturating_sub(KEEP_UNTIL_BEFORE.min(lifetime / 10)),
                    }),
                    failure: None,
                };
                Ok(issued.token)
            }
            Err(error) => {
                let jitter = 0.25_f64.mul_add(random(), 1.0);
                let mut held = self.held();
                let count = held.failure.as_ref().map_or(0, |failure| failure.count) + 1;
                let pause = FIRST_PAUSE
                    .saturating_mul(1 << (count - 1).min(8))
                    .min(LONGEST_PAUSE);
                held.failure = Some(Failure {
                    error: error.clone(),
                    retry: Instant::now() + pause.mul_f64(jitter),
                    count,
                });
                drop(held);
                Err(error)
            }
        }
    }
}

/// A random number from 0 to 1, or 0 when the system gives none: it only spreads times apart.
fn random() -> f64 {
    let mut bytes = [0_u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return 0.0;
    }
    f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
}

#[cfg(test)]
pub(crate) mod tests;
