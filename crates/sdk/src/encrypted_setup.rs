//! Fresh encrypted setup over HTTP, independent of application request formats.
use crate::{
    evidence_client::{self, EvidenceClient, wall_clock_ms},
    https::{self, HttpsClient},
    network::SETUP_BUDGET,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use std::sync::{Arc, Mutex};
use stogas_core::{
    authority::Environment,
    channel::{
        ClientSession, KeyExchange,
        setup::{PendingSetup, SetupError},
    },
    evidence::{self, Snapshot, VerifiedSession},
};
use tokio::time::{Instant, timeout_at};
use url::Url;

pub const CONTENT_TYPE: &str = "application/vnd.stogas.session";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("encrypted setup deadline expired")]
    Deadline,
    #[error("encrypted setup HTTP failed: {0}")]
    Http(#[from] https::Error),
    #[error("the encrypted setup was answered with HTTP {}, which a proxy may have sent", .0.as_u16())]
    Response(StatusCode),
    #[error("the gateways take no new encrypted session at the moment")]
    Refused,
    #[error("encrypted setup state is unavailable")]
    State,
    #[error(transparent)]
    Setup(#[from] SetupError),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
    #[error(
        "encrypted setup evidence recovery failed: {acquisition}; original failure: {verification}"
    )]
    Recovery {
        verification: evidence::Error,
        acquisition: evidence_client::Error,
    },
}

impl Error {
    /// Whether another connection may carry the same setup.
    fn may_pass_elsewhere(&self) -> bool {
        match self {
            Self::Refused => true,
            Self::Http(error) => error.lost_connection(),
            _ => false,
        }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Deadline => "setup_deadline",
            Self::Evidence(error) => error.code(),
            Self::Setup(SetupError::Appraisal(error))
            | Self::Recovery {
                verification: error,
                ..
            } => error.code(),
            Self::Setup(_) => "invalid_attestation",
            Self::Response(_) | Self::Refused | Self::Http(_) => "setup_delivery_failed",
            Self::State => "verification_unavailable",
        }
    }
}

/// No application credentials have been sent. A session becomes available only
/// after hardware appraisal, boot inclusion, transcript binding and possession checks.
pub struct Connection {
    pub session: ClientSession,
    pub snapshot: Arc<Snapshot>,
    pub appraisal: Arc<VerifiedSession>,
}

/// Establish one session and resolve unfamiliar evidence without repeating setup.
/// The caller supplies HTTP carriage; the fixed verifier owns every trust decision.
///
/// # Errors
/// Every failure occurs before application submission. The original deadline
/// bounds evidence acquisition, HTTP, queueing and cryptographic verification.
pub async fn connect(
    evidence: &Arc<EvidenceClient>,
    http: &HttpsClient,
    endpoint: Url,
    environment: Environment,
    exchange: KeyExchange,
    deadline: Instant,
) -> Result<Connection, Error> {
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    let deadline = deadline.min(Instant::now() + http.network().patient(SETUP_BUDGET));
    timeout_at(
        deadline,
        connect_inner(evidence, http, endpoint, environment, exchange, deadline),
    )
    .await
    .map_err(|_| Error::Deadline)?
}

async fn connect_inner(
    evidence: &Arc<EvidenceClient>,
    http: &HttpsClient,
    endpoint: Url,
    environment: Environment,
    exchange: KeyExchange,
    deadline: Instant,
) -> Result<Connection, Error> {
    let maximum = exchange.max_server_setup_bytes();
    if evidence.current()?.is_none() {
        evidence.recover(deadline, |_| Ok(())).await?;
    }
    let pending = evidence
        .compute(deadline, move || PendingSetup::new(environment, exchange))
        .await??;
    let hello = Bytes::copy_from_slice(pending.hello());
    // Evidence that a pause left old is renewed while the gateway answers.
    let (bytes, ()) = tokio::try_join!(
        async {
            match deliver(http, &endpoint, hello.clone(), maximum).await {
                // A setup runs nothing, so it may go out twice. A new connection may reach another
                // gateway than the one that stopped or that has no room.
                Err(error) if error.may_pass_elsewhere() => {
                    http.reconnect();
                    deliver(http, &endpoint, hello, maximum).await
                }
                result => result,
            }
        },
        async {
            evidence.keep_recent(deadline).await;
            Ok(())
        },
    )?;
    let attempt = Arc::new(Attempt {
        pending: Mutex::new(pending),
        bytes,
    });
    let snapshot = evidence.current()?.ok_or(evidence_client::Error::State)?;
    match complete(evidence, Arc::clone(&attempt), snapshot, deadline).await {
        Err(Error::Setup(SetupError::Appraisal(verification))) => {
            let retained = Arc::clone(&attempt);
            let snapshot = evidence
                .recover(deadline, move |snapshot| retained.check(snapshot))
                .await
                .map_err(|acquisition| Error::Recovery {
                    verification,
                    acquisition,
                })?;
            complete(evidence, attempt, snapshot, deadline).await
        }
        result => result,
    }
}

/// Send the hello and read the gateway's answer, of up to `maximum` bytes.
async fn deliver(
    http: &HttpsClient,
    endpoint: &Url,
    hello: Bytes,
    maximum: usize,
) -> Result<Vec<u8>, Error> {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    headers.insert(header::ACCEPT, HeaderValue::from_static(CONTENT_TYPE));
    let mut response = http
        .fetch(Method::POST, endpoint, headers, https::full(hello))
        .await?;
    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
        return Err(Error::Refused);
    }
    if response.status() != StatusCode::OK
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            != Some(CONTENT_TYPE)
        || response
            .content_length()
            .is_some_and(|length| length > maximum as u64)
    {
        return Err(Error::Response(response.status()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > maximum.saturating_sub(bytes.len()) {
            return Err(Error::Response(response.status()));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

struct Attempt {
    pending: Mutex<PendingSetup>,
    bytes: Vec<u8>,
}
impl Attempt {
    fn check(&self, snapshot: &Snapshot) -> Result<(), evidence::Error> {
        let pending = self
            .pending
            .lock()
            .map_err(|_| evidence::Error::Invalid("setup state unavailable".into()))?;
        let now = wall_clock_ms()
            .map_err(|_| evidence::Error::Invalid("local clock unavailable".into()))?;
        pending
            .check_evidence(&self.bytes, snapshot, now)
            .map(|_| ())
            .map_err(|error| match error {
                SetupError::Appraisal(error) => error,
                error => evidence::Error::Attestation(error.to_string()),
            })
    }
}

async fn complete(
    evidence: &EvidenceClient,
    attempt: Arc<Attempt>,
    snapshot: Arc<Snapshot>,
    deadline: Instant,
) -> Result<Connection, Error> {
    evidence
        .compute(deadline, move || {
            let (session, appraisal) = attempt
                .pending
                .lock()
                .map_err(|_| Error::State)?
                .complete_verified(&attempt.bytes, &snapshot, wall_clock_ms()?)?;
            Ok(Connection {
                session,
                snapshot,
                appraisal: Arc::new(appraisal),
            })
        })
        .await?
}
