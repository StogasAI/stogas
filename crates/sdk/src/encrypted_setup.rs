//! Fresh encrypted setup over HTTP, independent of application request formats.
use crate::{
    evidence_client::{self, EvidenceClient},
    https::{self, HttpsClient},
    network::SETUP_BUDGET,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use std::sync::Arc;
use stogas_core::{
    authority::Environment,
    channel::{
        ClientSession, KeyExchange,
        setup::{PendingSetup, SetupError},
    },
    evidence::{Snapshot, VerifiedSession},
};
use tokio::time::{Instant, timeout_at};
use url::Url;

pub const CONTENT_TYPE: &str = "application/vnd.stogas.session";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("timed out starting the E2EE session")]
    Deadline,
    #[error("could not start the E2EE session: {0}")]
    Http(#[from] https::Error),
    #[error("could not start the E2EE session: {}", https::status(*.0))]
    Response(StatusCode),
    #[error("the gateway accepts no new E2EE sessions right now. Try again later")]
    Refused,
    #[error(transparent)]
    Setup(#[from] SetupError),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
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
            Self::Setup(error) => error.code(),
            Self::Response(_) | Self::Refused | Self::Http(_) => "setup_delivery_failed",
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
    // Evidence loads while the gateway answers. The hello holds only public keys, and the setup
    // completes only with both. Evidence comes first, so that the pause after a failed download
    // also keeps the gateway from being asked.
    let ((), (mut pending, response)) =
        tokio::try_join!(async { Ok(evidence.prepare(deadline).await?) }, async {
            let pending = evidence
                .compute(deadline, move || PendingSetup::new(environment, exchange))
                .await??;
            let hello = Bytes::copy_from_slice(pending.hello());
            let maximum = exchange.max_server_setup_bytes();
            let response = match deliver(http, &endpoint, hello.clone(), maximum).await {
                // A setup runs nothing, so it may go out twice. A new connection may reach another
                // gateway than the one that stopped or that has no room.
                Err(error) if error.may_pass_elsewhere() => {
                    http.reconnect();
                    deliver(http, &endpoint, hello, maximum).await?
                }
                result => result?,
            };
            Ok::<_, Error>((pending, response))
        },)?;
    let answer = pending.read(&response)?;
    let (snapshot, appraisal) = evidence
        .verify_channel(Arc::clone(answer.evidence()), deadline)
        .await?;
    let verified = Arc::clone(&appraisal);
    let session = evidence
        .compute(deadline, move || {
            pending.complete(answer, |evidence| verified.covers(evidence))
        })
        .await??;
    Ok(Connection {
        session,
        snapshot,
        appraisal,
    })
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
