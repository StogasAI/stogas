//! Reusable native HTTP/2 over fresh attested TLS. Evidence changes reappraise live channels;
//! they do not re-execute requests or discard evidence already owned by a response.
use crate::{
    evidence_client::{self, EvidenceClient, wall_clock_ms},
    http2_pool::{self, Pool},
    native_tls, receipt_http,
};
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header::CONTENT_ENCODING},
};
use hyper::body::Bytes;
use rustls::{crypto::SupportedKxGroup, pki_types::ServerName};
use std::{future::Future, num::NonZeroUsize, sync::Arc, time::Duration};
use stogas_core::evidence::{Snapshot, VerifiedSession};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    time::{Instant, timeout_at},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Pool(#[from] http2_pool::Error),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
    #[error("session evidence recovery failed: {acquisition}; original failure: {verification}")]
    Recovery {
        verification: stogas_core::evidence::Error,
        acquisition: evidence_client::Error,
    },
    #[error("Stogas-Metadata must be v1")]
    Metadata,
    #[error("the request cannot carry a receipt: {0}")]
    Content(#[from] stogas_core::receipt::CanonicalError),
    #[error(transparent)]
    Receipt(#[from] receipt_http::Error),
}

impl Error {
    /// Whether current evidence refused the connection's or session's gateway, so that the next
    /// request must reach another one. A failed download or a deadline says nothing about it.
    pub(crate) const fn refuses_gateway(&self) -> bool {
        matches!(
            self,
            Self::Recovery { .. } | Self::Evidence(evidence_client::Error::Verification(_))
        )
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Evidence(error) => error.code(),
            Self::Recovery { verification, .. } => verification.code(),
            Self::Pool(http2_pool::Error::Connect(error)) => error
                .downcast_ref::<native_tls::Error>()
                .map_or("connection_failed", native_tls::Error::code),
            Self::Pool(http2_pool::Error::Deadline) => "setup_deadline",
            Self::Pool(http2_pool::Error::Closed) => "closed",
            Self::Pool(_) => "transport_failed",
            Self::Receipt(_) => "receipt_failed",
            Self::Metadata | Self::Content(_) => "invalid_request",
        }
    }
}

/// Immutable per-request appraisal, also retained by the response body after headers are dropped.
pub struct RequestContext {
    pub snapshot: Arc<Snapshot>,
    pub session: Arc<VerifiedSession>,
}
pub struct Channel {
    current: Mutex<Arc<RequestContext>>,
}

/// A fixed dialer/server identity, one evidence authority and one shared pool across clones.
#[derive(Clone)]
pub struct Client {
    evidence: Arc<EvidenceClient>,
    pool: Pool<Channel>,
}
impl Client {
    /// Authentication always completes before any HTTP bytes. A dialer opens only a byte stream.
    pub fn new<T, F, Fut>(
        evidence: Arc<EvidenceClient>,
        dial: F,
        server_name: ServerName<'static>,
        exchange: &'static dyn SupportedKxGroup,
        connections: NonZeroUsize,
        setup: Duration,
    ) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<T>> + Send + 'static,
    {
        let dial = Arc::new(dial);
        let authority = Arc::clone(&evidence);
        let pool = Pool::new(connections, setup, move |deadline| {
            let evidence = Arc::clone(&authority);
            let dial = Arc::clone(&dial);
            let server_name = server_name.clone();
            async move {
                let connection = native_tls::connect_with_evidence(
                    &evidence,
                    move || dial(),
                    server_name,
                    exchange,
                    deadline,
                )
                .await
                .map_err(|error| http2_pool::Error::Connect(Box::new(error)))?;
                if connection.stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    return Err(http2_pool::Error::Connect(Box::new(
                        native_tls::Error::Profile,
                    )));
                }
                Ok((
                    connection.stream,
                    Channel::new(connection.snapshot, connection.session),
                ))
            }
        });
        Self { evidence, pool }
    }

    /// Submit after checking the current appraisal. The response extensions contain
    /// `Arc<RequestContext>`. Requested receipts use that original context and the same deadline;
    /// the consumer owns body deadlines when no receipt is requested.
    ///
    /// # Errors
    /// Pool/verification errors before submission release no application bytes. A transport error
    /// or response-header timeout after dispatch may leave execution unknown; no replay is attempted.
    /// A request the gateway refused before processing it, or one that never left this client, is
    /// sent once more, as gRPC retries transparently.
    pub async fn send(
        &self,
        request: Request<Bytes>,
        deadline: Instant,
    ) -> Result<Response<Body>, Error> {
        let digest = match receipt_http::requests_metadata(request.headers()) {
            Some(true) => Some(stogas_core::receipt::request_digest(request.body())?),
            Some(false) => None,
            None => return Err(Error::Metadata),
        };
        let request = padded(request);
        // Hyper consumes a submitted request, so the first attempt sends a clone.
        let (response, context) = match self.submit(request.clone(), deadline).await {
            Err(Error::Pool(
                http2_pool::Error::Closed | http2_pool::Error::Request { not_sent: true, .. },
            )) => self.submit(request, deadline).await?,
            Ok((response, context)) if refused(&response) => {
                let refusal = read_refusal(response, deadline).await;
                match self.acquire(deadline).await {
                    Ok(selected) => dispatch(selected, request, deadline).await?,
                    // A resend that cannot get a connection sends nothing, so the refusal stands.
                    Err(error) => (refusal.ok_or(error)?, context),
                }
            }
            result => result?,
        };
        match digest {
            Some(digest) => {
                Ok(
                    receipt_http::verify(response, Arc::clone(&context.session), digest, deadline)
                        .await?,
                )
            }
            None => Ok(response),
        }
    }

    async fn submit(
        &self,
        request: Request<Bytes>,
        deadline: Instant,
    ) -> Result<(Response<Body>, Arc<RequestContext>), Error> {
        dispatch(self.acquire(deadline).await?, request, deadline).await
    }

    async fn acquire(
        &self,
        deadline: Instant,
    ) -> Result<(http2_pool::Permit<Channel>, Arc<RequestContext>), Error> {
        let mut permit = self.pool.acquire(deadline).await?;
        let context = permit
            .metadata
            .prepare(&self.evidence, deadline, wall_clock_ms)
            .await
            .inspect_err(|error| {
                if error.refuses_gateway() {
                    permit.retire();
                }
            })?;
        permit.retain_context(Arc::clone(&context));
        Ok((permit, context))
    }

    /// Stop new work and finish owned responses before the deadline.
    ///
    /// # Errors
    /// Returns an error if forced closure was needed or pool state is unavailable.
    pub async fn close(&self, deadline: Instant) -> Result<(), Error> {
        self.pool.close(deadline).await.map_err(Error::from)
    }
}

/// Completes the size of a body with spaces, which every JSON reader skips and no provider gets, so
/// that the sizes on the network tell little about a prompt, as in an encrypted session. Nothing can
/// follow a compressed body, so that one goes as it is.
fn padded(request: Request<Bytes>) -> Request<Bytes> {
    if request.headers().contains_key(CONTENT_ENCODING) {
        return request;
    }
    request.map(|body| {
        let size = stogas_core::channel::padded_request(body.len());
        let mut padded = Vec::with_capacity(size);
        padded.extend_from_slice(&body);
        padded.resize(size, b' ');
        padded.into()
    })
}

async fn dispatch(
    (permit, context): (http2_pool::Permit<Channel>, Arc<RequestContext>),
    request: Request<Bytes>,
    deadline: Instant,
) -> Result<(Response<Body>, Arc<RequestContext>), Error> {
    let mut response = permit.send(request, deadline).await?;
    if refused(&response) {
        // The gateway closes this connection after the response. A resend must not
        // select it before its GOAWAY arrives.
        response.body().retire();
    }
    response.extensions_mut().remove::<Arc<Channel>>();
    response.extensions_mut().insert(Arc::clone(&context));
    Ok((response.map(Body::new), context))
}

/// Only the guest terminates attested TLS, so only the gateway can mark a refusal.
fn refused<B>(response: &Response<B>) -> bool {
    response.status() == StatusCode::SERVICE_UNAVAILABLE
        && response
            .headers()
            .get("stogas-refused")
            .is_some_and(|value| value == "?1")
}

// The gateway's refusal is a fixed error object of about 100 bytes.
const MAX_REFUSAL_BYTES: usize = 1024;

/// Read a refusal, so that its session or stream holds no capacity a resend needs.
/// `None` means it could not be read. The gateway still did not process the request.
pub async fn read_refusal(response: Response<Body>, deadline: Instant) -> Option<Response<Body>> {
    let (parts, body) = response.into_parts();
    let body = timeout_at(deadline, axum::body::to_bytes(body, MAX_REFUSAL_BYTES))
        .await
        .ok()?
        .ok()?;
    Some(Response::from_parts(parts, Body::from(body)))
}

impl Channel {
    pub(crate) fn new(snapshot: Arc<Snapshot>, session: Arc<VerifiedSession>) -> Self {
        Self {
            current: Mutex::new(Arc::new(RequestContext { snapshot, session })),
        }
    }

    pub(crate) async fn prepare(
        &self,
        evidence: &Arc<EvidenceClient>,
        deadline: Instant,
        now: impl Fn() -> Result<i64, evidence_client::Error> + Copy + Send + Sync + 'static,
    ) -> Result<Arc<RequestContext>, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Evidence(evidence_client::Error::Deadline));
        }
        timeout_at(deadline, async {
            evidence.keep_recent(deadline).await;
            let mut retained = self.current.lock().await;
            let latest = evidence.current()?.ok_or(evidence_client::Error::State)?;
            if Arc::ptr_eq(&latest, &retained.snapshot)
                && latest.check_session(&retained.session, now()?).is_ok()
            {
                return Ok(Arc::clone(&retained));
            }
            let appraised = evidence
                .reappraise_session(
                    Arc::clone(&latest),
                    Arc::clone(&retained.session),
                    deadline,
                    now()?,
                )
                .await;
            let (snapshot, session) = match appraised {
                Ok(session) => (latest, session),
                Err(evidence_client::Error::Verification(verification)) => {
                    let session = Arc::clone(&retained.session);
                    let snapshot = evidence
                        .recover(deadline, move |snapshot| {
                            let time = now().map_err(|_| {
                                stogas_core::evidence::Error::Invalid("local time".into())
                            })?;
                            snapshot.reappraise_session(&session, time).map(|_| ())
                        })
                        .await
                        .map_err(|acquisition| Error::Recovery {
                            verification,
                            acquisition,
                        })?;
                    let session = evidence
                        .reappraise_session(
                            Arc::clone(&snapshot),
                            Arc::clone(&retained.session),
                            deadline,
                            now()?,
                        )
                        .await?;
                    (snapshot, session)
                }
                Err(error) => return Err(error.into()),
            };
            let context = Arc::new(RequestContext { snapshot, session });
            context
                .snapshot
                .check_session(&context.session, now()?)
                .map_err(evidence_client::Error::from)?;
            *retained = Arc::clone(&context);
            drop(retained);
            Ok(context)
        })
        .await
        .map_err(|_| Error::Evidence(evidence_client::Error::Deadline))?
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
