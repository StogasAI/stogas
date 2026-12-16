//! Reusable native E2EE sessions. HTTP sockets carry ciphertext and need no affinity.
use crate::{
    encrypted_http, encrypted_setup,
    evidence_client::{self, EvidenceClient, wall_clock_ms},
    https::HttpsClient,
    native_http::{self, Channel, RequestContext},
    network::SETUP_BUDGET,
    receipt_http,
};
use axum::{
    body::{Body, BodyDataStream, Bytes},
    http::{Request, Response},
};
use futures_util::{StreamExt as _, stream};
use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use stogas_core::{
    authority::Environment,
    channel::{self, ClientRequest, ClientSession, setup::KeyExchange},
};
use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
};
use url::Url;

/// Below the pool's maximum, a session that carries this many requests leaves new ones to another
/// session, as an HTTP/2 client opens another connection once each carries its server's stream
/// limit. It equals the start window of a session's ratchet. At the maximum, sessions take more.
const SESSION_REQUESTS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("encrypted transport is closed; request was not sent")]
    Closed,
    #[error("encrypted session state is unavailable; request was not sent")]
    State,
    #[error("encrypted session capacity or setup deadline expired; request was not sent")]
    Deadline,
    #[error("encrypted transport close deadline expired")]
    CloseDeadline,
    #[error("Stogas-Metadata must be v1; request was not sent")]
    Metadata,
    #[error("the request cannot carry a receipt: {0}; request was not sent")]
    Content(#[from] stogas_core::receipt::CanonicalError),
    #[error(transparent)]
    Setup(#[from] encrypted_setup::Error),
    #[error(transparent)]
    Evidence(#[from] evidence_client::Error),
    #[error(transparent)]
    Appraisal(#[from] native_http::Error),
    #[error(transparent)]
    Record(#[from] channel::Error),
    #[error(transparent)]
    Http(#[from] encrypted_http::Error),
    #[error(transparent)]
    Receipt(#[from] receipt_http::Error),
}

impl Error {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Evidence(error) => error.code(),
            Self::Appraisal(error) => error.code(),
            Self::Setup(error) => error.code(),
            Self::Closed => "closed",
            Self::Deadline => "setup_deadline",
            Self::Metadata
            | Self::Content(_)
            | Self::Http(encrypted_http::Error::Request | encrypted_http::Error::NotSentDeadline) => {
                "invalid_request"
            }
            Self::Receipt(_) => "receipt_failed",
            Self::Record(_) | Self::State => "verification_unavailable",
            Self::CloseDeadline | Self::Http(_) => "transport_failed",
        }
    }
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}
struct Inner {
    evidence: Arc<EvidenceClient>,
    http: HttpsClient,
    endpoint: Url,
    environment: Environment,
    exchange: KeyExchange,
    maximum: NonZeroUsize,
    state: Mutex<State>,
    changed: Arc<Notify>,
    closing: Notify,
    shutdown: tokio::sync::Mutex<()>,
}
struct State {
    owners: Vec<Arc<Owner>>,
    opening: bool,
    closed: bool,
}
struct Owner {
    channel: Channel,
    node_id: String,
    state: Mutex<SessionState>,
    changed: Arc<Notify>,
    force_close: Notify,
}
struct SessionState {
    core: ClientSession,
    active: usize,
    // The last request selection, or the setup start. The gateway counts the idle
    // hint from later points, so it keeps the session at least as long. Wall time
    // also counts while this device sleeps and the gateway keeps counting.
    dispatched: SystemTime,
    retired: bool,
    forced: bool,
}
struct Lease {
    owner: Arc<Owner>,
    // The session's last dispatch before this selection.
    previous: SystemTime,
}
enum Selection {
    Ready(Box<(Lease, ClientRequest)>),
    Opening(Opening),
    Wait,
}

struct Opening {
    inner: Arc<Inner>,
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .opening = false;
        self.inner.changed.notify_waiters();
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.owner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active -= 1;
        self.owner.changed.notify_waiters();
    }
}
impl Owner {
    fn new(
        connection: encrypted_setup::Connection,
        changed: Arc<Notify>,
        started: SystemTime,
    ) -> Self {
        Self {
            node_id: connection.appraisal.boot().hardware().node_id().to_owned(),
            channel: Channel::new(connection.snapshot, connection.appraisal),
            state: Mutex::new(SessionState {
                core: connection.session,
                active: 0,
                dispatched: started,
                retired: false,
                forced: false,
            }),
            changed,
            force_close: Notify::new(),
        }
    }
    fn retire(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.retired = true;
        state.core.close();
        drop(state);
        self.changed.notify_waiters();
    }
    fn force(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.retired = true;
        state.forced = true;
        state.core.close();
        drop(state);
        self.force_close.notify_waiters();
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        for owner in &self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .owners
        {
            owner.force();
        }
    }
}

impl Client {
    /// Open the first session on demand, and another while each open session carries
    /// `SESSION_REQUESTS` requests or has no start left in its window, up to `maximum`.
    /// The fixed evidence client supplies the credential-free outer HTTP configuration.
    pub fn new(
        evidence: Arc<EvidenceClient>,
        endpoint: Url,
        environment: Environment,
        exchange: KeyExchange,
        maximum: NonZeroUsize,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                http: evidence.carriage(),
                evidence,
                endpoint,
                environment,
                exchange,
                maximum,
                state: Mutex::new(State {
                    owners: Vec::new(),
                    opening: false,
                    closed: false,
                }),
                changed: Arc::new(Notify::new()),
                closing: Notify::new(),
                shutdown: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// Send once. A request the gateway refused inside its session goes once more
    /// through another session. The returned body owns request admission and its
    /// original evidence.
    ///
    /// # Errors
    /// Setup/appraisal failures occur before submission. HTTP/receipt failures never retry inference.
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
        let selected = self.acquire(deadline).await?;
        let (lease, response, context) = self.exchange(request.clone(), deadline, selected).await?;
        if response
            .extensions()
            .get::<encrypted_http::Refused>()
            .is_none()
        {
            return own((lease, response, context), digest, deadline).await;
        }
        let refusal = native_http::read_refusal(response, deadline).await;
        drop(lease);
        match self.acquire(deadline).await {
            Ok(selected) => {
                own(
                    self.exchange(request, deadline, selected).await?,
                    digest,
                    deadline,
                )
                .await
            }
            // A resend that cannot get a session sends nothing, so the refusal stands.
            Err(error) => {
                let mut refusal = refusal.ok_or(error)?;
                refusal.extensions_mut().insert(context);
                Ok(refusal)
            }
        }
    }

    async fn exchange(
        &self,
        request: Request<Bytes>,
        deadline: Instant,
        (lease, exchange, context): (Lease, ClientRequest, Arc<RequestContext>),
    ) -> Result<(Lease, Response<Body>, Arc<RequestContext>), Error> {
        let response = encrypted_http::send(
            &self.inner.http,
            self.inner.endpoint.clone(),
            &lease.owner.node_id,
            exchange,
            request,
            deadline,
            Some(Arc::clone(&lease.owner.changed)),
        )
        .await;
        match &response {
            Err(_) => lease.owner.retire(),
            Ok(response)
                if response
                    .extensions()
                    .get::<encrypted_http::Refused>()
                    .is_some() =>
            {
                // A draining or paused gateway refuses on all of its sessions.
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for owner in &state.owners {
                    if owner.node_id == lease.owner.node_id {
                        owner.retire();
                    }
                }
            }
            Ok(_) => {}
        }
        Ok((lease, response?, context))
    }

    async fn acquire(
        &self,
        deadline: Instant,
    ) -> Result<(Lease, ClientRequest, Arc<RequestContext>), Error> {
        let setup_deadline =
            deadline.min(Instant::now() + self.inner.http.network().patient(SETUP_BUDGET));
        timeout_at(setup_deadline, async {
            loop {
                let changed = self.inner.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let closing = self.inner.closing.notified();
                tokio::pin!(closing);
                closing.as_mut().enable();
                match self.select()? {
                    Selection::Ready(selected) => {
                        let (lease, exchange) = *selected;
                        let context = lease.owner.channel.prepare(&self.inner.evidence, setup_deadline, wall_clock_ms).await;
                        let context = match context {
                            Ok(context) => context,
                            Err(error) => {
                                if error.refuses_gateway() {
                                    lease.owner.retire();
                                } else {
                                    // Nothing was sent, so the gateway's idle count did not start again.
                                    let mut session = lease.owner.state.lock().map_err(|_| Error::State)?;
                                    session.dispatched = session.dispatched.min(lease.previous);
                                }
                                return Err(error.into());
                            }
                        };
                        if self.inner.state.lock().map_err(|_| Error::State)?.closed { return Err(Error::Closed); }
                        return Ok((lease, exchange, context));
                    }
                    Selection::Opening(_opening) => {
                        let started = SystemTime::now();
                        let connection = tokio::select! {
                            biased;
                            () = &mut closing => return Err(Error::Closed),
                            result = encrypted_setup::connect(&self.inner.evidence, &self.inner.http, self.inner.endpoint.clone(), self.inner.environment, self.inner.exchange, setup_deadline) => result?,
                        };
                        let owner = Arc::new(Owner::new(connection, Arc::clone(&self.inner.changed), started));
                        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
                        if state.closed { return Err(Error::Closed); }
                        state.owners.push(owner);
                    }
                    Selection::Wait => changed.await,
                }
            }
        }).await.map_err(|_| Error::Deadline)?
    }

    fn select(&self) -> Result<Selection, Error> {
        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
        if state.closed {
            return Err(Error::Closed);
        }
        state.owners.retain(|owner| {
            let mut session = owner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A clock that moved back cannot show the session is still fresh.
            let idle = Duration::from_secs(u64::from(session.core.idle_seconds()));
            if !session
                .dispatched
                .elapsed()
                .is_ok_and(|elapsed| elapsed < idle)
            {
                session.retired = true;
                session.core.close();
            }
            !(session.retired && session.active == 0)
        });
        state.owners.sort_by_key(|owner| {
            owner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active
        });
        let serving = |owners: &[Arc<Owner>]| {
            owners
                .iter()
                .filter(|owner| {
                    !owner
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .retired
                })
                .count()
        };
        let can_open = !state.opening && serving(&state.owners) < self.inner.maximum.get();
        for owner in &state.owners {
            let mut session = owner.state.lock().map_err(|_| Error::State)?;
            if session.retired {
                continue;
            }
            // The owners are sorted, so every later session is at least as busy.
            if can_open && session.active >= SESSION_REQUESTS {
                break;
            }
            session
                .core
                .expire(crate::encrypted_http::elapsed_ms())
                .map_err(|_| Error::State)?;
            match session.core.request() {
                Ok(request) => {
                    session.active += 1;
                    let previous = std::mem::replace(&mut session.dispatched, SystemTime::now());
                    return Ok(Selection::Ready(Box::new((
                        Lease {
                            owner: Arc::clone(owner),
                            previous,
                        },
                        request,
                    ))));
                }
                Err(channel::Error::Pending) => {}
                Err(channel::Error::Limit | channel::Error::Closed) => {
                    session.retired = true;
                    session.core.close();
                }
                Err(error) => return Err(error.into()),
            }
        }
        // Retired sessions only finish their responses, so they never hold back a new session.
        let opening = if !state.opening && serving(&state.owners) < self.inner.maximum.get() {
            state.opening = true;
            drop(state);
            Selection::Opening(Opening {
                inner: Arc::clone(&self.inner),
            })
        } else {
            Selection::Wait
        };
        Ok(opening)
    }

    /// Stop new work, finish active responses, then send one authenticated close per session.
    ///
    /// # Errors
    /// A close deadline forces local cleanup. Unreachable servers recover through idle expiry.
    pub async fn close(&self, deadline: Instant) -> Result<(), Error> {
        let _shutdown = timeout_at(deadline, self.inner.shutdown.lock())
            .await
            .map_err(|_| Error::CloseDeadline)?;
        {
            let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
            state.closed = true;
        }
        self.inner.closing.notify_waiters();
        self.inner.changed.notify_waiters();
        let result = timeout_at(deadline, async {
            loop {
                let changed = self.inner.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let idle = {
                    let state = self.inner.state.lock().map_err(|_| Error::State)?;
                    !state.opening
                        && state.owners.iter().all(|owner| {
                            owner.state.lock().is_ok_and(|session| session.active == 0)
                        })
                };
                if idle {
                    break;
                }
                changed.await;
            }
            let owners =
                std::mem::take(&mut self.inner.state.lock().map_err(|_| Error::State)?.owners);
            let operations = owners.into_iter().map(|owner| async move {
                let request = {
                    let mut session = owner.state.lock().map_err(|_| Error::State)?;
                    let request = session.core.request();
                    session.core.close();
                    request
                };
                if let Ok(exchange) = request {
                    let request = Request::delete("/v1/session")
                        .body(Bytes::new())
                        .map_err(|_| Error::State)?;
                    let response = encrypted_http::send(
                        &self.inner.http,
                        self.inner.endpoint.clone(),
                        &owner.node_id,
                        exchange,
                        request,
                        deadline,
                        None,
                    )
                    .await?;
                    axum::body::to_bytes(response.into_body(), 0)
                        .await
                        .map_err(|_| Error::State)?;
                }
                Ok::<_, Error>(())
            });
            for result in futures_util::future::join_all(operations).await {
                result?;
            }
            Ok(())
        })
        .await;
        if let Ok(result) = result {
            result
        } else {
            let state = self.inner.state.lock().map_err(|_| Error::State)?;
            for owner in &state.owners {
                owner.force();
            }
            drop(state);
            Err(Error::CloseDeadline)
        }
    }
}

async fn own(
    (lease, mut response, context): (Lease, Response<Body>, Arc<RequestContext>),
    digest: Option<stogas_core::receipt::ContentDigest>,
    deadline: Instant,
) -> Result<Response<Body>, Error> {
    response.extensions_mut().insert(Arc::clone(&context));
    let (parts, body) = response.into_parts();
    let state = OwnedResponse {
        source: body.into_data_stream(),
        lease,
        _context: Arc::clone(&context),
    };
    let response = Response::from_parts(
        parts,
        Body::from_stream(stream::unfold(Some(state), |state| async {
            let mut state = state?;
            match state.next().await {
                Ok(Some(bytes)) => Some((Ok::<_, std::io::Error>(bytes), Some(state))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        })),
    );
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

struct OwnedResponse {
    source: BodyDataStream,
    lease: Lease,
    _context: Arc<RequestContext>,
}
impl OwnedResponse {
    async fn next(&mut self) -> Result<Option<Bytes>, std::io::Error> {
        let closing = self.lease.owner.force_close.notified();
        tokio::pin!(closing);
        closing.as_mut().enable();
        if self
            .lease
            .owner
            .state
            .lock()
            .map_or(true, |state| state.forced)
        {
            return Err(std::io::Error::other("encrypted transport closed"));
        }
        let next = tokio::select! {
            biased;
            () = &mut closing => return Err(std::io::Error::other("encrypted transport closed")),
            next = self.source.next() => next,
        };
        match next {
            Some(Ok(bytes)) => Ok(Some(bytes)),
            None => Ok(None),
            Some(Err(error)) => {
                self.lease.owner.retire();
                Err(std::io::Error::other(error))
            }
        }
    }
}

#[cfg(all(test, feature = "staging"))]
mod tests;
