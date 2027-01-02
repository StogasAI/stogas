//! Reusable native E2EE sessions. Each has connections of its own, so that its requests go straight
//! to the gateway that it reached. A connection that reaches another gateway still serves it: that
//! gateway passes the ciphertext on.
use crate::{
    encrypted_http::{self, CONNECTION_REQUESTS, Carriage},
    encrypted_setup,
    evidence_client::{self, EvidenceClient},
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
    channel::{self, ClientRequest, ClientSession, KeyExchange},
};
use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
};
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the transport is closed. The request was not sent")]
    Closed,
    #[error("the E2EE session state is unavailable. The request was not sent")]
    State,
    #[error("timed out starting the E2EE session. The request was not sent")]
    Deadline,
    #[error("timed out closing the E2EE sessions")]
    CloseDeadline,
    #[error("Stogas-Metadata must be v1. The request was not sent")]
    Metadata,
    #[error("the request cannot have a receipt: {0}. The request was not sent")]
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

/// How long after a session failed to open beside busy ones the next one tries.
const PAUSE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}
struct Inner {
    evidence: Arc<EvidenceClient>,
    endpoint: Url,
    environment: Environment,
    exchange: KeyExchange,
    sessions: NonZeroUsize,
    state: Mutex<State>,
    changed: Arc<Notify>,
    closing: Notify,
    shutdown: tokio::sync::Mutex<()>,
}
struct State {
    owners: Vec<Arc<Owner>>,
    opening: bool,
    /// The earliest time to open another session beside busy ones.
    spread_at: Instant,
    closed: bool,
}
struct Owner {
    channel: Channel,
    node_id: String,
    http: Carriage,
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
/// What a request does next.
enum Next {
    /// Send, while another session opens for later requests if one should.
    Send(Box<(Lease, ClientRequest)>, Option<Opening>),
    Open(Opening),
    Wait,
}

/// The right to open the client's next session. One opens at a time.
struct Opening {
    inner: Arc<Inner>,
}
impl Opening {
    async fn run(self, deadline: Instant) -> Result<(), Error> {
        let inner = &self.inner;
        let closing = inner.closing.notified();
        tokio::pin!(closing);
        closing.as_mut().enable();
        if inner.state.lock().map_err(|_| Error::State)?.closed {
            return Err(Error::Closed);
        }
        let started = SystemTime::now();
        let http = inner.evidence.carriage();
        let connection = tokio::select! {
            biased;
            () = &mut closing => return Err(Error::Closed),
            // Boxed, because the future of every request would hold its size otherwise.
            result = Box::pin(encrypted_setup::connect(
                &inner.evidence,
                &http,
                inner.endpoint.clone(),
                inner.environment,
                inner.exchange,
                deadline,
            )) => result?,
        };
        let owner = Owner::new(connection, http, Arc::clone(&inner.changed), started);
        let mut state = inner.state.lock().map_err(|_| Error::State)?;
        if state.closed {
            return Err(Error::Closed);
        }
        state.owners.push(Arc::new(owner));
        state.spread_at = Instant::now();
        drop(state);
        Ok(())
    }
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
        http: HttpsClient,
        changed: Arc<Notify>,
        started: SystemTime,
    ) -> Self {
        Self {
            node_id: connection.appraisal.boot().hardware().node_id().to_owned(),
            channel: Channel::new(connection.snapshot, connection.appraisal),
            http: Carriage::new(http),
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
    /// Spread requests over `sessions`, each opened once all before it are busy. More open while
    /// each open one carries as many requests as one connection takes, though a session takes any
    /// number of them, so no request waits for another session. The fixed evidence client supplies
    /// the credential-free outer HTTP configuration.
    pub fn new(
        evidence: Arc<EvidenceClient>,
        endpoint: Url,
        environment: Environment,
        exchange: KeyExchange,
        sessions: NonZeroUsize,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                evidence,
                endpoint,
                environment,
                exchange,
                sessions,
                state: Mutex::new(State {
                    owners: Vec::new(),
                    opening: false,
                    spread_at: Instant::now(),
                    closed: false,
                }),
                changed: Arc::new(Notify::new()),
                closing: Notify::new(),
                shutdown: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// Open the first session ahead of the first request, which then waits for this one. If it
    /// fails, the request opens its own.
    pub fn open_first(&self) {
        if let Ok(Next::Open(opening)) = self.next() {
            tokio::spawn(opening.run(self.setup_deadline()));
        }
    }

    fn setup_deadline(&self) -> Instant {
        Instant::now() + self.inner.evidence.network().patient(SETUP_BUDGET)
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
            &lease.owner.http,
            self.inner.endpoint.clone(),
            &lease.owner.node_id,
            exchange,
            request,
            deadline,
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
        let setup_deadline = self.setup_deadline();
        timeout_at(deadline.min(setup_deadline), async {
            loop {
                let changed = self.inner.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                match self.next()? {
                    Next::Send(selected, opening) => {
                        if let Some(opening) = opening {
                            // Its failure fails no request, and one after a pause tries again.
                            tokio::spawn(opening.run(setup_deadline));
                        }
                        return self.prepare(*selected, deadline.min(setup_deadline)).await;
                    }
                    Next::Open(opening) => opening.run(deadline.min(setup_deadline)).await?,
                    Next::Wait => changed.await,
                }
            }
        })
        .await
        .map_err(|_| Error::Deadline)?
    }

    /// Check the session's gateway against current evidence before the request uses it.
    async fn prepare(
        &self,
        (lease, exchange): (Lease, ClientRequest),
        deadline: Instant,
    ) -> Result<(Lease, ClientRequest, Arc<RequestContext>), Error> {
        let context = lease
            .owner
            .channel
            .prepare(&self.inner.evidence, deadline)
            .await;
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
        if self.inner.state.lock().map_err(|_| Error::State)?.closed {
            return Err(Error::Closed);
        }
        Ok((lease, exchange, context))
    }

    fn next(&self) -> Result<Next, Error> {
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
        let sessions = self.inner.sessions.get();
        let now = Instant::now();
        let (selected, grow) = loop {
            // A retired session only finishes its responses, so it never holds back a new one. Nor
            // does one whose gateway stopped answering, until it answers again.
            let mut open = Vec::with_capacity(state.owners.len());
            for owner in &state.owners {
                let session = owner.state.lock().map_err(|_| Error::State)?;
                if !session.retired && !owner.http.is_silent() {
                    open.push((owner, session.active));
                }
            }
            // The requests share the first sessions, the least busy first. The others take what
            // those cannot, the oldest first, so that they go idle and end once the load falls.
            // While all are full, the least busy one takes more, over another connection.
            let (shared, others) = open.split_at(open.len().min(sessions));
            let free = |(_, active): &&(&Arc<Owner>, usize)| *active < CONNECTION_REQUESTS;
            let selected = (shared.iter().filter(free))
                .min_by_key(|(_, active)| *active)
                .or_else(|| others.iter().find(free))
                .or_else(|| open.iter().min_by_key(|(_, active)| *active));
            let Some(&(owner, active)) = selected else {
                break (None, true);
            };
            let mut session = owner.state.lock().map_err(|_| Error::State)?;
            match session.core.request() {
                Ok(request) => {
                    session.active += 1;
                    let previous = std::mem::replace(&mut session.dispatched, SystemTime::now());
                    let lease = Lease {
                        owner: Arc::clone(owner),
                        previous,
                    };
                    let spread =
                        active >= CONNECTION_REQUESTS || (active > 0 && open.len() < sessions);
                    break (
                        Some(Box::new((lease, request))),
                        spread && now >= state.spread_at,
                    );
                }
                Err(channel::Error::Limit | channel::Error::Closed) => {
                    session.retired = true;
                    session.core.close();
                }
                Err(error) => return Err(error.into()),
            }
        };
        let grow = grow && !state.opening;
        if grow {
            state.opening = true;
            state.spread_at = now + PAUSE;
        }
        drop(state);
        let opening = grow.then(|| Opening {
            inner: Arc::clone(&self.inner),
        });
        Ok(match (selected, opening) {
            (Some(selected), opening) => Next::Send(selected, opening),
            (None, Some(opening)) => Next::Open(opening),
            (None, None) => Next::Wait,
        })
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
                        &owner.http,
                        self.inner.endpoint.clone(),
                        &owner.node_id,
                        exchange,
                        request,
                        deadline,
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
