//! HTTP/2 connections, as many as the requests need under the peer's stream limit. The connector
//! authenticates each before it takes a request. Submitted requests are never replayed.
use crate::network::{self, CONNECTION_WINDOW, PING_AFTER, Pulse, REPLY_WINDOW, UnderWay};
use axum::http::{Request, Response};
use futures_util::{future::BoxFuture, task::AtomicWaker};
use http_body_util::Full;
use hyper::{
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    client::conn::http2,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    ops::Deref,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{Instant, timeout_at},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the transport is closed")]
    Closed,
    #[error("timed out connecting to the gateway. The request was not sent")]
    Deadline,
    #[error("timed out waiting for the response. The request may have run")]
    ResponseDeadline,
    #[error("the connection state is unavailable")]
    State,
    #[error("could not connect to the gateway: {0}")]
    Connect(Box<dyn std::error::Error + Send + Sync>),
    #[error("the HTTP/2 request failed: {source}")]
    Request {
        #[source]
        source: hyper::Error,
        /// True when Hyper returns the unsubmitted request or the peer refused the stream
        /// before processing it. Otherwise the request may have run.
        not_sent: bool,
    },
    #[error("timed out closing the connections")]
    CloseDeadline,
}
/// How long after a connection failed to open beside busy ones the next one tries.
const PAUSE: Duration = Duration::from_secs(5);

type Upload = OwnedBody<Full<Bytes>>;
type Connect<M> =
    dyn Fn(Instant, Opener) -> BoxFuture<'static, Result<(Connection, M), Error>> + Send + Sync;
struct State<M> {
    /// In the order in which they opened.
    channels: Vec<Arc<Channel<M>>>,
    connecting: bool,
    /// The earliest time to open another connection beside busy ones.
    spread_at: Instant,
    closed: bool,
}
struct Inner<M> {
    state: Mutex<State<M>>,
    changed: Arc<Notify>,
    closing: Notify,
    connections: NonZeroUsize,
    setup: Duration,
    connect: Box<Connect<M>>,
}
/// Clones share the connections. Dropping the last owner never blocks on network I/O.
pub struct Pool<M> {
    inner: Arc<Inner<M>>,
}
impl<M> Clone for Pool<M> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}
struct Activity {
    active: AtomicUsize,
    /// When its last stream ended, or when it opened.
    used: Mutex<SystemTime>,
    /// Whether the peer has sent something, which begins with its SETTINGS.
    answered: AtomicBool,
    /// How many streams the peer takes at once, or none before it has said so.
    maximum: AtomicUsize,
    pulse: Arc<Pulse>,
    retired: AtomicBool,
    finished: AtomicBool,
    force_close: AtomicBool,
    read: AtomicWaker,
    write: AtomicWaker,
    observer: AtomicWaker,
    changed: Arc<Notify>,
}
type Sender = Arc<Mutex<Option<http2::SendRequest<Upload>>>>;
/// A connection whose other end is authenticated.
struct Channel<M> {
    sender: Sender,
    metadata: Arc<M>,
    activity: Owned,
}
/// A new connection, over which only the pool can send.
pub struct Connection {
    sender: Sender,
    activity: Owned,
}
/// An open connection, which closes once nobody owns it.
struct Owned(Arc<Activity>);
impl Deref for Owned {
    type Target = Arc<Activity>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        self.0.force_close();
    }
}
/// The request that authenticates a new connection, before any of the pool's goes out on it.
pub struct FirstRequest(http2::SendRequest<Upload>);
impl FirstRequest {
    /// # Errors
    /// The connection ended, or its other end speaks no HTTP/2.
    pub async fn send(
        mut self,
        request: Request<Bytes>,
    ) -> Result<Response<Incoming>, hyper::Error> {
        let request = request.map(|body| OwnedBody {
            body: Full::new(body),
            lease: None,
        });
        self.0.send_request(request).await
    }
}
/// What a request does next.
enum Next<M> {
    /// Send, while another connection opens for later requests if one should.
    Send(Permit<M>, Option<Opening<M>>),
    Open(Opening<M>),
    Wait,
}
impl<M: Send + Sync + 'static> Pool<M> {
    /// Spread requests over `connections`, each opened once all before it are busy. More open only
    /// while each open one carries as many requests as its peer allows.
    ///
    /// The connector speaks HTTP/2 over a new stream with the [`Opener`], authenticates the other
    /// end with the [`FirstRequest`], and returns the connection with its context. No other request
    /// goes out on it before that. Opening one connection takes at most `setup`, however long a
    /// request may wait for it.
    pub fn new<F, Fut>(connections: NonZeroUsize, setup: Duration, connect: F) -> Self
    where
        F: Fn(Instant, Opener) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(Connection, M), Error>> + Send + 'static,
    {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    channels: Vec::new(),
                    connecting: false,
                    spread_at: Instant::now(),
                    closed: false,
                }),
                changed: Arc::new(Notify::new()),
                closing: Notify::new(),
                connections,
                setup,
                connect: Box::new(move |deadline, opener| Box::pin(connect(deadline, opener))),
            }),
        }
    }
    /// Reserve a stream before handing credentials or input to HTTP. Cancellation releases the
    /// wait and its establishment ownership.
    ///
    /// # Errors
    /// Returns setup, closure or deadline errors before submission.
    pub async fn acquire(&self, deadline: Instant) -> Result<Permit<M>, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        timeout_at(deadline, async {
            loop {
                let changed = self.inner.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                match self.next()? {
                    Next::Send(permit, opening) => {
                        if let Some(opening) = opening {
                            // Its failure fails no request, and one after a pause tries again.
                            tokio::spawn(opening.run(Instant::now() + self.inner.setup));
                        }
                        return Ok(permit);
                    }
                    Next::Open(opening) => opening.run(deadline).await?,
                    Next::Wait => changed.await,
                }
            }
        })
        .await
        .map_err(|_| Error::Deadline)?
    }
    /// Open the first connection ahead of the first request, which then waits for this one. If it
    /// fails, the request opens its own.
    pub fn open_first(&self) {
        if let Ok(Next::Open(opening)) = self.next() {
            tokio::spawn(opening.run(Instant::now() + self.inner.setup));
        }
    }
    fn next(&self) -> Result<Next<M>, Error> {
        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
        if state.closed {
            return Err(Error::Closed);
        }
        state.channels.retain(|channel| {
            !channel.activity.finished.load(Ordering::Acquire) && channel.activity.may_live()
        });
        // A connection that stopped answering takes no new request until it answers again.
        let mut open = Vec::with_capacity(state.channels.len());
        for channel in &state.channels {
            if let Some(sender) = channel.sender()?
                && !channel.activity.pulse.is_silent(self.inner.setup)
            {
                open.push((channel, sender));
            }
        }
        // The requests share the first connections, the least busy first. The others take what
        // those cannot, the oldest first, so that they go idle and close once the load falls.
        let connections = self.inner.connections.get();
        let (shared, others) = open.split_at(open.len().min(connections));
        let free = |(channel, _): &&(&Arc<Channel<M>>, _)| channel.activity.has_room();
        let active = |activity: &Activity| activity.active.load(Ordering::Acquire);
        let selected = (shared.iter().filter(free))
            .min_by_key(|(channel, _)| active(&channel.activity))
            .or_else(|| others.iter().find(free));
        let now = Instant::now();
        let grow = !state.connecting
            && selected.is_none_or(|(channel, _)| {
                open.len() < connections && active(&channel.activity) > 0 && now >= state.spread_at
            });
        let permit = selected.map(|(channel, sender)| channel.permit(sender.clone()));
        if grow {
            state.connecting = true;
            state.spread_at = now + PAUSE;
        }
        drop(state);
        let opening = grow.then(|| Opening {
            inner: Arc::clone(&self.inner),
        });
        Ok(match (permit, opening) {
            (Some(permit), opening) => Next::Send(permit, opening),
            (None, Some(opening)) => Next::Open(opening),
            (None, None) => Next::Wait,
        })
    }
    /// Stop assignments, let owned streams finish, then close TLS normally. The deadline aborts
    /// remaining connections; no background task or finalizer blocks the caller indefinitely.
    ///
    /// # Errors
    /// Returns a state error or a close deadline after forcing remaining sockets closed.
    pub async fn close(&self, deadline: Instant) -> Result<(), Error> {
        {
            let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
            state.closed = true;
            for channel in &state.channels {
                channel.activity.retired.store(true, Ordering::Release);
                channel.sender.lock().map_err(|_| Error::State)?.take();
            }
        }
        self.inner.changed.notify_waiters();
        self.inner.closing.notify_waiters();
        let result = timeout_at(deadline, async {
            loop {
                let notified = self.inner.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let state = self.inner.state.lock().map_err(|_| Error::State)?;
                    if !state.connecting
                        && state
                            .channels
                            .iter()
                            .all(|channel| channel.activity.finished.load(Ordering::Acquire))
                    {
                        return Ok(());
                    }
                }
                notified.await;
            }
        })
        .await;
        if let Ok(result) = result {
            result
        } else {
            let state = self.inner.state.lock().map_err(|_| Error::State)?;
            for channel in &state.channels {
                channel.activity.force_close();
            }
            drop(state);
            Err(Error::CloseDeadline)
        }
    }
}
impl<M: Send + Sync + 'static> Channel<M> {
    /// Its sender while it takes new streams.
    fn sender(&self) -> Result<Option<http2::SendRequest<Upload>>, Error> {
        if self.activity.retired.load(Ordering::Acquire) {
            return Ok(None);
        }
        let sender = self.sender.lock().map_err(|_| Error::State)?.clone();
        let sender = sender.filter(|sender| !sender.is_closed());
        if sender.is_none() {
            self.activity.retired.store(true, Ordering::Release);
        }
        Ok(sender)
    }
    fn permit(&self, sender: http2::SendRequest<Upload>) -> Permit<M> {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        Permit {
            sender,
            metadata: Arc::clone(&self.metadata),
            lease: Lease {
                activity: Arc::clone(&self.activity),
                context: self.metadata.clone(),
                under_way: None,
            },
        }
    }
}
/// What a connector opens a connection of the pool with.
pub struct Opener {
    changed: Arc<Notify>,
    setup: Duration,
}
impl Opener {
    /// Speak HTTP/2 over a new stream.
    ///
    /// # Errors
    /// The stream ended.
    pub async fn open<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self,
        io: T,
    ) -> Result<(Connection, FirstRequest), hyper::Error> {
        let activity = Arc::new(Activity {
            active: AtomicUsize::new(0),
            used: Mutex::new(SystemTime::now()),
            answered: AtomicBool::new(false),
            maximum: AtomicUsize::new(0),
            pulse: Pulse::new(),
            retired: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            force_close: AtomicBool::new(false),
            read: AtomicWaker::new(),
            write: AtomicWaker::new(),
            observer: AtomicWaker::new(),
            changed: self.changed,
        });
        let io = OwnedIo {
            io,
            activity: Arc::clone(&activity),
        };
        let (sender, mut connection) = http2::Builder::new(TokioExecutor::new())
            // The first request does not wait a round trip for the peer's SETTINGS.
            .initial_max_send_streams(1)
            .initial_stream_window_size(REPLY_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .timer(TokioTimer::new())
            .keep_alive_interval(PING_AFTER)
            .keep_alive_timeout(network::ping_limit(self.setup))
            .handshake(TokioIo::new(io))
            .await?;
        let first = FirstRequest(sender.clone());
        let sender = Arc::new(Mutex::new(Some(sender)));
        let weak = Arc::downgrade(&sender);
        let opened = Connection {
            sender,
            activity: Owned(Arc::clone(&activity)),
        };
        tokio::spawn(async move {
            let _ = poll_fn(|cx| {
                activity.observer.register(cx.waker());
                let result = Pin::new(&mut connection).poll(cx);
                let maximum = if activity.answered.load(Ordering::Acquire) {
                    connection.current_max_send_streams()
                } else {
                    0
                };
                if activity.maximum.swap(maximum, Ordering::AcqRel) != maximum {
                    activity.changed.notify_waiters();
                }
                if let Some(sender) = weak.upgrade()
                    && let Ok(sender) = sender.lock()
                    && sender.as_ref().is_some_and(http2::SendRequest::is_closed)
                    && !activity.retired.swap(true, Ordering::AcqRel)
                {
                    activity.changed.notify_waiters();
                }
                result
            })
            .await;
            activity.retired.store(true, Ordering::Release);
            activity.changed.notify_waiters();
        });
        Ok((opened, first))
    }
}
// Hyper's dispatcher can finish on GOAWAY while its separate HTTP/2 I/O task still
// serves responses. Count actual I/O ownership, not the dispatch future's lifetime.
struct OwnedIo<T> {
    io: T,
    activity: Arc<Activity>,
}
impl Activity {
    /// Wait until the peer takes streams.
    async fn settled(&self) -> Result<(), Error> {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.finished.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            if self.maximum.load(Ordering::Acquire) > 0 {
                return Ok(());
            }
            notified.await;
        }
    }
    fn has_room(&self) -> bool {
        self.active.load(Ordering::Acquire) < self.maximum.load(Ordering::Acquire)
    }
    fn may_live(&self) -> bool {
        self.active.load(Ordering::Acquire) > 0
            || network::is_recent(*self.used.lock().unwrap_or_else(PoisonError::into_inner))
    }
    fn force_close(&self) {
        self.force_close.store(true, Ordering::Release);
        self.read.wake();
        self.write.wake();
    }
    fn poll_io(&self, cx: &Context<'_>, waker: &AtomicWaker) -> std::io::Result<()> {
        waker.register(cx.waker());
        if self.force_close.load(Ordering::Acquire) {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the transport is closed",
            ))
        } else {
            Ok(())
        }
    }
}
impl<T> Drop for OwnedIo<T> {
    fn drop(&mut self) {
        self.activity.finished.store(true, Ordering::Release);
        self.activity.changed.notify_waiters();
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for OwnedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.activity.poll_io(cx, &self.activity.read)?;
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buffer);
        // The separate Hyper I/O task processes SETTINGS/GOAWAY. Wake the pool's
        // dispatcher observer after input so idle pools see the changed state too.
        if matches!(result, Poll::Ready(_)) && buffer.filled().len() != before {
            self.activity.answered.store(true, Ordering::Release);
            self.activity.pulse.heard();
            self.activity.observer.wake();
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for OwnedIo<T> {
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.activity.poll_io(cx, &self.activity.write)?;
        Pin::new(&mut self.io).poll_write_vectored(cx, buffers)
    }
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.activity.poll_io(cx, &self.activity.write)?;
        Pin::new(&mut self.io).poll_write(cx, buffer)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.activity.poll_io(cx, &self.activity.write)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.activity.poll_io(cx, &self.activity.write)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The right to open the pool's next connection. One opens at a time.
struct Opening<M> {
    inner: Arc<Inner<M>>,
}
impl<M: Send + Sync + 'static> Opening<M> {
    async fn run(self, deadline: Instant) -> Result<(), Error> {
        let closing = self.inner.closing.notified();
        tokio::pin!(closing);
        closing.as_mut().enable();
        if self.inner.state.lock().map_err(|_| Error::State)?.closed {
            return Err(Error::Closed);
        }
        let channel = tokio::select! {
            biased;
            () = &mut closing => return Err(Error::Closed),
            result = self.inner.open(deadline) => result?,
        };
        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
        if state.closed {
            return Err(Error::Closed);
        }
        state.channels.push(Arc::new(channel));
        state.spread_at = Instant::now();
        drop(state);
        Ok(())
    }
}
impl<M: Send + Sync + 'static> Inner<M> {
    /// Open one connection, authenticate its other end and wait until that takes requests.
    async fn open(&self, deadline: Instant) -> Result<Channel<M>, Error> {
        let deadline = deadline.min(Instant::now() + self.setup);
        let opener = Opener {
            changed: Arc::clone(&self.changed),
            setup: self.setup,
        };
        timeout_at(deadline, async {
            let (connection, metadata) = (self.connect)(deadline, opener).await?;
            let Connection { sender, activity } = connection;
            activity.settled().await?;
            Ok(Channel {
                sender,
                metadata: Arc::new(metadata),
                activity,
            })
        })
        .await
        .map_err(|_| Error::Deadline)?
    }
}
impl<M> Drop for Opening<M> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.connecting = false;
        }
        self.inner.changed.notify_waiters();
    }
}
struct Lease {
    activity: Arc<Activity>,
    context: Arc<dyn Send + Sync>,
    /// Once its request went out.
    under_way: Option<UnderWay>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        // First, so that nobody sees an idle connection with an older time.
        *(self.activity.used.lock()).unwrap_or_else(PoisonError::into_inner) = SystemTime::now();
        self.activity.active.fetch_sub(1, Ordering::AcqRel);
        self.activity.changed.notify_waiters();
    }
}
/// The selected stream and immutable authentication context. An unused permit sends nothing.
pub struct Permit<M> {
    sender: http2::SendRequest<Upload>,
    pub metadata: Arc<M>,
    lease: Lease,
}
impl<M: Send + Sync + 'static> Permit<M> {
    /// Retain the request's appraised context through upload and response consumption.
    pub fn retain_context<C: Send + Sync + 'static>(&mut self, context: Arc<C>) {
        self.lease.context = context;
    }

    /// Assign no new streams to this permit's connection. Its open streams finish.
    pub fn retire(&self) {
        self.lease.activity.retired.store(true, Ordering::Release);
        self.lease.activity.changed.notify_waiters();
    }

    /// Submit once. Disconnects, resets and GOAWAY races never cause automatic replay; the
    /// caller decides whether to resend a request the peer refused before processing it.
    /// The deadline covers response headers; the consumer owns the response body's deadline.
    /// Authentication context remains in the response extensions and body ownership.
    ///
    /// # Errors
    /// Returns an explicit unsubmitted error, or a transport/response timeout with unknown execution.
    pub async fn send(
        mut self,
        request: Request<Bytes>,
        deadline: Instant,
    ) -> Result<Response<OwnedBody<Incoming>>, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        if self.lease.activity.retired.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        self.lease.under_way = Some(self.lease.activity.pulse.request());
        let lease = Arc::new(self.lease);
        let request = request.map(|body| OwnedBody {
            body: Full::new(body),
            lease: Some(Arc::clone(&lease)),
        });
        let mut response = timeout_at(deadline, self.sender.try_send_request(request))
            .await
            .map_err(|_| Error::ResponseDeadline)?
            .map_err(|mut error| {
                let returned = error.take_message().is_some();
                let source = error.into_error();
                // RFC 9113 Section 8.7: the peer processed no part of a stream it reset with
                // REFUSED_STREAM, or of one above the last stream identifier in its GOAWAY. h2
                // reports a received GOAWAY only on such streams and on streams it never opened.
                let refusal = std::error::Error::source(&source)
                    .and_then(|cause| cause.downcast_ref::<h2::Error>())
                    .filter(|cause| cause.is_remote());
                let going_away = refusal.is_some_and(h2::Error::is_go_away);
                if going_away {
                    // The connection takes no new streams, so a resend must not select it
                    // before the dispatcher observes the GOAWAY.
                    lease.activity.retired.store(true, Ordering::Release);
                    lease.activity.changed.notify_waiters();
                }
                let not_sent = returned
                    || going_away
                    || refusal.and_then(h2::Error::reason) == Some(h2::Reason::REFUSED_STREAM);
                Error::Request { source, not_sent }
            })?;
        response.extensions_mut().insert(Arc::clone(&self.metadata));
        Ok(response.map(|body| OwnedBody {
            body,
            lease: Some(lease),
        }))
    }
}
/// Holds the slot until the real body ends or is dropped, including upload and response overlap.
pub struct OwnedBody<B> {
    body: B,
    lease: Option<Arc<Lease>>,
}
impl<B> OwnedBody<B> {
    /// Assign no new streams to this body's connection. Its open streams finish.
    pub fn retire(&self) {
        if let Some(lease) = &self.lease {
            lease.activity.retired.store(true, Ordering::Release);
            lease.activity.changed.notify_waiters();
        }
    }
}
impl<B: Body + Unpin> Body for OwnedBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(result, Poll::Ready(None | Some(Err(_)))) || self.body.is_end_stream() {
            self.lease.take();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
#[cfg(test)]
mod tests;
