//! Demand-driven evidence acquisition. Network I/O and CPU verification have separate owners.

use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    https::{self, HttpsClient},
    network::Network,
};
use http::{
    HeaderMap, StatusCode,
    header::{ETAG, HeaderValue, IF_NONE_MATCH},
};
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::{Environment, RootKey},
    evidence::{self, Requirements, Snapshot, VerifiedSession},
};
use tokio::{
    sync::{Mutex as AsyncMutex, Semaphore},
    time::{Instant, timeout_at},
};
use url::Url;

const ORIGIN_BUDGET: Duration = Duration::from_secs(5);
// The primary answers within a second about 98% of the time. When it has not, the replica starts
// too and the first verified answer wins, so a slow origin costs about a second, not five.
const HEDGE_DELAY: Duration = Duration::from_secs(1);
const RECOVERY_BUDGET: Duration = Duration::from_secs(15);
// A request asks for newer evidence once the last download ended this long ago, and waits for it
// once that is the limit. In steady use the answer is there before any request has to wait.
const CHECK_AHEAD: Duration = Duration::from_mins(4);
const CHECK_LIMIT: Duration = Duration::from_mins(5);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("evidence acquisition deadline expired")]
    Deadline,
    #[error("evidence acquisition is cooling down after a failed attempt")]
    Cooldown,
    #[error("evidence delivery failed: {0}")]
    Delivery(#[from] https::Error),
    #[error("could not configure evidence HTTPS: {0}")]
    Configuration(#[from] rustls::Error),
    #[error("evidence origin returned HTTP {0}")]
    Http(StatusCode),
    #[error("evidence exceeds the decoded input limit")]
    TooLarge,
    #[error("evidence origin returned 304 without its own cached representation")]
    MissingRepresentation,
    #[error("evidence verification failed: {0}")]
    Verification(#[from] evidence::Error),
    #[error("evidence verification task failed")]
    Worker,
    #[error("evidence state is unavailable")]
    State,
}

impl Error {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Verification(error) => error.code(),
            Self::TooLarge => "evidence_too_large",
            Self::Worker | Self::State | Self::Configuration(_) => "verification_unavailable",
            _ => "evidence_unavailable",
        }
    }

    /// Which of two origins' failures to report: the later one, unless only the earlier says why
    /// evidence that arrived was refused. That matters more than an origin without an answer.
    fn or_later(self, later: Self) -> Self {
        match (self, later) {
            (refused @ Self::Verification(_), later) if !matches!(later, Self::Verification(_)) => {
                refused
            }
            (_, later) => later,
        }
    }
}

#[derive(Clone)]
struct Representation {
    bytes: Arc<[u8]>,
    etag: Option<HeaderValue>,
}

#[derive(Default)]
struct Acquisition {
    representations: [Option<Representation>; 2],
    retry_after: Option<Instant>,
}

type Check = Arc<dyn Fn(&Snapshot) -> Result<(), evidence::Error> + Send + Sync>;

/// One current snapshot, one acquisition and one bounded representation per configured origin.
/// There are no timer tasks, third-party fetches or per-missing-identifier lookup tables.
pub struct EvidenceClient {
    client: HttpsClient,
    origins: [Url; 2],
    verifier: Arc<Mutex<evidence::Verifier>>,
    current: Arc<RwLock<Option<Arc<Snapshot>>>>,
    /// When a download last ended, whatever came of it.
    checked: Mutex<Option<SystemTime>>,
    acquisition: AsyncMutex<Acquisition>,
    cpu: Arc<Semaphore>,
}

impl EvidenceClient {
    /// The root is a locally pinned trust seed. Evidence cannot replace it.
    ///
    /// # Errors
    /// Rejects a malformed root, invalid requirements or unavailable maintained HTTPS
    /// configuration.
    pub fn new(
        environment: Environment,
        root: RootKey,
        network: Network,
        requirements: Option<Requirements>,
    ) -> Result<Self, Error> {
        let origins = environment.evidence_origins();
        let client = HttpsClient::public(network)?;
        let origins = [
            Url::parse(origins[0]).map_err(|_| Error::State)?,
            Url::parse(origins[1]).map_err(|_| Error::State)?,
        ];
        let client = Self::from_parts(client, origins, environment, root)?;
        if let Some(requirements) = requirements {
            client
                .verifier
                .lock()
                .map_err(|_| Error::State)?
                .require(requirements)?;
        }
        Ok(client)
    }

    pub(crate) fn from_parts(
        client: HttpsClient,
        origins: [Url; 2],
        environment: Environment,
        root: RootKey,
    ) -> Result<Self, Error> {
        Ok(Self {
            client,
            origins,
            verifier: Arc::new(Mutex::new(evidence::Verifier::new(environment, root)?)),
            current: Arc::default(),
            checked: Mutex::default(),
            acquisition: AsyncMutex::default(),
            cpu: Arc::new(Semaphore::new(1)),
        })
    }

    /// Clone the current evidence without waiting for network or cryptographic work.
    ///
    /// # Errors
    /// Fails closed if an earlier panic poisoned snapshot ownership.
    pub fn current(&self) -> Result<Option<Arc<Snapshot>>, Error> {
        Ok(self.current.read().map_err(|_| Error::State)?.clone())
    }

    /// A client that shares no connection with another one, for one E2EE session. It carries no
    /// application headers, cookies or redirect behavior.
    pub(crate) fn carriage(&self) -> HttpsClient {
        self.client.separate()
    }

    /// The route that evidence, sessions and attested TLS take.
    pub(crate) const fn network(&self) -> &Network {
        self.client.network()
    }

    pub(crate) async fn compute<T: Send + 'static>(
        &self,
        deadline: Instant,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        timeout_at(deadline, run_cpu(Arc::clone(&self.cpu), move || Ok(work())))
            .await
            .map_err(|_| Error::Deadline)?
    }

    pub(crate) async fn reappraise_session(
        &self,
        snapshot: Arc<Snapshot>,
        session: Arc<VerifiedSession>,
        deadline: Instant,
        now_unix_ms: i64,
    ) -> Result<Arc<VerifiedSession>, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        timeout_at(
            deadline,
            run_cpu(Arc::clone(&self.cpu), move || {
                Ok(Arc::new(
                    snapshot.reappraise_session(&session, now_unix_ms)?,
                ))
            }),
        )
        .await
        .map_err(|_| Error::Deadline)?
    }

    /// Initialize or explicitly refresh, also right after an attempt that failed. Every operation
    /// shares the caller's remaining deadline.
    ///
    /// # Errors
    /// Tries the configured replica on delivery or verification failure; preserves accepted state.
    pub async fn refresh(&self, deadline: Instant) -> Result<Arc<Snapshot>, Error> {
        self.acquire(deadline, None).await
    }

    /// Keep the evidence of a request or a new session at most five minutes old, so that a client
    /// in use stops trusting a withdrawn release within minutes and not when its copy expires.
    /// After four minutes the check runs in the background. After five, as at the first request
    /// after a pause, the caller waits for it, up to a second. A check that fails or takes longer
    /// leaves the copy in use until it expires.
    pub(crate) async fn keep_recent(self: &Arc<Self>, deadline: Instant) {
        // Without an age nothing was ever loaded, and the caller does that itself.
        let Some(age) = self.age().filter(|age| *age >= CHECK_AHEAD) else {
            return;
        };
        let client = Arc::clone(self);
        let check = tokio::spawn(async move {
            // The first one here downloads for all that wait behind it.
            let mut acquisition = client.acquisition.lock().await;
            if client.age().is_some_and(|age| age >= CHECK_AHEAD) {
                let deadline = Instant::now() + client.network().patient(RECOVERY_BUDGET);
                let _ = client.load(&mut acquisition, None, deadline).await;
            }
        });
        if age >= CHECK_LIMIT {
            let wait = Instant::now() + self.network().patient(HEDGE_DELAY);
            let _ = timeout_at(deadline.min(wait), check).await;
        }
    }

    /// How long ago a download last ended. Wall time also counts while this device sleeps, and a
    /// clock that moved back cannot show that the copy is recent.
    fn age(&self) -> Option<Duration> {
        let checked = *self.checked.lock().unwrap_or_else(PoisonError::into_inner);
        checked.map(|checked| checked.elapsed().unwrap_or(Duration::MAX))
    }

    /// Resolve a failed verification once. A successful HTTP response is insufficient unless
    /// the supplied offline check succeeds; otherwise the second origin is tried before redial.
    ///
    /// # Errors
    /// Fails after the two bounded attempts or during the shared failed-recovery cooldown.
    pub async fn recover<F>(&self, deadline: Instant, check: F) -> Result<Arc<Snapshot>, Error>
    where
        F: Fn(&Snapshot) -> Result<(), evidence::Error> + Send + Sync + 'static,
    {
        self.acquire(deadline, Some(Arc::new(check))).await
    }

    async fn acquire(
        &self,
        deadline: Instant,
        check: Option<Check>,
    ) -> Result<Arc<Snapshot>, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        let deadline = deadline.min(Instant::now() + self.network().patient(RECOVERY_BUDGET));
        timeout_at(deadline, self.acquire_inner(deadline, check))
            .await
            .map_err(|_| Error::Deadline)?
    }

    async fn acquire_inner(
        &self,
        deadline: Instant,
        check: Option<Check>,
    ) -> Result<Arc<Snapshot>, Error> {
        let mut acquisition = self.acquisition.lock().await;
        if let Some(check) = &check
            && let Some(current) = self.current()?
        {
            let check = Arc::clone(check);
            let checked = run_cpu(Arc::clone(&self.cpu), move || {
                satisfies(&current, &check)?;
                Ok(current)
            })
            .await;
            if let Ok(current) = checked {
                return Ok(current);
            }
        }
        // The pause keeps every request that lacks evidence from asking again. Whoever refreshes
        // explicitly wants an answer about the evidence now.
        if check.is_some()
            && acquisition
                .retry_after
                .is_some_and(|until| Instant::now() < until)
        {
            return Err(Error::Cooldown);
        }
        let loaded = self.load(&mut acquisition, check, deadline).await;
        drop(acquisition);
        loaded
    }

    /// Ask both origins as needed and record when that ended.
    async fn load(
        &self,
        acquisition: &mut Acquisition,
        check: Option<Check>,
        deadline: Instant,
    ) -> Result<Arc<Snapshot>, Error> {
        let loaded = self.ask_origins(acquisition, check, deadline).await;
        *self.checked.lock().unwrap_or_else(PoisonError::into_inner) = Some(SystemTime::now());
        loaded
    }

    async fn ask_origins(
        &self,
        acquisition: &mut Acquisition,
        check: Option<Check>,
        deadline: Instant,
    ) -> Result<Arc<Snapshot>, Error> {
        let cached = acquisition.representations.clone();
        let started = Instant::now();
        let primary = self.attempt(0, cached[0].clone(), check.clone(), deadline);
        tokio::pin!(primary);
        // The replica starts once the primary fails or has not answered by the hedge delay.
        let early = tokio::select! {
            result = &mut primary => Some(result),
            () = tokio::time::sleep_until(
                deadline.min(started + self.network().patient(HEDGE_DELAY)),
            ) => None,
        };
        let replica = self.attempt(1, cached[1].clone(), check, deadline);
        tokio::pin!(replica);
        let (mut primary_failed, mut replica_failed) = (false, false);
        let mut failure = Error::Deadline;
        match early {
            Some(Ok(accepted)) => return Ok(Self::accept(acquisition, 0, accepted)),
            Some(Err(failed)) => {
                (primary_failed, failure) = (true, Self::keep(acquisition, 0, failed));
            }
            None => {}
        }
        while !(primary_failed && replica_failed) {
            tokio::select! {
                result = &mut primary, if !primary_failed => match result {
                    Ok(accepted) => return Ok(Self::accept(acquisition, 0, accepted)),
                    Err(failed) => {
                        primary_failed = true;
                        failure = failure.or_later(Self::keep(acquisition, 0, failed));
                    }
                },
                result = &mut replica, if !replica_failed => match result {
                    Ok(accepted) => return Ok(Self::accept(acquisition, 1, accepted)),
                    Err(failed) => {
                        replica_failed = true;
                        failure = failure.or_later(Self::keep(acquisition, 1, failed));
                    }
                },
            }
        }
        // Between 4.5 and 5.5 seconds, so clients that failed together do not retry together.
        let jitter = getrandom::u32().map_or(500, |value| value % 1001);
        acquisition.retry_after =
            Some(Instant::now() + Duration::from_millis(4500 + u64::from(jitter)));
        Err(failure)
    }

    fn accept(
        acquisition: &mut Acquisition,
        index: usize,
        (snapshot, candidate): (Arc<Snapshot>, Representation),
    ) -> Arc<Snapshot> {
        acquisition.representations[index] = Some(candidate);
        acquisition.retry_after = None;
        snapshot
    }

    /// A copy that verified but did not satisfy the caller is current evidence too, so it makes
    /// its origin's next request conditional.
    fn keep(
        acquisition: &mut Acquisition,
        index: usize,
        (error, verified): (Error, Option<Representation>),
    ) -> Error {
        if verified.is_some() {
            acquisition.representations[index] = verified;
        }
        error
    }

    /// One origin's download and verification within its own budget and the caller's deadline.
    async fn attempt(
        &self,
        index: usize,
        cached: Option<Representation>,
        check: Option<Check>,
        deadline: Instant,
    ) -> Result<(Arc<Snapshot>, Representation), (Error, Option<Representation>)> {
        let attempt_deadline = deadline.min(Instant::now() + self.network().patient(ORIGIN_BUDGET));
        timeout_at(attempt_deadline, async {
            let candidate = self
                .download(&self.origins[index], cached.as_ref())
                .await
                .map_err(|error| (error, None))?;
            let verifier = Arc::clone(&self.verifier);
            let current = Arc::clone(&self.current);
            let network = self.network().clone();
            let bytes = Arc::clone(&candidate.bytes);
            let checked = run_cpu(Arc::clone(&self.cpu), move || {
                let now = wall_clock_ms()?;
                let snapshot = verifier
                    .lock()
                    .map_err(|_| Error::State)?
                    .refresh(&bytes, now)?;
                // Before the snapshot is current, so no connection that it allows misses the address.
                network.learn(snapshot.evidence().document().onion_services.as_ref());
                *current.write().map_err(|_| Error::State)? = Some(Arc::clone(&snapshot));
                // Verified evidence stays current even when it does not satisfy this check. The
                // check holds the same permit, so the other origin's copy cannot replace it first.
                Ok(check
                    .map_or(Ok(()), |check| satisfies(&snapshot, &check))
                    .map(|()| snapshot))
            })
            .await
            .map_err(|error| (error, None))?;
            match checked {
                Ok(snapshot) => Ok((snapshot, candidate)),
                Err(error) => Err((error, Some(candidate))),
            }
        })
        .await
        .unwrap_or(Err((Error::Deadline, None)))
    }

    async fn download(
        &self,
        origin: &Url,
        cached: Option<&Representation>,
    ) -> Result<Representation, Error> {
        let mut headers = HeaderMap::new();
        if let Some(etag) = cached.and_then(|value| value.etag.as_ref()) {
            headers.insert(IF_NONE_MATCH, etag.clone());
        }
        let response = self.client.get(origin, headers).await?;
        if response.status() == StatusCode::NOT_MODIFIED {
            let cached = cached.ok_or(Error::MissingRepresentation)?;
            return Ok(Representation {
                bytes: Arc::clone(&cached.bytes),
                etag: cached.etag.clone(),
            });
        }
        if response.status() != StatusCode::OK {
            return Err(Error::Http(response.status()));
        }
        if response
            .content_length()
            .is_some_and(|bytes| bytes > MAX_INPUT_BYTES as u64)
        {
            return Err(Error::TooLarge);
        }
        let etag = response.headers().get(ETAG).cloned();
        let bytes = response
            .decoded(MAX_INPUT_BYTES)
            .await
            .map_err(|error| match error {
                https::Error::TooLarge(_) => Error::TooLarge,
                error => Error::Delivery(error),
            })?;
        Ok(Representation {
            bytes: bytes.into(),
            etag,
        })
    }
}

/// Whether a snapshot's keys and validity are current and it passes the caller's check.
fn satisfies(snapshot: &Snapshot, check: &Check) -> Result<(), Error> {
    snapshot.require_current_keys()?;
    snapshot
        .evidence()
        .valid_until(wall_clock_ms()?)
        .map_err(evidence::Error::from)?;
    check(snapshot)?;
    Ok(())
}

async fn run_cpu<T: Send + 'static>(
    cpu: Arc<Semaphore>,
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let permit = cpu.acquire_owned().await.map_err(|_| Error::State)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| Error::Worker)?
}

pub fn wall_clock_ms() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .ok_or(Error::State)
}

#[cfg(all(test, feature = "staging"))]
pub mod tests;
