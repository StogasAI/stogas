//! Demand-driven evidence acquisition. Network I/O and CPU verification have separate owners.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    https::{self, HttpsClient},
    network::Network,
};
use futures_util::future::select;
use http::{
    HeaderMap, StatusCode,
    header::{ETAG, HeaderValue, IF_NONE_MATCH},
};
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::{Environment, RootKey},
    evidence::{
        self, BootArchive, ChannelEvidence, MAX_ARCHIVE_BYTES, Requirements, Snapshot,
        VerifiedSession,
    },
};
use tokio::{
    sync::{Mutex as AsyncMutex, OnceCell, Semaphore},
    time::{Instant, timeout, timeout_at},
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
// Enough for the gateways that a busy client meets again. Each open session keeps its own file.
const KEPT_BOOTS: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("timed out downloading the evidence")]
    Deadline,
    #[error("the last evidence download failed. Try again in a few seconds")]
    Cooldown,
    #[error("could not download the evidence: {0}")]
    Delivery(#[from] https::Error),
    #[error("could not set up TLS for the evidence download: {0}")]
    Configuration(#[from] rustls::Error),
    #[error("could not download the evidence: {}", https::status(*.0))]
    Http(StatusCode),
    #[error("the evidence is too large")]
    TooLarge,
    #[error("the evidence server returned 304 Not Modified, but no evidence is cached")]
    MissingRepresentation,
    #[error("evidence verification failed: {0}")]
    Verification(#[from] evidence::Error),
    /// The current evidence refused a session, and no newer evidence accepts it either.
    #[error("{verification}. Newer evidence could not be downloaded: {acquisition}")]
    Recovery {
        verification: evidence::Error,
        acquisition: Box<Self>,
    },
    #[error("the evidence verification stopped unexpectedly")]
    Worker,
    #[error("the evidence state is unavailable")]
    State,
}

impl Error {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Verification(error)
            | Self::Recovery {
                verification: error,
                ..
            } => error.code(),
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
/// The digest of a boot document, and its file once the first who needs it has downloaded it.
type Boot = ([u8; 64], Arc<OnceCell<Arc<BootArchive>>>);

/// One current snapshot, one acquisition and one bounded representation per configured origin,
/// and the files of the gateways met last. There are no timer tasks or third-party fetches.
pub struct EvidenceClient {
    client: HttpsClient,
    environment: Environment,
    origins: [Url; 2],
    verifier: Arc<Mutex<evidence::Verifier>>,
    current: Arc<RwLock<Option<Arc<Snapshot>>>>,
    /// When a download last ended, whatever came of it.
    checked: Mutex<Option<SystemTime>>,
    acquisition: AsyncMutex<Acquisition>,
    boots: Mutex<VecDeque<Boot>>,
    /// Unix milliseconds. Tests of recorded evidence set the time of the recording.
    clock: fn() -> Result<i64, Error>,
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
            environment,
            origins,
            verifier: Arc::new(Mutex::new(evidence::Verifier::new(environment, root)?)),
            current: Arc::default(),
            checked: Mutex::default(),
            acquisition: AsyncMutex::default(),
            boots: Mutex::default(),
            clock: wall_clock_ms,
            cpu: Arc::new(Semaphore::new(1)),
        })
    }

    pub(crate) const fn environment(&self) -> Environment {
        self.environment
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

    /// Verify who is at the other end of a new channel, before anything of a request goes there.
    /// `ask` opens the channel and returns what the other end claims. Meanwhile the evidence loads:
    /// the first one, or the copy in use, which `keep_recent` renews. Where the evidence names the
    /// onion address to connect to, it loads first.
    ///
    /// # Errors
    /// When `ask` fails, or the evidence cannot be loaded or refuses the other end.
    pub(crate) async fn verify_channel<T, E: From<Error>>(
        self: &Arc<Self>,
        deadline: Instant,
        ask: impl Future<Output = Result<(T, Arc<ChannelEvidence>), E>>,
    ) -> Result<(T, Arc<Snapshot>, Arc<VerifiedSession>), E> {
        let evidence = async {
            if self.current()?.is_none() {
                self.recover(deadline, |_| Ok(())).await?;
            } else {
                self.keep_recent(deadline).await;
            }
            Ok::<_, E>(())
        };
        let answer = async {
            let (opened, channel) = ask.await?;
            let boot = timeout_at(deadline, self.boot(*channel.boot_sha512()))
                .await
                .map_err(|_| Error::Deadline)??;
            Ok::<_, E>((opened, channel, boot))
        };
        let (opened, channel, boot) = if self.network().awaits_onion_address() {
            evidence.await?;
            answer.await?
        } else {
            // Evidence comes first, so that nobody is asked in the pause after a failed download.
            tokio::try_join!(evidence, answer)?.1
        };
        let (snapshot, session) = self
            .appraise(deadline, move |snapshot, now| {
                snapshot.verify_session(&channel, &boot, now)
            })
            .await?;
        Ok((opened, snapshot, session))
    }

    /// Verify a session against the current evidence. When that refuses it, newer evidence may
    /// accept it, so that is downloaded once.
    ///
    /// # Errors
    /// Rejects what both refuse, and an expired deadline.
    pub(crate) async fn appraise(
        &self,
        deadline: Instant,
        verify: impl Fn(&Snapshot, i64) -> Result<VerifiedSession, evidence::Error>
        + Send
        + Sync
        + 'static,
    ) -> Result<(Arc<Snapshot>, Arc<VerifiedSession>), Error> {
        let clock = self.clock;
        let verify = Arc::new(move |snapshot: &Snapshot| {
            let now =
                clock().map_err(|_| evidence::Error::Invalid("local clock unavailable".into()))?;
            let session = verify(snapshot, now)?;
            snapshot.check_session(&session, now)?;
            Ok::<_, evidence::Error>(Arc::new(session))
        });
        let verified = async |snapshot: Arc<Snapshot>| {
            let verify = Arc::clone(&verify);
            self.compute(deadline, move || {
                let session = verify(&snapshot)?;
                Ok((snapshot, session))
            })
            .await?
        };
        let current = self.current()?.ok_or(Error::State)?;
        match verified(current).await {
            Err(Error::Verification(verification)) => {
                let check = Arc::clone(&verify);
                let newer = self
                    .recover(deadline, move |snapshot| check(snapshot).map(drop))
                    .await
                    .map_err(|acquisition| Error::Recovery {
                        verification,
                        acquisition: Box::new(acquisition),
                    })?;
                verified(newer).await
            }
            result => result,
        }
    }

    /// Whether the last appraisal of a session stands: no newer evidence came and nothing expired.
    pub(crate) fn stands(
        &self,
        snapshot: &Arc<Snapshot>,
        session: &VerifiedSession,
    ) -> Result<bool, Error> {
        let current = self.current()?.ok_or(Error::State)?;
        let now = (self.clock)()?;
        Ok(Arc::ptr_eq(&current, snapshot) && current.check_session(session, now).is_ok())
    }

    /// The public file of a gateway's boot, which never changes. It is named by the digest of what
    /// the gateway claims to be, so a host can withhold it and not replace it.
    async fn boot(&self, boot_sha512: [u8; 64]) -> Result<Arc<BootArchive>, Error> {
        let file = {
            let mut boots = self.boots.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((_, file)) = boots.iter().find(|(name, _)| *name == boot_sha512) {
                Arc::clone(file)
            } else {
                if boots.len() == KEPT_BOOTS {
                    boots.pop_front();
                }
                let file = Arc::default();
                boots.push_back((boot_sha512, Arc::clone(&file)));
                file
            }
        };
        let [primary, replica] = &self.origins;
        file.get_or_try_init(|| {
            hedged(
                self.boot_file(primary, boot_sha512),
                self.boot_file(replica, boot_sha512),
                self.network().patient(HEDGE_DELAY),
            )
        })
        .await
        .cloned()
    }

    async fn boot_file(
        &self,
        origin: &Url,
        boot_sha512: [u8; 64],
    ) -> Result<Arc<BootArchive>, Error> {
        timeout(self.network().patient(ORIGIN_BUDGET), async {
            let path = BootArchive::path(&hex::encode(boot_sha512));
            let file = origin.join(&path).map_err(|_| Error::State)?;
            let response = self.client.get(&file, HeaderMap::new()).await?;
            let bytes = body(response, MAX_ARCHIVE_BYTES).await?;
            run_cpu(Arc::clone(&self.cpu), move || {
                let boot = BootArchive::parse(&bytes)?;
                if *boot.boot_sha512() != boot_sha512 {
                    let reason = "the evidence server sent the file of another gateway";
                    return Err(evidence::Error::Invalid(reason.into()).into());
                }
                Ok(Arc::new(boot))
            })
            .await
        })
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
        // Without an age nothing was ever loaded, so there is nothing to renew.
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
    /// the supplied offline check succeeds; otherwise the second origin is tried.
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
            let (check, clock) = (Arc::clone(check), self.clock);
            let checked = run_cpu(Arc::clone(&self.cpu), move || {
                satisfies(&current, &check, clock()?)?;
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
        let [primary, replica] = &mut acquisition.representations;
        let asked = hedged(
            self.attempt(&self.origins[0], primary, check.clone(), deadline),
            self.attempt(&self.origins[1], replica, check, deadline),
            self.network().patient(HEDGE_DELAY),
        )
        .await;
        acquisition.retry_after = asked.is_err().then(|| {
            // Between 4.5 and 5.5 seconds, so clients that failed together do not retry together.
            let jitter = getrandom::u32().map_or(500, |value| value % 1001);
            Instant::now() + Duration::from_millis(4500 + u64::from(jitter))
        });
        asked
    }

    /// One origin's download and verification within its own budget and the caller's deadline. A
    /// copy that verifies makes the next request to its origin conditional, also when it does not
    /// satisfy the caller.
    async fn attempt(
        &self,
        origin: &Url,
        representation: &mut Option<Representation>,
        check: Option<Check>,
        deadline: Instant,
    ) -> Result<Arc<Snapshot>, Error> {
        let attempt_deadline = deadline.min(Instant::now() + self.network().patient(ORIGIN_BUDGET));
        timeout_at(attempt_deadline, async {
            let candidate = self.download(origin, representation.as_ref()).await?;
            let verifier = Arc::clone(&self.verifier);
            let current = Arc::clone(&self.current);
            let network = self.network().clone();
            let bytes = Arc::clone(&candidate.bytes);
            let clock = self.clock;
            let checked = run_cpu(Arc::clone(&self.cpu), move || {
                let now = clock()?;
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
                    .map_or(Ok(()), |check| satisfies(&snapshot, &check, now))
                    .map(|()| snapshot))
            })
            .await?;
            *representation = Some(candidate);
            checked
        })
        .await
        .map_err(|_| Error::Deadline)?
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
        let etag = response.headers().get(ETAG).cloned();
        Ok(Representation {
            bytes: body(response, MAX_INPUT_BYTES).await?.into(),
            etag,
        })
    }
}

/// Ask the primary host, and the replica too once that has failed or not answered within `delay`.
/// The first success counts.
async fn hedged<T>(
    primary: impl Future<Output = Result<T, Error>>,
    replica: impl Future<Output = Result<T, Error>>,
    delay: Duration,
) -> Result<T, Error> {
    tokio::pin!(primary, replica);
    let (first, other) = match timeout(delay, &mut primary).await {
        Ok(Ok(value)) => return Ok(value),
        Ok(Err(error)) => return replica.await.map_err(|later| error.or_later(later)),
        Err(_) => select(primary, replica).await.factor_first(),
    };
    match first {
        Ok(value) => Ok(value),
        Err(error) => other.await.map_err(|later| error.or_later(later)),
    }
}

/// The decoded body of a successful answer, of up to `limit` bytes.
async fn body(response: https::Response, limit: usize) -> Result<Vec<u8>, Error> {
    if response.status() != StatusCode::OK {
        return Err(Error::Http(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|bytes| bytes > limit as u64)
    {
        return Err(Error::TooLarge);
    }
    response.decoded(limit).await.map_err(|error| match error {
        https::Error::TooLarge(_) => Error::TooLarge,
        error => Error::Delivery(error),
    })
}

/// Whether a snapshot's keys and validity are current and it passes the caller's check.
fn satisfies(snapshot: &Snapshot, check: &Check, now: i64) -> Result<(), Error> {
    snapshot.require_current_keys()?;
    snapshot
        .evidence()
        .valid_until(now)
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

fn wall_clock_ms() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .ok_or(Error::State)
}

#[cfg(all(test, feature = "staging"))]
pub mod tests;
