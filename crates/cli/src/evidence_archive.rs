//! The transparency history on our evidence hosts: a file for each boot, and one for each revision of
//! the evidence as clients read it while it was current. Everything else that the history lists,
//! such as a catalog, is part of the revisions that list it.

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use http::{HeaderMap, StatusCode};
use stogas::{
    https::{self, HttpsClient},
    network::Network,
};
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::Environment,
    evidence::{BootArchive, MAX_ARCHIVE_BYTES},
};
use tokio::time::timeout;
use url::Url;

const ORIGIN_DEADLINE: Duration = Duration::from_secs(30);

/// A boot's public file and the signed evidence that it names.
#[derive(Clone, Debug)]
pub struct Archive {
    pub boot: Vec<u8>,
    pub evidence: Vec<u8>,
}

/// What a hash names in the history.
#[derive(Clone, Debug)]
pub enum Entry {
    Boot(Archive),
    Revision(Vec<u8>),
}

/// Downloads a record by its hash and returns what `check` makes of it, from the first evidence host
/// whose files pass.
///
/// # Errors
/// Fails if the files of no host pass.
pub async fn download<T: Send>(
    environment: Environment,
    network: Network,
    sha512: &str,
    check: impl Fn(Entry) -> Result<T> + Send + Sync,
) -> Result<T> {
    // It becomes part of an address.
    ensure!(
        is_sha512(sha512),
        "a hash has 128 lowercase hexadecimal characters"
    );
    let deadline = network.patient(ORIGIN_DEADLINE);
    // With --onion, current evidence names the onion address before the files are asked for, so
    // that no request for them leaves through the proxy's exit.
    if network.awaits_onion_address() {
        stogas::current_evidence(environment, network.clone(), deadline)
            .await
            .context("could not get the onion address from current evidence")?;
    }
    let client = &HttpsClient::public(network)?;
    let get = move |url: Url, max_bytes: usize| async move {
        let file = async {
            let response = client.get(&url, HeaderMap::new()).await?;
            // S3 answers 403 for a file that it lacks when the reader may not list the files.
            if matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
            ) {
                return Ok(None);
            }
            ensure!(
                response.status() == StatusCode::OK,
                "{}",
                https::status(response.status())
            );
            Ok(Some(response.decoded(max_bytes).await?))
        };
        file.await.with_context(|| url.to_string())
    };
    let origins = environment.evidence_origins();
    first_complete(&origins, sha512, deadline, get, check).await
}

async fn first_complete<T: Send, File: Future<Output = Result<Option<Vec<u8>>>> + Send>(
    origins: &[&str],
    sha512: &str,
    deadline: Duration,
    get: impl Fn(Url, usize) -> File + Send + Sync,
    check: impl Fn(Entry) -> Result<T> + Send + Sync,
) -> Result<T> {
    let mut failures = Vec::new();
    for origin in origins {
        let origin = Url::parse(origin)?;
        let complete = async { check(read(&origin, sha512, &get).await?) };
        let failure = match timeout(deadline, complete).await {
            Ok(Ok(verified)) => return Ok(verified),
            Ok(Err(error)) => crate::explain(&error),
            Err(_) => "timed out".into(),
        };
        let host = origin.host_str().unwrap_or_default();
        failures.push(format!("{host}: {failure}"));
    }
    bail!("{}", failures.join("; "))
}

async fn read<File: Future<Output = Result<Option<Vec<u8>>>> + Send>(
    origin: &Url,
    sha512: &str,
    get: &(impl Fn(Url, usize) -> File + Sync),
) -> Result<Entry> {
    let revision = |sha512: &str| {
        let url = origin.join(&format!("/ledger/evidence/{sha512}.json"))?;
        anyhow::Ok(get(url, MAX_INPUT_BYTES))
    };
    let Some(boot) = get(origin.join(&BootArchive::path(sha512))?, MAX_ARCHIVE_BYTES).await? else {
        let evidence = revision(sha512)?.await?;
        return evidence
            .map(Entry::Revision)
            .context("no boot or revision has this hash");
    };
    let named = BootArchive::parse(&boot)?;
    ensure!(
        hex::encode(named.boot_sha512()) == sha512,
        "the host sent the file of another boot"
    );
    let evidence = revision(named.evidence_sha512())?
        .await?
        .context("the evidence that the boot names is missing")?;
    Ok(Entry::Boot(Archive { boot, evidence }))
}

pub fn is_sha512(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(all(test, feature = "staging"))]
mod tests;
