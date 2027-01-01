//! A boot and the evidence that approved it, from our public history: the boot's own file and the
//! revision of the evidence that it names, each as clients read it while it was current.

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use http::{HeaderMap, StatusCode};
use stogas::{https::HttpsClient, network::Network};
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

/// Downloads a boot by its hash, from the first evidence host whose files pass `check`.
///
/// # Errors
/// Fails if the files of no host pass.
pub async fn download<T: Send>(
    environment: Environment,
    network: Network,
    boot_sha512: &str,
    check: impl Fn(&Archive) -> Result<T> + Send + Sync,
) -> Result<(T, Archive)> {
    // It becomes part of an address.
    ensure!(
        is_sha512(boot_sha512),
        "boot_sha512 must be 128 lowercase hexadecimal characters"
    );
    let deadline = network.patient(ORIGIN_DEADLINE);
    // With --onion, current evidence names the onion address before the files are asked for, so
    // that no request for them leaves through the proxy's exit.
    if network.awaits_onion_address() {
        stogas::current_evidence(environment, network.clone(), deadline)
            .await
            .context("current evidence, which names the onion address, is unavailable")?;
    }
    let client = &HttpsClient::public(network)?;
    let get = move |url: Url, max_bytes: usize| async move {
        let file = async {
            let response = client.get(&url, HeaderMap::new()).await?;
            ensure!(
                response.status() == StatusCode::OK,
                "HTTP {}",
                response.status()
            );
            Ok(response.decoded(max_bytes).await?)
        };
        file.await.with_context(|| url.to_string())
    };
    let origins = environment.evidence_origins();
    first_complete(&origins, boot_sha512, deadline, get, check).await
}

async fn first_complete<T: Send, File: Future<Output = Result<Vec<u8>>> + Send>(
    origins: &[&str],
    boot_sha512: &str,
    deadline: Duration,
    get: impl Fn(Url, usize) -> File + Send + Sync,
    check: impl Fn(&Archive) -> Result<T> + Send + Sync,
) -> Result<(T, Archive)> {
    let mut failures = Vec::new();
    for origin in origins {
        let origin = Url::parse(origin)?;
        let complete = async {
            let archive = read(&origin, boot_sha512, &get).await?;
            anyhow::Ok((check(&archive)?, archive))
        };
        let failure = match timeout(deadline, complete).await {
            Ok(Ok(verified)) => return Ok(verified),
            Ok(Err(error)) => crate::explain(&error),
            Err(_) => "timed out".into(),
        };
        let host = origin.host_str().unwrap_or_default();
        failures.push(format!("{host}: {failure}"));
    }
    bail!("archived evidence is unavailable ({})", failures.join("; "))
}

async fn read<File: Future<Output = Result<Vec<u8>>> + Send>(
    origin: &Url,
    boot_sha512: &str,
    get: &(impl Fn(Url, usize) -> File + Sync),
) -> Result<Archive> {
    let path = BootArchive::path(boot_sha512);
    let boot = get(origin.join(&path)?, MAX_ARCHIVE_BYTES).await?;
    let named = BootArchive::parse(&boot)?;
    ensure!(
        hex::encode(named.boot_sha512()) == boot_sha512,
        "the host answered with another gateway's file"
    );
    let path = format!("/ledger/evidence/{}.json", named.evidence_sha512());
    let evidence = get(origin.join(&path)?, MAX_INPUT_BYTES).await?;
    Ok(Archive { boot, evidence })
}

fn is_sha512(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(all(test, feature = "staging"))]
mod tests;
