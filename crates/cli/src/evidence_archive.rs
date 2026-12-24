//! Archived evidence for offline receipt checks.
//!
//! The public ledger stores each evidence revision as an index: the signed document with a
//! reference in place of each large part, which is an object named by its digest. Revisions so
//! share unchanged releases, keys and certificates. A reference can stand anywhere in the
//! document, so this rebuilds every evidence format alike; `stogas verify` performs the appraisal.

use std::{collections::BTreeMap, path::Path, time::Duration};

use crate::files::read_bounded_file;
use anyhow::{Context as _, Result, bail, ensure};
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use stogas::{https::HttpsClient, network::Network};
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::{Environment, payload_sha512},
    evidence::MAX_ARCHIVE_BYTES,
};
use tokio::time::timeout;
use url::Url;

const ARCHIVE_SCHEMA: &str = "stogas.evidence-archive.v1";
/// The ledger's own limit, which also bounds how many objects an index can name.
const MAX_INDEX_BYTES: usize = 288 * 1024;
const ORIGIN_DEADLINE: Duration = Duration::from_secs(30);

/// The files of a saved archive.
const BOOT: &str = "boot.json";
const EVIDENCE: &str = "evidence.json";

/// A boot archive and the signed evidence it names.
pub struct Archive {
    pub boot: Vec<u8>,
    pub evidence: Vec<u8>,
}

impl Archive {
    /// Writes both files into `directory`.
    pub async fn save(self, directory: &Path) -> Result<()> {
        tokio::fs::create_dir_all(directory)
            .await
            .with_context(|| format!("could not create {}", directory.display()))?;
        for (name, bytes) in [(BOOT, self.boot), (EVIDENCE, self.evidence)] {
            let path = directory.join(name);
            tokio::fs::write(&path, bytes)
                .await
                .with_context(|| format!("could not write {}", path.display()))?;
        }
        Ok(())
    }

    /// Reads both files from `directory`.
    pub async fn read(directory: &Path) -> Result<Self> {
        Ok(Self {
            boot: read_bounded_file(&directory.join(BOOT), MAX_ARCHIVE_BYTES, "boot archive")
                .await?,
            evidence: read_bounded_file(&directory.join(EVIDENCE), MAX_INPUT_BYTES, "evidence")
                .await?,
        })
    }
}

/// Download the archive for a receipt's `boot_sha512`, trying each fixed evidence
/// origin in order.
///
/// # Errors
/// Fails if no origin returns a complete archive whose rebuilt evidence matches its digest.
pub async fn download(
    environment: Environment,
    network: Network,
    boot_sha512: &str,
) -> Result<Archive> {
    ensure!(
        is_sha512(boot_sha512),
        "boot_sha512 must be 128 lowercase hexadecimal characters"
    );
    let deadline = network.patient(ORIGIN_DEADLINE);
    // With --onion, current evidence names the onion address before the archive's requests,
    // which number up to a thousand, so they do not leave through the proxy's exit.
    if network.awaits_onion_address() {
        stogas::current_evidence(environment, network.clone(), deadline)
            .await
            .context("current evidence, which names the onion address, is unavailable")?;
    }
    let client = HttpsClient::public(network)?;
    let mut failures = Vec::new();
    for origin in environment.evidence_origins() {
        let origin = Url::parse(origin)?;
        let host = origin.host_str().unwrap_or_default().to_owned();
        match timeout(deadline, download_from(&client, &origin, boot_sha512)).await {
            Ok(Ok(archive)) => return Ok(archive),
            Ok(Err(error)) => failures.push(format!("{host}: {}", crate::explain(&error))),
            Err(_) => failures.push(format!("{host}: timed out")),
        }
    }
    bail!("archived evidence is unavailable ({})", failures.join("; "))
}

async fn download_from(client: &HttpsClient, origin: &Url, boot_sha512: &str) -> Result<Archive> {
    let boot = get(
        client,
        origin,
        &format!("/ledger/boots/{boot_sha512}.json"),
        MAX_ARCHIVE_BYTES,
    )
    .await?;
    let evidence_sha512 = serde_json::from_slice::<Value>(&boot)
        .ok()
        .and_then(|archive| {
            archive
                .pointer("/document/evidence_sha512")?
                .as_str()
                .filter(|hash| is_sha512(hash))
                .map(str::to_owned)
        })
        .context("boot archive names no evidence")?;
    let index = Index::parse(
        &get(
            client,
            origin,
            &format!("/ledger/snapshots/{evidence_sha512}.json"),
            MAX_INDEX_BYTES,
        )
        .await?,
    )?;
    let objects = stream::iter(index.references()?)
        .map(|(hash, size)| async move {
            let path = format!("/ledger/objects/{hash}.json");
            let bytes = get(client, origin, &path, size).await?;
            // The digest of the rebuilt document covers every object, so none is checked alone.
            let object = serde_json::from_slice::<Value>(&bytes)
                .with_context(|| format!("evidence object {hash} is invalid"))?;
            anyhow::Ok((hash, object))
        })
        .buffer_unordered(8)
        .try_collect::<BTreeMap<_, _>>()
        .await?;
    Ok(Archive {
        boot,
        evidence: index.assemble(&objects, &evidence_sha512)?,
    })
}

async fn get(client: &HttpsClient, origin: &Url, path: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let url = origin.join(path)?;
    async {
        let response = client.get(&url, HeaderMap::new()).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "HTTP {}",
            response.status()
        );
        Ok(response.decoded(max_bytes).await?)
    }
    .await
    .with_context(|| url.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    document: Value,
    signature: Value,
    inclusion: Value,
}

/// What stands in the index for a part of the document that is an object of its own.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    object_sha512: String,
    size_bytes: usize,
}

impl Reference {
    /// The reference that a part is, or none for a part that the index holds itself.
    fn read(part: &Value) -> Result<Option<Self>> {
        if part.get("object_sha512").is_none() {
            return Ok(None);
        }
        let reference = Self::deserialize(part).context("invalid evidence archive reference")?;
        ensure!(
            is_sha512(&reference.object_sha512),
            "invalid evidence archive reference"
        );
        Ok(Some(reference))
    }
}

impl Index {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let index: Self =
            serde_json::from_slice(bytes).context("invalid evidence archive index")?;
        ensure!(
            index.schema == ARCHIVE_SCHEMA,
            "invalid evidence archive index"
        );
        Ok(index)
    }

    /// Each object that the index names, with its size. Checks the declared sizes before any
    /// object is fetched.
    fn references(&self) -> Result<BTreeMap<String, usize>> {
        let mut objects = BTreeMap::new();
        let mut total = 0_usize;
        let mut parts = vec![&self.document];
        while let Some(part) = parts.pop() {
            if let Some(reference) = Reference::read(part)? {
                total = total.saturating_add(reference.size_bytes);
                objects.insert(reference.object_sha512, reference.size_bytes);
                continue;
            }
            match part {
                Value::Array(items) => parts.extend(items),
                Value::Object(members) => parts.extend(members.values()),
                _ => {}
            }
        }
        ensure!(total <= MAX_INPUT_BYTES, "evidence archive is too large");
        Ok(objects)
    }

    /// Rebuilds the signed evidence and requires its document to match the archived digest.
    fn assemble(self, objects: &BTreeMap<String, Value>, evidence_sha512: &str) -> Result<Vec<u8>> {
        let document = rebuild(self.document, objects)?;
        ensure!(
            payload_sha512(&document)? == evidence_sha512,
            "rebuilt evidence differs from its archived digest"
        );
        Ok(serde_json::to_vec(&json!({
            "document": document,
            "signature": self.signature,
            "inclusion": self.inclusion,
        }))?)
    }
}

/// The part of a document with the object that each reference in it names. The parser bounds how
/// deep a part can be.
fn rebuild(part: Value, objects: &BTreeMap<String, Value>) -> Result<Value> {
    if let Some(reference) = Reference::read(&part)? {
        return objects
            .get(&reference.object_sha512)
            .cloned()
            .context("evidence archive object is missing");
    }
    Ok(match part {
        Value::Array(items) => items
            .into_iter()
            .map(|item| rebuild(item, objects))
            .collect::<Result<_>>()?,
        Value::Object(members) => members
            .into_iter()
            .map(|(name, member)| Ok((name, rebuild(member, objects)?)))
            .collect::<Result<_>>()?,
        value => value,
    })
}

fn is_sha512(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(all(test, feature = "staging"))]
mod tests;
