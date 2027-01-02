//! `stogas verify evidence`: saved evidence, or a boot or a revision of the evidence by its hash in
//! the transparency history. A revision names all that it lists, so this checks every record that the
//! history has.

use super::{Output, SigningBoot, logged_at};
use crate::{
    dashboard::printable,
    evidence_archive::{self, Entry, is_sha512},
    files::read_bounded_input,
    route::Route,
};
use anyhow::{Context as _, Result, ensure};
use clap::builder::{OsStringValueParser, TypedValueParser as _};
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use std::{ffi::OsString, path::PathBuf};
use stogas::Environment;
use stogas_core::{MAX_INPUT_BYTES, evidence::Verifier};
use stogas_sigstore::canonical_json;

#[derive(clap::Args)]
pub struct Args {
    /// A file, - for standard input, or the hash of a boot or an evidence revision
    #[arg(value_parser = OsStringValueParser::new().map(Source::from))]
    pub(super) evidence: Source,
    #[command(flatten)]
    output: Output,
}

/// What to verify.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Source {
    File(PathBuf),
    Hash(String),
}

impl From<OsString> for Source {
    /// A file whose name is a hash needs its directory, as in `./<hash>`.
    fn from(value: OsString) -> Self {
        match value.to_str() {
            Some(hash) if is_sha512(hash) => Self::Hash(hash.to_owned()),
            _ => Self::File(value.into()),
        }
    }
}

/// What verified.
#[derive(Debug)]
pub(super) enum Verified {
    Boot(Box<SigningBoot>),
    /// The summary of the evidence.
    Evidence(Value),
}

pub async fn run(args: &Args, route: &Route) -> Result<()> {
    let Args { evidence, output } = args;
    let now = output.now()?;
    let verifier = Verifier::stogas(output.environment)?;
    let result = match evidence {
        Source::File(path) => {
            let bytes = read_bounded_input(path, MAX_INPUT_BYTES, "evidence").await?;
            Verified::current(verifier, &bytes, now)?
        }
        Source::Hash(sha512) => {
            let network = route.network(output.environment)?;
            evidence_archive::download(output.environment, network, sha512, |entry| {
                Verified::archived(&verifier, entry, sha512, now)
            })
            .await
            .context("could not verify the evidence")?
        }
    };
    if output.json {
        out!("{}", result.json(output.environment))?;
    } else {
        out!("{}", result.text(output.environment)?)?;
    }
    Ok(())
}

impl Verified {
    /// Evidence that is valid now.
    pub(super) fn current(mut verifier: Verifier, evidence: &[u8], now: i64) -> Result<Self> {
        let snapshot = verifier.refresh(evidence, now)?;
        let mut summary = snapshot.summary();
        summary["collateral"] = serde_json::json!(snapshot.collateral_summary(now));
        Ok(Self::Evidence(summary))
    }

    /// A record of the history, as it was when it was logged.
    pub(super) fn archived(
        verifier: &Verifier,
        entry: Entry,
        sha512: &str,
        now: i64,
    ) -> Result<Self> {
        match entry {
            Entry::Boot(archive) => {
                let boot = SigningBoot::verify(archive, verifier, now)?;
                Ok(Self::Boot(Box::new(boot)))
            }
            Entry::Revision(evidence) => {
                let summary = verifier.verify_evidence_archive(&evidence, now)?;
                ensure!(
                    summary["evidence_sha512"] == sha512,
                    "the host sent another revision"
                );
                Ok(Self::Evidence(summary))
            }
        }
    }

    pub(super) fn json(&self, environment: Environment) -> Value {
        let mut summary = match self {
            Self::Boot(boot) => {
                let mut summary = boot.verified.summary();
                summary["gateway_release"] = boot.release.as_str().into();
                summary
            }
            Self::Evidence(summary) => summary.clone(),
        };
        summary["trust_page"] = self.trust_page(environment).into();
        summary
    }

    fn trust_page(&self, environment: Environment) -> String {
        match self {
            Self::Boot(boot) => boot.trust_page(environment),
            Self::Evidence(summary) => {
                trust_page(environment, "revision", &summary["document"]["revision"])
            }
        }
    }

    pub(super) fn text(&self, environment: Environment) -> Result<String> {
        let mut lines = match self {
            Self::Boot(boot) => {
                let keys = &boot.verified.record().report_data.tls_spki_sha512;
                vec![
                    "Boot verified".to_owned(),
                    format!("Gateway: {}", boot.verified.hardware().node_id()),
                    format!("Release: {}", printable(&boot.release)),
                    format!("Logged: {}", logged_at(boot.verified.logged_at_unix_ms())?),
                    format!("TLS key SHA-512 (P-256): {}", keys.ecdsa_p256),
                    format!("TLS key SHA-512 (P-384): {}", keys.ecdsa_p384),
                ]
            }
            Self::Evidence(summary) => {
                let document = &summary["document"];
                let logged = summary["logged_at_unix_ms"].as_i64();
                let logged = logged.context("the evidence has no log time")?;
                let mut lines = vec![
                    "Evidence verified".to_owned(),
                    format!("Revision: {}", document["revision"]),
                    format!("Logged: {}", logged_at(logged)?),
                ];
                for (name, sha512) in listed(document)? {
                    lines.push(format!("{}: {sha512}", printable(&name)));
                }
                lines
            }
        };
        lines.push(format!("Trust page: {}", self.trust_page(environment)));
        Ok(lines.join("\n"))
    }
}

/// The page that shows a record of the history.
pub(super) fn trust_page(
    environment: Environment,
    kind: &str,
    record: impl std::fmt::Display,
) -> String {
    format!("{}/trust?{kind}={record}", environment.website_origin())
}

/// What a revision lists, each by the name and the hash under which the history shows it. The history
/// numbers a policy, the keys of Sigstore, AMD's files and the onion addresses by itself, so their
/// numbers are not in the evidence.
pub(super) fn listed(document: &Value) -> Result<Vec<(String, String)>> {
    let keys = &document["keys"]["document"];
    let mut records: Vec<(String, &Value)> = Vec::new();
    for release in each(&document["gateways"]) {
        records.push((format!("Gateway {}", tag(release)), &release["document"]));
    }
    for release in each(&document["catalogs"]) {
        let catalog = &release["document"];
        records.push((format!("Catalog {}", catalog["sequence"]), catalog));
    }
    records.push((format!("Key manifest {}", keys["generation"]), keys));
    for policy in each(&keys["platforms"]["sev_snp"]["hardware_policies"]) {
        records.push(("Hardware policy".into(), policy));
    }
    records.push(("Sigstore keys".into(), &document["sigstore"]));
    let collateral = &document["platforms"]["sev_snp"]["vendor_collateral"];
    if each(collateral).next().is_some() {
        records.push(("AMD collateral".into(), collateral));
    }
    if let Some(addresses) = document.get("onion_services") {
        records.push(("Onion addresses".into(), addresses));
    }
    records
        .into_iter()
        .map(|(name, record)| Ok((name, sha512(record)?)))
        .collect()
}

/// The tag of a gateway release that evidence lists by its hash.
pub(super) fn release_tag(evidence: &[u8], release_id: &str) -> Result<String> {
    let evidence: Value = serde_json::from_slice(evidence)?;
    for release in each(&evidence["document"]["gateways"]) {
        if sha512(&release["document"])? == release_id {
            return Ok(tag(release).to_owned());
        }
    }
    anyhow::bail!("the evidence lacks the boot's release")
}

fn each(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

fn tag(release: &Value) -> &str {
    release["document"]["source"]["tag"]
        .as_str()
        .unwrap_or_default()
}

fn sha512(record: &Value) -> Result<String> {
    Ok(hex::encode(Sha512::digest(canonical_json::to_vec(record)?)))
}
