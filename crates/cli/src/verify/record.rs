//! `stogas verify record`: a request's record, against the signed batch that holds it, and the
//! request, the response and the policies against the record.

use super::{
    Evidence, Output, SavedResponse, Share, SigningBoot, proof_file, proof_file::ProofFile,
};
use crate::{
    account, dashboard::printable, files::read_bounded_text, organizations, proof_key,
    route::Route, topup,
};
use anyhow::{Context as _, Result, bail};
use clap::builder::{OsStringValueParser, TypedValueParser as _};
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};
use stogas::Environment;
use stogas_core::{
    evidence::Verifier,
    log_batch,
    receipt::{self, ResponseContent, canonical},
};
use stogas_sigstore::canonical_json;

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("content").args(["request", "response"]).multiple(true)))]
#[command(group(clap::ArgGroup::new("salts").args(["proof_key_file", "response"]).multiple(true)))]
pub struct Args {
    /// The request's ID, or a file with its record's proof
    #[arg(value_parser = OsStringValueParser::new().map(Source::from))]
    pub(super) record: Source,
    /// The organization that sent the request
    #[arg(long, value_name = "ID", value_parser = topup::parse_organization)]
    pub(super) organization: Option<String>,
    /// The request body to verify
    #[arg(long, value_name = "FILE", requires = "salts")]
    pub(super) request: Option<PathBuf>,
    /// The response to verify, with its `stogas` object or --proof-key-file
    #[arg(long, value_name = "FILE")]
    pub(super) response: Option<PathBuf>,
    /// The proof key that the request sent
    #[arg(long, value_name = "FILE", requires = "content")]
    pub(super) proof_key_file: Option<PathBuf>,
    /// Require that this policy applied to the request (repeatable)
    #[arg(long, value_name = "FILE")]
    pub(super) policy: Vec<PathBuf>,
    #[command(flatten)]
    pub(super) share: Share,
    #[command(flatten)]
    pub(super) output: Output,
}

/// Where the proof of a record comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Source {
    Request(String),
    File(PathBuf),
}

impl From<OsString> for Source {
    fn from(value: OsString) -> Self {
        value
            .to_str()
            .and_then(topup::uuid)
            .map_or_else(|| Self::File(value.into()), Self::Request)
    }
}

/// A verified record, each --policy file with the policy of the record that holds it, and the
/// content that its commitments proved.
#[derive(Debug)]
pub(super) struct Record {
    pub(super) row: log_batch::VerifiedRow,
    /// The proof as received.
    proof: Value,
    policies: Vec<NamedPolicy>,
    pub(super) content: Option<CheckedContent>,
    /// Whether it came in a file that --share wrote.
    shared: bool,
    boot: SigningBoot,
    trust_page: String,
}

impl Record {
    /// Whether the record proved the request, and the response.
    pub(super) fn sides(&self) -> (bool, bool) {
        self.content.as_ref().map_or((false, false), |content| {
            (content.request.is_some(), content.response.is_some())
        })
    }
}

pub async fn run(args: Args, route: &Route) -> Result<()> {
    args.share.refuse_existing()?;
    let bytes = match &args.record {
        Source::Request(id) => fetch(&args, id, route).await?,
        Source::File(path) => read_file(&args, path).await?,
    };
    let verifier = Verifier::stogas(args.output.environment)?;
    let evidence = Evidence::Public(route.network(args.output.environment)?);
    let record = verify(&args, &bytes, &verifier, evidence).await?;
    let shared = share(&args, &record)?;
    print(&record, shared.as_deref(), args.output.json)
}

/// Verifies the proof of a record, which `bytes` hold alone or in a file that --share wrote.
pub(super) async fn verify(
    args: &Args,
    bytes: &[u8],
    verifier: &Verifier,
    evidence: Evidence,
) -> Result<Record> {
    let shared = ProofFile::read(bytes)?;
    let (bytes, content, evidence) = match &shared {
        Some(file) => {
            let Some(record) = &file.record else {
                bail!("this file proves a receipt. Use `stogas verify receipt`");
            };
            if args.request.is_some() || args.response.is_some() {
                let file = match &args.record {
                    Source::File(path) => path.as_path(),
                    Source::Request(_) => Path::new("the proof"),
                };
                usage!("{}", proof_file::holds_content(file));
            }
            let evidence = Evidence::Included(file.archive());
            (record.get().as_bytes(), Content::shared(file)?, evidence)
        }
        None => (bytes, Content::read(args).await?, evidence),
    };
    let proof = log_batch::Proof::parse(bytes)?;
    // A row that does not reach its batch's root fails before any evidence is read.
    proof.verify_inclusion()?;
    let boot = &proof.batch.boot_sha512;
    let boot = super::signing_boot(boot, evidence, &args.output, verifier).await?;
    let row = proof.verify(&boot.verified)?;
    Ok(Record {
        policies: named_policies(&args.policy, &proof.row).await?,
        content: content.map(|content| content.verify(&row)).transpose()?,
        row,
        proof: serde_json::from_slice(bytes)?,
        shared: shared.is_some(),
        trust_page: boot.trust_page(args.output.environment),
        boot,
    })
}

/// The proof of the request's record, as the dashboard API gives it to a member who can read the
/// request.
async fn fetch(args: &Args, id: &str, route: &Route) -> Result<Vec<u8>> {
    // The dashboard serves production accounts, whose records production gateways sign.
    if args.output.environment != Environment::Production {
        usage!("a request ID works only for production. Remove --environment, or name a file");
    }
    let dashboard = account::signed_in(&route.network(Environment::Production)?).await?;
    let organization = match &args.organization {
        Some(organization) => organization.clone(),
        None => organizations::default_organization(&dashboard).await?,
    };
    let proof: Value = dashboard
        .get(&format!(
            "/api/{organization}/analytics/proof?requestId={id}"
        ))
        .await?;
    Ok(serde_json::to_vec(&proof)?)
}

pub(super) async fn read_file(args: &Args, path: &Path) -> Result<Vec<u8>> {
    if args.organization.is_some() {
        usage!(
            "--organization needs a request ID, and {} is a file",
            path.display()
        );
    }
    read_bounded_text(path, proof_file::MAX_BYTES, "file")
        .await
        .map_err(|error| match error.downcast_ref::<io::Error>() {
            Some(cause) if cause.kind() == io::ErrorKind::NotFound => {
                anyhow::anyhow!("{} is neither a request ID nor a file", path.display())
            }
            _ => error,
        })
}

/// Writes the file that --share names, with each side of the content that the command checked and
/// its salt, and returns the command that verifies it.
pub(super) fn share(args: &Args, record: &Record) -> Result<Option<String>> {
    let Some(path) = &args.share.file else {
        return Ok(None);
    };
    let content = record.content.as_ref();
    let request = content.and_then(|content| content.request.as_ref());
    let response = content.and_then(|content| content.response.as_ref());
    let salts = content
        .map(|content| {
            serde_json::to_value(receipt::Salts {
                request: content.salts.request.clone().filter(|_| request.is_some()),
                response: content
                    .salts
                    .response
                    .clone()
                    .filter(|_| response.is_some()),
            })
        })
        .transpose()?;
    proof_file::write(
        path,
        "record",
        &[
            ("request", request.cloned()),
            (
                "response",
                response.map(|response| response.response.clone()),
            ),
            ("record", Some(record.proof.clone())),
            ("salts", salts),
        ],
        &record.boot,
        &args.output,
    )
    .map(Some)
}

/// The content that a record's commitments are checked against, and where its salts come from.
#[derive(Debug)]
struct Content {
    salts: Salts,
    request: Option<Value>,
    response: Option<ResponseContent>,
}

#[derive(Debug)]
enum Salts {
    /// The proof key that the request sent, which gives the record's request its salts.
    Key(stogas::ProofKey),
    /// The salts themselves, from the response's `stogas` object or a shared file.
    Known(receipt::Salts),
}

/// Content that a record's commitments proved, and the salts that they proved it under.
#[derive(Debug)]
pub(super) struct CheckedContent {
    pub(super) salts: receipt::Salts,
    pub(super) request: Option<Value>,
    pub(super) response: Option<ResponseContent>,
}

impl Content {
    /// Reads each side given and the source of its salt, or nothing when the command checks no
    /// content.
    async fn read(args: &Args) -> Result<Option<Self>> {
        if args.request.is_none() && args.response.is_none() {
            return Ok(None);
        }
        let request = match &args.request {
            Some(path) => Some(super::read_request(path).await?),
            None => None,
        };
        let saved = match &args.response {
            Some(path) => Some(SavedResponse::read(path).await?),
            None => None,
        };
        let salts = match &args.proof_key_file {
            Some(path) => Salts::Key(proof_key::read(path)?),
            None => match saved.as_ref().and_then(SavedResponse::salts) {
                Some(salts) => Salts::Known(salts),
                None => usage!(
                    "the response has no `stogas` object with salts. Add --proof-key-file with the \
                     proof key that the request sent"
                ),
            },
        };
        Ok(Some(Self {
            salts,
            request,
            response: saved.map(|saved| saved.content),
        }))
    }

    /// The content that a file of --share reveals, if any.
    fn shared(file: &ProofFile) -> Result<Option<Self>> {
        let (request, response) = file.content()?;
        if request.is_none() && response.is_none() {
            return Ok(None);
        }
        let salts = file
            .salts
            .as_ref()
            .map(|salts| serde_json::from_str(salts.get()));
        let salts = salts
            .transpose()
            .context("the proof's salts are malformed")?;
        Ok(Some(Self {
            salts: Salts::Known(salts.unwrap_or_default()),
            request,
            response,
        }))
    }

    /// Checks each side against the verified record's commitments.
    fn verify(self, row: &log_batch::VerifiedRow) -> Result<CheckedContent> {
        let salts = match self.salts {
            Salts::Known(salts) => salts,
            Salts::Key(key) => {
                let [request, response] = row
                    .request_id
                    .as_deref()
                    .and_then(|id| key.salts(id))
                    .context("a proof key needs the request ID, which the record does not have")?;
                receipt::Salts {
                    request: Some(hex::encode(request)),
                    response: Some(hex::encode(response)),
                }
            }
        };
        let request = self.request.as_ref().map(canonical::digest).transpose()?;
        let response = self
            .response
            .as_ref()
            .map(ResponseContent::digest)
            .transpose()?;
        row.verify_content(request.as_ref(), response.as_ref(), &salts)?;
        Ok(CheckedContent {
            salts,
            request: self.request,
            response: self.response,
        })
    }
}

/// A policy that the record names, whose content a --policy file holds. The policy that the
/// request sent has the scope `request` and no ID or revision.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub(super) struct NamedPolicy {
    file: String,
    pub(super) scope: String,
    pub(super) id: Option<String>,
    pub(super) revision: Option<u64>,
}

impl NamedPolicy {
    fn line(&self) -> String {
        let file = printable(&self.file);
        match (&self.id, self.revision) {
            (Some(id), Some(revision)) => format!(
                "Policy: {file} matches revision {revision} of the policy of {} {}",
                printable(&self.scope),
                printable(id)
            ),
            _ => format!("Policy: {file} matches the policy that the request sent"),
        }
    }
}

// Four times the largest policy that the dashboard saves.
const MAX_POLICY_FILE_BYTES: usize = 1 << 20;

/// Finds each file among the policies that a verified record names. The record names a policy by
/// the SHA-512 of its RFC 8785 form, so a file's formatting and the order of its keys do not
/// matter, and one file can be the policy of several of the request's resources.
pub(super) async fn named_policies(files: &[PathBuf], row: &Value) -> Result<Vec<NamedPolicy>> {
    let versions = row["policy_versions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut named = Vec::new();
    for path in files {
        let bytes = read_bounded_text(path, MAX_POLICY_FILE_BYTES, "policy").await?;
        let policy: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        // A record names a policy without settings as the empty object.
        let policy = match policy {
            Value::Null => serde_json::json!({}),
            policy => policy,
        };
        let canonical = canonical_json::to_vec(&policy)
            .with_context(|| format!("{} cannot be hashed", path.display()))?;
        let sha512 = hex::encode(Sha512::digest(canonical));
        let found = named.len();
        for version in versions {
            if version["sha512"].as_str() != Some(&sha512) {
                continue;
            }
            named.push(NamedPolicy {
                file: path.display().to_string(),
                scope: version["scope"].as_str().unwrap_or_default().to_owned(),
                id: version["id"].as_str().map(str::to_owned),
                revision: version["revision"].as_u64(),
            });
        }
        if named.len() == found {
            bail!(
                "the policy in {} did not apply to the request",
                path.display()
            );
        }
    }
    Ok(named)
}

fn print(record: &Record, shared: Option<&str>, json: bool) -> Result<()> {
    let row = &record.row;
    if json {
        let mut output = serde_json::to_value(row)?;
        let (request, response) = record.sides();
        output["gateway_release"] = record.boot.release.as_str().into();
        output["trust_page"] = record.trust_page.as_str().into();
        output["request_verified"] = request.into();
        output["response_verified"] = response.into();
        // Only the record of a Responses stream commits the stream's events.
        if row
            .receipt_commitments
            .as_ref()
            .is_some_and(|commitments| commitments.events.is_some())
        {
            let response = record
                .content
                .as_ref()
                .and_then(|content| content.response.as_ref());
            output["events_verified"] = response
                .is_some_and(|response| response.events.is_some())
                .into();
        }
        if !record.policies.is_empty() {
            output["policies"] = serde_json::to_value(&record.policies)?;
        }
        if let Some(command) = shared {
            output["verify_command"] = command.into();
        }
        out!("{output}")?;
        return Ok(());
    }
    out!("{}", text(record, shared))?;
    Ok(())
}

pub(super) fn text(record: &Record, shared: Option<&str>) -> String {
    let row = &record.row;
    let (request, response) = record.sides();
    let verified = match (request, response) {
        (true, true) => "Record, request and response verified",
        (true, false) => "Record and request verified",
        (false, true) => "Record and response verified",
        (false, false) => "Record verified",
    };
    let mut lines = vec![verified.to_owned()];
    if let Some(id) = &row.request_id {
        lines.push(format!("Request ID: {}", printable(id)));
    }
    lines.extend(record.policies.iter().map(NamedPolicy::line));
    lines.push(format!("Signed: {}", row.sealed_at));
    lines.push(format!("Gateway: {}", row.node_id));
    lines.push(format!("Release: {}", printable(&record.boot.release)));
    lines.push(format!("Boot hash: {}", row.boot_sha512));
    lines.push(format!("Trust page: {}", record.trust_page));
    // Without any content, the command verified all that it was asked to.
    let unverified = (request || response)
        .then(|| super::unverified(request, response, record.shared))
        .flatten();
    super::result(&lines, unverified, shared)
}
