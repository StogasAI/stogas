//! `stogas verify`: receipts, request records, boots, saved evidence and SDK releases, each checked
//! against evidence that Stogas signed. The subcommand names what a file has to be, so a script
//! that checks a receipt never accepts something else that Stogas signed in its place.

mod boot;
mod proof_file;
mod receipt;
mod record;
#[cfg(all(test, feature = "staging"))]
mod tests;

use crate::{
    customer_encryption::refuse_existing,
    evidence_archive::{self, Archive},
    files::{read_bounded_input, read_bounded_text},
    route::Route,
    sdk_release,
};
use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use stogas::{Environment, network::Network};
use stogas_core::{
    MAX_INPUT_BYTES,
    evidence::{BootArchive, Snapshot, Verifier, boot::VerifiedBoot},
    receipt::{self as signed, MAX_BUFFERED_BYTES, ResponseContent, canonical},
};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Verify a saved response and its request against their receipt
    Receipt(receipt::Args),
    /// Verify the record of a request
    Record(record::Args),
    /// Verify a gateway's boot by its hash
    Boot(boot::Args),
    /// Verify saved evidence
    Evidence(EvidenceArgs),
    /// Verify downloaded SDK release files
    Release(ReleaseArgs),
}

#[derive(clap::Args)]
pub struct EvidenceArgs {
    /// The evidence file, or - for standard input
    file: PathBuf,
    #[command(flatten)]
    output: Output,
}

#[derive(clap::Args)]
pub struct ReleaseArgs {
    /// The directory with the release's files
    directory: PathBuf,
    /// Saved evidence, to verify without network access
    #[arg(long, value_name = "FILE")]
    evidence: Option<PathBuf>,
}

/// Which evidence to trust and how to print the result.
#[derive(clap::Args)]
struct Output {
    /// The Stogas environment to trust
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = crate::parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = Environment::Production))]
    environment: Environment,
    /// Print JSON
    #[arg(long)]
    json: bool,
    /// The time to verify at in Unix milliseconds, for tests and audits
    #[arg(long, hide = true)]
    now_unix_ms: Option<i64>,
}

impl Output {
    fn now(&self) -> Result<i64> {
        self.now_unix_ms.map_or_else(wall_clock_ms, Ok)
    }
}

/// Where the evidence of the boot that signed something comes from.
enum Evidence {
    /// Our public archive.
    Public(Network),
    /// The proof itself.
    Included(Archive),
}

/// The boot that signed something, and the archive that shows it.
#[derive(Debug)]
struct SigningBoot {
    verified: VerifiedBoot,
    archive: Archive,
}

#[derive(clap::Args)]
struct Share {
    /// Write a proof that anyone can verify to this file
    #[arg(id = "share", long, value_name = "FILE")]
    file: Option<PathBuf>,
}

impl Share {
    /// Refuses a file that exists, before any work that it would wait for.
    fn refuse_existing(&self) -> Result<()> {
        self.file.as_deref().map_or(Ok(()), refuse_existing)
    }
}

impl Command {
    /// Whether the command connects anywhere.
    pub const fn connects(&self) -> bool {
        match self {
            Self::Receipt(_) | Self::Record(_) | Self::Boot(_) => true,
            Self::Evidence(_) => false,
            Self::Release(args) => args.evidence.is_none(),
        }
    }
}

pub async fn run(command: Command, route: &Route) -> Result<()> {
    match command {
        Command::Receipt(args) => receipt::run(args, route).await,
        Command::Record(args) => record::run(args, route).await,
        Command::Boot(args) => boot::run(&args, route).await,
        Command::Evidence(args) => verify_evidence(&args).await,
        Command::Release(args) => {
            sdk_release::verify_directory(
                &args.directory,
                args.evidence.as_deref(),
                route.network(Environment::Production)?,
            )
            .await
        }
    }
}

async fn verify_evidence(args: &EvidenceArgs) -> Result<()> {
    let bytes = read_bounded_input(&args.file, MAX_INPUT_BYTES, "evidence").await?;
    let now = args.output.now()?;
    let mut verifier = Verifier::stogas(args.output.environment)?;
    let snapshot = verifier.refresh(&bytes, now)?;
    print_evidence(&snapshot, args.output.json, now)
}

fn print_evidence(snapshot: &Snapshot, json: bool, now: i64) -> Result<()> {
    if json {
        let mut summary = snapshot.summary();
        summary["collateral"] = serde_json::json!(snapshot.collateral_summary(now));
        out!("{summary}")?;
        return Ok(());
    }
    let document = snapshot.evidence().document();
    out!("Evidence verified")?;
    out!("Revision: {}", document.revision)?;
    out!("Gateway releases: {}", document.gateways.len())?;
    out!("Catalogs: {}", document.catalogs.len())?;
    Ok(())
}

/// The boot that signed a receipt or a batch of records, by the hash that the receipt or the batch
/// names, appraised against the evidence that was valid when it was logged.
async fn signing_boot(
    boot_sha512: &str,
    evidence: Evidence,
    output: &Output,
    verifier: &Verifier,
) -> Result<SigningBoot> {
    let now = output.now()?;
    let check = |archive: &Archive| {
        let boot = BootArchive::parse(&archive.boot)?;
        anyhow::Ok(verifier.verify_boot_archive(&boot, &archive.evidence, now)?)
    };
    let (boot, archive) = match evidence {
        Evidence::Included(archive) => (check(&archive)?, archive),
        Evidence::Public(network) => {
            evidence_archive::download(output.environment, network, boot_sha512, check).await?
        }
    };
    Ok(SigningBoot {
        verified: boot,
        archive,
    })
}

/// The largest request body that the gateway admits.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

/// A request body as a receipt and a request record commit it: without its `encryption_keys`,
/// which hold the customer's keys.
async fn read_request(path: &Path) -> Result<Value> {
    parse_request(&read_bounded_text(path, MAX_REQUEST_BYTES, "request body").await?)
}

fn parse_request(bytes: &[u8]) -> Result<Value> {
    let mut request =
        canonical::parse_object(bytes).context("the request body cannot be verified")?;
    if let Some(object) = request.as_object_mut() {
        object.remove("encryption_keys");
    }
    Ok(request)
}

/// A response as a receipt and a request record commit it: a JSON body without its `stogas`
/// object, or what a complete saved stream carries.
struct SavedResponse {
    content: ResponseContent,
    /// The `stogas` object, when the response came with a receipt.
    stogas: Option<Vec<u8>>,
}

impl SavedResponse {
    async fn read(path: &Path) -> Result<Self> {
        Self::parse(&read_bounded_text(path, MAX_BUFFERED_BYTES, "response").await?)
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        if is_stream(bytes) {
            let (content, stogas) = match signed::stream_response(bytes) {
                Ok((content, stogas)) => (content, Some(stogas)),
                Err(signed::Error::Failed) => bail!(ERROR_RESPONSE),
                Err(_) => (signed::stream_content(bytes).context(NOT_A_RESPONSE)?, None),
            };
            return Ok(Self {
                content: saved_content(content, bytes),
                stogas,
            });
        }
        let mut response =
            canonical::parse_object(bytes).context("the response cannot be verified")?;
        let stogas = response
            .as_object_mut()
            .and_then(|object| object.remove("stogas"));
        if stogas.is_none() && signed::is_error(&response) {
            bail!(ERROR_RESPONSE);
        }
        Ok(Self {
            content: response.into(),
            stogas: stogas.as_ref().map(serde_json::to_vec).transpose()?,
        })
    }

    /// The salts of the receipt that the response came with, which are those of the request's
    /// record too.
    fn salts(&self) -> Option<signed::Salts> {
        let mut stogas: Value = serde_json::from_slice(self.stogas.as_deref()?).ok()?;
        serde_json::from_value(stogas.get_mut("salts")?.take()).ok()
    }
}

const NOT_A_RESPONSE: &str =
    "the response is neither JSON nor a complete stream. Save a stream up to its last event";
const ERROR_RESPONSE: &str = "the response is an error, which cannot be verified. To verify the request's record, use `stogas verify record <request_id>`";

/// What a saved stream proves. The last event of a Responses stream repeats the whole response, so a
/// file of that event alone proves the response, and nothing about the events before it.
fn saved_content(mut content: ResponseContent, stream: &[u8]) -> ResponseContent {
    let events = stream
        .split(|byte| *byte == b'\n')
        .filter(|line| line.starts_with(b"data:"));
    if events.count() == 1 {
        content.events = None;
    }
    content
}

/// Whether a saved response is a stream: a JSON body starts with its object, and no event of a
/// stream does.
fn is_stream(bytes: &[u8]) -> bool {
    !bytes.trim_ascii_start().starts_with(b"{")
}

/// A path as one word of a command to paste into this platform's shell, quoted only when it
/// needs to be. Windows paths cannot hold a double quote, and POSIX single quotes hold anything
/// but themselves.
fn shell_word(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = |byte: u8| {
        byte.is_ascii_alphanumeric()
            || b"-_./:+".contains(&byte)
            || (cfg!(windows) && byte == b'\\')
    };
    if !text.is_empty() && text.bytes().all(plain) {
        text
    } else if cfg!(windows) {
        format!("\"{text}\"")
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// A clock that reads before 1970 gives no time to check a signature's validity against.
pub fn wall_clock_ms() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .context("this computer's clock is set before 1970. Set the clock and try again")
}

/// How to verify the side of the content that a command did not, or which side a file that --share
/// wrote leaves out.
const fn unverified(request: bool, response: bool, shared: bool) -> Option<&'static str> {
    Some(match (request, response, shared) {
        (true, true, _) => return None,
        (false, true, false) => "To verify the request too, add --request <file>.",
        (true, false, false) => "To verify the response too, add --response <file>.",
        (false, false, false) => {
            "To verify the request and the response too, add --request <file> and --response <file>."
        }
        (false, true, true) => "This file does not include the request.",
        (true, false, true) => "This file does not include the response.",
        (false, false, true) => "This file does not include the request or the response.",
    })
}

/// A result as a person reads it: its lines, then the content that the command did not verify, then
/// the command that verifies the file of --share.
fn result(lines: &[String], unverified: Option<&str>, share: Option<&str>) -> String {
    let mut parts = vec![lines.join("\n")];
    parts.extend(unverified.map(str::to_owned));
    parts.extend(
        share.map(|command| format!("Proof saved. Anyone can verify it with:\n  {command}")),
    );
    parts.join("\n\n")
}
