//! `stogas verify`: receipts, request records, saved evidence and SDK releases, each checked
//! against evidence that Stogas signed. The subcommand names what a file has to be, so a script
//! that checks a receipt never accepts something else that Stogas signed in its place.

mod receipt;
mod record;
#[cfg(all(test, feature = "staging"))]
mod tests;

use crate::{
    evidence_archive::{self, Archive},
    files::{read_bounded_file, read_bounded_input},
    pretty_json,
    route::Route,
    sdk_release,
};
use anyhow::{Context as _, Result};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use stogas::{Environment, network::Network};
use stogas_core::{
    MAX_INPUT_BYTES,
    evidence::{Snapshot, Verifier, boot::VerifiedBoot},
    receipt::{MAX_BUFFERED_BYTES, ResponseContent, canonical, stream_content},
};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Verify a saved response and its request against their receipt
    Receipt(receipt::Args),
    /// Verify the record of a request
    Record(record::Args),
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

/// The evidence of the boot that signed a receipt or a batch of records.
#[derive(clap::Args)]
struct Evidence {
    /// The directory to keep evidence in, which later checks need no network for
    #[arg(id = "evidence", long, value_name = "DIR")]
    directory: Option<PathBuf>,
}

/// The boot that signed something, and the archive that shows it.
#[derive(Debug)]
struct SigningBoot {
    verified: VerifiedBoot,
    sha512: String,
    archive: Archive,
}

/// What a proof for others holds.
#[derive(clap::Args)]
struct Share {
    /// The directory to write a proof in that others can verify
    #[arg(id = "share", long, value_name = "DIR")]
    directory: Option<PathBuf>,
    /// Leave this side out of the shared proof
    #[arg(long, value_enum, value_name = "SIDE", requires = "share")]
    hide: Vec<Side>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum Side {
    Request,
    Response,
}

impl Share {
    fn reveals(&self, side: Side) -> bool {
        !self.hide.contains(&side)
    }
}

impl Command {
    /// Whether the command connects anywhere.
    pub const fn connects(&self) -> bool {
        match self {
            Self::Receipt(_) | Self::Record(_) => true,
            Self::Evidence(_) => false,
            Self::Release(args) => args.evidence.is_none(),
        }
    }
}

pub async fn run(command: Command, route: &Route) -> Result<()> {
    match command {
        Command::Receipt(args) => receipt::run(args, route).await,
        Command::Record(args) => record::run(args, route).await,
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
    out!("Verified evidence revision {}", document.revision)?;
    out!("  gateway releases: {}", document.gateways.len())?;
    out!("  catalogs: {}", document.catalogs.len())?;
    Ok(())
}

/// The boot that signed a receipt or a batch of records, by the hash that the receipt or the batch
/// names: from the directory that keeps its evidence, or else downloaded, and appraised against
/// that evidence. The directory keeps what was downloaded and verified.
async fn signing_boot(
    boot_sha512: &str,
    evidence: &Evidence,
    output: &Output,
    verifier: &Verifier,
    network: Network,
) -> Result<SigningBoot> {
    let kept = match &evidence.directory {
        Some(directory) => Archive::read(directory, boot_sha512).await?,
        None => None,
    };
    let (archive, unsaved) = match kept {
        Some(archive) => (archive, None),
        None => (
            evidence_archive::download(output.environment, network, boot_sha512).await?,
            evidence.directory.as_deref(),
        ),
    };
    let boot = verifier.verify_boot_archive(&archive.boot, &archive.evidence, output.now()?)?;
    if let Some(directory) = unsaved {
        archive.save(directory, boot_sha512).await?;
    }
    Ok(SigningBoot {
        verified: boot,
        sha512: boot_sha512.to_owned(),
        archive,
    })
}

/// The largest request body that the gateway admits.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

/// A request body as a receipt and a request record commit it: without its `encryption_keys`,
/// which hold the customer's keys.
async fn read_request(path: &Path) -> Result<Value> {
    let bytes = read_bounded_file(path, MAX_REQUEST_BYTES, "request body").await?;
    let mut request = canonical::parse_object(json_text(&bytes))
        .context("the request body is not JSON that a receipt can sign")?;
    if let Some(object) = request.as_object_mut() {
        object.remove("encryption_keys");
    }
    Ok(request)
}

/// A response as a receipt and a request record commit it: a JSON body without its `stogas`
/// object, or what a complete saved stream carries.
async fn read_response(path: &Path) -> Result<ResponseContent> {
    let bytes = read_bounded_file(path, MAX_BUFFERED_BYTES, "response").await?;
    if is_stream(&bytes) {
        let content = stream_content(&bytes).context(NOT_A_RESPONSE)?;
        return Ok(saved_content(content, &bytes));
    }
    let mut response = parse_response(&bytes)?;
    if let Some(object) = response.as_object_mut() {
        object.remove("stogas");
    }
    Ok(response.into())
}

fn parse_response(bytes: &[u8]) -> Result<Value> {
    canonical::parse_object(json_text(bytes))
        .context("the response is not JSON that a receipt can sign")
}

const NOT_A_RESPONSE: &str = "the response is neither JSON nor a complete saved stream";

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
    json_text(bytes)
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(&b'{')
}

/// Some Windows tools start UTF-8 with a byte order mark, which JSON does not allow.
fn json_text(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

/// The files of a proof for others, and the command that verifies them.
struct Shared {
    directory: PathBuf,
    command: Vec<String>,
}

impl Shared {
    /// Starts the proof of something that the subcommand `kind` verifies.
    async fn create(kind: &str, directory: &Path) -> Result<Self> {
        tokio::fs::create_dir_all(directory)
            .await
            .with_context(|| format!("could not create {}", directory.display()))?;
        Ok(Self {
            directory: directory.to_owned(),
            command: ["stogas", "verify", kind].map(str::to_owned).to_vec(),
        })
    }

    /// Writes a file that the command takes as `option`, or without one as what it verifies.
    async fn write(&mut self, option: Option<&str>, name: &str, bytes: &[u8]) -> Result<()> {
        let path = self.directory.join(name);
        tokio::fs::write(&path, bytes)
            .await
            .with_context(|| format!("could not write {}", path.display()))?;
        self.command.extend(option.map(str::to_owned));
        self.command.push(shell_word(&path));
        Ok(())
    }

    async fn write_json(&mut self, option: Option<&str>, name: &str, value: &Value) -> Result<()> {
        self.write(option, name, &pretty_json(value)?).await
    }

    /// Writes the evidence of the boot that signed what the proof shows, so that the command
    /// needs no network.
    async fn write_evidence(&mut self, boot: &SigningBoot) -> Result<()> {
        let directory = self.directory.join("evidence");
        boot.archive.save(&directory, &boot.sha512).await?;
        self.command
            .extend(["--evidence".to_owned(), shell_word(&directory)]);
        Ok(())
    }

    /// The command that verifies the files. The recipient's CLI trusts production unless the
    /// command names another environment.
    fn command(mut self, environment: Environment) -> Result<String> {
        if environment != Environment::Production {
            let name = serde_json::to_value(environment)?;
            let name = name.as_str().context("the environment has no name")?;
            self.command.push(format!("--environment {name}"));
        }
        Ok(self.command.join(" "))
    }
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
        .context("this computer's clock is set before 1970; set it and run the command again")
}

/// Says whether the command checked a side of the content against its commitment in `holder`, which
/// is a receipt or a record.
fn side_line(side: &str, verified: bool, holder: &str) -> String {
    let (matches, its) = match side {
        "events" => ("match", "their"),
        _ => ("matches", "its"),
    };
    if verified {
        format!("  {side}: {matches} the {holder}")
    } else {
        format!("  {side}: not checked; the {holder} holds only {its} commitment")
    }
}

fn print_shared(command: Option<&str>) -> Result<()> {
    if let Some(command) = command {
        out!("Proof written. Anyone can verify it with:")?;
        out!("  {command}")?;
    }
    Ok(())
}
