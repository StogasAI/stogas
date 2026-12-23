/// Writes a line to standard output. Unlike `println!`, it returns the error when a reader such as
/// `head` has stopped reading, so the command can end quietly instead of panicking.
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        writeln!(std::io::stdout(), $($arg)*)
    }};
}

/// Returns a mistake in how the command was called, such as options that conflict. The CLI exits
/// with 2 for it, as for the argument errors that clap finds, so a script can tell it from a check
/// or request that failed, which exits with 1.
macro_rules! usage {
    ($($arg:tt)*) => {
        return Err(crate::Usage::error(format!($($arg)*)))
    };
}

mod account;
mod altcha;
mod api;
mod byok;
mod cards;
mod cloud_credentials;
mod credentials;
mod customer_encryption;
mod dashboard;
mod encryption_key;
mod evidence_archive;
mod organizations;
mod policy;
mod policy_check;
mod proof_key;
mod route;
mod sdk_release;
mod sign_in;
mod topup;
mod workload;

use anyhow::{Context, Result, bail};
use clap::{
    Args, Parser, Subcommand,
    builder::{BoolishValueParser, PossibleValuesParser, TypedValueParser},
    error::ErrorKind,
};
use http::Method;
use route::Route;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use stogas::{Environment, SecurityMode, network::Network};
use stogas_core::{
    MAX_INPUT_BYTES,
    evidence::{MAX_ARCHIVE_BYTES, Verifier, boot::VerifiedBoot},
    log_batch,
    receipt::{self, VerifiedReceipt},
};
use tokio::io::AsyncReadExt as _;

/// The heading of the options that every command takes, which help lists apart from a command's
/// own options.
const CONNECTION: &str = "Connection";

#[derive(Parser)]
#[command(name = "stogas", version, about)]
struct Cli {
    /// Connect through Tor.
    ///
    /// --tor finds the tor service on port 9050, or else Tor Browser on 9150, and --tor=9150 takes
    /// a port or address. Each run gets its own Tor circuits, and reaches the gateway and the
    /// dashboard at the onion addresses that verified evidence names. Evidence that names none
    /// leaves connections to a Tor exit, as Tor Browser reaches a site without one.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_TOR",
        value_name = "PORT",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "on",
        value_parser = route::parse_tor
    )]
    tor: Option<route::Tor>,
    /// A proxy for every connection.
    ///
    /// Give SOCKS5 as `socks5h://host:port`, or HTTP as `http://host:port`, with an optional
    /// `username:password@`. Without --tor or --proxy, the CLI takes `https_proxy`,
    /// `HTTPS_PROXY`, `all_proxy` or `ALL_PROXY`, except for the hosts that `no_proxy` or
    /// `NO_PROXY` names.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_PROXY",
        value_name = "URL"
    )]
    proxy: Option<String>,
    /// Reach the gateway and the dashboard at their onion addresses.
    ///
    /// Connections go through the proxy to the onion addresses that verified evidence names, or
    /// through the proxy's exit where evidence names none. --tor turns this on.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_ONION",
        value_parser = BoolishValueParser::new()
    )]
    onion: bool,
    /// How a command reaches a gateway.
    ///
    /// `tls` ends TLS inside the attested gateway, and `e2ee` encrypts each request to it over
    /// HTTPS, which passes a proxy that inspects TLS.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_SECURITY",
        value_parser = security_parser(),
        default_value = "tls"
    )]
    security: SecurityMode,
    /// A key exchange of the security mode, when not its default.
    ///
    /// The default of `tls` combines ML-KEM-1024 with P-384, and that of `e2ee` adds X448,
    /// FrodoKEM-1344 and sntrup1277, so a session stays private while any of the five holds.
    /// Where rules allow only NIST's algorithms, use `mlkem1024-p384` with `e2ee`. Where they
    /// require CNSA 2.0, use `mlkem1024` with either mode.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_KEY_EXCHANGE",
        value_parser = key_exchange_parser()
    )]
    key_exchange: Option<stogas::KeyExchange>,
    /// A JSON file of your own requirements for every gateway's hardware report.
    ///
    /// They apply on top of what signed evidence requires, such as launch measurements,
    /// processors or a firmware minimum.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_REQUIREMENTS",
        value_name = "FILE"
    )]
    requirements: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// The options that say how a command reaches a gateway and what it requires of one.
const GATEWAY_OPTIONS: [(&str, &str); 3] = [
    ("security", "--security"),
    ("key_exchange", "--key-exchange"),
    ("requirements", "--requirements"),
];

/// A command that verifies no gateway would accept these options and check nothing with them.
fn refuse_unused_gateway_options(matches: &clap::ArgMatches, command: &Command) -> Result<()> {
    if !command.verifies_gateway()
        && let Some((_, option)) = GATEWAY_OPTIONS.iter().find(|(id, _)| typed(matches, id))
    {
        usage!(
            "{option} applies to the commands that verify a gateway: probe, serve, byok check, \
             policy edit, policy set and encrypt --policy"
        );
    }
    Ok(())
}

/// Whether the command line gives the option, before or after a subcommand. An environment
/// variable sets an option for every command, so only a typed one can be out of place.
fn typed(matches: &clap::ArgMatches, id: &str) -> bool {
    matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine)
        || matches
            .subcommand()
            .is_some_and(|(_, command)| typed(command, id))
}

/// A release build knows production alone and has no `--environment`.
#[cfg(feature = "staging")]
fn parse_environment(value: &str) -> Result<stogas::Environment, String> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|_| "environment is unsupported by this build".into())
}

fn security_parser() -> impl TypedValueParser<Value = SecurityMode> {
    PossibleValuesParser::new(["tls", "e2ee"]).map(|value| match value.as_str() {
        "tls" => SecurityMode::Tls,
        _ => SecurityMode::E2ee,
    })
}

fn key_exchange_parser() -> impl TypedValueParser<Value = stogas::KeyExchange> {
    PossibleValuesParser::new(stogas::KeyExchange::ALL.map(stogas::KeyExchange::name)).map(
        |value| {
            value
                .parse()
                .expect("clap accepts only the names of key exchanges")
        },
    )
}

fn method_parser() -> impl TypedValueParser<Value = Method> {
    PossibleValuesParser::new(["GET", "POST", "PUT", "PATCH", "DELETE"]).map(|value| {
        match value.to_ascii_uppercase().as_str() {
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "PATCH" => Method::PATCH,
            "DELETE" => Method::DELETE,
            _ => Method::GET,
        }
    })
}

#[derive(Subcommand)]
enum Command {
    /// Create an account and sign this machine in.
    ///
    /// The command prints the account's password, which nobody can recover.
    Register,
    /// Sign this machine in.
    ///
    /// Enter your password, and then the code from your authenticator app if your account has one.
    /// Press Enter instead of the password to sign in with a browser, which a passkey and single
    /// sign-on need. The command saves an access token for all your organizations, and names those
    /// that refuse it.
    Login(account::Login),
    /// Sign this machine out and delete its access token.
    Logout,
    /// List your organizations and whether this machine is signed in to each.
    Organizations(organizations::Args),
    /// Print an access token for this workload.
    ///
    /// The API key that --api-key-id names must trust the workload's platform token.
    Token(workload::Args),
    /// Send a request to the dashboard API and print the response.
    Api(api::Args),
    /// Add credit with a cryptocurrency or card payment.
    Topup(topup::Args),
    /// Manage the saved cards and automatic reload.
    Cards {
        #[command(subcommand)]
        command: cards::Command,
    },
    /// Read or change a saved policy.
    Policy {
        #[command(subcommand)]
        command: policy::Command,
    },
    /// Check a provider credential.
    Byok {
        #[command(subcommand)]
        command: ByokCommand,
    },
    /// Verify downloaded SDK release files.
    ///
    /// The command checks the build proofs of GitHub and GitLab and the Stogas signature.
    /// Sigstore's keys come from current production evidence, or from saved evidence.
    VerifyRelease {
        /// The directory with the downloaded files.
        ///
        /// It holds the files to check and the release's manifest, qualification, attestation
        /// and signature files, and nothing else.
        directory: PathBuf,
        /// Saved evidence/latest.json to take Sigstore's keys from without a network request.
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
    /// Verify a gateway without a provider call.
    ///
    /// The command checks fresh session verification and gateway admission.
    Probe {
        /// The Stogas environment whose signed evidence to trust.
        #[cfg_attr(
            feature = "staging",
            arg(long, default_value = "prod", value_parser = parse_environment)
        )]
        #[cfg_attr(not(feature = "staging"), arg(skip = stogas::Environment::Production))]
        environment: stogas::Environment,
        /// Optional HTTPS API origin; the environment's evidence roots remain fixed.
        #[arg(long)]
        upstream: Option<String>,
        /// Total evidence, session setup and response deadline in milliseconds. By default 8000,
        /// or four times that through a proxy.
        #[arg(long)]
        timeout_ms: Option<u32>,
    },
    /// Manage organization encryption keys.
    ///
    /// Keep them in files or this system's keychain.
    EncryptionKey {
        #[command(subcommand)]
        command: encryption_key::Command,
    },
    /// Encrypt parts of a policy or a provider credential.
    ///
    /// Encryption runs on this machine. A policy's parts are encrypted only after the gateway
    /// checks the plugins that hold them, which needs you signed in. Only the gateway sees them,
    /// over a verified connection.
    Encrypt(encryption_key::EncryptArgs),
    /// Verify saved evidence without network access.
    Verify(VerifyArgs),
    /// Save the evidence that a receipt names.
    ///
    /// The command saves the archived boot and evidence, for checks without network access.
    DownloadEvidence {
        /// The receipt's `boot_sha256`.
        #[arg(long)]
        boot: String,
        /// The Stogas environment whose signed evidence to trust.
        #[cfg_attr(
            feature = "staging",
            arg(long, default_value = "prod", value_parser = parse_environment)
        )]
        #[cfg_attr(not(feature = "staging"), arg(skip = stogas::Environment::Production))]
        environment: stogas::Environment,
        /// Directory for `boot.json` and `evidence.json`.
        #[arg(long, default_value = ".")]
        output: PathBuf,
    },
    /// Create a proof key for request records.
    ///
    /// Requests send it as `Stogas-Proof-Key`, so that their records prove their content without
    /// receipts.
    ProofKey {
        #[command(subcommand)]
        command: proof_key::Command,
    },
    /// Verify a receipt or a request record.
    ///
    /// The command checks it against the archived evidence of the boot that signed it. With
    /// --share, it writes a proof for others with only the sides you choose.
    Proof(ProofArgs),
    /// Run the verified loopback proxy.
    Serve(ServeArgs),
    /// Print a shell's completion script.
    ///
    /// The script completes commands and options on Tab. Load it when the shell starts, such as
    /// `source <(stogas completion bash)` in ~/.bashrc, `source <(stogas completion zsh)` in
    /// ~/.zshrc or `stogas completion fish > ~/.config/fish/completions/stogas.fish`.
    Completion { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
enum ByokCommand {
    /// Check a credential with its provider, as Check on the dashboard does.
    ///
    /// The gateway, which alone can open a customer-encrypted credential, checks it with the key
    /// that you give.
    Check(byok::CheckArgs),
}

#[derive(Args)]
struct VerifyArgs {
    /// Evidence path, or `-` for stdin.
    evidence: PathBuf,
    /// The Stogas environment whose signed evidence to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = stogas::Environment::Production))]
    environment: stogas::Environment,
    /// Emit stable JSON.
    #[arg(long)]
    json: bool,
    /// Exact Unix time in milliseconds, for tests and auditing only.
    #[arg(long, hide = true)]
    now_unix_ms: Option<i64>,
}

#[derive(Args)]
struct ProofArgs {
    /// The final Stogas metadata on its own, as --share writes it, or a request record's proof.
    ///
    /// With metadata, --response holds the response JSON, with or without it, and may be left
    /// out to check only the rest. A record's proof stands alone, or checks --request and
    /// --response with --proof-key-file or --salts.
    #[arg(long)]
    proof: Option<PathBuf>,
    /// The ID of a request that you can read in Analytics.
    ///
    /// The command reads the proof of its record from the dashboard API, which needs `stogas
    /// login`, and verifies it. With --share, it also saves the proof for others to check.
    #[arg(long, value_parser = parse_request_id, conflicts_with = "proof")]
    request_id: Option<String>,
    /// The organization of --request-id; without it, the one that `STOGAS_ORG` names, or else
    /// the first organization you joined.
    // clap drops `requires` when a present argument conflicts with the required one, so this
    // names the same conflicts.
    #[arg(
        long,
        requires = "request_id",
        value_parser = topup::parse_organization,
        conflicts_with_all = ["proof", "record"]
    )]
    organization: Option<String>,
    /// The file with the proof key that the request sent as `Stogas-Proof-Key`.
    ///
    /// With --request-id or a record's proof, the command checks --request and --response against
    /// the commitments in the record, under the salts that the key gives the request.
    #[arg(long, value_name = "FILE", conflicts_with = "salts")]
    proof_key_file: Option<PathBuf>,
    /// The salts that a shared record's proof comes with, as --share writes them.
    ///
    /// The command checks --request and --response against the commitments in the record under
    /// them.
    #[arg(long, value_name = "FILE")]
    salts: Option<PathBuf>,
    /// Read --response as a complete SSE stream, including its metadata and terminal event.
    #[arg(long)]
    stream: bool,
    /// The request body sent to the inference endpoint. Without it the request stays
    /// unchecked.
    #[arg(long)]
    request: Option<PathBuf>,
    /// Buffered JSON with its metadata, a complete SSE stream, or with --proof the response
    /// JSON alone.
    #[arg(long, required_unless_present_any = ["proof", "request_id"])]
    response: Option<PathBuf>,
    /// After verifying, write a proof for others into this directory.
    ///
    /// The directory gets metadata.json and each side it proves, or with --request-id the
    /// record's proof, and with --proof-key-file the salts and each side it checks. Anyone can
    /// check them with the command this prints.
    #[arg(long)]
    share: Option<PathBuf>,
    /// Leave this side out of the shared proof. Its commitment then reveals nothing about it.
    #[arg(long, value_enum, requires = "share")]
    hide: Vec<ProofSide>,
    /// The proof of the request's record, as --request-id with --share saves it.
    ///
    /// The command checks it after the receipt, and requires that it is the record of the receipt's
    /// request.
    #[arg(long, value_name = "FILE", conflicts_with = "request_id")]
    record: Option<PathBuf>,
    /// A policy file that the record must name among the policies that applied.
    ///
    /// Repeat it for each file. A record names a policy by a hash of its content, so the check
    /// fails unless a policy of the request had exactly the file's settings. `stogas policy get`
    /// prints a saved policy.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["stream", "request", "response", "hide"]
    )]
    policy: Vec<PathBuf>,
    /// Saved evidence identified by the boot archive. Without --evidence and --boot, the
    /// command downloads both.
    #[arg(long, requires = "boot")]
    evidence: Option<PathBuf>,
    /// Saved boot archive containing its quote, inclusion and evidence digest.
    #[arg(long, requires = "evidence")]
    boot: Option<PathBuf>,
    /// The Stogas environment whose signed evidence to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = stogas::Environment::Production))]
    environment: stogas::Environment,
    /// Emit stable JSON with the commitments and which sides were checked.
    #[arg(long)]
    json: bool,
    /// Exact appraisal time in milliseconds, for tests and historical audits only.
    #[arg(long, hide = true)]
    now_unix_ms: Option<i64>,
}

impl ProofArgs {
    /// Whether --proof-key-file or --salts gives the salts to check a record's content with.
    const fn checks_record_content(&self) -> bool {
        self.proof_key_file.is_some() || self.salts.is_some()
    }

    /// Refuses combinations that no check uses, before anything is read.
    fn check(&self) -> Result<()> {
        if self.stream && self.response.is_none() {
            usage!("--stream reads --response as a saved stream, so it needs --response");
        }
        if self.request_id.is_some() {
            self.check_record_content()?;
        }
        Ok(())
    }

    /// Refuses content without salts to check it against a record with, and salts without
    /// content.
    fn check_record_content(&self) -> Result<()> {
        let content = self.request.is_some() || self.response.is_some();
        if content && !self.checks_record_content() {
            usage!("--request and --response check a record only with --proof-key-file or --salts");
        }
        if !content && self.checks_record_content() {
            usage!("--proof-key-file and --salts check --request or --response against the record");
        }
        Ok(())
    }
}

fn parse_request_id(value: &str) -> Result<String, String> {
    topup::uuid(value)
        .ok_or_else(|| "a request ID is a UUID, as the request's page shows it".into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum ProofSide {
    Request,
    Response,
}

#[derive(Args)]
struct ServeArgs {
    /// The Stogas environment whose signed evidence to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = stogas::Environment::Production))]
    environment: stogas::Environment,
    /// Optional HTTPS API origin; the environment's evidence roots remain fixed.
    #[arg(long)]
    upstream: Option<String>,
    /// The loopback address and port to listen on.
    ///
    /// Port 0 takes any free port.
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
    /// How many connections share the requests.
    ///
    /// Each stays on the gateway that it reached, so more of them spread a heavy load over more
    /// gateways. This is no limit: the endpoint opens further connections by itself when requests
    /// need them.
    #[arg(long, default_value_t = 1)]
    connections: usize,
    /// Let only this web origin call the endpoint. By default, any page with the printed URL can.
    #[arg(long)]
    browser_origin: Option<String>,
    /// Close when the parent closes stdin; intended for supervised child processes.
    #[arg(long)]
    exit_on_stdin_close: bool,
    /// Print the URLs as one JSON object, for a program that starts the endpoint and reads them.
    #[arg(long)]
    json: bool,
    /// Send the key saved under this label with each request, from the organization of the API
    /// key that the request sends.
    ///
    /// `stogas encryption-key` saves keys. A request that sends its own `encryption_keys` keeps
    /// them. Repeat it for more keys.
    #[arg(long, value_name = "LABEL", value_parser = encryption_key::parse_label)]
    encryption_key: Vec<String>,
    /// Send the key in this file under this label with each request.
    ///
    /// It works as --encryption-key does for a saved key. Repeat it for more keys.
    #[arg(long, value_name = "LABEL=FILE", value_parser = encryption_key::parse_label_file)]
    encryption_key_file: Vec<(String, PathBuf)>,
    /// Send the proof key in this file with each inference request.
    ///
    /// It goes as `Stogas-Proof-Key` with each request that sends none, so that the request's
    /// record proves its content without its receipt.
    #[arg(long, value_name = "FILE")]
    proof_key_file: Option<PathBuf>,
    /// With --api-key-id, send a workload's access token with every request in place of the
    /// client's API key, and renew it before it expires.
    #[command(flatten)]
    workload: workload::Options,
}

fn main() -> Result<()> {
    let matches = <Cli as clap::CommandFactory>::command().get_matches();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(Box::pin(run(&matches)));
    // Dropping the runtime would wait for every blocking task, such as an address lookup that the
    // system resolver still holds after a deadline gave up on it, so the command would end, and
    // print its error, only when the lookup does.
    runtime.shutdown_background();
    match result {
        Err(error) if reader_stopped(&error) => Ok(()),
        Err(error) => match error.downcast::<Usage>() {
            Ok(Usage(message)) => {
                let mut cli = <Cli as clap::CommandFactory>::command();
                cli.build();
                let mut command = used(&cli, &matches);
                clap::Error::raw(ErrorKind::ArgumentConflict, message)
                    .format(&mut command)
                    .exit()
            }
            Err(error) => bail!(explain(&error)),
        },
        result => result,
    }
}

/// Whether a reader of standard output, such as `head`, stopped reading because it has all that it
/// wanted. A connection that broke fails with the same kind of error, but as the cause of another.
fn reader_stopped(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::BrokenPipe)
}

/// An error and its causes in one line. The SDK's errors name their causes themselves, so one that
/// the line already names is left out.
fn explain(error: &anyhow::Error) -> String {
    let mut line = error.to_string();
    for cause in error.chain().skip(1).map(ToString::to_string) {
        if !line.contains(&cause) {
            line = format!("{line}: {cause}");
        }
    }
    line
}

/// A mistake in how the command was called. See `usage!`.
#[derive(Debug)]
struct Usage(String);

impl Usage {
    fn error(message: String) -> anyhow::Error {
        anyhow::Error::new(Self(message))
    }
}

impl std::fmt::Display for Usage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// The command that ran, so that a usage mistake shows its usage line.
fn used(command: &clap::Command, matches: &clap::ArgMatches) -> clap::Command {
    match matches
        .subcommand()
        .and_then(|(name, matches)| Some((command.find_subcommand(name)?, matches)))
    {
        Some((subcommand, matches)) => used(subcommand, matches),
        None => command.clone(),
    }
}

impl Command {
    /// Whether the command verifies a gateway and sends it something, so the options that say
    /// how to reach a gateway and what to require of it apply.
    const fn verifies_gateway(&self) -> bool {
        match self {
            Self::Probe { .. } | Self::Serve(_) | Self::Byok { .. } => true,
            Self::Policy { command } => command.checks(),
            Self::Encrypt(args) => args.checks(),
            _ => false,
        }
    }

    /// Whether the command connects anywhere.
    const fn connects(&self) -> bool {
        match self {
            Self::Encrypt(args) => args.checks(),
            Self::EncryptionKey { .. }
            | Self::ProofKey { .. }
            | Self::Verify(_)
            | Self::Completion { .. } => false,
            Self::VerifyRelease { evidence, .. } => evidence.is_none(),
            // --request-id reads the proof from the dashboard even when the evidence is local.
            Self::Proof(args) => args.evidence.is_none() || args.request_id.is_some(),
            _ => true,
        }
    }
}

/// The route of a command that connects, and a direct one for the others, which never look for
/// Tor or a proxy.
async fn choose_route(
    command: &Command,
    tor: Option<&route::Tor>,
    proxy: Option<&str>,
    onion: bool,
) -> Result<Route> {
    if !command.connects() {
        return Ok(Route::default());
    }
    route::resolve(tor, proxy, onion, |name| std::env::var(name).ok()).await
}

async fn run(matches: &clap::ArgMatches) -> Result<()> {
    let Cli {
        tor,
        proxy,
        onion,
        security,
        key_exchange,
        requirements,
        command,
    } = <Cli as clap::FromArgMatches>::from_arg_matches(matches)
        .unwrap_or_else(|error| error.exit());
    refuse_unused_gateway_options(matches, &command)?;
    let requirements = match requirements {
        Some(file) => Some(read_requirements(&file).await?),
        None => None,
    };
    let route = choose_route(&command, tor.as_ref(), proxy.as_deref(), onion).await?;
    let gateway = || stogas::TransportOptions {
        requirements: requirements.clone(),
        ..route.gateway(security, key_exchange)
    };
    let network = |environment| route.network(environment);
    // The dashboard serves production accounts.
    let dashboard = || network(Environment::Production);
    match command {
        Command::Register => account::register_account(&dashboard()?).await?,
        Command::Login(args) => account::login(args, &dashboard()?, route.onion).await?,
        Command::Logout => account::logout(&dashboard()?).await?,
        Command::Organizations(args) => organizations::run(&args, &dashboard()?).await?,
        Command::Token(args) => workload::run(args, dashboard()?).await?,
        Command::Api(args) => api::run(args, &dashboard()?).await?,
        Command::Topup(args) => topup::run(args, &dashboard()?, route.onion).await?,
        Command::Cards { command } => cards::run(command, &dashboard()?).await?,
        Command::Policy { command } => {
            policy::run(command, &dashboard()?, gateway()).await?;
        }
        Command::Byok {
            command: ByokCommand::Check(args),
        } => byok::run(args, &dashboard()?, gateway()).await?,
        Command::VerifyRelease {
            directory,
            evidence,
        } => {
            sdk_release::verify_directory(
                &directory,
                evidence.as_deref(),
                network(Environment::Production)?,
            )
            .await?;
        }
        Command::Probe {
            environment,
            upstream,
            timeout_ms,
        } => {
            run_probe(
                environment,
                upstream,
                security,
                key_exchange,
                timeout_ms,
                &route,
                requirements,
            )
            .await?;
        }
        Command::EncryptionKey { command } => encryption_key::run(command).await?,
        Command::ProofKey { command } => proof_key::run(command)?,
        Command::Encrypt(args) => {
            encryption_key::encrypt(args, &dashboard()?, gateway()).await?;
        }
        Command::Verify(args) => run_verify(args).await?,
        Command::DownloadEvidence {
            boot,
            environment,
            output,
        } => download_evidence(environment, network(environment)?, &boot, &output).await?,
        Command::Proof(args) => {
            args.check()?;
            let content = RecordContent::read(&args).await?;
            let fetched = match &args.request_id {
                Some(id) => Some(fetch_log_proof(&args, id, &dashboard()?).await?),
                None => None,
            };
            let network = network(args.environment)?;
            run_proof(&args, fetched, content, network).await?;
        }
        Command::Serve(args) => {
            run_serve(args, security, key_exchange, route, requirements).await?;
        }
        Command::Completion { shell } => {
            let mut cli = <Cli as clap::CommandFactory>::command();
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut cli, "stogas", &mut script);
            std::io::Write::write_all(&mut std::io::stdout(), &script)?;
        }
    }
    Ok(())
}

async fn download_evidence(
    environment: Environment,
    network: Network,
    boot: &str,
    output: &Path,
) -> Result<()> {
    let archive = evidence_archive::download(environment, network, boot).await?;
    for (name, bytes) in [
        ("boot.json", archive.boot),
        ("evidence.json", archive.evidence),
    ] {
        let path = output.join(name);
        tokio::fs::write(&path, bytes)
            .await
            .with_context(|| format!("could not write {}", path.display()))?;
    }
    Ok(())
}

async fn run_probe(
    environment: Environment,
    upstream: Option<String>,
    security: SecurityMode,
    key_exchange: Option<stogas::KeyExchange>,
    timeout_ms: Option<u32>,
    route: &Route,
    requirements: Option<stogas::Requirements>,
) -> Result<()> {
    let timeout = match timeout_ms {
        Some(milliseconds) => Duration::from_millis(u64::from(milliseconds)),
        None => route.network(environment)?.patient(Duration::from_secs(8)),
    };
    let report = stogas::probe::check(
        &stogas::TransportOptions {
            environment,
            security,
            key_exchange,
            base_url: upstream,
            connections: 1,
            proxy: route.proxy.clone(),
            onion: route.onion,
            no_proxy: route.no_proxy.clone(),
            encryption_keys: stogas::EncryptionKeys::default(),
            requirements,
            workload_identity: None,
        },
        timeout,
    )
    .await?;
    out!("{}", serde_json::to_string(&report)?)?;
    if !report.ready {
        std::process::exit(1);
    }
    Ok(())
}

async fn read_requirements(file: &Path) -> Result<stogas::Requirements> {
    let bytes = tokio::fs::read(file)
        .await
        .with_context(|| format!("could not read {}", file.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a requirements file", file.display()))
}

async fn run_proof(
    args: &ProofArgs,
    fetched: Option<Vec<u8>>,
    content: Option<RecordContent>,
    network: Network,
) -> Result<()> {
    let verifier = Verifier::stogas(args.environment)?;
    if let Some(bytes) = fetched {
        let (record, shared) =
            verify_fetched_log_proof(args, &bytes, content, &verifier, network).await?;
        return print_log_row_output(&record, shared.as_deref(), args.json);
    }
    if let Some(proof) = read_log_proof(args).await? {
        let record = verify_log_proof(args, &proof, content, &verifier, network).await?;
        return print_log_row_output(&record, None, args.json);
    }
    if !args.policy.is_empty() {
        usage!("--policy needs a request record: pass --request-id or the record's proof");
    }
    if content.is_some() {
        usage!(
            "--proof-key-file and --salts check a request record: pass --request-id or the record's proof"
        );
    }
    let proof = verify_proof_files(args, &verifier, network.clone()).await?;
    let record = match &args.record {
        Some(path) => Some(verify_receipt_record(args, path, &proof, &verifier, network).await?),
        None => None,
    };
    let shared = match &args.share {
        Some(directory) => Some(share_proof(&proof, args, directory).await?),
        None => None,
    };
    print_proof_output(
        &proof.verified,
        record.as_ref(),
        shared.as_deref(),
        args.json,
    )
}

/// Verifies the record's proof in `path`, and requires that it is the record of the receipt's
/// request.
async fn verify_receipt_record(
    input: &ProofArgs,
    path: &Path,
    receipt: &VerifiedProof,
    verifier: &Verifier,
    network: Network,
) -> Result<log_batch::VerifiedRow> {
    let bytes = read_bounded_file(path, log_batch::MAX_PROOF_BYTES, "record's proof").await?;
    let proof = log_batch::Proof::parse(&bytes).context("the record's proof is malformed")?;
    let row = verify_log_proof(input, &proof, None, verifier, network)
        .await?
        .row;
    let request_id = receipt
        .metadata
        .get("request_id")
        .and_then(|id| id.as_str());
    if !request_id.is_some_and(|id| row.is_record_of(id, &receipt.verified)) {
        bail!("the receipt does not match this request");
    }
    Ok(row)
}

async fn run_verify(input: VerifyArgs) -> Result<()> {
    let bytes = read_bounded_input(&input.evidence, MAX_INPUT_BYTES, "evidence").await?;
    let mut verifier = stogas_core::evidence::Verifier::stogas(input.environment)?;
    let now = match input.now_unix_ms {
        Some(now) => now,
        None => wall_clock_ms()?,
    };
    let output = verifier.refresh(&bytes, now)?;
    print_output(&output, input.json, now)
}

async fn run_serve(
    input: ServeArgs,
    security: SecurityMode,
    key_exchange: Option<stogas::KeyExchange>,
    route: Route,
    requirements: Option<stogas::Requirements>,
) -> Result<()> {
    let mut keys = std::collections::BTreeMap::new();
    for (label, path) in input.encryption_key_file {
        if input.encryption_key.contains(&label) {
            usage!("--encryption-key and --encryption-key-file both set a key for {label}");
        }
        let key = customer_encryption::read_key(&path)?;
        if keys.insert(label.clone(), key).is_some() {
            usage!("--encryption-key-file sets a key for {label} twice");
        }
    }
    let workload_identity = input.workload.identity()?;
    if !input.encryption_key.is_empty() && workload_identity.is_some() {
        usage!(
            "--encryption-key sends the keys of the organization whose API key a request sends, and --api-key-id replaces that key; give the keys with --encryption-key-file"
        );
    }
    let saved_keys = (!input.encryption_key.is_empty()).then(|| {
        let labels = Arc::new(input.encryption_key);
        stogas::SavedKeys::new(move |organization| {
            let labels = Arc::clone(&labels);
            async move { encryption_key::saved_keys(&organization, &labels).await }
        })
    });
    // Each renewal reads the platform's token again, and standard input holds it once.
    if workload_identity
        .as_ref()
        .and_then(|identity| identity.identity_token_file.as_deref())
        .is_some_and(|file| file.as_os_str() == "-")
    {
        usage!(
            "--identity-token-file must name a file, not -, because serve reads it again to renew its access token"
        );
    }
    let proof_key = input
        .proof_key_file
        .as_deref()
        .map(proof_key::read)
        .transpose()?;
    let shutdown = shutdown_signal(input.exit_on_stdin_close)?;
    stogas::serve(
        stogas::ServeOptions {
            transport: stogas::TransportOptions {
                environment: input.environment,
                security,
                key_exchange,
                connections: input.connections,
                base_url: input.upstream,
                proxy: route.proxy,
                onion: route.onion,
                no_proxy: route.no_proxy,
                encryption_keys: keys
                    .into_iter()
                    .map(|(label, key)| (label, key.encoded.as_str().to_owned()))
                    .collect(),
                requirements,
                workload_identity,
            },
            listen: input.listen,
            browser_origin: input.browser_origin,
            proof_key,
            saved_keys,
            json: input.json,
        },
        shutdown,
    )
    .await?;
    Ok(())
}

/// Completes on SIGINT or SIGTERM, or Ctrl-C outside Unix, and, when asked, once the parent
/// closes stdin. It installs the Unix handlers before `serve` advertises readiness.
fn shutdown_signal(exit_on_stdin_close: bool) -> Result<impl Future<Output = ()> + Send + 'static> {
    let stdin_closed = if exit_on_stdin_close {
        let (closed, receiver) = tokio::sync::oneshot::channel();
        // Tokio's blocking stdin worker cannot be cancelled and would delay runtime
        // shutdown. A plain process-owned thread does not keep a stopped CLI alive.
        std::thread::Builder::new()
            .name("stogas-parent".into())
            .spawn(move || {
                let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
                let _ = closed.send(());
            })?;
        Some(receiver)
    } else {
        None
    };
    #[cfg(unix)]
    let signal = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
        }
    };
    #[cfg(not(unix))]
    let signal = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    Ok(async move {
        let parent_closed = async move {
            match stdin_closed {
                Some(receiver) => {
                    let _ = receiver.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = signal => {},
            () = parent_closed => {},
        }
    })
}

/// A verified receipt, and the content that a shared proof can reveal, each side as its
/// receipt signs it.
#[derive(Debug)]
struct VerifiedProof {
    verified: VerifiedReceipt,
    /// The bag as received, salts included.
    metadata: serde_json::Value,
    /// The request without its `encryption_keys`, which hold the customer's keys.
    request: Option<serde_json::Value>,
    response: Option<serde_json::Value>,
}

/// The largest request body that the gateway admits.
const MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;

async fn verify_proof_files(
    input: &ProofArgs,
    verifier: &Verifier,
    network: Network,
) -> Result<VerifiedProof> {
    let request = match &input.request {
        Some(path) => Some(read_request(path).await?),
        None => None,
    };
    let request_digest = request
        .as_ref()
        .map(receipt::canonical::digest)
        .transpose()?;
    let (signed, response) = read_signed_response(input, request_digest).await?;
    let boot = verified_boot(input, signed.boot_sha256(), verifier, network).await?;
    let metadata = signed.metadata().clone();
    Ok(VerifiedProof {
        verified: signed.verify(&boot)?.receipt,
        metadata,
        request,
        response,
    })
}

/// The boot that signed a receipt or log batch, from the saved files or else downloaded by the
/// hash that the receipt or batch names, and appraised against the environment's evidence.
async fn verified_boot(
    input: &ProofArgs,
    boot_sha256: Option<&str>,
    verifier: &Verifier,
    network: Network,
) -> Result<VerifiedBoot> {
    let (archive, evidence) = if let (Some(boot), Some(evidence)) = (&input.boot, &input.evidence) {
        (
            read_bounded_file(boot, MAX_ARCHIVE_BYTES, "boot archive").await?,
            read_bounded_file(evidence, MAX_INPUT_BYTES, "evidence").await?,
        )
    } else {
        let boot = boot_sha256.context("the response has no Stogas receipt")?;
        let archive = evidence_archive::download(input.environment, network, boot).await?;
        (archive.boot, archive.evidence)
    };
    let now = match input.now_unix_ms {
        Some(now) => now,
        None => wall_clock_ms()?,
    };
    Ok(verifier.verify_boot_archive(&archive, &evidence, now)?)
}

/// The proof of the request's record, as the dashboard API gives it to a member who can read
/// the request.
async fn fetch_log_proof(input: &ProofArgs, id: &str, network: &Network) -> Result<Vec<u8>> {
    // The dashboard serves production accounts, whose records production gateways sign.
    if input.environment != stogas::Environment::Production {
        usage!("--request-id reads production requests; leave out --environment");
    }
    let dashboard = account::signed_in(network).await?;
    let organization = match &input.organization {
        Some(organization) => organization.clone(),
        None => organizations::default_organization(&dashboard).await?,
    };
    let proof: serde_json::Value = dashboard
        .get(&format!(
            "/api/{organization}/analytics/proof?requestId={id}"
        ))
        .await?;
    Ok(serde_json::to_vec_pretty(&proof)?)
}

/// Verifies a record's proof that the dashboard returned. With --share it then saves the proof,
/// and returns the command that checks the saved file.
async fn verify_fetched_log_proof(
    input: &ProofArgs,
    bytes: &[u8],
    content: Option<RecordContent>,
    verifier: &Verifier,
    network: Network,
) -> Result<(VerifiedRecord, Option<String>)> {
    let proof = log_batch::Proof::parse(bytes).context("the record's proof is malformed")?;
    let record = verify_log_proof(input, &proof, content, verifier, network).await?;
    let shared = match &input.share {
        Some(directory) => Some(share_log_proof(input, &record, bytes, directory).await?),
        None => None,
    };
    Ok((record, shared))
}

/// Writes the record's proof into `directory`, with the salts and each side of the content
/// that it checked and that --hide leaves in, and returns the command that checks them.
async fn share_log_proof(
    input: &ProofArgs,
    record: &VerifiedRecord,
    proof: &[u8],
    directory: &Path,
) -> Result<String> {
    tokio::fs::create_dir_all(directory)
        .await
        .with_context(|| format!("could not create {}", directory.display()))?;
    let id = record.row.request_id.as_deref().unwrap_or("record");
    let write = |name: String, bytes: Vec<u8>| {
        let path = directory.join(name);
        async move {
            tokio::fs::write(&path, bytes)
                .await
                .with_context(|| format!("could not write {}", path.display()))?;
            Ok::<_, anyhow::Error>(shell_word(&path))
        }
    };
    let mut command = vec![
        "stogas proof --proof".to_owned(),
        write(format!("request-{id}-proof.json"), proof.to_vec()).await?,
    ];
    let Some(checked) = &record.content else {
        return Ok(command.join(" "));
    };
    let reveal = |side| !input.hide.contains(&side);
    let request = checked
        .request
        .as_ref()
        .filter(|_| reveal(ProofSide::Request));
    let response = checked
        .response
        .as_ref()
        .filter(|_| reveal(ProofSide::Response));
    if request.is_none() && response.is_none() {
        return Ok(command.join(" "));
    }
    let salts = receipt::Salts {
        request: request.and_then(|_| checked.salts.request.clone()),
        response: response.and_then(|_| checked.salts.response.clone()),
    };
    command.extend([
        "--salts".to_owned(),
        write(
            format!("request-{id}-salts.json"),
            pretty_json(&serde_json::to_value(&salts)?)?,
        )
        .await?,
    ]);
    if let Some(request) = request {
        command.extend([
            "--request".to_owned(),
            write(format!("request-{id}-body.json"), pretty_json(request)?).await?,
        ]);
    }
    if let Some(response) = response {
        command.extend([
            "--response".to_owned(),
            write(
                format!("request-{id}-response.json"),
                pretty_json(response)?,
            )
            .await?,
        ]);
    }
    Ok(command.join(" "))
}

/// The request record's proof that --proof names, when it names one rather than a receipt's
/// metadata.
async fn read_log_proof(input: &ProofArgs) -> Result<Option<log_batch::Proof>> {
    let Some(path) = &input.proof else {
        return Ok(None);
    };
    let bytes = read_bounded_file(path, log_batch::MAX_PROOF_BYTES, "proof").await?;
    if !serde_json::from_slice(&bytes).is_ok_and(|value| log_batch::Proof::is_proof(&value)) {
        return Ok(None);
    }
    if input.share.is_some() || input.record.is_some() {
        usage!("a record's proof cannot be combined with --share or --record");
    }
    input.check_record_content()?;
    Ok(Some(
        log_batch::Proof::parse(&bytes).context("the record's proof is malformed")?,
    ))
}

async fn verify_log_proof(
    input: &ProofArgs,
    proof: &log_batch::Proof,
    content: Option<RecordContent>,
    verifier: &Verifier,
    network: Network,
) -> Result<VerifiedRecord> {
    // A row that does not reach its batch's root fails before any evidence is read.
    proof.verify_inclusion()?;
    let boot = verified_boot(input, Some(&proof.batch.boot_sha256), verifier, network).await?;
    let row = proof.verify(&boot)?;
    let policies = named_policies(&input.policy, &proof.row).await?;
    let content = content.map(|content| content.verify(&row)).transpose()?;
    Ok(VerifiedRecord {
        row,
        policies,
        content,
    })
}

/// A verified record, each --policy file with the policy of the record that holds it, and the
/// content that its commitments proved.
#[derive(Debug)]
struct VerifiedRecord {
    row: log_batch::VerifiedRow,
    policies: Vec<NamedPolicy>,
    content: Option<CheckedContent>,
}

/// The content that a request record's commitments are checked against, and where its salts
/// come from.
#[derive(Debug)]
struct RecordContent {
    salts: RecordSalts,
    request: Option<serde_json::Value>,
    response: Option<serde_json::Value>,
}

#[derive(Debug)]
enum RecordSalts {
    /// The proof key that the request sent, which gives the record's request its salts.
    Key(stogas::ProofKey),
    /// The salts that a shared proof comes with.
    Shared(receipt::Salts),
}

/// Content that a record's commitments proved, and the salts that they proved it under.
#[derive(Debug)]
struct CheckedContent {
    salts: receipt::Salts,
    request: Option<serde_json::Value>,
    response: Option<serde_json::Value>,
}

/// The salts in a shared proof: two salts of 32 bytes in hex, and whitespace.
const MAX_SALTS_FILE_BYTES: usize = 1024;

impl RecordContent {
    /// Reads the source of the salts and each side given, or nothing when the command checks
    /// no record's content.
    async fn read(input: &ProofArgs) -> Result<Option<Self>> {
        let salts = match (&input.proof_key_file, &input.salts) {
            (Some(path), _) => RecordSalts::Key(proof_key::read(path)?),
            (None, Some(path)) => {
                let bytes = read_bounded_file(path, MAX_SALTS_FILE_BYTES, "salts").await?;
                RecordSalts::Shared(
                    serde_json::from_slice(&bytes)
                        .context("the salts file does not hold salts as --share writes them")?,
                )
            }
            (None, None) => return Ok(None),
        };
        let request = match &input.request {
            Some(path) => Some(read_request(path).await?),
            None => None,
        };
        let response = match &input.response {
            Some(path) => Some(read_response(path, input.stream).await?),
            None => None,
        };
        Ok(Some(Self {
            salts,
            request,
            response,
        }))
    }

    /// Checks each side against the verified record's commitments.
    fn verify(self, row: &log_batch::VerifiedRow) -> Result<CheckedContent> {
        let salts = match self.salts {
            RecordSalts::Shared(salts) => salts,
            RecordSalts::Key(key) => {
                let [request, response] = row
                    .request_id
                    .as_deref()
                    .and_then(|id| key.salts(id))
                    .context("the record names no request ID that a proof key gives salts")?;
                receipt::Salts {
                    request: Some(hex::encode(request)),
                    response: Some(hex::encode(response)),
                }
            }
        };
        let digest = |side: &Option<serde_json::Value>| {
            side.as_ref().map(receipt::canonical::digest).transpose()
        };
        row.verify_content(
            digest(&self.request)?.as_ref(),
            digest(&self.response)?.as_ref(),
            &salts,
        )?;
        Ok(CheckedContent {
            salts,
            request: self.request,
            response: self.response,
        })
    }
}

/// A request body as a receipt and a request record commit it: without its `encryption_keys`.
async fn read_request(path: &Path) -> Result<serde_json::Value> {
    let bytes = read_bounded_file(path, MAX_REQUEST_BYTES, "request body").await?;
    let mut request = receipt::canonical::parse_object(&bytes)
        .context("the request body is not JSON that a receipt can sign")?;
    if let Some(object) = request.as_object_mut() {
        object.remove("encryption_keys");
    }
    Ok(request)
}

/// A response as a receipt and a request record commit it: buffered JSON without its `stogas`
/// object, or the response that a complete saved stream carries.
async fn read_response(path: &Path, stream: bool) -> Result<serde_json::Value> {
    let bytes = read_bounded_file(path, receipt::MAX_BUFFERED_BYTES, "response").await?;
    if stream {
        return receipt::stream_content(&bytes)
            .context("the response is not a complete saved stream");
    }
    let mut response = receipt::canonical::parse_object(&bytes)
        .context("the response is not JSON that a receipt can sign")?;
    if let Some(object) = response.as_object_mut() {
        object.remove("stogas");
    }
    Ok(response)
}

/// A policy that the record names, whose content a --policy file holds. The policy that the
/// request sent has the scope `request` and no ID or revision.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct NamedPolicy {
    file: String,
    scope: String,
    id: Option<String>,
    revision: Option<u64>,
}

// Four times the largest policy that the dashboard saves.
const MAX_POLICY_FILE_BYTES: usize = 1 << 20;

/// Finds each file among the policies that a verified record names. The record names a policy by
/// the SHA-512 of its RFC 8785 form, so a file's formatting and the order of its keys do not
/// matter, and one file can be the policy of several of the request's resources.
async fn named_policies(files: &[PathBuf], row: &serde_json::Value) -> Result<Vec<NamedPolicy>> {
    use sha2::{Digest as _, Sha512};
    let versions = row["policy_versions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut named = Vec::new();
    for path in files {
        let bytes = read_bounded_file(path, MAX_POLICY_FILE_BYTES, "policy").await?;
        let policy: serde_json::Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        // A record names a policy without settings as the empty object.
        let policy = match policy {
            serde_json::Value::Null => serde_json::json!({}),
            policy => policy,
        };
        let canonical = serde_json_canonicalizer::to_string(&policy)
            .with_context(|| format!("{} has no canonical JSON form", path.display()))?;
        let sha512 = hex::encode(Sha512::digest(canonical.as_bytes()));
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
                "the request applied no policy with the content of {}",
                path.display()
            );
        }
    }
    Ok(named)
}

fn print_log_row_output(record: &VerifiedRecord, shared: Option<&str>, json: bool) -> Result<()> {
    use dashboard::printable;
    let VerifiedRecord {
        row,
        policies,
        content,
    } = record;
    let request_verified = content
        .as_ref()
        .is_some_and(|content| content.request.is_some());
    let response_verified = content
        .as_ref()
        .is_some_and(|content| content.response.is_some());
    if json {
        let mut output = serde_json::to_value(row)?;
        output["request_verified"] = request_verified.into();
        output["response_verified"] = response_verified.into();
        if !policies.is_empty() {
            output["policies"] = serde_json::to_value(policies)?;
        }
        if let Some(command) = shared {
            output["verify_command"] = command.into();
        }
        out!("{output}")?;
        return Ok(());
    }
    match &row.request_id {
        Some(id) => out!(
            "Verified the record of request {} from node {}",
            printable(id),
            row.node_id
        )?,
        None => out!("Verified a request record from node {}", row.node_id)?,
    }
    out!(
        "  record: exactly as the gateway signed it, leaf index {} in batch {} of {} records",
        row.index,
        row.sequence,
        row.leaf_count
    )?;
    out!(
        "  batch: boot {}, opened {}, signed {} with {}",
        row.boot_sha256,
        row.opened_at,
        row.sealed_at,
        row.signature_algorithms.join(", ")
    )?;
    if let Some(commitments) = &row.receipt_commitments {
        out!(
            "  commitments: request {}, response {}",
            printable(&commitments.request),
            printable(&commitments.response)
        )?;
    }
    if content.is_some() {
        let side = |verified: bool, name: &str| {
            if verified {
                format!("  {name}: matches the record")
            } else {
                format!("  {name}: not checked; the record holds only its commitment")
            }
        };
        out!("{}", side(request_verified, "request"))?;
        out!("{}", side(response_verified, "response"))?;
    }
    for policy in policies {
        match (&policy.id, policy.revision) {
            (Some(id), Some(revision)) => out!(
                "  policy: {} is revision {} of the {} policy {}",
                printable(&policy.file),
                revision,
                printable(&policy.scope),
                printable(id)
            )?,
            _ => out!(
                "  policy: {} is the policy that the request sent",
                printable(&policy.file)
            )?,
        }
    }
    if let Some(command) = shared {
        out!("Proof written. Anyone can check it with:")?;
        out!("  {command}")?;
    }
    Ok(())
}

/// The signed response, and the response content as its receipt signs it.
async fn read_signed_response(
    input: &ProofArgs,
    request: Option<receipt::ContentDigest>,
) -> Result<(receipt::Signed, Option<serde_json::Value>)> {
    if let Some(path) = &input.proof {
        if input.stream {
            usage!(
                "with the metadata on its own, --response is the response JSON, so leave out --stream"
            );
        }
        let proof = read_bounded_file(path, receipt::MAX_METADATA_BYTES, "Stogas metadata").await?;
        let response = match &input.response {
            Some(path) => Some(read_response(path, false).await?),
            None => None,
        };
        let digest = response
            .as_ref()
            .map(receipt::canonical::digest)
            .transpose()?;
        return Ok((
            receipt::Signed::detached(request, &proof, digest)?,
            response,
        ));
    }
    let path = input
        .response
        .as_deref()
        .context("give --response, or --proof with the metadata on its own")?;
    let bytes = read_bounded_file(path, receipt::MAX_BUFFERED_BYTES, "response").await?;
    let (response, metadata) = if input.stream {
        receipt::stream_response(&bytes)?
    } else {
        let mut response = receipt::canonical::parse_object(&bytes)
            .context("the response is not JSON that a receipt can sign")?;
        let metadata = response
            .as_object_mut()
            .and_then(|object| object.remove("stogas"))
            .context("the response has no Stogas metadata")?;
        (response, serde_json::to_vec(&metadata)?)
    };
    let digest = receipt::canonical::digest(&response)?;
    Ok((
        receipt::Signed::detached(request, &metadata, Some(digest))?,
        Some(response),
    ))
}

/// Write the metadata and each side it proves into `directory`, and return the command that
/// checks them.
async fn share_proof(proof: &VerifiedProof, args: &ProofArgs, directory: &Path) -> Result<String> {
    let hide = &args.hide;
    let reveal_request = proof.request.is_some() && !hide.contains(&ProofSide::Request);
    let reveal_response = proof.response.is_some() && !hide.contains(&ProofSide::Response);
    let mut metadata = proof.metadata.clone();
    let object = metadata
        .as_object_mut()
        .context("the Stogas metadata is not an object")?;
    if let Some(serde_json::Value::Object(salts)) = object.get_mut("salts") {
        if !reveal_request {
            salts.remove("request");
        }
        if !reveal_response {
            salts.remove("response");
        }
        if salts.is_empty() {
            object.remove("salts");
        }
    }
    tokio::fs::create_dir_all(directory)
        .await
        .with_context(|| format!("could not create {}", directory.display()))?;
    let write = |name: &str, bytes: Vec<u8>| {
        let path = directory.join(name);
        async move {
            tokio::fs::write(&path, bytes)
                .await
                .with_context(|| format!("could not write {}", path.display()))?;
            Ok::<_, anyhow::Error>(path)
        }
    };
    let mut command = vec!["stogas proof".to_owned()];
    // The recipient's CLI checks production evidence unless the command names another.
    if args.environment != stogas::Environment::Production {
        let name = serde_json::to_value(args.environment)?;
        command.extend([
            "--environment".to_owned(),
            name.as_str()
                .context("the environment has no name")?
                .to_owned(),
        ]);
    }
    command.extend([
        "--proof".to_owned(),
        shell_word(&write("metadata.json", pretty_json(&metadata)?).await?),
    ]);
    if let (true, Some(request)) = (reveal_request, &proof.request) {
        let path = write("request.json", pretty_json(request)?).await?;
        command.extend(["--request".to_owned(), shell_word(&path)]);
    }
    if let (true, Some(response)) = (reveal_response, &proof.response) {
        let path = write("response.json", pretty_json(response)?).await?;
        command.extend(["--response".to_owned(), shell_word(&path)]);
    }
    Ok(command.join(" "))
}

fn pretty_json(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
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

fn print_proof_output(
    output: &VerifiedReceipt,
    record: Option<&log_batch::VerifiedRow>,
    shared: Option<&str>,
    json: bool,
) -> Result<()> {
    /// The receipt's fields as without a record, then the record.
    #[derive(serde::Serialize)]
    struct WithRecord<'a> {
        #[serde(flatten)]
        receipt: &'a VerifiedReceipt,
        record: &'a log_batch::VerifiedRow,
    }
    if json {
        match record {
            Some(record) => out!(
                "{}",
                serde_json::to_string(&WithRecord {
                    receipt: output,
                    record
                })?
            )?,
            None => out!("{}", serde_json::to_string(&output)?)?,
        }
        return Ok(());
    }
    let side = |verified: bool, name: &str| {
        if verified {
            format!("  {name}: matches the receipt")
        } else {
            format!("  {name}: not checked; the receipt holds only its commitment")
        }
    };
    out!("Verified receipt from node {}", output.node_id)?;
    out!("{}", side(output.request_verified, "request"))?;
    out!("{}", side(output.response_verified, "response"))?;
    out!("  metadata: matches the receipt")?;
    if let Some(row) = record {
        out!(
            "  record: holds this receipt, at leaf index {} in batch {} of {} records",
            row.index,
            row.sequence,
            row.leaf_count
        )?;
    }
    if let Some(command) = shared {
        out!("Shared proof written. Anyone can check it with:")?;
        out!("  {command}")?;
    }
    Ok(())
}

/// Reads a file, or standard input for `-`.
async fn read_bounded_input(path: &Path, maximum: usize, label: &str) -> Result<Vec<u8>> {
    if path.as_os_str() != "-" {
        return read_bounded_file(path, maximum, label).await;
    }
    let mut bytes = Vec::new();
    tokio::io::stdin()
        .take(u64::try_from(maximum + 1)?)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > maximum {
        bail!("{label} exceeds {maximum} bytes");
    }
    Ok(bytes)
}

async fn read_bounded_file(path: &Path, maximum: usize, label: &str) -> Result<Vec<u8>> {
    let file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("could not read {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(maximum + 1)?)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("could not read {}", path.display()))?;
    if bytes.len() > maximum {
        bail!("{label} exceeds {maximum} bytes");
    }
    Ok(bytes)
}

fn print_output(output: &stogas_core::evidence::Snapshot, json: bool, now: i64) -> Result<()> {
    if json {
        let mut summary = output.summary();
        summary["collateral"] = serde_json::json!(output.collateral_summary(now));
        out!("{summary}")?;
        return Ok(());
    }
    let document = output.evidence().document();
    out!("Verified evidence revision {}", document.revision)?;
    out!("  gateway releases: {}", document.gateways.len())?;
    out!("  catalogs: {}", document.catalogs.len())?;
    Ok(())
}

/// A clock that reads before 1970 gives no time to check a signature's validity against.
fn wall_clock_ms() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .context("this computer's clock is set before 1970; set it and run the command again")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dashboard::fake::answering;

    /// The SDK's error for a connection that broke names its causes, and so do its own causes.
    #[tokio::test]
    async fn an_error_names_each_of_its_causes_once() {
        let (dashboard, _) = answering(vec![None]).await;
        let error = dashboard
            .get::<serde_json::Value>("/api/account")
            .await
            .unwrap_err();
        let line = explain(&error.context("could not read the account"));
        assert!(
            line.starts_with("could not read the account: could not reach the Stogas dashboard: "),
            "{line}"
        );
        assert_eq!(line.matches("connection closed").count(), 1, "{line}");
    }

    /// The command ends quietly when nobody reads its output any more, and never when a connection
    /// broke, because then it did not do what it was asked for.
    #[test]
    fn only_output_that_nobody_reads_ends_a_command_quietly() {
        #[derive(Debug)]
        struct Connection(std::io::Error);
        impl std::fmt::Display for Connection {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("the connection broke")
            }
        }
        impl std::error::Error for Connection {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let broken = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert!(reader_stopped(&broken().into()));
        assert!(!reader_stopped(&Connection(broken()).into()));
        assert!(!reader_stopped(&std::io::Error::other("disk full").into()));
    }

    #[test]
    fn a_request_id_takes_the_place_of_a_proofs_files() {
        const ID: &str = "019a4a00-0000-7000-8000-00000000000a";
        let proof = |arguments: &[&str]| {
            Cli::try_parse_from(["stogas", "proof"].iter().chain(arguments)).is_ok()
        };
        assert!(proof(&["--request-id", ID]));
        assert!(proof(&["--request-id", ID, "--organization", ID]));
        assert!(proof(&["--request-id", ID, "--share", "proof", "--json"]));
        // The dashboard holds the proof, so no proof file goes with the ID.
        assert!(!proof(&["--request-id", ID, "--proof", "saved.json"]));
        assert!(!proof(&["--request-id", ID, "--record", "saved.json"]));
        // A proof key or shared salts check the sides that go with the ID, and only one of them
        // gives the salts.
        let keyed = [
            "--request-id",
            ID,
            "--proof-key-file",
            "proof.key",
            "--request",
            "request.json",
            "--response",
            "response",
            "--stream",
            "--share",
            "proof",
            "--hide",
            "response",
        ];
        assert!(proof(&keyed));
        assert!(!proof(&[&keyed[..], &["--salts", "salts.json"]].concat()));
        assert!(proof(&[
            "--proof",
            "record.json",
            "--salts",
            "salts.json",
            "--request",
            "request.json"
        ]));
        assert!(!proof(&["--request-id", "latest"]));
        assert!(!proof(&[
            "--organization",
            ID,
            "--response",
            "response.json"
        ]));
        assert!(!proof(&["--organization", ID]));
        // Without an ID, a proof still needs a file to read.
        assert!(!proof(&[]));
    }

    #[test]
    fn tor_is_a_flag_with_an_optional_port() {
        // STOGAS_TOR from the test's environment would change every case.
        if std::env::var_os("STOGAS_TOR").is_some() {
            return;
        }
        for (arguments, expected) in [
            (&["stogas", "register"][..], None),
            (&["stogas", "--tor", "register"], Some(route::Tor::Find)),
            (&["stogas", "login", "--tor"], Some(route::Tor::Find)),
            (
                &["stogas", "--tor=9150", "login"],
                Some(route::Tor::At("127.0.0.1".into(), 9150)),
            ),
            (&["stogas", "--tor=off", "logout"], Some(route::Tor::Off)),
        ] {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert_eq!(cli.tor, expected, "{arguments:?}");
        }
        // The port needs an equals sign, so a subcommand never becomes one.
        assert!(Cli::try_parse_from(["stogas", "--tor", "9150", "register"]).is_err());
        assert!(Cli::try_parse_from(["stogas", "--tor=tor", "register"]).is_err());
    }

    #[test]
    fn names_where_each_key_comes_from_and_goes() {
        const ORGANIZATION: &str = "019a0000-0000-7000-8000-000000000001";
        let encrypt = |key: &[&str]| {
            let mut arguments = vec!["stogas", "encrypt", "--organization", ORGANIZATION];
            arguments.extend_from_slice(key);
            arguments.extend(["--policy", "policy.json", "--output", "out"]);
            Cli::try_parse_from(arguments).is_ok()
        };
        assert!(encrypt(&["--key-file", "org.key"]));
        assert!(encrypt(&["--key", "prod"]));
        assert!(!encrypt(&[]));
        assert!(!encrypt(&["--key", "prod", "--key-file", "org.key"]));
        assert!(!encrypt(&["--key", "Prod"]));
        for (arguments, valid) in [
            (&["create", "--output", "org.key"][..], true),
            (
                &["create", "--organization", ORGANIZATION, "--label", "prod"],
                true,
            ),
            (
                &[
                    "create",
                    "--organization",
                    ORGANIZATION,
                    "--label",
                    "prod",
                    "--output",
                    "org.key",
                ],
                true,
            ),
            (&["create"], false),
            (&["create", "--label", "prod"], false),
            (
                &["create", "--organization", ORGANIZATION, "--output", "k"],
                false,
            ),
            (
                &["import", "--organization", ORGANIZATION, "--label", "prod"],
                true,
            ),
            (
                &["export", "--organization", ORGANIZATION, "--label", "prod"],
                false,
            ),
            (
                &[
                    "export",
                    "--organization",
                    ORGANIZATION,
                    "--label",
                    "prod",
                    "--output",
                    "-",
                ],
                true,
            ),
            (&["delete", "--organization", ORGANIZATION], false),
        ] {
            let parsed = Cli::try_parse_from(["stogas", "encryption-key"].iter().chain(arguments));
            assert_eq!(parsed.is_ok(), valid, "{arguments:?}");
        }
    }

    #[test]
    fn offline_commands_never_choose_a_route() {
        for (arguments, connects) in [
            (&["stogas", "register"][..], true),
            (&["stogas", "probe"], true),
            (&["stogas", "serve"], true),
            (&["stogas", "verify", "evidence.json"], false),
            (
                &["stogas", "encryption-key", "create", "--output", "key"],
                false,
            ),
            // Only the gateway can check a policy's plugins before parts of them are encrypted.
            (
                &[
                    "stogas",
                    "encrypt",
                    "--key-file",
                    "key",
                    "--organization",
                    "019a0000-0000-7000-8000-0000000000d1",
                    "--policy",
                    "policy.json",
                    "--path",
                    "/plugins/redaction",
                    "--output",
                    "sealed.json",
                ],
                true,
            ),
            (
                &[
                    "stogas",
                    "encrypt",
                    "--key-file",
                    "key",
                    "--organization",
                    "019a0000-0000-7000-8000-0000000000d1",
                    "--credential",
                    "openai",
                    "--input",
                    "secret",
                    "--output",
                    "sealed.json",
                ],
                false,
            ),
            (&["stogas", "verify-release", "dist"], true),
            (
                &[
                    "stogas",
                    "verify-release",
                    "dist",
                    "--evidence",
                    "latest.json",
                ],
                false,
            ),
            (&["stogas", "completion", "zsh"], false),
        ] {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert_eq!(cli.command.connects(), connects, "{arguments:?}");
        }
    }

    /// Every shell gets a script that names each command, so an option that the generator
    /// cannot describe fails here and not at a user's prompt.
    #[test]
    fn every_shell_gets_a_completion_script() {
        use clap::ValueEnum as _;
        let commands: Vec<String> = <Cli as clap::CommandFactory>::command()
            .get_subcommands()
            .map(|command| command.get_name().to_owned())
            .collect();
        for shell in clap_complete::Shell::value_variants() {
            let mut cli = <Cli as clap::CommandFactory>::command();
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut cli, "stogas", &mut script);
            let script = String::from_utf8(script).unwrap();
            for command in &commands {
                assert!(script.contains(command.as_str()), "{shell} lacks {command}");
            }
        }
    }

    /// The options that say how to reach a gateway work on every command that verifies one,
    /// before or after its name, and a command that verifies none refuses them when typed.
    #[test]
    fn gateway_options_apply_only_where_a_gateway_is_verified() {
        let id = "11111111-1111-4111-8111-111111111111";
        let parse = |arguments: &[&str]| {
            let matches = <Cli as clap::CommandFactory>::command()
                .try_get_matches_from(arguments)
                .unwrap();
            let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
            let refused = refuse_unused_gateway_options(&matches, &cli.command).is_err();
            (cli, refused)
        };
        for arguments in [
            &["stogas", "serve", "--security", "e2ee"][..],
            &["stogas", "--security", "e2ee", "probe"],
            &["stogas", "byok", "check", id, "--security", "e2ee"],
            &[
                "stogas",
                "policy",
                "set",
                "organization",
                "--security",
                "e2ee",
            ],
            &[
                "stogas",
                "encrypt",
                "--organization",
                id,
                "--key",
                "main",
                "--policy",
                "policy.json",
                "--security",
                "e2ee",
            ],
        ] {
            let (cli, refused) = parse(arguments);
            assert!(!refused, "{arguments:?}");
            assert_eq!(cli.security, SecurityMode::E2ee, "{arguments:?}");
        }
        let (cli, refused) = parse(&[
            "stogas",
            "byok",
            "check",
            id,
            "--security",
            "e2ee",
            "--key-exchange",
            "mlkem1024-p384-x448-frodokem1344-sntrup1277",
        ]);
        assert!(!refused && cli.key_exchange.is_some());
        for arguments in [
            &[
                "stogas",
                "verify",
                "latest.json",
                "--requirements",
                "mine.json",
            ][..],
            &[
                "stogas",
                "--requirements",
                "mine.json",
                "proof",
                "--response",
                "r.json",
            ],
            &["stogas", "login", "--security", "e2ee"],
            &[
                "stogas",
                "policy",
                "get",
                "organization",
                "--security",
                "tls",
            ],
            &["stogas", "logout", "--key-exchange", "secp384r1mlkem1024"],
        ] {
            assert!(parse(arguments).1, "{arguments:?}");
        }
        assert!(!parse(&["stogas", "verify", "latest.json"]).1);
    }

    #[test]
    fn serve_uses_explicit_environment_and_transport_profile() {
        let cli = Cli::try_parse_from(["stogas", "serve"]).unwrap();
        assert_eq!(cli.security, SecurityMode::Tls);
        let Command::Serve(ServeArgs {
            environment,
            connections,
            upstream,
            ..
        }) = cli.command
        else {
            panic!("wrong command")
        };
        assert_eq!(environment, stogas::Environment::Production);
        assert_eq!(connections, 1);
        assert!(upstream.is_none());
        assert!(Cli::try_parse_from(["stogas", "serve", "--security", "both"]).is_err());
        assert!(
            Cli::try_parse_from(["stogas", "serve", "--evidence-refresh-seconds", "300"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "stogas",
                "serve",
                "--evidence-url",
                "https://untrusted.example"
            ])
            .is_err()
        );
        assert_eq!(
            Cli::try_parse_from(["stogas", "serve", "--environment", "staging"]).is_ok(),
            cfg!(feature = "staging")
        );
        // A build that knows production alone has no such flag, in its help or otherwise.
        assert_eq!(
            Cli::try_parse_from(["stogas", "serve", "--environment", "prod"]).is_ok(),
            cfg!(feature = "staging")
        );
        let mut help = <Cli as clap::CommandFactory>::command();
        let serve = help.find_subcommand_mut("serve").unwrap();
        assert_eq!(
            serve
                .render_long_help()
                .to_string()
                .contains("--environment"),
            cfg!(feature = "staging")
        );
        // Each request's API key names the organization of the saved keys that it gets.
        for (arguments, valid) in [
            (&["--encryption-key", "prod"][..], true),
            (
                &["--encryption-key", "prod", "--encryption-key", "policies"],
                true,
            ),
            (
                &["--organization", "019a0000-0000-7000-8000-0000000000a1"],
                false,
            ),
            (&["--encryption-key", "Prod"], false),
            (
                &["--encryption-key-file", "prod=/run/secrets/prod.key"],
                true,
            ),
            (&["--encryption-key-file", "prod"], false),
            (&["--encryption-key-file", "Prod=key"], false),
        ] {
            let parsed = Cli::try_parse_from(["stogas", "serve"].iter().chain(arguments));
            assert_eq!(parsed.is_ok(), valid, "{arguments:?}");
        }
        assert_eq!(
            Cli::try_parse_from([
                "stogas",
                "verify",
                "evidence.json",
                "--environment",
                "staging"
            ])
            .is_ok(),
            cfg!(feature = "staging")
        );
        assert!(
            Cli::try_parse_from([
                "stogas",
                "verify",
                "evidence.json",
                "--policy",
                "unsigned-policy.json"
            ])
            .is_err()
        );
    }

    #[test]
    fn proof_takes_saved_evidence_only_as_a_pair_and_unambiguous_response_framing() {
        let base = [
            "stogas",
            "proof",
            "--request",
            "request.json",
            "--response",
            "response",
        ];
        let evidence = ["--evidence", "evidence.json", "--boot", "boot.json"];
        assert!(Cli::try_parse_from(base.into_iter().chain(evidence)).is_ok());
        // --stream with --proof parses, since a record's proof takes a saved stream, and the
        // command refuses it once --proof turns out to hold a receipt's metadata.
        for framing in [
            vec!["--stream"],
            vec!["--proof", "receipt.json"],
            vec!["--stream", "--proof", "receipt.json"],
        ] {
            assert!(Cli::try_parse_from(base.into_iter().chain(evidence).chain(framing)).is_ok());
        }
        assert!(Cli::try_parse_from(base).is_ok());
        // Either side may stay unchecked, but something must carry the receipt.
        assert!(Cli::try_parse_from(["stogas", "proof", "--response", "response"]).is_ok());
        assert!(Cli::try_parse_from(["stogas", "proof", "--proof", "metadata.json"]).is_ok());
        assert!(Cli::try_parse_from(["stogas", "proof", "--request", "request.json"]).is_err());
        // Hiding a side means something only in a shared proof.
        let share = [
            "--share", "proof", "--hide", "request", "--hide", "response",
        ];
        assert!(Cli::try_parse_from(base.into_iter().chain(share)).is_ok());
        assert!(Cli::try_parse_from(base.into_iter().chain(share.into_iter().skip(2))).is_err());
        assert!(
            Cli::try_parse_from(
                base.into_iter()
                    .chain(["--share", "proof", "--hide", "metadata"])
            )
            .is_err()
        );
        for missing in 0..evidence.len() / 2 {
            let mut incomplete = evidence.to_vec();
            incomplete.drain(missing * 2..missing * 2 + 2);
            assert!(Cli::try_parse_from(base.into_iter().chain(incomplete)).is_err());
        }
        for obsolete in [
            "--inclusion",
            "--ledger",
            "--catalog",
            "--policy",
            "--e2ee-transcript-sha256",
        ] {
            assert!(
                Cli::try_parse_from(base.into_iter().chain(evidence).chain([obsolete, "value"]))
                    .is_err()
            );
        }
        assert_eq!(
            Cli::try_parse_from(
                base.into_iter()
                    .chain(evidence)
                    .chain(["--environment", "staging"])
            )
            .is_ok(),
            cfg!(feature = "staging")
        );
    }
}

#[cfg(all(test, feature = "staging"))]
#[path = "proof_tests.rs"]
mod proof_tests;

#[cfg(test)]
mod live_tests;
