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
mod files;
mod organizations;
mod policy;
mod policy_check;
mod proof_key;
mod route;
mod sdk_release;
mod sign_in;
mod topup;
mod verify;
mod whoami;
mod workload;

use anyhow::{Result, bail};
use clap::{
    Args, CommandFactory as _, FromArgMatches as _, Parser, Subcommand,
    builder::{BoolishValueParser, PossibleValuesParser, TypedValueParser},
    error::ErrorKind,
};
use http::Method;
use route::{CONNECTION, GatewayOptions, Route};
use std::{path::PathBuf, sync::Arc, time::Duration};
use stogas::Environment;

/// The end of every command's help. What an option means, and when to use it, is explained there
/// alone.
const GUIDE: &str = "Guide: https://stogas.ai/docs/cli";

/// The heading of what `stogas serve` adds to each request.
const WITH_EACH_REQUEST: &str = "With each request";

#[derive(Parser)]
#[command(name = "stogas", version, about)]
struct Cli {
    /// Connect through Tor.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_TOR",
        hide_env_values = true,
        value_name = "PORT",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "on",
        value_parser = route::parse_tor
    )]
    tor: Option<route::Tor>,
    /// Connect through a SOCKS5 or HTTP proxy.
    // Its value can hold a password, which help must not print.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_PROXY",
        hide_env_values = true,
        value_name = "URL"
    )]
    proxy: Option<String>,
    /// Connect to onion addresses through the proxy.
    #[arg(
        long,
        global = true,
        help_heading = CONNECTION,
        env = "STOGAS_ONION",
        hide_env_values = true,
        value_parser = BoolishValueParser::new()
    )]
    onion: bool,
    #[command(subcommand)]
    command: Command,
}

/// The command line, with the guide's address at the end of each command's help.
fn cli() -> clap::Command {
    fn with_guide(command: clap::Command) -> clap::Command {
        let command = match command.get_name() {
            "help" => command.about("Print a command's help"),
            _ => command,
        };
        command.after_help(GUIDE).mut_subcommands(with_guide)
    }
    // clap adds its `help` commands when it builds the command line.
    let mut command = Cli::command();
    command.build();
    with_guide(command)
}

/// The options that say how a command reaches a gateway and what it requires of one.
const GATEWAY_OPTIONS: [(&str, &str); 3] = [
    ("security", "--security"),
    ("key_exchange", "--key-exchange"),
    ("requirements", "--requirements"),
];

/// Encrypting a credential reaches no gateway, so it would check nothing with these options. A
/// policy's encryption does, and an environment variable sets an option for every command, so
/// only one that was typed is out of place.
fn refuse_unused_gateway_options(matches: &clap::ArgMatches, command: &Command) -> Result<()> {
    if let Command::Encrypt(args) = command
        && !args.checks()
        && let Some((_, matches)) = matches.subcommand()
        && let Some((_, option)) = GATEWAY_OPTIONS.iter().find(|(id, _)| {
            matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine)
        })
    {
        usage!("{option} goes with --policy, because encrypting a credential reaches no gateway");
    }
    Ok(())
}

/// A release build knows production alone and has no `--environment`.
#[cfg(feature = "staging")]
fn parse_environment(value: &str) -> Result<Environment, String> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|_| "environment is unsupported by this build".into())
}

/// A time limit with its unit, because a bare number means seconds in one tool and milliseconds
/// in another.
fn parse_timeout(value: &str) -> Result<Duration, String> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let (count, unit) = value.split_at(digits);
    let milliseconds = match unit {
        "ms" => Some(1),
        "s" => Some(1_000),
        "m" => Some(60_000),
        _ => None,
    };
    count
        .parse::<u32>()
        .ok()
        .filter(|count| *count > 0)
        .zip(milliseconds)
        .map(|(count, milliseconds)| Duration::from_millis(u64::from(count) * milliseconds))
        .ok_or_else(|| "give milliseconds, seconds or minutes, such as 500ms, 8s or 1m".to_owned())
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
    /// Run a local endpoint that verifies the gateway.
    Serve(ServeArgs),
    /// Verify a gateway and check that it accepts requests.
    Probe(ProbeArgs),
    /// Create an account and sign in.
    Register,
    /// Sign in.
    Login(account::Login),
    /// Sign out and delete this machine's access token.
    Logout,
    /// Show your account, access token and organization.
    Whoami(whoami::Args),
    /// List your organizations.
    Organizations(organizations::Args),
    /// Print an access token for a workload.
    Token(workload::Args),
    /// Add credit by card or cryptocurrency.
    Topup(topup::Args),
    /// Manage saved cards and automatic reload.
    Cards {
        #[command(subcommand)]
        command: cards::Command,
    },
    /// Edit, print, save or hash a policy.
    Policy {
        #[command(subcommand)]
        command: policy::Command,
    },
    /// Check provider credentials.
    Byok {
        #[command(subcommand)]
        command: ByokCommand,
    },
    /// Manage encryption keys.
    EncryptionKey {
        #[command(subcommand)]
        command: encryption_key::Command,
    },
    /// Encrypt a provider credential or parts of a policy.
    Encrypt(encryption_key::EncryptArgs),
    /// Verify a receipt, a request record, evidence or an SDK release.
    Verify {
        #[command(subcommand)]
        command: verify::Command,
    },
    /// Save the evidence to verify a receipt or record offline.
    DownloadEvidence(DownloadEvidenceArgs),
    /// Create a key to prove requests without their receipts.
    ProofKey {
        #[command(subcommand)]
        command: proof_key::Command,
    },
    /// Send a request to the dashboard API.
    Api(api::Args),
    /// Print a shell's completion script.
    Completion {
        /// The shell.
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum ByokCommand {
    /// Check credentials with their provider.
    Check(byok::CheckArgs),
}

#[derive(Args)]
struct ProbeArgs {
    /// The Stogas environment to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = Environment::Production))]
    environment: Environment,
    /// The gateway's HTTPS origin, if not the default.
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,
    /// The time limit, such as 500ms, 8s or 1m [default: 8s, or 32s with a proxy].
    #[arg(long, value_name = "TIME", value_parser = parse_timeout)]
    timeout: Option<Duration>,
    #[command(flatten)]
    gateway: GatewayOptions,
}

#[derive(Args)]
struct DownloadEvidenceArgs {
    /// The saved response, its `stogas` object or the record's proof.
    file: PathBuf,
    /// The Stogas environment to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = Environment::Production))]
    environment: Environment,
    /// The directory to save the evidence in.
    #[arg(long, value_name = "DIR", default_value = ".")]
    output: PathBuf,
}

#[derive(Args)]
struct ServeArgs {
    /// The Stogas environment to trust.
    #[cfg_attr(
        feature = "staging",
        arg(long, default_value = "prod", value_parser = parse_environment)
    )]
    #[cfg_attr(not(feature = "staging"), arg(skip = Environment::Production))]
    environment: Environment,
    /// The gateway's HTTPS origin, if not the default.
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,
    /// The loopback address and port.
    #[arg(long, value_name = "ADDRESS", default_value = "127.0.0.1:8787")]
    listen: String,
    /// How many connections share the requests.
    #[arg(long, value_name = "NUMBER", default_value_t = 1)]
    connections: usize,
    /// The only web origin that may call the endpoint.
    #[arg(long, value_name = "ORIGIN")]
    browser_origin: Option<String>,
    /// Stop when standard input closes.
    #[arg(long)]
    exit_on_stdin_close: bool,
    /// Print the URLs as JSON.
    #[arg(long)]
    json: bool,
    /// Send a saved encryption key (repeatable).
    #[arg(
        long,
        help_heading = WITH_EACH_REQUEST,
        value_name = "LABEL",
        value_parser = encryption_key::parse_label
    )]
    encryption_key: Vec<String>,
    /// Send an encryption key from a file (repeatable).
    #[arg(
        long,
        help_heading = WITH_EACH_REQUEST,
        value_name = "LABEL=FILE",
        value_parser = encryption_key::parse_label_file
    )]
    encryption_key_file: Vec<(String, PathBuf)>,
    /// Send a proof key.
    #[arg(long, help_heading = WITH_EACH_REQUEST, value_name = "FILE")]
    proof_key_file: Option<PathBuf>,
    #[command(flatten, next_help_heading = "Workload identity")]
    workload: workload::Options,
    #[command(flatten)]
    gateway: GatewayOptions,
}

fn main() -> Result<()> {
    let matches = cli().get_matches();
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
            Ok(Usage(message)) => clap::Error::raw(ErrorKind::ArgumentConflict, message)
                .format(&mut used(&cli(), &matches))
                .exit(),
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
    /// Whether the command connects anywhere.
    const fn connects(&self) -> bool {
        match self {
            Self::Encrypt(args) => args.checks(),
            Self::Verify { command } => command.connects(),
            Self::EncryptionKey { .. } | Self::ProofKey { .. } | Self::Completion { .. } => false,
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
        command,
    } = Cli::from_arg_matches(matches).unwrap_or_else(|error| error.exit());
    refuse_unused_gateway_options(matches, &command)?;
    let route = choose_route(&command, tor.as_ref(), proxy.as_deref(), onion).await?;
    // The dashboard serves production accounts.
    let dashboard = || route.network(Environment::Production);
    match command {
        Command::Serve(args) => run_serve(args, &route).await?,
        Command::Probe(args) => run_probe(args, &route).await?,
        Command::Register => account::register_account(&dashboard()?).await?,
        Command::Login(args) => account::login(args, &dashboard()?, route.onion).await?,
        Command::Logout => account::logout(&dashboard()?).await?,
        Command::Whoami(args) => whoami::run(&args, &dashboard()?).await?,
        Command::Organizations(args) => organizations::run(&args, &dashboard()?).await?,
        Command::Token(args) => workload::run(args, dashboard()?).await?,
        Command::Topup(args) => topup::run(args, &dashboard()?, route.onion).await?,
        Command::Cards { command } => cards::run(command, &dashboard()?).await?,
        Command::Policy { command } => policy::run(command, &route).await?,
        Command::Byok {
            command: ByokCommand::Check(args),
        } => byok::run(args, &route).await?,
        Command::EncryptionKey { command } => encryption_key::run(command).await?,
        Command::Encrypt(args) => encryption_key::encrypt(args, &route).await?,
        Command::Verify { command } => verify::run(command, &route).await?,
        Command::DownloadEvidence(args) => {
            let boot = verify::signing_boot(&args.file).await?;
            let network = route.network(args.environment)?;
            evidence_archive::download(args.environment, network, &boot)
                .await?
                .save(&args.output)
                .await?;
        }
        Command::ProofKey { command } => proof_key::run(command)?,
        Command::Api(args) => api::run(args, &dashboard()?).await?,
        Command::Completion { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "stogas", &mut script);
            std::io::Write::write_all(&mut std::io::stdout(), &script)?;
        }
    }
    Ok(())
}

async fn run_probe(args: ProbeArgs, route: &Route) -> Result<()> {
    let timeout = match args.timeout {
        Some(timeout) => timeout,
        None => route
            .network(args.environment)?
            .patient(Duration::from_secs(8)),
    };
    let report = stogas::probe::check(
        &stogas::TransportOptions {
            base_url: args.upstream,
            ..route.gateway(args.environment, &args.gateway).await?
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

async fn run_serve(input: ServeArgs, route: &Route) -> Result<()> {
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
                connections: input.connections,
                base_url: input.upstream,
                encryption_keys: keys
                    .into_iter()
                    .map(|(label, key)| (label, key.encoded.as_str().to_owned()))
                    .collect(),
                workload_identity,
                ..route.gateway(input.environment, &input.gateway).await?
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

/// JSON for a file that a person may open.
fn pretty_json(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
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

    /// Every command and option has one short line of help, so that the whole of a command's help
    /// fits a screen. The guide explains the rest, because a fact that help repeats goes stale
    /// in every copy that someone installed.
    #[test]
    fn help_is_one_short_line_for_each_command_and_option() {
        fn check(command: &clap::Command, path: &str) {
            let line = |text: Option<&clap::builder::StyledStr>, of: &str| {
                let text = text
                    .unwrap_or_else(|| panic!("{of} has no help"))
                    .to_string();
                assert!(
                    !text.contains('\n') && !text.contains(". ") && text.len() <= 80,
                    "the help of {of} is more than one short line: {text}"
                );
            };
            line(command.get_about(), path);
            assert!(command.get_long_about().is_none(), "{path}");
            for argument in command.get_arguments() {
                let of = format!("{path} {}", argument.get_id());
                if !argument.is_hide_set() {
                    line(argument.get_help(), &of);
                }
                assert!(argument.get_long_help().is_none(), "{of}");
                // A variable can hold a password, as a proxy's address does.
                assert!(
                    argument.get_env().is_none() || argument.is_hide_env_values_set(),
                    "{of}"
                );
            }
            for command in command.get_subcommands() {
                check(command, &format!("{path} {}", command.get_name()));
            }
        }
        let mut command = cli();
        check(&command, "stogas");
        let help = command
            .find_subcommand_mut("verify")
            .and_then(|command| command.find_subcommand_mut("record"))
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(help.ends_with(&format!("{GUIDE}\n")), "{help}");
    }

    #[test]
    fn verify_names_what_it_verifies_and_what_goes_with_it() {
        const ID: &str = "019a4a00-0000-7000-8000-00000000000a";
        let verify = |line: &str| {
            let arguments = line.replace("ID", ID);
            Cli::try_parse_from(["stogas", "verify"].into_iter().chain(arguments.split(' ')))
                .is_ok()
        };
        for valid in [
            "receipt response.json",
            "receipt response.json --request request.json --json",
            "receipt metadata.json --request request.json --response response.json",
            "receipt response.json --record record.json --evidence saved",
            "receipt response.json --share proof --hide request --hide response",
            "record ID",
            "record ID --organization ID --share proof --json",
            "record record.json --policy one.json --policy two.json",
            "record ID --proof-key-file proof.key --request request.json --response response.json",
            "record record.json --salts salts.json --request request.json --share proof --hide request",
            "evidence latest.json --json",
            "evidence -",
            "release dist",
            "release dist --evidence latest.json",
        ] {
            assert!(verify(valid), "{valid}");
        }
        for invalid in [
            // What to verify is always named.
            "latest.json",
            "receipt",
            "receipt --request request.json",
            "record --organization ID",
            // Hiding a side means something only in a shared proof.
            "receipt response.json --hide request",
            "receipt response.json --share proof --hide metadata",
            // A record holds only salted commitments, so content and salts go together, and the
            // salts have one source.
            "record ID --request request.json",
            "record ID --response response.json",
            "record ID --proof-key-file proof.key",
            "record ID --salts salts.json",
            "record ID --request request.json --salts salts.json --proof-key-file proof.key",
            // A policy belongs to a record.
            "receipt response.json --policy policy.json",
            "evidence latest.json --policy policy.json",
        ] {
            assert!(!verify(invalid), "{invalid}");
        }
        for kind in ["receipt response.json", "record ID", "evidence latest.json"] {
            assert_eq!(
                verify(&format!("{kind} --environment staging")),
                cfg!(feature = "staging"),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_time_limit_names_its_unit() {
        for (value, milliseconds) in [("1ms", 1), ("500ms", 500), ("8s", 8_000), ("2m", 120_000)] {
            assert_eq!(
                parse_timeout(value),
                Ok(Duration::from_millis(milliseconds)),
                "{value}"
            );
        }
        for value in ",s,8,0s,-8s,+8s,8 s,8S,1.5s,1h,4294967296s,8é".split(',') {
            assert!(parse_timeout(value).is_err(), "{value}");
        }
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
            (&["stogas", "whoami"], true),
            (&["stogas", "probe"], true),
            (&["stogas", "serve"], true),
            (&["stogas", "verify", "evidence", "evidence.json"], false),
            (&["stogas", "verify", "receipt", "response.json"], true),
            (
                &[
                    "stogas",
                    "verify",
                    "receipt",
                    "response.json",
                    "--evidence",
                    "saved",
                ],
                false,
            ),
            (
                &[
                    "stogas",
                    "verify",
                    "record",
                    "record.json",
                    "--evidence",
                    "saved",
                ],
                false,
            ),
            // The dashboard gives the proof of a request's ID.
            (
                &[
                    "stogas",
                    "verify",
                    "record",
                    "019a0000-0000-7000-8000-0000000000d1",
                    "--evidence",
                    "saved",
                ],
                true,
            ),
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
            (&["stogas", "verify", "release", "dist"], true),
            (
                &[
                    "stogas",
                    "verify",
                    "release",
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
        let commands: Vec<String> = Cli::command()
            .get_subcommands()
            .map(|command| command.get_name().to_owned())
            .collect();
        for shell in clap_complete::Shell::value_variants() {
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Cli::command(), "stogas", &mut script);
            let script = String::from_utf8(script).unwrap();
            for command in &commands {
                assert!(script.contains(command.as_str()), "{shell} lacks {command}");
            }
        }
    }

    /// Only the commands that verify a gateway take the options that say how to reach one. Of
    /// those, encrypting a credential reaches none, so it refuses an option that was typed.
    #[test]
    fn gateway_options_apply_only_where_a_gateway_is_verified() {
        const ID: &str = "11111111-1111-4111-8111-111111111111";
        let accepted = |line: &str| {
            let arguments = line.replace("ID", ID);
            let Ok(matches) = cli().try_get_matches_from(arguments.split(' ')) else {
                return false;
            };
            let command = Cli::from_arg_matches(&matches).unwrap().command;
            refuse_unused_gateway_options(&matches, &command).is_ok()
        };
        let options = "--security e2ee --key-exchange mlkem1024-x448-sntrup1277 --requirements r";
        for command in [
            "stogas serve",
            "stogas probe",
            "stogas byok check ID",
            "stogas policy edit organization",
            "stogas policy set organization",
            "stogas encrypt --organization ID --key main --policy policy.json",
        ] {
            assert!(accepted(&format!("{command} {options}")), "{command}");
        }
        for command in [
            "stogas login",
            "stogas policy get organization",
            "stogas policy hash",
            "stogas verify evidence latest.json",
            "stogas verify receipt response.json",
            "stogas encrypt --organization ID --key main --credential openai",
        ] {
            assert!(accepted(command), "{command}");
            for option in [
                "--security e2ee",
                "--key-exchange mlkem1024",
                "--requirements r",
            ] {
                assert!(
                    !accepted(&format!("{command} {option}")),
                    "{command} {option}"
                );
            }
        }
    }

    #[test]
    fn serve_uses_explicit_environment_and_transport_profile() {
        let cli = Cli::try_parse_from(["stogas", "serve"]).unwrap();
        let Command::Serve(ServeArgs {
            environment,
            connections,
            upstream,
            gateway,
            ..
        }) = cli.command
        else {
            panic!("wrong command")
        };
        assert_eq!(environment, Environment::Production);
        assert_eq!(connections, 1);
        // STOGAS_SECURITY from the test's environment would change the default.
        if std::env::var_os("STOGAS_SECURITY").is_none() {
            assert_eq!(gateway.security, stogas::SecurityMode::Tls);
        }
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
        let mut command = Cli::command();
        let serve = command.find_subcommand_mut("serve").unwrap();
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
    }
}

#[cfg(test)]
mod live_tests;
