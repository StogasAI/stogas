//! `stogas policy edit`: a saved policy in your own editor, saved again with the revision it
//! started from. Like `git commit` and `kubectl edit`, it opens `$VISUAL` or `$EDITOR`. With an
//! organization key it shows the values that the key encrypts in plain text and encrypts them
//! again when it saves, as `sops edit` does, so nobody keeps a copy of the policy in plain text.

use crate::{
    account,
    customer_encryption::{self, Opened, OrganizationKey},
    dashboard::{ApiError, Dashboard, printable},
    encryption_key::{self, parse_label},
    plugin_test,
    policy_check::{self, CheckGateway, GrantApi},
    topup::{parse_organization, uuid},
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::IsTerminal as _,
    path::{Path, PathBuf},
    process,
    sync::Mutex,
    time::{Duration, Instant},
};
use stogas::{TransportOptions, network::Network};

/// What can hold a policy, as the dashboard API names it.
const SCOPES: [&str; 6] = [
    "organization",
    "folder",
    "role",
    "member",
    "credential",
    "key",
];

/// Editors that read JSON Schema, such as VS Code, complete and check the file with this link.
/// It changes nothing in a policy.
pub const SCHEMA: &str = "https://stogas.ai/schemas/policy-v1.json";

/// The link of a file that an organization key opened, where the schema also takes a value to
/// encrypt as `{"encrypt": value}`.
const KEY_SCHEMA: &str = "https://stogas.ai/schemas/policy-edit-v1.json";

/// Which policy a command reads or saves, and the keys that open its encrypted values.
#[derive(clap::Args)]
pub struct Target {
    /// What holds the policy.
    #[arg(value_parser = SCOPES)]
    scope: String,
    /// Its ID, from Copy ID in its menu on the dashboard or from `stogas api`.
    ///
    /// The organization scope needs none.
    #[arg(value_parser = parse_id)]
    id: Option<String>,
    /// The organization's ID; without it, the one that `STOGAS_ORG` names, or else the first
    /// organization you joined.
    #[arg(long, value_parser = parse_organization)]
    organization: Option<String>,
    /// The file with your organization key.
    ///
    /// Each value that the key encrypts then reads in plain
    /// text as {"encrypt": value}, and saving encrypts every value of an export, redaction or
    /// screening plugin that is written so, after the gateway checks those plugins. To change
    /// keys, give the new key first and then the old one: saving encrypts what the old key opened
    /// with the new key.
    #[arg(long, conflicts_with = "key")]
    key_file: Vec<PathBuf>,
    /// The label of a key that `stogas encryption-key` saved for the organization on this
    /// machine, in place of --key-file.
    #[arg(long, value_parser = parse_label)]
    key: Vec<String>,
}

#[derive(clap::Args)]
pub struct SetArgs {
    #[command(flatten)]
    target: Target,
    /// The file with the policy. Without it, the CLI reads what is piped in.
    #[arg(long)]
    file: Option<PathBuf>,
    /// The revision that the policy was written from, as `stogas policy get` reports it.
    ///
    /// The save fails when the policy has another revision. Without it, the policy replaces
    /// whichever revision is saved.
    #[arg(long)]
    revision: Option<u64>,
    /// Report what saving would encrypt, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(clap::Args)]
pub struct TestPluginsArgs {
    #[command(flatten)]
    target: Target,
    /// A file with the policy to test in place of the saved one, such as a draft before you save
    /// it. Pass - to read what is piped in.
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Open a policy in $VISUAL or $EDITOR, and save it when you close the file.
    Edit(Target),
    /// Print a saved policy as JSON, for a script or an agent to read.
    Get(Target),
    /// Save a policy from a file or from what is piped in, without an editor or a question.
    Set(SetArgs),
    /// Send a test record to each export destination of a policy, and ask each of its screening
    /// services about a test request.
    ///
    /// The policy is a saved one or a file. The command prints what each one answered, and fails
    /// unless every destination accepts the record and every service allows or refuses the
    /// request. Without --key or --key-file, it opens encrypted settings with the keys that
    /// `stogas encryption-key` saved for the organization on this machine.
    TestPlugins(TestPluginsArgs),
    /// Print the SHA-512 that names a policy's content.
    ///
    /// The command reads a file or what is piped in. Request records name each policy by this
    /// value, and `Stogas-Accept-Policies` takes it. The command needs no account and sends
    /// nothing.
    Hash(HashArgs),
}

impl Command {
    /// Whether the command saves a policy, whose encrypted plugins a gateway checks first.
    pub const fn checks(&self) -> bool {
        matches!(self, Self::Edit(_) | Self::Set(_) | Self::TestPlugins(_))
    }
}

#[derive(clap::Args)]
pub struct HashArgs {
    /// The file with the policy. Without it, the CLI reads what is piped in.
    #[arg(long)]
    file: Option<PathBuf>,
}

fn parse_id(value: &str) -> Result<String, String> {
    uuid(value).ok_or_else(|| "an ID is a UUID, as Copy ID copies it on the dashboard".into())
}

pub async fn run(command: Command, network: &Network, gateway: TransportOptions) -> Result<()> {
    let (target, file) = match &command {
        Command::Edit(target) | Command::Get(target) => (target, None),
        Command::Set(args) => (&args.target, Some(args.file.as_deref())),
        Command::TestPlugins(args) => (&args.target, args.file.as_deref().map(Some)),
        Command::Hash(args) => {
            out!("{}", content_sha512(&read_input(args.file.as_deref())?)?)?;
            return Ok(());
        }
    };
    let Target {
        scope,
        id,
        organization,
        key_file,
        key,
    } = target;
    // An organization holds its own policy, so either argument names it.
    let (organization, id) = if scope == "organization" {
        if let (Some(id), Some(organization)) = (id, organization)
            && id != organization
        {
            usage!("the ID and --organization are different organizations; pass only one");
        }
        (id.clone().or_else(|| organization.clone()), None)
    } else {
        let id = id
            .clone()
            .with_context(|| format!("name the {scope} with its ID"))?;
        (organization.clone(), Some(id))
    };
    // A policy to save or test is read before anything is asked of the dashboard, so a missing or
    // unreadable file changes nothing.
    let input = file
        .map(|file| read_input(file.filter(|path| *path != Path::new("-"))))
        .transpose()?;
    let dashboard = account::signed_in(network).await?;
    let organization = match organization {
        Some(organization) => organization,
        None => account::default_organization(&dashboard).await?,
    };
    let id = id.unwrap_or_else(|| organization.clone());
    let mut keys = Vec::new();
    for path in key_file {
        keys.push(customer_encryption::read_key(path)?);
    }
    for label in key {
        keys.push(encryption_key::saved(&organization, label).await?);
    }
    let several_keys = keys.len() > 1;
    let remote = Remote::new(&dashboard, &organization, scope, &id);
    let gateway = policy_check::Verified(crate::route::VerifiedGateway::new(gateway));
    let opening = (!keys.is_empty())
        .then(|| Opening::new(&remote, keys, &organization, &dashboard, &gateway));
    let result = match (&command, &opening) {
        (Command::Edit(_), Some(api)) => edit_in_editor(api, scope, &id, several_keys).await,
        (Command::Edit(_), None) => edit_in_editor(&remote, scope, &id, false).await,
        (Command::Get(_), Some(api)) => get(api, scope).await,
        (Command::Get(_), None) => get(&remote, scope).await,
        (Command::Set(args), Some(api)) => report_set(api, scope, args, input).await,
        (Command::Set(args), None) => report_set(&remote, scope, args, input).await,
        (Command::TestPlugins(_), _) => {
            let keys = opening
                .as_ref()
                .map_or(&[][..], |opening| &opening.keys[..]);
            test_plugins(&remote, keys, &dashboard, &gateway, &organization, input)
                .await
                .map(drop)
        }
        (Command::Hash(_), _) => unreachable!("a hash needs no account"),
    };
    gateway.0.close().await;
    result
}

/// Tests the export destinations and the screening services of the file's policy, or else of the
/// saved one. Each key opens the values that it encrypted, so the gateway gets them in plain text
/// over its verified connection, as a check before a save does; values that no key opens stay
/// sealed and untested. Without keys from the command line, the keys are those that this machine
/// saved for the organization.
async fn test_plugins(
    remote: &impl PolicyApi,
    keys: &[OrganizationKey],
    api: &impl plugin_test::TestApi,
    gateway: &impl plugin_test::TestGateway,
    organization: &str,
    input: Option<Value>,
) -> Result<Vec<String>> {
    let document = match input {
        Some(document) => document,
        None => remote.read().await?.config,
    };
    let mut policy = settings(&document);
    let saved;
    let keys = if keys.is_empty() {
        saved = plugin_test::saved_keys(api, organization, &policy).await?;
        &saved[..]
    } else {
        keys
    };
    if !keys.is_empty() {
        policy = customer_encryption::open_policy(keys, organization, policy)?.0;
    }
    let (policy, _) = customer_encryption::marked_parts(policy)?;
    plugin_test::test(api, gateway, organization, &policy).await
}

/// The SHA-512 of a policy's RFC 8785 form, which is how a request record and the gateway name
/// its content. The schema link is no setting, and a document without settings is the empty
/// policy.
fn content_sha512(document: &Value) -> Result<String> {
    use sha2::{Digest as _, Sha512};
    let policy = match settings(document) {
        Value::Null => json!({}),
        policy => policy,
    };
    ensure!(
        policy.is_object(),
        "a policy is a JSON object, or null for no policy"
    );
    let (_, marked) = customer_encryption::marked_parts(policy.clone())?;
    ensure!(
        marked.is_empty(),
        "this policy marks values to encrypt, and each save encrypts them differently; hash what `stogas policy get` prints without a key"
    );
    let canonical =
        serde_json_canonicalizer::to_string(&policy).context("the policy has no canonical form")?;
    Ok(hex::encode(Sha512::digest(canonical.as_bytes())))
}

/// The policy to save, from its file or from what is piped in.
fn read_input(file: Option<&Path>) -> Result<Value> {
    let text = match file {
        Some(path) => {
            fs::read(path).with_context(|| format!("could not read {}", path.display()))?
        }
        None if std::io::stdin().is_terminal() => {
            usage!("pass the policy's file with --file, or pipe the policy in")
        }
        None => {
            let mut text = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut text)?;
            text
        }
    };
    // Some Windows editors start UTF-8 with a byte order mark, which JSON does not allow.
    parse(text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text))
        .context("the policy is not valid JSON")
}

/// Prints the saved policy as the editor shows it, and its revision apart from it, so that the
/// output is one JSON document.
async fn get(api: &impl PolicyApi, scope: &str) -> Result<()> {
    let saved = api.read().await?;
    out!(
        "{}",
        serde_json::to_string_pretty(&shown(&saved.config, api.schema()))?
    )?;
    eprintln!("Revision {} of the {scope} policy.", saved.revision);
    Ok(())
}

/// What `set` did with a policy.
#[derive(Debug, PartialEq, Eq)]
pub enum SetOutcome {
    Saved(u64),
    Unchanged(u64),
    /// Nothing was saved, by request. The policy stays at this revision.
    DryRun(u64),
}

/// Saves `document` over the saved policy, as an editor's save does, with nobody to ask: what
/// saving encrypts is reported before anything is sent, and a refusal ends the command.
pub async fn set(
    api: &impl PolicyApi,
    document: &Value,
    revision: Option<u64>,
    dry_run: bool,
) -> Result<SetOutcome> {
    let saved = api.read().await?;
    if let Some(expected) = revision
        && expected != saved.revision
    {
        bail!(
            "the policy is at revision {}, not {expected}; read it again with `stogas policy get`",
            saved.revision
        );
    }
    let edited = settings(document);
    if edited == settings(&saved.config) && !api.rewrites() {
        return Ok(SetOutcome::Unchanged(saved.revision));
    }
    // A dry run saves nothing, so wrong marks are reported here.
    if let Some(pointers) = api.encrypts(&edited)? {
        eprintln!("{}", encryption_preview(&pointers));
    }
    let document = linked(&edited, &saved.config);
    if dry_run {
        // It refuses what the save would refuse, so a script can check a policy before it saves.
        api.check(&document).await?;
        return Ok(SetOutcome::DryRun(saved.revision));
    }
    let record = api.save(&document, saved.revision).await?;
    Ok(SetOutcome::Saved(record.revision))
}

async fn report_set(
    api: &impl PolicyApi,
    scope: &str,
    args: &SetArgs,
    input: Option<Value>,
) -> Result<()> {
    let document = input.context("no policy was read")?;
    match set(api, &document, args.revision, args.dry_run).await? {
        SetOutcome::Saved(revision) => {
            eprintln!("Saved revision {revision} of the {scope} policy.");
        }
        SetOutcome::Unchanged(revision) => {
            eprintln!("No changes; the {scope} policy stays at revision {revision}.");
        }
        SetOutcome::DryRun(revision) => {
            eprintln!("Dry run; the {scope} policy stays at revision {revision}.");
        }
    }
    Ok(())
}

async fn edit_in_editor(
    api: &impl PolicyApi,
    scope: &str,
    id: &str,
    several_keys: bool,
) -> Result<()> {
    let directory = private_directory()?;
    let file = directory.join(format!("{scope}-{id}.json"));
    let mut editor = SystemEditor::from_environment();
    let mut ask = ask_on_terminal;
    if api.schema() == KEY_SCHEMA {
        eprintln!(
            "Your key opens the values that it encrypts as {{\"encrypt\": value}}. Saving \
             encrypts each value of an export, redaction or screening plugin that is written \
             so{}.",
            if several_keys {
                ", with the first key"
            } else {
                ""
            }
        );
    }
    let result = edit(api, &mut editor, &mut ask, &file).await;
    // An edit that was not saved stays for its author, in a directory only they can open.
    let kept = result.as_ref().is_err_and(|failure| failure.edited);
    if !kept {
        fs::remove_dir_all(&directory).ok();
    }
    match result {
        Ok(Outcome::Saved(revision)) => {
            eprintln!("Saved revision {revision} of the {scope} policy.");
        }
        Ok(Outcome::Unchanged(revision)) => {
            eprintln!("No changes; the {scope} policy stays at revision {revision}.");
            if editor.returned_at_once {
                eprintln!(
                    "Your editor returned at once. If it opens a window, set VISUAL to a command \
                     that waits until you close the file, such as `code --wait`."
                );
            }
        }
        Ok(Outcome::Cancelled(revision)) => {
            eprintln!("Cancelled; the {scope} policy stays at revision {revision}.");
        }
        Ok(Outcome::AlreadySaved(revision)) => {
            eprintln!("Revision {revision} of the {scope} policy already has your changes.");
        }
        Err(failure) if kept => {
            return Err(failure.error.context(format!(
                "nothing was saved; your edit is in {}",
                file.display()
            )));
        }
        Err(failure) => return Err(failure.error),
    }
    Ok(())
}

/// A policy as saved: its document, or null without one, and the revision that a change names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Saved {
    pub config: Value,
    pub revision: u64,
}

/// What `edit` reads and saves: the dashboard, or a stand-in in tests.
pub trait PolicyApi: Sync {
    fn read(&self) -> impl Future<Output = Result<Saved>> + Send;
    fn save(&self, config: &Value, revision: u64) -> impl Future<Output = Result<Saved>> + Send;
    /// Refuses `config` where its save would, and saves nothing.
    fn check(&self, config: &Value) -> impl Future<Output = Result<()>> + Send;
    /// The schema link of the file that shows what `read` returns.
    fn schema(&self) -> &'static str {
        SCHEMA
    }
    /// Whether saving what `read` returned would change what is stored, so that a file closed
    /// unchanged is saved too.
    fn rewrites(&self) -> bool {
        false
    }
    /// The JSON Pointers of the values that saving `config` encrypts, for its author to confirm
    /// before anything is sent. None when saving encrypts nothing by design.
    ///
    /// # Errors
    /// The marks are wrong, as the save would report.
    fn encrypts(&self, _config: &Value) -> Result<Option<Vec<String>>> {
        Ok(None)
    }
}

pub struct Remote<'a> {
    dashboard: &'a Dashboard,
    path: String,
    check: String,
}

impl<'a> Remote<'a> {
    pub fn new(dashboard: &'a Dashboard, organization: &str, scope: &str, id: &str) -> Self {
        Self {
            dashboard,
            path: format!("/api/{organization}/policies/{scope}/{id}"),
            check: format!("/api/{organization}/policies/check"),
        }
    }
}

impl PolicyApi for Remote<'_> {
    async fn read(&self) -> Result<Saved> {
        self.dashboard.get(&self.path).await
    }

    async fn save(&self, config: &Value, revision: u64) -> Result<Saved> {
        self.dashboard
            .put(
                &self.path,
                &json!({ "config": config, "revision": revision }),
            )
            .await
    }

    async fn check(&self, config: &Value) -> Result<()> {
        // The answer lists names that match nothing in the catalog, which a save accepts too.
        let _: Value = self
            .dashboard
            .post(&self.check, &json!({ "config": config }))
            .await?;
        Ok(())
    }
}

/// A policy with the values that organization keys encrypt in plain text. Reading marks each
/// `{"encrypt": value}`, and saving encrypts every value that is marked so with the first key,
/// after the gateway checks the plugins that hold them. A value that its author left as it was
/// keeps its envelope when the first key made it, so the other keys' values move to the first.
pub struct Opening<'a, A, G, C> {
    api: &'a A,
    keys: Vec<OrganizationKey>,
    organization: &'a str,
    grants: &'a G,
    gateway: &'a C,
    /// The values that the last read opened.
    opened: Mutex<Vec<Opened>>,
}

impl<'a, A, G, C> Opening<'a, A, G, C> {
    pub const fn new(
        api: &'a A,
        keys: Vec<OrganizationKey>,
        organization: &'a str,
        grants: &'a G,
        gateway: &'a C,
    ) -> Self {
        Self {
            api,
            keys,
            organization,
            grants,
            gateway,
            opened: Mutex::new(Vec::new()),
        }
    }
}

/// A mark or a plugin that cannot be encrypted, which another edit can fix.
fn unencryptable(error: &anyhow::Error) -> anyhow::Error {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        code: None,
        message: format!("{error:#}"),
        issues: Vec::new(),
    }
    .into()
}

impl<A: PolicyApi, G: GrantApi, C: CheckGateway> Opening<'_, A, G, C> {
    /// The policy as it is stored: the gateway checks the plugins that hold marked values, and
    /// the first key then encrypts those values.
    async fn sealed(&self, config: &Value) -> Result<Value> {
        let (plain, parts) =
            customer_encryption::marked_parts(config.clone()).map_err(|e| unencryptable(&e))?;
        if !parts.is_empty() {
            let source = customer_encryption::policy_check_source(&plain, &parts);
            policy_check::check(self.grants, self.gateway, self.organization, &source)
                .await
                .map_err(|e| unencryptable(&e))?;
        }
        let opened = self.opened.lock().expect("no panic holds the lock");
        customer_encryption::seal_policy(&self.keys[0], self.organization, plain, &parts, &opened)
            .map_err(|e| unencryptable(&e))
    }
}

impl<A: PolicyApi, G: GrantApi, C: CheckGateway> PolicyApi for Opening<'_, A, G, C> {
    async fn read(&self) -> Result<Saved> {
        let saved = self.api.read().await?;
        let (config, opened) =
            customer_encryption::open_policy(&self.keys, self.organization, saved.config)?;
        *self.opened.lock().expect("no panic holds the lock") = opened;
        Ok(Saved {
            config,
            revision: saved.revision,
        })
    }

    async fn save(&self, config: &Value, revision: u64) -> Result<Saved> {
        let saved = self.api.save(&self.sealed(config).await?, revision).await?;
        Ok(Saved {
            config: config.clone(),
            revision: saved.revision,
        })
    }

    async fn check(&self, config: &Value) -> Result<()> {
        self.api.check(&self.sealed(config).await?).await
    }

    fn schema(&self) -> &'static str {
        KEY_SCHEMA
    }

    fn encrypts(&self, config: &Value) -> Result<Option<Vec<String>>> {
        let (_, parts) =
            customer_encryption::marked_parts(config.clone()).map_err(|e| unencryptable(&e))?;
        Ok(Some(parts.into_iter().map(|part| part.pointer).collect()))
    }

    fn rewrites(&self) -> bool {
        let opened = self.opened.lock().expect("no panic holds the lock");
        opened.iter().any(|value| !value.sealed_by(&self.keys[0]))
    }
}

/// Opens a file for its author and returns once they close it.
pub trait Editor: Send {
    fn name(&self) -> &str;
    fn edit(&mut self, file: &Path) -> Result<()>;
}

/// `$VISUAL`, then `$EDITOR`, then the platform's own editor. The value runs through the shell,
/// as git runs it, so it can carry arguments such as `code --wait`.
struct SystemEditor {
    command: String,
    /// Whether the editor's last run ended within a second, as a window's launcher does.
    returned_at_once: bool,
}

impl SystemEditor {
    fn from_environment() -> Self {
        let configured = ["VISUAL", "EDITOR"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.trim().is_empty());
        let default = if cfg!(windows) { "notepad" } else { "vi" };
        Self {
            command: configured.unwrap_or_else(|| default.to_owned()),
            returned_at_once: false,
        }
    }
}

impl Editor for SystemEditor {
    fn name(&self) -> &str {
        &self.command
    }

    fn edit(&mut self, file: &Path) -> Result<()> {
        let started = Instant::now();
        let status = editor_command(&self.command, file)
            .status()
            .with_context(|| format!("could not start the editor `{}`", self.command))?;
        self.returned_at_once = started.elapsed() < Duration::from_secs(1);
        // The shell, and cmd on Windows, end with these codes when they find no such command.
        if matches!(status.code(), Some(127 | 9009)) {
            bail!(
                "could not find the editor `{}`; set VISUAL or EDITOR to one you have",
                self.command
            );
        }
        if !status.success() {
            bail!("the editor `{}` exited with {status}", self.command);
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn editor_command(editor: &str, file: &Path) -> process::Command {
    let mut command = process::Command::new("sh");
    command
        .arg("-c")
        .arg(format!("{editor} \"$@\""))
        .arg(editor)
        .arg(file);
    command
}

#[cfg(windows)]
fn editor_command(editor: &str, file: &Path) -> process::Command {
    use std::os::windows::process::CommandExt as _;
    let mut command = process::Command::new("cmd");
    command
        .arg("/C")
        .raw_arg(format!("{editor} \"{}\"", file.display()));
    command
}

/// What `edit` asks the policy's author.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Question {
    /// Whether to save, after the list of what saving encrypts.
    Save,
    /// Whether to open a file again that did not parse or that was refused.
    EditAgain,
    /// Whether to open the author's changes on a version that someone saved meanwhile.
    Review,
}

/// Asks on the terminal, yes by default. Without a terminal, or once its input ends, nobody can
/// answer: the edit that its author closed is then saved, as a scripted editor expects, and no
/// file opens again.
fn ask_on_terminal(question: Question) -> bool {
    let text = match question {
        Question::Save => "Save?",
        Question::EditAgain => "Edit it again?",
        Question::Review => "Review the combined policy in your editor?",
    };
    if !std::io::stdin().is_terminal() {
        return question == Question::Save;
    }
    account::read_line(&format!("{text} [Y/n] "))
        .is_ok_and(|answer| !matches!(answer.to_ascii_lowercase().as_str(), "n" | "no"))
}

/// What saving encrypts, for the author to compare with what they meant to keep secret.
fn encryption_preview(pointers: &[String]) -> String {
    if pointers.is_empty() {
        return format!(
            "Saving encrypts no value, because none is written as {{\"{}\": value}}. Every \
             value is saved in plain text.",
            customer_encryption::MARK
        );
    }
    let mut lines = vec!["Saving encrypts these values:".to_owned()];
    lines.extend(
        pointers
            .iter()
            .map(|pointer| format!("  {}", printable(pointer))),
    );
    lines.push("Every other value is saved in plain text.".to_owned());
    lines.join("\n")
}

/// A new directory that only this user can open, because a policy can hold secrets in plain text,
/// such as an export's header values.
fn private_directory() -> Result<PathBuf> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|error| anyhow!("no randomness: {error}"))?;
    let directory = std::env::temp_dir().join(format!("stogas-policy-{}", hex::encode(random)));
    #[cfg(unix)]
    let builder = {
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    // Windows gives each user a temporary directory that no other user can open.
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder
        .create(&directory)
        .with_context(|| format!("could not create {}", directory.display()))?;
    Ok(directory)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Saved(u64),
    Unchanged(u64),
    Cancelled(u64),
    AlreadySaved(u64),
}

/// A failed edit, and whether the file holds an edit that was not saved.
pub struct Failure {
    pub error: anyhow::Error,
    pub edited: bool,
}

impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(error: E) -> Self {
        Self {
            error: error.into(),
            edited: false,
        }
    }
}

/// Writes the saved policy to `file`, opens it, and saves what its author leaves there. An empty
/// file cancels. A file that does not parse, or that the dashboard refuses, opens again on request
/// with the author's text. When someone saved the policy meanwhile, the author's changes move onto
/// that version, as the dashboard's editor moves them, and open for review before saving.
pub async fn edit(
    api: &impl PolicyApi,
    editor: &mut impl Editor,
    ask: &mut (impl FnMut(Question) -> bool + Send),
    file: &Path,
) -> Result<Outcome, Failure> {
    let mut saved = api.read().await?;
    write_private(file, &shown(&saved.config, api.schema()))?;
    eprintln!(
        "Opening revision {} in `{}`. Close the file to save it, or empty it to cancel.",
        saved.revision,
        printable(editor.name())
    );
    let kept = |error: anyhow::Error| Failure {
        error,
        edited: true,
    };
    // After the first round, the file holds the author's edit or the combined policy.
    let mut again = false;
    loop {
        let opened = editor
            .edit(file)
            .and_then(|()| {
                fs::read(file).with_context(|| format!("could not read {}", file.display()))
            })
            .map_err(|error| Failure {
                error,
                edited: again,
            });
        let text = opened?;
        again = true;
        // Some Windows editors start UTF-8 with a byte order mark, which JSON does not allow.
        let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&text);
        if text.iter().all(u8::is_ascii_whitespace) {
            return Ok(Outcome::Cancelled(saved.revision));
        }
        let edited = match parse(text) {
            Ok(document) => settings(&document),
            Err(error) => {
                eprintln!("The file is not valid JSON: {error}");
                if ask(Question::EditAgain) {
                    continue;
                }
                return Err(kept(error));
            }
        };
        let current = settings(&saved.config);
        if edited == current && !api.rewrites() {
            return Ok(Outcome::Unchanged(saved.revision));
        }
        // A value that its author forgot to mark would be saved readable, and a saved version
        // stays in the policy's history, so they see what is encrypted before anything is sent.
        // Wrong marks reach the save, whose refusal offers another edit.
        if let Ok(Some(pointers)) = api.encrypts(&edited) {
            eprintln!("{}", encryption_preview(&pointers));
            if !ask(Question::Save) {
                if ask(Question::EditAgain) {
                    continue;
                }
                return Err(kept(anyhow!("you chose not to save")));
            }
        }
        let error = match api
            .save(&linked(&edited, &saved.config), saved.revision)
            .await
        {
            Ok(record) => return Ok(Outcome::Saved(record.revision)),
            Err(error) => error,
        };
        let refusal = error.downcast_ref::<ApiError>();
        if refusal.is_some_and(|refusal| refusal.code.as_deref() == Some("POLICY_CHANGED")) {
            let latest = api.read().await.map_err(kept)?;
            let rebased = rebase(&current, &settings(&latest.config), &edited);
            saved = latest;
            if rebased.config == settings(&saved.config) {
                return Ok(Outcome::AlreadySaved(saved.revision));
            }
            write_private(file, &shown(&rebased.config, api.schema())).map_err(kept)?;
            report_rebase(saved.revision, &rebased);
            if ask(Question::Review) {
                continue;
            }
            return Err(kept(anyhow!(
                "revision {} changed the policy while you edited it",
                saved.revision
            )));
        }
        if refusal.is_some_and(fixable) {
            eprintln!("The policy was not saved: {error}");
            if ask(Question::EditAgain) {
                continue;
            }
        }
        return Err(kept(error));
    }
}

/// Tells the author which settings moved when their changes went onto a newer revision.
fn report_rebase(revision: u64, rebased: &Rebased) {
    eprintln!(
        "Someone saved revision {revision} while you edited, so your changes now apply to it."
    );
    if !rebased.conflicts.is_empty() {
        eprintln!(
            "You both changed these, and your values stay: {}",
            printable(&rebased.conflicts.join(", "))
        );
    }
    if !rebased.newer.is_empty() {
        eprintln!(
            "Only revision {revision} changed these: {}",
            printable(&rebased.newer.join(", "))
        );
    }
}

/// Whether a refusal is about the policy itself, which another edit can fix.
fn fixable(refusal: &ApiError) -> bool {
    matches!(
        refusal.status,
        StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNPROCESSABLE_ENTITY
    ) || refusal.code.as_deref() == Some("INVALID_API_KEY_CONFIG")
}

fn write_private(file: &Path, document: &Value) -> Result<()> {
    let mut text = serde_json::to_string_pretty(document)?;
    text.push('\n');
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut handle = options
        .open(file)
        .with_context(|| format!("could not write {}", file.display()))?;
    std::io::Write::write_all(&mut handle, text.as_bytes())
        .with_context(|| format!("could not write {}", file.display()))
}

/// The file's form of a policy: the schema link, then its settings, two-space indented as the
/// dashboard's editor shows them.
fn shown(config: &Value, schema: &str) -> Value {
    let mut document = Map::new();
    document.insert("$schema".into(), schema.into());
    if let Value::Object(fields) = config {
        for (key, value) in fields {
            if key != "$schema" {
                document.insert(key.clone(), value.clone());
            }
        }
    }
    Value::Object(document)
}

/// What a document sets, without the schema link. A document without settings, such as `{}`,
/// saves as no policy, which is null.
fn settings(document: &Value) -> Value {
    let Value::Object(fields) = document else {
        return document.clone();
    };
    let settings: Map<String, Value> = fields
        .iter()
        .filter(|(key, value)| !(*key == "$schema" && (*value == SCHEMA || *value == KEY_SCHEMA)))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if settings.is_empty() {
        Value::Null
    } else {
        Value::Object(settings)
    }
}

/// The settings to save, with the schema link only where the saved policy keeps one.
fn linked(settings: &Value, saved: &Value) -> Value {
    if settings.is_object() && saved.get("$schema").is_some() {
        shown(settings, SCHEMA)
    } else {
        settings.clone()
    }
}

/// One JSON value. A repeated key is refused, as the dashboard refuses it, instead of the last
/// value silently winning.
fn parse(text: &[u8]) -> Result<Value> {
    Ok(stogas_sigstore::strict_json::from_slice(text)?)
}

/// A draft's changes applied to a newer version of the policy it started from.
#[derive(Debug, PartialEq)]
struct Rebased {
    config: Value,
    /// Settings that both versions changed differently; the draft's value stays.
    conflicts: Vec<String>,
    /// Settings that only the newer version changed.
    newer: Vec<String>,
}

// Sections and their settings merge separately. A setting's value, such as a sort list, the named
// request limits or an encrypted plugin, changes as one unit, and so does each rule. The
// dashboard's editor merges the same way.
const SETTING_DEPTH: usize = 2;

/// Applies the changes that `draft` made to `base` onto `latest`. No policy reads as an empty one,
/// and an empty result is no policy.
fn rebase(base: &Value, latest: &Value, draft: &Value) -> Rebased {
    let read = |value: &Value| {
        if value.is_null() {
            Value::Object(Map::new())
        } else {
            value.clone()
        }
    };
    let mut report = Report::default();
    let merged = merge(
        Some(&read(base)),
        Some(&read(latest)),
        Some(&read(draft)),
        &[],
        &mut report,
    );
    let config = match merged {
        Some(Value::Object(fields)) if !fields.is_empty() => Value::Object(fields),
        _ => Value::Null,
    };
    Rebased {
        config,
        conflicts: report.conflicts,
        newer: report.newer,
    }
}

#[derive(Default)]
struct Report {
    conflicts: Vec<String>,
    newer: Vec<String>,
}

/// Whether the versions of the value at `path` change as one unit, not key by key.
fn is_unit(path: &[String], versions: &[Option<&Value>]) -> bool {
    path.len() >= SETTING_DEPTH
        || versions
            .iter()
            .any(|value| value.is_some_and(|value| !value.is_object()))
}

fn fields(value: Option<&Value>) -> Map<String, Value> {
    value
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// The keys of both objects, the first one's first.
fn keys(first: &Map<String, Value>, second: &Map<String, Value>) -> Vec<String> {
    let mut keys: Vec<String> = first.keys().cloned().collect();
    keys.extend(
        second
            .keys()
            .filter(|key| !first.contains_key(*key))
            .cloned(),
    );
    keys
}

/// `path` and one more key.
fn with(path: &[String], key: &str) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(key.to_owned());
    path
}

/// Collects the units that differ between two versions.
fn changes(from: Option<&Value>, to: Option<&Value>, path: &[String], out: &mut Vec<String>) {
    if from == to {
        return;
    }
    if is_unit(path, &[from, to]) {
        out.push(path.join("."));
        return;
    }
    let (from, to) = (fields(from), fields(to));
    for key in keys(&from, &to) {
        changes(from.get(&key), to.get(&key), &with(path, &key), out);
    }
}

fn merge(
    base: Option<&Value>,
    latest: Option<&Value>,
    draft: Option<&Value>,
    path: &[String],
    report: &mut Report,
) -> Option<Value> {
    if latest == draft {
        return latest.cloned();
    }
    if base == draft {
        changes(base, latest, path, &mut report.newer);
        return latest.cloned();
    }
    if base == latest {
        return draft.cloned();
    }
    if is_unit(path, &[base, latest, draft]) {
        report.conflicts.push(path.join("."));
        return draft.cloned();
    }
    let (from, to, edited) = (fields(base), fields(latest), fields(draft));
    let mut merged = Map::new();
    for key in keys(&to, &edited) {
        let value = merge(
            from.get(&key),
            to.get(&key),
            edited.get(&key),
            &with(path, &key),
            report,
        );
        if let Some(value) = value {
            merged.insert(key, value);
        }
    }
    // A section without settings has no effect, and some sections must not be empty.
    (!merged.is_empty()).then_some(Value::Object(merged))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::policy_check::tests::{Api, ORGANIZATION, gateway};
    use std::{collections::VecDeque, sync::Mutex};

    // Records, the gateway and the dashboard name a policy by this value, so the file's
    // formatting, key order and schema link must not change it.
    #[test]
    fn a_policy_hash_names_its_settings_alone() {
        const EMPTY: &str = "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd";
        for empty in [json!({}), json!({ "$schema": SCHEMA }), Value::Null] {
            assert_eq!(content_sha512(&empty).unwrap(), EMPTY);
        }
        let policy =
            json!({ "limits": { "rpm": 5 }, "access": { "countries": { "allow": ["US"] } } });
        let reordered: Value = serde_json::from_str(
            &format!("{{\n \"$schema\": \"{SCHEMA}\", \"access\": {{\"countries\": {{\"allow\": [\"US\"]}}}},\n \"limits\": {{\"rpm\": 5}}}}"),
        )
        .unwrap();
        let expected = {
            use sha2::{Digest as _, Sha512};
            hex::encode(Sha512::digest(
                br#"{"access":{"countries":{"allow":["US"]}},"limits":{"rpm":5}}"#,
            ))
        };
        assert_eq!(content_sha512(&policy).unwrap(), expected);
        assert_eq!(content_sha512(&reordered).unwrap(), expected);
        assert_ne!(
            content_sha512(&json!({ "limits": { "rpm": 6 } })).unwrap(),
            content_sha512(&json!({ "limits": { "rpm": 5 } })).unwrap()
        );
        assert!(content_sha512(&json!([1])).is_err());
    }

    #[test]
    fn shows_the_schema_link_and_saves_only_the_settings() {
        assert_eq!(shown(&Value::Null, SCHEMA), json!({ "$schema": SCHEMA }));
        let policy = json!({ "limits": { "rpm": 5 } });
        let file = shown(&policy, SCHEMA);
        assert_eq!(
            serde_json::to_string_pretty(&file).unwrap(),
            format!("{{\n  \"$schema\": \"{SCHEMA}\",\n  \"limits\": {{\n    \"rpm\": 5\n  }}\n}}")
        );
        assert_eq!(settings(&file), policy);
        // Without settings, a document is no policy, as the dashboard saves it.
        for empty in [json!({}), json!({ "$schema": SCHEMA }), Value::Null] {
            assert_eq!(settings(&empty), Value::Null);
        }
        // Another link is not this one, so the dashboard names the mistake.
        let wrong = json!({ "$schema": "https://example.com/schema.json" });
        assert_eq!(settings(&wrong), wrong);
        // A saved policy keeps its own link; others gain none.
        let linked_policy = json!({ "$schema": SCHEMA, "limits": { "rpm": 5 } });
        assert_eq!(linked(&policy, &linked_policy), linked_policy);
        assert_eq!(linked(&policy, &policy), policy);
        assert_eq!(linked(&Value::Null, &linked_policy), Value::Null);
    }

    #[test]
    fn reads_one_json_value_and_refuses_repeated_keys() {
        assert_eq!(
            parse(br#"{"b":1,"a":2}"#)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert!(
            parse(br#"{"limits":{},"limits":{}}"#)
                .unwrap_err()
                .to_string()
                .contains("duplicate JSON key: limits")
        );
        assert!(parse(b"{} {}").is_err());
        assert_eq!(
            parse_id("0192F3A4-5B6C-7D8E-9F01-000000000001").as_deref(),
            Ok("0192f3a4-5b6c-7d8e-9f01-000000000001")
        );
        assert!(parse_id("../keys").is_err());
    }

    /// The dashboard's editor merges with `rebasePolicySource`, and both read these cases, so that
    /// both editors combine the same edits the same way.
    #[test]
    fn merges_a_draft_as_the_dashboard_does() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/policy-rebase-v1.json"
        ))
        .unwrap();
        let labels = |value: &Value| {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|label| label.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let sorted = |mut labels: Vec<String>| {
            labels.sort();
            labels
        };
        for case in vectors["cases"].as_array().unwrap() {
            let rebased = rebase(&case["base"], &case["latest"], &case["draft"]);
            let name = &case["name"];
            assert_eq!(rebased.config, case["policy"], "{name}");
            assert_eq!(
                sorted(rebased.conflicts),
                labels(&case["conflicts"]),
                "{name}"
            );
            assert_eq!(sorted(rebased.newer), labels(&case["newer"]), "{name}");
        }

        // A newer version that already has the draft's changes comes back as it is, in its order.
        let latest = json!({ "timeouts": { "totalSeconds": 30 }, "routing": { "retries": 2 } });
        let rebased = rebase(
            &json!({ "timeouts": { "totalSeconds": 60 } }),
            &latest,
            &json!({ "routing": { "retries": 2 }, "timeouts": { "totalSeconds": 30 } }),
        );
        assert_eq!(rebased.config.to_string(), latest.to_string());
        assert!(rebased.conflicts.is_empty() && rebased.newer.is_empty());
    }

    /// Answers reads and saves from a script, and records each save and each check.
    struct Script {
        reads: Mutex<VecDeque<Saved>>,
        saves: Mutex<VecDeque<Result<Saved, ApiError>>>,
        sent: Mutex<Vec<(Value, u64)>>,
        checked: Mutex<Vec<Value>>,
    }

    impl Script {
        fn new(reads: Vec<Saved>, saves: Vec<Result<Saved, ApiError>>) -> Self {
            Self {
                reads: Mutex::new(reads.into()),
                saves: Mutex::new(saves.into()),
                sent: Mutex::default(),
                checked: Mutex::default(),
            }
        }

        fn sent(&self) -> Vec<(Value, u64)> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl PolicyApi for Script {
        async fn read(&self) -> Result<Saved> {
            Ok(self
                .reads
                .lock()
                .unwrap()
                .pop_front()
                .expect("an unscripted read"))
        }

        async fn save(&self, config: &Value, revision: u64) -> Result<Saved> {
            self.sent.lock().unwrap().push((config.clone(), revision));
            let answer = self
                .saves
                .lock()
                .unwrap()
                .pop_front()
                .expect("an unscripted save");
            Ok(answer?)
        }

        /// Refuses a fractional rate limit, as Control does.
        async fn check(&self, config: &Value) -> Result<()> {
            self.checked.lock().unwrap().push(config.clone());
            if config
                .pointer("/limits/rpm")
                .is_some_and(|rpm| !rpm.is_u64())
            {
                return Err(refused(
                    StatusCode::BAD_REQUEST,
                    "VALIDATION_ERROR",
                    "limits.rpm must be a whole number",
                )
                .into());
            }
            Ok(())
        }
    }

    /// Writes each scripted text in turn, after checking what the file held.
    pub struct Typist {
        steps: VecDeque<(Option<Value>, String)>,
    }

    impl Editor for Typist {
        fn name(&self) -> &'static str {
            "typist"
        }

        fn edit(&mut self, file: &Path) -> Result<()> {
            let (expected, text) = self.steps.pop_front().expect("an unscripted edit");
            if let Some(expected) = expected {
                let shown = fs::read_to_string(file)?;
                assert_eq!(serde_json::from_str::<Value>(&shown)?, expected);
                assert!(shown.ends_with("}\n"));
            }
            fs::write(file, text)?;
            Ok(())
        }
    }

    fn saved(config: Value, revision: u64) -> Saved {
        Saved { config, revision }
    }

    fn refused(status: StatusCode, code: &str, message: &str) -> ApiError {
        ApiError {
            status,
            code: Some(code.into()),
            message: message.into(),
            issues: Vec::new(),
        }
    }

    /// Runs `edit` with a scripted editor and answers, and returns its result and the file it
    /// left. The author always confirms a save; the answers are for the other questions.
    pub async fn run_edit(
        api: &impl PolicyApi,
        steps: Vec<(Option<Value>, &str)>,
        answers: Vec<bool>,
    ) -> (Result<Outcome, Failure>, String) {
        let directory = private_directory().unwrap();
        let file = directory.join("key.json");
        let mut answers = VecDeque::from(answers);
        let mut ask = |question: Question| {
            question == Question::Save || answers.pop_front().expect("an unscripted question")
        };
        let mut typist = Typist {
            steps: steps
                .into_iter()
                .map(|(expected, text)| (expected, text.to_owned()))
                .collect(),
        };
        let result = edit(api, &mut typist, &mut ask, &file).await;
        assert!(typist.steps.is_empty() && answers.is_empty());
        let left = fs::read_to_string(&file).unwrap_or_default();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&directory), 0o700);
            assert_eq!(mode(&file), 0o600);
        }
        fs::remove_dir_all(directory).unwrap();
        (result, left)
    }

    #[tokio::test]
    async fn saves_a_change_with_the_revision_it_started_from() {
        let api = Script::new(
            vec![saved(json!({ "limits": { "rpm": 5 } }), 7)],
            vec![Ok(saved(json!({ "limits": { "rpm": 9 } }), 8))],
        );
        let (result, _) = run_edit(
            &api,
            vec![(
                Some(json!({ "$schema": SCHEMA, "limits": { "rpm": 5 } })),
                // A byte order mark and the schema link are not part of the policy.
                "\u{feff}{\"$schema\":\"https://stogas.ai/schemas/policy-v1.json\",\"limits\":{\"rpm\":9}}",
            )],
            vec![],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Saved(8)));
        assert_eq!(api.sent(), [(json!({ "limits": { "rpm": 9 } }), 7)]);
    }

    #[tokio::test]
    async fn set_saves_a_piped_policy_without_an_editor_or_a_question() {
        let policy = json!({ "limits": { "rpm": 5 } });
        let change = json!({ "$schema": SCHEMA, "limits": { "rpm": 9 } });
        // A revision that the policy has left refuses the save, and nothing is sent.
        let api = Script::new(vec![saved(policy.clone(), 7)], vec![]);
        assert_eq!(
            set(&api, &change, Some(6), false)
                .await
                .unwrap_err()
                .to_string(),
            "the policy is at revision 7, not 6; read it again with `stogas policy get`"
        );
        // The same policy again, and a dry run, save nothing.
        let api = Script::new(
            vec![saved(policy.clone(), 7), saved(policy.clone(), 7)],
            vec![],
        );
        assert_eq!(
            set(&api, &policy, None, false).await.unwrap(),
            SetOutcome::Unchanged(7)
        );
        assert_eq!(
            set(&api, &change, Some(7), true).await.unwrap(),
            SetOutcome::DryRun(7)
        );
        assert_eq!(api.sent(), []);
        // A dry run refuses what the save would refuse.
        let api = Script::new(vec![saved(json!({}), 7)], vec![]);
        assert!(
            set(&api, &json!({ "limits": { "rpm": 1.5 } }), None, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("limits.rpm must be a whole number")
        );
        assert_eq!(api.sent(), []);
        // A change saves the settings with the revision that was read, and a refusal is the
        // command's error.
        let api = Script::new(
            vec![saved(policy.clone(), 7), saved(policy, 8)],
            vec![
                Ok(saved(Value::Null, 8)),
                Err(refused(
                    StatusCode::BAD_REQUEST,
                    "INVALID_API_KEY_CONFIG",
                    "limits.rpm must be a whole number",
                )),
            ],
        );
        assert_eq!(
            set(&api, &change, None, false).await.unwrap(),
            SetOutcome::Saved(8)
        );
        assert!(
            set(&api, &json!({ "limits": { "rpm": 1.5 } }), None, false)
                .await
                .unwrap_err()
                .to_string()
                .contains("limits.rpm must be a whole number")
        );
        assert_eq!(
            api.sent(),
            [
                (json!({ "limits": { "rpm": 9 } }), 7),
                (json!({ "limits": { "rpm": 1.5 } }), 8)
            ]
        );
    }

    #[tokio::test]
    async fn set_with_a_key_encrypts_the_marked_values_as_the_editor_does() {
        let key = customer_encryption::generate().unwrap();
        let api = Script::new(
            vec![saved(Value::Null, 1), saved(Value::Null, 1)],
            vec![Ok(saved(Value::Null, 2))],
        );
        let grants = Api(Mutex::new(Vec::new()));
        let valid = gateway(StatusCode::OK, json!({ "status": "valid" }));
        let opening = Opening::new(&api, vec![key], ORGANIZATION, &grants, &valid);
        let document = json!({
            "$schema": KEY_SCHEMA,
            "plugins": { "export": { "destinations": [
                { "url": { "encrypt": "https://audit.example.com/b?token=t" }, "content": false }
            ] } }
        });
        // A dry run names what saving would encrypt, has the gateway check the plugin and
        // Control check the encrypted policy, and saves nothing.
        assert_eq!(
            opening.encrypts(&settings(&document)).unwrap(),
            Some(vec!["/plugins/export/destinations/0/url".to_owned()])
        );
        assert_eq!(
            set(&opening, &document, None, true).await.unwrap(),
            SetOutcome::DryRun(1)
        );
        assert_eq!(valid.sent.lock().unwrap().len(), 1);
        let checked = api.checked.lock().unwrap().clone();
        let [checked] = &checked[..] else {
            panic!("the dry run checks the encrypted policy once")
        };
        assert!(!checked.to_string().contains("audit.example.com"));
        assert_eq!(api.sent(), []);
        // The gateway's refusal of a plugin is the dry run's error.
        let invalid = gateway(
            StatusCode::BAD_REQUEST,
            json!({ "error": { "message": "the export destination is not HTTPS" } }),
        );
        let dry = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let key = vec![customer_encryption::generate().unwrap()];
        let refusing = Opening::new(&dry, key, ORGANIZATION, &grants, &invalid);
        assert!(
            set(&refusing, &document, None, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("the export destination is not HTTPS")
        );
        assert!(dry.checked.lock().unwrap().is_empty() && dry.sent().is_empty());
        assert_eq!(
            set(&opening, &document, Some(1), false).await.unwrap(),
            SetOutcome::Saved(2)
        );
        // A dry run reports a mark inside another mark, which no save would report for it.
        let nested = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let other = vec![customer_encryption::generate().unwrap()];
        let wrong = Opening::new(&nested, other, ORGANIZATION, &grants, &valid);
        let inside = json!({ "plugins": { "export": { "destinations": { "encrypt": [
            { "url": { "encrypt": "https://audit.example.com/b?token=t" } }
        ] } } } });
        assert!(
            set(&wrong, &inside, None, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("which is encrypted as a whole")
        );
        assert_eq!(nested.sent(), []);
        let [(sent, 1)] = &api.sent()[..] else {
            panic!("one save with the revision that was read");
        };
        let destination = &sent["plugins"]["export"]["destinations"][0];
        assert!(destination["url"]["encrypted"]["blob"].is_string());
        assert_eq!(destination["content"], json!(false));
        assert!(!sent.to_string().contains("audit"));
        // What `get` prints with the key is what `set` takes back unchanged.
        let reread = Script::new(vec![saved(sent.clone(), 2), saved(sent.clone(), 2)], vec![]);
        let opening = Opening {
            api: &reread,
            ..opening
        };
        let printed = shown(&opening.read().await.unwrap().config, opening.schema());
        assert_eq!(printed, document);
        assert_eq!(
            set(&opening, &printed, None, false).await.unwrap(),
            SetOutcome::Unchanged(2)
        );
    }

    /// A policy whose export destination and redaction literals `key` encrypts.
    fn encrypted_policy(key: &OrganizationKey, policy: Value) -> Value {
        let parts = customer_encryption::policy_parts(
            &policy,
            &[
                "/plugins/export/destinations/0".into(),
                "/plugins/redaction/literals".into(),
            ],
        )
        .unwrap();
        customer_encryption::seal_policy(key, ORGANIZATION, policy, &parts, &[]).unwrap()
    }

    /// The gateway's answer for the policy's first export destination, which took the test record.
    fn accepted_destination(status: u16) -> Value {
        json!({
            "plugin": "export", "index": 0, "name": "Destination 1", "status": status,
            "passed": true, "message": format!("Accepted ({status})")
        })
    }

    /// The gateway's answer for the policy's export, whose encrypted settings no key opened.
    fn untested_export() -> Value {
        json!({
            "plugin": "export", "name": "Export",
            "message": "Not tested, because the test has no key for its encrypted settings"
        })
    }

    // A plugin test sends what each key opens in plain text over the verified connection, and
    // a value that no key opens as it is stored, which the gateway reports as untested.
    #[tokio::test]
    async fn a_plugin_test_sends_each_value_that_a_key_opens_in_plain_text() {
        let key = customer_encryption::generate().unwrap();
        let destination = json!({ "url": "https://logs.example.com/a?token=t" });
        let plain = json!({ "plugins": {
            "export": { "destinations": [destination.clone()] },
            "redaction": { "literals": [{ "values": ["Falcon"] }] }
        } });
        let stored = encrypted_policy(&key, plain.clone());
        let api = Script::new(
            vec![saved(stored.clone(), 7), saved(stored.clone(), 7)],
            vec![],
        );
        let accepted = plugin_test::tests::gateway(
            StatusCode::OK,
            json!({ "results": [accepted_destination(200)], "untested": [] }),
        );
        let lines = test_plugins(
            &api,
            &[key],
            &plugin_test::tests::Api,
            &accepted,
            ORGANIZATION,
            None,
        )
        .await
        .unwrap();
        assert_eq!(lines, ["Destination 1: Accepted (200)"]);
        assert_eq!(
            accepted.sent.lock().unwrap()[0].1,
            json!({ "policy": plain })
        );
        let sealed = plugin_test::tests::gateway(
            StatusCode::OK,
            json!({ "results": [], "untested": [untested_export()] }),
        );
        assert!(
            test_plugins(
                &api,
                &[],
                &plugin_test::tests::Api,
                &sealed,
                ORGANIZATION,
                None
            )
            .await
            .is_err()
        );
        assert_eq!(
            sealed.sent.lock().unwrap()[0].1,
            json!({ "policy": stored })
        );
        // A draft's marks are its plain values, and its schema link is no setting.
        let draft = json!({
            "$schema": KEY_SCHEMA,
            "plugins": { "export": { "destinations": [{ "url": { "encrypt": "https://draft.example/" } }] } }
        });
        let tested = plugin_test::tests::gateway(
            StatusCode::OK,
            json!({ "results": [accepted_destination(202)], "untested": [] }),
        );
        test_plugins(
            &api,
            &[],
            &plugin_test::tests::Api,
            &tested,
            ORGANIZATION,
            Some(draft),
        )
        .await
        .unwrap();
        assert_eq!(
            tested.sent.lock().unwrap()[0].1,
            json!({ "policy": { "plugins": { "export": { "destinations": [{ "url": "https://draft.example/" }] } } } })
        );
    }

    // Without a key on the command line, a plugin test opens what the keys that this machine saved
    // for the organization encrypt, found by the labels that the organization registers.
    #[tokio::test]
    async fn a_plugin_test_opens_settings_with_the_keys_saved_for_the_organization() {
        struct Labeled(String);
        impl plugin_test::TestApi for Labeled {
            async fn grant(&self, organization: &str) -> Result<zeroize::Zeroizing<String>> {
                plugin_test::TestApi::grant(&plugin_test::tests::Api, organization).await
            }
            async fn labels(&self, _: &str) -> Result<Vec<(String, String)>> {
                Ok(vec![
                    ("unused".into(), "0".repeat(64)),
                    ("saved-exports".into(), self.0.clone()),
                ])
            }
        }
        let key = customer_encryption::generate().unwrap();
        crate::credentials::save_key(ORGANIZATION, "saved-exports", key.encoded.clone())
            .await
            .unwrap();
        let plain = json!({
            "plugins": { "export": { "destinations": [{ "url": "https://logs.example.com/saved" }] } },
            "rules": { "eu": { "plugins": {
                "screening": { "services": [{ "url": "https://check.example.com/eu" }] }
            } } }
        });
        let parts = customer_encryption::policy_parts(&plain, &[]).unwrap();
        let stored =
            customer_encryption::seal_policy(&key, ORGANIZATION, plain.clone(), &parts, &[])
                .unwrap();
        assert_eq!(
            customer_encryption::tested_plugin_key_ids(&stored),
            [key.id.clone()].into()
        );
        // A screening service alone needs its key as much as an export destination does.
        let mut screening = stored.clone();
        screening["plugins"] = json!({});
        assert_eq!(
            customer_encryption::tested_plugin_key_ids(&screening),
            [key.id.clone()].into()
        );
        let api = Script::new(vec![saved(stored.clone(), 3)], vec![]);
        let accepted = plugin_test::tests::gateway(
            StatusCode::OK,
            json!({ "results": [
                accepted_destination(202),
                {
                    "plugin": "screening", "rule": "eu", "index": 0, "name": "Rule \"eu\", service 1",
                    "status": 200, "allowed": true, "passed": true,
                    "message": "Allowed the test request (200)"
                }
            ], "untested": [] }),
        );
        let lines = test_plugins(
            &api,
            &[],
            &Labeled(key.id.clone()),
            &accepted,
            ORGANIZATION,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            lines,
            [
                "Destination 1: Accepted (202)",
                "Rule \"eu\", service 1: Allowed the test request (200)",
            ]
        );
        assert_eq!(
            accepted.sent.lock().unwrap()[0].1,
            json!({ "policy": plain })
        );
        // A key that the organization registers under a label that this machine has not saved
        // leaves the settings sealed.
        let api = Script::new(vec![saved(stored.clone(), 3)], vec![]);
        let sealed = plugin_test::tests::gateway(
            StatusCode::OK,
            json!({ "results": [], "untested": [untested_export()] }),
        );
        let other = customer_encryption::generate().unwrap();
        assert!(
            test_plugins(&api, &[], &Labeled(other.id), &sealed, ORGANIZATION, None)
                .await
                .is_err()
        );
        assert_eq!(
            sealed.sent.lock().unwrap()[0].1,
            json!({ "policy": stored })
        );
    }

    #[tokio::test]
    async fn a_key_opens_encrypted_values_and_encrypts_the_marked_ones_again() {
        let key = customer_encryption::generate().unwrap();
        let destination = json!({ "url": "https://logs.example.com/a", "content": false });
        let stored = encrypted_policy(
            &key,
            json!({
                "limits": { "rpm": 5 },
                "plugins": {
                    "export": { "destinations": [destination.clone()] },
                    "redaction": { "literals": [{ "values": ["Falcon"] }] }
                }
            }),
        );
        let api = Script::new(
            vec![saved(stored.clone(), 7)],
            vec![Ok(saved(Value::Null, 8))],
        );
        let grants = Api(Mutex::new(Vec::new()));
        let valid = gateway(StatusCode::OK, json!({ "status": "valid" }));
        let opening = Opening::new(&api, vec![key], ORGANIZATION, &grants, &valid);
        // The file shows both values in plain text. The edit changes the literals, leaves the
        // destination as it is and marks a new one.
        let edited = json!({
            "$schema": KEY_SCHEMA,
            "limits": { "rpm": 5 },
            "plugins": {
                "export": { "destinations": [
                    { "encrypt": destination.clone() },
                    { "url": { "encrypt": "https://audit.example.com/b?token=t" } }
                ] },
                "redaction": { "literals": { "encrypt": [{ "values": ["Osprey"] }] } }
            }
        })
        .to_string();
        let (result, _) = run_edit(
            &opening,
            vec![(
                Some(json!({
                    "$schema": KEY_SCHEMA,
                    "limits": { "rpm": 5 },
                    "plugins": {
                        "export": { "destinations": [{ "encrypt": destination.clone() }] },
                        "redaction": { "literals": { "encrypt": [{ "values": ["Falcon"] }] } }
                    }
                })),
                &edited,
            )],
            vec![],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Saved(8)));
        // The gateway checked both plugins in plain text.
        assert_eq!(
            valid.sent.lock().unwrap()[0].1["policySources"][0]["config"],
            json!({ "plugins": {
                "export": { "destinations": [
                    destination,
                    { "url": "https://audit.example.com/b?token=t" }
                ] },
                "redaction": { "literals": [{ "values": ["Osprey"] }] }
            } })
        );
        let [(sent, 7)] = &api.sent()[..] else {
            panic!("one save with the revision it started from");
        };
        assert_eq!(sent["limits"], json!({ "rpm": 5 }));
        // The unchanged destination keeps its envelope, and the others get new ones.
        let destinations = &sent["plugins"]["export"]["destinations"];
        assert_eq!(
            destinations[0],
            stored["plugins"]["export"]["destinations"][0]
        );
        assert!(destinations[1]["url"]["encrypted"]["blob"].is_string());
        let literals = &sent["plugins"]["redaction"]["literals"]["encrypted"];
        assert_ne!(
            *literals,
            stored["plugins"]["redaction"]["literals"]["encrypted"]
        );
        assert!(!sent.to_string().contains("Osprey") && !sent.to_string().contains("audit"));
        // A second edit opens what the first one saved, and a file closed unchanged saves nothing.
        let reopened = Script::new(vec![saved(sent.clone(), 8)], vec![]);
        let opening = Opening {
            api: &reopened,
            ..opening
        };
        let (result, _) = run_edit(&opening, vec![(None, &edited)], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::Unchanged(8)));
        assert_eq!(valid.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_key_edit_names_what_it_encrypts_and_saves_only_when_its_author_agrees() {
        let key = customer_encryption::generate().unwrap();
        let api = Script::new(
            vec![saved(json!({ "limits": { "rpm": 5 } }), 3)],
            vec![Ok(saved(Value::Null, 4))],
        );
        let grants = Api(Mutex::new(Vec::new()));
        let valid = gateway(StatusCode::OK, json!({ "status": "valid" }));
        let opening = Opening::new(&api, vec![key], ORGANIZATION, &grants, &valid);
        // The author meant to encrypt both destinations and marked only the first.
        let forgot = json!({ "plugins": { "export": { "destinations": [
            { "encrypt": { "url": "https://logs.example.com/a?token=t" } },
            { "url": "https://audit.example.com/b?token=u" }
        ] } } });
        assert_eq!(
            opening.encrypts(&forgot).unwrap(),
            Some(vec!["/plugins/export/destinations/0".to_owned()])
        );
        assert_eq!(
            encryption_preview(&opening.encrypts(&forgot).unwrap().unwrap()),
            "Saving encrypts these values:\n  /plugins/export/destinations/0\nEvery other value \
             is saved in plain text."
        );
        assert!(encryption_preview(&[]).starts_with("Saving encrypts no value"));
        let marked = json!({ "plugins": { "export": { "destinations": { "encrypt": [
            { "url": "https://logs.example.com/a?token=t" },
            { "url": "https://audit.example.com/b?token=u" }
        ] } } } });
        // They decline the first save, mark the rest and agree to the second. Nothing of the
        // first edit reaches the gateway or the dashboard.
        let directory = private_directory().unwrap();
        let file = directory.join("key.json");
        let mut typist = Typist {
            steps: [forgot, marked]
                .into_iter()
                .map(|text| (None, text.to_string()))
                .collect(),
        };
        let mut asked = Vec::new();
        let mut ask = |question: Question| {
            asked.push(question);
            asked.len() != 1
        };
        let result = edit(&opening, &mut typist, &mut ask, &file).await;
        fs::remove_dir_all(directory).unwrap();
        assert_eq!(result.ok(), Some(Outcome::Saved(4)));
        assert_eq!(asked, [Question::Save, Question::EditAgain, Question::Save]);
        let [(sent, 3)] = &api.sent()[..] else {
            panic!("one save");
        };
        assert!(sent["plugins"]["export"]["destinations"]["encrypted"]["blob"].is_string());
        assert_eq!(valid.sent.lock().unwrap().len(), 1);
        // A policy opened without a key encrypts nothing, so it asks nothing.
        assert_eq!(api.encrypts(&json!({})).unwrap(), None);
    }

    #[tokio::test]
    async fn a_new_key_before_the_old_one_takes_over_its_values() {
        let old = customer_encryption::generate().unwrap();
        let new = customer_encryption::generate().unwrap();
        let new_id = new.id.clone();
        let stored = encrypted_policy(
            &old,
            json!({ "plugins": {
                "export": { "destinations": [{ "url": "https://logs.example.com/a" }] },
                "redaction": { "literals": [{ "values": ["Falcon"] }] }
            } }),
        );
        let api = Script::new(vec![saved(stored, 8)], vec![Ok(saved(Value::Null, 9))]);
        let grants = Api(Mutex::new(Vec::new()));
        let valid = gateway(StatusCode::OK, json!({ "status": "valid" }));
        let opening = Opening::new(&api, vec![new, old], ORGANIZATION, &grants, &valid);
        // The old key opens both values, and closing the file as it opened encrypts each of them
        // with the new key, after the gateway checks them.
        let unchanged = json!({ "$schema": KEY_SCHEMA, "plugins": {
            "export": { "destinations": [{ "encrypt": { "url": "https://logs.example.com/a" } }] },
            "redaction": { "literals": { "encrypt": [{ "values": ["Falcon"] }] } }
        } });
        let text = unchanged.to_string();
        let (result, _) = run_edit(&opening, vec![(Some(unchanged), &text)], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::Saved(9)));
        let [(sent, 8)] = &api.sent()[..] else {
            panic!("one save with the revision it started from");
        };
        for envelope in [
            &sent["plugins"]["export"]["destinations"][0]["encrypted"],
            &sent["plugins"]["redaction"]["literals"]["encrypted"],
        ] {
            assert_eq!(envelope["keyId"], *new_id);
        }
        assert_eq!(valid.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_mark_that_cannot_be_encrypted_opens_the_file_again() {
        let key = customer_encryption::generate().unwrap();
        let api = Script::new(vec![saved(json!({ "limits": { "rpm": 5 } }), 3)], vec![]);
        let grants = Api(Mutex::new(Vec::new()));
        let refusing = gateway(
            StatusCode::BAD_REQUEST,
            json!({ "error": { "message": "Policy configuration is invalid: unknown preset" } }),
        );
        let opening = Opening::new(&api, vec![key], ORGANIZATION, &grants, &refusing);
        // Headers are encrypted only with their URL, and the gateway refuses an unknown preset.
        // Neither reaches the dashboard, and each time the author can edit again.
        let (result, left) = run_edit(
            &opening,
            vec![
                (
                    None,
                    r#"{"plugins":{"export":{"destinations":[{"url":"https://a.example","headers":{"encrypt":{"X":"y"}}}]}}}"#,
                ),
                (
                    None,
                    r#"{"plugins":{"redaction":{"presets":{"encrypt":["email_adress"]}}}}"#,
                ),
            ],
            vec![true, false],
        )
        .await;
        let failure = result.unwrap_err();
        assert!(failure.edited);
        assert_eq!(
            failure.error.to_string(),
            "Policy configuration is invalid: unknown preset"
        );
        assert!(left.contains("email_adress"));
        assert_eq!(api.sent(), []);
        assert_eq!(refusing.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn saves_nothing_when_the_policy_is_unchanged_or_the_file_is_empty() {
        let policy = json!({ "limits": { "rpm": 5 } });
        // Spacing, and the schema link alone, are no change.
        let api = Script::new(vec![saved(policy.clone(), 3)], vec![]);
        let (result, _) =
            run_edit(&api, vec![(None, r#"{ "limits": { "rpm": 5 } }"#)], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::Unchanged(3)));
        let api = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let (result, _) = run_edit(
            &api,
            vec![(Some(json!({ "$schema": SCHEMA })), "{}")],
            vec![],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Unchanged(1)));
        let api = Script::new(vec![saved(policy, 3)], vec![]);
        let (result, _) = run_edit(&api, vec![(None, " \n")], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::Cancelled(3)));
        assert_eq!(api.sent(), []);
        // `null`, like a document without settings, removes a policy.
        let api = Script::new(
            vec![saved(json!({ "limits": { "rpm": 5 } }), 3)],
            vec![Ok(saved(Value::Null, 4))],
        );
        let (result, _) = run_edit(&api, vec![(None, "null")], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::Saved(4)));
        assert_eq!(api.sent(), [(Value::Null, 3)]);
    }

    #[tokio::test]
    async fn opens_a_broken_file_again_with_its_author_s_text() {
        let api = Script::new(
            vec![saved(Value::Null, 1)],
            vec![Ok(saved(json!({ "limits": { "rpm": 2 } }), 2))],
        );
        let (result, _) = run_edit(
            &api,
            vec![
                (None, r#"{"limits":{"rpm":1},"limits":{"rpm":2}}"#),
                (None, r#"{"limits":{"rpm":2}}"#),
            ],
            vec![true],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Saved(2)));
        assert_eq!(api.sent(), [(json!({ "limits": { "rpm": 2 } }), 1)]);

        // Declining keeps the file, so the edit is not lost.
        let api = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let (result, left) = run_edit(&api, vec![(None, "{")], vec![false]).await;
        assert!(result.as_ref().is_err_and(|failure| failure.edited));
        assert_eq!(left, "{");
    }

    #[tokio::test]
    async fn opens_a_refused_policy_again_and_stops_on_other_errors() {
        let api = Script::new(
            vec![saved(Value::Null, 1)],
            vec![
                Err(refused(
                    StatusCode::BAD_REQUEST,
                    "INVALID_API_KEY_CONFIG",
                    "limits.rpm: Too big",
                )),
                Ok(saved(json!({ "limits": { "rpm": 9 } }), 2)),
            ],
        );
        let (result, _) = run_edit(
            &api,
            vec![
                (None, r#"{"limits":{"rpm":9999999}}"#),
                (None, r#"{"limits":{"rpm":9}}"#),
            ],
            vec![true],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Saved(2)));
        assert_eq!(api.sent().len(), 2);

        // A refusal that another edit cannot fix ends the command and keeps the edit.
        let api = Script::new(
            vec![saved(Value::Null, 1)],
            vec![Err(refused(
                StatusCode::FORBIDDEN,
                "TOKEN_READ_ONLY",
                "Read only",
            ))],
        );
        let (result, left) = run_edit(&api, vec![(None, r#"{"limits":{"rpm":1}}"#)], vec![]).await;
        let failure = result.err().unwrap();
        assert!(failure.edited && failure.error.to_string().contains("Read only"));
        assert_eq!(left, r#"{"limits":{"rpm":1}}"#);
    }

    #[tokio::test]
    async fn moves_an_edit_onto_a_policy_saved_meanwhile_for_review() {
        let changed = || {
            Err(refused(
                StatusCode::CONFLICT,
                "POLICY_CHANGED",
                "This policy changed.",
            ))
        };
        let api = Script::new(
            vec![
                saved(json!({ "limits": { "rpm": 5, "tpm": 100 } }), 4),
                saved(json!({ "limits": { "rpm": 5, "tpm": 200 } }), 5),
            ],
            vec![
                changed(),
                Ok(saved(json!({ "limits": { "rpm": 9, "tpm": 200 } }), 6)),
            ],
        );
        let combined = json!({ "$schema": SCHEMA, "limits": { "rpm": 9, "tpm": 200 } });
        let (result, _) = run_edit(
            &api,
            vec![
                (None, r#"{"limits":{"rpm":9,"tpm":100}}"#),
                // The author reviews the combination and closes the file as it is.
                (
                    Some(combined.clone()),
                    r#"{"$schema":"https://stogas.ai/schemas/policy-v1.json","limits":{"rpm":9,"tpm":200}}"#,
                ),
            ],
            vec![true],
        )
        .await;
        assert_eq!(result.ok(), Some(Outcome::Saved(6)));
        assert_eq!(
            api.sent(),
            [
                (json!({ "limits": { "rpm": 9, "tpm": 100 } }), 4),
                (json!({ "limits": { "rpm": 9, "tpm": 200 } }), 5)
            ]
        );

        // Without a review, nothing is saved and the combination stays in the file.
        let api = Script::new(
            vec![
                saved(json!({ "limits": { "rpm": 5, "tpm": 100 } }), 4),
                saved(json!({ "limits": { "rpm": 5, "tpm": 200 } }), 5),
            ],
            vec![changed()],
        );
        let (result, left) = run_edit(
            &api,
            vec![(None, r#"{"limits":{"rpm":9,"tpm":100}}"#)],
            vec![false],
        )
        .await;
        assert!(result.as_ref().is_err_and(|failure| failure.edited));
        assert_eq!(serde_json::from_str::<Value>(&left).unwrap(), combined);

        // When the newer version already has the change, nothing is left to save.
        let api = Script::new(
            vec![
                saved(json!({ "limits": { "rpm": 5 } }), 4),
                saved(json!({ "limits": { "rpm": 9 } }), 5),
            ],
            vec![changed()],
        );
        let (result, _) = run_edit(&api, vec![(None, r#"{"limits":{"rpm":9}}"#)], vec![]).await;
        assert_eq!(result.ok(), Some(Outcome::AlreadySaved(5)));
    }

    /// Breaks the JSON, then quits without saving, as `:cq` quits vi.
    struct Quitter {
        rounds: usize,
    }

    impl Editor for Quitter {
        fn name(&self) -> &'static str {
            "quitter"
        }

        fn edit(&mut self, file: &Path) -> Result<()> {
            self.rounds += 1;
            if self.rounds > 1 {
                bail!("the editor `quitter` exited with exit status: 1");
            }
            fs::write(file, "{")?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn keeps_an_earlier_edit_when_the_editor_quits_later() {
        let api = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let directory = private_directory().unwrap();
        let file = directory.join("key.json");
        let result = edit(
            &api,
            &mut Quitter { rounds: 0 },
            &mut |_: Question| true,
            &file,
        )
        .await;
        assert!(result.is_err_and(|failure| failure.edited));
        assert_eq!(fs::read_to_string(&file).unwrap(), "{");
        fs::remove_dir_all(directory).unwrap();

        // Quitting in the first round leaves nothing of the author's to keep.
        let api = Script::new(vec![saved(Value::Null, 1)], vec![]);
        let directory = private_directory().unwrap();
        let file = directory.join("key.json");
        let mut quitter = Quitter { rounds: 1 };
        let result = edit(&api, &mut quitter, &mut |_: Question| true, &file).await;
        assert!(result.is_err_and(|failure| !failure.edited));
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn opens_the_file_in_the_configured_editor() {
        let directory = private_directory().unwrap();
        let file = directory.join("key policy.json");
        fs::write(&file, "{}").unwrap();
        let editor = |command: &str| SystemEditor {
            command: command.into(),
            returned_at_once: false,
        };
        let mut sed = editor("sed -i.bak s/{}/null/");
        sed.edit(&file).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "null");
        assert!(sed.returned_at_once);
        let refused = editor("false").edit(&file).unwrap_err().to_string();
        assert!(refused.contains("exited with"), "{refused}");
        let missing = editor("stogas-no-such-editor")
            .edit(&file)
            .unwrap_err()
            .to_string();
        assert!(
            missing.starts_with("could not find the editor"),
            "{missing}"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn runs_the_editor_through_the_shell_with_its_arguments() {
        let command = editor_command("code --wait", Path::new("/tmp/a b.json"));
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(command.get_program(), "sh");
        assert_eq!(
            args,
            ["-c", "code --wait \"$@\"", "code --wait", "/tmp/a b.json"]
        );
    }
}
