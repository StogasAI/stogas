//! `stogas encryption-key`: organization keys, generated on this machine and kept in files or in
//! its keychain, each under its organization and the label that the organization registers it
//! under.

use crate::{
    account,
    byok::PROVIDERS,
    credentials,
    customer_encryption::{self, OrganizationKey},
    explain, policy_check,
    topup::parse_organization,
};
use anyhow::{Context as _, Result, bail};
use clap::builder::PossibleValuesParser;
use std::{
    io::{self, IsTerminal as _, Read as _, Write as _},
    path::{Path, PathBuf},
};
use stogas::{TransportOptions, network::Network};
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Generate a key on this machine and print its public identifier.
    ///
    /// Write the key to a new file, save it in this system's keychain under the label that you
    /// will register it with, or both. Only the identifier is printed.
    #[command(group(
        clap::ArgGroup::new("destination")
            .args(["label", "output"])
            .required(true)
            .multiple(true)
    ))]
    Create {
        /// The organization that will register the key. With --label, the key is saved in this
        /// system's keychain.
        #[arg(long, value_parser = parse_organization, requires = "label")]
        organization: Option<String>,
        /// The label that you will register the key under in the organization's encryption keys.
        #[arg(long, value_parser = parse_label, requires = "organization")]
        label: Option<String>,
        /// A new file for the key, readable only by you. The CLI never overwrites a file.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Save a key in this system's keychain and print its identifier.
    ///
    /// Give the key's file, type the key when asked, or pipe it in.
    Import {
        #[command(flatten)]
        name: Name,
        /// The file with the key. Without it, the CLI asks for the key on the terminal, or reads
        /// it from a pipe.
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Copy a saved key to a new file, or pipe it to another program.
    ///
    /// Back the key up, or give it to the application that sends it with requests. The file is
    /// readable only by you, and the CLI prints the key's identifier. With `--output -`, the key
    /// goes to the program that standard output is piped to, such as your secret manager, and
    /// never to a terminal.
    Export {
        #[command(flatten)]
        name: Name,
        /// A new file for the key, or `-` for a pipe. The CLI never overwrites a file.
        #[arg(long)]
        output: PathBuf,
    },
    /// Remove a saved key from this system's keychain and print its identifier.
    Delete {
        #[command(flatten)]
        name: Name,
    },
    /// Print a key's identifier, which is what an organization registers.
    ///
    /// Name a saved key by its organization and label, or give the key's file.
    Id {
        /// The organization that registers the saved key.
        #[arg(long, value_parser = parse_organization, requires = "label", conflicts_with = "key_file")]
        organization: Option<String>,
        /// The saved key's label in the organization's encryption keys.
        #[arg(long, value_parser = parse_label, requires = "organization")]
        label: Option<String>,
        /// The file with the key, as `stogas encryption-key` wrote it.
        #[arg(long, required_unless_present = "organization")]
        key_file: Option<PathBuf>,
    },
}

/// What `stogas encrypt` encrypts, with which key, for which organization.
#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("key_source").args(["key_file", "key"]).required(true)))]
#[command(group(clap::ArgGroup::new("content").args(["policy", "credential"]).required(true)))]
pub struct EncryptArgs {
    /// The file with your organization key, as `stogas encryption-key` wrote it.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// The label of a key that `stogas encryption-key` saved for the organization on this machine.
    #[arg(long, value_parser = parse_label)]
    key: Option<String>,
    /// The organization that registers the key. Only its requests can use the result.
    #[arg(long, value_parser = parse_organization)]
    organization: String,
    /// A policy file to encrypt parts of.
    ///
    /// The CLI writes the policy with each part encrypted in
    /// place, after the gateway checks the plugins that hold them, which needs you signed in.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// The JSON Pointer of a part of the policy to encrypt.
    ///
    /// For example /plugins/export or /plugins/export/destinations/0/url. Repeat it for more
    /// parts. A path at or above a plugin
    /// encrypts each export, redaction and screening plugin under it, and without a path the CLI
    /// encrypts every one in the policy.
    #[arg(long, requires = "policy")]
    path: Vec<String>,
    /// The provider of a credential to encrypt.
    #[arg(long, value_parser = PossibleValuesParser::new(PROVIDERS.map(|(id, _)| id)))]
    credential: Option<String>,
    /// The file with the credential to encrypt.
    ///
    /// An API key, AWS or Google Cloud's credential document, or the Azure application that
    /// `az ad sp create-for-rbac` prints. Without it, the CLI reads what is
    /// piped in, or asks for an API key without showing it.
    #[arg(long, requires = "credential")]
    input: Option<PathBuf>,
    /// A new file for the result.
    ///
    /// The result is the policy with its parts encrypted, or the credential to register. Without
    /// it, the CLI prints that. The CLI never overwrites a file.
    #[arg(long)]
    output: Option<PathBuf>,
}

impl EncryptArgs {
    /// Whether the command asks the gateway to check what it encrypts: a policy's plugins, which
    /// only a gateway can read once they are encrypted.
    pub const fn checks(&self) -> bool {
        self.policy.is_some()
    }
}

/// Encrypts with the key from its file, or with the key saved under its label. A policy's parts
/// are encrypted only after the gateway accepts the plugins that hold them, so that a mistake
/// shows now rather than when a request needs them.
pub async fn encrypt(
    args: EncryptArgs,
    network: &Network,
    gateway: TransportOptions,
) -> Result<()> {
    if let Some(output) = &args.output {
        customer_encryption::refuse_existing(output)?;
    }
    let key = match (args.key_file, args.key) {
        (Some(path), _) => customer_encryption::read_key(&path)?,
        (None, Some(label)) => saved(&args.organization, &label).await?,
        (None, None) => usage!("pass the key with --key or --key-file"),
    };
    if let Some(provider) = &args.credential {
        let input = customer_encryption::read_credential(provider, args.input.as_deref())?;
        return customer_encryption::encrypt_credential(
            &key,
            &args.organization,
            provider,
            &input,
            args.output.as_deref(),
        );
    }
    let Some(path) = &args.policy else {
        usage!("pass --policy or --credential to say what to encrypt");
    };
    let policy = customer_encryption::read_policy(path)?;
    let parts = customer_encryption::policy_parts(&policy, &args.path)?;
    let gateway = policy_check::Verified(crate::route::VerifiedGateway::new(gateway));
    let checked = policy_check::check(
        &account::signed_in(network).await?,
        &gateway,
        &args.organization,
        &customer_encryption::policy_check_source(&policy, &parts),
    )
    .await;
    gateway.0.close().await;
    checked?;
    let sealed = customer_encryption::seal_policy(&key, &args.organization, policy, &parts, &[])?;
    customer_encryption::write_policy(args.output.as_deref(), &sealed)
}

/// A saved key's name: the organization, and the label that it registers the key under.
#[derive(clap::Args)]
pub struct Name {
    /// The organization that registers the key.
    #[arg(long, value_parser = parse_organization)]
    organization: String,
    /// The key's label in the organization's encryption keys.
    #[arg(long, value_parser = parse_label)]
    label: String,
}

/// A label and the file that holds its key, as `LABEL=FILE`.
pub fn parse_label_file(value: &str) -> Result<(String, PathBuf), String> {
    let (label, path) = value
        .split_once('=')
        .filter(|(_, path)| !path.is_empty())
        .ok_or("name the key as LABEL=FILE")?;
    Ok((parse_label(label)?, PathBuf::from(path)))
}

/// A label as an organization registers a key under it.
pub fn parse_label(value: &str) -> Result<String, String> {
    let mut characters = value.chars();
    let valid = value.len() <= 48
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || character == '_'
                || character == '-'
        });
    if valid {
        Ok(value.to_owned())
    } else {
        Err(
            "a label is a lowercase letter followed by up to 47 lowercase letters, digits, \
             underscores or hyphens"
                .into(),
        )
    }
}

pub async fn run(command: Command) -> Result<()> {
    match command {
        Command::Create {
            organization,
            label,
            output,
        } => {
            let name = organization.zip(label);
            // Check the keychain before the file is written, so that a taken label leaves no file.
            if let Some((organization, label)) = &name {
                match credentials::saved_key(organization, label).await? {
                    Some(None) => {}
                    Some(Some(_)) => bail!(taken(label)),
                    None => bail!(
                        "this system has no keychain to keep keys in; write the key to a file \
                         with --output"
                    ),
                }
            }
            let key = customer_encryption::generate()?;
            if let Some(output) = &output {
                customer_encryption::write_key(output, &key)?;
            }
            if let Some((organization, label)) = &name {
                save(organization, label, &key).await?;
            }
            out!("{}", key.id)?;
        }
        Command::Import { name, key_file } => {
            let key = match key_file {
                Some(path) => customer_encryption::read_key(&path)?,
                None => typed()?,
            };
            save(&name.organization, &name.label, &key).await?;
            out!("{}", key.id)?;
        }
        Command::Export { name, output } => {
            let key = saved(&name.organization, &name.label).await?;
            if output == Path::new("-") {
                let mut stdout = io::stdout();
                if stdout.is_terminal() {
                    bail!(
                        "the key would show on the screen; pipe it to the program that keeps it, \
                         or name a file with --output"
                    );
                }
                stdout.write_all(key.encoded.as_bytes())?;
                stdout.flush()?;
            } else {
                customer_encryption::write_key(&output, &key)?;
                out!("{}", key.id)?;
            }
        }
        Command::Delete { name } => {
            let id = saved_id(&name.organization, &name.label)
                .await?
                .with_context(|| {
                    format!(
                        "no key is saved as {} for organization {}",
                        name.label, name.organization
                    )
                })?;
            credentials::delete_key(&name.organization, &name.label).await?;
            // A saved text that is not a key has no identifier to print.
            if let Some(id) = id {
                out!("{id}")?;
            }
        }
        Command::Id {
            organization,
            label,
            key_file,
        } => {
            let key = match (key_file, organization.zip(label)) {
                (Some(path), _) => customer_encryption::read_key(&path)?,
                (None, Some((organization, label))) => saved(&organization, &label).await?,
                (None, None) => {
                    usage!("pass the key with --organization and --label, or --key-file")
                }
            };
            out!("{}", key.id)?;
        }
    }
    Ok(())
}

/// The key saved for the organization under the label.
pub async fn saved(organization: &str, label: &str) -> Result<OrganizationKey> {
    match credentials::saved_key(organization, label).await? {
        Some(Some(text)) => customer_encryption::parse_key(&text)
            .with_context(|| format!("the key saved as {label} is not a valid key")),
        Some(None) => bail!(
            "no key is saved as {label} for organization {organization}; save it with `stogas \
             encryption-key import --organization {organization} --label {label}`"
        ),
        None => bail!(NO_KEYCHAIN),
    }
}

/// The keys saved for the organization under the labels, which `stogas serve` sends with the
/// requests of the organization's API keys.
pub async fn saved_keys(
    organization: &str,
    labels: &[String],
) -> Result<stogas::EncryptionKeys, String> {
    let mut keys = Vec::with_capacity(labels.len());
    for label in labels {
        let key = saved(organization, label)
            .await
            .map_err(|error| explain(&error))?;
        keys.push((label.clone(), key.encoded.as_str().to_owned()));
    }
    Ok(keys.into_iter().collect())
}

const NO_KEYCHAIN: &str = "this system has no keychain to keep keys in; use a key file instead";

/// Whether a key is saved under the label, with its identifier unless the saved text is not a key.
async fn saved_id(organization: &str, label: &str) -> Result<Option<Option<String>>> {
    match credentials::saved_key(organization, label).await? {
        Some(Some(text)) => Ok(Some(
            customer_encryption::parse_key(&text).ok().map(|key| key.id),
        )),
        Some(None) => Ok(None),
        None => bail!(NO_KEYCHAIN),
    }
}

fn taken(label: &str) -> String {
    format!(
        "a key is already saved as {label} for this organization; print its identifier with \
         `stogas encryption-key id`, or remove it with `stogas encryption-key delete`"
    )
}

/// Saves the key, unless the label holds another one. Saving the same key again changes nothing.
async fn save(organization: &str, label: &str, key: &OrganizationKey) -> Result<()> {
    match credentials::save_key(organization, label, key.encoded.clone()).await? {
        Some(true) => Ok(()),
        Some(false) if saved_id(organization, label).await? == Some(Some(key.id.clone())) => Ok(()),
        Some(false) => bail!(taken(label)),
        None => bail!(NO_KEYCHAIN),
    }
}

/// The key as typed on the terminal, without echo, or as piped in.
fn typed() -> Result<OrganizationKey> {
    let text = if io::stdin().is_terminal() {
        Zeroizing::new(rpassword::prompt_password("The key (hidden): ")?)
    } else {
        let mut bytes = Zeroizing::new(Vec::new());
        io::stdin().take(1024).read_to_end(&mut bytes)?;
        Zeroizing::new(String::from_utf8(bytes.to_vec()).context("the key is not text")?)
    };
    customer_encryption::parse_key(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_labels_that_an_organization_can_register() {
        for label in ["prod", "a", "eu-west_2", &format!("a{}", "b".repeat(47))] {
            assert_eq!(parse_label(label).as_deref(), Ok(label));
        }
        for label in [
            "",
            "Prod",
            "2prod",
            "-prod",
            "pr od",
            "prød",
            &"a".repeat(49),
        ] {
            assert!(parse_label(label).is_err(), "{label}");
        }
    }

    #[tokio::test]
    async fn saves_a_key_once_under_its_label_and_reads_it_back() {
        let organization = "019a0000-0000-7000-8000-0000000000a1";
        let key = customer_encryption::generate().unwrap();
        save(organization, "prod", &key).await.unwrap();
        // Importing the same key again is harmless; another key needs the label freed first.
        save(organization, "prod", &key).await.unwrap();
        let other = customer_encryption::generate().unwrap();
        assert_eq!(
            save(organization, "prod", &other)
                .await
                .unwrap_err()
                .to_string(),
            taken("prod")
        );
        let read = saved(organization, "prod").await.unwrap();
        assert_eq!((read.id, read.encoded), (key.id.clone(), key.encoded));
        assert_eq!(
            saved_id(organization, "prod").await.unwrap(),
            Some(Some(key.id.clone()))
        );
        assert_eq!(
            saved(organization, "staging")
                .await
                .err()
                .unwrap()
                .to_string(),
            format!(
                "no key is saved as staging for organization {organization}; save it with \
                 `stogas encryption-key import --organization {organization} --label staging`"
            )
        );
        // `stogas serve` reads each organization's keys by their labels, all or none.
        assert_eq!(
            format!(
                "{:?}",
                saved_keys(organization, &["prod".into()]).await.unwrap()
            ),
            r#"{"prod"}"#
        );
        assert!(
            saved_keys(organization, &["prod".into(), "staging".into()])
                .await
                .unwrap_err()
                .starts_with("no key is saved as staging for organization")
        );
        assert!(credentials::delete_key(organization, "prod").await.unwrap());
        assert_eq!(saved_id(organization, "prod").await.unwrap(), None);
    }
}
