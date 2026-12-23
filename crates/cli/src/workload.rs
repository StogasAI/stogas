//! Workload identity: a workload, such as a CI job or a Kubernetes pod, exchanges its platform's
//! `OpenID` Connect token for an access token that uses an API key (RFC 8693), so it stores no
//! secret. `stogas token` prints the access token, and `stogas serve` sends it with every request
//! and renews it. The SDK runs the exchange.

use crate::topup::uuid;
use anyhow::Result;
use clap::builder::NonEmptyStringValueParser;
use std::path::PathBuf;
use stogas::{
    Environment,
    network::Network,
    workload::{AccessToken, Workload, WorkloadIdentity, read_identity_token},
};
use zeroize::Zeroizing;

#[derive(clap::Args, Clone, Debug)]
pub struct Options {
    /// The ID of the API key that trusts this workload.
    #[arg(long, env = "STOGAS_API_KEY_ID", value_name = "KEY_ID")]
    pub api_key_id: Option<String>,
    /// A file with the platform's token.
    ///
    /// The CLI reads it again for every exchange, because platforms replace it. Without a file, it
    /// takes the token from `STOGAS_IDENTITY_TOKEN`, which GitLab CI can set for a job, or requests
    /// the job's token in GitHub Actions.
    #[arg(
        long,
        env = "STOGAS_IDENTITY_TOKEN_FILE",
        value_name = "FILE",
        requires = "api_key_id"
    )]
    pub identity_token_file: Option<PathBuf>,
    /// The audience of the token that the CLI requests in GitHub Actions.
    #[arg(
        long,
        default_value = "stogas",
        requires = "api_key_id",
        value_parser = NonEmptyStringValueParser::new()
    )]
    pub audience: String,
}

impl Options {
    /// `None` when the options name no API key.
    ///
    /// # Errors
    /// Refuses an ID that is no UUID without repeating it, because it may be the key's secret. An
    /// empty one is a variable that the job or the container was to set, so it is no reason to
    /// serve without the workload's identity.
    pub fn identity(self) -> Result<Option<WorkloadIdentity>> {
        let Some(given) = self.api_key_id else {
            return Ok(None);
        };
        let Some(api_key_id) = uuid(&given) else {
            usage!(
                "--api-key-id (STOGAS_API_KEY_ID) {}",
                if given.is_empty() {
                    "is empty"
                } else {
                    "takes the ID of an API key, a UUID, and not the key itself"
                }
            );
        };
        Ok(Some(WorkloadIdentity {
            api_key_id,
            identity_token_file: self.identity_token_file,
            audience: self.audience,
        }))
    }
}

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    options: Options,
    /// Print the token endpoint's whole response, with `expires_in`, instead of the token alone.
    #[arg(long)]
    json: bool,
}

/// `stogas token`: prints an access token for scripts and for clients that take a command's output
/// as their API key.
pub async fn run(args: Args, network: Network) -> Result<()> {
    let Some(mut identity) = args.options.identity()? else {
        usage!("name the API key with --api-key-id or STOGAS_API_KEY_ID");
    };
    // One exchange can take the platform's token from standard input, which holds it once.
    let piped = identity
        .identity_token_file
        .take_if(|file| file.as_os_str() == "-")
        .is_some();
    // The dashboard serves production accounts.
    let workload = Workload::new(Environment::Production, identity, network)?;
    let issued = if piped {
        let subject = read_identity_token(tokio::io::stdin(), "standard input").await?;
        workload.exchange_token(&subject).await?
    } else {
        workload.exchange().await?
    };
    out!("{}", printed(&issued, args.json).as_str())?;
    Ok(())
}

/// The token alone, or the token endpoint's response (RFC 8693 section 2.2.1).
fn printed(issued: &AccessToken, json: bool) -> Zeroizing<String> {
    Zeroizing::new(if json {
        serde_json::json!({
            "access_token": issued.token.as_str(),
            "token_type": "Bearer",
            "expires_in": issued.expires_in,
        })
        .to_string()
    } else {
        issued.token.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_the_token_alone_or_with_its_lifetime() {
        let issued = AccessToken {
            token: Zeroizing::new("stogas_workload_v1.token".into()),
            expires_in: 3600,
        };
        assert_eq!(printed(&issued, false).as_str(), "stogas_workload_v1.token");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&printed(&issued, true)).unwrap(),
            serde_json::json!({
                "access_token": "stogas_workload_v1.token",
                "token_type": "Bearer",
                "expires_in": 3600,
            })
        );
    }
}
