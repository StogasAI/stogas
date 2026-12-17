//! Workload identity: a workload, such as a CI job or a Kubernetes pod, exchanges its platform's
//! `OpenID` Connect token for an access token that uses an API key (RFC 8693), so it stores no
//! secret. `stogas token` prints the access token, and `stogas serve` sends it with every request
//! and renews it. The SDK runs the exchange.

use crate::dashboard::printable;
use anyhow::{Result, bail};
use std::path::PathBuf;
use stogas::{
    Environment,
    network::Network,
    workload::{Workload, WorkloadIdentity, read_identity_token},
};

#[derive(clap::Args, Clone, Debug)]
pub struct Options {
    /// The ID of the API key that trusts this workload.
    #[arg(long, env = "STOGAS_API_KEY_ID", value_name = "KEY_ID")]
    pub api_key_id: Option<String>,
    /// A file with the platform's token.
    ///
    /// The CLI reads it again for every exchange, because platforms replace it. In GitHub Actions
    /// the CLI requests the job's token itself without one.
    #[arg(
        long,
        env = "STOGAS_IDENTITY_TOKEN_FILE",
        value_name = "FILE",
        requires = "api_key_id"
    )]
    pub identity_token_file: Option<PathBuf>,
    /// The audience of the token that the CLI requests in GitHub Actions.
    #[arg(long, default_value = "stogas", requires = "api_key_id")]
    pub audience: String,
}

impl Options {
    /// `None` when the options name no API key.
    pub fn identity(self) -> Option<WorkloadIdentity> {
        Some(WorkloadIdentity {
            api_key_id: self.api_key_id?,
            identity_token_file: self.identity_token_file,
            audience: self.audience,
        })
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
    let Some(mut identity) = args.options.identity() else {
        bail!("name the API key with --api-key-id or STOGAS_API_KEY_ID");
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
    if args.json {
        out!(
            "{}",
            serde_json::json!({
                "access_token": issued.token.as_str(),
                "token_type": "Bearer",
                "expires_in": issued.expires_in,
            })
        )?;
    } else {
        out!("{}", printable(issued.token.as_str()))?;
    }
    Ok(())
}
