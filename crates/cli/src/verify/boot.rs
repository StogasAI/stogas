//! `stogas verify boot`: one boot of a gateway, from our public history. Whoever reads the public
//! certificate logs finds there which boot made a certificate's key, and checks it with this.

use super::{Evidence, Output, SigningBoot};
use crate::route::Route;
use anyhow::{Context as _, Result};
use std::time::Duration;
use stogas_core::evidence::Verifier;
use stogas_sigstore::rfc3339;

#[derive(clap::Args)]
pub struct Args {
    /// The boot's hash, as a receipt or our history names it
    boot_sha512: String,
    #[command(flatten)]
    output: Output,
}

pub async fn run(args: &Args, route: &Route) -> Result<()> {
    let verifier = Verifier::stogas(args.output.environment)?;
    let evidence = Evidence::Public(route.network(args.output.environment)?);
    let boot = super::signing_boot(&args.boot_sha512, evidence, &args.output, &verifier).await?;
    print(&boot, args.output.json)
}

pub(super) fn print(SigningBoot { verified, .. }: &SigningBoot, json: bool) -> Result<()> {
    if json {
        out!("{}", verified.summary())?;
        return Ok(());
    }
    let keys = &verified.record().report_data.tls_spki_sha512;
    let logged = u64::try_from(verified.logged_at_unix_ms())
        .ok()
        .and_then(|time| rfc3339::from_unix_time(Duration::from_millis(time)))
        .context("the time of the log entry is invalid")?;
    out!("Boot verified")?;
    out!("Gateway: {}", verified.hardware().node_id())?;
    out!("Release: {}", verified.record().gateway_release_id)?;
    out!("Logged: {logged}")?;
    out!("TLS key SHA-512 (P-256): {}", keys.ecdsa_p256)?;
    out!("TLS key SHA-512 (P-384): {}", keys.ecdsa_p384)?;
    Ok(())
}
