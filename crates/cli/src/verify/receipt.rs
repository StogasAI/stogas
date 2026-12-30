//! `stogas verify receipt`: a saved response, its `stogas` object and the request, against the
//! receipt in that object.

use super::{
    Evidence, NOT_A_RESPONSE, Output, Share, Shared, Side, SigningBoot, is_stream, parse_response,
    saved_content, side_line,
};
use crate::{dashboard::printable, files::read_bounded_file, route::Route};
use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use std::path::{Path, PathBuf};
use stogas::network::Network;
use stogas_core::{
    evidence::Verifier,
    log_batch,
    receipt::{self, MAX_BUFFERED_BYTES, ResponseContent, VerifiedReceipt, canonical},
};

#[derive(clap::Args)]
pub struct Args {
    /// The saved response, or only its `stogas` object
    pub(super) receipt: PathBuf,
    /// The request body to verify
    #[arg(long, value_name = "FILE")]
    pub(super) request: Option<PathBuf>,
    /// The response to verify, if RECEIPT is only its `stogas` object
    #[arg(long, value_name = "FILE")]
    pub(super) response: Option<PathBuf>,
    /// The proof of the request's record, to verify with the receipt
    #[arg(long, value_name = "FILE")]
    pub(super) record: Option<PathBuf>,
    #[command(flatten)]
    pub(super) share: Share,
    #[command(flatten)]
    pub(super) evidence: Evidence,
    #[command(flatten)]
    pub(super) output: Output,
}

/// A verified receipt, and the content that a shared proof can reveal, each side as its receipt
/// signs it.
#[derive(Debug)]
pub(super) struct Proof {
    pub(super) verified: VerifiedReceipt,
    /// The `stogas` object as received, salts included.
    metadata: Value,
    pub(super) request: Option<Value>,
    pub(super) response: Option<ResponseContent>,
    boot: SigningBoot,
}

impl Proof {
    /// The ID that the metadata names, which the receipt signs.
    fn request_id(&self) -> Option<&str> {
        self.metadata.get("request_id")?.as_str()
    }
}

pub async fn run(args: Args, route: &Route) -> Result<()> {
    let verifier = Verifier::stogas(args.output.environment)?;
    let network = route.network(args.output.environment)?;
    let proof = verify(&args, &verifier, network.clone()).await?;
    let record = match &args.record {
        Some(path) => Some(verify_record(path, &proof, &args, &verifier, network).await?),
        None => None,
    };
    let shared = match &args.share.directory {
        Some(directory) => Some(share(&proof, &args, directory).await?),
        None => None,
    };
    print(&proof, record.as_ref(), shared.as_deref(), args.output.json)
}

pub(super) async fn verify(args: &Args, verifier: &Verifier, network: Network) -> Result<Proof> {
    let request = match &args.request {
        Some(path) => Some(super::read_request(path).await?),
        None => None,
    };
    let (metadata, response) = read(args).await?;
    let signed = receipt::Signed::detached(
        request.as_ref().map(canonical::digest).transpose()?,
        &metadata,
        response.as_ref().map(ResponseContent::digest).transpose()?,
    )?;
    let boot = super::signing_boot(
        signed.boot_sha512().context(NO_RECEIPT)?,
        &args.evidence,
        &args.output,
        verifier,
        network,
    )
    .await?;
    let metadata = signed.metadata().clone();
    Ok(Proof {
        verified: signed.verify(&boot.verified)?.receipt,
        metadata,
        request,
        response,
        boot,
    })
}

const NO_RECEIPT: &str = "the response has no Stogas receipt";

/// The `stogas` object, and the response as its receipt signs it: both from one saved response, or
/// from the object's own file and the file of the response.
async fn read(args: &Args) -> Result<(Vec<u8>, Option<ResponseContent>)> {
    let bytes = read_bounded_file(&args.receipt, MAX_BUFFERED_BYTES, "response").await?;
    let (metadata, response) = if is_stream(&bytes) {
        let (content, metadata) = receipt::stream_response(&bytes).context(NOT_A_RESPONSE)?;
        (metadata, Some(saved_content(content, &bytes)))
    } else {
        let mut response = parse_response(&bytes)?;
        let metadata = response
            .as_object_mut()
            .and_then(|object| object.remove("stogas"));
        match metadata {
            Some(metadata) => (serde_json::to_vec(&metadata)?, Some(response.into())),
            None if response.get("receipt").is_some() => (serde_json::to_vec(&response)?, None),
            None => bail!(NO_RECEIPT),
        }
    };
    match (&args.response, response) {
        (Some(_), Some(_)) => usage!(
            "{} holds the response too, so leave out --response",
            args.receipt.display()
        ),
        (Some(path), None) => Ok((metadata, Some(super::read_response(path).await?))),
        (None, response) => Ok((metadata, response)),
    }
}

/// Verifies the proof of a record in `path`, and requires that it is the record of the receipt's
/// request.
pub(super) async fn verify_record(
    path: &Path,
    proof: &Proof,
    args: &Args,
    verifier: &Verifier,
    network: Network,
) -> Result<log_batch::VerifiedRow> {
    let bytes = read_bounded_file(path, log_batch::MAX_PROOF_BYTES, "record's proof").await?;
    let record = super::record::parse(&bytes)?;
    let (row, _) =
        super::record::verify_row(&record, &args.evidence, &args.output, verifier, network).await?;
    if !proof
        .request_id()
        .is_some_and(|id| row.is_record_of(id, &proof.verified))
    {
        bail!("the receipt does not match this request");
    }
    Ok(row)
}

/// Writes the `stogas` object, each side that --hide leaves in and the evidence into `directory`,
/// and returns the command that verifies them. Of a stream it writes the response, which says all
/// that the events say.
pub(super) async fn share(proof: &Proof, args: &Args, directory: &Path) -> Result<String> {
    let request = proof
        .request
        .as_ref()
        .filter(|_| args.share.reveals(Side::Request));
    let response = proof
        .response
        .as_ref()
        .filter(|_| args.share.reveals(Side::Response));
    let mut metadata = proof.metadata.clone();
    let object = metadata
        .as_object_mut()
        .context("the `stogas` object is not an object")?;
    if let Some(Value::Object(salts)) = object.get_mut("salts") {
        if request.is_none() {
            salts.remove("request");
        }
        if response.is_none() {
            salts.remove("response");
        }
        if salts.is_empty() {
            object.remove("salts");
        }
    }
    let mut shared = Shared::create("receipt", directory).await?;
    shared.write_json(None, "metadata.json", &metadata).await?;
    if let Some(request) = request {
        shared
            .write_json(Some("--request"), "request.json", request)
            .await?;
    }
    if let Some(response) = response {
        shared
            .write_json(Some("--response"), "response.json", &response.response)
            .await?;
    }
    shared.write_evidence(&proof.boot).await?;
    shared.command(args.output.environment)
}

fn print(
    proof: &Proof,
    record: Option<&log_batch::VerifiedRow>,
    shared: Option<&str>,
    json: bool,
) -> Result<()> {
    let receipt = &proof.verified;
    if json {
        let mut output = serde_json::to_value(receipt)?;
        if let Some(record) = record {
            output["record"] = serde_json::to_value(record)?;
        }
        if let Some(command) = shared {
            output["verify_command"] = command.into();
        }
        out!("{output}")?;
        return Ok(());
    }
    let side = |name: &str, verified: bool| side_line(name, verified, "receipt");
    match proof.request_id() {
        Some(id) => out!("Verified the receipt of request {}", printable(id))?,
        None => out!("Verified a receipt")?,
    }
    out!("  node: {}", receipt.node_id)?;
    out!("  boot: {}", receipt.boot_sha512)?;
    out!("  metadata: matches the receipt")?;
    out!("{}", side("request", receipt.request_verified))?;
    out!("{}", side("response", receipt.response_verified))?;
    if let Some(verified) = receipt.events_verified {
        out!("{}", side("events", verified))?;
    }
    if let Some(row) = record {
        out!(
            "  record: holds this receipt, at leaf index {} of {} in batch {}",
            row.index,
            row.leaf_count,
            row.sequence
        )?;
    }
    super::print_shared(shared)
}
