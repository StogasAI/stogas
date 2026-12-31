//! `stogas verify receipt`: a saved response, its `stogas` object and the request, against the
//! receipt in that object.

use super::{
    Evidence, Output, SavedResponse, Share, Side, SigningBoot, is_stream, json_text, proof_file,
    proof_file::ProofFile, side_line,
};
use crate::{dashboard::printable, files::read_bounded_file, route::Route};
use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use std::path::PathBuf;
use stogas_core::{
    evidence::Verifier,
    receipt::{self, ResponseContent, VerifiedReceipt, canonical},
};

#[derive(clap::Args)]
pub struct Args {
    /// The saved response, only its `stogas` object, or a file that --share wrote
    pub(super) receipt: PathBuf,
    /// The request body to verify
    #[arg(long, value_name = "FILE")]
    pub(super) request: Option<PathBuf>,
    /// The response to verify, if RECEIPT is only its `stogas` object
    #[arg(long, value_name = "FILE")]
    pub(super) response: Option<PathBuf>,
    #[command(flatten)]
    pub(super) share: Share,
    #[command(flatten)]
    pub(super) output: Output,
}

/// A verified receipt, and the content that a shared file can reveal, each side as its receipt
/// signs it.
#[derive(Debug)]
pub(super) struct Proof {
    pub(super) verified: VerifiedReceipt,
    /// The `stogas` object as received, salts included.
    stogas: Value,
    pub(super) request: Option<Value>,
    pub(super) response: Option<ResponseContent>,
    boot: SigningBoot,
}

pub async fn run(args: Args, route: &Route) -> Result<()> {
    args.share.refuse_existing()?;
    let verifier = Verifier::stogas(args.output.environment)?;
    let evidence = Evidence::Public(route.network(args.output.environment)?);
    let proof = verify(&args, &verifier, evidence).await?;
    let shared = share(&proof, &args)?;
    print(&proof, shared.as_deref(), args.output.json)
}

pub(super) async fn verify(args: &Args, verifier: &Verifier, evidence: Evidence) -> Result<Proof> {
    let (given, evidence) = Given::read(args, evidence).await?;
    let signed = receipt::Signed::detached(
        given.request.as_ref().map(canonical::digest).transpose()?,
        &given.stogas,
        given
            .response
            .as_ref()
            .map(ResponseContent::digest)
            .transpose()?,
    )?;
    let boot = signed.boot_sha512().context(NO_RECEIPT)?;
    let boot = super::signing_boot(boot, evidence, &args.output, verifier).await?;
    let stogas = signed.metadata().clone();
    Ok(Proof {
        verified: signed.verify(&boot.verified)?.receipt,
        stogas,
        request: given.request,
        response: given.response,
        boot,
    })
}

const NO_RECEIPT: &str = "the response has no Stogas receipt";

/// What the command verifies.
struct Given {
    stogas: Vec<u8>,
    request: Option<Value>,
    response: Option<ResponseContent>,
}

impl Given {
    /// Reads a file that --share wrote, which brings its evidence, one saved response, or the
    /// `stogas` object's own file and the file of the response.
    async fn read(args: &Args, evidence: Evidence) -> Result<(Self, Evidence)> {
        let bytes = read_bounded_file(&args.receipt, proof_file::MAX_BYTES, "file").await?;
        if let Some(proof) = ProofFile::read(&bytes)? {
            if args.request.is_some() || args.response.is_some() {
                usage!("the file holds what it proves, so leave out --request and --response");
            }
            let Some(stogas) = &proof.stogas else {
                bail!("the file proves a request's record, which `stogas verify record` checks");
            };
            let (request, response) = proof.content()?;
            let given = Self {
                stogas: stogas.get().into(),
                request,
                response,
            };
            return Ok((given, Evidence::Included(proof.archive())));
        }
        let (stogas, response) = if let Some(stogas) = only_stogas_object(&bytes) {
            let response = match &args.response {
                Some(path) => Some(SavedResponse::read(path).await?.content),
                None => None,
            };
            (stogas, response)
        } else {
            let saved = SavedResponse::parse(&bytes)?;
            if args.response.is_some() {
                usage!(
                    "{} holds the response too, so leave out --response",
                    args.receipt.display()
                );
            }
            (saved.stogas.context(NO_RECEIPT)?, Some(saved.content))
        };
        let request = match &args.request {
            Some(path) => Some(super::read_request(path).await?),
            None => None,
        };
        let given = Self {
            stogas,
            request,
            response,
        };
        Ok((given, evidence))
    }
}

/// The file itself, when it holds a `stogas` object without the response that it came with.
fn only_stogas_object(bytes: &[u8]) -> Option<Vec<u8>> {
    #[derive(serde::Deserialize)]
    struct Members {
        receipt: Option<serde::de::IgnoredAny>,
        stogas: Option<serde::de::IgnoredAny>,
    }
    if is_stream(bytes) {
        return None;
    }
    let bytes = json_text(bytes);
    let members: Members = serde_json::from_slice(bytes).ok()?;
    (members.receipt.is_some() && members.stogas.is_none()).then(|| bytes.to_owned())
}

/// Writes the file that --share names, with each side that --hide leaves in, and returns the
/// command that verifies it. Of a stream it holds the response, which says all that the events
/// say.
pub(super) fn share(proof: &Proof, args: &Args) -> Result<Option<String>> {
    let Some(path) = &args.share.file else {
        return Ok(None);
    };
    let request = proof
        .request
        .as_ref()
        .filter(|_| args.share.reveals(Side::Request));
    let response = proof
        .response
        .as_ref()
        .filter(|_| args.share.reveals(Side::Response));
    let mut stogas = proof.stogas.clone();
    let object = stogas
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
    proof_file::write(
        path,
        "receipt",
        &[
            ("request", request.cloned()),
            (
                "response",
                response.map(|response| response.response.clone()),
            ),
            ("stogas", Some(stogas)),
        ],
        &proof.boot,
        &args.output,
    )
    .map(Some)
}

fn print(proof: &Proof, shared: Option<&str>, json: bool) -> Result<()> {
    let receipt = &proof.verified;
    if json {
        let mut output = serde_json::to_value(receipt)?;
        if let Some(command) = shared {
            output["verify_command"] = command.into();
        }
        out!("{output}")?;
        return Ok(());
    }
    let side = |name: &str, verified: bool| side_line(name, verified, "receipt");
    match proof.stogas.get("request_id").and_then(Value::as_str) {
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
    super::print_shared(shared)
}
