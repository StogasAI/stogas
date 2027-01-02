//! `stogas verify receipt`: a saved response, its `stogas` object and the request, against the
//! receipt in that object.

use super::{
    Evidence, Output, SavedResponse, Share, SigningBoot, is_stream, proof_file,
    proof_file::ProofFile,
};
use crate::{dashboard::printable, files::read_bounded_text, route::Route};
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
    /// Whether it came in a file that --share wrote.
    shared: bool,
    boot: SigningBoot,
    trust_page: String,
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
        shared: given.shared,
        trust_page: boot.trust_page(args.output.environment),
        boot,
    })
}

pub(super) const NO_RECEIPT: &str =
    "the response has no receipt. To get one, send the request with the header Stogas-Metadata: v1";

/// What the command verifies.
struct Given {
    stogas: Vec<u8>,
    request: Option<Value>,
    response: Option<ResponseContent>,
    shared: bool,
}

impl Given {
    /// Reads a file that --share wrote, which brings its evidence, one saved response, or the
    /// `stogas` object's own file and the file of the response.
    async fn read(args: &Args, evidence: Evidence) -> Result<(Self, Evidence)> {
        let bytes = read_bounded_text(&args.receipt, proof_file::MAX_BYTES, "file").await?;
        if let Some(proof) = ProofFile::read(&bytes)? {
            if args.request.is_some() || args.response.is_some() {
                usage!("{}", proof_file::holds_content(&args.receipt));
            }
            let Some(stogas) = &proof.stogas else {
                bail!("this file proves a request's record. Use `stogas verify record`");
            };
            let (request, response) = proof.content()?;
            let given = Self {
                stogas: stogas.get().into(),
                request,
                response,
                shared: true,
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
                    "{} already includes the response. Remove --response",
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
            shared: false,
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
    let members: Members = serde_json::from_slice(bytes).ok()?;
    (members.receipt.is_some() && members.stogas.is_none()).then(|| bytes.to_owned())
}

/// Writes the file that --share names, with each side that the command checked, and returns the
/// command that verifies it. Of a stream it holds the response, which says all that the events
/// say.
pub(super) fn share(proof: &Proof, args: &Args) -> Result<Option<String>> {
    let Some(path) = &args.share.file else {
        return Ok(None);
    };
    let (request, response) = (&proof.request, &proof.response);
    let mut stogas = proof.stogas.clone();
    let object = stogas.as_object_mut().context("`stogas` holds no object")?;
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
            ("request", request.clone()),
            (
                "response",
                response.as_ref().map(|response| response.response.clone()),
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
        output["gateway_release"] = proof.boot.release.as_str().into();
        output["trust_page"] = proof.trust_page.as_str().into();
        if let Some(command) = shared {
            output["verify_command"] = command.into();
        }
        out!("{output}")?;
        return Ok(());
    }
    out!("{}", text(proof, shared))?;
    Ok(())
}

pub(super) fn text(proof: &Proof, shared: Option<&str>) -> String {
    let receipt = &proof.verified;
    let (request, response) = (receipt.request_verified, receipt.response_verified);
    let verified = match (request, response) {
        (true, true) => "Request and response verified",
        (true, false) => "Request verified",
        (false, true) => "Response verified",
        (false, false) => "Receipt verified",
    };
    let mut lines = vec![verified.to_owned()];
    if let Some(id) = proof.stogas.get("request_id").and_then(Value::as_str) {
        lines.push(format!("Request ID: {}", printable(id)));
    }
    lines.push(format!("Gateway: {}", receipt.node_id));
    lines.push(format!("Release: {}", printable(&proof.boot.release)));
    lines.push(format!("Boot hash: {}", receipt.boot_sha512));
    lines.push(format!("Trust page: {}", proof.trust_page));
    super::result(
        &lines,
        super::unverified(request, response, proof.shared),
        shared,
    )
}
