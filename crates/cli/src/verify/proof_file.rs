//! The file that `--share` writes: what a gateway signed about one request, the content that its
//! holder reveals, and the evidence of the gateway's boot. A check of it needs neither us nor a
//! network.

use super::{
    MAX_REQUEST_BYTES, Output, SavedResponse, SigningBoot, json_text, parse_request, shell_word,
};
use crate::{customer_encryption::write_new, evidence_archive::Archive};
use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::path::Path;
use stogas::Environment;
use stogas_core::{
    MAX_INPUT_BYTES,
    evidence::MAX_ARCHIVE_BYTES,
    log_batch,
    receipt::{MAX_BUFFERED_BYTES, ResponseContent},
};

const SCHEMA: &str = "stogas.proof.v1";
/// The largest file that --share writes: the limit of each part, and their names.
pub(super) const MAX_BYTES: usize = MAX_REQUEST_BYTES
    + MAX_BUFFERED_BYTES
    + log_batch::MAX_PROOF_BYTES
    + MAX_ARCHIVE_BYTES
    + MAX_INPUT_BYTES
    + 1024;

/// A proof file. Each part keeps its own text, so it is read exactly as it would be from a file of
/// its own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProofFile {
    #[expect(dead_code, reason = "`read` compares it")]
    schema: Value,
    request: Option<Box<RawValue>>,
    response: Option<Box<RawValue>>,
    /// The `stogas` object with a receipt, and the salt of each side that the file reveals.
    pub(super) stogas: Option<Box<RawValue>>,
    /// The proof of a record, and the salts of its content that the file reveals.
    pub(super) record: Option<Box<RawValue>>,
    pub(super) salts: Option<Box<RawValue>>,
    boot: Box<RawValue>,
    evidence: Box<RawValue>,
}

/// Why nothing else can name the content of a file that --share wrote.
pub(super) fn holds_content(path: &Path) -> String {
    format!(
        "{} already holds the content that it proves, so leave out --request and --response",
        path.display()
    )
}

impl ProofFile {
    /// Reads a file that --share wrote, or returns none for any other.
    pub(super) fn read(bytes: &[u8]) -> Result<Option<Self>> {
        #[derive(Deserialize)]
        struct Named {
            schema: Option<Value>,
        }
        let bytes = json_text(bytes);
        serde_json::from_slice::<Named>(bytes)
            .is_ok_and(|file| file.schema.is_some_and(|schema| schema == SCHEMA))
            .then(|| serde_json::from_slice(bytes).context("the proof is malformed"))
            .transpose()
    }

    /// The request and the response, as far as the file reveals them.
    pub(super) fn content(&self) -> Result<(Option<Value>, Option<ResponseContent>)> {
        let request = self.request.as_ref().map(|text| text.get().as_bytes());
        let response = self.response.as_ref().map(|text| text.get().as_bytes());
        Ok((
            request.map(parse_request).transpose()?,
            response
                .map(SavedResponse::parse)
                .transpose()?
                .map(|saved| saved.content),
        ))
    }

    pub(super) fn archive(&self) -> Archive {
        Archive {
            boot: self.boot.get().into(),
            evidence: self.evidence.get().into(),
        }
    }
}

/// Writes a proof of `parts`, each a name of [`ProofFile`]'s and what stands under it, with the
/// evidence of the boot that signed them. Returns the command that checks it, `stogas verify
/// <kind>`. Each part has a line of its own, and the evidence comes last, so a person can read the
/// content.
pub(super) fn write(
    path: &Path,
    kind: &str,
    parts: &[(&str, Option<Value>)],
    boot: &SigningBoot,
    output: &Output,
) -> Result<String> {
    let mut file = format!("{{\n  \"schema\": \"{SCHEMA}\"").into_bytes();
    let mut add = |name: &str, part: &[u8]| {
        file.extend_from_slice(format!(",\n  \"{name}\": ").as_bytes());
        file.extend_from_slice(part);
    };
    for (name, part) in parts {
        if let Some(part) = part {
            add(name, &serde_json::to_vec(part)?);
        }
    }
    for (name, part) in [
        ("boot", &boot.archive.boot),
        ("evidence", &boot.archive.evidence),
    ] {
        // Our origins can serve either with line breaks.
        add(
            name,
            &serde_json::to_vec(&serde_json::from_slice::<Value>(part)?)?,
        );
    }
    file.extend_from_slice(b"\n}\n");
    ensure!(
        file.len() <= MAX_BYTES,
        "the proof would exceed {MAX_BYTES} bytes"
    );
    write_new(path, &file)?;
    command(path, kind, output.environment)
}

/// The command that verifies a proof file. The recipient's CLI trusts production unless the command
/// names another environment.
fn command(path: &Path, kind: &str, environment: Environment) -> Result<String> {
    let mut command = ["stogas verify", kind, &shell_word(path)].join(" ");
    if environment != Environment::Production {
        let name = serde_json::to_value(environment)?;
        let name = name.as_str().context("the environment has no name")?;
        command.push_str(" --environment ");
        command.push_str(name);
    }
    Ok(command)
}
