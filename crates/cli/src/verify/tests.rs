use super::{
    receipt::{self as receipt_command, Proof},
    record::{self as record_command, Record, Source},
    *,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use sha2::{Digest as _, Sha512};
use std::sync::LazyLock;
use stogas_core::{
    attestation::certificate::ParsedNativeCertificate,
    log_batch,
    receipt::{self, canonical::Commitments},
    signing::{SECRET_BYTES, SigningKey},
};

const SALTS: [canonical::Salt; 2] = [[0x11; 32], [0x22; 32]];
/// The public deterministic key of the diagnostic boot that produced the hardware sample.
static BOOT_KEY: LazyLock<SigningKey> =
    LazyLock::new(|| SigningKey::from_secrets(&[42; SECRET_BYTES]).unwrap());
/// The request whose record the receipt tests link to: the second row of their batch.
const RECORDED_REQUEST: &str = "01a1a1a1-0000-7000-8000-000000000001";
/// A request as a client writes it, with a customer key that a proof must never reveal.
const REQUEST: &[u8] =
    b"{\n  \"messages\": [],\n  \"encryption_keys\": {\"default\": \"secret-root\"}\n}\n";

/// A Responses stream, whose last event holds the `stogas` object when it has one.
fn responses_stream(delta: &str, bag: Option<&Value>) -> String {
    let mut completed = json!({
        "type": "response.completed",
        "sequence_number": 2,
        "response": {"id": "resp_1", "status": "completed", "output": [{"text": "Hello"}]},
    });
    if let Some(bag) = bag {
        completed["stogas"] = bag.clone();
    }
    [
        json!({"type": "response.created", "sequence_number": 0, "response": {"id": "resp_1"}}),
        json!({"type": "response.output_text.delta", "sequence_number": 1, "delta": delta}),
        completed,
    ]
    .iter()
    .fold(": STOGAS PROCESSING\n\n".to_owned(), |stream, event| {
        let name = event["type"].as_str().unwrap();
        format!("{stream}event: {name}\ndata: {event}\n\n")
    })
}

struct Files {
    directory: PathBuf,
    fixture: Value,
    input: receipt_command::Args,
    boot_hash: String,
}

impl Files {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!("stogas-proof-{}", hex::encode(random)));
        std::fs::create_dir(&directory).unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        let certificate = URL_SAFE_NO_PAD
            .decode(fixture["certificate"].as_str().unwrap())
            .unwrap();
        let parsed = ParsedNativeCertificate::parse(&certificate).unwrap();
        let boot_hash = hex::encode(Sha512::digest(parsed.evidence.boot_document));
        let kept = directory.join("evidence").join(&boot_hash);
        std::fs::create_dir_all(&kept).unwrap();
        for (name, part) in [("evidence.json", "evidence"), ("boot.json", "boot_archive")] {
            std::fs::write(kept.join(name), serde_json::to_vec(&fixture[part]).unwrap()).unwrap();
        }
        std::fs::write(directory.join("request"), REQUEST).unwrap();
        let input = Self::receipt(&directory, fixture["verified_at_ms"].as_i64());
        Self {
            directory,
            fixture,
            input,
            boot_hash,
        }
    }

    const fn output(now_unix_ms: Option<i64>) -> Output {
        Output {
            environment: Environment::Staging,
            json: false,
            now_unix_ms,
        }
    }

    /// Verifies the response and the request in `directory`, with the evidence that it keeps.
    fn receipt(directory: &Path, now_unix_ms: Option<i64>) -> receipt_command::Args {
        receipt_command::Args {
            receipt: directory.join("response"),
            request: Some(directory.join("request")),
            response: None,
            record: None,
            share: Share {
                directory: None,
                hide: Vec::new(),
            },
            evidence: Evidence {
                directory: Some(directory.join("evidence")),
            },
            output: Self::output(now_unix_ms),
        }
    }

    /// Verifies a record's proof with the evidence of these files.
    fn record(&self, proof: PathBuf) -> record_command::Args {
        record_command::Args {
            record: Source::File(proof),
            organization: None,
            request: None,
            response: None,
            proof_key_file: None,
            salts: None,
            policy: Vec::new(),
            share: Share {
                directory: None,
                hide: Vec::new(),
            },
            evidence: Evidence {
                directory: Some(self.path("evidence")),
            },
            output: Self::output(self.input.output.now_unix_ms),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// A file of the evidence that the directory keeps of the sample's boot.
    fn evidence(&self, name: &str) -> PathBuf {
        self.path("evidence").join(&self.boot_hash).join(name)
    }

    fn write_response(&self, bytes: impl AsRef<[u8]>) {
        std::fs::write(self.path("response"), bytes).unwrap();
    }

    /// The commitments to the request file and a response, as the request's record holds them.
    fn commitments(&self, salts: &[canonical::Salt; 2], response: &ResponseContent) -> Value {
        let request = std::fs::read(self.path("request")).unwrap();
        let commitments = Commitments::new(
            salts,
            &receipt::request_digest(&request).unwrap(),
            &response.digest().unwrap(),
        );
        let mut held = json!({
            "request": hex::encode(commitments.request),
            "response": hex::encode(commitments.response),
        });
        if let Some(events) = commitments.events {
            held["events"] = hex::encode(events).into();
        }
        held
    }

    /// The bag that the hardware sample's boot key signs for the request file and this
    /// response, with the request ID of the record that a receipt's record proof names.
    fn bag(&self, response: &ResponseContent) -> Value {
        let mut receipt = json!({"schema": receipt::SCHEMA, "boot_sha512": self.boot_hash.clone()});
        let held = self.commitments(&SALTS, response);
        let mut message = [receipt::SCHEMA.as_bytes(), b"\0"].concat();
        for side in ["request", "response", "events"] {
            if let Some(commitment) = held.get(side) {
                message.extend(hex::decode(commitment.as_str().unwrap()).unwrap());
                receipt[format!("{side}_commitment")] = commitment.clone();
            }
        }
        message.extend(Sha512::digest(format!(
            r#"{{"request_id":"{RECORDED_REQUEST}"}}"#
        )));
        receipt["signature"] =
            serde_json::to_value(BOOT_KEY.sign_lasting(&message).unwrap()).unwrap();
        json!({
            "receipt": receipt,
            "salts": {"request": hex::encode(SALTS[0]), "response": hex::encode(SALTS[1])},
            "request_id": RECORDED_REQUEST,
        })
    }

    async fn check(&self, input: &receipt_command::Args) -> Result<Proof> {
        let verifier = Verifier::new(
            input.output.environment,
            serde_json::from_value(self.fixture["root"].clone()).unwrap(),
        )?;
        receipt_command::verify(input, &verifier, Network::direct()).await
    }

    async fn verify(&self) -> Result<Proof> {
        self.check(&self.input).await
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

const fn sides(proof: &Proof) -> (bool, bool) {
    (
        proof.verified.request_verified,
        proof.verified.response_verified,
    )
}

#[test]
fn a_shared_proof_command_quotes_paths_for_the_shell() {
    assert_eq!(
        shell_word(Path::new("proof/metadata.json")),
        "proof/metadata.json"
    );
    if cfg!(windows) {
        assert_eq!(
            shell_word(Path::new(r"C:\my proof\metadata.json")),
            r#""C:\my proof\metadata.json""#
        );
    } else {
        assert_eq!(
            shell_word(Path::new("my proof/it's.json")),
            r"'my proof/it'\''s.json'"
        );
        assert_eq!(shell_word(Path::new("~/$HOME")), "'~/$HOME'");
    }
}

#[tokio::test]
async fn offline_files_verify_buffered_streamed_and_detached_content_by_meaning() {
    let mut files = Files::new();
    let response = ResponseContent::from(json!({"choices": [], "usage": {"output_tokens": 2}}));
    let bag = files.bag(&response);
    // Whitespace and key order are not content.
    files.write_response(format!(
        "{{\n\"usage\":{{\"output_tokens\":2}}, \"stogas\":{bag}, \"choices\":[]}}"
    ));
    // Receipt audit remains valid after archived collateral expires; this does not
    // install that evidence for new sessions or assert a request execution time.
    files.input.output.now_unix_ms = files
        .input
        .output
        .now_unix_ms
        .map(|now| now + 366 * 24 * 60 * 60 * 1000);
    let proof = files.verify().await.unwrap();
    assert_eq!(proof.verified.boot_sha512, files.boot_hash);
    assert_eq!(
        proof.verified.response_commitment,
        bag["receipt"]["response_commitment"]
    );
    assert_eq!(sides(&proof), (true, true));
    assert_eq!(proof.verified.events_verified, None);
    assert_eq!(proof.response, Some(response));
    assert_eq!(proof.request, Some(json!({"messages": []})));

    // Without the request, only the response and the metadata are checked.
    files.input.request = None;
    assert_eq!(sides(&files.verify().await.unwrap()), (false, true));
    files.input.request = Some(files.path("request"));

    // One saved response holds its receipt and its content, so a second one has no place.
    files.input.response = Some(files.path("response"));
    let error = files.verify().await.unwrap_err().to_string();
    assert!(error.contains("leave out --response"), "{error}");

    // Detached: the bag on its own and the response without it. Windows PowerShell starts a file
    // with a byte order mark.
    std::fs::write(files.path("metadata.json"), format!("\u{feff}{bag}")).unwrap();
    files.input.receipt = files.path("metadata.json");
    files.write_response(r#"{"choices":[],"usage":{"output_tokens":2}}"#);
    assert_eq!(sides(&files.verify().await.unwrap()), (true, true));
    files.write_response(r#"{"choices":[],"usage":{"output_tokens":3}}"#);
    assert!(files.verify().await.is_err());
    // The response may keep the bag that carried it.
    files.write_response(format!(
        r#"{{"choices":[],"stogas":{bag},"usage":{{"output_tokens":2}}}}"#
    ));
    assert_eq!(sides(&files.verify().await.unwrap()), (true, true));
    files.input.response = None;
    assert_eq!(sides(&files.verify().await.unwrap()), (true, false));

    // A stream signs the chat.completion that its chunks assemble to.
    files.input.receipt = files.path("response");
    let completion = ResponseContent::from(json!({
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"content": "Hello"}}],
    }));
    let bag = files.bag(&completion);
    let chunk = |text: &str| {
        format!(
            "data: {}\n\n",
            json!({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]})
        )
    };
    let stream = format!(
        ": STOGAS PROCESSING\n\n{}{}data: {}\n\ndata: [DONE]\n\n",
        chunk("Hel"),
        chunk("lo"),
        json!({"object": "chat.completion.chunk", "choices": [], "stogas": bag})
    );
    files.write_response(&stream);
    let proof = files.verify().await.unwrap();
    assert_eq!(sides(&proof), (true, true));
    assert_eq!(proof.response, Some(completion));
    // The response of a detached bag can be a stream too, which may keep the bag.
    std::fs::write(
        files.path("metadata.json"),
        files.bag(proof.response.as_ref().unwrap()).to_string(),
    )
    .unwrap();
    files.input.receipt = files.path("metadata.json");
    files.input.response = Some(files.path("response"));
    assert_eq!(sides(&files.verify().await.unwrap()), (true, true));
    files.input.receipt = files.path("response");
    files.input.response = None;

    // A cut stream, an empty file, and a response or a record without a receipt prove nothing.
    for (text, reason) in [
        (&stream[..stream.len() - 1], NOT_A_RESPONSE),
        ("", NOT_A_RESPONSE),
        (r#"{"choices":[]}"#, "the response has no Stogas receipt"),
        (
            r#"{"schema":"stogas.log-proof.v1"}"#,
            "the response has no Stogas receipt",
        ),
    ] {
        files.write_response(text);
        assert_eq!(files.verify().await.unwrap_err().to_string(), reason);
    }
}

/// The last event of a Responses stream holds the whole response, so its receipt signs every event
/// too: a changed delta fails although the response is right, and the response alone proves only
/// itself.
#[tokio::test]
async fn a_saved_responses_stream_proves_every_event() {
    let mut files = Files::new();
    let content = stream_content(responses_stream("Hello", None).as_bytes()).unwrap();
    let bag = files.bag(&content);
    files.write_response(responses_stream("Hello", Some(&bag)));
    let proof = files.verify().await.unwrap();
    assert_eq!(sides(&proof), (true, true));
    assert_eq!(proof.verified.events_verified, Some(true));
    assert_eq!(proof.response, Some(content.clone()));

    files.write_response(responses_stream("Howdy", Some(&bag)));
    let error = files.verify().await.unwrap_err().to_string();
    assert_eq!(error, "the receipt does not match the stream's events");

    // A shared proof holds the response alone, which reads as such.
    let directory = files.path("shared");
    let command = receipt_command::share(&proof, &Files::receipt(&directory, None), &directory)
        .await
        .unwrap();
    assert!(command.contains(" --response "), "{command}");
    files.input.receipt = directory.join("metadata.json");
    files.input.response = Some(directory.join("response.json"));
    let shared = files.verify().await.unwrap();
    assert_eq!(sides(&shared), (true, true));
    assert_eq!(shared.verified.events_verified, Some(false));
    assert_eq!(shared.response, Some(content.response.into()));
    assert_eq!(
        side_line("events", true, "receipt"),
        "  events: match the receipt"
    );
    assert_eq!(
        side_line("events", false, "receipt"),
        "  events: not checked; the receipt holds only their commitment"
    );
    assert_eq!(
        side_line("response", true, "receipt"),
        "  response: matches the receipt"
    );
    assert_eq!(
        side_line("response", false, "record"),
        "  response: not checked; the record holds only its commitment"
    );

    // The saved stream may stand beside its `stogas` object too, and so may its last event, which
    // proves the response alone.
    files.input.response = Some(files.path("response"));
    for (delta, last) in [("Hello", false), ("Howdy", true)] {
        let mut saved = responses_stream(delta, None);
        if last {
            saved.replace_range(
                ..saved.find("event: response.completed").unwrap(),
                ": note\n\n",
            );
        }
        files.write_response(saved);
        let verified = files.verify().await.unwrap().verified;
        assert!(verified.response_verified);
        assert_eq!(verified.events_verified, Some(!last));
    }
}

/// Evidence is kept under the hash of its boot, so one directory serves the receipts and records of
/// every boot, and one that was not saved whole counts as not kept.
#[tokio::test]
async fn a_directory_keeps_the_evidence_of_each_boot() {
    let files = Files::new();
    let directory = files.path("kept");
    let (first, second) = ("1".repeat(128), "2".repeat(128));
    assert!(Archive::read(&directory, &first).await.unwrap().is_none());
    for boot in [&first, &second] {
        let archive = Archive {
            boot: format!("boot {boot}").into(),
            evidence: format!("evidence {boot}").into(),
        };
        archive.save(&directory, boot).await.unwrap();
    }
    for boot in [&first, &second] {
        let kept = Archive::read(&directory, boot).await.unwrap().unwrap();
        assert_eq!(kept.boot, format!("boot {boot}").as_bytes());
        assert_eq!(kept.evidence, format!("evidence {boot}").as_bytes());
    }
    std::fs::remove_file(directory.join(&first).join("boot.json")).unwrap();
    assert!(Archive::read(&directory, &first).await.unwrap().is_none());

    // A file names its boot, so the name must not reach outside the directory.
    for name in ["..", "../kept", "", &"A".repeat(128), &"1".repeat(127)] {
        let error = Archive::read(&directory, name).await.unwrap_err();
        assert!(error.to_string().contains("boot_sha512 must be"), "{name}");
        let archive = Archive {
            boot: Vec::new(),
            evidence: Vec::new(),
        };
        archive.save(&directory, name).await.unwrap_err();
    }
}

#[tokio::test]
async fn a_shared_proof_reveals_only_the_sides_it_keeps() {
    let files = Files::new();
    let response = json!({"choices": [], "usage": {"output_tokens": 2}});
    let mut buffered = response.clone();
    buffered["stogas"] = files.bag(&response.into());
    files.write_response(buffered.to_string());
    let proof = files.verify().await.unwrap();
    for (case, hide) in [
        vec![],
        vec![Side::Request],
        vec![Side::Response],
        vec![Side::Request, Side::Response],
    ]
    .into_iter()
    .enumerate()
    {
        let shown = (
            !hide.contains(&Side::Request),
            !hide.contains(&Side::Response),
        );
        let directory = files.path(&format!("shared-{case}"));
        let mut input = Files::receipt(&directory, None);
        input.share.hide.clone_from(&hide);
        let command = receipt_command::share(&proof, &input, &directory)
            .await
            .unwrap();
        // The command checks the evidence of the environment that verified the proof.
        let metadata = shell_word(&directory.join("metadata.json"));
        assert!(
            command.starts_with(&format!("stogas verify receipt {metadata}"))
                && command.ends_with(" --environment staging"),
            "{command}"
        );
        let metadata: Value =
            serde_json::from_slice(&std::fs::read(directory.join("metadata.json")).unwrap())
                .unwrap();
        assert_eq!(metadata.pointer("/salts/request").is_some(), shown.0);
        assert_eq!(metadata.pointer("/salts/response").is_some(), shown.1);
        assert_eq!(metadata.get("salts").is_some(), shown.0 || shown.1);
        assert_eq!(metadata["receipt"], buffered["stogas"]["receipt"]);
        assert_eq!(directory.join("request.json").exists(), shown.0);
        assert_eq!(directory.join("response.json").exists(), shown.1);
        assert_eq!(command.contains(" --request "), shown.0);
        assert_eq!(command.contains(" --response "), shown.1);

        // The printed command checks exactly what the proof reveals, with the evidence in it.
        let evidence = directory.join("evidence");
        assert!(
            command.contains(&format!(" --evidence {}", shell_word(&evidence))),
            "{command}"
        );
        let mut shared = Files::receipt(&files.directory, files.input.output.now_unix_ms);
        shared.evidence.directory = Some(evidence);
        shared.receipt = directory.join("metadata.json");
        shared.request = shown.0.then(|| directory.join("request.json"));
        shared.response = shown.1.then(|| directory.join("response.json"));
        assert_eq!(sides(&files.check(&shared).await.unwrap()), shown);
        // A hidden side cannot be checked, even by someone who holds its content.
        if !shown.0 {
            shared.request = Some(files.path("request"));
            let error = files.check(&shared).await.unwrap_err().to_string();
            assert!(error.contains("no request salt"), "{error}");
        }
    }
    // Production is the default, so its command names no environment.
    let directory = files.path("shared-production");
    let mut input = Files::receipt(&directory, None);
    input.output.environment = Environment::Production;
    let command = receipt_command::share(&proof, &input, &directory)
        .await
        .unwrap();
    assert!(!command.contains("--environment"), "{command}");
    let request = std::fs::read_to_string(files.path("shared-0/request.json")).unwrap();
    assert!(
        !request.contains("encryption_keys") && !request.contains("secret-root"),
        "a shared proof revealed the customer's key: {request}"
    );
}

#[tokio::test]
async fn offline_files_fail_closed_on_changed_evidence_content_and_oversized_receipts() {
    let mut files = Files::new();
    let response = json!({"exact": "response"});
    let proof = files.path("receipt");
    std::fs::write(&proof, files.bag(&response.clone().into()).to_string()).unwrap();
    files.input.receipt.clone_from(&proof);
    files.input.response = Some(files.path("response"));
    files.write_response(response.to_string());
    files.verify().await.unwrap();
    for path in [
        files.evidence("evidence.json"),
        files.evidence("boot.json"),
        files.path("request"),
        files.path("response"),
    ] {
        let original = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"{}").unwrap();
        assert!(
            files.verify().await.is_err(),
            "accepted changed {}",
            path.display()
        );
        std::fs::write(&path, original).unwrap();
    }
    // A request that a receipt cannot hold exactly is refused before any evidence is read.
    std::fs::write(files.path("request"), br#"{"seed":9007199254740993}"#).unwrap();
    let error = format!("{:#}", files.verify().await.unwrap_err());
    assert!(error.contains("integer beyond"), "{error}");
    std::fs::write(files.path("request"), REQUEST).unwrap();
    let original = std::fs::read(&proof).unwrap();
    let mut padded: Value = serde_json::from_slice(&original).unwrap();
    padded["padding"] = "x".repeat(receipt::MAX_METADATA_BYTES).into();
    std::fs::write(&proof, padded.to_string()).unwrap();
    let error = files.verify().await.unwrap_err().to_string();
    assert_eq!(error, "invalid content receipt");
    std::fs::write(&proof, original).unwrap();
    std::fs::remove_file(files.evidence("evidence.json")).unwrap();
    assert!(files.verify().await.is_err());
}

async fn check(
    input: &record_command::Args,
    verifier: &Verifier,
) -> Result<log_batch::VerifiedRow> {
    Ok(check_record(input, verifier).await?.0.row)
}

/// Verifies the proof of a record that a file holds, with the content that the command line gives.
async fn check_record(
    input: &record_command::Args,
    verifier: &Verifier,
) -> Result<(Record, Option<String>)> {
    let Source::File(path) = &input.record else {
        panic!("not a file");
    };
    let bytes = record_command::read_proof(input, path).await?;
    record_command::verify(input, &bytes, verifier, Network::direct()).await
}

/// A proof that the dashboard returned for a request's ID verifies as a saved one does, and --share
/// saves exactly what was verified, under the request's ID, for the command it returns.
async fn check_fetched(files: &Files, verifier: &Verifier, request_id: &str) {
    let fetched = std::fs::read(files.path("log-proof.json")).unwrap();
    let mut lookup = files.record(PathBuf::new());
    lookup.record = Source::Request(request_id.into());
    lookup.share.directory = Some(files.path("shared"));
    let (found, command) = record_command::verify(&lookup, &fetched, verifier, Network::direct())
        .await
        .unwrap();
    assert_eq!((found.row.sequence, found.row.index), (4, 1));
    let saved = files
        .path("shared")
        .join("request-01a1a1a1-0000-7000-8000-000000000001-proof.json");
    assert_eq!(std::fs::read(&saved).unwrap(), fetched);
    assert_eq!(
        command.unwrap(),
        format!(
            "stogas verify record {} --evidence {} --environment staging",
            shell_word(&saved),
            shell_word(&files.path("shared").join("evidence"))
        )
    );
    let mut reader = files.record(saved);
    reader.evidence.directory = Some(files.path("shared").join("evidence"));
    assert_eq!(check(&reader, verifier).await.unwrap().index, 1);
    // A proof that the dashboard changed on the way fails like a changed file.
    let mut forged: Value = serde_json::from_slice(&fetched).unwrap();
    forged["row"]["usage"]["billed_cost_usd"] = json!("0.02");
    lookup.share.directory = None;
    let error = record_command::verify(
        &lookup,
        forged.to_string().as_bytes(),
        verifier,
        Network::direct(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("does not match its signed batch"), "{error}");
}

/// Signs `rows` as batch 4 of the hardware sample's boot, and returns what makes the proof of a
/// row at index 1.
fn batch_proof(files: &Files, node: &str, rows: &[Value]) -> impl Fn(&Value) -> Value + use<> {
    let leaves = rows
        .iter()
        .map(|row| log_batch::leaf(row).unwrap())
        .collect::<Vec<_>>();
    let mut batch = log_batch::Batch {
        schema: log_batch::SCHEMA.into(),
        node_id: node.into(),
        boot_sha512: files.boot_hash.clone(),
        sequence: 4,
        opened_at: "2026-11-03T08:35:00.000Z".into(),
        sealed_at: "2026-11-03T08:36:00.004Z".into(),
        leaf_count: u32::try_from(rows.len()).unwrap(),
        root: hex::encode(log_batch::root(&leaves)),
        signature: BOOT_KEY.sign_lasting(b"").unwrap(),
    };
    batch.signature = BOOT_KEY.sign_lasting(&batch.message().unwrap()).unwrap();
    move |row| {
        json!({
            "schema": log_batch::PROOF_SCHEMA,
            "row": row,
            "batch": batch,
            "path": log_batch::path(&leaves, 1).iter().map(hex::encode).collect::<Vec<_>>(),
        })
    }
}

/// The verifier of the hardware sample's root, and the node that its boot names.
fn sample_boot(files: &Files) -> (Verifier, String) {
    let verifier = Verifier::new(
        Environment::Staging,
        serde_json::from_value(files.fixture["root"].clone()).unwrap(),
    )
    .unwrap();
    let boot = verifier
        .verify_boot_archive(
            &std::fs::read(files.evidence("boot.json")).unwrap(),
            &std::fs::read(files.evidence("evidence.json")).unwrap(),
            files.input.output.now_unix_ms.unwrap(),
        )
        .unwrap();
    let node = boot.hardware().node_id().to_owned();
    (verifier, node)
}

/// A saved response and the proof of its request's record check together: the record must hold
/// the commitments of the receipt in the response.
#[tokio::test]
async fn a_receipt_and_its_record_check_together() {
    let files = Files::new();
    let (verifier, node) = sample_boot(&files);
    let content = stream_content(responses_stream("Hello", None).as_bytes()).unwrap();
    files.write_response(responses_stream("Hello", Some(&files.bag(&content))));
    let receipt = files.verify().await.unwrap();

    let row = |index: usize, commitments: Value| {
        json!({
            "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
            "node_id": node,
            "log_batch": {"sequence": 4, "index": index},
            "receipt_commitments": commitments,
        })
    };
    let other = json!({"request": "aa".repeat(64), "response": "bb".repeat(64)});
    let held = files.commitments(&SALTS, &content);
    let check = async |rows: Vec<Value>| {
        let path = files.path("record.json");
        std::fs::write(
            &path,
            batch_proof(&files, &node, &rows)(&rows[1]).to_string(),
        )
        .unwrap();
        receipt_command::verify_record(&path, &receipt, &files.input, &verifier, Network::direct())
            .await
    };
    let found = check(vec![
        row(0, other.clone()),
        row(1, held.clone()),
        row(2, other.clone()),
    ])
    .await
    .unwrap();
    assert_eq!((found.sequence, found.index), (4, 1));

    // A verified record of another request, of a request without a receipt or of other events is
    // refused.
    let (mut without_events, mut other_events) = (held.clone(), held);
    without_events.as_object_mut().unwrap().remove("events");
    other_events["events"] = "cc".repeat(64).into();
    for commitments in [other.clone(), Value::Null, without_events, other_events] {
        let error = check(vec![
            row(0, other.clone()),
            row(1, commitments),
            row(2, other.clone()),
        ])
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("does not match this request"), "{error}");
    }
}

#[tokio::test]
async fn a_log_rows_proof_verifies_under_its_boot_and_stands_alone() {
    let files = Files::new();
    let (verifier, node) = sample_boot(&files);
    let rows: Vec<Value> = (0..3)
        .map(|index| {
            json!({
                "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
                "node_id": node,
                "usage": {"billed_cost_usd": "0.01"},
                "log_batch": {"sequence": 4, "index": index},
                "receipt_commitments": {"request": "aa".repeat(64), "response": "bb".repeat(64)},
            })
        })
        .collect();
    let proof = batch_proof(&files, &node, &rows);
    // Whitespace and key order are not content.
    std::fs::write(
        files.path("log-proof.json"),
        pretty_json(&proof(&rows[1])).unwrap(),
    )
    .unwrap();
    let input = files.record(files.path("log-proof.json"));
    let row = check(&input, &verifier).await.unwrap();
    assert_eq!((row.sequence, row.index, row.leaf_count), (4, 1, 3));
    assert_eq!(row.boot_sha512, files.boot_hash);
    assert_eq!(
        row.request_id.as_deref(),
        Some("01a1a1a1-0000-7000-8000-000000000001")
    );
    assert_eq!(
        serde_json::to_value(&row.receipt_commitments).unwrap(),
        json!({"request": "aa".repeat(64), "response": "bb".repeat(64)})
    );

    check_fetched(&files, &verifier, row.request_id.as_deref().unwrap()).await;

    // A changed row fails before any evidence is read.
    let mut changed = rows[1].clone();
    changed["usage"]["billed_cost_usd"] = json!("0.02");
    std::fs::write(files.path("log-proof.json"), proof(&changed).to_string()).unwrap();
    let mut offline = files.record(files.path("log-proof.json"));
    offline.evidence.directory = Some(files.path("absent"));
    let error = check(&offline, &verifier).await.unwrap_err().to_string();
    assert!(error.contains("does not match its signed batch"), "{error}");

    // A row that claims another place in its batch fails too.
    let mut moved = rows[1].clone();
    moved["log_batch"]["index"] = json!(2);
    std::fs::write(files.path("log-proof.json"), proof(&moved).to_string()).unwrap();
    assert!(check(&input, &verifier).await.is_err());

    // A receipt is no record, however valid it is.
    std::fs::write(
        files.path("log-proof.json"),
        files.bag(&json!({"choices": []}).into()).to_string(),
    )
    .unwrap();
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the record's proof is malformed");
}

/// What is neither a request's ID nor a file says so, and an organization belongs to an ID.
#[tokio::test]
async fn a_record_is_a_requests_id_or_a_file() {
    let source = |value: &str| Source::from(std::ffi::OsString::from(value));
    assert_eq!(
        source("01A1A1A1-0000-7000-8000-000000000001"),
        Source::Request(RECORDED_REQUEST.into())
    );
    assert_eq!(source("proof.json"), Source::File("proof.json".into()));
    let files = Files::new();
    let missing = files.path("01a1a1a1-0000-7000-8000-00000000001");
    let mut input = files.record(missing.clone());
    let error = record_command::read_proof(&input, &missing)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(error, "neither the UUID of a request nor a file");
    input.organization = Some(RECORDED_REQUEST.into());
    let error = record_command::read_proof(&input, &missing)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("--organization goes with"), "{error}");
}

/// A record names each policy by the SHA-512 of its RFC 8785 form. The hashes here come from
/// `sha512sum` over the canonical text, not from this code.
#[tokio::test]
async fn a_policy_file_is_found_among_a_records_policies_by_its_content() {
    const SETTINGS: &str = "0cab021f807acece550f2e029a69dbfeba26e5dffdbbe991a434a2249a9a12c2cdeb933735378a90442dfe137cf5b97e9cf00790efd1b3d37f30226e2347887a";
    const EMPTY: &str = "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd";
    let files = Files::new();
    let row = json!({"policy_versions": [
        {"scope": "organization", "id": "org-1", "revision": 3, "sha512": EMPTY},
        {"scope": "folder", "id": "folder-1", "revision": 2, "sha512": SETTINGS},
        {"scope": "key", "id": "key-1", "revision": 7, "sha512": SETTINGS},
        {"scope": "request", "id": null, "revision": null, "sha512": SETTINGS},
    ]});
    // Formatting and key order are not content.
    std::fs::write(
        files.path("policy.json"),
        "{\n  \"timeouts\": {\"total\": \"30s\"},\n  \"routing\": {\"sort\": [\"price\"]}\n}\n",
    )
    .unwrap();
    std::fs::write(files.path("cleared.json"), "null").unwrap();
    let named = record_command::named_policies(
        &[files.path("policy.json"), files.path("cleared.json")],
        &row,
    )
    .await
    .unwrap();
    let places: Vec<_> = named
        .iter()
        .map(|policy| (policy.scope.as_str(), policy.id.as_deref(), policy.revision))
        .collect();
    // One file is the policy of every resource that holds its content, and of the request that
    // sent it.
    assert_eq!(
        places,
        [
            ("folder", Some("folder-1"), Some(2)),
            ("key", Some("key-1"), Some(7)),
            ("request", None, None),
            ("organization", Some("org-1"), Some(3))
        ]
    );

    // A file with one changed value is no policy of the request, and neither is any file for a
    // record that names no policies.
    std::fs::write(
        files.path("policy.json"),
        r#"{"routing": {"sort": ["price"]}, "timeouts": {"total": "31s"}}"#,
    )
    .unwrap();
    for row in [&row, &json!({"policy_versions": null})] {
        let error = record_command::named_policies(&[files.path("policy.json")], row)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("applied no policy with the content"),
            "{error}"
        );
    }
}

/// The record of a request that sent a proof key proves its content without the receipt: to the
/// key's holder, and to anyone that the holder gives the salts of a side.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Keep the holder's checks, the shared proof and the third party's check of one record together."
)]
async fn a_proof_key_proves_a_records_content_without_its_receipt() {
    let files = Files::new();
    let (verifier, node) = sample_boot(&files);
    let key = stogas::ProofKey::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
    std::fs::write(files.path("proof.key"), format!("{}\n", *key.encode())).unwrap();
    let salts = key.salts(RECORDED_REQUEST).unwrap();
    // A stream's response is the completion that its chunks assemble to, which a buffered
    // response of the same content matches.
    let completion = json!({
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"content": "Hello"}}],
    });
    let chunk = |text: &str| {
        format!(
            "data: {}\n\n",
            json!({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]})
        )
    };
    let stream = format!(
        ": STOGAS PROCESSING\n\n{}{}data: [DONE]\n\n",
        chunk("Hel"),
        chunk("lo")
    );
    std::fs::write(files.path("stream"), &stream).unwrap();
    files.write_response(completion.to_string());
    let held = files.commitments(&salts, &completion.clone().into());
    let rows = |held: &Value| -> Vec<Value> {
        (0..3)
            .map(|index| {
                json!({
                    "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
                    "node_id": node,
                    "log_batch": {"sequence": 4, "index": index},
                    "receipt_commitments": if index == 1 { held.clone() } else { Value::Null },
                })
            })
            .collect()
    };
    let write_record = |held: &Value| {
        let rows = rows(held);
        std::fs::write(
            files.path("log-proof.json"),
            batch_proof(&files, &node, &rows)(&rows[1]).to_string(),
        )
        .unwrap();
    };
    write_record(&held);
    let mut input = files.record(files.path("log-proof.json"));
    input.proof_key_file = Some(files.path("proof.key"));
    input.request = Some(files.path("request"));
    input.response = Some(files.path("response"));
    let sides = |(record, _): &(Record, Option<String>)| {
        let content = record.content.as_ref().unwrap();
        (content.request.is_some(), content.response.is_some())
    };
    let record = check_record(&input, &verifier).await.unwrap();
    assert_eq!(sides(&record), (true, true));
    assert_eq!(
        record.0.content.as_ref().unwrap().salts.request,
        Some(hex::encode(salts[0]))
    );
    // A saved stream proves the same response, and either side checks alone.
    input.response = Some(files.path("stream"));
    assert_eq!(
        sides(&check_record(&input, &verifier).await.unwrap()),
        (true, true)
    );
    input.request = None;
    assert_eq!(
        sides(&check_record(&input, &verifier).await.unwrap()),
        (false, true)
    );
    input.request = Some(files.path("request"));
    input.response = None;
    assert_eq!(
        sides(&check_record(&input, &verifier).await.unwrap()),
        (true, false)
    );
    input.response = Some(files.path("response"));

    // Changed content, another key and a record without commitments each fail.
    files.write_response(json!({"object": "chat.completion", "choices": []}).to_string());
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the record does not match the response");
    files.write_response(completion.to_string());
    std::fs::write(
        files.path("other.key"),
        "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    )
    .unwrap();
    input.proof_key_file = Some(files.path("other.key"));
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the record does not match the request");
    input.proof_key_file = Some(files.path("proof.key"));
    write_record(&Value::Null);
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert!(
        error.contains("so its record holds no commitments"),
        "{error}"
    );
    write_record(&held);

    // The record of a Responses stream commits its events, which a saved stream proves and its
    // response alone does not.
    let events_verified = |(record, _): &(Record, Option<String>)| {
        let content = record.content.as_ref().unwrap();
        content.response.as_ref().unwrap().events.is_some()
    };
    let content = stream_content(responses_stream("Hello", None).as_bytes()).unwrap();
    write_record(&files.commitments(&salts, &content));
    files.write_response(responses_stream("Hello", None));
    let record = check_record(&input, &verifier).await.unwrap();
    assert!(events_verified(&record));
    files.write_response(content.response.to_string());
    let record = check_record(&input, &verifier).await.unwrap();
    assert!(!events_verified(&record));
    files.write_response(responses_stream("Howdy", None));
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the record does not match the stream's events");
    files.write_response(completion.to_string());
    write_record(&held);

    // --share writes the salts and the content of each side that it keeps, and the command that
    // checks them needs no key.
    input.share.directory = Some(files.path("shared"));
    input.share.hide = vec![Side::Response];
    let (_, command) = check_record(&input, &verifier).await.unwrap();
    let shared = |name: &str| {
        files
            .path("shared")
            .join(format!("request-{RECORDED_REQUEST}-{name}.json"))
    };
    assert_eq!(
        command.unwrap(),
        format!(
            "stogas verify record {} --salts {} --request {} --evidence {} --environment staging",
            shell_word(&shared("proof")),
            shell_word(&shared("salts")),
            shell_word(&shared("body")),
            shell_word(&files.path("shared").join("evidence"))
        )
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(shared("salts")).unwrap()).unwrap(),
        json!({"request": hex::encode(salts[0])})
    );
    assert!(!shared("response").exists());
    let body = std::fs::read_to_string(shared("body")).unwrap();
    assert!(!body.contains("secret-root"), "{body}");
    let mut reader = files.record(shared("proof"));
    reader.salts = Some(shared("salts"));
    reader.request = Some(shared("body"));
    assert_eq!(
        sides(&check_record(&reader, &verifier).await.unwrap()),
        (true, false)
    );
    // The hidden side has no salt to check it with.
    reader.response = Some(files.path("response"));
    let error = check(&reader, &verifier).await.unwrap_err().to_string();
    assert_eq!(
        error,
        "no response salt was given, so the response cannot be checked"
    );
}
