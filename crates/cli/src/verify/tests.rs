use super::{
    evidence::{self, Verified},
    receipt::{self as receipt_command, Proof},
    record::{self as record_command, Record, Source},
    *,
};
use serde_json::json;
use sha2::{Digest as _, Sha512};
use std::sync::LazyLock;
use stogas_core::{
    evidence::BootArchive,
    log_batch,
    receipt::{self, canonical::Commitments, stream_content},
    signing::{SECRET_BYTES, SigningKey},
};

const SALTS: [canonical::Salt; 2] = [[0x11; 32], [0x22; 32]];
/// The public deterministic key of the diagnostic boot that produced the hardware sample.
static BOOT_KEY: LazyLock<SigningKey> =
    LazyLock::new(|| SigningKey::from_secrets(&[42; SECRET_BYTES]).unwrap());
/// The request whose record the tests prove: the second row of their batch.
const RECORDED_REQUEST: &str = "01a1a1a1-0000-7000-8000-000000000001";
/// When the gateway signed that batch.
const SEALED_AT: &str = "2026-11-03T08:36:00.004Z";
/// The SHA-512 of `{}`, from `sha512sum`: the hash of a policy without settings.
const EMPTY_POLICY: &str = "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd";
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
    root: Value,
    /// The archive of the hardware sample's boot, in place of the public one.
    archive: Archive,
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
        let part = |name: &str| serde_json::to_vec(&fixture[name]).unwrap();
        let boot = BootArchive::parse(&part("boot_archive")).unwrap();
        let boot_hash = hex::encode(boot.boot_sha512());
        std::fs::write(directory.join("request"), REQUEST).unwrap();
        Self {
            root: fixture["root"].clone(),
            archive: Archive {
                boot: part("boot_archive"),
                evidence: part("evidence"),
            },
            input: receipt_command::Args {
                receipt: directory.join("response"),
                request: Some(directory.join("request")),
                response: None,
                share: Self::share(None),
                output: Self::output(fixture["verified_at_ms"].as_i64()),
            },
            directory,
            boot_hash,
        }
    }

    const fn share(file: Option<PathBuf>) -> Share {
        Share { file }
    }

    const fn output(now_unix_ms: Option<i64>) -> Output {
        Output {
            environment: Environment::Staging,
            json: false,
            now_unix_ms,
        }
    }

    /// Verifies a file that --share wrote.
    fn shared(&self, name: &str) -> receipt_command::Args {
        receipt_command::Args {
            receipt: self.path(name),
            request: None,
            response: None,
            share: Self::share(None),
            output: Self::output(self.input.output.now_unix_ms),
        }
    }

    /// Verifies a record's proof.
    const fn record(&self, proof: PathBuf) -> record_command::Args {
        record_command::Args {
            record: Source::File(proof),
            organization: None,
            request: None,
            response: None,
            proof_key_file: None,
            policy: Vec::new(),
            share: Self::share(None),
            output: Self::output(self.input.output.now_unix_ms),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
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
        receipt["signature"] = serde_json::to_value(BOOT_KEY.sign(&message).unwrap()).unwrap();
        json!({
            "receipt": receipt,
            "salts": {"request": hex::encode(SALTS[0]), "response": hex::encode(SALTS[1])},
            "request_id": RECORDED_REQUEST,
        })
    }

    fn verifier(&self) -> Verifier {
        let root = serde_json::from_value(self.root.clone()).unwrap();
        Verifier::new(Environment::Staging, root).unwrap()
    }

    async fn check(&self, input: &receipt_command::Args) -> Result<Proof> {
        let evidence = Evidence::Included(self.archive.clone());
        receipt_command::verify(input, &self.verifier(), evidence).await
    }

    async fn verify(&self) -> Result<Proof> {
        self.check(&self.input).await
    }

    /// Verifies a file that --share wrote, whose own evidence has to do.
    async fn check_shared(&self, name: &str) -> Result<Proof> {
        receipt_command::verify(&self.shared(name), &self.verifier(), nothing()).await
    }

    fn evidence_document(&self) -> Value {
        let mut evidence: Value = serde_json::from_slice(&self.archive.evidence).unwrap();
        evidence["document"].take()
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&std::fs::read(self.path(name)).unwrap()).unwrap()
    }
}

/// No evidence, for checks that must not read any or that bring their own.
const fn nothing() -> Evidence {
    Evidence::Included(Archive {
        boot: Vec::new(),
        evidence: Vec::new(),
    })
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
        shell_word(Path::new("proofs/first.json")),
        "proofs/first.json"
    );
    if cfg!(windows) {
        assert_eq!(
            shell_word(Path::new(r"C:\my proofs\first.json")),
            r#""C:\my proofs\first.json""#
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
    assert!(
        error.ends_with("already includes the response. Remove --response"),
        "{error}"
    );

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

    // A cut stream, an empty file, an error, and what has no receipt prove nothing.
    let without_receipt = format!("{}data: [DONE]\n\n", chunk("Hello"));
    let failed = format!("{}data: {{\"error\":{{}}}}\n\n", chunk("Hel"));
    for (text, reason) in [
        (&stream[..stream.len() - 3], NOT_A_RESPONSE),
        ("", NOT_A_RESPONSE),
        (&failed, ERROR_RESPONSE),
        (r#"{"error":{"code":"rate_limited"}}"#, ERROR_RESPONSE),
        (r#"{"error":null,"output":[]}"#, receipt_command::NO_RECEIPT),
        (&without_receipt, receipt_command::NO_RECEIPT),
        (r#"{"choices":[]}"#, receipt_command::NO_RECEIPT),
        (
            r#"{"schema":"stogas.log-proof.v1"}"#,
            receipt_command::NO_RECEIPT,
        ),
    ] {
        files.write_response(text);
        assert_eq!(files.verify().await.unwrap_err().to_string(), reason);
    }
}

/// Formatters, shells and editors change how a file is written. What it says stays the same, down to
/// characters that nobody sees.
#[tokio::test]
async fn saved_files_verify_however_their_text_is_written() {
    let mut files = Files::new();
    let odd = "👩🏽‍🚀 Cafe\u{301} \0\u{1}\u{7f}\u{200b}\u{2028}\u{feff}\u{fffd}\r\n\t\"\\/ שלום";
    let request = json!({"messages": [{"role": "user", "content": odd}], "stop": "", "n": 1});
    std::fs::write(files.path("request"), request.to_string()).unwrap();
    let ascii = |text: &str| {
        text.chars()
            .map(|letter| match letter {
                ' '..='~' | '\n' | '\r' => letter.to_string(),
                _ => letter
                    .encode_utf16(&mut [0; 2])
                    .iter()
                    .fold(String::new(), |escaped, unit| {
                        format!("{escaped}\\u{unit:04x}")
                    }),
            })
            .collect::<String>()
    };
    let wide = |text: &str| {
        let units = text.encode_utf16().flat_map(u16::to_le_bytes);
        b"\xFF\xFE".iter().copied().chain(units).collect::<Vec<_>>()
    };
    let completion = json!({
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": odd}}],
    });
    let bag = files.bag(&completion.clone().into());
    let mut buffered = completion;
    buffered["stogas"] = bag.clone();
    let (start, end) = odd.split_at(odd.find('C').unwrap());
    let streamed = [
        json!({"object": "chat.completion.chunk",
               "choices": [{"index": 0, "delta": {"role": "assistant", "content": start}}]}),
        json!({"object": "chat.completion.chunk",
               "choices": [{"index": 0, "delta": {"content": end}}]}),
        json!({"object": "chat.completion.chunk", "choices": [], "stogas": bag}),
    ]
    .iter()
    .fold(String::new(), |stream, chunk| {
        format!("{stream}data: {chunk}\n\n")
    }) + "data: [DONE]\n\n";
    for saved in [format!("{buffered:#}\n"), buffered.to_string(), streamed] {
        let windows = saved.replace('\n', "\r\n");
        for bytes in [
            saved.clone().into_bytes(),
            ascii(&saved).into_bytes(),
            saved.trim_end().into(),
            windows.clone().into_bytes(),
            format!("\u{feff}{windows}").into_bytes(),
            wide(&windows),
        ] {
            files.write_response(bytes);
            assert_eq!(sides(&files.verify().await.unwrap()), (true, true));
        }
        // One character that nobody sees is missing.
        files.write_response(saved.replace('\u{200b}', ""));
        files.verify().await.unwrap_err();
    }
    files.write_response(buffered.to_string());
    for bytes in [
        ascii(&format!("{request:#}")).into_bytes(),
        format!("\u{feff}{request}\r\n").into_bytes(),
        wide(&format!("{request:#}").replace('\n', "\r\n")),
    ] {
        std::fs::write(files.path("request"), bytes).unwrap();
        assert_eq!(sides(&files.verify().await.unwrap()), (true, true));
    }
    files.input.request = Some(files.path("response"));
    files.verify().await.unwrap_err();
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
    assert_eq!(
        error,
        "the stream's events do not match the receipt, but its final response does"
    );

    // A shared file holds the response alone, which reads as such.
    files.input.share = Files::share(Some(files.path("proof.json")));
    receipt_command::share(&proof, &files.input).unwrap();
    let shared = files.check_shared("proof.json").await.unwrap();
    assert_eq!(sides(&shared), (true, true));
    assert_eq!(shared.verified.events_verified, Some(false));
    assert_eq!(shared.response, Some(content.response.into()));
    // The saved stream may stand beside its `stogas` object too, and so may its last event, which
    // proves the response alone.
    std::fs::write(files.path("metadata.json"), bag.to_string()).unwrap();
    files.input.receipt = files.path("metadata.json");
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

/// One file holds everything that a check needs, and of the content only what its holder named.
/// Each result says what is right, how to verify the rest and what a file leaves out.
#[tokio::test]
async fn a_shared_file_reveals_only_the_sides_it_was_made_with() {
    let mut files = Files::new();
    let response = json!({"choices": [], "usage": {"output_tokens": 2}});
    let mut buffered = response.clone();
    buffered["stogas"] = files.bag(&response.clone().into());
    files.write_response(buffered.to_string());
    std::fs::write(files.path("object"), buffered["stogas"].to_string()).unwrap();
    let facts = format!("Request ID: {RECORDED_REQUEST}\n{}", signer(&files));
    for (case, (shown, verified, rest, left_out)) in [
        ((true, true), "Request and response verified", "", ""),
        (
            (false, true),
            "Response verified",
            "To verify the request too, add --request <file>.\n\n",
            "\n\nThis file does not include the request.",
        ),
        (
            (true, false),
            "Request verified",
            "To verify the response too, add --response <file>.\n\n",
            "\n\nThis file does not include the response.",
        ),
        (
            (false, false),
            "Receipt verified",
            "To verify the request and the response too, add --request <file> and --response \
             <file>.\n\n",
            "\n\nThis file does not include the request or the response.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("proof {case}.json");
        files.input.request = shown.0.then(|| files.path("request"));
        // The `stogas` object on its own proves the request without the response.
        files.input.receipt = files.path(["object", "response"][usize::from(shown.1)]);
        files.input.share = Files::share(Some(files.path(&name)));
        let proof = files.verify().await.unwrap();
        // The command trusts the environment that verified the proof, and needs nothing else.
        let command = receipt_command::share(&proof, &files.input)
            .unwrap()
            .unwrap();
        assert_eq!(
            command,
            format!(
                "stogas verify receipt {} --environment staging",
                shell_word(&files.path(&name))
            )
        );
        assert_eq!(
            receipt_command::text(&proof, Some(&command)),
            format!(
                "{verified}\n{facts}\n\n{rest}Proof saved. Anyone can verify it with:\n  {command}"
            )
        );
        let shared = files.read(&name);
        let salts = &shared["stogas"]["salts"];
        assert_eq!(
            shared["request"],
            [Value::Null, json!({"messages": []})][usize::from(shown.0)]
        );
        assert_eq!(
            shared["response"],
            [Value::Null, response.clone()][usize::from(shown.1)]
        );
        assert_eq!(salts.get("request").is_some(), shown.0);
        assert_eq!(salts.get("response").is_some(), shown.1);
        assert_eq!(salts.is_null(), !shown.0 && !shown.1);
        assert_eq!(shared["stogas"]["receipt"], buffered["stogas"]["receipt"]);
        let read = files.check_shared(&name).await.unwrap();
        assert_eq!(sides(&read), shown);
        assert_eq!(
            receipt_command::text(&read, None),
            format!("{verified}\n{facts}{left_out}")
        );

        // What it leaves out stays hidden from whoever has its content.
        let mut reader = files.shared(&name);
        reader.request = Some(files.path("request"));
        let error = files.check(&reader).await.unwrap_err().to_string();
        assert!(error.contains("already includes the content"), "{error}");
        if !shown.0 {
            std::fs::write(files.path("bag"), shared["stogas"].to_string()).unwrap();
            reader.receipt = files.path("bag");
            let error = files.check(&reader).await.unwrap_err().to_string();
            assert_eq!(
                error,
                "the request cannot be verified. The `stogas` object has no request salt"
            );
        }
    }
}

/// Whoever received a proof can share it again. A person can read the content at the top of the
/// file, and never the customer's key. No file is overwritten.
#[tokio::test]
async fn a_shared_file_is_readable_and_can_be_shared_again() {
    let mut files = Files::new();
    let response = json!({"choices": []});
    let mut buffered = response.clone();
    buffered["stogas"] = files.bag(&response.into());
    files.write_response(buffered.to_string());
    files.input.share = Files::share(Some(files.path("proof.json")));
    let proof = files.verify().await.unwrap();
    receipt_command::share(&proof, &files.input).unwrap();
    let proof = files.check_shared("proof.json").await.unwrap();
    files.input.share = Files::share(Some(files.path("again.json")));
    receipt_command::share(&proof, &files.input).unwrap();
    assert_eq!(files.read("again.json"), files.read("proof.json"));

    let text = std::fs::read_to_string(files.path("proof.json")).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines[2], r#"  "request": {"messages":[]},"#);
    assert!(
        lines[3].starts_with(r#"  "response": {"choices""#),
        "{}",
        lines[3]
    );
    assert!(!text.contains("encryption_keys") && !text.contains("secret-root"));

    // Production is the default, so its command names no environment.
    files.input.output.environment = Environment::Production;
    let error = receipt_command::share(&proof, &files.input)
        .unwrap_err()
        .to_string();
    assert!(error.contains("already exists"), "{error}");
    files.input.share.refuse_existing().unwrap_err();
    files.input.share.file = Some(files.path("production.json"));
    files.input.share.refuse_existing().unwrap();
    let command = receipt_command::share(&proof, &files.input)
        .unwrap()
        .unwrap();
    assert!(!command.contains("--environment"), "{command}");
}

/// A changed part of a shared file fails, and so does a file with a part that this version does not
/// know. A file of a record is no receipt.
#[tokio::test]
async fn a_changed_shared_file_proves_nothing() {
    let mut files = Files::new();
    let response = json!({"choices": []});
    let mut buffered = response.clone();
    buffered["stogas"] = files.bag(&response.into());
    files.write_response(buffered.to_string());
    files.input.share.file = Some(files.path("proof.json"));
    let proof = files.verify().await.unwrap();
    receipt_command::share(&proof, &files.input).unwrap();
    let whole = files.read("proof.json");
    for (part, value) in [
        ("/request/messages", json!([{"role": "user"}])),
        ("/response/choices", json!([{"index": 0}])),
        (
            "/stogas/request_id",
            json!("01a1a1a1-0000-7000-8000-000000000002"),
        ),
        ("/stogas/salts/request", json!("33".repeat(32))),
        ("/stogas/receipt/boot_sha512", json!("44".repeat(64))),
        ("/boot/document/evidence_sha512", json!("55".repeat(64))),
        ("/evidence/document/revision", json!(99)),
    ] {
        let mut changed = whole.clone();
        *changed.pointer_mut(part).unwrap() = value;
        std::fs::write(files.path("changed.json"), changed.to_string()).unwrap();
        assert!(files.check_shared("changed.json").await.is_err(), "{part}");
    }
    for (name, part, reason) in [
        ("policy", json!({}), "the proof is malformed"),
        ("stogas", Value::Null, "this file proves a request's record"),
        ("evidence", Value::Null, ""),
    ] {
        let mut changed = whole.clone();
        changed[name] = part;
        std::fs::write(files.path("changed.json"), changed.to_string()).unwrap();
        let error = files
            .check_shared("changed.json")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{name}: {error}");
    }
    let input = files.record(files.path("proof.json"));
    let error = check(&files, &input, nothing())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("this file proves a receipt"), "{error}");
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
    for path in [files.path("request"), files.path("response")] {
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
    assert_eq!(
        error,
        "the request body cannot be verified: the JSON has an integer outside -9007199254740991 to \
         9007199254740991"
    );
    std::fs::write(files.path("request"), REQUEST).unwrap();
    let original = std::fs::read(&proof).unwrap();
    let mut padded: Value = serde_json::from_slice(&original).unwrap();
    padded["padding"] = "x".repeat(receipt::MAX_METADATA_BYTES).into();
    std::fs::write(&proof, padded.to_string()).unwrap();
    let error = files.verify().await.unwrap_err().to_string();
    assert_eq!(error, "the receipt is malformed");
    std::fs::write(&proof, original).unwrap();
    let archive = files.archive.clone();
    files.archive.evidence = b"{}".into();
    assert!(files.verify().await.is_err());
    files.archive = Archive {
        boot: b"{}".into(),
        ..archive
    };
    assert!(files.verify().await.is_err());
}

/// Verifies the proof of a record that a file holds, with the content that the command line gives.
async fn check(files: &Files, input: &record_command::Args, evidence: Evidence) -> Result<Record> {
    let Source::File(path) = &input.record else {
        panic!("not a file");
    };
    let bytes = record_command::read_file(input, path).await?;
    record_command::verify(input, &bytes, &files.verifier(), evidence).await
}

/// A proof that the dashboard returned for a request's ID verifies as a saved one does, and --share
/// keeps exactly what was verified.
async fn check_fetched(files: &Files) {
    let fetched = std::fs::read(files.path("log-proof.json")).unwrap();
    let mut lookup = files.record(PathBuf::new());
    lookup.record = Source::Request(RECORDED_REQUEST.into());
    lookup.share.file = Some(files.path("proof.json"));
    let verify = async |proof: &[u8]| {
        let evidence = Evidence::Included(files.archive.clone());
        record_command::verify(&lookup, proof, &files.verifier(), evidence).await
    };
    let found = verify(&fetched).await.unwrap();
    assert_eq!((found.row.sequence, found.row.index), (4, 1));
    assert_eq!(
        record_command::share(&lookup, &found).unwrap(),
        Some(format!(
            "stogas verify record {} --environment staging",
            shell_word(&files.path("proof.json"))
        ))
    );
    let shared = files.read("proof.json");
    assert_eq!(shared["record"], files.read("log-proof.json"));
    for hidden in ["request", "response", "salts", "stogas"] {
        assert!(shared.get(hidden).is_none(), "{hidden}");
    }
    let reader = files.record(files.path("proof.json"));
    let read = check(files, &reader, nothing()).await.unwrap();
    assert_eq!(read.row.index, 1);
    assert!(read.content.is_none());
    // A proof that the dashboard changed on the way fails like a changed file.
    let mut forged: Value = serde_json::from_slice(&fetched).unwrap();
    forged["row"]["usage"]["billed_cost_usd"] = json!("0.02");
    let error = verify(forged.to_string().as_bytes()).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match its signed batch"),
        "{error}"
    );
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
        sealed_at: SEALED_AT.into(),
        leaf_count: u32::try_from(rows.len()).unwrap(),
        root: hex::encode(log_batch::root(&leaves)),
        signature: BOOT_KEY.sign(b"").unwrap(),
    };
    batch.signature = BOOT_KEY.sign(&batch.message().unwrap()).unwrap();
    move |row| {
        json!({
            "schema": log_batch::PROOF_SCHEMA,
            "row": row,
            "batch": batch,
            "path": log_batch::path(&leaves, 1).iter().map(hex::encode).collect::<Vec<_>>(),
        })
    }
}

/// The node that the hardware sample's boot names.
fn sample_node(files: &Files) -> String {
    let Archive { boot, evidence } = &files.archive;
    let now = files.input.output.now_unix_ms.unwrap();
    let boot = BootArchive::parse(boot).unwrap();
    let boot = files.verifier().verify_boot_archive(&boot, evidence, now);
    boot.unwrap().hardware().node_id().to_owned()
}

/// What each result says of the boot that signed the receipt or the record.
fn signer(files: &Files) -> String {
    let node = sample_node(files);
    format!(
        "Gateway: {node}\nRelease: v1.9.275\nBoot hash: {}\nTrust page: \
         https://staging.stogas.ai/trust?node={node}",
        files.boot_hash
    )
}

/// The hash of the sample's evidence, and what it lists. Python's `json` and `hashlib` made these
/// hashes, not this code.
const SAMPLE_EVIDENCE: &str = "791257681b1b4b8303931bf80228f88488176f2bb52eee7be4703e762471b565268be30e7891b31cace00177dbb2bc745a6daefea7e9c030630732d299835f27";
const SAMPLE_RECORDS: [&str; 7] = [
    "Gateway v1.9.275: 64b1b1d5abcaa5fc249304df4acb86643d3ae313148faad792b267f4bff8685aafb91be89a48e39c862a024d2401fd416172c4b1b6158d6a65782564028a0b64",
    "Catalog 37: 3e8e53881bbf0201d037a2120dad86238d28c4244dd2f16228b1a2454f607d4c2311dc0962685476fbe7c0d7416dd5435cc2e357bab03ec708e4345f78e6ad4c",
    "Catalog 38: a99a39b5584db30fb3f78caddda3a1bff8fba35e06aa613e118359a0792eb77320b5ad70d9ac02433521c85178cb0d0b2fdf8d18475a33d68e90fec15c121222",
    "Key manifest 1: 63e47825a7622b3bc2d9bfcb4c45a2db3482f726cd965bea77d93c86e8a0c7ecce74d2ddf284b8b0eebef19094a9c6f5c9f638910dc2a396fa7b1d13b064e212",
    "Hardware policy: 1d1512bb278babdeced4012c9ae868c4d3794220f8fb3c733844a9e617aaa18c4a5193c4115b4528a36754cae875684ef10cb18de62c33f78bcc2a0fdf4521f3",
    "Sigstore keys: 9d422fa4e3b168ec2dafcd741eff23b9a5ea30143cb42901f4b37ca819b0448d6c23be25f79850c6cd186d0bafa937b69aaf1256130417177e3cdb0b8870f0f3",
    "AMD collateral: b5694d839d122d0f2360dfc8e7da0678d679d2dd85dae8984bb4b0ba546974778bf0b5a0e086bbcef54d578e0eb26c2c1e66047572f2b87b9fb98f0f4cd775f2",
];

/// Saved evidence has to be valid now, and a revision of the history when it was logged, so it
/// verifies for good. Both name every record that they list.
#[test]
fn evidence_names_all_that_it_lists() {
    let files = Files::new();
    let now = files.input.output.now_unix_ms.unwrap();
    // The sample's key manifest expires on January 1, 2100.
    let expired = 4_102_444_800_000;
    let evidence = &files.archive.evidence;
    let revision = |sha512: &str, now: i64| {
        let record = Entry::Revision(evidence.clone());
        Verified::archived(&files.verifier(), record, sha512, now)
    };
    let text = format!(
        "Evidence verified\nRevision: 1\nLogged: 2027-01-01T23:45:53Z\n{}\nTrust page: \
         https://staging.stogas.ai/trust?revision=1",
        SAMPLE_RECORDS.join("\n")
    );
    let current = Verified::current(files.verifier(), evidence, now).unwrap();
    assert_eq!(current.text(Environment::Staging).unwrap(), text);
    let archived = revision(SAMPLE_EVIDENCE, expired).unwrap();
    assert_eq!(archived.text(Environment::Staging).unwrap(), text);
    for verified in [&current, &archived] {
        let json = verified.json(Environment::Staging);
        assert_eq!(json["evidence_sha512"], SAMPLE_EVIDENCE);
        assert_eq!(json["document"]["revision"], 1);
        assert_eq!(
            json["trust_page"],
            "https://staging.stogas.ai/trust?revision=1"
        );
    }
    assert!(Verified::current(files.verifier(), evidence, expired).is_err());

    // A host can send a valid revision in place of the one that was asked for.
    let error = revision(&files.boot_hash, now).unwrap_err();
    assert_eq!(error.to_string(), "the host sent another revision");

    // What evidence lacks has no line.
    let mut document = files.evidence_document();
    document["platforms"]["sev_snp"]["vendor_collateral"] = json!([]);
    document["onion_services"] = json!({"api": "a", "app": "b", "website": "c"});
    document["gateways"] = json!([]);
    let names: Vec<_> = evidence::listed(&document)
        .unwrap()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        [
            "Catalog 37",
            "Catalog 38",
            "Key manifest 1",
            "Hardware policy",
            "Sigstore keys",
            "Onion addresses"
        ]
    );
}

#[test]
fn a_boot_names_its_release_and_its_tls_keys() {
    let files = Files::new();
    let now = files.input.output.now_unix_ms.unwrap();
    let node = sample_node(&files);
    let record = Entry::Boot(files.archive.clone());
    let boot = Verified::archived(&files.verifier(), record, &files.boot_hash, now).unwrap();
    assert_eq!(
        boot.text(Environment::Staging).unwrap(),
        format!(
            "Boot verified\nGateway: {node}\nRelease: v1.9.275\nLogged: 2027-01-01T23:46:26Z\nTLS key SHA-512 (P-256): fcf6d0b132eb06611facf5847b4581d125395f9327d3458b5d631a4722a243de5cb10a02554453358430f9636391ba5e5079c7f5456e7dd5829b857cf200a1b3\nTLS key SHA-512 (P-384): 9677d9f406863e140efef307975ac4e3ae1a6d71ff2813ef87b538c2e410e6f68a4f83213ed4a284387c424a208ad8b22dc3a96477729ae8e8771ee37ce616ab\nTrust page: https://staging.stogas.ai/trust?node={node}"
        )
    );
    let json = boot.json(Environment::Staging);
    assert_eq!(json["boot_sha512"], files.boot_hash);
    assert_eq!(json["gateway_release"], "v1.9.275");
    assert_eq!(
        json["trust_page"],
        format!("https://staging.stogas.ai/trust?node={node}")
    );

    // Evidence that does not approve the boot proves nothing about it.
    let other = Entry::Boot(Archive {
        evidence: b"{}".into(),
        ..files.archive.clone()
    });
    assert!(Verified::archived(&files.verifier(), other, &files.boot_hash, now).is_err());
}

/// A hash names a record of the history, and everything else a file.
#[test]
fn evidence_is_a_file_or_a_hash() {
    let source = |value: &str| evidence::Source::from(std::ffi::OsString::from(value));
    assert_eq!(
        source(SAMPLE_EVIDENCE),
        evidence::Source::Hash(SAMPLE_EVIDENCE.into())
    );
    for file in [
        "-",
        "latest.json",
        "0123abcd",
        &format!("./{SAMPLE_EVIDENCE}"),
        &format!("{SAMPLE_EVIDENCE}0"),
        &SAMPLE_EVIDENCE.to_uppercase(),
    ] {
        assert_eq!(source(file), evidence::Source::File(file.into()));
    }
}

/// A record proves a saved response with the salts in its `stogas` object, because a receipt and
/// the record hold the same commitments.
#[tokio::test]
async fn a_saved_response_brings_the_salts_of_its_record() {
    let files = Files::new();
    let node = sample_node(&files);
    let content = stream_content(responses_stream("Hello", None).as_bytes()).unwrap();
    let bag = files.bag(&content);
    let held = files.commitments(&SALTS, &content);
    let row = |index: usize, commitments: &Value| {
        json!({
            "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
            "node_id": node,
            "log_batch": {"sequence": 4, "index": index},
            "receipt_commitments": commitments,
        })
    };
    let mut input = files.record(files.path("record.json"));
    input.request = Some(files.path("request"));
    input.response = Some(files.path("response"));
    let verify = async |commitments: &Value, response: String| {
        let rows = [
            row(0, &Value::Null),
            row(1, commitments),
            row(2, &Value::Null),
        ];
        std::fs::write(
            files.path("record.json"),
            batch_proof(&files, &node, &rows)(&rows[1]).to_string(),
        )
        .unwrap();
        files.write_response(response);
        check(&files, &input, Evidence::Included(files.archive.clone())).await
    };
    let stream = responses_stream("Hello", Some(&bag));
    let record = verify(&held, stream.clone()).await.unwrap();
    let checked = record.content.as_ref().unwrap();
    assert_eq!(checked.request, Some(json!({"messages": []})));
    assert_eq!(checked.response, Some(content));

    // Another request's record, one of a request without a receipt, one of other events, and a
    // response that lost its salts or its events prove nothing.
    let other = json!({"request": "aa".repeat(64), "response": "bb".repeat(64)});
    let mut other_events = held.clone();
    other_events["events"] = "cc".repeat(64).into();
    let mut without_salts = bag;
    without_salts.as_object_mut().unwrap().remove("salts");
    for (commitments, response, reason) in [
        (
            &other,
            stream.clone(),
            "the request does not match the record",
        ),
        (
            &Value::Null,
            stream.clone(),
            "this record cannot prove the request or the response",
        ),
        (
            &other_events,
            stream,
            "the stream's events do not match the record",
        ),
        (
            &held,
            responses_stream("Hello", Some(&without_salts)),
            "Add --proof-key-file",
        ),
        (
            &held,
            responses_stream("Hello", None),
            "Add --proof-key-file",
        ),
    ] {
        let error = verify(commitments, response).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
}

#[tokio::test]
async fn a_log_rows_proof_verifies_under_its_boot_and_stands_alone() {
    let files = Files::new();
    let node = sample_node(&files);
    let evidence = || Evidence::Included(files.archive.clone());
    let rows: Vec<Value> = (0..3)
        .map(|index| {
            json!({
                "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
                "node_id": node,
                "usage": {"billed_cost_usd": "0.01"},
                "policy_versions": [
                    {"scope": "key", "id": "key-1", "revision": 7, "sha512": EMPTY_POLICY},
                    {"scope": "request", "id": null, "revision": null, "sha512": EMPTY_POLICY},
                ],
                "log_batch": {"sequence": 4, "index": index},
                "receipt_commitments": {"request": "aa".repeat(64), "response": "bb".repeat(64)},
            })
        })
        .collect();
    let proof = batch_proof(&files, &node, &rows);
    // Whitespace and key order are not content.
    std::fs::write(
        files.path("log-proof.json"),
        format!("\u{feff}{:#}\n", proof(&rows[1])),
    )
    .unwrap();
    let policy = files.path("policy.json");
    std::fs::write(&policy, "{}").unwrap();
    let mut input = files.record(files.path("log-proof.json"));
    input.policy = vec![policy.clone()];
    let record = check(&files, &input, evidence()).await.unwrap();
    let policy = policy.display();
    assert_eq!(
        record_command::text(&record, None),
        format!(
            "Record verified\nRequest ID: {RECORDED_REQUEST}\nPolicy: {policy} matches revision 7 of \
             the policy of key key-1\nPolicy: {policy} matches the policy that the request \
             sent\nSigned: {SEALED_AT}\n{}",
            signer(&files)
        )
    );
    let row = record.row;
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

    std::fs::write(files.path("log-proof.json"), proof(&rows[1]).to_string()).unwrap();
    check_fetched(&files).await;

    // A changed row fails before any evidence is read.
    let mut changed = rows[1].clone();
    changed["usage"]["billed_cost_usd"] = json!("0.02");
    std::fs::write(files.path("log-proof.json"), proof(&changed).to_string()).unwrap();
    let error = check(&files, &input, nothing()).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match its signed batch"),
        "{error}"
    );

    // A row that claims another place in its batch fails too.
    let mut moved = rows[1].clone();
    moved["log_batch"]["index"] = json!(2);
    std::fs::write(files.path("log-proof.json"), proof(&moved).to_string()).unwrap();
    assert!(check(&files, &input, evidence()).await.is_err());

    // A receipt is no record, however valid it is.
    std::fs::write(
        files.path("log-proof.json"),
        files.bag(&json!({"choices": []}).into()).to_string(),
    )
    .unwrap();
    let error = check(&files, &input, evidence()).await.unwrap_err();
    assert_eq!(error.to_string(), "the record's proof is malformed");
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
    let error = record_command::read_file(&input, &missing)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.ends_with(" is neither a request ID nor a file"),
        "{error}"
    );
    input.organization = Some(RECORDED_REQUEST.into());
    let error = record_command::read_file(&input, &missing)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("--organization needs a request ID"),
        "{error}"
    );
}

/// A record names each policy by the SHA-512 of its RFC 8785 form. The hashes here come from
/// `sha512sum` over the canonical text, not from this code.
#[tokio::test]
async fn a_policy_file_is_found_among_a_records_policies_by_its_content() {
    const SETTINGS: &str = "0cab021f807acece550f2e029a69dbfeba26e5dffdbbe991a434a2249a9a12c2cdeb933735378a90442dfe137cf5b97e9cf00790efd1b3d37f30226e2347887a";
    let files = Files::new();
    let row = json!({"policy_versions": [
        {"scope": "organization", "id": "org-1", "revision": 3, "sha512": EMPTY_POLICY},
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
        assert!(error.contains(" did not apply to the request"), "{error}");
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
    let node = sample_node(&files);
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
    let verify = async |input: &record_command::Args| {
        check(&files, input, Evidence::Included(files.archive.clone())).await
    };
    let text = |verified: &str, rest: &str| {
        format!(
            "{verified}\nRequest ID: {RECORDED_REQUEST}\nSigned: {SEALED_AT}\n{}{rest}",
            signer(&files)
        )
    };
    let record = verify(&input).await.unwrap();
    assert_eq!(
        record_command::text(&record, None),
        text("Record, request and response verified", "")
    );
    assert_eq!(
        record.content.as_ref().unwrap().salts.request,
        Some(hex::encode(salts[0]))
    );
    // A saved stream proves the same response, and either side checks alone.
    input.response = Some(files.path("stream"));
    assert_eq!(verify(&input).await.unwrap().sides(), (true, true));
    input.request = None;
    assert_eq!(
        record_command::text(&verify(&input).await.unwrap(), None),
        text(
            "Record and response verified",
            "\n\nTo verify the request too, add --request <file>."
        )
    );
    input.request = Some(files.path("request"));
    input.response = None;
    assert_eq!(
        record_command::text(&verify(&input).await.unwrap(), None),
        text(
            "Record and request verified",
            "\n\nTo verify the response too, add --response <file>."
        )
    );
    input.response = Some(files.path("response"));

    // Changed content, another key and a record without commitments each fail.
    files.write_response(json!({"object": "chat.completion", "choices": []}).to_string());
    let error = verify(&input).await.unwrap_err().to_string();
    assert_eq!(
        error,
        "the response does not match the record. The gateway sent a different one"
    );
    files.write_response(completion.to_string());
    std::fs::write(
        files.path("other.key"),
        "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    )
    .unwrap();
    input.proof_key_file = Some(files.path("other.key"));
    let error = verify(&input).await.unwrap_err().to_string();
    assert_eq!(
        error,
        "the request does not match the record. The gateway received a different one"
    );
    input.proof_key_file = Some(files.path("proof.key"));
    write_record(&Value::Null);
    let error = verify(&input).await.unwrap_err().to_string();
    assert!(
        error.contains("this record cannot prove the request or the response"),
        "{error}"
    );
    write_record(&held);

    // The record of a Responses stream commits its events, which a saved stream proves and its
    // response alone does not.
    let events_verified = |record: &Record| {
        let content = record.content.as_ref().unwrap();
        content.response.as_ref().unwrap().events.is_some()
    };
    let content = stream_content(responses_stream("Hello", None).as_bytes()).unwrap();
    write_record(&files.commitments(&salts, &content));
    files.write_response(responses_stream("Hello", None));
    let record = verify(&input).await.unwrap();
    assert!(events_verified(&record));
    files.write_response(content.response.to_string());
    let record = verify(&input).await.unwrap();
    assert!(!events_verified(&record));
    files.write_response(responses_stream("Howdy", None));
    let error = verify(&input).await.unwrap_err().to_string();
    assert_eq!(
        error,
        "the stream's events do not match the record, but its final response does"
    );
    files.write_response(completion.to_string());
    write_record(&held);

    // The file for others holds the content and the salt of each side that was named, and its check
    // needs no key.
    input.share = Files::share(Some(files.path("proof.json")));
    input.response = None;
    let record = verify(&input).await.unwrap();
    record_command::share(&input, &record).unwrap();
    let shared = files.read("proof.json");
    assert_eq!(shared["salts"], json!({"request": hex::encode(salts[0])}));
    assert_eq!(shared["request"], json!({"messages": []}));
    assert!(shared.get("response").is_none());
    let mut reader = files.record(files.path("proof.json"));
    let read = check(&files, &reader, nothing()).await.unwrap();
    assert_eq!(
        record_command::text(&read, None),
        text(
            "Record and request verified",
            "\n\nThis file does not include the response."
        )
    );
    // The other side has no salt to check it with, and the file is the whole proof.
    reader.response = Some(files.path("response"));
    let error = check(&files, &reader, nothing()).await.unwrap_err();
    assert!(
        error.to_string().contains("already includes the content"),
        "{error}"
    );
    reader.response = None;
    for (name, part, reason) in [
        (
            "response",
            completion,
            "the response cannot be verified without its salt",
        ),
        (
            "salts",
            json!({}),
            "the request cannot be verified without its salt",
        ),
        (
            "salts",
            json!({"events": ""}),
            "the proof's salts are malformed",
        ),
        (
            "request",
            json!({"messages": [1]}),
            "the request does not match the record",
        ),
        ("record", Value::Null, "this file proves a receipt"),
    ] {
        let mut changed = shared.clone();
        changed[name] = part;
        std::fs::write(files.path("changed.json"), changed.to_string()).unwrap();
        reader.record = Source::File(files.path("changed.json"));
        let error = check(&files, &reader, nothing()).await.unwrap_err();
        assert!(error.to_string().contains(reason), "{name}: {error}");
    }
}
