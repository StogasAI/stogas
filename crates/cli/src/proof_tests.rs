use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha512};
use stogas_core::attestation::certificate::ParsedNativeCertificate;
use stogas_core::log_batch;
use stogas_core::receipt::canonical::{self, Side};
use stogas_core::signing::SigningKey;

const SALTS: [canonical::Salt; 2] = [[0x11; 32], [0x22; 32]];
/// The request whose record the receipt tests link to: the second row of their batch.
const RECORDED_REQUEST: &str = "01a1a1a1-0000-7000-8000-000000000001";
/// A request as a client writes it, with a customer key that a proof must never reveal.
const REQUEST: &[u8] =
    b"{\n  \"messages\": [],\n  \"encryption_keys\": {\"default\": \"secret-root\"}\n}\n";

struct Files {
    directory: PathBuf,
    fixture: Value,
    input: ProofArgs,
    boot_hash: String,
}

impl Files {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!("stogas-proof-{}", hex::encode(random)));
        std::fs::create_dir(&directory).unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        let certificate = URL_SAFE_NO_PAD
            .decode(fixture["certificate"].as_str().unwrap())
            .unwrap();
        let parsed = ParsedNativeCertificate::parse(&certificate).unwrap();
        std::fs::write(
            directory.join("evidence"),
            serde_json::to_vec(&fixture["evidence"]).unwrap(),
        )
        .unwrap();
        let proof: Value = serde_json::from_slice(parsed.evidence.boot_inclusion).unwrap();
        let archive = json!({
            "document": {
                "schema": "stogas.node-registration.v1",
                "boot": serde_json::from_slice::<Value>(parsed.evidence.boot_document).unwrap(),
                "evidence_sha256": proof["evidence_sha256"]
            },
            "signature": proof["signature"],
            "inclusion": proof["inclusion"]
        });
        std::fs::write(
            directory.join("boot"),
            serde_json::to_vec(&archive).unwrap(),
        )
        .unwrap();
        std::fs::write(directory.join("request"), REQUEST).unwrap();
        let input = Self::args(&directory, fixture["verified_at_ms"].as_i64());
        Self {
            input,
            boot_hash: hex::encode(Sha256::digest(parsed.evidence.boot_document)),
            fixture,
            directory,
        }
    }

    fn args(directory: &Path, now_unix_ms: Option<i64>) -> ProofArgs {
        ProofArgs {
            proof: None,
            request_id: None,
            organization: None,
            proof_key_file: None,
            salts: None,
            stream: false,
            request: Some(directory.join("request")),
            response: Some(directory.join("response")),
            share: None,
            hide: Vec::new(),
            record: None,
            policy: Vec::new(),
            evidence: Some(directory.join("evidence")),
            boot: Some(directory.join("boot")),
            environment: stogas::Environment::Staging,
            json: false,
            now_unix_ms,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn write_response(&self, bytes: impl AsRef<[u8]>) {
        std::fs::write(self.path("response"), bytes).unwrap();
    }

    /// The bag that the hardware sample's boot key signs for the request file and this
    /// response, with the request ID of the record that a receipt's record proof names.
    fn bag(&self, response: &Value) -> Value {
        let request =
            receipt::request_digest(&std::fs::read(self.path("request")).unwrap()).unwrap();
        let commitments = [
            canonical::commitment(Side::Request, &SALTS[0], &request),
            canonical::commitment(
                Side::Response,
                &SALTS[1],
                &canonical::digest(response).unwrap(),
            ),
        ];
        let digest = Sha512::digest(format!(r#"{{"request_id":"{RECORDED_REQUEST}"}}"#));
        let message = [
            receipt::SCHEMA.as_bytes(),
            b"\0",
            &commitments[0],
            &commitments[1],
            &digest,
        ]
        .concat();
        json!({
            "receipt": {
                "schema": receipt::SCHEMA,
                "boot_sha256": self.boot_hash,
                "request_commitment": hex::encode(commitments[0]),
                "response_commitment": hex::encode(commitments[1]),
                "signature": URL_SAFE_NO_PAD.encode(SigningKey::from_secrets(&[42; 32], &[42; 48]).unwrap().sign(&message).unwrap()),
            },
            "salts": {"request": hex::encode(SALTS[0]), "response": hex::encode(SALTS[1])},
            "request_id": RECORDED_REQUEST,
        })
    }

    async fn check(&self, input: &ProofArgs) -> Result<VerifiedProof> {
        let verifier = Verifier::new(
            input.environment,
            serde_json::from_value(self.fixture["root"].clone()).unwrap(),
        )?;
        verify_proof_files(input, &verifier, Network::direct()).await
    }

    async fn verify(&self) -> Result<VerifiedProof> {
        self.check(&self.input).await
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

const fn sides(proof: &VerifiedProof) -> (bool, bool) {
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
    let response = json!({"choices": [], "usage": {"output_tokens": 2}});
    let bag = files.bag(&response);
    // Whitespace and key order are not content.
    files.write_response(format!(
        "{{\n\"usage\":{{\"output_tokens\":2}}, \"stogas\":{bag}, \"choices\":[]}}"
    ));
    // Receipt audit remains valid after archived collateral expires; this does not
    // install that evidence for new sessions or assert a request execution time.
    files.input.now_unix_ms = files
        .input
        .now_unix_ms
        .map(|now| now + 366 * 24 * 60 * 60 * 1000);
    let proof = files.verify().await.unwrap();
    assert_eq!(proof.verified.boot_sha256, files.boot_hash);
    assert_eq!(
        proof.verified.response_commitment,
        bag["receipt"]["response_commitment"]
    );
    assert_eq!(sides(&proof), (true, true));
    assert_eq!(proof.response, Some(response.clone()));
    assert_eq!(proof.request, Some(json!({"messages": []})));

    // Without the request, only the response and the metadata are checked.
    files.input.request = None;
    assert_eq!(sides(&files.verify().await.unwrap()), (false, true));
    files.input.request = Some(files.path("request"));

    // Detached: the bag on its own and the response without it.
    std::fs::write(files.path("metadata.json"), bag.to_string()).unwrap();
    files.input.proof = Some(files.path("metadata.json"));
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
    files.input.response = Some(files.path("response"));

    // A stream signs the chat.completion that its chunks assemble to.
    files.input.proof = None;
    files.input.stream = true;
    let completion = json!({
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"content": "Hello"}}],
    });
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
    files.write_response(&stream[..stream.len() - 1]);
    assert!(files.verify().await.is_err());
}

#[tokio::test]
async fn a_shared_proof_reveals_only_the_sides_it_keeps() {
    let files = Files::new();
    let response = json!({"choices": [], "usage": {"output_tokens": 2}});
    let mut buffered = response.clone();
    buffered["stogas"] = files.bag(&response);
    files.write_response(buffered.to_string());
    let proof = files.verify().await.unwrap();
    for (case, hide) in [
        vec![],
        vec![ProofSide::Request],
        vec![ProofSide::Response],
        vec![ProofSide::Request, ProofSide::Response],
    ]
    .into_iter()
    .enumerate()
    {
        let shown = (
            !hide.contains(&ProofSide::Request),
            !hide.contains(&ProofSide::Response),
        );
        let directory = files.path(&format!("shared-{case}"));
        let mut input = Files::args(&directory, None);
        input.hide.clone_from(&hide);
        let command = share_proof(&proof, &input, &directory).await.unwrap();
        // The command checks the evidence of the environment that verified the proof.
        assert!(
            command.starts_with("stogas proof --environment staging --proof "),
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

        // The printed command checks exactly what the proof reveals.
        let mut shared = Files::args(&directory, files.input.now_unix_ms);
        shared.proof = Some(directory.join("metadata.json"));
        shared.request = shown.0.then(|| directory.join("request.json"));
        shared.response = shown.1.then(|| directory.join("response.json"));
        shared.evidence = files.input.evidence.clone();
        shared.boot = files.input.boot.clone();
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
    let mut input = Files::args(&directory, None);
    input.environment = stogas::Environment::Production;
    let command = share_proof(&proof, &input, &directory).await.unwrap();
    assert!(command.starts_with("stogas proof --proof "), "{command}");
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
    std::fs::write(&proof, files.bag(&response).to_string()).unwrap();
    files.input.proof = Some(proof.clone());
    files.write_response(response.to_string());
    files.verify().await.unwrap();
    for path in [
        files.path("evidence"),
        files.path("boot"),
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
    std::fs::write(&proof, vec![b' '; receipt::MAX_METADATA_BYTES + 1]).unwrap();
    assert!(
        files
            .verify()
            .await
            .unwrap_err()
            .to_string()
            .contains("exceeds")
    );
    std::fs::write(&proof, original).unwrap();
    std::fs::remove_file(files.path("boot")).unwrap();
    assert!(files.verify().await.is_err());
}

async fn check(input: &ProofArgs, verifier: &Verifier) -> Result<log_batch::VerifiedRow> {
    Ok(check_record(input, verifier).await?.row)
}

/// Verifies a record's proof as `stogas proof --proof` does, with the content that the command
/// line gives.
async fn check_record(input: &ProofArgs, verifier: &Verifier) -> Result<VerifiedRecord> {
    let proof = read_log_proof(input)
        .await?
        .context("not a record's proof")?;
    let content = RecordContent::read(input).await?;
    verify_log_proof(input, &proof, content, verifier, Network::direct()).await
}

/// A proof that the dashboard returned for --request-id verifies as a saved one does, and --share
/// saves exactly what was verified, under the request's ID, for the command it returns.
async fn check_fetched(files: &Files, verifier: &Verifier, request_id: &str) {
    let fetched = std::fs::read(files.path("log-proof.json")).unwrap();
    let mut lookup = Files::args(&files.directory, files.input.now_unix_ms);
    (lookup.request, lookup.response) = (None, None);
    lookup.request_id = Some(request_id.into());
    lookup.share = Some(files.path("shared"));
    let (found, command) =
        verify_fetched_log_proof(&lookup, &fetched, None, verifier, Network::direct())
            .await
            .unwrap();
    assert_eq!((found.row.sequence, found.row.index), (4, 1));
    let saved = files
        .path("shared")
        .join("request-01a1a1a1-0000-7000-8000-000000000001-proof.json");
    assert_eq!(std::fs::read(&saved).unwrap(), fetched);
    assert_eq!(
        command.unwrap(),
        format!("stogas proof --proof {}", shell_word(&saved))
    );
    let mut reader = Files::args(&files.directory, files.input.now_unix_ms);
    (reader.request, reader.response, reader.proof) = (None, None, Some(saved));
    assert_eq!(check(&reader, verifier).await.unwrap().index, 1);
    // A proof that the dashboard changed on the way fails like a changed file.
    let mut forged: Value = serde_json::from_slice(&fetched).unwrap();
    forged["row"]["usage"]["billed_cost_usd"] = json!("0.02");
    lookup.share = None;
    let error = verify_fetched_log_proof(
        &lookup,
        forged.to_string().as_bytes(),
        None,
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
        boot_sha256: files.boot_hash.clone(),
        sequence: 4,
        opened_at: "2026-11-03T08:35:00.000Z".into(),
        sealed_at: "2026-11-03T08:36:00.004Z".into(),
        leaf_count: u32::try_from(rows.len()).unwrap(),
        root: hex::encode(log_batch::root(&leaves)),
        signature: String::new(),
    };
    // The public deterministic key of the diagnostic boot that produced the hardware sample.
    batch.signature = URL_SAFE_NO_PAD.encode(
        SigningKey::from_secrets(&[42; 32], &[42; 48])
            .unwrap()
            .sign(&batch.message().unwrap())
            .unwrap(),
    );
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
        stogas::Environment::Staging,
        serde_json::from_value(files.fixture["root"].clone()).unwrap(),
    )
    .unwrap();
    let boot = verifier
        .verify_boot_archive(
            &std::fs::read(files.path("boot")).unwrap(),
            &std::fs::read(files.path("evidence")).unwrap(),
            files.input.now_unix_ms.unwrap(),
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
    let response = json!({"choices": []});
    let bag = files.bag(&response);
    let mut with_receipt = response.clone();
    with_receipt["stogas"] = bag.clone();
    files.write_response(with_receipt.to_string());
    let receipt = files.verify().await.unwrap();

    let row = |index: usize, commitments: Value| {
        json!({
            "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
            "node_id": node,
            "log_batch": {"sequence": 4, "index": index},
            "receipt_commitments": commitments,
        })
    };
    let other = json!({"request": "aa".repeat(32), "response": "bb".repeat(32)});
    let held = json!({
        "request": bag["receipt"]["request_commitment"],
        "response": bag["receipt"]["response_commitment"],
    });
    let check = async |rows: Vec<Value>| {
        let path = files.path("record.json");
        std::fs::write(
            &path,
            batch_proof(&files, &node, &rows)(&rows[1]).to_string(),
        )
        .unwrap();
        verify_receipt_record(&files.input, &path, &receipt, &verifier, Network::direct()).await
    };
    let found = check(vec![
        row(0, other.clone()),
        row(1, held),
        row(2, other.clone()),
    ])
    .await
    .unwrap();
    assert_eq!((found.sequence, found.index), (4, 1));

    // A verified record of another request, or of a request without a receipt, is refused.
    for commitments in [other.clone(), Value::Null] {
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

    // A record's proof that stands alone takes no --record.
    let mut alone = Files::args(&files.directory, files.input.now_unix_ms);
    (alone.proof, alone.record) = (
        Some(files.path("record.json")),
        Some(files.path("record.json")),
    );
    (alone.request, alone.response) = (None, None);
    let error = read_log_proof(&alone).await.unwrap_err().to_string();
    assert!(error.contains("cannot be combined"), "{error}");
}

#[tokio::test]
async fn a_log_rows_proof_verifies_under_its_boot_and_stands_alone() {
    let mut files = Files::new();
    let (verifier, node) = sample_boot(&files);
    let rows: Vec<Value> = (0..3)
        .map(|index| {
            json!({
                "request_id": format!("01a1a1a1-0000-7000-8000-00000000000{index}"),
                "node_id": node,
                "usage": {"billed_cost_usd": "0.01"},
                "log_batch": {"sequence": 4, "index": index},
                "receipt_commitments": {"request": "aa".repeat(32), "response": "bb".repeat(32)},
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
    files.input.proof = Some(files.path("log-proof.json"));
    files.input.request = None;
    files.input.response = None;
    let row = check(&files.input, &verifier).await.unwrap();
    assert_eq!((row.sequence, row.index, row.leaf_count), (4, 1, 3));
    assert_eq!(row.boot_sha256, files.boot_hash);
    assert_eq!(
        row.request_id.as_deref(),
        Some("01a1a1a1-0000-7000-8000-000000000001")
    );
    assert_eq!(
        serde_json::to_value(&row.receipt_commitments).unwrap(),
        json!({"request": "aa".repeat(32), "response": "bb".repeat(32)})
    );

    check_fetched(&files, &verifier, row.request_id.as_deref().unwrap()).await;

    // A row's proof checks content only under salts.
    let mut input = Files::args(&files.directory, files.input.now_unix_ms);
    input.proof.clone_from(&files.input.proof);
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert!(
        error.contains("only with --proof-key-file or --salts"),
        "{error}"
    );

    // A changed row fails before any evidence is read.
    let mut changed = rows[1].clone();
    changed["usage"]["billed_cost_usd"] = json!("0.02");
    std::fs::write(files.path("log-proof.json"), proof(&changed).to_string()).unwrap();
    let mut offline = Files::args(&files.directory, files.input.now_unix_ms);
    offline.proof.clone_from(&files.input.proof);
    (offline.request, offline.response, offline.boot) = (None, None, Some(files.path("absent")));
    let error = check(&offline, &verifier).await.unwrap_err().to_string();
    assert!(error.contains("does not match its signed batch"), "{error}");

    // A row that claims another place in its batch fails too.
    let mut moved = rows[1].clone();
    moved["log_batch"]["index"] = json!(2);
    std::fs::write(files.path("log-proof.json"), proof(&moved).to_string()).unwrap();
    assert!(check(&files.input, &verifier).await.is_err());

    // Receipt metadata in --proof still takes the receipt path.
    std::fs::write(
        files.path("log-proof.json"),
        files.bag(&json!({"choices": []})).to_string(),
    )
    .unwrap();
    assert!(read_log_proof(&files.input).await.unwrap().is_none());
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
    let named = named_policies(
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
        let error = named_policies(&[files.path("policy.json")], row)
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
    let request = receipt::request_digest(REQUEST).unwrap();
    let held = json!({
        "request": hex::encode(canonical::commitment(Side::Request, &salts[0], &request)),
        "response": hex::encode(canonical::commitment(
            Side::Response,
            &salts[1],
            &canonical::digest(&completion).unwrap()
        )),
    });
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
    let mut input = Files::args(&files.directory, files.input.now_unix_ms);
    input.proof = Some(files.path("log-proof.json"));
    input.proof_key_file = Some(files.path("proof.key"));
    let sides = |record: &VerifiedRecord| {
        let content = record.content.as_ref().unwrap();
        (content.request.is_some(), content.response.is_some())
    };
    let record = check_record(&input, &verifier).await.unwrap();
    assert_eq!(sides(&record), (true, true));
    assert_eq!(
        record.content.as_ref().unwrap().salts.request,
        Some(hex::encode(salts[0]))
    );
    // A saved stream proves the same response, and either side checks alone.
    input.response = Some(files.path("stream"));
    input.stream = true;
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
    (input.response, input.stream) = (None, false);
    assert_eq!(
        sides(&check_record(&input, &verifier).await.unwrap()),
        (true, false)
    );
    input.response = Some(files.path("response"));

    // Changed content, another key and a record without commitments each fail.
    files.write_response(json!({"object": "chat.completion", "choices": []}).to_string());
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the response does not match its record");
    files.write_response(completion.to_string());
    std::fs::write(
        files.path("other.key"),
        "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    )
    .unwrap();
    input.proof_key_file = Some(files.path("other.key"));
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert_eq!(error, "the request does not match its record");
    input.proof_key_file = Some(files.path("proof.key"));
    write_record(&Value::Null);
    let error = check(&input, &verifier).await.unwrap_err().to_string();
    assert!(
        error.contains("so its record holds no commitments"),
        "{error}"
    );
    write_record(&held);

    // --share writes the salts and the content of each side that it keeps, and the command that
    // checks them needs no key.
    let fetched = std::fs::read(files.path("log-proof.json")).unwrap();
    let mut lookup = Files::args(&files.directory, files.input.now_unix_ms);
    lookup.request_id = Some(RECORDED_REQUEST.into());
    lookup.proof_key_file = Some(files.path("proof.key"));
    lookup.share = Some(files.path("shared"));
    lookup.hide = vec![ProofSide::Response];
    let content = RecordContent::read(&lookup).await.unwrap();
    let (_, command) =
        verify_fetched_log_proof(&lookup, &fetched, content, &verifier, Network::direct())
            .await
            .unwrap();
    let shared = |name: &str| {
        files
            .path("shared")
            .join(format!("request-{RECORDED_REQUEST}-{name}.json"))
    };
    assert_eq!(
        command.unwrap(),
        format!(
            "stogas proof --proof {} --salts {} --request {}",
            shell_word(&shared("proof")),
            shell_word(&shared("salts")),
            shell_word(&shared("body"))
        )
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(shared("salts")).unwrap()).unwrap(),
        json!({"request": hex::encode(salts[0])})
    );
    assert!(!shared("response").exists());
    let body = std::fs::read_to_string(shared("body")).unwrap();
    assert!(!body.contains("secret-root"), "{body}");
    let mut reader = Files::args(&files.directory, files.input.now_unix_ms);
    reader.proof = Some(shared("proof"));
    reader.salts = Some(shared("salts"));
    reader.request = Some(shared("body"));
    reader.response = None;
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

    // Salts without content, content without salts, and salts for a receipt are mistakes.
    let mut idle = Files::args(&files.directory, files.input.now_unix_ms);
    (idle.request_id, idle.request, idle.response) = (Some(RECORDED_REQUEST.into()), None, None);
    idle.proof_key_file = Some(files.path("proof.key"));
    assert!(
        idle.check()
            .unwrap_err()
            .to_string()
            .contains("check --request or --response")
    );
    idle.proof_key_file = None;
    idle.request = Some(files.path("request"));
    assert!(
        idle.check()
            .unwrap_err()
            .to_string()
            .contains("only with --proof-key-file")
    );
    let response = json!({"choices": []});
    std::fs::write(
        files.path("metadata.json"),
        files.bag(&response).to_string(),
    )
    .unwrap();
    let mut detached = Files::args(&files.directory, files.input.now_unix_ms);
    detached.proof = Some(files.path("metadata.json"));
    detached.stream = true;
    let error = files.check(&detached).await.unwrap_err().to_string();
    assert!(error.contains("leave out --stream"), "{error}");
}
