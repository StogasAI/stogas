use super::*;
use crate::attestation::certificate::ParsedNativeCertificate;
use crate::receipt::Side;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha512};

fn node_keys() -> NodeKeys {
    let (mut signing, mut provisioning) = ([0; signing::SECRET_BYTES], [0; 32]);
    getrandom::fill(&mut signing).unwrap();
    getrandom::fill(&mut provisioning).unwrap();
    NodeKeys::from_secrets(&signing, &provisioning).unwrap()
}

#[derive(Deserialize)]
struct BatchVector {
    count: u16,
    index: u16,
    proof: String,
    report_data: String,
}

// The leaves of the Go reference's vector generator, which built the committed batches with
// RFC 9162's recursive tree hash and audit path.
fn leaf(index: u16) -> [u8; 64] {
    let digest: [u8; 64] = Sha512::digest(index.to_be_bytes()).into();
    if index.is_multiple_of(2) {
        tls_leaf(
            Environment::Production,
            &[17; 64],
            &digest[..32].try_into().unwrap(),
            &[34; 64],
        )
    } else {
        e2ee_leaf(Environment::Production, &[17; 64], &digest)
    }
}

#[test]
fn quote_batches_reproduce_independent_vectors_and_verify_every_leaf() {
    let vectors: Vec<BatchVector> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/attestation-batch-v1.json"
    ))
    .unwrap();
    for vector in vectors {
        let leaves: Vec<_> = (0..vector.count).map(leaf).collect();
        let (report_data, proofs) = quote_batch(&leaves).unwrap();
        assert_eq!(hex::encode(report_data), vector.report_data);
        assert_eq!(
            hex::encode(proofs[usize::from(vector.index)].to_bytes()),
            vector.proof
        );
    }
    let leaves: Vec<_> = (0..MAX_BATCH_LEAVES).map(leaf).collect();
    let (report_data, proofs) = quote_batch(&leaves).unwrap();
    for (index, proof) in (0..).zip(&proofs) {
        let parsed = BatchProof::from_bytes(&proof.to_bytes()).unwrap();
        assert!(parsed.verify_leaf(&leaf(index), &report_data).is_ok());
        assert!(parsed.verify_leaf(&leaf(index ^ 1), &report_data).is_err());
    }
    assert!(quote_batch(&[]).is_err());
    assert!(quote_batch(&vec![[0; 64]; usize::from(MAX_BATCH_LEAVES) + 1]).is_err());
}

#[test]
fn session_evidence_reproduces_the_independent_certificate_extension() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/native-certificate-v1.json"
    ))
    .unwrap();
    let bytes = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(vector[field].as_str().unwrap())
            .unwrap()
    };
    let extension = bytes("extension");
    let parsed = SessionEvidence::from_extension(&extension).unwrap();
    let proof = parsed.proof.to_bytes();
    let signature = parsed.boot_signature.to_bytes();
    let encode = |certificate| {
        session_evidence(
            parsed.report,
            &signature,
            &proof,
            parsed.boot_document,
            parsed.boot_inclusion,
            certificate,
        )
    };
    assert_eq!(encode(true).unwrap(), extension);
    let payload = encode(false).unwrap();
    let decoded = SessionEvidence::from_bytes(&payload).unwrap();
    assert_eq!(decoded.boot_inclusion, parsed.boot_inclusion);
    let der = bytes("certificate");
    let certificate = ParsedNativeCertificate::parse(&der).unwrap();
    assert_eq!(certificate.evidence.boot_document, parsed.boot_document);
    // Evidence beyond the transport bound is never produced.
    let large = vec![b'x'; crate::attestation::evidence::MAX_EVIDENCE_BYTES];
    assert!(session_evidence(parsed.report, &signature, &proof, &large, b"{}", false).is_err());
    assert!(
        session_evidence(&parsed.report[1..], &signature, &proof, b"{}", b"{}", false).is_err()
    );
}

#[test]
fn boot_documents_commit_the_quote_and_boot_requests_verify_under_the_boot_key() {
    let keys = node_keys();
    let (tls_keys, challenge) = (TlsKeyDigests::new(&[2; 64], &[3; 64]), [4; 32]);
    let report_data = keys
        .report_data(Environment::Production, &tls_keys, &challenge)
        .unwrap();
    let mut report = vec![0; stogas_sev_snp::REPORT_SIZE];
    report[0x50..0x90].copy_from_slice(&report_data);
    let document = keys
        .boot_document(
            Environment::Production,
            &tls_keys,
            &challenge,
            &report,
            &[5; 64],
        )
        .unwrap();
    let record: BootRecord = serde_json::from_slice(&document).unwrap();
    let value = serde_json::to_value(&record).unwrap();
    assert_eq!(crate::canonical_json(&value).unwrap().as_bytes(), document);
    assert_eq!(record.report_data.commitment().unwrap(), report_data);
    assert_eq!(value["platform"], "sev_snp");
    assert_eq!(
        value["report_data"]["tls_spki_sha512"],
        json!({"ecdsa_p256": "02".repeat(64), "ecdsa_p384": "03".repeat(64)})
    );
    report[0x50] ^= 1;
    assert!(
        keys.boot_document(
            Environment::Production,
            &tls_keys,
            &challenge,
            &report,
            &[5; 64]
        )
        .is_err()
    );
    let public = &record.report_data.signing_public_key;
    assert_eq!(public, keys.signing.public_key());

    let node = "amber-anchor-00";
    let signature = keys
        .sign_boot_request(BootRequestPurpose::Complete, node, 1_000)
        .unwrap();
    let request = serde_json::to_vec(&json!({
        "node_id": node, "issued_at_ms": 1_000, "signature": signature
    }))
    .unwrap();
    let verify = |purpose| boot::verify_boot_request(&request, node, public, 1_000, purpose);
    assert!(verify(BootRequestPurpose::Complete).is_ok());
    assert!(verify(BootRequestPurpose::Certificate).is_err());
}

#[test]
fn receipts_commit_freshly_salted_content_and_verify_under_the_boot_key() {
    let keys = node_keys();
    let public = keys.signing.public_key();
    let boot = [6; 64];
    let metadata = br#"{"node_id":"amber-anchor-00","receipt":{"ignored":true},"salts":{"ignored":true},"usage":{"b":1,"a":2}}"#;
    let (request, response) = ([7; 64], ResponseDigest::from([8; 64]));
    let signed = keys
        .sign_receipt(&boot, &request, &response, metadata, None)
        .unwrap();
    assert_eq!(signed.receipt.boot_sha512, hex::encode(boot));
    let salt = |salt: &Option<String>| receipt::decode_hex::<32>(salt.as_deref().unwrap()).unwrap();
    let salts = [salt(&signed.salts.request), salt(&signed.salts.response)];
    let commitments = Commitments::new(&salts, &request, &response);
    assert_eq!(
        signed.receipt.request_commitment,
        hex::encode(commitments.request)
    );
    assert_eq!(
        signed.receipt.response_commitment,
        hex::encode(commitments.response)
    );
    assert_eq!(signed.receipt.events_commitment, None);
    let digest = receipt::metadata_digest(&serde_json::from_slice(metadata).unwrap()).unwrap();
    let verify = |commitments: &Commitments, signature| {
        public.verify(&receipt::message(commitments, &digest), signature)
    };
    let signature = &signed.receipt.signature;
    assert!(verify(&commitments, signature).is_ok());
    let swapped = Commitments {
        request: commitments.response,
        response: commitments.request,
        events: None,
    };
    assert!(verify(&swapped, signature).is_err());
    // A Responses stream's events are signed with the rest, under the response's salt.
    let events = ResponseDigest {
        events: Some([9; 64]),
        ..response
    };
    let streamed = keys
        .sign_receipt(&boot, &request, &events, metadata, Some(&salts))
        .unwrap();
    assert_eq!(
        streamed.receipt.response_commitment,
        signed.receipt.response_commitment
    );
    let commitments = Commitments {
        events: Some(canonical::commitment(Side::Events, &salts[1], &[9; 64])),
        ..commitments
    };
    assert_eq!(
        streamed.receipt.events_commitment,
        commitments.events.map(hex::encode)
    );
    let signature = &streamed.receipt.signature;
    assert!(verify(&commitments, signature).is_ok());
    let without = Commitments {
        events: None,
        ..commitments
    };
    assert!(verify(&without, signature).is_err());
    // Each receipt has its own salts, so two receipts for the same content share no commitment.
    let again = keys
        .sign_receipt(&boot, &request, &response, metadata, None)
        .unwrap();
    assert_ne!(again.salts.request, signed.salts.request);
    assert_ne!(again.salts.response, signed.salts.response);
    assert_ne!(
        again.receipt.request_commitment,
        signed.receipt.request_commitment
    );
    assert!(
        keys.sign_receipt(&boot, &request, &response, b"[]", None)
            .is_err()
    );
    assert!(
        keys.sign_receipt(&boot, &request, &response, br#"{"a":1,"a":2}"#, None)
            .is_err()
    );
    // Under a proof key's salts, the receipt commits exactly what the key's holder derives
    // again from the request ID, so the record's commitments prove the request without it.
    let key = canonical::ProofKey::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
    let derived = key.salts("01a2624f-4401-720f-ad6e-f2c93855ba3f").unwrap();
    for _ in 0..2 {
        let keyed = keys
            .sign_receipt(&boot, &request, &response, metadata, Some(&derived))
            .unwrap();
        assert_eq!(keyed.salts.request, Some(hex::encode(derived[0])));
        assert_eq!(keyed.salts.response, Some(hex::encode(derived[1])));
        assert_eq!(
            keyed.receipt.request_commitment,
            hex::encode(canonical::commitment(Side::Request, &derived[0], &request))
        );
        assert_eq!(
            keyed.receipt.response_commitment,
            hex::encode(canonical::commitment(
                Side::Response,
                &derived[1],
                &response.response
            ))
        );
    }
}

#[test]
fn provisioning_key_opens_exactly_one_envelope() {
    let keys = node_keys();
    let recipient = URL_SAFE_NO_PAD.decode(&keys.recipient_public).unwrap();
    let envelope = serde_json::to_vec(
        &secret_release::seal_provisioning(&recipient, &[1; 64], b"{\"secret\":1}").unwrap(),
    )
    .unwrap();
    assert_eq!(
        keys.open_provisioning(&[1; 64], &envelope)
            .unwrap()
            .as_slice(),
        b"{\"secret\":1}"
    );
    assert!(keys.open_provisioning(&[1; 64], &envelope).is_err());
}

#[test]
fn provisioning_rejects_other_boots_and_recipients_without_spending_the_key() {
    let keys = node_keys();
    let recipient = URL_SAFE_NO_PAD.decode(&keys.recipient_public).unwrap();
    let envelope = serde_json::to_vec(
        &secret_release::seal_provisioning(&recipient, &[1; 64], b"{}").unwrap(),
    )
    .unwrap();
    assert!(keys.open_provisioning(&[2; 64], &envelope).is_err());
    let mut changed: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    changed["boot_sha512"] = json!(hex::encode([2; 64]));
    let changed = serde_json::to_vec(&changed).unwrap();
    assert!(keys.open_provisioning(&[2; 64], &changed).is_err());
    let other = node_keys();
    assert!(other.open_provisioning(&[1; 64], &envelope).is_err());
    assert!(keys.open_provisioning(&[1; 64], &envelope).is_ok());
}

#[test]
fn native_tls_keys_are_fresh_context_free_signers() {
    let (first, second) = (TlsKey::generate().unwrap(), TlsKey::generate().unwrap());
    assert_ne!(first.public_key(), second.public_key());
    let signature = first.sign(b"transcript").unwrap();
    assert!(mldsa::verify(first.public_key(), b"transcript", &signature).is_ok());
    assert!(mldsa::verify(second.public_key(), b"transcript", &signature).is_err());
}

#[test]
fn provisioning_opens_the_committed_control_vector_and_rejects_malformed_envelopes() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/boot-provisioning-v1.json"
    ))
    .unwrap();
    let bytes = |field: &serde_json::Value| hex::decode(field.as_str().unwrap()).unwrap();
    let sealed = &vector["sealed"];
    let seed: [u8; 32] = bytes(&vector["seed_hex"]).try_into().unwrap();
    let boot: [u8; 64] = bytes(&sealed["boot_sha512"]).try_into().unwrap();
    let keys = NodeKeys::from_secrets(&[42; signing::SECRET_BYTES], &seed).unwrap();
    let ciphertext = sealed["ciphertext"].as_str().unwrap();
    let encapsulated = sealed["encapsulated_key"].as_str().unwrap();
    let mut flipped = URL_SAFE_NO_PAD.decode(ciphertext).unwrap();
    flipped[0] ^= 1;
    for (name, value) in [
        ("schema", "stogas.session.v1".to_owned()),
        ("encapsulated_key", "AA".into()),
        ("encapsulated_key", format!("{encapsulated}A")),
        ("ciphertext", "A".repeat(87_404)),
        ("ciphertext", "AA".into()),
        ("ciphertext", format!("{ciphertext}=")),
        ("ciphertext", format!("\n{ciphertext}")),
        ("ciphertext", URL_SAFE_NO_PAD.encode(flipped)),
    ] {
        let mut changed = sealed.clone();
        changed[name] = json!(value);
        let changed = serde_json::to_vec(&changed).unwrap();
        assert!(keys.open_provisioning(&boot, &changed).is_err(), "{name}");
    }
    let opened = keys
        .open_provisioning(&boot, &serde_json::to_vec(sealed).unwrap())
        .unwrap();
    let opened: serde_json::Value = serde_json::from_slice(&opened).unwrap();
    assert_eq!(opened, vector["plaintext"]);
}

/// Writes the receipt sample that the Go, Python and browser tests check, signed by the
/// hardware session sample's boot key. ML-DSA signatures are randomized, so the sample is
/// written once rather than compared:
/// `cargo test -p stogas-core --features gateway -- --ignored write_content_receipt_sample`.
#[test]
#[ignore = "writes tests/fixtures/content-receipt-v1.json"]
fn write_content_receipt_sample() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures");
    let registration: serde_json::Value = serde_json::from_slice(
        &std::fs::read(format!("{fixtures}/hardware-registration-v1.json")).unwrap(),
    )
    .unwrap();
    let boot: [u8; 64] =
        Sha512::digest(crate::canonical_json(&registration["boot"]).unwrap()).into();
    // The diagnostic boot that produced the hardware samples derived its key from these secrets.
    let keys = NodeKeys::from_secrets(&[42; signing::SECRET_BYTES], &[0; 32]).unwrap();
    assert_eq!(
        json!(keys.signing.public_key()),
        registration["boot"]["report_data"]["signing_public_key"]
    );
    // Formatting, key order, an escaped character, a number's spelling and the encryption
    // keys all leave the request's digest unchanged. A reader that rounds twice takes top_p,
    // which is 0.9 + 0.05 in doubles, for 0.95.
    let request = "{\n  \"model\": \"openai-gpt-5\",\n  \"temperature\": 0.50,\n  \
                   \"top_p\": 0.9500000000000001,\n  \"messages\": [\
                   {\"role\": \"user\", \"content\": \"Say h\\u00e9llo\"}],\n  \
                   \"encryption_keys\": {\"vault\": \"sample-key\"}\n}\n";
    let response = r#"{"id":"chatcmpl-sample","object":"chat.completion","created":1700000000,"model":"openai-gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"Héllo 🌍"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12}}"#;
    let metadata = json!({
        "billed_cost_usd": "0.01",
        "cache_read_savings_usd": "0.002",
        "cache_write_overhead_usd": null,
        "meters": {
            "cached_input_tokens": {"quantity": "200", "rate_key": "per_1m_tokens", "rate_usd": "0", "usd": "0"},
            "input_tokens": {"quantity": "1000", "rate_key": "per_1m_tokens", "rate_usd": "10", "usd": "0.01"},
            "total_tokens": {"quantity": "1200"},
        },
        "provider": {"detail": {"label": "<🌍>", "score": 1.5, "verified": true}, "instance": "chutes-fixture"},
        "upstream_cost_usd": "0.01",
    });
    // The last event of a Responses stream holds the whole response, so its receipt also
    // commits the events.
    let streamed = json!({
        "id": "resp_sample", "object": "response", "status": "completed",
        "output": [{"id": "msg_sample", "type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": "Héllo 🌍"}]}],
    });
    let events = [
        json!({"type": "response.output_text.delta", "sequence_number": 0,
               "item_id": "msg_sample", "delta": "Héllo "}),
        json!({"type": "response.output_text.delta", "sequence_number": 1,
               "item_id": "msg_sample", "delta": "🌍"}),
        json!({"type": "response.completed", "sequence_number": 2, "response": streamed}),
    ];
    let request_digest = receipt::request_digest(request.as_bytes()).unwrap();
    let response_digest = receipt::response_digest(response.as_bytes()).unwrap();
    let stream_digest = ResponseDigest {
        response: canonical::digest(&streamed).unwrap(),
        events: Some(canonical::digest(&json!(events)).unwrap()),
    };
    let salts: [Salt; 2] = [
        Sha256::digest(b"sample request salt").into(),
        Sha256::digest(b"sample response salt").into(),
    ];
    let sign = |response: &ResponseDigest| {
        let metadata = serde_json::to_vec(&metadata).unwrap();
        keys.sign_salted_receipt(&boot, &request_digest, response, &metadata, &salts)
            .unwrap()
    };
    let signed = sign(&response_digest.into());
    let mut events = events.to_vec();
    let mut bag = metadata.clone();
    let signed_stream = sign(&stream_digest);
    bag["receipt"] = json!(signed_stream.receipt);
    bag["salts"] = json!(signed_stream.salts);
    events[2]["stogas"] = bag;
    let body = events.iter().fold(String::new(), |body, event| {
        let name = event["type"].as_str().unwrap();
        format!("{body}event: {name}\ndata: {event}\n\n")
    });
    let sample = json!({
        "description": "A buffered response and a Responses stream with their stogas.receipt.v1 \
            receipts, signed by the boot key of the hardware session sample for one request. The \
            digests are SHA-512 of the RFC 8785 form of each side and of the list of the stream's \
            events; check them to test another implementation. Regenerate with \
            `cargo test -p stogas-core --features gateway -- --ignored \
            write_content_receipt_sample` after the sample's boot changes.",
        "request": request,
        "response": response,
        "request_digest": hex::encode(request_digest),
        "response_digest": hex::encode(response_digest),
        "metadata": metadata,
        "salts": signed.salts,
        "receipt": signed.receipt,
        "stream": {
            "body": body,
            "response_digest": hex::encode(stream_digest.response),
            "events_digest": stream_digest.events.map(hex::encode),
        },
        "public_key": keys.signing.public_key(),
    });
    std::fs::write(
        format!("{fixtures}/content-receipt-v1.json"),
        serde_json::to_string_pretty(&sample).unwrap() + "\n",
    )
    .unwrap();
}
