use super::*;
use serde_json::{Value, json};

#[test]
fn certificate_renewal_matches_independent_vector_and_rejects_replay_outside_its_window() {
    let vector = fixture();
    let request = &vector["certificate_renewal"];
    let key: PublicKey =
        serde_json::from_value(vector["record"]["report_data"]["signing_public_key"].clone())
            .unwrap();
    let node = request["node_id"].as_str().unwrap();
    let now = request["issued_at_ms"].as_i64().unwrap();
    let bytes = serde_json::to_vec(request).unwrap();
    assert!(verify_boot_request(&bytes, node, &key, now, BootRequestPurpose::Complete).is_err());
    for delta in [-300_000, 0, 300_000] {
        verify_boot_request(
            &bytes,
            node,
            &key,
            now + delta,
            BootRequestPurpose::Certificate,
        )
        .unwrap();
    }
    for delta in [-300_001, 300_001] {
        assert!(
            verify_boot_request(
                &bytes,
                node,
                &key,
                now + delta,
                BootRequestPurpose::Certificate
            )
            .is_err()
        );
    }
    assert!(
        verify_boot_request(
            &bytes,
            "another-node",
            &key,
            now,
            BootRequestPurpose::Certificate
        )
        .is_err()
    );
    assert!(
        verify_boot_request(
            &bytes,
            node,
            crate::signing::tests::signer(7).public_key(),
            now,
            BootRequestPurpose::Certificate
        )
        .is_err()
    );
    for (field, value) in [
        ("node_id", json!("other")),
        ("issued_at_ms", json!(now + 1)),
        ("signature", json!("A".repeat(86))),
        ("extra", json!(true)),
    ] {
        let mut changed = request.clone();
        changed[field] = value;
        assert!(
            verify_boot_request(
                &serde_json::to_vec(&changed).unwrap(),
                node,
                &key,
                now,
                BootRequestPurpose::Certificate
            )
            .is_err()
        );
    }
    assert!(
        verify_boot_request(
            &vec![b' '; 16 * 1024 + 1],
            node,
            &key,
            now,
            BootRequestPurpose::Certificate
        )
        .is_err()
    );
}

#[test]
fn go_csrs_bind_possession_and_exact_service_identity() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/boot-csr-v1.json"
    ))
    .unwrap();
    let request = |kind: &str, name: &str| {
        URL_SAFE_NO_PAD
            .decode(vector["requests"][kind][name].as_str().unwrap())
            .unwrap()
    };
    let attested: TlsKeyDigests =
        serde_json::from_value(vector["tls_spki_sha512"].clone()).unwrap();
    // The digests of both keys, each under the other's name.
    let swapped = TlsKeyDigests {
        ecdsa_p256: attested.ecdsa_p384.clone(),
        ecdsa_p384: attested.ecdsa_p256.clone(),
    };
    let verify = crate::csr::verify;
    for kind in ["ecdsa_p256", "ecdsa_p384"] {
        for (name, hostname) in [
            ("prod", "api.stogas.ai"),
            ("staging", "api-staging.stogas.ai"),
        ] {
            let csr = request(kind, name);
            verify(&csr, &attested, hostname).unwrap();
            assert!(verify(&csr, &swapped, hostname).is_err());
            assert!(verify(&csr, &attested, "other.example").is_err());
            let mut trailing = csr.clone();
            trailing.push(0);
            assert!(verify(&trailing, &attested, hostname).is_err());
            let mut bad_signature = csr;
            *bad_signature.last_mut().unwrap() ^= 1;
            assert!(verify(&bad_signature, &attested, hostname).is_err());
        }
    }
    for (kind, name) in [
        ("ecdsa_p256", "sha384"),
        ("ecdsa_p384", "extra_san"),
        ("ecdsa_p384", "extra_subject"),
    ] {
        assert!(verify(&request(kind, name), &attested, "api.stogas.ai").is_err());
    }
    for csr in [vec![], vec![0; 16 * 1024 + 1], vec![0x30, 0x01, 0x00]] {
        assert!(verify(&csr, &attested, "api.stogas.ai").is_err());
    }
}

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/node-boot-v1.json"
    ))
    .unwrap()
}

#[test]
fn canonical_boot_document_and_commitment_match_independent_and_go_vectors() {
    let vector = fixture();
    let document = crate::canonical_json(&vector["record"]).unwrap();
    let record = parse_record(document.as_bytes()).unwrap();
    assert_eq!(
        hex::encode(record.report_data.commitment().unwrap()),
        vector["report_data_sha512"]
    );
    assert_eq!(
        hex::encode(Sha512::digest(document.as_bytes())),
        vector["document_sha512"]
    );
    for pointer in [
        "/registration_challenge",
        "/tls_spki_sha512",
        "/tls_spki_sha512/ecdsa_p256",
        "/tls_spki_sha512/ecdsa_p384",
        "/signing_public_key",
        "/provisioning_public_key",
        "/schema",
    ] {
        let mut data = vector["record"]["report_data"].clone();
        *data.pointer_mut(pointer).unwrap() = json!("invalid");
        let commitment = serde_json::from_value::<BootReportData>(data)
            .map_err(invalid)
            .and_then(|data| data.commitment());
        assert!(commitment.is_err(), "accepted {pointer}");
    }
}

// The file's name in the evidence store is the digest of the boot document in it, whatever its own
// formatting is, so a client knows whether a host sent the file that it asked for.
#[test]
fn a_boot_archive_is_named_by_the_boot_document_in_it() {
    let vector = fixture();
    let signature = json!(crate::signing::tests::signer(7).sign(b"").unwrap());
    let mut signature = signature.as_object().unwrap().clone();
    signature.insert("key_id".into(), json!("online-1"));
    let file = json!({
        "document": {
            "schema": BOOT_PUBLICATION_SCHEMA,
            "boot": vector["record"],
            "evidence_sha512": "ab".repeat(64),
        },
        "signature": signature,
        "inclusion": {"any": "entry"},
    });
    for bytes in [
        serde_json::to_vec(&file).unwrap(),
        serde_json::to_vec_pretty(&file).unwrap(),
    ] {
        let archive = BootArchive::parse(&bytes).unwrap();
        let name = hex::encode(archive.boot_sha512());
        assert_eq!(vector["document_sha512"], name);
        assert_eq!(archive.evidence_sha512(), "ab".repeat(64));
        assert_eq!(archive.inclusion(), &file["inclusion"]);
        assert_eq!(
            BootArchive::path(&name),
            format!("/ledger/boots/{name}.json")
        );
    }
    // Another boot has another name, so nobody can pass it off as this one.
    let mut other = file.clone();
    other["document"]["boot"]["gateway_release_id"] = json!("22".repeat(64));
    let other = BootArchive::parse(&serde_json::to_vec(&other).unwrap()).unwrap();
    assert_ne!(vector["document_sha512"], hex::encode(other.boot_sha512()));
    for (pointer, value, code) in [
        (
            "/document/schema",
            json!("stogas.node-registration.v2"),
            "newer_format",
        ),
        (
            "/document/boot/schema",
            json!("stogas.node-boot.v2"),
            "newer_format",
        ),
        ("/document/boot/platform", json!("tdx"), "newer_format"),
        (
            "/document/schema",
            json!("stogas.keys.v1"),
            "invalid_evidence",
        ),
        ("/document/boot", json!({}), "invalid_evidence"),
        (
            "/document/evidence_sha512",
            json!("AB".repeat(64)),
            "invalid_evidence",
        ),
        ("/signature", json!({}), "invalid_evidence"),
    ] {
        let mut changed = file.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        let error = BootArchive::parse(&serde_json::to_vec(&changed).unwrap()).unwrap_err();
        assert_eq!(error.code(), code, "{pointer}");
    }
    let mut spaces = serde_json::to_vec(&file).unwrap();
    spaces.resize(MAX_ARCHIVE_BYTES, b' ');
    assert!(BootArchive::parse(&spaces).is_ok());
    spaces.push(b' ');
    assert!(matches!(BootArchive::parse(&spaces), Err(Error::TooLarge)));
}

#[test]
fn boot_parser_rejects_alternate_bytes_unknown_fields_and_invalid_sizes() {
    let vector = fixture();
    let document = crate::canonical_json(&vector["record"]).unwrap();
    assert!(parse_record(document.trim_end().as_bytes()).is_err());
    assert!(
        parse_record(
            serde_json::to_string_pretty(&vector["record"])
                .unwrap()
                .as_bytes()
        )
        .is_err()
    );
    assert!(parse_record(&vec![b' '; MAX_ARCHIVE_BYTES + 1]).is_err());
    for (pointer, value) in [
        ("/schema", json!("other")),
        ("/gateway_release_id", json!("AF".repeat(64))),
    ] {
        let mut record = vector["record"].clone();
        *record.pointer_mut(pointer).unwrap() = value;
        assert!(parse_record(crate::canonical_json(&record).unwrap().as_bytes()).is_err());
    }
    let mut record = vector["record"].clone();
    record["schema"] = json!("stogas.node-boot.v2");
    let newer = parse_record(crate::canonical_json(&record).unwrap().as_bytes()).unwrap_err();
    assert_eq!(newer.code(), "newer_format");
    for (platform, code) in [
        (json!("tdx"), "newer_format"),
        (json!("SEV_SNP"), "invalid_attestation"),
        (json!(1), "invalid_attestation"),
        (Value::Null, "invalid_attestation"),
    ] {
        let mut record = vector["record"].clone();
        record["platform"] = platform;
        let error = parse_record(crate::canonical_json(&record).unwrap().as_bytes()).unwrap_err();
        assert_eq!(error.code(), code, "{}", record["platform"]);
    }
    let mut record = vector["record"].clone();
    record.as_object_mut().unwrap().remove("platform");
    let missing = parse_record(crate::canonical_json(&record).unwrap().as_bytes()).unwrap_err();
    assert_eq!(missing.code(), "invalid_attestation");
    let mut record = vector["record"].clone();
    record["node_id"] = json!("untrusted alias");
    assert!(parse_record(crate::canonical_json(&record).unwrap().as_bytes()).is_err());
    assert!(
        parse_record(br#"{"schema":"stogas.node-boot.v1","schema":"stogas.node-boot.v1"}"#)
            .is_err()
    );
}
