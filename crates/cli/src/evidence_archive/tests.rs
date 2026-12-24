use super::*;

// The index is the ledger's published split of the hardware session evidence.
const INDEX: &[u8] = include_bytes!("../../../../tests/fixtures/evidence-archive-v1.json");

fn evidence() -> Value {
    let session: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap();
    session["evidence"].clone()
}

/// Every part of the document, named by its digest, as the ledger stores the large ones.
fn objects(document: &Value) -> BTreeMap<String, Value> {
    let mut objects = BTreeMap::new();
    let mut parts = vec![document];
    while let Some(part) = parts.pop() {
        match part {
            Value::Array(items) => parts.extend(items),
            Value::Object(members) => parts.extend(members.values()),
            _ => continue,
        }
        objects.insert(payload_sha512(part).unwrap(), part.clone());
    }
    objects
}

#[test]
fn rebuilds_the_published_evidence() {
    let evidence = evidence();
    let expected = payload_sha512(&evidence["document"]).unwrap();
    let index = Index::parse(INDEX).unwrap();
    let objects = objects(&evidence["document"]);
    let references = index.references().unwrap();
    // Every listed release, key, policy and certificate is an object that revisions share.
    let platform = &evidence["document"]["platforms"]["sev_snp"];
    for list in ["hardware_policies", "vendor_collateral"] {
        for part in platform[list].as_array().unwrap() {
            assert!(references.contains_key(&payload_sha512(part).unwrap()));
        }
    }
    assert!(references.len() > 8);
    for (hash, size) in &references {
        assert_eq!(
            serde_json_canonicalizer::to_vec(&objects[hash])
                .unwrap()
                .len(),
            *size
        );
    }
    let rebuilt = index.assemble(&objects, &expected).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&rebuilt).unwrap(), evidence);
}

/// The ledger accepts certificates for 1,024 chips, each of which its index names.
#[test]
fn reads_an_index_that_names_every_chip_that_evidence_can_list() {
    let mut index: Value = serde_json::from_slice(INDEX).unwrap();
    let collateral = &mut index["document"]["platforms"]["sev_snp"]["vendor_collateral"];
    *collateral = vec![collateral[0].clone(); 1024].into();
    let bytes = serde_json::to_vec(&index).unwrap();
    assert!(bytes.len() <= MAX_INDEX_BYTES, "{} bytes", bytes.len());
    Index::parse(&bytes).unwrap().references().unwrap();
}

#[test]
fn rebuilds_a_document_of_another_format() {
    let document = json!({
        "schema": "stogas.evidence.v9",
        "another_member": { "nested": ["kept"] },
        "another_list": [1, "two", { "three": { "nested": ["kept"] } }],
    });
    let expected = payload_sha512(&document).unwrap();
    let object = document["another_member"].clone();
    let hash = payload_sha512(&object).unwrap();
    let index = json!({
        "schema": ARCHIVE_SCHEMA,
        "document": {
            "schema": "stogas.evidence.v9",
            "another_member": { "object_sha512": hash, "size_bytes": 19 },
            "another_list": [1, "two", { "three": { "object_sha512": hash, "size_bytes": 19 } }],
        },
        "signature": "any",
        "inclusion": "any",
    });
    let index = Index::parse(&serde_json::to_vec(&index).unwrap()).unwrap();
    assert_eq!(
        index.references().unwrap(),
        BTreeMap::from([(hash.clone(), 19)])
    );
    let rebuilt = index
        .assemble(&BTreeMap::from([(hash, object)]), &expected)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&rebuilt).unwrap()["document"],
        document
    );
}

#[test]
fn rejects_substituted_indexes_and_objects() {
    let evidence = evidence();
    let expected = payload_sha512(&evidence["document"]).unwrap();
    let index: Value = serde_json::from_slice(INDEX).unwrap();
    for (pointer, value) in [
        ("/schema", json!("stogas.evidence-archive.v2")),
        ("/unknown", json!(true)),
        ("/document/keys/object_sha512", json!("../outside")),
        ("/document/keys/size_bytes", json!(MAX_INPUT_BYTES)),
        ("/document/keys/size_bytes", json!(-1)),
        ("/document/keys/unknown", json!(true)),
        ("/document/gateways/0/size_bytes", json!(MAX_INPUT_BYTES)),
        (
            "/document/platforms/sev_snp/vendor_collateral/0/size_bytes",
            json!(MAX_INPUT_BYTES),
        ),
        (
            "/document/platforms/sev_snp/vendor_collateral/0/unknown",
            json!(true),
        ),
    ] {
        let mut change = index.clone();
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        change.pointer_mut(parent).unwrap()[field] = value;
        assert!(
            Index::parse(&serde_json::to_vec(&change).unwrap())
                .and_then(|index| index.references())
                .is_err(),
            "{pointer}"
        );
    }

    let objects = objects(&evidence["document"]);
    let rebuild = |index: &Value, objects: &BTreeMap<String, Value>| {
        Index::parse(&serde_json::to_vec(index).unwrap())
            .unwrap()
            .assemble(objects, &expected)
            .unwrap_err()
            .to_string()
    };
    let mut other_revision = index.clone();
    other_revision["document"]["revision"] = json!(u32::MAX);
    assert!(rebuild(&other_revision, &objects).contains("archived digest"));
    let mut without_member = index.clone();
    without_member["document"]
        .as_object_mut()
        .unwrap()
        .remove("sigstore");
    assert!(rebuild(&without_member, &objects).contains("archived digest"));

    let hash = index["document"]["gateways"][0]["object_sha512"]
        .as_str()
        .unwrap();
    let mut substituted = objects.clone();
    let gateway = substituted.get_mut(hash).unwrap();
    gateway["document"]["sequence"] = json!(gateway["document"]["sequence"].as_u64().unwrap() + 1);
    assert!(rebuild(&index, &substituted).contains("archived digest"));
    let mut missing = objects;
    missing.remove(hash);
    assert!(rebuild(&index, &missing).contains("missing"));
}
