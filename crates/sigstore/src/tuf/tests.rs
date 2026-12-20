use super::*;
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use serde_json::json;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../../tests/fixtures/sigstore-tuf/", $name)).as_slice()
    };
}

const COMPILED: &[u8] = include_bytes!("../root.json");
const TARGETS: &[u8] = fixture!("14.targets.json");
const TRUSTED_ROOT: &[u8] = fixture!("trusted_root.json");
const SNAPSHOT: &[u8] = fixture!("166.snapshot.json");
const TIMESTAMP: &[u8] = fixture!("timestamp.json");
/// 2026-10-13, when the timestamp fixture was current.
const FETCHED_MS: i64 = 1_791_849_600_000;

fn trusted(bytes: &[u8]) -> Root {
    let metadata = Metadata::parse(bytes, "root").unwrap();
    let root = Root::parse(&metadata).unwrap();
    root.verify(&metadata).unwrap();
    root
}

fn edited(bytes: &[u8], change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(bytes).unwrap();
    change(&mut value);
    serde_json::to_vec(&value).unwrap()
}

// npm's Sigstore client (@sigstore/tuf 4.0.2) ships root 14 byte for byte, which gives an
// independent start for the compiled root and for TUF's canonical JSON.
#[test]
fn compiled_root_follows_the_root_that_npm_ships() {
    let fourteen = trusted(fixture!("14.root.json"));
    assert_eq!(newest_root(&fourteen, &[COMPILED]).unwrap().version, 15);
    assert_eq!(compiled_root().unwrap().version, 15);
}

// Root 13 replaced one root key, so it needed signatures under both key sets.
#[test]
fn follows_a_real_key_rotation_to_the_listed_trusted_root() {
    let roots = [fixture!("13.root.json"), fixture!("14.root.json"), COMPILED];
    let newest = newest_root(&trusted(fixture!("12.root.json")), &roots).unwrap();
    let (targets, _) = verify_targets(&newest, TARGETS, TRUSTED_ROOT).unwrap();
    assert_eq!((newest.version, targets.version), (15, 14));
    let update = verify_trust_update(&[], TARGETS, TRUSTED_ROOT).unwrap();
    assert_eq!((update.root_version, update.targets_version), (15, 14));
}

// Root 16 is the first root that evidence carries after the compiled one.
#[test]
fn follows_the_compiled_root_to_root_16() {
    let roots = [fixture!("16.root.json")];
    assert_eq!(newest_root(&trusted(COMPILED), &roots).unwrap().version, 16);
    let update = verify_current_trust_update(
        &roots,
        TARGETS,
        TRUSTED_ROOT,
        SNAPSHOT,
        TIMESTAMP,
        FETCHED_MS,
    )
    .unwrap();
    assert_eq!((update.root_version, update.targets_version), (16, 14));
}

// Root 15 expired on 2026-11-20, so a client that starts from it must reach root 16, as TUF's
// conformance suite checks a client whose own root expired.
#[test]
fn an_expired_compiled_root_steps_to_root_16() {
    /// 2026-12-20, when this timestamp was current.
    const DECEMBER_20_MS: i64 = 1_797_724_800_000;
    let check = |roots: &[&[u8]]| {
        verify_current_trust_update(
            roots,
            TARGETS,
            TRUSTED_ROOT,
            SNAPSHOT,
            fixture!("timestamp-2026-12-20.json"),
            DECEMBER_20_MS,
        )
    };
    let update = check(&[fixture!("16.root.json")]).unwrap();
    assert_eq!((update.root_version, update.targets_version), (16, 14));
    assert!(check(&[]).is_err());
}

// Evidence carries exactly the roots after the compiled one, so each set of files has one form.
#[test]
fn rejects_missing_reordered_or_earlier_roots() {
    let twelve = trusted(fixture!("12.root.json"));
    assert!(newest_root(&twelve, &[fixture!("13.root.json"), COMPILED]).is_err());
    assert!(verify_trust_update(&[fixture!("14.root.json")], TARGETS, TRUSTED_ROOT).is_err());
    assert!(verify_trust_update(&[COMPILED], TARGETS, TRUSTED_ROOT).is_err());
    assert!(
        newest_root(
            &twelve,
            &[fixture!("14.root.json"), fixture!("13.root.json")]
        )
        .is_err()
    );
    assert!(newest_root(&twelve, &[fixture!("14.root.json")]).is_err());
}

#[test]
fn rejects_changed_undersigned_or_mistyped_metadata() {
    let twelve = trusted(fixture!("12.root.json"));
    let extended = edited(fixture!("13.root.json"), |root| {
        root["signed"]["expires"] = json!("2099-01-01T00:00:00Z");
    });
    assert!(newest_root(&twelve, &[&extended]).is_err());

    let fifteen = trusted(COMPILED);
    let two_signatures = edited(TARGETS, |targets| {
        targets["signatures"].as_array_mut().unwrap().truncate(2);
    });
    assert!(verify_targets(&fifteen, &two_signatures, TRUSTED_ROOT).is_err());
    let repeated = edited(TARGETS, |targets| {
        let first = targets["signatures"][0].clone();
        targets["signatures"].as_array_mut().unwrap().push(first);
    });
    assert!(verify_targets(&fifteen, &repeated, TRUSTED_ROOT).is_err());
    assert!(verify_targets(&fifteen, TIMESTAMP, TRUSTED_ROOT).is_err());
    assert!(newest_root(&twelve, &[TARGETS]).is_err());
}

#[test]
fn trusted_root_must_match_its_signed_length_and_digest() {
    let fifteen = trusted(COMPILED);
    let mut appended = TRUSTED_ROOT.to_vec();
    appended.push(b'\n');
    assert!(verify_targets(&fifteen, TARGETS, &appended).is_err());
    let compact = serde_json::from_slice::<Value>(TRUSTED_ROOT).unwrap();
    let compact = serde_json::to_vec(&compact).unwrap();
    assert!(verify_targets(&fifteen, TARGETS, &compact).is_err());
}

#[test]
fn publishers_also_require_current_timestamp_snapshot_and_root() {
    let current = |snapshot, timestamp, now| {
        verify_current_trust_update(&[], TARGETS, TRUSTED_ROOT, snapshot, timestamp, now)
    };
    let update = current(SNAPSHOT, TIMESTAMP, FETCHED_MS).unwrap();
    assert_eq!((update.root_version, update.targets_version), (15, 14));
    // The timestamp expires on 2026-10-20 and root 15 on 2026-11-20.
    for now in [1_792_540_800_000, 1_795_219_200_000] {
        assert!(current(SNAPSHOT, TIMESTAMP, now).is_err());
    }
    assert!(current(TIMESTAMP, SNAPSHOT, FETCHED_MS).is_err());
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

fn signed_file(signed: &Value, signers: &[(&str, &SigningKey)]) -> Vec<u8> {
    let mut canonical = Vec::new();
    write_canonical(signed, &mut canonical).unwrap();
    let signatures: Vec<_> = signers
        .iter()
        .map(|(keyid, key)| {
            let signature: Signature = key.sign(&canonical);
            json!({"keyid": keyid, "sig": hex::encode(signature.to_der())})
        })
        .collect();
    serde_json::to_vec(&json!({"signed": signed, "signatures": signatures})).unwrap()
}

/// A root whose roles all use `listed` keys and `threshold`, signed by `signers`.
fn root_file(
    version: u64,
    listed: &[(&str, &SigningKey)],
    threshold: u64,
    signers: &[(&str, &SigningKey)],
) -> Vec<u8> {
    let keys: serde_json::Map<_, _> = listed
        .iter()
        .map(|(keyid, key)| {
            let mut spki =
                hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
            spki.extend_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
            let public = pem::encode(&pem::Pem::new("PUBLIC KEY", spki));
            let key = json!({
                "keytype": "ecdsa", "scheme": "ecdsa-sha2-nistp256", "keyval": {"public": public}
            });
            ((*keyid).to_owned(), key)
        })
        .collect();
    let keyids: Vec<_> = listed.iter().map(|(keyid, _)| *keyid).collect();
    let role = json!({"keyids": keyids, "threshold": threshold});
    let signed = json!({
        "_type": "root", "spec_version": "1.0", "version": version,
        "expires": "2030-01-01T00:00:00Z", "consistent_snapshot": true, "keys": keys,
        "roles": {"root": role, "targets": role, "snapshot": role, "timestamp": role}
    });
    signed_file(&signed, signers)
}

#[test]
fn publishers_follow_the_timestamp_to_the_snapshot_and_targets_it_names() {
    let key = key(5);
    let signers = [("k", &key)];
    let root = trusted(&root_file(1, &signers, 1, &signers));
    let metadata = |kind: &str, version: u64, listing: (&str, Value)| {
        let mut signed = json!({
            "_type": kind, "spec_version": "1.0", "version": version,
            "expires": "2030-01-01T00:00:00Z"
        });
        signed[listing.0] = listing.1;
        signed_file(&signed, &signers)
    };
    let listed = |name: &str, bytes: &[u8]| json!({name: {"length": bytes.len(), "hashes": {"sha256": hex::encode(Sha256::digest(bytes))}}});
    let targets = metadata(
        "targets",
        3,
        ("targets", listed("trusted_root.json", TRUSTED_ROOT)),
    );
    let snapshot = |targets: u64| {
        metadata(
            "snapshot",
            2,
            ("meta", json!({"targets.json": {"version": targets}})),
        )
    };
    let timestamp = |snapshot: u64, bytes: &[u8]| {
        let mut meta = listed("snapshot.json", bytes);
        meta["snapshot.json"]["version"] = json!(snapshot);
        metadata("timestamp", 1, ("meta", meta))
    };
    let check = |snapshot: &[u8], timestamp: &[u8]| {
        verify_current(
            &root,
            &targets,
            TRUSTED_ROOT,
            snapshot,
            timestamp,
            FETCHED_MS,
        )
    };
    let (current, older) = (snapshot(3), snapshot(2));
    let update = check(&current, &timestamp(2, &current)).unwrap();
    assert_eq!((update.root_version, update.targets_version), (1, 3));
    assert!(check(&current, &timestamp(1, &current)).is_err());
    assert!(check(&older, &timestamp(2, &older)).is_err());
    assert!(check(&older, &timestamp(2, &current)).is_err());
}

#[test]
fn a_new_root_needs_both_thresholds_from_distinct_keys() {
    let (a, b, c, d) = (key(1), key(2), key(3), key(4));
    let first = trusted(&root_file(
        1,
        &[("a", &a), ("b", &b)],
        2,
        &[("a", &a), ("b", &b)],
    ));
    let next = |listed: &[(&str, &SigningKey)], signers: &[(&str, &SigningKey)]| {
        newest_root(&first, &[&root_file(2, listed, 2, signers)]).map(|root| root.version)
    };
    let rotated = [("c", &c), ("d", &d)];
    assert_eq!(
        next(&rotated, &[("a", &a), ("b", &b), ("c", &c), ("d", &d)]),
        Ok(2)
    );
    assert!(next(&rotated, &[("a", &a), ("c", &c), ("d", &d)]).is_err());
    assert!(next(&rotated, &[("a", &a), ("b", &b), ("c", &c)]).is_err());
    let one_key_twice = [("c", &c), ("c2", &c)];
    assert!(
        next(
            &one_key_twice,
            &[("a", &a), ("b", &b), ("c", &c), ("c2", &c)]
        )
        .is_err()
    );
}

#[test]
fn canonical_form_escapes_only_quotes_and_backslashes() {
    let mut out = Vec::new();
    write_canonical(
        &json!({"b": [1, true, null], "a": "x\"y\\z\n\u{e9}"}),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out,
        "{\"a\":\"x\\\"y\\\\z\n\u{e9}\",\"b\":[1,true,null]}".as_bytes()
    );
    assert!(write_canonical(&json!(1.5), &mut Vec::new()).is_err());
}

/// Targets metadata that lists `listing`, signed by `signers`.
fn targets_file(listing: &Value, signers: &[(&str, &SigningKey)]) -> Vec<u8> {
    signed_file(
        &json!({
            "_type": "targets", "spec_version": "1.0", "version": 1,
            "expires": "2030-01-01T00:00:00Z", "targets": listing
        }),
        signers,
    )
}

fn trusted_root_listing() -> Value {
    json!({"trusted_root.json": {
        "length": TRUSTED_ROOT.len(),
        "hashes": {"sha256": hex::encode(Sha256::digest(TRUSTED_ROOT))}
    }})
}

// After a rotation, only the newest root's keys sign the targets, as the TUF specification and
// its conformance suite require.
#[test]
fn targets_need_the_keys_of_the_newest_root() {
    let (a, c) = (key(1), key(3));
    let first = trusted(&root_file(1, &[("a", &a)], 1, &[("a", &a)]));
    let rotated = root_file(2, &[("c", &c)], 1, &[("a", &a), ("c", &c)]);
    let newest = newest_root(&first, &[&rotated]).unwrap();
    let signed_by = |keyid, key| targets_file(&trusted_root_listing(), &[(keyid, key)]);
    assert!(verify_targets(&newest, &signed_by("c", &c), TRUSTED_ROOT).is_ok());
    assert!(verify_targets(&newest, &signed_by("a", &a), TRUSTED_ROOT).is_err());
    assert!(verify_targets(&first, &signed_by("c", &c), TRUSTED_ROOT).is_err());
}

// A signature from a key that the role does not list counts for nothing and harms nothing, an
// invalid one counts for nothing, and a key of a type that cannot sign here never meets a threshold.
#[test]
fn only_valid_signatures_of_listed_supported_keys_count() {
    let (a, b, outsider) = (key(1), key(2), key(9));
    let root = trusted(&root_file(
        1,
        &[("a", &a), ("b", &b)],
        2,
        &[("a", &a), ("b", &b)],
    ));
    let listing = trusted_root_listing();
    let extra = targets_file(&listing, &[("a", &a), ("b", &b), ("x", &outsider)]);
    assert!(verify_targets(&root, &extra, TRUSTED_ROOT).is_ok());
    let wrong = targets_file(&listing, &[("a", &a), ("b", &outsider)]);
    assert!(verify_targets(&root, &wrong, TRUSTED_ROOT).is_err());

    let with_ed25519 = edited(&root_file(1, &[("a", &a)], 1, &[]), |root| {
        root["signed"]["keys"]["e"] = json!({
            "keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": hex::encode([7; 32])}
        });
        for role in ["root", "targets", "snapshot", "timestamp"] {
            root["signed"]["roles"][role] = json!({"keyids": ["a", "e"], "threshold": 2});
        }
    });
    let signed: Value = serde_json::from_slice(&with_ed25519).unwrap();
    let file = signed_file(&signed["signed"], &[("a", &a)]);
    let metadata = Metadata::parse(&file, "root").unwrap();
    let parsed = Root::parse(&metadata).unwrap();
    assert!(parsed.verify(&metadata).is_err());
}

#[test]
fn a_root_names_every_role_with_a_threshold_and_distinct_key_ids() {
    let a = key(1);
    let first = trusted(&root_file(1, &[("a", &a)], 1, &[("a", &a)]));
    let next = |change: fn(&mut Value)| {
        let mut signed: Value =
            serde_json::from_slice(&root_file(2, &[("a", &a)], 1, &[])).unwrap();
        change(&mut signed["signed"]);
        newest_root(&first, &[&signed_file(&signed["signed"], &[("a", &a)])])
            .map(|root| root.version)
    };
    assert_eq!(next(|_| {}), Ok(2));
    assert!(next(|root| drop(root["roles"].as_object_mut().unwrap().remove("timestamp"))).is_err());
    assert!(next(|root| root["roles"]["targets"]["threshold"] = json!(0)).is_err());
    assert!(next(|root| root["roles"]["root"]["keyids"] = json!(["a", "a"])).is_err());
    assert!(next(|root| root["spec_version"] = json!("2.0")).is_err());
}

// The top-level targets must list the trusted root with its length and SHA-256, and every
// digest that the listing names in an algorithm the verifier knows must match. As in
// python-tuf, a digest in another algorithm is skipped, but a listing needs one it knows.
#[test]
fn the_trusted_root_comes_only_from_a_complete_top_level_listing() {
    let a = key(1);
    let root = trusted(&root_file(1, &[("a", &a)], 1, &[("a", &a)]));
    let check = |listing: Value| {
        verify_targets(&root, &targets_file(&listing, &[("a", &a)]), TRUSTED_ROOT).map(|_| ())
    };
    assert!(check(trusted_root_listing()).is_ok());
    assert!(check(json!({})).is_err());
    let mut sha512 = trusted_root_listing();
    sha512["trusted_root.json"]["hashes"]["sha512"] = json!(hex::encode(Sha512::digest(b"other")));
    assert!(check(sha512).is_err());
    let mut unknown = trusted_root_listing();
    unknown["trusted_root.json"]["hashes"]["blake2b-256"] = json!("00");
    assert!(check(unknown).is_ok());
    assert!(check_file(&json!({"hashes": {"blake2b-256": "00"}}), TRUSTED_ROOT).is_err());
    assert!(check_file(&json!({"hashes": {}}), TRUSTED_ROOT).is_err());
    let mut no_length = trusted_root_listing();
    no_length["trusted_root.json"]
        .as_object_mut()
        .unwrap()
        .remove("length");
    assert!(check(no_length).is_err());
}

// Signatures cover TUF's canonical form, so whitespace and key order in the file change
// nothing, while a repeated JSON key is refused instead of read one way or the other.
#[test]
fn signatures_cover_the_canonical_form_of_strict_json() {
    let fifteen = trusted(COMPILED);
    let compact = serde_json::to_vec(&serde_json::from_slice::<Value>(TARGETS).unwrap()).unwrap();
    assert_ne!(compact, TARGETS);
    assert!(verify_targets(&fifteen, &compact, TRUSTED_ROOT).is_ok());
    let text = std::str::from_utf8(TARGETS).unwrap();
    let repeated = text.replacen("\"version\":", "\"version\": 1, \"version\":", 1);
    assert_ne!(repeated, text);
    assert!(verify_targets(&fifteen, repeated.as_bytes(), TRUSTED_ROOT).is_err());
}

// TUF also defines Ed25519 keys, as the hex of their 32 bytes, and P-384 keys. A root that
// Sigstore signs with them must still meet its thresholds.
#[test]
fn ed25519_and_p384_keys_sign_metadata() {
    use ed25519_dalek::Signer as _;
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let p384 = p384::ecdsa::SigningKey::from_bytes(&[4; 48].into()).unwrap();
    let mut spki = hex::decode("3076301006072a8648ce3d020106052b81040022036200").unwrap();
    spki.extend_from_slice(p384.verifying_key().to_sec1_point(false).as_bytes());
    let p384_public = pem::encode(&pem::Pem::new("PUBLIC KEY", spki));
    let role = json!({"keyids": ["e", "p"], "threshold": 2});
    let signed = json!({
        "_type": "root", "spec_version": "1.0.31", "version": 1,
        "expires": "2030-01-01T00:00:00Z", "consistent_snapshot": true,
        "keys": {
            "e": {"keytype": "ed25519", "scheme": "ed25519",
                  "keyval": {"public": hex::encode(ed25519.verifying_key().as_bytes())}},
            "p": {"keytype": "ecdsa", "scheme": "ecdsa-sha2-nistp384",
                  "keyval": {"public": p384_public}}
        },
        "roles": {"root": role, "targets": role, "snapshot": role, "timestamp": role}
    });
    let mut canonical = Vec::new();
    write_canonical(&signed, &mut canonical).unwrap();
    let p384_signature: p384::ecdsa::Signature =
        p384::ecdsa::signature::Signer::sign(&p384, &canonical);
    let signatures = [
        json!({"keyid": "e", "sig": hex::encode(ed25519.sign(&canonical).to_bytes())}),
        json!({"keyid": "p", "sig": hex::encode(p384_signature.to_der())}),
    ];
    let file = |signatures: &[Value]| {
        serde_json::to_vec(&json!({"signed": signed, "signatures": signatures})).unwrap()
    };
    let verified = |bytes: &[u8]| {
        let metadata = Metadata::parse(bytes, "root")?;
        Root::parse(&metadata)?.verify(&metadata)
    };
    assert!(verified(&file(&signatures)).is_ok());
    assert!(verified(&file(&signatures[..1])).is_err());
    assert!(verified(&file(&signatures[1..])).is_err());
}

// python-tuf reads `1.x` and `1.x.y` in digits, and nothing else.
#[test]
fn only_tuf_1_metadata_is_read() {
    for version in ["1.0", "1.0.31", "1.12"] {
        assert!(supported_specification(version), "{version}");
    }
    for version in ["1", "1.", "1.abc", "1.0.0.0", "2.0", "01.0", " 1.0", "1.-1"] {
        assert!(!supported_specification(version), "{version}");
    }
}

#[test]
fn an_update_steps_through_at_most_256_roots() {
    let roots = vec![COMPILED; MAX_ROOT_ROTATIONS + 1];
    assert!(
        newest_root(compiled_root().unwrap(), &roots)
            .is_err_and(|error| error.contains("too many"))
    );
}
