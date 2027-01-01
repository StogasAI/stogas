use super::*;
use crate::signing::{Signature, tests::stored};
use serde_json::json;
use std::sync::OnceLock;
use stogas_sigstore::LogPosition;

const NOW: i64 = 1_789_900_000_000;

fn key(seed: u8) -> OnlineKey {
    OnlineKey {
        key_id: format!("key-{seed}"),
        public_key: stored(seed).public_key().clone(),
        rekor_public_key: STANDARD.encode(rekor_key(seed)),
    }
}

/// The P-256 `SubjectPublicKeyInfo` DER of a test Rekor key.
fn rekor_key(seed: u8) -> Vec<u8> {
    let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let prefix = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    [
        &prefix[..],
        key.verifying_key().to_sec1_point(false).as_bytes(),
    ]
    .concat()
}

fn root(seed: u8) -> RootKey {
    let key = key(seed);
    RootKey {
        key_id: key.key_id,
        public_key: key.public_key,
        rekor_public_key: key.rekor_public_key,
        rekor_v2: scope(0, "2026-10-31T00:00:00Z"),
    }
}

fn keys(generation: u64, seed: u8, retired: &[u8]) -> KeyManifest {
    let mut retired_keys: Vec<_> = retired.iter().map(|seed| key(*seed)).collect();
    retired_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    KeyManifest {
        schema: KEY_MANIFEST_SCHEMA.into(),
        environment: Environment::Production,
        generation,
        expires_at: "2100-01-01T00:00:00Z".into(),
        active_key: key(seed),
        retired_keys,
        platforms: serde_json::from_value(json!({ "sev_snp": {
            "hardware_policies": hardware_policies()
        } }))
        .unwrap(),
    }
}

fn hardware_policies() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/milan-hardware-policy.json"
    ))
    .unwrap()
}

fn document(keys: &KeyManifest, revision: u64) -> EvidenceDocument {
    EvidenceDocument {
        schema: EVIDENCE_SCHEMA.into(),
        environment: keys.environment,
        revision,
        keys: SignedKeyManifest {
            signature: unchecked(1),
            document: keys.clone(),
            inclusion: Value::Null,
        },
        sigstore: sigstore_fixture().0.clone(),
        gateways: vec![crate::tests::release_fixture()],
        catalogs: vec![crate::tests::catalog_fixture()],
        platforms: serde_json::from_value(json!({ "sev_snp": { "vendor_collateral": [] } }))
            .unwrap(),
        onion_services: None,
    }
}

fn onion_services() -> OnionServices {
    OnionServices {
        api: crate::tests::onion_address([1; 32], 3),
        app: crate::tests::onion_address([2; 32], 3),
        website: crate::tests::onion_address([3; 32], 3),
    }
}

fn message(document: &Value) -> Vec<u8> {
    [
        STOGAS_SIGNATURE_DOMAIN,
        &canonical_payload(document).unwrap(),
    ]
    .concat()
}

fn signed_by(seed: u8, signature: Signature) -> StogasSignature {
    StogasSignature {
        key_id: format!("key-{seed}"),
        signature,
    }
}

fn sign(document: &Value, seed: u8) -> StogasSignature {
    signed_by(seed, stored(seed).sign(&message(document)))
}

/// A signature that names a key, for tests that end before it is checked or do not check it. It
/// signs nothing, because SLH-DSA takes half a second.
fn unchecked(seed: u8) -> StogasSignature {
    static SIGNATURE: OnceLock<Signature> = OnceLock::new();
    let signature = SIGNATURE.get_or_init(|| stored(1).sign(b""));
    signed_by(seed, signature.clone())
}

fn verified_keys(keys: &KeyManifest) -> VerifiedKeys {
    VerifiedKeys {
        digest: payload_sha512(keys).unwrap(),
        platform_rules: keys.platforms.rules().unwrap(),
        document: keys.clone(),
        published_unix_ms: 0,
    }
}

fn check(document: EvidenceDocument) -> Result<VerifiedEvidence, Error> {
    let keys = verified_keys(&document.keys.document);
    check_document(
        keys,
        document,
        Arc::clone(&sigstore_fixture().1),
        scope(0, "2026-10-31T00:00:00Z"),
    )
}

// Exercises acceptance independently of Rekor's existing cryptographic test suite. Production
// candidates carry a proof only after the signature and the log inclusion pass.
fn candidate(document: EvidenceDocument, seed: u8) -> VerifiedEvidence {
    let mut candidate = check(document).unwrap();
    candidate.proof = Some(Proof {
        signature: unchecked(seed),
        inclusion: Value::Null,
        logged_unix_ms: NOW,
    });
    candidate
}

/// Refreshes as the verifier does: learn the manifest, check that the document may follow the
/// accepted evidence, then install it with its signature.
fn admit(authority: &mut Authority, document: EvidenceDocument, seed: u8) -> Result<(), Error> {
    let keys = verified_keys(&document.keys.document);
    authority.key_state.learn(keys.clone())?;
    let mut candidate = authority.check(keys, document, Arc::clone(&sigstore_fixture().1), NOW)?;
    candidate.proof = Some(Proof {
        signature: unchecked(seed),
        inclusion: Value::Null,
        logged_unix_ms: NOW,
    });
    authority.accept(candidate)
}

fn authority() -> Authority {
    Authority::new(Environment::Production, root(1)).unwrap()
}

#[cfg(feature = "staging")]
impl VerifiedEvidence {
    /// Appraisal tests vary already authenticated content without a signing authority.
    pub(crate) fn edited(mut self, edit: impl FnOnce(&mut EvidenceDocument)) -> Self {
        edit(&mut self.document);
        self.platform_rules = self.keys().platforms.rules().unwrap();
        self
    }
}

#[cfg(feature = "staging")]
fn session() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap()
}

/// Verify logged evidence as a refresh does, without installing it.
#[cfg(feature = "staging")]
fn verify_logged(
    authority: &Authority,
    evidence: &Value,
    now: i64,
) -> Result<VerifiedEvidence, Error> {
    let document = &evidence["document"];
    let sigstore = Arc::new(VerifiedSigstore::verify(
        &serde_json::from_value(document["sigstore"].clone()).unwrap(),
    )?);
    let keys = authority.verify_keys(
        &serde_json::to_vec(&document["keys"]).unwrap(),
        sigstore.trusted_root(),
    )?;
    let signed: SignedEvidence = serde_json::from_value(evidence.clone()).map_err(invalid)?;
    let mut candidate = authority.check(keys, signed.document, sigstore, now)?;
    verify_proof(&mut candidate, signed.signature, signed.inclusion)?;
    Ok(candidate)
}

#[cfg(feature = "staging")]
#[test]
fn actual_logged_evidence_verifies_and_rejects_substituted_material() {
    let session = session();
    let evidence = &session["evidence"];
    let root: RootKey = serde_json::from_value(session["root"].clone()).unwrap();
    let mut authority = Authority::new(Environment::Staging, root).unwrap();
    let now = session["verified_at_ms"].as_i64().unwrap();
    let candidate = verify_logged(&authority, evidence, now).unwrap();
    assert_eq!(candidate.keys().generation, 1);
    authority.accept(candidate).unwrap();
    for pointer in [
        "/document/keys/document/active_key/public_key",
        "/document/keys/document/active_key/rekor_public_key",
        "/document/keys/signature/mldsa87",
        "/document/keys/signature/slhdsa_sha2_256s",
        "/document/keys/inclusion/verificationMaterial/publicKey/hint",
        "/document/keys/inclusion/verificationMaterial/tlogEntries/0/canonicalizedBody",
        "/document/keys/inclusion/verificationMaterial/timestampVerificationData/rfc3161Timestamps/0/signedTimestamp",
        "/document/keys/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/rootHash",
        "/document/keys/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/checkpoint/envelope",
        "/signature/ecdsa_p384",
        "/signature/slhdsa_sha2_256s",
        "/inclusion/verificationMaterial/tlogEntries/0/canonicalizedBody",
        "/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/rootHash",
    ] {
        let mut changed = evidence.clone();
        *changed.pointer_mut(pointer).unwrap() = Value::String("invalid".into());
        assert!(
            verify_logged(&authority, &changed, now).is_err(),
            "accepted {pointer}"
        );
        assert_eq!(authority.accepted().unwrap().keys().generation, 1);
    }
}

#[cfg(feature = "staging")]
#[test]
fn only_the_designated_rekor_key_can_log_a_signature() {
    let session = session();
    let root: RootKey = serde_json::from_value(session["root"].clone()).unwrap();
    let authority = Authority::new(Environment::Staging, root.clone()).unwrap();
    let trust = sigstore_fixture().1.trusted_root();
    let mut keys = session["evidence"]["document"]["keys"].clone();
    let verify = |keys: &Value| authority.verify_keys(&serde_json::to_vec(keys).unwrap(), trust);
    verify(&keys).unwrap();
    // Another Rekor key logged the same root-signed manifest, so the watcher, which looks for
    // the root's key, would miss that entry.
    let republication: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/rekor-republication-v1.json"
    ))
    .unwrap();
    keys["inclusion"] = republication["inclusion"].clone();
    assert!(matches!(verify(&keys), Err(Error::Transparency(_))));

    let evidence: SignedEvidence = serde_json::from_value(session["evidence"].clone()).unwrap();
    let document = serde_json::to_value(&evidence.document).unwrap();
    let logged = |submitter: &str| {
        verify_document_inclusion(
            &document,
            &evidence.signature,
            &evidence.inclusion,
            trust,
            submitter,
            &root.rekor_v2,
        )
    };
    logged(&evidence.document.keys.document.active_key.rekor_public_key).unwrap();
    assert!(matches!(
        logged(&root.rekor_public_key),
        Err(Error::Transparency(_))
    ));
}

const V2_LOG: &str = "log2025-1.rekor.sigstore.dev";

fn scope(first_index: u64, opened_from: &str) -> RekorV2Scope {
    RekorV2Scope {
        first_indexes: BTreeMap::from([(V2_LOG.to_owned(), first_index)]),
        opened_from: opened_from.into(),
    }
}

fn v2(origin: &str, index: u64, log_start: i64) -> DocumentEntry {
    DocumentEntry {
        time: OPENED_FROM,
        position: LogPosition {
            origin: origin.into(),
            index,
            log_start,
        },
    }
}

// 2026-10-31T00:00:00Z.
const OPENED_FROM: i64 = 1_793_404_800;

#[test]
fn entries_count_only_where_the_watcher_reads_every_entry() {
    let scope = scope(1000, "2026-10-31T00:00:00Z");
    for (entry, counts) in [
        // A listed log counts from its first index on, whenever it opened.
        (v2(V2_LOG, 1000, 1_758_585_600), true),
        (v2(V2_LOG, u64::MAX, 0), true),
        (v2(V2_LOG, 999, OPENED_FROM), false),
        (v2(V2_LOG, 0, OPENED_FROM + 1), false),
        // Another log counts whole if it opened at or after the scope's time.
        (v2("log2026-1.rekor.sigstore.dev", 0, OPENED_FROM), true),
        (v2("log2027-1.rekor.sigstore.dev", 7, OPENED_FROM + 1), true),
        (
            v2("log2026-1.rekor.sigstore.dev", 0, OPENED_FROM - 1),
            false,
        ),
        // Origins match exactly.
        (
            v2("LOG2025-1.rekor.sigstore.dev", 1000, 1_758_585_600),
            false,
        ),
    ] {
        assert_eq!(scope.admits(&entry), Ok(counts), "{entry:?}");
    }
}

#[test]
fn roots_name_rekor_v2_scopes_exactly() {
    let with = |rekor_v2| RootKey {
        rekor_v2,
        ..root(1)
    };
    Authority::new(
        Environment::Production,
        with(scope(0, "2026-10-31T00:00:00Z")),
    )
    .unwrap();
    for opened_from in [
        "2026-10-31",
        "2026-10-31T00:00:00.5Z",
        "2026-10-31T00:00:00+00:00",
        "2026-10-31T01:00:00+01:00",
        "",
    ] {
        assert!(
            Authority::new(Environment::Production, with(scope(0, opened_from))).is_err(),
            "{opened_from}"
        );
    }
    for origin in [
        "",
        "Log.example",
        "log example",
        "https://log.example",
        "log.example/",
    ] {
        let mut scope = scope(0, "2026-10-31T00:00:00Z");
        scope.first_indexes = BTreeMap::from([(origin.to_owned(), 0)]);
        assert!(
            Authority::new(Environment::Production, with(scope)).is_err(),
            "{origin}"
        );
    }
    let public_key = serde_json::to_value(stored(1).public_key()).unwrap();
    let scoped: RootKey = serde_json::from_value(serde_json::json!({
        "key_id": "k", "public_key": public_key, "rekor_public_key": "r",
        "rekor_v2": {"first_indexes": {V2_LOG: 5}, "opened_from": "2026-10-31T00:00:00Z"}
    }))
    .unwrap();
    assert_eq!(scoped.rekor_v2, scope(5, "2026-10-31T00:00:00Z"));
    assert!(
        serde_json::from_value::<RootKey>(serde_json::json!({
            "key_id": "k", "public_key": public_key, "rekor_public_key": "r",
            "rekor_v2": {"first_indexes": {}, "opened_from": "2026-10-31T00:00:00Z", "other": 1}
        }))
        .is_err()
    );
    // A root names its scope, since no entry counts without one.
    assert!(
        serde_json::from_value::<RootKey>(serde_json::json!({
            "key_id": "k", "public_key": public_key, "rekor_public_key": "r"
        }))
        .is_err()
    );
}

#[cfg(feature = "staging")]
#[test]
fn a_signature_needs_a_manifest_logged_before_it_and_unexpired_then() {
    let session = session();
    let root: RootKey = serde_json::from_value(session["root"].clone()).unwrap();
    let authority = Authority::new(Environment::Staging, root).unwrap();
    let trust = sigstore_fixture().1.trusted_root();
    let keys = &session["evidence"]["document"]["keys"];
    let bytes = serde_json::to_vec(keys).unwrap();
    let logged = authority
        .verify_keys(&bytes, trust)
        .unwrap()
        .published_unix_ms;
    let expiry = authority
        .verify_key_manifest_at(&bytes, trust, logged)
        .unwrap()
        .expiry_unix_ms()
        .unwrap();
    authority
        .verify_key_manifest_at(&bytes, trust, expiry - 1)
        .unwrap();
    assert!(matches!(
        authority.verify_key_manifest_at(&bytes, trust, logged - 1),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        authority
            .verify_key_manifest_at(&bytes, trust, expiry)
            .unwrap_err(),
        Error::Expired
    );
}

#[test]
fn each_signer_has_its_own_rekor_key() {
    let root = root(1);
    validate_keys(&keys(1, 3, &[2]), Environment::Production, &root).unwrap();
    let mut shared = keys(1, 3, &[2]);
    shared.retired_keys[0].rekor_public_key = shared.active_key.rekor_public_key.clone();
    assert!(validate_keys(&shared, Environment::Production, &root).is_err());
    let mut root_key = keys(1, 3, &[]);
    root_key.active_key.rekor_public_key = root.rekor_public_key.clone();
    assert!(validate_keys(&root_key, Environment::Production, &root).is_err());
}

#[test]
fn unsigned_payload_identity_ignores_wrapping_signatures_and_key_order() {
    let payload = json!({"schema":"stogas.gateway.release.v1", "build":{"z":2,"a":1}});
    let reordered = json!({"build":{"a":1,"z":2}, "schema":"stogas.gateway.release.v1"});
    assert_eq!(
        payload_sha512(&payload).unwrap(),
        payload_sha512(&reordered).unwrap()
    );
    assert_eq!(
        payload_sha512(&payload).unwrap(),
        hex::encode(Sha512::digest(
            br#"{"build":{"a":1,"z":2},"schema":"stogas.gateway.release.v1"}"#
        ))
    );
}

#[test]
fn unsigned_candidates_are_checked_but_never_accepted() {
    let mut authority = authority();
    let keys = keys(1, 2, &[]);
    let unsigned = authority
        .check(
            verified_keys(&keys),
            document(&keys, 1),
            Arc::clone(&sigstore_fixture().1),
            NOW,
        )
        .unwrap();
    assert!(unsigned.proof().is_none());
    assert_eq!(authority.accept(unsigned).unwrap_err(), Error::Signature);
    assert!(authority.accepted().is_none());
}

#[test]
fn rotation_supersedes_a_compromised_max_revision() {
    let mut authority = authority();
    admit(&mut authority, document(&keys(1, 2, &[]), MAX_REVISION), 2).unwrap();
    admit(&mut authority, document(&keys(2, 3, &[2]), 1), 3).unwrap();
    assert_eq!(
        admit(&mut authority, document(&keys(1, 2, &[]), MAX_REVISION), 2).unwrap_err(),
        Error::Rollback
    );
    assert_eq!(authority.accepted().unwrap().keys().generation, 2);
}

#[test]
fn root_expiry_bounds_every_revision_and_renewal_needs_a_new_generation() {
    let mut authority = authority();
    let keys = keys(1, 2, &[]);
    let original = candidate(document(&keys, 1), 2);
    let deadline = keys.expiry_unix_ms().unwrap();
    assert_eq!(original.valid_until(deadline - 1).unwrap(), deadline);
    assert_eq!(original.valid_until(deadline), Err(Error::Expired));
    assert_eq!(original.valid_until(deadline + 1), Err(Error::Expired));
    let online_update = candidate(document(&keys, MAX_REVISION), 2);
    assert_eq!(online_update.valid_until(deadline), Err(Error::Expired));
    admit(&mut authority, document(&keys, 1), 2).unwrap();
    assert_eq!(
        authority
            .check(
                verified_keys(&keys),
                document(&keys, 2),
                Arc::clone(&sigstore_fixture().1),
                deadline
            )
            .unwrap_err(),
        Error::Expired
    );

    // Another root decision under the same generation conflicts with the accepted one.
    let mut renewed = keys.clone();
    renewed.expires_at = "2100-02-01T00:00:00Z".into();
    assert_eq!(
        admit(&mut authority, document(&renewed, 2), 2).unwrap_err(),
        Error::Equivocation
    );
    renewed.generation += 1;
    let renewal = candidate(document(&renewed, 2), 2);
    renewal.valid_until(deadline).unwrap();
    assert_eq!(renewal.keys().active_key, original.keys().active_key);
    admit(&mut authority, document(&renewed, 2), 2).unwrap();
    assert_eq!(
        admit(&mut authority, document(&keys, 1), 2).unwrap_err(),
        Error::Rollback
    );
}

#[test]
fn root_expiry_has_one_unambiguous_timestamp_representation() {
    let root = root(1);
    for expiry in [
        "",
        "2100-01-01",
        "2100-01-01T00:00:00.000Z",
        "2100-01-01T00:00:00+00:00",
        "2100-01-01T00:00:00+01:00",
        "2100-02-30T00:00:00Z",
        "2100-01-01T00:00:60Z",
    ] {
        let mut manifest = keys(1, 2, &[]);
        manifest.expires_at = expiry.into();
        assert!(
            validate_keys(&manifest, Environment::Production, &root).is_err(),
            "{expiry}"
        );
    }
}

#[test]
fn revisions_detect_only_conflicting_decisions_and_reject_older_ones() {
    let mut authority = authority();
    let keys = keys(1, 2, &[]);
    let first = document(&keys, 1);
    admit(&mut authority, first.clone(), 2).unwrap();
    admit(&mut authority, first, 2).unwrap();
    let mut conflict = document(&keys, 1);
    conflict.gateways.clear();
    assert_eq!(
        admit(&mut authority, conflict, 2).unwrap_err(),
        Error::Equivocation
    );
    admit(&mut authority, document(&keys, 2), 2).unwrap();
    assert_eq!(
        admit(&mut authority, document(&keys, 1), 2).unwrap_err(),
        Error::Rollback
    );
    assert_eq!(authority.accepted().unwrap().document().revision, 2);

    // Another manifest under the same generation stops that generation until a newer one.
    let other_key = self::keys(1, 3, &[2]);
    assert_eq!(
        admit(&mut authority, document(&other_key, 3), 3).unwrap_err(),
        Error::Equivocation
    );
    assert_eq!(
        admit(&mut authority, document(&keys, 3), 2).unwrap_err(),
        Error::Equivocation
    );
    admit(&mut authority, document(&self::keys(2, 3, &[2]), 1), 3).unwrap();
}

#[test]
fn root_decisions_can_omit_retired_keys_without_authorizing_them() {
    let mut authority = authority();
    admit(&mut authority, document(&keys(1, 2, &[]), 1), 2).unwrap();
    admit(&mut authority, document(&keys(2, 3, &[2]), 1), 3).unwrap();
    let pruned = keys(3, 3, &[]);
    admit(&mut authority, document(&pruned, 1), 3).unwrap();
    let mut fresh = self::authority();
    admit(&mut fresh, document(&pruned, 1), 3).unwrap();
    let mut unsigned = check(document(&pruned, 2)).unwrap();
    for signer in [1, 2, 4] {
        assert_eq!(
            verify_proof(&mut unsigned, unchecked(signer), Value::Null).unwrap_err(),
            Error::InactiveKey
        );
    }
    // The root can also rotate without carrying earlier public keys forward.
    admit(&mut authority, document(&keys(4, 4, &[]), 1), 4).unwrap();
}

#[test]
fn signatures_are_bound_to_the_active_key_document_and_purpose() {
    let keys = keys(2, 3, &[2]);
    let original = document(&keys, 1);
    let value = serde_json::to_value(&original).unwrap();
    let verify = |document: EvidenceDocument, signature: StogasSignature| {
        let mut candidate = check(document)?;
        verify_proof(&mut candidate, signature, Value::Null)
    };
    let signed = sign(&value, 3);
    // The signature passes; only the absent unit-test log entry remains.
    assert!(matches!(
        verify(original.clone(), signed.clone()),
        Err(Error::Transparency(_))
    ));
    for seed in [1, 2, 4] {
        assert_eq!(
            verify(original.clone(), unchecked(seed)).unwrap_err(),
            Error::InactiveKey
        );
    }
    let other_signer = signed_by(3, sign(&value, 4).signature);
    let payload = canonical_payload(&value).unwrap();
    let without_domain = signed_by(3, stored(3).sign(&payload));
    for refused in [other_signer, without_domain] {
        assert_eq!(
            verify(original.clone(), refused).unwrap_err(),
            Error::Signature
        );
    }
    let edits: [fn(&mut EvidenceDocument); 4] = [
        |document| document.revision += 1,
        |document| {
            let platforms = &mut document.keys.document.platforms;
            let sev_snp = platforms.sev_snp.as_mut().unwrap();
            sev_snp.hardware_policies[0].minimum_tcb.snp -= 1;
        },
        |document| document.gateways.clear(),
        |document| document.keys.signature.key_id.clear(),
    ];
    for edit in edits {
        let mut tampered = original.clone();
        edit(&mut tampered);
        assert_eq!(
            verify(tampered, signed.clone()).unwrap_err(),
            Error::Signature
        );
    }
    // The document must carry exactly the key manifest and Sigstore files the caller verified.
    let mut other_sigstore = original.clone();
    other_sigstore.sigstore.roots.push(String::new());
    let mut other_keys = original;
    other_keys.keys.document.generation += 1;
    for substituted in [other_sigstore, other_keys] {
        assert_eq!(
            check_document(
                verified_keys(&keys),
                substituted,
                Arc::clone(&sigstore_fixture().1),
                scope(0, "2026-10-31T00:00:00Z")
            )
            .unwrap_err(),
            Error::Invalid("verified keys or Sigstore files differ".into())
        );
    }
}

#[test]
fn platforms_that_this_version_does_not_know_are_signed_and_never_used() {
    let mut known = document(&keys(1, 2, &[]), 1);
    let tdx = json!({ "any": [1, null] });
    let mut beside = known.clone();
    for others in [
        &mut beside.platforms.others,
        &mut beside.keys.document.platforms.others,
    ] {
        others.insert("tdx".into(), tdx.clone());
    }
    let mut alone = beside.clone();
    alone.platforms.sev_snp = None;
    alone.keys.document.platforms.sev_snp = None;
    let rules = |document: &EvidenceDocument| {
        let evidence = check(document.clone()).unwrap();
        evidence.platform_rules().len()
    };
    assert_eq!(rules(&beside), rules(&known));
    // Without rules no AMD SEV-SNP report passes.
    assert_eq!(rules(&alone), 0);
    // Evidence that carries AMD's certificates approves no hardware by them.
    known.keys.document.platforms.sev_snp = None;
    assert_eq!(rules(&known), 0);
    for original in [beside, alone] {
        // What arrives and what the digest covers are the same, whatever this version reads.
        let value = serde_json::to_value(&original).unwrap();
        assert_eq!(value["platforms"]["tdx"], tdx);
        assert_eq!(value["keys"]["document"]["platforms"]["tdx"], tdx);
        let received: EvidenceDocument = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&received).unwrap(), value);
        let signed = sign(&value, 2);
        let verify = |document| {
            verify_proof(&mut check(document).unwrap(), signed.clone(), Value::Null).unwrap_err()
        };
        let strip: [fn(&mut EvidenceDocument); 2] = [
            |document| document.platforms.others.clear(),
            |document| document.keys.document.platforms.others.clear(),
        ];
        for strip in strip {
            let mut tampered = received.clone();
            strip(&mut tampered);
            assert_eq!(verify(tampered), Error::Signature);
        }
        // The signature passes; only the absent unit-test log entry remains.
        assert!(matches!(verify(received), Error::Transparency(_)));
    }
}

#[test]
fn only_the_root_approves_hardware() {
    let authority = authority();
    let observe = |keys: KeyManifest, signature: StogasSignature| {
        let signed = SignedKeyManifest {
            signature,
            document: keys,
            inclusion: json!({}),
        };
        authority
            .observe_keys(
                &serde_json::to_vec(&signed).unwrap(),
                sigstore_fixture().1.trusted_root(),
            )
            .unwrap_err()
    };
    let approved = keys(1, 2, &[]);
    let signature = sign(&serde_json::to_value(&approved).unwrap(), 1);
    // The signature passes; only the absent unit-test log entry remains.
    assert!(matches!(
        observe(approved.clone(), signature.clone()),
        Error::Transparency(_)
    ));
    let mut another_chip = approved.clone();
    let sev_snp = another_chip.platforms.sev_snp.as_mut().unwrap();
    sev_snp.hardware_policies[0].chip_ids = vec!["ab".repeat(64)];
    assert_eq!(observe(another_chip, signature.clone()), Error::Signature);
    // Policies that say nothing definite make the whole manifest invalid, whoever signed it.
    let mut empty = approved;
    empty.platforms.sev_snp.as_mut().unwrap().hardware_policies = Vec::new();
    assert!(matches!(observe(empty, signature), Error::Evidence(_)));
    // Evidence has no place for hardware policies, so the online key cannot add one.
    let mut evidence = serde_json::to_value(document(&keys(1, 2, &[]), 1)).unwrap();
    evidence["platforms"]["sev_snp"]["hardware_policies"] = hardware_policies();
    assert!(serde_json::from_value::<EvidenceDocument>(evidence).is_err());
}

#[test]
fn documents_reject_ambiguous_ids_keys_versions_and_counters() {
    let root = root(1);
    for generation in [0, MAX_REVISION + 1, u64::MAX] {
        assert!(validate_keys(&keys(generation, 2, &[]), Environment::Production, &root).is_err());
    }
    for invalid in [keys(1, 1, &[]), keys(1, 2, &[2]), keys(1, 2, &[3, 3])] {
        assert!(validate_keys(&invalid, Environment::Production, &root).is_err());
    }
    // Two signers share no key of any algorithm.
    let original = serde_json::to_value(keys(1, 2, &[3])).unwrap();
    for algorithm in ["mldsa87", "ecdsa_p384", "slhdsa_sha2_256s"] {
        for shared in [&original["active_key"], &json!(key(1))] {
            let mut manifest = original.clone();
            manifest["retired_keys"][0]["public_key"][algorithm] =
                shared["public_key"][algorithm].clone();
            let manifest: KeyManifest = serde_json::from_value(manifest).unwrap();
            assert!(
                validate_keys(&manifest, Environment::Production, &root).is_err(),
                "{algorithm}"
            );
        }
    }
    let mut unordered = keys(1, 2, &[3, 4]);
    unordered.retired_keys.reverse();
    assert!(validate_keys(&unordered, Environment::Production, &root).is_err());
    let mut unknown_version = keys(1, 2, &[]);
    unknown_version.schema = "stogas.keys.v2".into();
    assert!(validate_keys(&unknown_version, Environment::Production, &root).is_err());
    for id in ["", "a b", "../key", "é", &"a".repeat(129)] {
        let mut invalid = keys(1, 2, &[]);
        invalid.active_key.key_id = id.into();
        assert!(validate_keys(&invalid, Environment::Production, &root).is_err());
        let mut invalid = self::root(1);
        invalid.key_id = id.into();
        assert!(Authority::new(Environment::Production, invalid).is_err());
    }
    let keys = keys(1, 2, &[]);
    for revision in [0, MAX_REVISION + 1, u64::MAX] {
        assert!(check(document(&keys, revision)).is_err());
    }
    let mut other_schema = document(&keys, 1);
    other_schema.schema = KEY_MANIFEST_SCHEMA.into();
    assert!(check(other_schema).is_err());
    for sequences in [[1, 1], [2, 1]] {
        let mut gateways = document(&keys, 1);
        gateways.gateways = sequences
            .iter()
            .map(|sequence| {
                let mut release = crate::tests::release_fixture();
                release.document.sequence = *sequence;
                release
            })
            .collect();
        let mut catalogs = document(&keys, 1);
        catalogs.catalogs = sequences
            .iter()
            .map(|sequence| {
                let mut catalog = crate::tests::catalog_fixture();
                catalog.document.sequence = *sequence;
                catalog
            })
            .collect();
        for invalid in [gateways, catalogs] {
            assert_eq!(
                check(invalid).unwrap_err(),
                Error::Invalid("approved releases must be ordered by unique sequence".into())
            );
        }
    }
}

#[test]
fn root_inclusion_is_mandatory_and_failure_never_advances_state() {
    let mut authority = authority();
    admit(&mut authority, document(&keys(1, 2, &[]), 1), 2).unwrap();
    let mut keys = SignedKeyManifest {
        signature: sign(&serde_json::to_value(keys(2, 3, &[2])).unwrap(), 1),
        document: keys(2, 3, &[2]),
        inclusion: json!({}),
    };
    let observe = |keys: &SignedKeyManifest| {
        authority
            .observe_keys(
                &serde_json::to_vec(keys).unwrap(),
                sigstore_fixture().1.trusted_root(),
            )
            .unwrap_err()
    };
    assert!(matches!(observe(&keys), Error::Transparency(_)));
    keys.signature = unchecked(1);
    assert_eq!(observe(&keys), Error::Signature);
    assert_eq!(authority.accepted().unwrap().keys().generation, 1);
}

#[test]
fn onion_addresses_must_be_canonical_version_3_addresses() {
    // The Tor Project's published address pins the encoding and checksum to Tor's own.
    for address in [
        "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
        &crate::tests::onion_address([0; 32], 3),
        &crate::tests::onion_address([255; 32], 3),
    ] {
        assert!(valid_onion_address(address), "{address}");
    }
    let valid = crate::tests::onion_address([9; 32], 3);
    let label = valid.trim_end_matches(".onion");
    let swapped = format!(
        "{}{}.onion",
        if label.starts_with('a') { 'b' } else { 'a' },
        &label[1..]
    );
    for address in [
        swapped.as_str(),
        &valid.to_uppercase(),
        &format!("{label}.onion."),
        &format!("http://{valid}"),
        &format!("www.{valid}"),
        label,
        &format!("{}.onion", &label[1..]),
        &format!("{label}a.onion"),
        &format!("{}1.onion", &label[1..]),
        "expyuzz4wqqyqhjn.onion",
        &crate::tests::onion_address([9; 32], 2),
        &crate::tests::onion_address([9; 32], 4),
        "",
    ] {
        assert!(!valid_onion_address(address), "{address}");
    }
}

#[test]
fn evidence_may_sign_onion_addresses_and_rejects_invalid_ones() {
    let keys = keys(1, 2, &[]);
    let mut signed = document(&keys, 1);
    signed.onion_services = Some(onion_services());
    let verified = check(signed.clone()).unwrap();
    assert_eq!(verified.document().onion_services, Some(onion_services()));
    // Signatures cover the serialized document, so the field must round-trip exactly, and
    // revisions from before it existed must serialize as they were signed.
    let value = serde_json::to_value(&signed).unwrap();
    assert_eq!(
        value["onion_services"]["api"],
        json!(crate::tests::onion_address([1; 32], 3))
    );
    let earlier = serde_json::to_value(document(&keys, 1)).unwrap();
    assert!(earlier.get("onion_services").is_none());
    assert!(
        serde_json::from_value::<EvidenceDocument>(earlier)
            .unwrap()
            .onion_services
            .is_none()
    );
    for edit in [
        |services: &mut OnionServices| services.api = "expyuzz4wqqyqhjn.onion".into(),
        |services: &mut OnionServices| services.app = services.app.to_uppercase(),
        |services: &mut OnionServices| services.website = crate::tests::onion_address([3; 32], 2),
    ] {
        let mut invalid = signed.clone();
        edit(invalid.onion_services.as_mut().unwrap());
        assert_eq!(
            check(invalid).unwrap_err(),
            Error::Invalid("onion address".into())
        );
    }
    let mut extra = value;
    extra["onion_services"]["status"] = json!("onion");
    assert!(serde_json::from_value::<EvidenceDocument>(extra).is_err());
}

#[test]
fn strict_boundary_rejects_unknown_duplicate_trailing_and_oversized_inputs() {
    let authority = authority();
    let keys = SignedKeyManifest {
        signature: unchecked(1),
        document: keys(1, 2, &[]),
        inclusion: json!({}),
    };
    let valid = serde_json::to_string(&keys).unwrap();
    let trust = sigstore_fixture().1.trusted_root();
    for input in [
        format!("{valid}{{}}"),
        valid.replacen("\"generation\":1", "\"generation\":1,\"generation\":2", 1),
        valid.replacen("\"generation\":1", "\"generation\":1,\"extra\":true", 1),
    ] {
        assert!(matches!(
            authority.observe_keys(input.as_bytes(), trust),
            Err(Error::Invalid(_))
        ));
    }
    assert_eq!(
        authority
            .observe_keys(&vec![b' '; MAX_INPUT_BYTES + 1], trust)
            .unwrap_err(),
        Error::TooLarge
    );
    assert!(authority.accepted().is_none());
}

#[cfg(feature = "staging")]
#[test]
fn staging_capable_verifier_rejects_placeholders_in_a_production_context() {
    let mut gateway = crate::tests::release_fixture();
    let mut catalog = crate::tests::catalog_fixture();
    let [github, gitlab] = crate::tests::placeholders(&gateway.document, "release-manifest.json");
    gateway.provenance = github;
    gateway.gitlab_provenance = gitlab;
    let [github, gitlab] = crate::tests::placeholders(&catalog.document, "catalog-release.json");
    catalog.provenance = github;
    catalog.gitlab_provenance = gitlab;
    let trust = sigstore_fixture().1.trusted_root();
    for (environment, allowed) in [
        (Environment::Staging, true),
        (Environment::Production, false),
    ] {
        let authority = Authority::new(environment, root(1)).unwrap();
        let gateway = authority.verify_gateway(&gateway, trust);
        let catalog = authority.verify_catalog(&catalog, trust);
        if allowed {
            gateway.unwrap();
            catalog.unwrap();
        } else {
            assert_eq!(gateway.unwrap_err(), Error::Authority);
            assert_eq!(catalog.unwrap_err(), Error::Authority);
        }
    }
}

#[cfg(feature = "staging")]
#[test]
fn environments_are_signed_and_cannot_share_candidates() {
    let authority = authority();
    let mut manifest = keys(1, 2, &[]);
    manifest.environment = Environment::Staging;
    assert_eq!(
        validate_keys(&manifest, authority.environment, &authority.root).unwrap_err(),
        Error::Authority
    );
    let mut production = document(&manifest, 1);
    production.environment = Environment::Production;
    assert_eq!(check(production).unwrap_err(), Error::Authority);
}

#[cfg(not(feature = "staging"))]
#[test]
fn production_build_cannot_parse_staging_authorization() {
    assert!(serde_json::from_value::<Environment>(json!("staging")).is_err());
}

#[cfg(feature = "staging")]
#[test]
fn compiled_staging_root_verifies_actual_logged_operational_delegation() {
    let bytes = include_bytes!("../../../../tests/fixtures/staging-key-manifest.json");
    let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let now =
        stogas_sigstore::claimed_document_log_time(&value["inclusion"]).unwrap() * 1000 + 1000;
    let verifier = crate::evidence::Verifier::stogas(Environment::Staging).unwrap();
    let sigstore = &sigstore_fixture().1;
    let keys = verifier.verify_key_manifest(bytes, sigstore, now).unwrap();
    assert_eq!(
        keys.active_key.key_id,
        "staging-stogas-online-2026-12-23-01"
    );
    let generation = value["document"]["generation"].as_u64().unwrap();
    assert_eq!(keys.generation, generation);
    assert_eq!(keys.retired_keys, []);
    let mut changed = value;
    changed["document"]["generation"] = json!(generation + 1);
    assert!(
        verifier
            .verify_key_manifest(&serde_json::to_vec(&changed).unwrap(), sigstore, now)
            .is_err()
    );
    // Without a Rekor key in the production root, its authority fails closed; with one, it must
    // still reject this staging delegation.
    assert!(
        !crate::evidence::Verifier::stogas(Environment::Production)
            .is_ok_and(|production| production.verify_key_manifest(bytes, sigstore, now).is_ok())
    );
}
