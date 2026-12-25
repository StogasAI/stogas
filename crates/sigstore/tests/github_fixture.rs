use serde_json::Value;
use sha2::{Digest, Sha256};
use stogas_sigstore::{
    BuildPolicy, Error, IdentityPolicy, MAX_BUNDLE_BYTES, Subject, read_claimed_attestation,
    verify_build_attestation, verify_dsse_attestation,
};

const IGVM_DIGEST: &str = "1b75d0ea7f94bc5f5a21080dd30e21370e14278a5b90eb19858c90dcc83a1bc6";
const POLICY_DIGEST: &str = "8cc8926592b179283c8cab267a27dfb3df4d1086dff2504e51df5fa12b8ff008";

fn production() -> &'static stogas_sigstore::TrustedRoot {
    static ROOT: std::sync::LazyLock<stogas_sigstore::TrustedRoot> =
        std::sync::LazyLock::new(|| {
            stogas_sigstore::TrustedRoot::from_json(include_str!(
                "../../../tests/fixtures/sigstore-tuf/trusted_root.json"
            ))
            .unwrap()
        });
    &ROOT
}

fn policy() -> BuildPolicy {
    BuildPolicy {
        repository: "https://github.com/StogasAI/gateway".into(),
        workflow_identity: "https://github.com/StogasAI/gateway/.github/workflows/gateway-igvm-release.yml@refs/tags/v0.0.1".into(),
        source_ref: "refs/tags/v0.0.1".into(),
        source_commit: "27eb4b954a372975c9e7c5dbc77fbf0d0ca53b3f".into(),
        predicate_type: "https://slsa.dev/provenance/v1".into(),
    }
}

const fn subjects() -> [Subject<'static>; 2] {
    [
        Subject {
            name: "gateway.igvm",
            sha256: IGVM_DIGEST,
        },
        Subject {
            name: "gateway-launch-policy.json",
            sha256: POLICY_DIGEST,
        },
    ]
}

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/gateway-v0.0.1-attestation.jsonl"
    ))
    .unwrap()
}

fn flip_string(value: &mut Value, pointer: &str) {
    let text = value
        .pointer_mut(pointer)
        .and_then(|item| item.as_str())
        .expect("fixture path must be a string");
    let replacement = if text.starts_with('A') { 'B' } else { 'A' };
    let mut changed = text.to_owned();
    changed.replace_range(..1, &replacement.to_string());
    *value.pointer_mut(pointer).unwrap() = Value::String(changed);
}

#[test]
fn verifies_real_gateway_release_attestation() {
    // Preserve the exact historical artifact used by the independent CLI checks.
    let artifact = include_bytes!("../../../tests/fixtures/gateway-v0.0.1-launch-policy.json");
    assert_eq!(hex::encode(Sha256::digest(artifact)), POLICY_DIGEST);
    let bundle = include_bytes!("../../../tests/fixtures/gateway-v0.0.1-attestation.jsonl");
    let result = verify_build_attestation(production(), bundle, &subjects(), &policy()).unwrap();
    assert_eq!(result.subjects.len(), 2);
    assert_eq!(
        result.predicate["buildDefinition"]["buildType"],
        "https://actions.github.io/buildtypes/workflow/v1"
    );
}

#[test]
fn a_signer_pinned_by_identity_returns_what_its_certificate_claims() {
    let bundle = include_bytes!("../../../tests/fixtures/gateway-v0.0.1-attestation.jsonl");
    let build = policy();
    let identity = IdentityPolicy {
        certificate_identity: build.workflow_identity,
        certificate_oidc_issuer: "https://token.actions.githubusercontent.com".into(),
        predicate_type: build.predicate_type,
    };
    let claims = verify_dsse_attestation(production(), bundle, &subjects(), &identity)
        .unwrap()
        .certificate_claims;
    let claim = |arc: &str| claims[&format!("1.3.6.1.4.1.57264.1.{arc}")].as_str();
    assert_eq!(claim("8"), identity.certificate_oidc_issuer);
    assert_eq!(claim("11"), "github-hosted");
    assert_eq!(claim("12"), build.repository);
    assert_eq!(claim("13"), build.source_commit);
    assert_eq!(claim("14"), build.source_ref);
    // The deprecated extensions before .8 hold raw strings and are left out.
    assert!(!claims.contains_key("1.3.6.1.4.1.57264.1.1"));
}

#[test]
fn rejects_every_mutated_sigstore_trust_boundary() {
    let mutations = [
        "/dsseEnvelope/signatures/0/sig",
        "/dsseEnvelope/payload",
        "/verificationMaterial/certificate/rawBytes",
        "/verificationMaterial/tlogEntries/0/logId/keyId",
        "/verificationMaterial/tlogEntries/0/inclusionPromise/signedEntryTimestamp",
        "/verificationMaterial/tlogEntries/0/inclusionProof/rootHash",
        "/verificationMaterial/tlogEntries/0/inclusionProof/hashes/0",
        "/verificationMaterial/tlogEntries/0/inclusionProof/checkpoint/envelope",
        "/verificationMaterial/tlogEntries/0/canonicalizedBody",
    ];

    for pointer in mutations {
        let mut value = fixture();
        flip_string(&mut value, pointer);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(
            verify_build_attestation(production(), &bytes, &subjects(), &policy()).is_err(),
            "mutation at {pointer} was accepted"
        );
    }
}

#[test]
fn rejects_a_moved_log_entry_or_a_missing_signed_timestamp() {
    // The log signs each entry's time and index, and the time decides which certificate and
    // keys apply, as Sigstore's integrated-time-in-future and bundle-negative-log-index cases
    // require. Without that signature the time would be the bundle's word.
    let entry = "/verificationMaterial/tlogEntries/0";
    for (field, replacement) in [
        ("integratedTime", "1784162882"),
        ("integratedTime", "4102444800"),
        ("logIndex", "2178127525"),
        ("logIndex", "-1"),
        ("inclusionProof/logIndex", "2056223263"),
    ] {
        let mut value = fixture();
        *value.pointer_mut(&format!("{entry}/{field}")).unwrap() =
            Value::String(replacement.into());
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(
            verify_build_attestation(production(), &bytes, &subjects(), &policy()).is_err(),
            "{field} {replacement} was accepted"
        );
    }
    let mut value = fixture();
    value
        .pointer_mut(entry)
        .and_then(Value::as_object_mut)
        .unwrap()
        .remove("inclusionPromise");
    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(verify_build_attestation(production(), &bytes, &subjects(), &policy()).is_err());
}

#[test]
fn rejects_invalid_merkle_path_without_relying_on_the_set() {
    let mut value = fixture();
    value
        .pointer_mut("/verificationMaterial/tlogEntries/0")
        .and_then(Value::as_object_mut)
        .unwrap()
        .remove("inclusionPromise");
    flip_string(
        &mut value,
        "/verificationMaterial/tlogEntries/0/inclusionProof/hashes/0",
    );

    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(verify_build_attestation(production(), &bytes, &subjects(), &policy()).is_err());
}

#[test]
fn rejects_each_github_identity_and_provenance_mismatch() {
    let bytes = include_bytes!("../../../tests/fixtures/gateway-v0.0.1-attestation.jsonl");
    let policies = [
        BuildPolicy {
            repository: "https://github.com/StogasAI/not-gateway".into(),
            ..policy()
        },
        BuildPolicy {
            workflow_identity:
                "https://github.com/StogasAI/gateway/.github/workflows/other.yml@refs/tags/v0.0.1"
                    .into(),
            ..policy()
        },
        BuildPolicy {
            source_ref: "refs/heads/main".into(),
            ..policy()
        },
        BuildPolicy {
            source_commit: "0000000000000000000000000000000000000000".into(),
            ..policy()
        },
        BuildPolicy {
            predicate_type: "https://example.invalid/predicate".into(),
            ..policy()
        },
    ];

    for changed_policy in policies {
        assert!(
            verify_build_attestation(production(), bytes, &subjects(), &changed_policy).is_err()
        );
    }
}

#[test]
fn a_claimed_attestation_has_the_same_form_but_no_checked_signer() {
    let policy = policy();
    let read = |bundle: &Value, subjects: &[Subject<'_>], predicate_type: &str| {
        read_claimed_attestation(
            &serde_json::to_vec(bundle).unwrap(),
            subjects,
            predicate_type,
        )
    };
    let bundle = serde_json::to_vec(&fixture()).unwrap();
    let verified = verify_build_attestation(production(), &bundle, &subjects(), &policy).unwrap();
    let mut unsigned = fixture();
    let signature = "/dsseEnvelope/signatures/0/sig";
    *unsigned.pointer_mut(signature).unwrap() = "AA==".into();
    unsigned["verificationMaterial"]
        .as_object_mut()
        .unwrap()
        .remove("certificate");
    for bundle in [&fixture(), &unsigned] {
        let claimed = read(bundle, &subjects(), &policy.predicate_type).unwrap();
        assert_eq!(claimed.predicate, verified.predicate);
        assert_eq!(claimed.time, verified.integrated_time);
    }

    let mut undated = fixture();
    undated["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = "0".into();
    let mut without_entry = fixture();
    without_entry["verificationMaterial"]["tlogEntries"] = Value::Array(vec![]);
    for (result, message) in [
        (
            read(
                &fixture(),
                &[Subject {
                    name: "NOTICE",
                    sha256: IGVM_DIGEST,
                }],
                &policy.predicate_type,
            ),
            "does not name NOTICE",
        ),
        (
            read(&fixture(), &subjects(), "https://slsa.dev/provenance/v0.2"),
            "predicate type differs",
        ),
        (
            read(&undated, &subjects(), &policy.predicate_type),
            "states no log time",
        ),
        (
            read(&without_entry, &subjects(), &policy.predicate_type),
            "exactly one Rekor entry",
        ),
    ] {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
    }
    assert!(matches!(
        read_claimed_attestation(
            &vec![b' '; MAX_BUNDLE_BYTES + 1],
            &subjects(),
            &policy.predicate_type
        ),
        Err(Error::TooLarge)
    ));
}
