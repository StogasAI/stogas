//! Each part is judged by itself, and the whole never better than a refresh judges it.

use serde_json::json;

use super::*;
use crate::evidence::tests::staging::{encode, fixture, revised};

type Step = VerificationStep;

/// Every check of the fixture's evidence, which lists one gateway and two catalogs.
const CHECKS: [Step; 9] = [
    Step::Decode,
    Step::Sigstore,
    Step::KeyManifest,
    Step::VendorRevocations,
    Step::Signature,
    Step::GatewayRelease,
    Step::CatalogRelease,
    Step::CatalogRelease,
    Step::VendorCollateral,
];

/// The parts that only the evidence's signature vouches for, with a staging build's releases.
const SIGNED: [Step; 4] = [
    Step::GatewayRelease,
    Step::CatalogRelease,
    Step::CatalogRelease,
    Step::VendorCollateral,
];

/// Why a part did not pass: its error code, or the step that it needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    Invalid(&'static str),
    Needs(Step),
}

const fn verdict(part: &FailedPart) -> Verdict {
    match part.finding {
        Finding::Failed { code, .. } => Verdict::Invalid(code),
        Finding::Unsupported { needs } => Verdict::Needs(needs),
    }
}

fn needing(needs: Step, parts: &[Step]) -> Vec<(Step, Verdict)> {
    parts
        .iter()
        .map(|part| (*part, Verdict::Needs(needs)))
        .collect()
}

/// Examine evidence and return what failed. Every check is reported once, as passed or as
/// failed, and nothing failed exactly when a new verifier accepts the same bytes.
fn failures(evidence: &Value, now: i64) -> Vec<(Step, Verdict)> {
    let bytes = encode(evidence);
    let (mut verifier, ..) = fixture();
    let mut reported = Vec::new();
    let examination = verifier
        .examine(&bytes, now, |check| {
            assert!(!check.cached);
            reported.push(check.step);
        })
        .unwrap();
    let failures: Vec<_> = examination
        .failures
        .iter()
        .map(|part| (part.step, verdict(part)))
        .collect();
    let refreshed = verifier.refresh(&bytes, now);
    match failures.first() {
        None => drop(refreshed.unwrap()),
        Some((_, first)) => {
            assert_eq!(
                *first,
                Verdict::Invalid(refreshed.unwrap_err().code()),
                "a refresh fails for the same reason"
            );
        }
    }
    reported.extend(failures.iter().map(|(step, _)| *step));
    reported.sort_unstable_by_key(|step| CHECKS.iter().position(|check| check == step));
    assert_eq!(reported, CHECKS);

    // A result says something about a part exactly when the part passed.
    let failed = |step, reference: Option<&str>| {
        examination
            .failures
            .iter()
            .any(|part| part.step == step && part.reference.as_deref() == reference)
    };
    assert_eq!(examination.sigstore.is_none(), failed(Step::Sigstore, None));
    assert_eq!(
        examination.key_manifest_logged_at_unix_ms.is_none(),
        failed(Step::KeyManifest, None)
    );
    assert_eq!(
        examination.logged_at_unix_ms.is_none(),
        failed(Step::Signature, None)
    );
    for release in &examination.gateways {
        assert_eq!(
            release.release.is_none(),
            failed(Step::GatewayRelease, Some(&release.release_id))
        );
    }
    for release in &examination.catalogs {
        assert_eq!(
            release.release.is_none(),
            failed(Step::CatalogRelease, Some(&release.release_id))
        );
    }
    // The evidence itself is shown as it arrived.
    assert_eq!(
        serde_json::to_value(&examination.document).unwrap(),
        evidence["document"]
    );
    assert_eq!(examination.inclusion, evidence["inclusion"]);
    failures
}

/// Change one character in the middle of a base64 string.
fn flip(value: &mut Value) {
    let text = value.as_str().unwrap();
    let middle = text.len() / 2;
    let other = if text.as_bytes()[middle] == b'A' {
        "B"
    } else {
        "A"
    };
    *value = format!("{}{other}{}", &text[..middle], &text[middle + 1..]).into();
}

fn changed(evidence: &Value, pointer: &str, change: impl FnOnce(&mut Value)) -> Value {
    let mut evidence = evidence.clone();
    change(evidence.pointer_mut(pointer).unwrap());
    evidence
}

/// Evidence that a new verifier refuses although its signature is valid, just after it was
/// logged.
fn refused(evidence: &Value, edit: impl FnOnce(&mut Value)) -> (Value, i64) {
    let evidence = revised(evidence, 2, edit);
    let logged = stogas_sigstore::claimed_document_log_time(&evidence["inclusion"]).unwrap();
    (evidence, logged * 1000 + 1000)
}

#[test]
fn valid_evidence_reports_what_its_snapshot_does() {
    let (mut verifier, evidence, now) = fixture();
    assert_eq!(failures(&evidence, now), []);

    let bytes = encode(&evidence);
    let mut examined = Vec::new();
    let examination = verifier
        .examine(&bytes, now, |check| {
            examined.push((check.step, check.reference.map(str::to_owned)));
        })
        .unwrap();
    let mut refreshed = Vec::new();
    let snapshot = verifier
        .refresh_observed(&bytes, now, |check| {
            refreshed.push((check.step, check.reference.map(str::to_owned)));
        })
        .unwrap();
    assert_eq!(refreshed.pop(), Some((Step::Accepted, None)));
    assert_eq!(examined, refreshed);
    let mut report = serde_json::to_value(&examination).unwrap();
    assert_eq!(
        report.as_object_mut().unwrap().remove("failures"),
        Some(json!([]))
    );
    assert_eq!(report, snapshot.summary());
}

#[test]
fn no_signature_of_the_evidence_vouches_for_it_without_the_others() {
    let (_, evidence, now) = fixture();
    let mut expected = needing(Step::Signature, &SIGNED);
    expected.insert(0, (Step::Signature, Verdict::Invalid("invalid_evidence")));
    for signature in ["mldsa87", "ecdsa_p384", "slhdsa_sha2_256s"] {
        let evidence = changed(&evidence, &format!("/signature/{signature}"), flip);
        assert_eq!(failures(&evidence, now), expected, "{signature}");
    }
    // Nor do all three without the public log, or over another document.
    let entry = "/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/rootHash";
    assert_eq!(failures(&changed(&evidence, entry, flip), now), expected);
    let revision = changed(&evidence, "/document/revision", |revision| {
        *revision = json!(2);
    });
    assert_eq!(failures(&revision, now), expected);
}

#[test]
fn a_key_manifest_without_valid_authority_leaves_nothing_signed() {
    let (_, evidence, now) = fixture();
    let expected = |code| -> Vec<_> {
        [
            (Step::KeyManifest, Verdict::Invalid(code)),
            (Step::Signature, Verdict::Needs(Step::KeyManifest)),
        ]
        .into_iter()
        .chain(needing(Step::Signature, &SIGNED))
        .collect()
    };
    for signature in ["mldsa87", "ecdsa_p384", "slhdsa_sha2_256s"] {
        let pointer = format!("/document/keys/signature/{signature}");
        assert_eq!(
            failures(&changed(&evidence, &pointer, flip), now),
            expected("invalid_evidence"),
            "{signature}"
        );
    }
    let entry =
        "/document/keys/inclusion/verificationMaterial/tlogEntries/0/inclusionProof/rootHash";
    assert_eq!(
        failures(&changed(&evidence, entry, flip), now),
        expected("invalid_evidence")
    );
    // Hardware that the root did not sign, and policies that are none at all.
    let policies = "/document/keys/document/platforms/sev_snp/hardware_policies";
    for (pointer, value) in [
        (format!("{policies}/0/minimum_tcb/snp"), json!(0)),
        (format!("{policies}/0/chip_ids/0"), json!("ab".repeat(64))),
        (policies.to_owned(), json!([])),
    ] {
        let evidence = changed(&evidence, &pointer, |part| *part = value);
        assert_eq!(
            failures(&evidence, now),
            expected("invalid_evidence"),
            "{pointer}"
        );
    }
    // The same bytes lose the manifest's authority when it expires.
    let expiry = evidence["document"]["keys"]["document"]["expires_at"]
        .as_str()
        .unwrap();
    let expiry = crate::rfc3339::unix_time(expiry).unwrap().as_millis();
    assert_eq!(
        failures(&evidence, i64::try_from(expiry).unwrap()),
        expected("expired_key_authorization")
    );
}

#[test]
fn invalid_sigstore_files_leave_no_proof_to_check() {
    let (_, evidence, now) = fixture();
    let evidence = changed(&evidence, "/document/sigstore/trusted_root", flip);
    let expected: Vec<_> = [
        (Step::Sigstore, Verdict::Invalid("invalid_evidence")),
        (Step::KeyManifest, Verdict::Needs(Step::Sigstore)),
        (Step::Signature, Verdict::Needs(Step::KeyManifest)),
    ]
    .into_iter()
    .chain(needing(Step::Sigstore, &SIGNED[..3]))
    .chain(needing(Step::Signature, &SIGNED[3..]))
    .collect();
    assert_eq!(failures(&evidence, now), expected);
}

#[test]
fn a_part_of_signed_evidence_fails_alone() {
    let (_, evidence, _) = fixture();
    let (gateway, now) = refused(&evidence, |document| {
        document["gateways"][0]["gitlab_provenance"] = json!({});
    });
    let invalid = Verdict::Invalid("invalid_evidence");
    assert_eq!(failures(&gateway, now), [(Step::GatewayRelease, invalid)]);

    let (catalog, now) = refused(&evidence, |document| {
        document["catalogs"][1]["provenance"] = document["catalogs"][0]["provenance"].clone();
    });
    assert_eq!(failures(&catalog, now), [(Step::CatalogRelease, invalid)]);
    let (verifier, ..) = fixture();
    let examination = verifier.examine(&encode(&catalog), now, |_| {}).unwrap();
    assert!(examination.catalogs[0].release.is_some());
    assert_eq!(
        examination.failures[0].reference.as_ref(),
        Some(&examination.catalogs[1].release_id)
    );

    let (collateral, now) = refused(&evidence, |document| {
        document["platforms"]["sev_snp"]["vendor_collateral"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["collateral_type"] != "crl");
    });
    assert_eq!(
        failures(&collateral, now),
        [(
            Step::VendorCollateral,
            Verdict::Invalid("missing_collateral")
        )]
    );
}

#[test]
fn unsigned_parts_that_fail_say_why_themselves() {
    let (_, evidence, now) = fixture();
    let signature = (Step::Signature, Verdict::Invalid("invalid_evidence"));
    // Whoever delivers it, a release that its builders' proofs do not name is invalid.
    let release = changed(
        &evidence,
        "/document/gateways/0/document/platforms/sev_snp/memory_mib",
        |memory| *memory = json!(1024),
    );
    assert_eq!(
        failures(&release, now)[..2],
        [
            signature,
            (Step::GatewayRelease, Verdict::Invalid("invalid_evidence"))
        ]
    );
    // AMD's own signature on its CRL fails before the evidence's.
    let rows = evidence["document"]["platforms"]["sev_snp"]["vendor_collateral"]
        .as_array()
        .unwrap();
    let crl = rows
        .iter()
        .position(|row| row["collateral_type"] == "crl")
        .unwrap();
    let pointer = format!("/document/platforms/sev_snp/vendor_collateral/{crl}/der_base64url");
    assert_eq!(
        failures(&changed(&evidence, &pointer, flip), now)[..2],
        [
            (
                Step::VendorRevocations,
                Verdict::Invalid("invalid_evidence")
            ),
            signature
        ]
    );
}

#[test]
fn onion_addresses_stand_by_the_signature_alone() {
    let (verifier, evidence, now) = fixture();
    let address = |seed| crate::tests::onion_address([seed; 32], 3);
    let mut evidence = evidence;
    evidence["document"]["onion_services"] =
        json!({ "api": address(1), "app": address(2), "website": address(3) });
    let examination = verifier.examine(&encode(&evidence), now, |_| {}).unwrap();
    let last = examination.failures.last().unwrap();
    assert_eq!(last.step, Step::OnionServices);
    assert_eq!(verdict(last), Verdict::Needs(Step::Signature));
}

#[test]
fn a_release_with_both_builders_proofs_needs_no_signature_of_the_evidence() {
    assert!(vouched(&ReleaseProvenance::Builders, None).is_ok());
    assert!(vouched(&ReleaseProvenance::Staging, Some(())).is_ok());
    assert!(matches!(
        vouched(&ReleaseProvenance::Staging, None),
        Err(Finding::Unsupported {
            needs: Step::Signature
        })
    ));
}

#[test]
fn bytes_that_hold_no_evidence_of_this_environment_have_no_parts() {
    let (verifier, evidence, now) = fixture();
    let twice = |document: &mut Value| {
        let catalog = document["catalogs"][0].clone();
        document["catalogs"].as_array_mut().unwrap().push(catalog);
    };
    for (evidence, code) in [
        (json!({}), "invalid_evidence"),
        (
            json!({ "document": evidence["document"] }),
            "invalid_evidence",
        ),
        (
            changed(&evidence, "/document/schema", |schema| {
                *schema = json!("stogas.evidence.v2");
            }),
            "newer_format",
        ),
        (
            changed(&evidence, "/document/revision", |revision| {
                *revision = json!(0);
            }),
            "invalid_evidence",
        ),
        (
            changed(&evidence, "/document", |document| {
                document["unknown"] = json!(true);
            }),
            "invalid_evidence",
        ),
        (changed(&evidence, "/document", twice), "invalid_evidence"),
        (
            changed(&evidence, "/document/environment", |environment| {
                *environment = json!("prod");
            }),
            "wrong_authority",
        ),
    ] {
        let error = verifier.examine(&encode(&evidence), now, |_| {});
        assert_eq!(error.unwrap_err().code(), code);
    }
    let oversized = vec![b' '; crate::MAX_INPUT_BYTES + 1];
    let error = verifier.examine(&oversized, now, |_| {}).unwrap_err();
    assert_eq!(error.code(), "evidence_too_large");
}

#[test]
fn an_examination_teaches_the_verifier_nothing() {
    let (mut verifier, evidence, now) = fixture();
    let current = verifier.refresh(&encode(&evidence), now).unwrap();
    let revocations = verifier.revocations.changes();
    let rotated: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-session-rotated-v1.json"
    ))
    .unwrap();
    // A later generation of keys, which a refresh would learn even from a refused delivery.
    let refused = changed(&rotated, "/signature/ecdsa_p384", flip);
    let examination = verifier.examine(&encode(&refused), now, |_| {}).unwrap();
    assert_eq!(examination.failures[0].step, Step::Signature);
    current.require_current_keys().unwrap();
    assert_eq!(verifier.revocations.changes(), revocations);
    assert!(Arc::ptr_eq(verifier.current().unwrap(), &current));
    // It also judges older evidence by itself, which a refresh refuses as a rollback.
    let (newer, later) = (encode(&revised(&evidence, 2, |_| {})), now + 1000);
    verifier.refresh(&newer, later).unwrap();
    let bytes = encode(&evidence);
    let older = verifier.examine(&bytes, later, |_| {}).unwrap();
    assert!(older.failures.is_empty());
    assert_eq!(
        verifier.refresh(&bytes, later).unwrap_err().code(),
        "rollback"
    );
}
