use super::*;

/// Attach the signature and log entry that the fixture generator published for one evidence
/// document.
#[cfg(feature = "staging")]
pub(super) fn logged_evidence(document: &Value) -> Value {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/evidence-proofs-v1.json"
    ))
    .unwrap();
    let id = payload_sha256(document).unwrap();
    let proof = &fixtures["proofs"][&id];
    assert!(proof.is_object(), "missing logged evidence fixture {id}");
    serde_json::json!({
        "document": document,
        "signature": proof["signature"],
        "inclusion": proof["inclusion"]
    })
}

#[test]
fn strict_delivery_boundary_rejects_unknown_duplicate_and_oversized_inputs() {
    assert!(matches!(
        parse_json(&vec![b' '; crate::MAX_INPUT_BYTES + 1]),
        Err(Error::TooLarge)
    ));
    for bytes in [
        br#"{"document":{},"document":{}}"#.as_slice(),
        b"{}{}",
        b"null trailing",
    ] {
        assert!(parse_json(bytes).is_err());
    }
}

#[cfg(feature = "staging")]
pub(super) mod staging {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    pub(in crate::evidence) fn encode(evidence: &Value) -> Vec<u8> {
        serde_json::to_vec(evidence).unwrap()
    }

    pub(in crate::evidence) fn fixture() -> (Verifier, Value, i64) {
        let session: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-v1.json"
        ))
        .unwrap();
        let now = session["verified_at_ms"].as_i64().unwrap();
        (
            Verifier::new(
                Environment::Staging,
                serde_json::from_value(session["root"].clone()).unwrap(),
            )
            .unwrap(),
            session["evidence"].clone(),
            now,
        )
    }

    /// A revision of the fixture's evidence that the fixture authority signed and logged.
    pub(in crate::evidence) fn revised(
        evidence: &Value,
        revision: u64,
        edit: impl FnOnce(&mut Value),
    ) -> Value {
        let mut document = evidence["document"].clone();
        document["revision"] = json!(revision);
        edit(&mut document);
        logged_evidence(&document)
    }

    fn gateway_id(evidence: &Value) -> String {
        payload_sha256(&evidence["document"]["gateways"][0]["document"]).unwrap()
    }

    #[test]
    fn complete_logged_evidence_installs_and_revisions_reuse_unchanged_releases() {
        let (mut verifier, evidence, now) = fixture();
        let mut checks = Vec::new();
        let first = verifier
            .refresh_observed(&encode(&evidence), now, |check| {
                checks.push((check.step, check.cached));
            })
            .unwrap();
        assert_eq!(checks.last().unwrap().0, VerificationStep::Accepted);
        assert!(checks.iter().all(|check| !check.1));
        for step in [
            VerificationStep::Sigstore,
            VerificationStep::KeyManifest,
            VerificationStep::Signature,
            VerificationStep::GatewayRelease,
            VerificationStep::CatalogRelease,
            VerificationStep::HardwarePolicy,
            VerificationStep::VendorCollateral,
        ] {
            assert!(checks.iter().any(|check| check.0 == step));
        }
        let summary = first.summary();
        assert_eq!(
            summary["evidence_sha256"],
            payload_sha256(&evidence["document"]).unwrap()
        );
        for field in ["document", "signature", "inclusion"] {
            assert_eq!(summary[field], evidence[field]);
        }
        // Each entry's time is its timestamp authority's, which Rekor v2 entries need.
        let logged = |inclusion: &Value| {
            stogas_sigstore::claimed_document_log_time(inclusion).unwrap() * 1000
        };
        assert_eq!(summary["logged_at_unix_ms"], logged(&evidence["inclusion"]));
        assert_eq!(
            summary["key_manifest_logged_at_unix_ms"],
            logged(&evidence["document"]["keys"]["inclusion"])
        );

        // The next revision lists the same releases and Sigstore files; their checks are not
        // repeated.
        let next = revised(&evidence, 2, |_| {});
        checks.clear();
        let second = verifier
            .refresh_observed(&encode(&next), now + 1000, |check| {
                checks.push((check.step, check.cached));
            })
            .unwrap();
        assert!(checks.contains(&(VerificationStep::Sigstore, true)));
        let releases = checks
            .iter()
            .filter(|check| {
                matches!(
                    check.0,
                    VerificationStep::GatewayRelease | VerificationStep::CatalogRelease
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(releases.len(), 3);
        assert!(releases.iter().all(|check| check.1));
        let id = gateway_id(&evidence);
        assert!(Arc::ptr_eq(
            &first.gateways[&id].value,
            &second.gateways[&id].value
        ));
        assert!(second.compatible_catalog(&id).is_some());
        assert!(second.compatible_catalog(&"0".repeat(64)).is_none());

        let mut altered = next;
        let sev_snp = &mut altered["document"]["platforms"]["sev_snp"];
        sev_snp["hardware_policies"][0]["minimum_tcb"]["snp"] = json!(0);
        checks.clear();
        assert!(
            verifier
                .refresh_observed(&encode(&altered), now + 2000, |check| {
                    checks.push((check.step, check.cached));
                })
                .is_err()
        );
        assert!(
            !checks
                .iter()
                .any(|check| check.0 == VerificationStep::Accepted)
        );
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &second));
    }

    #[test]
    fn repeated_delivery_keeps_its_snapshot_until_its_deadline_or_a_new_root_decision() {
        let (mut verifier, evidence, now) = fixture();
        let bytes = encode(&evidence);
        let mut full = Vec::new();
        let first = verifier
            .refresh_observed(&bytes, now, |check| {
                full.push((check.step, check.reference.map(str::to_owned)));
            })
            .unwrap();
        // The same bytes return the same snapshot, so bound sessions need no new appraisal, and
        // every check of the complete verification is reported as reused.
        let mut repeated = Vec::new();
        let again = verifier
            .refresh_observed(&bytes, now + 60_000, |check| {
                repeated.push((check.step, check.reference.map(str::to_owned), check.cached));
            })
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(
            repeated,
            full.iter()
                .map(|(step, reference)| (*step, reference.clone(), true))
                .collect::<Vec<_>>()
        );

        // A clock behind the verification repeats it completely.
        let earlier = verifier.refresh(&bytes, now - 1).unwrap();
        assert!(!Arc::ptr_eq(&first, &earlier));
        assert!(Arc::ptr_eq(
            &earlier,
            &verifier.refresh(&bytes, now).unwrap()
        ));

        // Other bytes for the same document verify completely.
        let reformatted = serde_json::to_vec_pretty(&evidence).unwrap();
        let other = verifier.refresh(&reformatted, now).unwrap();
        assert!(!Arc::ptr_eq(&earlier, &other));
        assert_eq!(other.evidence_sha256(), first.evidence_sha256());

        // A repeat fails at the root deadline exactly as a complete verification does.
        let deadline = first.evidence().valid_until(now).unwrap();
        for bytes in [&reformatted, &bytes] {
            assert!(matches!(
                verifier.refresh(bytes, deadline),
                Err(Error::Authority(authority::Error::Expired))
            ));
        }
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &other));
        assert!(Arc::ptr_eq(
            &other,
            &verifier.refresh(&reformatted, deadline - 1).unwrap()
        ));

        // A root decision learned since, even from a delivery that fails, rejects the repeat.
        let rotated: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-rotated-v1.json"
        ))
        .unwrap();
        let mut partial = rotated;
        partial["document"]["revision"] = json!(99);
        assert!(verifier.refresh(&encode(&partial), now).is_err());
        assert!(matches!(
            verifier.refresh(&reformatted, now),
            Err(Error::Authority(authority::Error::Rollback))
        ));
    }

    #[test]
    fn vendor_revocation_learned_since_a_delivery_repeats_its_complete_verification() {
        let (mut verifier, evidence, now) = fixture();
        let bytes = encode(&evidence);
        let first = verifier.refresh(&bytes, now).unwrap();
        assert!(Arc::ptr_eq(&first, &verifier.refresh(&bytes, now).unwrap()));
        // Another product's AMD CRL is learned even though the document that carries it is
        // incomplete.
        let crl = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sev-snp/amd-kds/genoa.crl"
        ))
        .unwrap();
        let mut document = evidence["document"].clone();
        document["platforms"]["sev_snp"]["vendor_collateral"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "ca_product_name": "Genoa",
                "collateral_type": "crl",
                "der_base64url": URL_SAFE_NO_PAD.encode(crl)
            }));
        let learned = verifier.revocations.changes();
        assert!(verifier.check_unsigned(&encode(&document), now).is_err());
        assert_eq!(verifier.revocations.changes(), learned + 1);
        let second = verifier.refresh(&bytes, now).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(
            &second,
            &verifier.refresh(&bytes, now).unwrap()
        ));
        // Observing the same CRL again changes nothing.
        assert!(verifier.check_unsigned(&encode(&document), now).is_err());
        assert_eq!(verifier.revocations.changes(), learned + 1);
    }

    #[test]
    fn generated_evidence_verifies_and_synthetic_boots_never_gain_hardware_trust() {
        let (mut verifier, evidence, now) = fixture();
        let snapshot = verifier.refresh(&encode(&evidence), now).unwrap();
        assert_eq!(snapshot.gateways.len(), 1);
        assert_eq!(snapshot.catalogs.len(), 2);

        let synthetic: Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/node-boot-v1.json"))
                .unwrap();
        let mut record = synthetic["record"].clone();
        record["gateway_release_id"] = json!(gateway_id(&evidence));
        record["report_data"]["environment"] = json!("staging");
        let challenge: [u8; 32] = hex::decode(
            record["report_data"]["registration_challenge"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let document = crate::canonical_json(&record).unwrap();
        assert!(matches!(
            snapshot.verify_registration(document.as_bytes(), &challenge, now),
            Err(Error::Attestation(_) | Error::MissingCollateral)
        ));
        assert!(
            snapshot
                .verify_logged_boot(document.as_bytes(), b"{}", now)
                .is_err()
        );
        let certificate: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/native-certificate-v1.json"
        ))
        .unwrap();
        let der = URL_SAFE_NO_PAD
            .decode(certificate["certificate"].as_str().unwrap())
            .unwrap();
        assert!(
            snapshot
                .verify_native_certificate(&der, challenge, now)
                .is_err()
        );
    }

    #[test]
    fn altered_candidate_never_replaces_an_accepted_snapshot_and_withdrawal_is_signed() {
        let (mut verifier, evidence, now) = fixture();
        let first = verifier.refresh(&encode(&evidence), now).unwrap();
        for pointer in [
            "/document/gateways",
            "/document/catalogs",
            "/document/gateways/0/provenance",
            "/document/keys/inclusion",
            "/signature",
            "/inclusion",
        ] {
            let mut bad = evidence.clone();
            *bad.pointer_mut(pointer).unwrap() = json!([]);
            assert!(
                verifier.refresh(&encode(&bad), now).is_err(),
                "accepted {pointer}"
            );
            assert!(Arc::ptr_eq(verifier.current().unwrap(), &first));
        }
        let withdrawal = revised(&evidence, 2, |document| document["gateways"] = json!([]));
        let withdrawn = verifier.refresh(&encode(&withdrawal), now).unwrap();
        assert!(withdrawn.gateways.is_empty());
        assert!(matches!(
            verifier.refresh(&encode(&evidence), now),
            Err(Error::Authority(authority::Error::Rollback))
        ));
        // The request's retained immutable context remains available after a live withdrawal.
        assert_eq!(first.gateways.len(), 1);
    }

    #[test]
    fn unsigned_candidates_are_checked_like_deliveries_but_never_installed() {
        let (mut verifier, evidence, now) = fixture();
        let unsigned = verifier
            .check_unsigned(&encode(&evidence["document"]), now)
            .unwrap();
        let summary = unsigned.summary();
        assert!(summary["signature"].is_null() && summary["logged_at_unix_ms"].is_null());
        assert!(summary["key_manifest_logged_at_unix_ms"].is_i64());
        assert!(verifier.current().is_none());
        let current = verifier.refresh(&encode(&evidence), now).unwrap();
        // Publishers check each candidate against the current revision before signing it.
        let mut conflicting = evidence["document"].clone();
        conflicting["gateways"] = json!([]);
        assert!(matches!(
            verifier.check_unsigned(&encode(&conflicting), now),
            Err(Error::Authority(authority::Error::Equivocation))
        ));
        conflicting["revision"] = json!(2);
        let next = verifier.check_unsigned(&encode(&conflicting), now).unwrap();
        assert!(next.gateways.is_empty());
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &current));
    }

    #[test]
    fn documents_in_another_version_of_their_format_fail_before_any_other_check() {
        let (mut verifier, evidence, now) = fixture();
        for (pointer, schema, code) in [
            ("/document/schema", "stogas.evidence.v2", "newer_format"),
            ("/document/schema", "other", "invalid_evidence"),
            (
                "/document/keys/document/schema",
                "stogas.keys.v2",
                "newer_format",
            ),
            (
                "/document/gateways/0/document/schema",
                "stogas.gateway.release.v2",
                "newer_format",
            ),
            (
                "/document/gateways/0/document/platforms/sev_snp/launch_policies/schema",
                "stogas.snp-launch-policies.v2",
                "newer_format",
            ),
            (
                "/document/catalogs/1/document/schema",
                "stogas.catalog.release.v2",
                "newer_format",
            ),
        ] {
            let mut changed = evidence.clone();
            *changed.pointer_mut(pointer).unwrap() = json!(schema);
            // The changed document no longer matches its signature, which is checked later.
            let error = verifier.refresh(&encode(&changed), now).unwrap_err();
            assert_eq!(error.code(), code, "{pointer}");
            let unsigned = verifier.check_unsigned(&encode(&changed["document"]), now);
            assert_eq!(unsigned.unwrap_err().code(), code, "{pointer}");
            let archived = verifier.verify_evidence_archive(&encode(&changed), now);
            assert_eq!(archived.unwrap_err().code(), code, "{pointer}");
        }
        assert!(verifier.current().is_none());
    }

    #[test]
    fn signed_onion_addresses_are_checked_and_reported() {
        let (verifier, evidence, now) = fixture();
        let address = |seed| crate::tests::onion_address([seed; 32], 3);
        let services = json!({ "api": address(1), "app": address(2), "website": address(3) });
        let steps = |services: Option<&Value>| -> Result<Vec<VerificationStep>, Error> {
            let mut document = evidence["document"].clone();
            if let Some(services) = services {
                document["onion_services"] = services.clone();
            }
            let (keys, sigstore) = verifier.observe(&document, now, &mut |_, _, _| {})?;
            let document = serde_json::from_value(document).map_err(invalid)?;
            let candidate = verifier.authority.check(keys, document, sigstore, now)?;
            let mut steps = Vec::new();
            let snapshot =
                verifier.verify_snapshot(candidate, now, &mut |step, _, _| steps.push(step))?;
            assert_eq!(
                snapshot.summary()["document"].get("onion_services"),
                services
            );
            Ok(steps)
        };
        assert!(
            !steps(None)
                .unwrap()
                .contains(&VerificationStep::OnionServices)
        );
        let reported = steps(Some(&services)).unwrap();
        let position = |step| reported.iter().position(|reported| *reported == step);
        assert!(
            position(VerificationStep::OnionServices)
                > position(VerificationStep::VendorCollateral)
        );
        for (field, value) in [
            ("api", json!("expyuzz4wqqyqhjn.onion")),
            ("app", json!(address(2).to_uppercase())),
            ("website", json!(crate::tests::onion_address([3; 32], 2))),
            ("status", json!("online")),
        ] {
            let mut invalid = services.clone();
            invalid[field] = value;
            assert!(steps(Some(&invalid)).is_err(), "accepted {field}");
        }
        let mut missing = services;
        missing.as_object_mut().unwrap().remove("website");
        assert!(steps(Some(&missing)).is_err());
    }

    #[test]
    fn edits_and_unsigned_extensions_do_not_grant_authority() {
        let (mut verifier, evidence, now) = fixture();
        for pointer in [
            "/document/gateways/0/document/sequence",
            "/document/platforms/sev_snp/hardware_policies/0/cpuid_family",
            "/document/revision",
        ] {
            let mut bad = evidence.clone();
            *bad.pointer_mut(pointer).unwrap() = json!(99);
            assert!(verifier.refresh(&encode(&bad), now).is_err());
        }
        for (field, value) in [
            ("gateways", json!([])),
            ("nodes", json!([])),
            ("sequence", json!(99)),
            ("node_id", json!("attacker-controlled")),
        ] {
            let mut bad = evidence.clone();
            bad[field] = value;
            assert!(
                verifier.refresh(&encode(&bad), now).is_err(),
                "accepted unsigned {field}"
            );
        }
        assert!(verifier.current().is_none());
    }

    #[test]
    fn logged_root_retirement_survives_partial_delivery_and_rotation_preserves_release_identity() {
        let (mut verifier, evidence, now) = fixture();
        let first = verifier.refresh(&encode(&evidence), now).unwrap();
        let next: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-session-rotated-v1.json"
        ))
        .unwrap();
        let mut partial = next.clone();
        partial["document"]["revision"] = json!(99);
        assert!(verifier.refresh(&encode(&partial), now).is_err());
        assert!(Arc::ptr_eq(verifier.current().unwrap(), &first));
        assert!(matches!(
            first.require_current_keys(),
            Err(Error::Authority(authority::Error::Rollback))
        ));
        assert!(matches!(
            verifier.refresh(&encode(&evidence), now),
            Err(Error::Authority(authority::Error::Rollback))
        ));
        let second = verifier.refresh(&encode(&next), now).unwrap();
        second.require_current_keys().unwrap();
        assert!(first.gateways.keys().eq(second.gateways.keys()));
        assert!(first.catalogs.keys().eq(second.catalogs.keys()));
        let id = gateway_id(&next);
        assert!(second.compatible_catalog(&id).is_some());
        assert_eq!(
            first.gateway(&id).unwrap().release_manifest_sha256,
            second.gateway(&id).unwrap().release_manifest_sha256
        );
        // Already-running requests retain their original evidence; new work uses the current set.
        assert_eq!(
            first.evidence().keys().active_key.key_id,
            "stogas-fixture-online-20260920"
        );
    }

    #[test]
    fn catalog_selection_needs_each_release_to_meet_the_minimum_of_the_other() {
        let (mut verifier, evidence, now) = fixture();
        let snapshot = verifier.refresh(&encode(&evidence), now).unwrap();
        drop(verifier);
        let mut snapshot = Arc::try_unwrap(snapshot).unwrap();
        let id = gateway_id(&evidence);
        let sequences: Vec<u64> = snapshot
            .catalogs
            .values()
            .map(|entry| entry.value.sequence)
            .collect();
        let (oldest, newest) = (
            *sequences.iter().min().unwrap(),
            *sequences.iter().max().unwrap(),
        );
        assert!(oldest < newest);
        let selected = |snapshot: &Snapshot| {
            snapshot
                .compatible_catalog(&id)
                .map(|(_, catalog)| catalog.sequence)
        };
        let set_minimum = |snapshot: &mut Snapshot, minimum| {
            Arc::make_mut(&mut snapshot.gateways.get_mut(&id).unwrap().value)
                .minimum_catalog_sequence = minimum;
        };
        assert_eq!(selected(&snapshot), Some(newest));
        set_minimum(&mut snapshot, newest + 1);
        assert_eq!(selected(&snapshot), None);
        // A gateway that reads only the newest catalog gets no older one when the newest needs a
        // newer gateway.
        set_minimum(&mut snapshot, newest);
        let gateway_sequence = snapshot.gateway(&id).unwrap().sequence;
        for entry in snapshot.catalogs.values_mut() {
            if entry.value.sequence == newest {
                Arc::make_mut(&mut entry.value).minimum_gateway_sequence = gateway_sequence + 1;
            }
        }
        assert_eq!(selected(&snapshot), None);
        set_minimum(&mut snapshot, oldest);
        assert_eq!(selected(&snapshot), Some(oldest));
    }

    fn registered_report() -> Vec<u8> {
        let registration: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/hardware-registration-v1.json"
        ))
        .unwrap();
        URL_SAFE_NO_PAD
            .decode(registration["boot"]["report"].as_str().unwrap())
            .unwrap()
    }

    #[test]
    fn expired_collateral_remains_a_local_platform_failure_not_a_withdrawal() {
        let (mut verifier, evidence, now) = fixture();
        let report = registered_report();
        let chip = hex::encode(&report[0x1a0..0x1e0]);
        let tcb = hex::encode(&report[0x180..0x188]);
        let snapshot = verifier.refresh(&encode(&evidence), now).unwrap();
        let expiry = snapshot
            .collateral_validity(&chip, &tcb, now)
            .unwrap()
            .not_after_unix_ms;
        assert!(matches!(
            snapshot.collateral_validity(&chip, &tcb, expiry),
            Err(Error::CollateralExpired)
        ));
        assert!(
            snapshot
                .collateral_summary(now)
                .iter()
                .all(|row| row["error"].is_null()
                    && row["not_before_unix_ms"].as_i64().unwrap() <= now
                    && row["not_after_unix_ms"].as_i64().unwrap() > now)
        );
        // Expired vendor collateral blocks only that platform, never the signed evidence.
        let refreshed = verifier.refresh(&encode(&evidence), expiry).unwrap();
        assert!(matches!(
            refreshed.collateral_validity(&chip, &tcb, expiry),
            Err(Error::CollateralExpired)
        ));
        assert!(
            refreshed
                .collateral_summary(expiry)
                .iter()
                .any(|row| row["error"] == "expired_collateral"
                    && row.get("not_after_unix_ms").is_none())
        );
        assert_eq!(refreshed.gateways.len(), 1);
        // An expired CRL does not make the chip certificate itself due for renewal.
        assert!(
            refreshed
                .vcek_validity(&chip, &tcb)
                .unwrap()
                .not_after_unix_ms
                > expiry
        );
    }

    #[test]
    fn a_platform_is_accepted_while_a_policy_names_its_chip_at_its_tcb() {
        let (verifier, evidence, now) = fixture();
        let report = registered_report();
        let chip = hex::encode(&report[0x1a0..0x1e0]);
        let tcb = hex::encode(&report[0x180..0x188]);
        let accepted = |edit: &dyn Fn(&mut Value)| {
            let mut document = evidence["document"].clone();
            edit(&mut document["platforms"]["sev_snp"]["hardware_policies"][0]);
            verifier
                .check_unsigned(&encode(&document), now)
                .unwrap()
                .accepts_platform(&chip, &tcb)
                .unwrap()
        };
        assert!(accepted(&|_| {}));
        assert!(accepted(&|policy| {
            let chips = policy["chip_ids"].as_array_mut().unwrap();
            chips.insert(0, json!("0".repeat(128)));
        }));
        assert!(!accepted(
            &|policy| policy["chip_ids"] = json!(["0".repeat(128)])
        ));
        for component in ["bootloader", "tee", "snp", "microcode"] {
            assert!(
                !accepted(&|policy| policy["minimum_tcb"][component] = json!(u8::MAX)),
                "{component}"
            );
        }

        let snapshot = verifier
            .check_unsigned(&encode(&evidence["document"]), now)
            .unwrap();
        for (chip, tcb) in [("0".repeat(128), tcb.clone()), (chip, "0".repeat(16))] {
            assert!(matches!(
                snapshot.accepts_platform(&chip, &tcb),
                Err(Error::MissingCollateral)
            ));
        }
    }

    #[test]
    fn genuine_snp_report_requires_current_evidence_binding_and_complete_hardware_appraisal() {
        let (mut verifier, evidence, now) = fixture();
        let report = registered_report();
        let expected: [u8; 64] = report[0x50..0x90].try_into().unwrap();
        let release_id = gateway_id(&evidence);
        let snapshot = verifier.refresh(&encode(&evidence), now).unwrap();
        // Historical report appraisal, not a claim that this fixture establishes a fresh session.
        let session = snapshot
            .verify_snp_report(&report, &expected, &release_id, now)
            .unwrap();
        assert_eq!(session.report_id().as_slice(), &report[0x140..0x160]);
        assert_eq!(
            session.node_id(),
            crate::attestation::snp_node_id(session.report_id())
        );
        assert_eq!(session.chip_id(), hex::encode(&report[0x1a0..0x1e0]));
        assert_eq!(session.reported_tcb(), hex::encode(&report[0x180..0x188]));
        assert!(matches!(
            snapshot.verify_snp_report(
                &report,
                &expected,
                &release_id,
                session.validity().not_after_unix_ms
            ),
            Err(Error::CollateralExpired)
        ));
        assert!(matches!(
            snapshot.verify_snp_report(&report, &expected, &"ff".repeat(32), now),
            Err(Error::Authority(authority::Error::NotApproved("gateway")))
        ));
        let mut wrong_binding = expected;
        wrong_binding[0] ^= 1;
        assert!(
            snapshot
                .verify_snp_report(&report, &wrong_binding, &release_id, now)
                .is_err()
        );
        for vmpl in [1_u32, 2, 3, u32::MAX] {
            let mut altered = report.clone();
            altered[0x30..0x34].copy_from_slice(&vmpl.to_le_bytes());
            assert!(
                snapshot
                    .verify_snp_report(&altered, &expected, &release_id, now)
                    .is_err(),
                "accepted VMPL {vmpl}"
            );
        }
        // Measurement, launch flags, instance ID, chip/TCB, mitigations, reserved bytes and
        // signature must all remain authenticated, including fields outside report_data.
        for offset in [
            0, 8, 0x10, 0x20, 0x34, 0x38, 0x40, 0x48, 0x4c, 0x50, 0x90, 0xc0, 0xe0, 0x110, 0x140,
            0x160, 0x180, 0x188, 0x1a0, 0x1e0, 0x1f0, 0x1f8, 0x200, 0x208, 0x2a0, 0x2d0, 0x2e8,
            0x318, 0x330,
        ] {
            let mut altered = report.clone();
            altered[offset] ^= 1;
            assert!(
                snapshot
                    .verify_snp_report(&altered, &expected, &release_id, now)
                    .is_err(),
                "accepted report mutation at {offset:x}"
            );
        }
        for size in [0, 0x140, 0x49f, 0x4a1] {
            let mut altered = report.clone();
            altered.resize(size, 0);
            assert!(
                snapshot
                    .verify_snp_report(&altered, &expected, &release_id, now)
                    .is_err()
            );
        }
        let withdrawal = revised(&evidence, 2, |document| document["gateways"] = json!([]));
        let withdrawn = verifier.refresh(&encode(&withdrawal), now).unwrap();
        assert!(matches!(
            withdrawn.verify_snp_report(&report, &expected, &release_id, now),
            Err(Error::Authority(authority::Error::NotApproved("gateway")))
        ));
    }

    #[test]
    fn a_report_must_also_meet_the_requirements_that_the_caller_adds() {
        let (mut verifier, evidence, now) = fixture();
        let report = registered_report();
        let expected: [u8; 64] = report[0x50..0x90].try_into().unwrap();
        let release_id = gateway_id(&evidence);
        let measurement = hex::encode(&report[0x90..0xc0]);
        let chip = hex::encode(&report[0x1a0..0x1e0]);
        let mut appraise = |requirements: Value| {
            verifier
                .require(serde_json::from_value(requirements).unwrap())
                .unwrap();
            // Requirements apply from the next snapshot, so the earlier one is gone.
            assert!(verifier.current().is_none());
            verifier
                .refresh(&encode(&evidence), now)
                .unwrap()
                .verify_snp_report(&report, &expected, &release_id, now)
                .map(drop)
        };
        appraise(json!({
            "measurements": [measurement],
            "platforms": [{ "chip_ids": [chip], "permit_provisional_firmware": true }],
        }))
        .unwrap();
        for unmet in [
            json!({ "measurements": ["00".repeat(48)] }),
            json!({ "minimum_guest_svn": u32::MAX }),
            json!({ "platforms": [{ "chip_ids": ["00".repeat(64)] }] }),
            json!({ "signers": ["vlek"] }),
        ] {
            let error = appraise(unmet.clone()).unwrap_err();
            assert!(
                matches!(&error, Error::Attestation(reason)
                    if reason.contains("does not meet your requirements")),
                "{unmet}: {error}"
            );
        }
        // Each connection's protocol and collateral fix the first two, and no report meets the
        // third.
        for fixed in [
            json!({ "report_data": "00".repeat(64) }),
            json!({ "require_crl": true }),
            json!({ "signers": ["none"] }),
        ] {
            let error = verifier
                .require(serde_json::from_value(fixed).unwrap())
                .unwrap_err();
            assert_eq!(error.code(), "invalid_requirements");
        }
    }
}
