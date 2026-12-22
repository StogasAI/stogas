use super::*;
use crate::receipt::{Side, canonical::commitment};
use serde_json::Value;
use sha2::Digest as _;

fn fixture() -> (super::super::Verifier, Value, Vec<u8>, [u8; 32], i64) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-session-v1.json"
    ))
    .unwrap();
    let verifier = super::super::Verifier::new(
        crate::authority::Environment::Staging,
        serde_json::from_value(fixture["root"].clone()).unwrap(),
    )
    .unwrap();
    let certificate = URL_SAFE_NO_PAD
        .decode(fixture["certificate"].as_str().unwrap())
        .unwrap();
    let challenge = hex::decode(fixture["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let now = fixture["verified_at_ms"].as_i64().unwrap();
    (
        verifier,
        fixture["evidence"].clone(),
        certificate,
        challenge,
        now,
    )
}

const fn hardware_policies(
    document: &mut crate::authority::EvidenceDocument,
) -> &mut Vec<crate::AmdSevSnpPolicy> {
    &mut document
        .platforms
        .sev_snp
        .as_mut()
        .unwrap()
        .hardware_policies
}

/// Appraise with already authenticated evidence whose hardware policies a test changed.
fn install(snapshot: &mut Snapshot, evidence: crate::authority::VerifiedEvidence) {
    snapshot.platforms = evidence.verify_hardware_policies().unwrap();
    snapshot.evidence = evidence;
}

#[test]
fn genuine_registration_binds_csr_possession_to_the_quoted_key() {
    let (mut verifier, evidence, _, _, _) = fixture();
    let registration: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-registration-v1.json"
    ))
    .unwrap();
    let now = registration["verified_at_ms"].as_i64().unwrap();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let document = crate::canonical_json(&registration["boot"]).unwrap();
    let challenge = hex::decode(
        registration["boot"]["report_data"]["registration_challenge"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let boot = snapshot
        .verify_registration(document.as_bytes(), &challenge, now)
        .unwrap();
    let csr = URL_SAFE_NO_PAD
        .decode(registration["csr_der"].as_str().unwrap())
        .unwrap();
    boot.verify_csr(&csr).unwrap();
    assert_eq!(
        serde_json::to_value(boot.registered_facts()).unwrap(),
        registration["policy_facts"]
    );
    snapshot
        .appraise_registered_boot(&boot.registered_facts(), now)
        .unwrap();
    let mut corrupted = csr;
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(boot.verify_csr(&corrupted).is_err());
    let csr_vectors: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/boot-csr-v1.json"
    ))
    .unwrap();
    for name in ["prod", "extra_san", "extra_subject"] {
        let other = URL_SAFE_NO_PAD
            .decode(csr_vectors["requests"][name].as_str().unwrap())
            .unwrap();
        assert!(boot.verify_csr(&other).is_err());
    }
}

#[test]
fn registered_facts_recheck_current_policy_collateral_and_release_membership() {
    let (mut verifier, evidence, _, _, now) = fixture();
    let registration: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-registration-v1.json"
    ))
    .unwrap();
    let facts: super::super::boot::RegisteredBootFacts =
        serde_json::from_value(registration["policy_facts"].clone()).unwrap();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    snapshot.appraise_registered_boot(&facts, now).unwrap();
    let validity = snapshot
        .collateral_validity(
            &facts.chip_id,
            &hex::encode(facts.hardware.reported_tcb.to_bytes()),
            now,
        )
        .unwrap();
    assert!(matches!(
        snapshot.appraise_registered_boot(&facts, validity.not_after_unix_ms),
        Err(Error::CollateralExpired)
    ));
    let mut unknown = facts.clone();
    unknown.gateway_release_id = "ff".repeat(32);
    assert!(matches!(
        snapshot.appraise_registered_boot(&unknown, now),
        Err(Error::Authority(crate::authority::Error::NotApproved(
            "gateway"
        )))
    ));
    unknown = facts.clone();
    unknown.chip_id = "ff".repeat(64);
    assert!(snapshot.appraise_registered_boot(&unknown, now).is_err());
    // Signature tests own acquisition. Here an already authenticated stricter
    // policy must appraise the retained facts through the same hardware engine.
    drop(verifier);
    let mut snapshot = std::sync::Arc::try_unwrap(snapshot)
        .unwrap_or_else(|_| panic!("exclusive fixture snapshot"));
    let original = snapshot.evidence.clone();
    install(
        &mut snapshot,
        original.clone().edited(|document| {
            hardware_policies(document)[0].minimum_tcb.snp = 255;
        }),
    );
    assert!(snapshot.appraise_registered_boot(&facts, now).is_err());
    install(
        &mut snapshot,
        original.clone().edited(|document| {
            hardware_policies(document)[0].required_current_mitigation_mask =
                "0xffffffffffffffff".into();
        }),
    );
    assert!(snapshot.appraise_registered_boot(&facts, now).is_err());
    install(&mut snapshot, original);
    snapshot.appraise_registered_boot(&facts, now).unwrap();
}

#[test]
fn hardware_alternatives_apply_to_quotes_registered_facts_and_fresh_sessions() {
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let registration: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-registration-v1.json"
    ))
    .unwrap();
    let facts: super::super::boot::RegisteredBootFacts =
        serde_json::from_value(registration["policy_facts"].clone()).unwrap();
    let document = crate::canonical_json(&registration["boot"]).unwrap();
    let digest = sha2::Sha256::digest(document.as_bytes()).into();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    // Acquisition/signature tests own policy authenticity. Exercise the complete
    // appraisal paths with genuine hardware evidence and validated alternatives.
    drop(verifier);
    let mut snapshot = std::sync::Arc::try_unwrap(snapshot).ok().unwrap();
    let original = snapshot.evidence.clone();
    let alternatives = |policies: Vec<crate::AmdSevSnpPolicy>| {
        original.clone().edited(|document| {
            *hardware_policies(document) = policies;
        })
    };
    let policy = hardware_policies(&mut original.document().clone())[0].clone();
    let mut smt_on = policy.clone();
    smt_on.required_platform_info_mask = "0x0000000000000025".into();
    let mut smt_off = policy;
    smt_off.forbidden_platform_info_mask = "0x0000000000000001".into();
    install(
        &mut snapshot,
        alternatives(vec![smt_on.clone(), smt_off.clone()]),
    );
    snapshot
        .verify_registered_boot(document.as_bytes(), &digest, now)
        .unwrap();
    snapshot.appraise_registered_boot(&facts, now).unwrap();
    snapshot
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();

    // Retiring the SMT-on alternative immediately rejects that configuration in
    // all three paths. Another chip's matching configuration grants no permission.
    smt_on.chip_ids = vec!["ff".repeat(64)];
    install(&mut snapshot, alternatives(vec![smt_off, smt_on]));
    assert!(
        snapshot
            .verify_registered_boot(document.as_bytes(), &digest, now)
            .is_err()
    );
    assert!(snapshot.appraise_registered_boot(&facts, now).is_err());
    assert!(
        snapshot
            .verify_native_certificate(&certificate, challenge, now)
            .is_err()
    );
}

#[test]
fn registered_boot_reappraisal_requires_its_digest_and_an_approved_release() {
    use sha2::{Digest as _, Sha256};
    let (mut verifier, evidence, _, _, _) = fixture();
    let registration: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-registration-v1.json"
    ))
    .unwrap();
    let now = registration["verified_at_ms"].as_i64().unwrap();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    // The genuine SNP report must still satisfy today's policy, and the registered
    // document cannot change.
    let mut boot = registration["boot"].clone();
    let document = crate::canonical_json(&boot).unwrap();
    let registered_digest = Sha256::digest(document.as_bytes()).into();
    let challenge = hex::decode(
        boot["report_data"]["registration_challenge"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    snapshot
        .verify_registration(document.as_bytes(), &challenge, now)
        .unwrap();
    let retained = snapshot
        .verify_registered_boot(document.as_bytes(), &registered_digest, now)
        .unwrap();
    retained
        .verify_csr(
            &URL_SAFE_NO_PAD
                .decode(registration["csr_der"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
    assert!(
        snapshot
            .verify_registered_boot(document.as_bytes(), &[0; 32], now)
            .is_err()
    );
    assert!(matches!(
        snapshot.verify_registered_boot(
            document.as_bytes(),
            &registered_digest,
            retained.hardware().validity().not_after_unix_ms
        ),
        Err(Error::CollateralExpired)
    ));
    boot["gateway_release_id"] = serde_json::json!("cd".repeat(32));
    let unapproved = crate::canonical_json(&boot).unwrap();
    assert!(
        snapshot
            .verify_registration(unapproved.as_bytes(), &challenge, now)
            .is_err()
    );
    assert!(
        snapshot
            .verify_registered_boot(
                unapproved.as_bytes(),
                &Sha256::digest(unapproved.as_bytes()).into(),
                now
            )
            .is_err()
    );
}

#[test]
fn genuine_hardware_boot_and_fresh_native_evidence_verify_as_one_guest() {
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let peer = snapshot
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    assert_eq!(snapshot.check_session(&peer, now).unwrap(), peer.validity());
    assert!(
        snapshot
            .check_session(&peer, peer.validity().not_before_unix_ms - 1)
            .is_err()
    );
    assert!(matches!(
        snapshot.check_session(&peer, peer.validity().not_after_unix_ms),
        Err(Error::CollateralExpired)
    ));
    let parsed = ParsedNativeCertificate::parse(&certificate).unwrap();
    let boot = peer.boot();
    let expected_challenge: [u8; 32] =
        hex::decode(&boot.record().report_data.registration_challenge)
            .unwrap()
            .try_into()
            .unwrap();
    let registration = snapshot
        .verify_registration(parsed.evidence.boot_document, &expected_challenge, now)
        .unwrap();
    assert_eq!(registration.hardware().node_id(), boot.hardware().node_id());
    assert_eq!(registration.document_sha256(), boot.document_sha256());
    assert!(boot.logged_at_unix_ms() <= now);
    assert_eq!(peer.validity(), boot.hardware().validity());
    assert!(
        snapshot
            .verify_registration(parsed.evidence.boot_document, &[0; 32], now)
            .is_err()
    );
    assert!(
        snapshot
            .verify_native_certificate(&certificate, [0; 32], now)
            .is_err()
    );
    assert!(
        snapshot
            .verify_native_certificate(&certificate, challenge, now + 360_000)
            .is_err()
    );
    // A fresh connection needs a valid certificate; an already-established channel does not
    // repeat that handshake just because its short-lived certificate subsequently expires.
    let retained = snapshot.reappraise_session(&peer, now + 360_000).unwrap();
    assert!(Arc::ptr_eq(&retained.artifacts, &peer.artifacts));
    snapshot.check_session(&retained, now + 360_000).unwrap();
    let mut damaged = parsed.evidence.boot_inclusion.to_vec();
    damaged[0] ^= 1;
    assert!(
        snapshot
            .verify_logged_boot(parsed.evidence.boot_document, &damaged, now)
            .is_err()
    );
}

#[test]
fn a_gateway_on_another_platform_asks_for_a_newer_version() {
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    // The first place that names a platform is the session evidence's own.
    let name = b"sev_snp";
    let place = certificate
        .windows(name.len())
        .position(|window| window == name)
        .unwrap();
    let with = |name: &[u8]| {
        let mut changed = certificate.clone();
        changed[place..place + name.len()].copy_from_slice(name);
        snapshot
            .verify_native_certificate(&changed, challenge, now)
            .unwrap_err()
    };
    assert_eq!(with(b"tdx_1_5").code(), "newer_format");
    assert_eq!(with(b"SEV_SNP").code(), "invalid_attestation");
}

#[test]
fn a_quote_needs_its_platform_in_the_release_and_in_the_evidence() {
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let peer = snapshot
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    let id = peer.boot().record().gateway_release_id.clone();
    drop((verifier, peer));
    let mut snapshot = Arc::try_unwrap(snapshot).ok().unwrap();
    let refused = |snapshot: &Snapshot| {
        snapshot
            .verify_native_certificate(&certificate, challenge, now)
            .unwrap_err()
            .to_string()
    };
    let signed = snapshot.evidence.clone();
    let elsewhere = signed.clone().edited(|document| {
        let sev_snp = document.platforms.sev_snp.take().unwrap();
        let part = serde_json::to_value(sev_snp).unwrap();
        document.platforms.others.insert("tdx".into(), part);
    });
    install(&mut snapshot, elsewhere);
    assert!(refused(&snapshot).contains("no platform rule names this platform"));
    install(&mut snapshot, signed);
    snapshot
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    let release = snapshot.gateways.get_mut(&id).unwrap();
    Arc::get_mut(&mut release.value).unwrap().platforms.sev_snp = None;
    assert!(refused(&snapshot).contains("the gateway release has no AMD SEV-SNP launch"));
}

#[test]
fn online_key_rotation_keeps_the_same_hardware_boot_and_release_verifiable() {
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let before = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let original = before
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    let after = verifier
        .refresh(
            include_bytes!("../../../../../tests/fixtures/hardware-session-rotated-v1.json"),
            now,
        )
        .unwrap();
    assert!(before.require_current_keys().is_err());
    assert!(before.check_session(&original, now).is_err());
    assert!(after.check_session(&original, now).is_err());
    let updated = after.reappraise_session(&original, now).unwrap();
    after.check_session(&updated, now).unwrap();
    assert!(Arc::ptr_eq(&original.artifacts, &updated.artifacts));
    assert_eq!(
        original.boot().document_sha256(),
        updated.boot().document_sha256()
    );
    assert_eq!(
        original.boot().hardware().node_id(),
        updated.boot().hardware().node_id()
    );
    assert_eq!(
        original.boot().record().gateway_release_id,
        updated.boot().record().gateway_release_id
    );

    let pruning: Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/key-omission-v1.json"
    ))
    .unwrap();
    let bytes = serde_json::to_vec(&pruning["evidence"]).unwrap();
    let pruned = verifier.refresh(&bytes, now).unwrap();
    assert_eq!(pruned.evidence().keys().retired_keys, []);
    // Omitting a retired key is a retirement, so it ends the snapshots that still
    // list the key at once, as a change of the active key does. A session of such a
    // snapshot is appraised again, and one whose boot proof the omitted key signed fails.
    assert!(after.require_current_keys().is_err());
    assert!(after.check_session(&updated, now).is_err());
    assert!(matches!(
        pruned.reappraise_session(&updated, now),
        Err(Error::Authority(crate::authority::Error::InactiveKey))
    ));

    let (mut fresh, historical, _, _, _) = fixture();
    let cold = fresh.refresh(&bytes, now).unwrap();
    let parsed = ParsedNativeCertificate::parse(&certificate).unwrap();
    // The verifier accepts the new manifest without knowing fleet membership.
    // Operators must remove boots still depending on an omitted public key.
    assert!(matches!(
        cold.verify_logged_boot(
            parsed.evidence.boot_document,
            parsed.evidence.boot_inclusion,
            now
        ),
        Err(Error::Authority(crate::authority::Error::InactiveKey))
    ));
    let proof: Value = serde_json::from_slice(parsed.evidence.boot_inclusion).unwrap();
    let archive = serde_json::json!({
        "document": {
            "schema": "stogas.node-registration.v1",
            "boot": serde_json::from_slice::<Value>(parsed.evidence.boot_document).unwrap(),
            "evidence_sha256": proof["evidence_sha256"]
        },
        "signature": proof["signature"],
        "inclusion": proof["inclusion"]
    });
    let historical_bytes = serde_json::to_vec(&historical).unwrap();
    let archived = fresh
        .verify_boot_archive(
            &serde_json::to_vec(&archive).unwrap(),
            &historical_bytes,
            now,
        )
        .unwrap();
    assert_eq!(
        archived.document_sha256(),
        original.boot().document_sha256()
    );
    cold.require_current_keys().unwrap();
    assert!(fresh.refresh(&historical_bytes, now).is_err());
}

#[test]
fn learned_release_withdrawal_blocks_warm_reappraisal_but_keeps_owned_request_evidence() {
    use crate::signing::SigningKey;
    use serde_json::json;
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let original = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let session = original
        .verify_native_certificate(&certificate, challenge, now)
        .unwrap();
    let mut document = evidence["document"].clone();
    document["revision"] = json!(document["revision"].as_u64().unwrap() + 1);
    document["gateways"] = json!([]);
    let withdrawal = super::super::tests::logged_evidence(&document);
    let current = verifier
        .refresh(&serde_json::to_vec(&withdrawal).unwrap(), now)
        .unwrap();
    assert!(matches!(
        current.reappraise_session(&session, now),
        Err(Error::Authority(crate::authority::Error::NotApproved(
            "gateway"
        )))
    ));
    assert!(current.check_session(&session, now).is_err());
    assert!(
        original
            .gateway(&session.boot().record().gateway_release_id)
            .is_some()
    );
    assert!(!session.artifacts.boot_document.is_empty());
    // An evidence update must not replace the retained identity of an admitted request.
    let (request, response) = ([1; 64], [2; 64]);
    let salts = crate::receipt::Salts {
        request: Some(hex::encode([3; 32])),
        response: Some(hex::encode([4; 32])),
    };
    let commitments = [
        commitment(Side::Request, &[3; 32], &request),
        commitment(Side::Response, &[4; 32], &response),
    ];
    let metadata = serde_json::json!({});
    let digest: [u8; 64] = sha2::Sha512::digest(b"{}").into();
    let message = crate::receipt::message(&commitments[0], &commitments[1], &digest);
    let receipt = crate::receipt::Receipt {
        schema: crate::receipt::SCHEMA.into(),
        boot_sha256: hex::encode(session.boot().document_sha256()),
        request_commitment: hex::encode(commitments[0]),
        response_commitment: hex::encode(commitments[1]),
        signature: URL_SAFE_NO_PAD.encode(
            SigningKey::from_secrets(&[42; 32], &[42; 48])
                .unwrap()
                .sign(&message)
                .unwrap(),
        ),
    };
    receipt
        .verify(
            session.boot(),
            Some(&request),
            Some(&response),
            &salts,
            &metadata,
        )
        .unwrap();
}

// AMD signs reports with ECDSA alone, so someone who forges that signature can present any
// report data under a logged boot's chip. Only that boot's key makes the second signature.
#[test]
fn a_session_needs_the_boot_keys_signature_over_its_own_report_data() {
    use crate::signing::{SigningKey, mldsa};
    let (mut verifier, evidence, certificate, challenge, now) = fixture();
    let snapshot = verifier
        .refresh(&serde_json::to_vec(&evidence).unwrap(), now)
        .unwrap();
    let parsed = ParsedNativeCertificate::parse(&certificate).unwrap();
    let report_data: [u8; 64] = parsed.evidence.report[0x50..0x90].try_into().unwrap();
    let length = parsed.evidence.boot_signature.len();
    let offset = certificate
        .windows(length)
        .position(|window| window == parsed.evidence.boot_signature)
        .unwrap();
    let with = |signature: &[u8]| {
        let mut changed = certificate.clone();
        changed[offset..offset + length].copy_from_slice(signature);
        snapshot.verify_native_certificate(&changed, challenge, now)
    };
    let refused = |signature: &[u8]| matches!(with(signature), Err(Error::Attestation(reason)) if reason.contains("boot key"));
    // Signing is randomized and the ECDSA part's length varies by a few bytes, while the
    // certificate has room for the boot's own length alone, so each case signs until it fits.
    let fitting = |sign: &dyn Fn() -> Vec<u8>| {
        loop {
            let signature = sign();
            if signature.len() == length {
                return signature;
            }
        }
    };
    // The probe's public test key: both secrets are bytes of 42.
    let boot_key = SigningKey::from_secrets(&[42; 32], &[42; 48]).unwrap();
    let sign =
        |key: &SigningKey, data: &[u8; 64]| key.sign(&batch_signature_message(data)).unwrap();
    assert!(with(&fitting(&|| sign(&boot_key, &report_data))).is_ok());
    // Either component alone is not enough.
    for index in [0, mldsa::SIGNATURE_BYTES + 6] {
        let mut changed = parsed.evidence.boot_signature.to_vec();
        changed[index] ^= 1;
        assert!(refused(&changed));
    }
    // Another batch of the same boot, another key, and the boot's signature for another purpose.
    let mut other_batch = report_data;
    other_batch[0] ^= 1;
    assert!(refused(&fitting(&|| sign(&boot_key, &other_batch))));
    let other_key = SigningKey::from_secrets(&[43; 32], &[43; 48]).unwrap();
    assert!(refused(&fitting(&|| sign(&other_key, &report_data))));
    assert!(refused(&fitting(&|| boot_key.sign(&report_data).unwrap())));
    let request = crate::evidence::boot::request_message(
        crate::evidence::boot::BootRequestPurpose::Complete,
        peer_node_id(&snapshot, &certificate, challenge, now).as_str(),
        now,
    );
    assert!(refused(&fitting(&|| boot_key.sign(&request).unwrap())));
}

fn peer_node_id(snapshot: &Snapshot, certificate: &[u8], challenge: [u8; 32], now: i64) -> String {
    snapshot
        .verify_native_certificate(certificate, challenge, now)
        .unwrap()
        .boot()
        .hardware()
        .node_id()
        .to_owned()
}
