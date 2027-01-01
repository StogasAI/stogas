use super::{
    super::{
        hardware::{self, Hardware, bytes},
        tests::logged,
    },
    *,
};
use crate::receipt::{Commitments, ResponseDigest};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::Digest as _;

fn registration() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/hardware-registration-v1.json"
    ))
    .unwrap()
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
    let (mut hardware, registration) = (hardware::load(), registration());
    let now = registration["verified_at_ms"].as_i64().unwrap();
    let snapshot = hardware.snapshot();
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
    // The probe's TLS keys are those of the shared requests.
    let request = |kind: &str, name: &str| {
        URL_SAFE_NO_PAD
            .decode(csr_vectors["requests"][kind][name].as_str().unwrap())
            .unwrap()
    };
    boot.verify_csr(&request("ecdsa_p256", "staging")).unwrap();
    for (kind, name) in [
        ("ecdsa_p256", "prod"),
        ("ecdsa_p384", "prod"),
        ("ecdsa_p384", "extra_san"),
        ("ecdsa_p384", "extra_subject"),
    ] {
        assert!(boot.verify_csr(&request(kind, name)).is_err());
    }
}

#[test]
fn registered_facts_recheck_current_policy_collateral_and_release_membership() {
    let mut hardware = hardware::load();
    let now = hardware.now;
    let facts: super::super::boot::RegisteredBootFacts =
        serde_json::from_value(registration()["policy_facts"].clone()).unwrap();
    let snapshot = hardware.snapshot();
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
    unknown.gateway_release_id = "ff".repeat(64);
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
    drop(hardware);
    let mut snapshot = Arc::try_unwrap(snapshot).ok().unwrap();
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
    let (mut hardware, registration) = (hardware::load(), registration());
    let now = hardware.now;
    let facts: super::super::boot::RegisteredBootFacts =
        serde_json::from_value(registration["policy_facts"].clone()).unwrap();
    let document = crate::canonical_json(&registration["boot"]).unwrap();
    let digest = sha2::Sha512::digest(document.as_bytes()).into();
    let snapshot = hardware.snapshot();
    let (channel, archive) = (hardware.channel(), Arc::clone(&hardware.archive));
    // Acquisition/signature tests own policy authenticity. Exercise the complete
    // appraisal paths with genuine hardware evidence and validated alternatives.
    drop(hardware);
    let mut snapshot = Arc::try_unwrap(snapshot).ok().unwrap();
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
    snapshot.verify_session(&channel, &archive, now).unwrap();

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
    assert!(snapshot.verify_session(&channel, &archive, now).is_err());
}

#[test]
fn registered_boot_reappraisal_requires_its_digest_and_an_approved_release() {
    use sha2::{Digest as _, Sha512};
    let (mut hardware, registration) = (hardware::load(), registration());
    let now = registration["verified_at_ms"].as_i64().unwrap();
    let snapshot = hardware.snapshot();
    // The genuine SNP report must still satisfy today's policy, and the registered
    // document cannot change.
    let mut boot = registration["boot"].clone();
    let document = crate::canonical_json(&boot).unwrap();
    let registered_digest = Sha512::digest(document.as_bytes()).into();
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
            .verify_registered_boot(document.as_bytes(), &[0; 64], now)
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
    boot["gateway_release_id"] = serde_json::json!("cd".repeat(64));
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
                &Sha512::digest(unapproved.as_bytes()).into(),
                now
            )
            .is_err()
    );
}

#[test]
fn genuine_hardware_boot_and_fresh_native_evidence_verify_as_one_guest() {
    let mut hardware = hardware::load();
    let now = hardware.now;
    let snapshot = hardware.snapshot();
    let channel = hardware.channel();
    let peer = snapshot
        .verify_session(&channel, &hardware.archive, now)
        .unwrap();
    assert!(peer.covers(&channel));
    // The same bytes, read for another connection.
    assert!(!peer.covers(&hardware.channel()));
    assert_eq!(channel.boot_sha512(), peer.boot().document_sha512());
    assert_eq!(snapshot.check_session(&peer, now).unwrap(), peer.validity());
    // AMD dates its revocation lists at their signature, so a clock may run behind that.
    let slowest = peer.validity().not_before_unix_ms - crate::MAX_CLOCK_LAG_MS;
    snapshot.check_session(&peer, slowest).unwrap();
    assert!(matches!(
        snapshot.check_session(&peer, slowest - 1),
        Err(Error::CollateralExpired)
    ));
    assert!(matches!(
        snapshot.check_session(&peer, peer.validity().not_after_unix_ms),
        Err(Error::CollateralExpired)
    ));
    let boot = peer.boot();
    let expected_challenge: [u8; 32] =
        hex::decode(&boot.record().report_data.registration_challenge)
            .unwrap()
            .try_into()
            .unwrap();
    let document =
        crate::canonical_json(&hardware.fixture["boot_archive"]["document"]["boot"]).unwrap();
    let registration = snapshot
        .verify_registration(document.as_bytes(), &expected_challenge, now)
        .unwrap();
    assert_eq!(registration.hardware().node_id(), boot.hardware().node_id());
    assert_eq!(registration.document_sha512(), boot.document_sha512());
    assert!(boot.logged_at_unix_ms() <= now);
    assert_eq!(peer.validity(), boot.hardware().validity());
    assert!(
        snapshot
            .verify_registration(document.as_bytes(), &[0; 32], now)
            .is_err()
    );
    // The certificate ends an hour after its issue, and answers one challenge.
    let expired = now + 2 * 60 * 60_000;
    for (challenge, now) in [([0; 32], now), (hardware.challenge, expired)] {
        let environment = Environment::Staging;
        assert!(
            ChannelEvidence::of_certificate(environment, &hardware.certificate, challenge, now)
                .is_err()
        );
    }
    // A fresh connection needs a valid certificate; an already-established channel does not
    // repeat that handshake just because its short-lived certificate subsequently expires.
    let retained = snapshot.reappraise_session(&peer, expired).unwrap();
    assert!(retained.covers(&channel));
    snapshot.check_session(&retained, expired).unwrap();
}

// An evidence host may answer with anything. It can refuse a session, and start none that the
// online key and the log do not vouch for.
#[test]
fn a_session_needs_the_public_file_of_exactly_its_boot() {
    let mut hardware = hardware::load();
    let now = hardware.now;
    let snapshot = hardware.snapshot();
    let channel = hardware.channel();
    let file = hardware.fixture["boot_archive"].clone();
    let verify = |file: &Value| {
        let archive = Arc::new(BootArchive::parse(&bytes(file)).unwrap());
        snapshot.verify_session(&channel, &archive, now)
    };
    verify(&file).unwrap();
    // The file of another boot, also a genuine one of this release, is not this gateway's.
    let mut other = file.clone();
    other["document"]["boot"]["report_data"]["registration_challenge"] = json!("00".repeat(32));
    let refused = verify(&other).unwrap_err().to_string();
    assert!(refused.contains("another gateway's"), "{refused}");
    // The file of this boot, whose signature, log entry or other fields are not genuine.
    let other = logged(&hardware.fixture["evidence"]["document"]);
    for (part, value) in [
        ("signature", other["signature"].clone()),
        ("inclusion", other["inclusion"].clone()),
    ] {
        let mut changed = file.clone();
        changed[part] = value;
        assert!(
            matches!(verify(&changed), Err(Error::Authority(_))),
            "{part}"
        );
    }
    let mut changed = file;
    changed["document"]["evidence_sha512"] = json!("0".repeat(128));
    assert!(matches!(
        verify(&changed),
        Err(Error::Authority(crate::authority::Error::Signature))
    ));
}

#[test]
fn a_gateway_on_another_platform_asks_for_a_newer_version() {
    let Hardware {
        certificate,
        challenge,
        now,
        ..
    } = hardware::load();
    let name = b"sev_snp";
    let place = certificate
        .windows(name.len())
        .position(|window| window == name)
        .unwrap();
    let with = |name: &[u8]| {
        let mut changed = certificate.clone();
        changed[place..place + name.len()].copy_from_slice(name);
        ChannelEvidence::of_certificate(Environment::Staging, &changed, challenge, now).unwrap_err()
    };
    assert_eq!(with(b"tdx_1_5").code(), "newer_format");
    assert_eq!(with(b"SEV_SNP").code(), "invalid_attestation");
}

#[test]
fn a_quote_needs_its_platform_in_the_release_and_in_the_evidence() {
    let mut hardware = hardware::load();
    let snapshot = hardware.snapshot();
    let peer = hardware.session(&snapshot).unwrap();
    let id = peer.boot().record().gateway_release_id.clone();
    let (channel, archive) = (hardware.channel(), Arc::clone(&hardware.archive));
    let now = hardware.now;
    drop((hardware, peer));
    let mut snapshot = Arc::try_unwrap(snapshot).ok().unwrap();
    let verify = |snapshot: &Snapshot| snapshot.verify_session(&channel, &archive, now);
    let refused = |snapshot: &Snapshot| verify(snapshot).unwrap_err().to_string();
    let signed = snapshot.evidence.clone();
    let elsewhere = signed.clone().edited(|document| {
        let sev_snp = document.platforms.sev_snp.take().unwrap();
        let part = serde_json::to_value(sev_snp).unwrap();
        document.platforms.others.insert("tdx".into(), part);
    });
    install(&mut snapshot, elsewhere);
    assert!(refused(&snapshot).contains("no platform rule names this platform"));
    install(&mut snapshot, signed);
    verify(&snapshot).unwrap();
    let release = snapshot.gateways.get_mut(&id).unwrap();
    Arc::get_mut(&mut release.value).unwrap().platforms.sev_snp = None;
    assert!(refused(&snapshot).contains("the gateway release has no AMD SEV-SNP launch"));
}

#[test]
fn online_key_rotation_keeps_the_same_hardware_boot_and_release_verifiable() {
    let mut hardware = hardware::load();
    let now = hardware.now;
    let before = hardware.snapshot();
    let original = hardware.session(&before).unwrap();
    let after = hardware
        .verifier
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
    assert!(Arc::ptr_eq(&original.channel, &updated.channel));
    assert_eq!(
        original.boot().document_sha512(),
        updated.boot().document_sha512()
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
    let bytes = bytes(&pruning["evidence"]);
    let pruned = hardware.verifier.refresh(&bytes, now).unwrap();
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

    let mut fresh = hardware::load();
    let cold = fresh.verifier.refresh(&bytes, now).unwrap();
    // The verifier accepts the new manifest without knowing fleet membership.
    // Operators must remove boots still depending on an omitted public key.
    assert!(matches!(
        cold.verify_logged_boot(&fresh.archive, now),
        Err(Error::Authority(crate::authority::Error::InactiveKey))
    ));
    let archived = fresh
        .verifier
        .verify_boot_archive(&fresh.archive, &fresh.evidence, now)
        .unwrap();
    assert_eq!(
        archived.document_sha512(),
        original.boot().document_sha512()
    );
    cold.require_current_keys().unwrap();
    assert!(fresh.verifier.refresh(&fresh.evidence, now).is_err());
}

#[test]
fn learned_release_withdrawal_blocks_warm_reappraisal_but_keeps_owned_request_evidence() {
    let mut hardware = hardware::load();
    let now = hardware.now;
    let original = hardware.snapshot();
    let session = hardware.session(&original).unwrap();
    let mut document = hardware.fixture["evidence"]["document"].clone();
    document["revision"] = json!(document["revision"].as_u64().unwrap() + 1);
    document["gateways"] = json!([]);
    let current = hardware
        .verifier
        .refresh(&bytes(&logged(&document)), now)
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
    // An evidence update must not replace the retained identity of an admitted request.
    let (request, response) = ([1; 64], ResponseDigest::from([2; 64]));
    let salts = crate::receipt::Salts {
        request: Some(hex::encode([3; 32])),
        response: Some(hex::encode([4; 32])),
    };
    let commitments = Commitments::new(&[[3; 32], [4; 32]], &request, &response);
    let metadata = serde_json::json!({});
    let digest: [u8; 64] = sha2::Sha512::digest(b"{}").into();
    let message = crate::receipt::message(&commitments, &digest);
    let receipt = crate::receipt::Receipt {
        schema: crate::receipt::SCHEMA.into(),
        boot_sha512: hex::encode(session.boot().document_sha512()),
        request_commitment: hex::encode(commitments.request),
        response_commitment: hex::encode(commitments.response),
        events_commitment: None,
        signature: crate::signing::tests::signer(42).sign(&message).unwrap(),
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
    use crate::signing::{SIGNATURE_BYTES, Signature, SigningKey, tests::signer};
    let mut hardware = hardware::load();
    let (snapshot, now) = (hardware.snapshot(), hardware.now);
    let certificate = &hardware.certificate;
    let parsed = ParsedNativeCertificate::parse(certificate).unwrap();
    let report_data = *parsed.evidence.report_data().unwrap();
    let original = parsed.evidence.boot_signature.to_bytes();
    let offset = certificate
        .windows(SIGNATURE_BYTES)
        .position(|window| window == original)
        .unwrap();
    let with = |signature: &[u8]| {
        let mut changed = certificate.clone();
        changed[offset..offset + SIGNATURE_BYTES].copy_from_slice(signature);
        let environment = Environment::Staging;
        let channel =
            ChannelEvidence::of_certificate(environment, &changed, hardware.challenge, now)?;
        snapshot.verify_session(&Arc::new(channel), &hardware.archive, now)
    };
    let refused = |signature: &Signature| matches!(with(&signature.to_bytes()), Err(Error::Attestation(reason)) if reason.contains("boot key"));
    // The guest that produced the sample had public secrets.
    let boot_key = signer(42);
    let sign =
        |key: &SigningKey, data: &[u8; 64]| key.sign(&batch_signature_message(data)).unwrap();
    assert!(with(&sign(boot_key, &report_data).to_bytes()).is_ok());
    // No part may differ: the first and last byte of ML-DSA-87's, of ECDSA's and of HSS/LMS's.
    for index in [0, 4626, 4627, 4722, 4723, SIGNATURE_BYTES - 1] {
        let mut changed = original.clone();
        changed[index] ^= 1;
        assert!(with(&changed).is_err(), "{index}");
    }
    // Another batch of the same boot, another key, and the boot's signature for another purpose.
    let mut other_batch = report_data;
    other_batch[0] ^= 1;
    assert!(refused(&sign(boot_key, &other_batch)));
    assert!(refused(&sign(signer(43), &report_data)));
    assert!(refused(&boot_key.sign(&report_data).unwrap()));
    let request = crate::evidence::boot::request_message(
        crate::evidence::boot::BootRequestPurpose::Complete,
        hardware
            .session(&snapshot)
            .unwrap()
            .boot()
            .hardware()
            .node_id(),
        now,
    );
    assert!(refused(&boot_key.sign(&request).unwrap()));
}
