use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    certificate: String,
    extension: String,
    signer_spki_sha512: String,
    boot_document: String,
    boot_inclusion: String,
}

/// Where a payload starts in an extension, and its report in a payload.
const PAYLOAD: usize = 4 + 3 + MEDIA_TYPE.len() + 3;
const REPORT: usize = 1 + "sev_snp".len() + 4;
const REPORT_BYTES: usize = stogas_sev_snp::REPORT_SIZE;

fn vector() -> Vector {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/native-certificate-v1.json"
    ))
    .unwrap()
}

#[test]
fn go_certificate_decodes_and_binds_challenge_key_and_immutable_boot() {
    let v = vector();
    let der = URL_SAFE_NO_PAD.decode(v.certificate).unwrap();
    let parsed = ParsedNativeCertificate::parse(&der).unwrap();
    assert_eq!(hex::encode(parsed.signer_spki_sha512), v.signer_spki_sha512);
    assert_eq!(parsed.evidence.boot_document, v.boot_document.as_bytes());
    assert_eq!(parsed.evidence.boot_inclusion, v.boot_inclusion.as_bytes());
    assert!(parsed.valid_at(parsed.not_before_unix_ms).is_ok());
    assert!(parsed.valid_at(parsed.not_after_unix_ms - 1).is_ok());
    assert!(parsed.valid_at(parsed.not_before_unix_ms - 1).is_err());
    assert!(parsed.valid_at(parsed.not_after_unix_ms).is_err());
    let mut challenge = [0; 32];
    challenge[0] = 1;
    parsed
        .evidence
        .verify_channel_binding(
            Environment::Production,
            challenge,
            parsed.signer_spki_sha512,
        )
        .unwrap();
    challenge[0] ^= 1;
    assert!(
        parsed
            .evidence
            .verify_channel_binding(
                Environment::Production,
                challenge,
                parsed.signer_spki_sha512
            )
            .is_err()
    );
    challenge[0] ^= 1;
    let mut other_key = parsed.signer_spki_sha512;
    other_key[63] ^= 1;
    assert!(
        parsed
            .evidence
            .verify_channel_binding(Environment::Production, challenge, other_key)
            .is_err()
    );
    // This fixture carries an unsigned synthetic SNP report. Parsing and binding
    // intentionally do not call it verified hardware or verified boot inclusion.
}

#[test]
fn framing_rejects_all_truncations_trailing_bytes_and_length_overflows() {
    let extension = URL_SAFE_NO_PAD.decode(vector().extension).unwrap();
    for size in 0..extension.len() {
        assert!(
            SessionEvidence::from_extension(&extension[..size]).is_err(),
            "accepted truncation at {size}"
        );
    }
    let mut trailing = extension.clone();
    trailing.push(0);
    assert!(SessionEvidence::from_extension(&trailing).is_err());
    for index in 0..4 + 3 + MEDIA_TYPE.len() + 3 {
        let mut changed = extension.clone();
        changed[index] ^= 1;
        assert!(
            SessionEvidence::from_extension(&changed).is_err(),
            "accepted header mutation at {index}"
        );
    }
    let signature = PAYLOAD + REPORT + REPORT_BYTES;
    let signature_bytes = SessionEvidence::from_extension(&extension)
        .unwrap()
        .boot_signature
        .len();
    for (index, width) in [
        (PAYLOAD, 1),
        (PAYLOAD + REPORT - 4, 4),
        (signature + signature_bytes, 2),
        (signature + signature_bytes + 2 + 4, 4),
    ] {
        let mut changed = extension.clone();
        changed[index..index + width].fill(255);
        assert!(SessionEvidence::from_extension(&changed).is_err());
    }
    assert!(
        SessionEvidence::from_extension(&vec![0; MAX_EVIDENCE_BYTES + MEDIA_TYPE.len() + 11])
            .is_err()
    );
}

#[test]
fn a_report_belongs_to_the_platform_that_the_evidence_names() {
    let extension = URL_SAFE_NO_PAD.decode(vector().extension).unwrap();
    let payload = &extension[PAYLOAD..];
    let evidence = SessionEvidence::from_bytes(payload).unwrap();
    assert_eq!(evidence.platform, crate::platform::Platform::SevSnp);
    assert_eq!(evidence.report.len(), REPORT_BYTES);
    assert_eq!(
        &evidence.report_data().unwrap()[..],
        &evidence.report[0x50..0x90]
    );
    let rest = &payload[REPORT + REPORT_BYTES..];
    let with = |name: &[u8], report: &[u8]| {
        [
            &[u8::try_from(name.len()).unwrap()],
            name,
            &u32::try_from(report.len()).unwrap().to_be_bytes(),
            report,
            rest,
        ]
        .concat()
    };
    assert_eq!(with(b"sev_snp", evidence.report), payload);
    // Another platform's report may have any size, and its data another place.
    for report in [evidence.report, b"quote".as_slice(), &[7; 5000]] {
        let Err(super::super::evidence::Error::Platform(error)) =
            SessionEvidence::from_bytes(&with(b"tdx", report))
        else {
            panic!("read a platform that this version does not know");
        };
        assert_eq!(error.code(), "newer_format");
    }
    for bytes in [
        with(b"", evidence.report),
        with(b"SEV_SNP", evidence.report),
        with(b"\xff", evidence.report),
        with(b"sev_snp", b""),
        with(b"sev_snp", &evidence.report[1..]),
        with(b"sev_snp", &[evidence.report, b"\0"].concat()),
    ] {
        assert!(matches!(
            SessionEvidence::from_bytes(&bytes),
            Err(super::super::evidence::Error::Framing)
        ));
    }
}

#[test]
fn altered_boot_and_report_are_not_valid_channel_bindings() {
    let extension = URL_SAFE_NO_PAD.decode(vector().extension).unwrap();
    let key: [u8; 64] = hex::decode(vector().signer_spki_sha512)
        .unwrap()
        .try_into()
        .unwrap();
    let mut challenge = [0; 32];
    challenge[0] = 1;
    let report = PAYLOAD + REPORT;
    let signature_bytes = SessionEvidence::from_extension(&extension)
        .unwrap()
        .boot_signature
        .len();
    for index in [
        report + 0x50,
        report + REPORT_BYTES + signature_bytes + 2 + 4 + 4,
    ] {
        let mut changed = extension.clone();
        changed[index] ^= 1;
        let parsed = SessionEvidence::from_extension(&changed).unwrap();
        assert!(
            parsed
                .verify_channel_binding(Environment::Production, challenge, key)
                .is_err()
        );
    }
}

#[test]
fn certificate_boundary_rejects_missing_extensions_and_trailing_der() {
    assert!(ParsedNativeCertificate::parse(&[]).is_err());
    assert!(ParsedNativeCertificate::parse(&vec![0; MAX_CERTIFICATE_BYTES + 1]).is_err());
    let mut der = URL_SAFE_NO_PAD.decode(vector().certificate).unwrap();
    der.push(0);
    assert!(ParsedNativeCertificate::parse(&der).is_err());
    der.pop();
    // Keep the DER framing and key bytes unchanged while substituting the
    // ML-DSA parameter set. Native attestation accepts only ML-DSA-87.
    let oid87 = [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13];
    let spki = super::Certificate::from_der(&der)
        .unwrap()
        .tbs
        .subject_public_key_info
        .to_der()
        .unwrap();
    let spki_at = der.windows(spki.len()).position(|v| v == spki).unwrap();
    let algorithm_at = spki.windows(oid87.len()).position(|v| v == oid87).unwrap();
    for other_parameter_set in [0x11, 0x12] {
        let mut changed = der.clone();
        changed[spki_at + algorithm_at + oid87.len() - 1] = other_parameter_set;
        assert!(matches!(
            ParsedNativeCertificate::parse(&changed),
            Err(Error::Certificate)
        ));
    }
    // The OID's DER body; alter the extension ID without changing certificate shape.
    let oid = [0x2b, 6, 1, 5, 5, 7, 1, 35];
    let at = der.windows(oid.len()).position(|v| v == oid).unwrap();
    der[at + oid.len() - 1] ^= 1;
    assert!(matches!(
        ParsedNativeCertificate::parse(&der),
        Err(Error::Extension)
    ));
}
