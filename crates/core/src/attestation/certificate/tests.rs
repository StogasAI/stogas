use super::*;
use crate::{authority::Environment, evidence::ChannelEvidence, signing::SIGNATURE_BYTES};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    boot_sha512: String,
    challenge: String,
    certificate: String,
    extension: String,
    signer_spki_sha512: String,
}

/// Where a payload starts in an extension, and its parts in a payload.
const PAYLOAD: usize = 4 + 3 + MEDIA_TYPE.len() + 3;
const REPORT: usize = 1 + "sev_snp".len() + 4;
const REPORT_BYTES: usize = stogas_sev_snp::REPORT_SIZE;
const BOOT: usize = REPORT + REPORT_BYTES;
const SIGNATURE: usize = BOOT + 64;
const PROOF: usize = SIGNATURE + SIGNATURE_BYTES;

fn vector() -> Vector {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/native-certificate-v1.json"
    ))
    .unwrap()
}

// The vector's report is synthetic and nobody signed it. Its binding to the channel holds without
// that, and nothing here calls the gateway verified.
#[test]
fn a_go_certificate_binds_the_challenge_the_key_and_the_boot() {
    let v = vector();
    let der = URL_SAFE_NO_PAD.decode(v.certificate).unwrap();
    let parsed = ParsedNativeCertificate::parse(&der).unwrap();
    assert_eq!(hex::encode(parsed.signer_spki_sha512), v.signer_spki_sha512);
    assert_eq!(hex::encode(parsed.evidence.boot_sha512), v.boot_sha512);
    let (starts, ends) = (parsed.not_before_unix_ms, parsed.not_after_unix_ms);
    let challenge: [u8; 32] = hex::decode(v.challenge).unwrap().try_into().unwrap();
    let bound = |certificate: &[u8], environment, challenge, now| {
        ChannelEvidence::of_certificate(environment, certificate, challenge, now)
    };
    let production = Environment::Production;
    for now in [starts, ends - 1] {
        let evidence = bound(&der, production, challenge, now).unwrap();
        assert_eq!(hex::encode(evidence.boot_sha512()), v.boot_sha512);
    }
    for now in [starts - 1, ends] {
        assert!(bound(&der, production, challenge, now).is_err());
    }
    let mut other = challenge;
    other[31] ^= 1;
    assert!(bound(&der, production, other, starts).is_err());
    #[cfg(feature = "staging")]
    assert!(bound(&der, Environment::Staging, challenge, starts).is_err());
    // Another key in the certificate, other report data and another boot.
    let place = |part: &[u8]| der.windows(part.len()).position(|v| v == part).unwrap();
    let spki = Certificate::from_der(&der)
        .unwrap()
        .tbs
        .subject_public_key_info
        .to_der()
        .unwrap();
    let key = place(&spki) + spki.len();
    let payload = place(&URL_SAFE_NO_PAD.decode(v.extension).unwrap()) + PAYLOAD;
    for place in [
        key - 1,
        payload + REPORT + 0x50,
        payload + REPORT + 0x8f,
        payload + BOOT,
        payload + BOOT + 63,
    ] {
        let mut changed = der.clone();
        changed[place] ^= 1;
        assert!(ParsedNativeCertificate::parse(&changed).is_ok(), "{place}");
        let refused = bound(&changed, production, challenge, starts);
        assert!(refused.is_err(), "{place}");
    }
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
    // The lengths of the platform's name and of the report, and the size of the proof's batch.
    for (index, width) in [(0, 1), (REPORT - 4, 4), (PROOF, 2)] {
        let mut changed = extension.clone();
        changed[PAYLOAD + index..PAYLOAD + index + width].fill(255);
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
    let rest = &payload[BOOT..];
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
fn the_largest_evidence_fits_its_limit() {
    let extension = URL_SAFE_NO_PAD.decode(vector().extension).unwrap();
    let payload = &extension[PAYLOAD..];
    // The last leaf of a full batch of 1,024 has the longest proof, of ten siblings.
    let mut longest = payload[..PROOF].to_vec();
    longest.extend_from_slice(&1024_u16.to_be_bytes());
    longest.extend_from_slice(&1023_u16.to_be_bytes());
    longest.extend_from_slice(&[7; 10 * 64]);
    assert!(SessionEvidence::from_bytes(&longest).is_ok());
    assert!(longest.len() <= MAX_EVIDENCE_BYTES, "{}", longest.len());
    longest.extend_from_slice(&[7; 64]);
    assert!(SessionEvidence::from_bytes(&longest).is_err());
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
