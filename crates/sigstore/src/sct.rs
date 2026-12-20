//! RFC 6962 embedded SCT verification for Fulcio certificates.

use crate::{
    crypto::{Scheme, verify_spki},
    trust_root::TrustedRoot,
};
use const_oid::db::rfc6962::CT_PRECERT_SCTS;
use sha2::{Digest as _, Sha256};
use tls_codec::{SerializeBytes as _, TlsByteVecU16, TlsByteVecU24, TlsSerializeBytes, TlsSize};
use x509_cert::{
    Certificate,
    der::{self, Any, Decode as _, Encode as _, Tag, TagNumber, Tagged as _},
    ext::{
        Extensions,
        pkix::{SignedCertificateTimestamp, SignedCertificateTimestampList, sct::Version},
    },
};

#[derive(PartialEq, Debug, TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum SignatureType {
    CertificateTimestamp = 0,
}

#[derive(PartialEq, Debug)]
#[repr(u16)]
enum LogEntryType {
    PrecertEntry = 1,
}

#[derive(PartialEq, Debug, TlsSerializeBytes, TlsSize)]
struct PreCert {
    issuer_key_hash: [u8; 32],
    tbs_certificate: TlsByteVecU24,
}

#[derive(PartialEq, Debug, TlsSerializeBytes, TlsSize)]
#[repr(u16)]
enum SignedEntry {
    #[tls_codec(discriminant = "LogEntryType::PrecertEntry")]
    PrecertEntry(PreCert),
}

#[derive(PartialEq, Debug, TlsSerializeBytes, TlsSize)]
struct DigitallySigned {
    version: Version,
    signature_type: SignatureType,
    timestamp: u64,
    signed_entry: SignedEntry,
    extensions: TlsByteVecU16,
}

/// The most SCTs a certificate may carry. Certificates carry one to three, so this only bounds
/// the work that one certificate can cause.
const MAX_SCTS: usize = 16;

/// Requires one SCT from a CT log that the trusted root lists, as sigstore-go does: a
/// certificate that a log rotation leaves with SCTs from two logs still verifies.
pub fn verify(
    certificate_der: &[u8],
    issuer_spki_der: &[u8],
    validation_time: i64,
    root: &TrustedRoot,
) -> Result<(), String> {
    let certificate = Certificate::from_der(certificate_der)
        .map_err(|error| format!("could not parse Fulcio certificate for SCT: {error}"))?;
    let list: SignedCertificateTimestampList = certificate
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse Fulcio SCT extension: {error}"))?
        .map(|(_, list)| list)
        .ok_or_else(|| "Fulcio certificate is missing its SCT".to_owned())?;
    let entries = list
        .parse_timestamps()
        .map_err(|error| format!("could not parse Fulcio SCT list: {error:?}"))?;
    if entries.is_empty() || entries.len() > MAX_SCTS {
        return Err(format!(
            "Fulcio certificate must carry 1 to {MAX_SCTS} SCTs"
        ));
    }
    let tbs = precertificate_tbs(&certificate)
        .map_err(|error| format!("could not reconstruct Fulcio precertificate: {error}"))?;
    let mut failure = String::new();
    for entry in &entries {
        let verified = entry
            .parse_timestamp()
            .map_err(|error| format!("could not parse Fulcio SCT: {error:?}"))
            .and_then(|sct| verify_one(sct, &tbs, issuer_spki_der, validation_time, root));
        match verified {
            Ok(()) => return Ok(()),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

fn verify_one(
    sct: SignedCertificateTimestamp,
    tbs: &[u8],
    issuer_spki_der: &[u8],
    validation_time: i64,
    root: &TrustedRoot,
) -> Result<(), String> {
    let sct_seconds = i64::try_from(sct.timestamp / 1000)
        .map_err(|_| "Fulcio SCT timestamp is too large".to_owned())?;
    if sct_seconds > validation_time + 60 {
        return Err("Fulcio SCT is later than the authenticated signing time".into());
    }
    let key = root.ct_key_at(&sct.log_id.key_id, sct_seconds)?;
    let signed = signed_data(tbs, &sct, issuer_spki_der)?;
    let algorithm = u16::from_be_bytes([
        sct.signature.algorithm.hash as u8,
        sct.signature.algorithm.signature as u8,
    ]);
    let scheme = match algorithm {
        0x0403 => Scheme::EcdsaP256Sha256,
        0x0503 => Scheme::EcdsaP384Sha384,
        0x0401 => Scheme::RsaPkcs1Sha256,
        0x0501 => Scheme::RsaPkcs1Sha384,
        0x0601 => Scheme::RsaPkcs1Sha512,
        // TLS names Ed25519 with no separate digest.
        0x0807 => Scheme::Ed25519,
        _ => {
            return Err(format!(
                "unsupported SCT signature algorithm: {algorithm:#06x}"
            ));
        }
    };
    verify_spki(
        &key.spki,
        scheme,
        &signed,
        sct.signature.signature.as_slice(),
    )
    .map_err(|error| format!("Fulcio SCT verification failed: {error}"))
}

fn signed_data(
    tbs: &[u8],
    sct: &SignedCertificateTimestamp,
    issuer_spki_der: &[u8],
) -> Result<Vec<u8>, String> {
    let digitally_signed = DigitallySigned {
        version: match sct.version {
            Version::V1 => Version::V1,
        },
        signature_type: SignatureType::CertificateTimestamp,
        timestamp: sct.timestamp,
        signed_entry: SignedEntry::PrecertEntry(PreCert {
            issuer_key_hash: Sha256::digest(issuer_spki_der).into(),
            tbs_certificate: tbs.into(),
        }),
        extensions: sct.extensions.clone(),
    };
    digitally_signed
        .tls_serialize()
        .map_err(|error| format!("could not serialize Fulcio SCT input: {error}"))
}

/// RFC 6962 section 3.2: the certificate's `TBSCertificate` without its SCT extension. Every
/// other field keeps the exact encoding that the log signed, and the extensions field goes
/// when nothing else is in it, since RFC 5280 allows no empty one.
fn precertificate_tbs(certificate: &Certificate) -> der::Result<Vec<u8>> {
    let extensions_tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(3),
    };
    let mut fields = Vec::<Any>::from_der(&certificate.tbs_certificate().to_der()?)?;
    let mut emptied = false;
    for field in fields
        .iter_mut()
        .filter(|field| field.tag() == extensions_tag)
    {
        let extensions = Extensions::from_der(field.value())?
            .into_iter()
            .filter(|extension| extension.extn_id != CT_PRECERT_SCTS)
            .collect::<Extensions>();
        emptied = extensions.is_empty();
        *field = Any::new(extensions_tag, extensions.to_der()?)?;
    }
    if emptied {
        fields.retain(|field| field.tag() != extensions_tag);
    }
    fields.to_der()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;
    use x509_cert::ext::pkix::sct::{
        HashAlgorithm, SerializedSct, SignatureAlgorithm, SignatureAndHashAlgorithm,
    };

    /// The Fulcio certificate of a real GitHub attestation, the key of the intermediate that
    /// issued it, and its Rekor time.
    fn github() -> (Vec<u8>, Vec<u8>, i64) {
        let line =
            include_str!("../../../tests/fixtures/gateway-v1.9.119-github-attestation.jsonl")
                .lines()
                .next()
                .unwrap();
        let bundle: serde_json::Value = serde_json::from_str(line).unwrap();
        let material = &bundle["verificationMaterial"];
        let certificate = STANDARD
            .decode(material["certificate"]["rawBytes"].as_str().unwrap())
            .unwrap();
        let time = material["tlogEntries"][0]["integratedTime"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let intermediate = &TrustedRoot::production()
            .fulcio_authorities_at(time)
            .unwrap()[0]
            .certificates[0];
        let issuer = Certificate::from_der(intermediate)
            .unwrap()
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        (certificate, issuer, time)
    }

    /// The certificate with `scts` in place of its SCT list. The log signed the certificate
    /// without the list, so the real SCT still verifies; only the issuer's signature breaks.
    fn with_scts(certificate: &[u8], scts: &[SerializedSct]) -> Vec<u8> {
        let list = SignedCertificateTimestampList::new(scts).unwrap();
        let mut outer = Vec::<Any>::from_der(certificate).unwrap();
        let mut fields = Vec::<Any>::from_der(&outer[0].to_der().unwrap()).unwrap();
        let tag = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(3),
        };
        let field = fields.iter_mut().find(|field| field.tag() == tag).unwrap();
        let extensions: Extensions = Extensions::from_der(field.value())
            .unwrap()
            .into_iter()
            .map(|mut extension| {
                if extension.extn_id == CT_PRECERT_SCTS {
                    extension.extn_value =
                        der::asn1::OctetString::new(list.to_der().unwrap()).unwrap();
                }
                extension
            })
            .collect();
        *field = Any::new(tag, extensions.to_der().unwrap()).unwrap();
        outer[0] = Any::from_der(&fields.to_der().unwrap()).unwrap();
        outer.to_der().unwrap()
    }

    fn real_sct(certificate: &[u8]) -> SerializedSct {
        let certificate = Certificate::from_der(certificate).unwrap();
        let (_, list): (bool, SignedCertificateTimestampList) = certificate
            .tbs_certificate()
            .get_extension()
            .unwrap()
            .unwrap();
        list.parse_timestamps().unwrap().remove(0)
    }

    fn changed(
        sct: &SerializedSct,
        change: impl FnOnce(&mut SignedCertificateTimestamp),
    ) -> SerializedSct {
        let mut parsed = sct.parse_timestamp().unwrap();
        change(&mut parsed);
        SerializedSct::new(parsed).unwrap()
    }

    // As in sigstore-go, one SCT from a log that the trusted root lists is enough, so a
    // certificate that a CT log rotation leaves with two SCTs still verifies.
    #[test]
    fn one_verified_sct_among_several_is_enough() {
        let (certificate, issuer, time) = github();
        let root = TrustedRoot::production();
        assert!(verify(&certificate, &issuer, time, root).is_ok());
        let real = real_sct(&certificate);
        let unknown = changed(&real, |sct| sct.log_id.key_id = [7; 32]);
        let forged = changed(&real, |sct| sct.timestamp += 1);
        let check =
            |scts: &[SerializedSct]| verify(&with_scts(&certificate, scts), &issuer, time, root);
        // The parsed list types cannot be cloned, so each copy is parsed again.
        let copy = |sct: &SerializedSct| changed(sct, |_| ());
        assert!(check(&[copy(&real)]).is_ok());
        assert!(check(&[copy(&unknown), copy(&real)]).is_ok());
        assert!(check(&[copy(&forged), copy(&real)]).is_ok());
        assert!(check(&[unknown, forged]).is_err());
        assert!(check(&[]).is_err());
        let many: Vec<_> = (0..=MAX_SCTS).map(|_| copy(&real)).collect();
        assert!(check(&many).is_err());
    }

    /// Verifies the GitHub certificate with its SCT signed again, by `sign`, as a log whose key is
    /// `spki` and that the trusted root lists with `details`.
    fn verify_signed_by(
        spki: &[u8],
        details: &str,
        algorithm: (HashAlgorithm, SignatureAlgorithm),
        extensions: &[u8],
        sign: &dyn Fn(&[u8]) -> Vec<u8>,
    ) -> Result<(), String> {
        let (certificate, issuer, time) = github();
        let tbs = precertificate_tbs(&Certificate::from_der(&certificate).unwrap()).unwrap();
        let sct = changed(&real_sct(&certificate), |sct| {
            sct.log_id.key_id = Sha256::digest(spki).into();
            sct.extensions = TlsByteVecU16::from_slice(extensions);
            sct.signature.algorithm = SignatureAndHashAlgorithm {
                hash: algorithm.0,
                signature: algorithm.1,
            };
            sct.signature.signature =
                TlsByteVecU16::from_slice(&sign(&signed_data(&tbs, sct, &issuer).unwrap()));
        });
        let log = json!({
            "baseUrl": "https://ct.example", "hashAlgorithm": "SHA2_256",
            "publicKey": {
                "rawBytes": STANDARD.encode(spki), "keyDetails": details,
                "validFor": {"start": "1970-01-01T00:00:00Z"}
            },
            "logId": {"keyId": STANDARD.encode(Sha256::digest(spki))}
        });
        let root = TrustedRoot::from_json(
            &json!({
                "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "ctlogs": [log]
            })
            .to_string(),
        )
        .unwrap();
        verify(&with_scts(&certificate, &[sct]), &issuer, time, &root)
    }

    // CT logs may sign with P-384 keys as well as P-256 ones, and an SCT's extensions are part
    // of what its log signs.
    #[test]
    fn a_p384_log_verifies_its_sct_with_extensions() {
        use p384::ecdsa::signature::Signer as _;
        const DETAILS: &str = "PKIX_ECDSA_P384_SHA_384";
        let key = p384::ecdsa::SigningKey::from_slice(&[5; 48]).unwrap();
        let mut spki = hex::decode("3076301006072a8648ce3d020106052b81040022036200").unwrap();
        spki.extend_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
        let sign = |data: &[u8]| {
            let signature: p384::ecdsa::Signature = key.sign(data);
            signature.to_der().as_bytes().to_vec()
        };
        let ecdsa = || (HashAlgorithm::Sha384, SignatureAlgorithm::Ecdsa);
        assert!(verify_signed_by(&spki, DETAILS, ecdsa(), &[], &sign).is_ok());
        assert!(verify_signed_by(&spki, DETAILS, ecdsa(), &[1, 2], &sign).is_ok());
        // The extensions that the log signed must be the ones that the SCT carries.
        let resigned = |data: &[u8]| {
            let mut data = data.to_vec();
            let last = data.len() - 1;
            data[last] ^= 1;
            sign(&data)
        };
        assert!(verify_signed_by(&spki, DETAILS, ecdsa(), &[1, 2], &resigned).is_err());
    }

    #[test]
    fn an_ed25519_log_verifies_its_sct() {
        use ed25519_dalek::Signer as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let mut spki = hex::decode("302a300506032b6570032100").unwrap();
        spki.extend_from_slice(key.verifying_key().as_bytes());
        let sign = |data: &[u8]| key.sign(data).to_bytes().to_vec();
        let intrinsic = (HashAlgorithm::Intrinsic, SignatureAlgorithm::Ed25519);
        assert!(verify_signed_by(&spki, "PKIX_ED25519", intrinsic, &[], &sign).is_ok());
    }

    // The RSA signatures over this certificate's SCT input come from OpenSSL.
    #[test]
    fn an_rsa_log_verifies_its_sct_under_each_digest() {
        const DETAILS: &str = "PKIX_RSA_PKCS1V15_2048_SHA256";
        let rsa: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/sct-rsa.json")).unwrap();
        let spki = STANDARD.decode(rsa["spki"].as_str().unwrap()).unwrap();
        let signature = |name: &str| STANDARD.decode(rsa[name].as_str().unwrap()).unwrap();
        for (hash, name) in [
            (HashAlgorithm::Sha256, "sha256"),
            (HashAlgorithm::Sha384, "sha384"),
            (HashAlgorithm::Sha512, "sha512"),
        ] {
            let signed = signature(name);
            let algorithm = (hash, SignatureAlgorithm::Rsa);
            let result = verify_signed_by(&spki, DETAILS, algorithm, &[], &|_| signed.clone());
            assert!(result.is_ok(), "{name}");
        }
        // A signature under one digest does not pass for another.
        let signed = signature("sha256");
        let algorithm = (HashAlgorithm::Sha384, SignatureAlgorithm::Rsa);
        assert!(verify_signed_by(&spki, DETAILS, algorithm, &[], &|_| signed.clone()).is_err());
    }

    // RFC 5280 allows no empty extensions field, so a precertificate whose only extension was
    // its SCT list has none, as sigstore-go rebuilds it.
    #[test]
    fn a_precertificate_without_other_extensions_has_no_extensions_field() {
        let (certificate, _, _) = github();
        let certificate = Certificate::from_der(&certificate).unwrap();
        let tag = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(3),
        };
        let fields = Vec::<Any>::from_der(&precertificate_tbs(&certificate).unwrap()).unwrap();
        assert!(fields.iter().any(|field| field.tag() == tag));
        let only_scts = with_only_sct_extension(&certificate);
        let fields = Vec::<Any>::from_der(&precertificate_tbs(&only_scts).unwrap()).unwrap();
        assert!(fields.iter().all(|field| field.tag() != tag));
    }

    fn with_only_sct_extension(certificate: &Certificate) -> Certificate {
        let mut fields =
            Vec::<Any>::from_der(&certificate.tbs_certificate().to_der().unwrap()).unwrap();
        let tag = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(3),
        };
        let field = fields.iter_mut().find(|field| field.tag() == tag).unwrap();
        let extensions: Extensions = Extensions::from_der(field.value())
            .unwrap()
            .into_iter()
            .filter(|extension| extension.extn_id == CT_PRECERT_SCTS)
            .collect();
        *field = Any::new(tag, extensions.to_der().unwrap()).unwrap();
        let mut outer = Vec::<Any>::from_der(&certificate.to_der().unwrap()).unwrap();
        outer[0] = Any::from_der(&fields.to_der().unwrap()).unwrap();
        Certificate::from_der(&outer.to_der().unwrap()).unwrap()
    }
}
