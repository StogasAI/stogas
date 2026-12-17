//! Pure-Rust verification of the Sigstore v0.3 profile of CI build attestations.

use crate::{
    crypto::{Scheme, WEBPKI_ALGORITHMS, verify_spki},
    sct, tlog,
    trust_root::TrustedRoot,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use const_oid::{
    ObjectIdentifier,
    db::rfc5912::{ANY_EXTENDED_KEY_USAGE, ID_KP_CODE_SIGNING},
};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;
use sha2::Digest as _;
use std::{collections::BTreeMap, time::Duration};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_cert::{
    Certificate,
    der::{Any, Decode as _, Encode as _, Tag},
    ext::pkix::{ExtendedKeyUsage, SubjectAltName, name::GeneralName},
};

const FULCIO_ISSUER_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    media_type: String,
    pub dsse_envelope: DsseEnvelope,
    verification_material: VerificationMaterial,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DsseEnvelope {
    pub payload: String,
    pub payload_type: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerificationMaterial {
    certificate: RawBytes,
    tlog_entries: Vec<TransparencyLogEntry>,
    #[serde(default)]
    timestamp_verification_data: TimestampVerificationData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBytes {
    raw_bytes: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimestampVerificationData {
    #[serde(default)]
    pub rfc3161_timestamps: Vec<SignedTimestamp>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedTimestamp {
    pub signed_timestamp: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransparencyLogEntry {
    pub log_index: String,
    pub log_id: LogId,
    pub kind_version: KindVersion,
    /// Rekor v1 signs an entry time. Rekor v2 has none, so an RFC 3161 timestamp dates its entries.
    #[serde(default)]
    pub integrated_time: Option<String>,
    pub inclusion_promise: Option<InclusionPromise>,
    pub inclusion_proof: Option<InclusionProof>,
    pub canonicalized_body: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogId {
    pub key_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KindVersion {
    pub kind: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InclusionPromise {
    pub signed_entry_timestamp: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InclusionProof {
    pub log_index: String,
    pub root_hash: String,
    pub tree_size: String,
    pub hashes: Vec<String>,
    pub checkpoint: CheckpointEnvelope,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckpointEnvelope {
    pub envelope: String,
}

#[derive(Debug)]
struct CertificateInfo {
    der: Vec<u8>,
    spki: Vec<u8>,
    identity: String,
    issuer: String,
    extensions: Vec<(ObjectIdentifier, Vec<u8>)>,
    not_before: i64,
    not_after: i64,
}

impl CertificateInfo {
    /// Reads a Fulcio extension from 1.3.6.1.4.1.57264.1.8 onward, each a DER `UTF8String`.
    fn text_extension(&self, oid: ObjectIdentifier) -> Result<String, String> {
        let mut values = self.extensions.iter().filter(|(id, _)| *id == oid);
        let (Some((_, value)), None) = (values.next(), values.next()) else {
            return Err(format!("Fulcio certificate requires one {oid} extension"));
        };
        der::asn1::Utf8StringRef::from_der(value)
            .map(|text| text.to_string())
            .map_err(|error| format!("malformed Fulcio {oid} extension: {error}"))
    }

    /// The text extensions from 1.3.6.1.4.1.57264.1.8 onward, by OID.
    fn claims(&self) -> BTreeMap<String, String> {
        self.extensions
            .iter()
            .filter_map(|(oid, value)| {
                let name = oid.to_string();
                let arc: u32 = name.strip_prefix("1.3.6.1.4.1.57264.1.")?.parse().ok()?;
                let text = der::asn1::Utf8StringRef::from_der(value).ok()?;
                (arc >= 8).then(|| (name, text.to_string()))
            })
            .collect()
    }
}

/// What a Fulcio certificate must say about its signer.
pub struct CertificatePolicy<'a> {
    /// The one URI SAN.
    pub identity: &'a str,
    /// The OIDC issuer extension.
    pub issuer: &'a str,
    /// Exact values of extensions from 1.3.6.1.4.1.57264.1.8 onward.
    pub extensions: &'a [(ObjectIdentifier, &'a str)],
}

/// A bundle that passed [`verify`].
pub struct Verified {
    /// The authenticated signing time, in Unix seconds.
    pub time: i64,
    /// Where the log holds a Rekor v2 entry.
    pub rekor_v2: Option<crate::LogPosition>,
    /// The certificate's text extensions from 1.3.6.1.4.1.57264.1.8 onward, by OID.
    pub claims: BTreeMap<String, String>,
}

pub fn verify(
    root: &TrustedRoot,
    value: &serde_json::Value,
    policy: &CertificatePolicy<'_>,
) -> Result<Verified, String> {
    let bundle = Bundle::deserialize(value)
        .map_err(|error| format!("invalid Sigstore v0.3 bundle: {error}"))?;
    if bundle.media_type != "application/vnd.dev.sigstore.bundle.v0.3+json"
        || bundle.dsse_envelope.payload_type != "application/vnd.in-toto+json"
        || bundle.dsse_envelope.signatures.len() != 1
        || !bundle.dsse_envelope.signatures[0].keyid.is_empty()
        || bundle.verification_material.tlog_entries.len() != 1
    {
        return Err("unsupported or ambiguous Sigstore build bundle".into());
    }
    let certificate_der = STANDARD
        .decode(&bundle.verification_material.certificate.raw_bytes)
        .map_err(|error| format!("invalid Fulcio certificate encoding: {error}"))?;
    let certificate = parse_certificate(certificate_der)?;
    if certificate.identity != policy.identity || certificate.issuer != policy.issuer {
        return Err("Fulcio identity or OIDC issuer differs from policy".into());
    }
    for (oid, expected) in policy.extensions {
        if certificate.text_extension(*oid)? != *expected {
            return Err(format!("Fulcio {oid} extension differs from policy"));
        }
    }

    let entry = &bundle.verification_material.tlog_entries[0];
    let rekor_v2 = match (
        entry.kind_version.kind.as_str(),
        entry.kind_version.version.as_str(),
    ) {
        ("dsse", "0.0.1") => false,
        // Rekor v2 logs a DSSE envelope as a hashedrekord of its pre-authentication encoding.
        ("hashedrekord", "0.0.2") => true,
        _ => {
            return Err(
                "only Rekor DSSE v0.0.1 and hashedrekord v0.0.2 entries are supported".into(),
            );
        }
    };
    let signature = STANDARD
        .decode(&bundle.dsse_envelope.signatures[0].sig)
        .map_err(|error| format!("invalid DSSE signature encoding: {error}"))?;
    let timestamp_time = crate::tsa::verify_all(
        &bundle
            .verification_material
            .timestamp_verification_data
            .rfc3161_timestamps,
        &signature,
        root,
    )?;
    // Rekor's and the timestamp authority's signatures authenticate these times, so they are
    // never compared with the local clock: a slow clock must not reject fresh entries.
    let validation_time = match (timestamp_time, rekor_v2) {
        (Some(time), _) => time,
        (None, false) => entry
            .integrated_time
            .as_deref()
            .and_then(|time| time.parse::<i64>().ok())
            .ok_or_else(|| "invalid Rekor integrated time".to_owned())?,
        (None, true) => return Err("Rekor v2 entries require an RFC 3161 timestamp".into()),
    };
    if validation_time <= 0 {
        return Err("authenticated Sigstore time is absent".into());
    }
    if validation_time < certificate.not_before || validation_time > certificate.not_after {
        return Err("Fulcio certificate was not valid at the authenticated signing time".into());
    }

    let issuer_spki = verify_certificate_chain(&certificate.der, validation_time, root)?;
    sct::verify(&certificate.der, &issuer_spki, validation_time, root)?;
    let (time, rekor_v2) = if rekor_v2 {
        let body = dsse_v2_body(&bundle.dsse_envelope, &signature, &certificate.der)?;
        let position = tlog::verify_v2(entry, &body, validation_time, root)?;
        (validation_time, Some(position))
    } else {
        let time = tlog::verify(
            entry,
            &bundle.dsse_envelope,
            &certificate.der,
            certificate.not_before,
            certificate.not_after,
            root,
        )?;
        (time, None)
    };
    verify_dsse_signature(&bundle.dsse_envelope, &certificate.spki)?;
    Ok(Verified {
        time,
        rekor_v2,
        claims: certificate.claims(),
    })
}

/// The canonical Rekor v2 body for this envelope: a hashedrekord of the SHA-256 of its
/// pre-authentication encoding, signed by the Fulcio certificate's P-256 key.
fn dsse_v2_body(
    envelope: &DsseEnvelope,
    signature: &[u8],
    certificate_der: &[u8],
) -> Result<Vec<u8>, String> {
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|error| format!("invalid DSSE payload encoding: {error}"))?;
    let digest = sha2::Sha256::digest(pae(&envelope.payload_type, &payload));
    crate::hashedrekord::v2_body(
        "SHA2_256",
        &digest,
        signature,
        "PKIX_ECDSA_P256_SHA_256",
        &serde_json::json!({"x509Certificate": {"rawBytes": STANDARD.encode(certificate_der)}}),
    )
}

fn parse_certificate(der: Vec<u8>) -> Result<CertificateInfo, String> {
    let certificate = Certificate::from_der(&der)
        .map_err(|error| format!("invalid Fulcio certificate: {error}"))?;
    let not_before = i64::try_from(
        certificate
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| "Fulcio not-before is too large".to_owned())?;
    let not_after = i64::try_from(
        certificate
            .tbs_certificate()
            .validity()
            .not_after
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| "Fulcio not-after is too large".to_owned())?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|error| format!("could not encode Fulcio public key: {error}"))?;

    let (critical, names): (bool, SubjectAltName) = certificate
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse Fulcio SAN: {error}"))?
        .ok_or_else(|| "Fulcio certificate has no SAN".to_owned())?;
    let identities = names
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if !critical || identities.len() != 1 || names.0.len() != 1 {
        return Err("Fulcio certificate requires one critical URI SAN".into());
    }

    let extensions = certificate
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .map(|extension| (extension.extn_id, extension.extn_value.as_bytes().to_vec()))
        .collect::<Vec<_>>();
    // RFC 5280 allows each extension once. A second one could differ from the one a check read.
    if (1..extensions.len()).any(|at| {
        extensions[..at]
            .iter()
            .any(|(oid, _)| *oid == extensions[at].0)
    }) {
        return Err("Fulcio certificate repeats an extension".into());
    }
    let issuers = extensions
        .iter()
        .filter(|(oid, _)| *oid == FULCIO_ISSUER_OID)
        .map(|(_, bytes)| {
            der::asn1::Utf8StringRef::from_der(bytes)
                .map(|issuer| issuer.to_string())
                .or_else(|_| {
                    std::str::from_utf8(bytes)
                        .map(str::to_owned)
                        .map_err(der::Error::from)
                })
                .map_err(|error| format!("malformed Fulcio issuer extension: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if issuers.len() != 1 {
        return Err("Fulcio certificate requires one OIDC issuer extension".into());
    }

    Ok(CertificateInfo {
        der,
        spki,
        identity: identities.into_iter().next().unwrap_or_default(),
        issuer: issuers.into_iter().next().unwrap_or_default(),
        extensions,
        not_before,
        not_after,
    })
}

fn verify_certificate_chain(
    certificate_der: &[u8],
    validation_time: i64,
    root: &TrustedRoot,
) -> Result<Vec<u8>, String> {
    // The trusted root lists each chain from its leaf-most certificate to its root, so only the
    // root anchors trust and an intermediate meets every check of a certificate authority, its
    // validity and extended key usage included, as in sigstore-go. A root whose extended key
    // usage leaves out code signing cannot issue Fulcio certificates either, as Go's chain
    // check also requires.
    let mut anchors = Vec::new();
    let mut intermediates = Vec::new();
    for authority in root.fulcio_authorities_at(validation_time)? {
        let (anchor, rest) = authority
            .certificates
            .split_last()
            .ok_or("Fulcio authority contains no certificates")?;
        if !allows_code_signing(anchor)? {
            continue;
        }
        anchors.push(
            anchor_from_trusted_cert(&CertificateDer::from(anchor.as_slice()))
                .map(|anchor| anchor.to_owned())
                .map_err(|error| format!("invalid Fulcio anchor: {error}"))?,
        );
        intermediates.extend(
            rest.iter()
                .map(|certificate| CertificateDer::from(certificate.as_slice())),
        );
    }
    let certificate_der = CertificateDer::from(certificate_der);
    let certificate = EndEntityCert::try_from(&certificate_der)
        .map_err(|error| format!("invalid Fulcio end-entity certificate: {error}"))?;
    let seconds =
        u64::try_from(validation_time).map_err(|_| "negative Fulcio validation time".to_owned())?;
    let path = certificate
        .verify_for_usage(
            WEBPKI_ALGORITHMS,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
            KeyUsage::required(ID_KP_CODE_SIGNING.as_bytes()),
            None,
            None,
        )
        .map_err(|error| format!("Fulcio certificate-chain validation failed: {error}"))?;
    path.intermediate_certificates().next().map_or_else(
        || {
            Any::new(
                Tag::Sequence,
                path.anchor().subject_public_key_info.as_ref(),
            )
            .and_then(|spki| spki.to_der())
            .map_err(|error| format!("could not encode verified Fulcio issuer key: {error}"))
        },
        |issuer| Ok(issuer.subject_public_key_info().as_ref().to_vec()),
    )
}

/// Whether a certificate authority may sign code: it names no extended key usage, or names code
/// signing or any usage.
fn allows_code_signing(der: &[u8]) -> Result<bool, String> {
    let certificate = Certificate::from_der(der)
        .map_err(|error| format!("invalid Fulcio certificate authority: {error}"))?;
    let usage: Option<(bool, ExtendedKeyUsage)> = certificate
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse Fulcio certificate authority EKU: {error}"))?;
    Ok(usage.is_none_or(|(_, usage)| {
        usage
            .0
            .iter()
            .any(|oid| *oid == ID_KP_CODE_SIGNING || *oid == ANY_EXTENDED_KEY_USAGE)
    }))
}

fn verify_dsse_signature(envelope: &DsseEnvelope, spki: &[u8]) -> Result<(), String> {
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|error| format!("invalid DSSE payload encoding: {error}"))?;
    let signature = STANDARD
        .decode(&envelope.signatures[0].sig)
        .map_err(|error| format!("invalid DSSE signature encoding: {error}"))?;
    let pae = pae(&envelope.payload_type, &payload);
    verify_spki(spki, Scheme::EcdsaP256Sha256, &pae, &signature)
        .map_err(|error| format!("DSSE signature verification failed: {error}"))
}

fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

#[cfg(test)]
mod tests;
