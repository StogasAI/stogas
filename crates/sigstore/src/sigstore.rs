//! Pure-Rust verification of the Sigstore v0.3 profile of CI build attestations.

use crate::{
    crypto::{Scheme, verify_spki},
    sct, tlog,
    trust_root::TrustedRoot,
    tsa, x509,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use const_oid::{
    ObjectIdentifier,
    db::rfc5912::{ID_EC_PUBLIC_KEY, ID_KP_CODE_SIGNING, SECP_256_R_1, SECP_384_R_1},
};
use serde::Deserialize;
use sha2::Digest as _;
use spki::SubjectPublicKeyInfoRef;
use std::collections::BTreeMap;
use x509_cert::{
    Certificate,
    der::{Decode as _, Encode as _},
    ext::pkix::{SubjectAltName, name::GeneralName},
};

/// Fulcio's first OIDC issuer extension holds raw text; it is deprecated but still issued.
const FULCIO_ISSUER_V1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");
/// Its replacement holds a DER `UTF8String`.
const FULCIO_ISSUER_V2_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");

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

/// The ephemeral keys that Sigstore clients sign with, each with the digest it signs.
#[derive(Clone, Copy, Debug)]
enum SigningKey {
    P256,
    P384,
}

#[derive(Debug)]
struct CertificateInfo {
    der: Vec<u8>,
    spki: Vec<u8>,
    key: SigningKey,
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
    let timestamps = tsa::verify_all(
        &bundle
            .verification_material
            .timestamp_verification_data
            .rfc3161_timestamps,
        &signature,
        root,
    )?;
    // Rekor's and the timestamp authorities' signatures authenticate these times, so they are
    // never compared with the local clock: a slow clock must not reject fresh entries. Rekor
    // v1's signed entry timestamp, which `tlog::verify` checks below, authenticates its time.
    let mut times = timestamps;
    if !rekor_v2 {
        times.push(
            entry
                .integrated_time
                .as_deref()
                .and_then(|time| time.parse::<i64>().ok())
                .ok_or_else(|| "invalid Rekor integrated time".to_owned())?,
        );
    }
    let Some(&validation_time) = times.iter().min() else {
        return Err("Rekor v2 entries require an RFC 3161 timestamp".into());
    };
    let issuer_spki = verify_at_times(&certificate, &times, root)?;
    sct::verify(&certificate.der, &issuer_spki, validation_time, root)?;
    let (time, rekor_v2) = if rekor_v2 {
        let body = dsse_v2_body(&bundle.dsse_envelope, &signature, &certificate)?;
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
    verify_dsse_signature(&bundle.dsse_envelope, &certificate)?;
    Ok(Verified {
        time,
        rekor_v2,
        claims: certificate.claims(),
    })
}

/// When a bundle's verification material says that its one entry was logged, in Unix seconds, before
/// anything in it is checked: the time of a Rekor v1 entry, or the earliest RFC 3161 time beside a
/// Rekor v2 entry, which has none of its own.
pub fn claimed_time(material: &serde_json::Value) -> Result<i64, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Logged {
        tlog_entries: Vec<TransparencyLogEntry>,
        #[serde(default)]
        timestamp_verification_data: TimestampVerificationData,
    }
    let logged = Logged::deserialize(material)
        .map_err(|error| format!("invalid Sigstore verification material: {error}"))?;
    let entry_time = logged
        .tlog_entries
        .first()
        .and_then(|entry| entry.integrated_time.as_deref())
        .and_then(|time| time.parse().ok())
        .filter(|time| *time > 0);
    entry_time
        .or_else(|| tsa::claimed_time(&logged.timestamp_verification_data.rfc3161_timestamps))
        .ok_or_else(|| "the bundle states no log time".into())
}

/// Checks the certificate and its chain at every authenticated time, as sigstore-go does, so
/// that no timestamp dates the signature outside them, and returns the key of its issuer.
fn verify_at_times(
    certificate: &CertificateInfo,
    times: &[i64],
    root: &TrustedRoot,
) -> Result<Vec<u8>, String> {
    let mut issuer_spki = Err("authenticated Sigstore time is absent".to_owned());
    for &time in times {
        if time <= 0 {
            return Err("authenticated Sigstore time is absent".into());
        }
        if time < certificate.not_before || time > certificate.not_after {
            return Err(
                "Fulcio certificate was not valid at the authenticated signing time".into(),
            );
        }
        issuer_spki = Ok(verify_certificate_chain(&certificate.der, time, root)?);
    }
    issuer_spki
}

/// The canonical Rekor v2 body for this envelope: a hashedrekord of the digest of its
/// pre-authentication encoding that the Fulcio key's curve selects.
fn dsse_v2_body(
    envelope: &DsseEnvelope,
    signature: &[u8],
    certificate: &CertificateInfo,
) -> Result<Vec<u8>, String> {
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|error| format!("invalid DSSE payload encoding: {error}"))?;
    let pae = pae(&envelope.payload_type, &payload);
    let (algorithm, digest, key_details) = match certificate.key {
        SigningKey::P256 => (
            "SHA2_256",
            sha2::Sha256::digest(pae).to_vec(),
            "PKIX_ECDSA_P256_SHA_256",
        ),
        SigningKey::P384 => (
            "SHA2_384",
            sha2::Sha384::digest(pae).to_vec(),
            "PKIX_ECDSA_P384_SHA_384",
        ),
    };
    crate::hashedrekord::v2_body(
        algorithm,
        &digest,
        signature,
        key_details,
        &serde_json::json!({"x509Certificate": {"rawBytes": STANDARD.encode(&certificate.der)}}),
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
    let key = signing_key(&spki)?;
    // A Fulcio leaf must allow digital signatures and must not sign certificates, as
    // sigstore-python requires.
    let usage =
        x509::key_usage(&certificate).map_err(|error| format!("Fulcio certificate: {error}"))?;
    if !usage.is_some_and(|usage| usage.digital_signature() && !usage.key_cert_sign())
        || !x509::states_usage(&certificate, ID_KP_CODE_SIGNING)
            .map_err(|error| format!("Fulcio certificate: {error}"))?
    {
        return Err("Fulcio certificate is not for code signing".into());
    }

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
    let issuer = oidc_issuer(&extensions)?;

    Ok(CertificateInfo {
        der,
        spki,
        key,
        identity: identities.into_iter().next().unwrap_or_default(),
        issuer,
        extensions,
        not_before,
        not_after,
    })
}

/// The OIDC issuer that Fulcio names in either of its issuer extensions, which must agree
/// when it names both, as Fulcio does today.
fn oidc_issuer(extensions: &[(ObjectIdentifier, Vec<u8>)]) -> Result<String, String> {
    // Every extension occurs once at most, so each issuer extension is absent or single.
    let value = |oid| {
        extensions
            .iter()
            .find(|(id, _)| *id == oid)
            .map(|(_, bytes)| bytes)
    };
    let v1 = value(FULCIO_ISSUER_V1_OID)
        .map(|bytes| {
            der::asn1::Utf8StringRef::from_der(bytes)
                .map(|issuer| issuer.to_string())
                .or_else(|_| {
                    std::str::from_utf8(bytes)
                        .map(str::to_owned)
                        .map_err(der::Error::from)
                })
                .map_err(|error| format!("malformed Fulcio issuer extension: {error}"))
        })
        .transpose()?;
    let v2 = value(FULCIO_ISSUER_V2_OID)
        .map(|bytes| {
            der::asn1::Utf8StringRef::from_der(bytes)
                .map(|issuer| issuer.to_string())
                .map_err(|error| format!("malformed Fulcio issuer extension: {error}"))
        })
        .transpose()?;
    match (v1, v2) {
        (Some(v1), Some(v2)) if v1 != v2 => Err("Fulcio OIDC issuer extensions disagree".into()),
        (Some(issuer), _) | (None, Some(issuer)) => Ok(issuer),
        (None, None) => Err("Fulcio certificate requires an OIDC issuer extension".into()),
    }
}

/// The curve of a Fulcio leaf's key. Sigstore clients sign with an ephemeral P-256 or P-384
/// key, and with SHA-256 or SHA-384 to match.
fn signing_key(spki: &[u8]) -> Result<SigningKey, String> {
    let spki = SubjectPublicKeyInfoRef::try_from(spki)
        .map_err(|error| format!("invalid Fulcio public key: {error}"))?;
    let curve = spki
        .algorithm
        .parameters
        .and_then(|parameters| parameters.decode_as::<ObjectIdentifier>().ok());
    match (spki.algorithm.oid, curve) {
        (ID_EC_PUBLIC_KEY, Some(SECP_256_R_1)) => Ok(SigningKey::P256),
        (ID_EC_PUBLIC_KEY, Some(SECP_384_R_1)) => Ok(SigningKey::P384),
        _ => Err("Fulcio certificate key is neither P-256 nor P-384".into()),
    }
}

/// Verifies the certificate's chain at `validation_time` and returns the key of its issuer.
///
/// Each Fulcio authority's chain is tried on its own, as sigstore-go does, so a path cannot
/// join one authority's intermediate to another's root while both are valid.
fn verify_certificate_chain(
    certificate_der: &[u8],
    validation_time: i64,
    root: &TrustedRoot,
) -> Result<Vec<u8>, String> {
    let mut failure = String::new();
    for authority in root.fulcio_authorities_at(validation_time)? {
        let verified = x509::Listed::new(&authority.certificates, false).and_then(|listed| {
            x509::verify(
                certificate_der,
                &listed,
                validation_time,
                ID_KP_CODE_SIGNING,
            )
        });
        match verified {
            Ok(issuer_spki) => return Ok(issuer_spki),
            Err(error) => failure = error,
        }
    }
    Err(format!("Fulcio {failure}"))
}

fn verify_dsse_signature(
    envelope: &DsseEnvelope,
    certificate: &CertificateInfo,
) -> Result<(), String> {
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|error| format!("invalid DSSE payload encoding: {error}"))?;
    let signature = STANDARD
        .decode(&envelope.signatures[0].sig)
        .map_err(|error| format!("invalid DSSE signature encoding: {error}"))?;
    let pae = pae(&envelope.payload_type, &payload);
    let scheme = match certificate.key {
        SigningKey::P256 => Scheme::EcdsaP256Sha256,
        SigningKey::P384 => Scheme::EcdsaP384Sha384,
    };
    verify_spki(&certificate.spki, scheme, &pae, &signature)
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
