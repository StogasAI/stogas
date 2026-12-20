//! Networkless RFC 3161/CMS timestamp verification.

use crate::{
    crypto::{ED25519_OID, Scheme, verify_spki},
    sigstore::SignedTimestamp,
    trust_root::{Authority, TrustedRoot},
    x509,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier},
};
use const_oid::{ObjectIdentifier, db};
use der::{
    Decode as _, Encode as _, Sequence,
    asn1::{BitString, GeneralizedTime, Int, OctetString},
};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use std::collections::HashSet;
use x509_cert::{
    Certificate,
    ext::{
        Extensions,
        pkix::name::{GeneralName, GeneralNames},
    },
    serial_number::SerialNumber,
};

const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_SIGNED_DATA: ObjectIdentifier = db::rfc5911::ID_SIGNED_DATA;
const OID_MESSAGE_DIGEST: ObjectIdentifier = db::rfc6268::ID_MESSAGE_DIGEST;
const OID_CONTENT_TYPE: ObjectIdentifier = db::rfc5911::ID_CONTENT_TYPE;
const OID_TIME_STAMPING: ObjectIdentifier = db::rfc5280::ID_KP_TIME_STAMPING;
/// RFC 2634's ESS signing certificate, which identifies the signer by its SHA-1 digest.
const OID_SIGNING_CERTIFICATE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
/// RFC 5035's version, which names its digest algorithm.
const OID_SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const MAX_TIMESTAMPS: usize = 4;
const MAX_CMS_CERTIFICATES: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct AlgorithmIdentifier {
    algorithm: ObjectIdentifier,
    #[asn1(optional = "true")]
    parameters: Option<der::Any>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifier,
    hashed_message: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Accuracy {
    #[asn1(optional = "true")]
    seconds: Option<u64>,
    #[asn1(context_specific = "0", optional = "true")]
    millis: Option<u16>,
    #[asn1(context_specific = "1", optional = "true")]
    micros: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TstInfo {
    version: u8,
    policy: ObjectIdentifier,
    message_imprint: MessageImprint,
    serial_number: Int,
    gen_time: GeneralizedTime,
    #[asn1(optional = "true")]
    accuracy: Option<Accuracy>,
    #[asn1(default = "default_false")]
    ordering: bool,
    #[asn1(optional = "true")]
    nonce: Option<Int>,
    #[asn1(context_specific = "0", optional = "true", tag_mode = "EXPLICIT")]
    tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", optional = "true", tag_mode = "IMPLICIT")]
    extensions: Option<Extensions>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct PkiStatusInfo {
    status: u8,
    #[asn1(optional = "true")]
    fail_info: Option<BitString>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TimeStampResponse {
    status: PkiStatusInfo,
    #[asn1(optional = "true")]
    time_stamp_token: Option<der::Any>,
}

/// RFC 5035's identifier of the signing certificate. Its digest algorithm defaults to SHA-256.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct EssCertIdV2 {
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifier>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<IssuerSerial>,
}

/// RFC 2634's identifier, whose digest is SHA-1.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct EssCertId {
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<IssuerSerial>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<der::Any>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SigningCertificate {
    certs: Vec<EssCertId>,
    #[asn1(optional = "true")]
    policies: Option<der::Any>,
}

const fn default_false() -> bool {
    false
}

/// Verifies every timestamp and returns their times in Unix seconds, earliest first.
pub fn verify_all(
    timestamps: &[SignedTimestamp],
    signature: &[u8],
    root: &TrustedRoot,
) -> Result<Vec<i64>, String> {
    if timestamps.len() > MAX_TIMESTAMPS {
        return Err("too many RFC 3161 timestamps".into());
    }
    let mut contents = HashSet::new();
    let mut times = Vec::with_capacity(timestamps.len());
    for timestamp in timestamps {
        let bytes = STANDARD
            .decode(&timestamp.signed_timestamp)
            .map_err(|error| format!("invalid RFC 3161 timestamp encoding: {error}"))?;
        let (time, content) = verify_timestamp(&bytes, signature, root)?;
        // The signed TSTInfo names a token however a bundle wraps it or what it leaves unsigned.
        if !contents.insert(content) {
            return Err("a bundle repeats an RFC 3161 timestamp".into());
        }
        times.push(time);
    }
    times.sort_unstable();
    Ok(times)
}

/// The earliest time that `timestamps` state, in Unix seconds, before any of them is checked:
/// the value that [`verify_all`] returns once every one verifies.
pub fn claimed_time(timestamps: &[SignedTimestamp]) -> Option<i64> {
    if timestamps.len() > MAX_TIMESTAMPS {
        return None;
    }
    let times = timestamps.iter().map(|timestamp| {
        let bytes = STANDARD.decode(&timestamp.signed_timestamp).ok()?;
        let (info, _, _) = parse_timestamp(&bytes).ok()?;
        i64::try_from(info.gen_time.to_unix_duration().as_secs()).ok()
    });
    times.collect::<Option<Vec<_>>>()?.into_iter().min()
}

/// Verifies one token and returns its time in Unix seconds and its signed `TSTInfo`.
fn verify_timestamp(
    token: &[u8],
    signature: &[u8],
    root: &TrustedRoot,
) -> Result<(i64, Vec<u8>), String> {
    let (info, signed_data, content) = parse_timestamp(token)?;
    // TSTInfo takes X.509's extensions, whose critical flag says that a reader must understand
    // the extension, and this verifier understands none.
    if info.version != 1
        || info.accuracy.as_ref().is_some_and(|accuracy| {
            accuracy
                .millis
                .is_some_and(|value| !(1..=999).contains(&value))
                || accuracy
                    .micros
                    .is_some_and(|value| !(1..=999).contains(&value))
        })
        || info
            .extensions
            .as_ref()
            .is_some_and(|extensions| extensions.iter().any(|extension| extension.critical))
    {
        return Err("unsupported RFC 3161 TSTInfo".into());
    }
    verify_message_imprint(&info.message_imprint, signature)?;
    let time = info.gen_time.to_unix_duration().as_secs();
    let time = i64::try_from(time).map_err(|_| "RFC 3161 timestamp is too large".to_owned())?;
    let authorities = root.tsa_authorities_at(time);
    if authorities.is_empty() {
        return Err("no TSA authority was valid at the RFC 3161 time".into());
    }
    let embedded = extract_certificates(&signed_data)?;
    // Each authority on its own, as sigstore-go checks them: a token cannot borrow another
    // authority's root or intermediates while both are valid.
    let mut failure = String::new();
    for authority in authorities {
        match verify_under(authority, &signed_data, &content, &embedded, time) {
            Ok(()) => return Ok((time, content)),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

/// Verifies a token under one authority. An authority that lists its signing certificate
/// accepts only that certificate, as sigstore-go does; otherwise the token must embed it. The
/// other certificates that a token embeds may complete the path to the authority's root, as
/// sigstore-go and sigstore-python take them; the root alone decides what the path trusts.
fn verify_under(
    authority: &Authority,
    signed_data: &SignedData,
    content: &[u8],
    embedded: &[Certificate],
    time: i64,
) -> Result<(), String> {
    let listed =
        x509::Listed::new(&authority.certificates, true).map_err(|error| format!("TSA {error}"))?;
    let mut candidates = embedded.to_vec();
    if let Some(leaf) = listed.leaf {
        candidates.push(
            Certificate::from_der(leaf)
                .map_err(|error| format!("invalid TSA certificate: {error}"))?,
        );
    }
    let signer = verify_cms(signed_data, content, &candidates)?;
    let signer_der = signer
        .to_der()
        .map_err(|error| format!("could not encode TSA signer certificate: {error}"))?;
    if listed.leaf.is_some_and(|leaf| leaf != signer_der) {
        return Err("RFC 3161 signer is not the certificate that the TSA authority lists".into());
    }
    verify_tsa_profile(&signer)?;
    let mut intermediates = listed.intermediates.to_vec();
    for certificate in embedded {
        let der = certificate
            .to_der()
            .map_err(|error| format!("could not encode RFC 3161 certificate: {error}"))?;
        if der != signer_der && der != listed.root && !intermediates.contains(&der) {
            intermediates.push(der);
        }
    }
    let listed = x509::Listed {
        intermediates: &intermediates,
        ..listed
    };
    x509::verify(&signer_der, &listed, time, OID_TIME_STAMPING)
        .map_err(|error| format!("TSA {error}"))?;
    Ok(())
}

fn parse_timestamp(token: &[u8]) -> Result<(TstInfo, SignedData, Vec<u8>), String> {
    let content_info = match TimeStampResponse::from_der(token) {
        Ok(response) => {
            if !matches!(response.status.status, 0 | 1) {
                return Err("RFC 3161 response was not granted".into());
            }
            let encoded = response
                .time_stamp_token
                .ok_or_else(|| "RFC 3161 response has no token".to_owned())?
                .to_der()
                .map_err(|error| format!("could not encode RFC 3161 token: {error}"))?;
            ContentInfo::from_der(&encoded)
                .map_err(|error| format!("invalid RFC 3161 ContentInfo: {error}"))?
        }
        Err(_) => ContentInfo::from_der(token)
            .map_err(|error| format!("invalid RFC 3161 token: {error}"))?,
    };
    if content_info.content_type != OID_SIGNED_DATA {
        return Err("RFC 3161 ContentInfo is not SignedData".into());
    }
    let signed_data = SignedData::from_der(
        &content_info
            .content
            .to_der()
            .map_err(|error| format!("could not encode RFC 3161 SignedData: {error}"))?,
    )
    .map_err(|error| format!("invalid RFC 3161 SignedData: {error}"))?;
    if signed_data.encap_content_info.econtent_type != OID_TST_INFO {
        return Err("RFC 3161 SignedData does not contain TSTInfo".into());
    }
    let content = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| "RFC 3161 SignedData has detached content".to_owned())?
        .value()
        .to_vec();
    let info = TstInfo::from_der(&content)
        .map_err(|error| format!("invalid RFC 3161 TSTInfo: {error}"))?;
    Ok((info, signed_data, content))
}

fn verify_message_imprint(imprint: &MessageImprint, signature: &[u8]) -> Result<(), String> {
    let digest = hash(imprint.hash_algorithm.algorithm, signature)?;
    if digest != imprint.hashed_message.as_bytes() {
        return Err("RFC 3161 message imprint does not bind the signature".into());
    }
    Ok(())
}

fn verify_cms(
    signed_data: &SignedData,
    content: &[u8],
    certificates: &[Certificate],
) -> Result<Certificate, String> {
    let signers = &signed_data.signer_infos.0;
    if signers.len() != 1 {
        return Err("RFC 3161 requires exactly one CMS signer".into());
    }
    let signer = signers
        .get(0)
        .ok_or_else(|| "RFC 3161 CMS signer is absent".to_owned())?;
    if !signed_data
        .digest_algorithms
        .iter()
        .any(|algorithm| algorithm.oid == signer.digest_alg.oid)
    {
        return Err("RFC 3161 SignedData does not list its signer's digest algorithm".into());
    }
    let certificate = find_signer(&signer.sid, certificates)?;
    let attributes = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| "RFC 3161 CMS signer has no signed attributes".to_owned())?;
    verify_single_attribute_digest(
        attributes,
        OID_MESSAGE_DIGEST,
        &hash(signer.digest_alg.oid, content)?,
    )?;
    verify_single_attribute_oid(attributes, OID_CONTENT_TYPE, OID_TST_INFO)?;
    verify_signing_certificate(attributes, &certificate)?;

    let attributes = reencode_attributes(attributes)?;
    let scheme = scheme_for_signer(
        &certificate,
        signer.digest_alg.oid,
        signer.signature_algorithm.oid,
    )?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|error| format!("could not encode TSA signer key: {error}"))?;
    verify_spki(&spki, scheme, &attributes, signer.signature.as_bytes())
        .map_err(|error| format!("RFC 3161 CMS signature failed: {error}"))?;
    Ok(certificate)
}

fn extract_certificates(signed_data: &SignedData) -> Result<Vec<Certificate>, String> {
    let certificates = signed_data
        .certificates
        .as_ref()
        .map(|set| {
            set.0
                .iter()
                .filter_map(|choice| match choice {
                    CertificateChoices::Certificate(certificate) => Some(certificate.clone()),
                    CertificateChoices::Other(_) => None,
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if certificates.len() > MAX_CMS_CERTIFICATES {
        return Err("RFC 3161 CMS certificate set exceeds resource limits".into());
    }
    Ok(certificates)
}

fn find_signer(id: &SignerIdentifier, certificates: &[Certificate]) -> Result<Certificate, String> {
    let mut matches: Vec<&Certificate> = Vec::new();
    for certificate in certificates.iter().filter(|certificate| match id {
        SignerIdentifier::IssuerAndSerialNumber(issuer) => {
            certificate.tbs_certificate().issuer() == &issuer.issuer
                && certificate.tbs_certificate().serial_number() == &issuer.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(expected) => {
            certificate
                .tbs_certificate()
                .extensions()
                .into_iter()
                .flat_map(|extensions| extensions.iter())
                .find(|extension| extension.extn_id == db::rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER)
                .and_then(|extension| {
                    x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(
                        extension.extn_value.as_bytes(),
                    )
                    .ok()
                })
                .as_ref()
                == Some(expected)
        }
    }) {
        // Timestamp authorities embed the signing certificate that trusted roots also list.
        if !matches.contains(&certificate) {
            matches.push(certificate);
        }
    }
    let [signer] = matches[..] else {
        return Err("RFC 3161 signer identifier is absent or ambiguous".into());
    };
    Ok(signer.clone())
}

fn verify_single_attribute_digest(
    attributes: &x509_cert::attr::Attributes,
    oid: ObjectIdentifier,
    expected: &[u8],
) -> Result<(), String> {
    let matches = attributes
        .iter()
        .filter(|attribute| attribute.oid == oid)
        .collect::<Vec<_>>();
    if matches.len() != 1 || matches[0].values.len() != 1 {
        return Err("RFC 3161 CMS message-digest attribute is absent or ambiguous".into());
    }
    let value = matches[0]
        .values
        .get(0)
        .ok_or_else(|| "RFC 3161 CMS message digest is absent".to_owned())?
        .to_der()
        .map_err(|error| format!("could not encode CMS message digest: {error}"))?;
    let digest = <&der::asn1::OctetStringRef>::from_der(&value)
        .map_err(|error| format!("invalid CMS message digest: {error}"))?;
    if digest.as_bytes() != expected {
        return Err("RFC 3161 CMS message digest differs from TSTInfo".into());
    }
    Ok(())
}

fn verify_single_attribute_oid(
    attributes: &x509_cert::attr::Attributes,
    oid: ObjectIdentifier,
    expected: ObjectIdentifier,
) -> Result<(), String> {
    let matches = attributes
        .iter()
        .filter(|attribute| attribute.oid == oid)
        .collect::<Vec<_>>();
    if matches.len() != 1 || matches[0].values.len() != 1 {
        return Err("RFC 3161 CMS content-type attribute is absent or ambiguous".into());
    }
    let value = matches[0]
        .values
        .get(0)
        .ok_or_else(|| "RFC 3161 CMS content type is absent".to_owned())?
        .decode_as::<ObjectIdentifier>()
        .map_err(|error| format!("invalid CMS content type: {error}"))?;
    if value != expected {
        return Err("RFC 3161 CMS content type is not TSTInfo".into());
    }
    Ok(())
}

/// RFC 3161 requires the ESS signing certificate attribute, which binds the signature to one
/// certificate so that another certificate for the same key cannot stand in for it. Each
/// version present appears once and must name the signer first, by digest and, when it says,
/// by issuer and serial number.
fn verify_signing_certificate(
    attributes: &x509_cert::attr::Attributes,
    signer: &Certificate,
) -> Result<(), String> {
    for oid in [OID_SIGNING_CERTIFICATE, OID_SIGNING_CERTIFICATE_V2] {
        if attributes
            .iter()
            .filter(|attribute| attribute.oid == oid)
            .count()
            > 1
        {
            return Err("RFC 3161 signing-certificate attribute is repeated".into());
        }
    }
    let der = signer
        .to_der()
        .map_err(|error| format!("could not encode TSA signer certificate: {error}"))?;
    let mut present = false;
    for attribute in attributes.iter() {
        let invalid = || "RFC 3161 signing-certificate attribute is malformed".to_owned();
        let [value] = attribute.values.as_slice() else {
            if [OID_SIGNING_CERTIFICATE, OID_SIGNING_CERTIFICATE_V2].contains(&attribute.oid) {
                return Err(invalid());
            }
            continue;
        };
        let (digest, issuer_serial) = if attribute.oid == OID_SIGNING_CERTIFICATE_V2 {
            let value: SigningCertificateV2 = value.decode_as().map_err(|_| invalid())?;
            let first = value.certs.into_iter().next().ok_or_else(invalid)?;
            let algorithm = first
                .hash_algorithm
                .map_or(db::rfc5912::ID_SHA_256, |algorithm| algorithm.algorithm);
            (
                hash(algorithm, &der)? == first.cert_hash.as_bytes(),
                first.issuer_serial,
            )
        } else if attribute.oid == OID_SIGNING_CERTIFICATE {
            let value: SigningCertificate = value.decode_as().map_err(|_| invalid())?;
            let first = value.certs.into_iter().next().ok_or_else(invalid)?;
            (
                <sha1::Sha1 as sha1::Digest>::digest(&der)[..] == *first.cert_hash.as_bytes(),
                first.issuer_serial,
            )
        } else {
            continue;
        };
        let named = issuer_serial.is_none_or(|issuer_serial| {
            issuer_serial.serial_number == *signer.tbs_certificate().serial_number()
                && issuer_serial.issuer.iter().any(|name| {
                    matches!(name, GeneralName::DirectoryName(name)
                        if name == signer.tbs_certificate().issuer())
                })
        });
        if !digest || !named {
            return Err("RFC 3161 signing-certificate attribute names another certificate".into());
        }
        present = true;
    }
    if !present {
        return Err("RFC 3161 CMS signer has no signing-certificate attribute".into());
    }
    Ok(())
}

fn reencode_attributes(attributes: &x509_cert::attr::Attributes) -> Result<Vec<u8>, String> {
    let values = attributes.iter().cloned().collect::<Vec<_>>();
    der::asn1::SetOfVec::try_from(values)
        .and_then(|set| set.to_der())
        .map_err(|error| format!("could not canonicalize RFC 3161 CMS attributes: {error}"))
}

fn scheme_for_signer(
    certificate: &Certificate,
    digest: ObjectIdentifier,
    signature: ObjectIdentifier,
) -> Result<Scheme, String> {
    let spki = certificate.tbs_certificate().subject_public_key_info();
    if spki.algorithm.oid == db::rfc5912::ID_EC_PUBLIC_KEY {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or_else(|| "TSA EC key has no curve".to_owned())?
            .decode_as::<ObjectIdentifier>()
            .map_err(|error| format!("invalid TSA EC curve: {error}"))?;
        return match (curve, digest, signature) {
            (
                db::rfc5912::SECP_256_R_1,
                db::rfc5912::ID_SHA_256,
                db::rfc5912::ECDSA_WITH_SHA_256,
            ) => Ok(Scheme::EcdsaP256Sha256),
            (
                db::rfc5912::SECP_256_R_1,
                db::rfc5912::ID_SHA_384,
                db::rfc5912::ECDSA_WITH_SHA_384,
            ) => Ok(Scheme::EcdsaP256Sha384),
            (
                db::rfc5912::SECP_384_R_1,
                db::rfc5912::ID_SHA_256,
                db::rfc5912::ECDSA_WITH_SHA_256,
            ) => Ok(Scheme::EcdsaP384Sha256),
            (
                db::rfc5912::SECP_384_R_1,
                db::rfc5912::ID_SHA_384,
                db::rfc5912::ECDSA_WITH_SHA_384,
            ) => Ok(Scheme::EcdsaP384Sha384),
            _ => Err("unsupported TSA EC signature algorithm".into()),
        };
    }
    if spki.algorithm.oid == db::rfc5912::RSA_ENCRYPTION {
        // CMS names RSA signatures either by the key's algorithm or with their digest.
        return match (digest, signature) {
            (
                db::rfc5912::ID_SHA_256,
                db::rfc5912::RSA_ENCRYPTION | db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            ) => Ok(Scheme::RsaPkcs1Sha256),
            (
                db::rfc5912::ID_SHA_384,
                db::rfc5912::RSA_ENCRYPTION | db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION,
            ) => Ok(Scheme::RsaPkcs1Sha384),
            (
                db::rfc5912::ID_SHA_512,
                db::rfc5912::RSA_ENCRYPTION | db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION,
            ) => Ok(Scheme::RsaPkcs1Sha512),
            _ => Err("unsupported TSA RSA signature algorithm".into()),
        };
    }
    // RFC 8419: Ed25519 signs the signed attributes whole, which CMS digests with SHA-512.
    if spki.algorithm.oid == ED25519_OID
        && digest == db::rfc5912::ID_SHA_512
        && signature == ED25519_OID
    {
        return Ok(Scheme::Ed25519);
    }
    Err("unsupported TSA signer key".into())
}

/// RFC 3161 section 2.3: the signer's only extended key usage is time stamping, marked
/// critical. A key usage, which RFC 3161 leaves optional, must allow signing.
fn verify_tsa_profile(certificate: &Certificate) -> Result<(), String> {
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    let (critical, usage): (bool, ExtendedKeyUsage) = certificate
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse TSA EKU: {error}"))?
        .ok_or_else(|| "TSA certificate has no EKU".to_owned())?;
    if !critical || usage.0.as_slice() != [OID_TIME_STAMPING] {
        return Err("TSA certificate must have one critical timeStamping EKU".into());
    }
    let usage =
        x509::key_usage(certificate).map_err(|error| format!("TSA certificate: {error}"))?;
    if usage.is_some_and(|usage| {
        !(usage.digital_signature() || usage.non_repudiation()) || usage.key_cert_sign()
    }) {
        return Err("TSA certificate key usage does not allow signing timestamps".into());
    }
    Ok(())
}

fn hash(algorithm: ObjectIdentifier, value: &[u8]) -> Result<Vec<u8>, String> {
    match algorithm {
        db::rfc5912::ID_SHA_256 => Ok(Sha256::digest(value).to_vec()),
        db::rfc5912::ID_SHA_384 => Ok(Sha384::digest(value).to_vec()),
        db::rfc5912::ID_SHA_512 => Ok(Sha512::digest(value).to_vec()),
        _ => Err(format!("unsupported digest algorithm: {algorithm}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Fixture {
        signature: String,
        timestamp: String,
    }

    fn fixture() -> (Vec<u8>, SignedTimestamp, TrustedRoot) {
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../tests/fixtures/github-rfc3161-sha384.json"
        ))
        .unwrap();
        let signature = STANDARD.decode(fixture.signature).unwrap();
        let timestamp = SignedTimestamp {
            signed_timestamp: fixture.timestamp,
        };
        let root = TrustedRoot::from_json(include_str!(
            "../../../tests/fixtures/github-rfc3161-trusted-root.json"
        ))
        .unwrap();
        (signature, timestamp, root)
    }

    #[test]
    fn verifies_real_github_sha384_timestamp() {
        let (signature, timestamp, root) = fixture();
        assert_eq!(
            verify_all(&[timestamp], &signature, &root).unwrap(),
            [1_772_445_135]
        );
    }

    #[test]
    fn rejects_timestamp_imprint_and_cms_mutations() {
        let (signature, timestamp, root) = fixture();
        let mut changed_signature = signature.clone();
        changed_signature[0] ^= 1;
        assert!(verify_all(std::slice::from_ref(&timestamp), &changed_signature, &root).is_err());

        let mut token = STANDARD.decode(timestamp.signed_timestamp).unwrap();
        let last = token.len() - 1;
        token[last] ^= 1;
        let changed = SignedTimestamp {
            signed_timestamp: STANDARD.encode(token),
        };
        assert!(verify_all(&[changed], &signature, &root).is_err());
    }

    // timestamp.sigstore.dev embeds its signing certificate, which Sigstore's trusted root also
    // lists, so one certificate is found twice.
    #[test]
    fn verifies_a_production_sigstore_timestamp() {
        use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/rekor-v2-vectors.json"
        ))
        .unwrap();
        let root = TrustedRoot::from_json(
            &serde_json::json!({
                "mediaType": "application/vnd.dev.sigstore.trustedroot.v0.2+json",
                "timestampAuthorities": vectors["timestamp_authorities"]
            })
            .to_string(),
        )
        .unwrap();
        let signature: Signature = SigningKey::from_slice(&[9; 32])
            .unwrap()
            .sign_prehash(&Sha256::digest(
                b"exact document bytes, including its independent author signature\n",
            ))
            .unwrap();
        let signature = signature.normalize_s().to_der().as_bytes().to_vec();
        let timestamp = SignedTimestamp {
            signed_timestamp: vectors["document_signature_timestamp"]
                .as_str()
                .unwrap()
                .to_owned(),
        };
        assert_eq!(
            verify_all(std::slice::from_ref(&timestamp), &signature, &root).unwrap(),
            [1_795_464_419]
        );
        assert!(verify_all(&[timestamp], &[0; 64], &root).is_err());
    }

    #[test]
    fn official_timestamp_cases() {
        // Copied unchanged from sigstore/sigstore-conformance at
        // acb38c9ee4274fa058127e6a5a4cdb9e94e449e1 (test/assets/bundle-verify), which is licensed
        // under the Apache License 2.0. Each case's message signature is what its token dates.
        let cases = [
            ("rekor2-happy-path", true),
            ("rekor2-timestamp-with-embedded-cert", true),
            ("rekor2-timestamp-without-embedded-cert", true),
            ("rekor2-timestamp-with-expired-cert-chain", true),
            ("trust-root-tsa-validity-end-inclusive", true),
            // Bundle verification rejects this one because it dates the signature outside the
            // Fulcio certificate. Here it already fails: its base64 is line-wrapped, which Go
            // tolerates but no Sigstore client writes.
            ("rekor2-timestamp-with-incorrect-time_fail", false),
            (
                "rekor2-timestamp-outside-trust-root-tsa-validity_fail",
                false,
            ),
            ("rekor2-timestamp-outside-tsa-cert-validity_fail", false),
            ("rekor2-timestamp-payload-mismatch_fail", false),
            (
                "rekor2-timestamp-untrusted-tsa-with-embedded-cert_fail",
                false,
            ),
            (
                "rekor2-timestamp-untrusted-tsa-without-embedded-cert_fail",
                false,
            ),
            // From c1624868f2fc2ad15a67159304d70e8d74703294. Its other authority lists no
            // certificates, which no trusted root that this verifier reads may hold.
            ("rekor2-timestamp-wrong-tsa-validity-borrow_fail", false),
        ];
        let directory = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sigstore-conformance"
        );
        for (case, valid) in cases {
            let read =
                |file: &str| std::fs::read_to_string(format!("{directory}/{case}/{file}")).unwrap();
            let bundle: serde_json::Value =
                serde_json::from_str(&read("bundle.sigstore.json")).unwrap();
            let root = TrustedRoot::from_json(&read("trusted_root.json"));
            let signature = STANDARD
                .decode(bundle["messageSignature"]["signature"].as_str().unwrap())
                .unwrap();
            let timestamps: Vec<SignedTimestamp> = serde_json::from_value(
                bundle["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"]
                    .clone(),
            )
            .unwrap();
            let verified = root
                .map_err(|error| error.to_string())
                .and_then(|root| verify_all(&timestamps, &signature, &root));
            assert_eq!(verified.is_ok(), valid, "{case}: {verified:?}");
        }
    }

    // Synthetic authorities: a root that signs two timestamping leaves, as Sigstore's does, and
    // another root whose intermediate signs a third. Each token dates `signature.bin`.
    fn synthetic(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../../tests/fixtures/tsa-chain/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn authorities(chains: &[&[&str]]) -> TrustedRoot {
        let authorities: Vec<_> = chains
            .iter()
            .map(|chain| {
                let certificates: Vec<_> = chain
                    .iter()
                    .map(|name| {
                        serde_json::json!({"rawBytes": STANDARD.encode(synthetic(&format!("{name}.der")))})
                    })
                    .collect();
                serde_json::json!({
                    "subject": {}, "validFor": {"start": "2026-12-01T00:00:00Z"},
                    "certChain": {"certificates": certificates}
                })
            })
            .collect();
        TrustedRoot::from_json(
            &serde_json::json!({
                "mediaType": "application/vnd.dev.sigstore.trustedroot.v0.2+json",
                "timestampAuthorities": authorities
            })
            .to_string(),
        )
        .unwrap()
    }

    fn verify_tokens(tokens: &[&str], chains: &[&[&str]]) -> Result<Vec<i64>, String> {
        let tokens: Vec<_> = tokens
            .iter()
            .map(|token| synthetic(&format!("{token}.der")))
            .collect();
        verify_token_bytes(&tokens, chains)
    }

    fn verify_token_bytes(tokens: &[Vec<u8>], chains: &[&[&str]]) -> Result<Vec<i64>, String> {
        let timestamps: Vec<_> = tokens
            .iter()
            .map(|token| SignedTimestamp {
                signed_timestamp: STANDARD.encode(token),
            })
            .collect();
        verify_all(
            &timestamps,
            &synthetic("signature.bin"),
            &authorities(chains),
        )
    }

    /// `token` with its `SignedData` changed and nothing signed again.
    fn rewrapped(token: &[u8], change: impl FnOnce(&mut SignedData)) -> Vec<u8> {
        let (_, mut signed_data, _) = parse_timestamp(token).unwrap();
        change(&mut signed_data);
        ContentInfo {
            content_type: OID_SIGNED_DATA,
            content: der::Any::encode_from(&signed_data).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// `token-known-key` with its `TSTInfo` and signed attributes changed, its message digest
    /// recomputed, and its attributes signed again with the P-256 key [7; 32] that
    /// `leaf-known-key` certifies.
    fn resigned(
        change_info: impl FnOnce(&mut TstInfo),
        change_attributes: impl FnOnce(&mut Vec<x509_cert::attr::Attribute>),
    ) -> Vec<u8> {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
        rewrapped(&synthetic("token-known-key.der"), |signed_data| {
            let econtent = signed_data.encap_content_info.econtent.as_ref().unwrap();
            let mut info = TstInfo::from_der(econtent.value()).unwrap();
            change_info(&mut info);
            let content = info.to_der().unwrap();
            signed_data.encap_content_info.econtent =
                Some(der::Any::new(der::Tag::OctetString, content.clone()).unwrap());
            let mut signers = signed_data.signer_infos.0.clone().into_vec();
            let mut attributes = signers[0].signed_attrs.clone().unwrap().into_vec();
            let digest = der::Any::new(der::Tag::OctetString, Sha256::digest(&content).to_vec());
            for attribute in &mut attributes {
                if attribute.oid == OID_MESSAGE_DIGEST {
                    attribute.values = vec![digest.clone().unwrap()].try_into().unwrap();
                }
            }
            change_attributes(&mut attributes);
            let attributes = der::asn1::SetOfVec::try_from(attributes).unwrap();
            let signature: Signature = SigningKey::from_slice(&[7; 32])
                .unwrap()
                .sign(&attributes.to_der().unwrap());
            signers[0].signature =
                OctetString::new(signature.normalize_s().to_der().as_bytes()).unwrap();
            signers[0].signed_attrs = Some(attributes);
            signed_data.signer_infos = cms::signed_data::SignerInfos(signers.try_into().unwrap());
        })
    }

    /// `token-known-key` with its RFC 5035 attribute changed.
    fn with_signing_certificate(change: impl FnOnce(&mut SigningCertificateV2)) -> Vec<u8> {
        resigned(
            |_| (),
            |attributes| {
                let attribute = attributes
                    .iter_mut()
                    .find(|attribute| attribute.oid == OID_SIGNING_CERTIFICATE_V2)
                    .unwrap();
                let mut value: SigningCertificateV2 =
                    attribute.values.get(0).unwrap().decode_as().unwrap();
                change(&mut value);
                attribute.values = vec![der::Any::encode_from(&value).unwrap()]
                    .try_into()
                    .unwrap();
            },
        )
    }

    fn known(tokens: &[Vec<u8>]) -> Result<Vec<i64>, String> {
        verify_token_bytes(tokens, &[&["leaf-known-key", "root"]])
    }

    // RFC 2634's attribute names the signer by SHA-1, RFC 5035's by SHA-256, SHA-384 or SHA-512.
    // A token without the attribute is refused, since another certificate for the key could
    // sign it.
    #[test]
    fn a_token_names_its_signing_certificate() {
        let pinned: &[&[&str]] = &[&["leaf", "root"]];
        for token in [
            "token",
            "token-sha1",
            "token-ess-sha384",
            "token-ess-sha512",
        ] {
            assert!(verify_tokens(&[token], pinned).is_ok(), "{token}");
        }
        assert!(verify_tokens(&["token-without-signing-certificate"], pinned).is_err());
    }

    /// States RFC 5035's default digest, SHA-256, outright, which encodes the same value
    /// differently.
    fn state_sha256(value: &mut SigningCertificateV2) {
        value.certs[0].hash_algorithm = Some(AlgorithmIdentifier {
            algorithm: db::rfc5912::ID_SHA_256,
            parameters: None,
        });
    }

    // The attribute's first entry names the signer by its digest and, when it says, by its
    // issuer and serial number.
    #[test]
    fn the_signing_certificate_attribute_names_the_signer() {
        assert!(known(&[resigned(|_| (), |_| ())]).is_ok());
        assert!(known(&[with_signing_certificate(state_sha256)]).is_ok());
        // OpenSSL names the signer by digest alone; real tokens add its issuer and serial number.
        let leaf = Certificate::from_der(&synthetic("leaf-known-key.der")).unwrap();
        let named = |issuer: &x509_cert::name::Name, serial: &SerialNumber| {
            Some(IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(issuer.clone())],
                serial_number: serial.clone(),
            })
        };
        let (issuer, serial) = (
            leaf.tbs_certificate().issuer(),
            leaf.tbs_certificate().serial_number(),
        );
        let with_issuer_serial = with_signing_certificate(|value| {
            value.certs[0].issuer_serial = named(issuer, serial);
        });
        assert!(known(&[with_issuer_serial]).is_ok());
        let refused = [
            (
                "another digest",
                with_signing_certificate(|value| {
                    let mut hash = value.certs[0].cert_hash.as_bytes().to_vec();
                    hash[0] ^= 1;
                    value.certs[0].cert_hash = OctetString::new(hash).unwrap();
                }),
            ),
            (
                "a digest under another algorithm",
                with_signing_certificate(|value| {
                    value.certs[0].hash_algorithm = Some(AlgorithmIdentifier {
                        algorithm: db::rfc5912::ID_SHA_384,
                        parameters: None,
                    });
                }),
            ),
            (
                "another serial number",
                with_signing_certificate(|value| {
                    value.certs[0].issuer_serial =
                        named(issuer, &SerialNumber::new(&[99]).unwrap());
                }),
            ),
            (
                "another issuer",
                with_signing_certificate(|value| {
                    value.certs[0].issuer_serial = named(leaf.tbs_certificate().subject(), serial);
                }),
            ),
            (
                "no certificate",
                with_signing_certificate(|value| value.certs.clear()),
            ),
        ];
        for (case, token) in refused {
            assert!(known(&[token]).is_err(), "{case}");
        }
    }

    // Each version of the attribute appears once, with one value. The copies here name the
    // signer too, so only the repetition refuses them.
    #[test]
    fn each_signing_certificate_attribute_appears_once() {
        let v2 = |attributes: &[x509_cert::attr::Attribute]| {
            attributes
                .iter()
                .find(|attribute| attribute.oid == OID_SIGNING_CERTIFICATE_V2)
                .unwrap()
                .clone()
        };
        let restated = |attribute: &x509_cert::attr::Attribute| {
            let mut value: SigningCertificateV2 =
                attribute.values.get(0).unwrap().decode_as().unwrap();
            state_sha256(&mut value);
            der::Any::encode_from(&value).unwrap()
        };
        let repeated = resigned(
            |_| (),
            |attributes| {
                let mut second = v2(attributes);
                second.values = vec![restated(&second)].try_into().unwrap();
                attributes.push(second);
            },
        );
        assert!(known(&[repeated]).is_err());
        let two_values = resigned(
            |_| (),
            |attributes| {
                let attribute = attributes
                    .iter_mut()
                    .find(|attribute| attribute.oid == OID_SIGNING_CERTIFICATE_V2)
                    .unwrap();
                let first = attribute.values.get(0).unwrap().clone();
                attribute.values = vec![first, restated(attribute)].try_into().unwrap();
            },
        );
        assert!(known(&[two_values]).is_err());
        // RFC 2634's version beside it must name the signer as well.
        let sha1 = resigned(
            |_| (),
            |attributes| {
                let value = SigningCertificate {
                    certs: vec![EssCertId {
                        cert_hash: OctetString::new([0; 20]).unwrap(),
                        issuer_serial: None,
                    }],
                    policies: None,
                };
                attributes.push(x509_cert::attr::Attribute {
                    oid: OID_SIGNING_CERTIFICATE,
                    values: vec![der::Any::encode_from(&value).unwrap()]
                        .try_into()
                        .unwrap(),
                });
            },
        );
        assert!(known(&[sha1]).is_err());
    }

    #[test]
    fn signed_data_lists_its_signers_digest_algorithm() {
        let token = rewrapped(&synthetic("token-known-key.der"), |signed_data| {
            signed_data.digest_algorithms = vec![spki::AlgorithmIdentifierOwned {
                oid: db::rfc5912::ID_SHA_384,
                parameters: None,
            }]
            .try_into()
            .unwrap();
        });
        assert!(known(&[token]).is_err());
    }

    // TSTInfo takes X.509's extensions: one that is not critical may be ignored, but a critical
    // one must be understood.
    #[test]
    fn a_critical_tstinfo_extension_is_refused() {
        let with_extension = |critical| {
            resigned(
                |info| {
                    info.extensions = Some(vec![x509_cert::ext::Extension {
                        extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.99"),
                        critical,
                        extn_value: OctetString::new([5, 0]).unwrap(),
                    }]);
                },
                |_| (),
            )
        };
        assert!(known(&[with_extension(false)]).is_ok());
        assert!(known(&[with_extension(true)]).is_err());
    }

    // RSA PKCS#1 v1.5 signers, whose algorithm CMS names by the key or with its digest, and
    // RFC 8419's Ed25519, which signs the attributes whole and digests the content with SHA-512.
    #[test]
    fn rsa_and_ed25519_signers_verify() {
        let rsa: &[&[&str]] = &[&["leaf-rsa", "root"]];
        assert!(verify_tokens(&["token-rsa"], rsa).is_ok());
        assert!(verify_tokens(&["token-rsa-sha512"], rsa).is_ok());
        let named = |oid| {
            rewrapped(&synthetic("token-rsa.der"), |signed_data| {
                let mut signers = signed_data.signer_infos.0.clone().into_vec();
                signers[0].signature_algorithm.oid = oid;
                signed_data.signer_infos =
                    cms::signed_data::SignerInfos(signers.try_into().unwrap());
            })
        };
        assert!(
            verify_token_bytes(&[named(db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION)], rsa).is_ok()
        );
        assert!(
            verify_token_bytes(&[named(db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION)], rsa).is_err()
        );
        assert!(verify_tokens(&["token-ed25519"], &[&["root"]]).is_ok());
        assert!(verify_tokens(&["token-ed25519"], &[&["leaf-ed25519", "root"]]).is_ok());
    }

    // The certificates that a token embeds may complete its path, but only to the root of the
    // authority that verifies it.
    #[test]
    fn an_embedded_intermediate_completes_the_path_to_the_authoritys_root() {
        let other: &[&[&str]] = &[&["root-other"]];
        assert!(verify_tokens(&["token-intermediate-embedded"], other).is_ok());
        assert!(verify_tokens(&["token-intermediate"], other).is_err());
        assert!(verify_tokens(&["token-intermediate-embedded"], &[&["root"]]).is_err());
    }

    // As in sigstore-go, an authority that lists its signing certificate accepts no other,
    // and supplies it when the token leaves it out. Without one listed, the token must embed it.
    #[test]
    fn an_authority_that_lists_its_signing_certificate_accepts_only_that_one() {
        let pinned: &[&[&str]] = &[&["leaf", "root"]];
        let unpinned: &[&[&str]] = &[&["root"]];
        assert!(verify_tokens(&["token-leaf-2"], pinned).is_err());
        assert!(verify_tokens(&["token-leaf-2"], unpinned).is_ok());
        assert!(verify_tokens(&["token-without-certificate"], pinned).is_ok());
        assert!(verify_tokens(&["token-without-certificate"], unpinned).is_err());
    }

    // The intermediate's issuer is the other root. Listed under the first root, it would
    // complete a path only with the other authority's root, which sigstore-go never builds.
    #[test]
    fn each_authority_verifies_its_own_chain() {
        assert!(verify_tokens(&["token-intermediate"], &[&["intermediate", "root-other"]]).is_ok());
        assert!(
            verify_tokens(
                &["token-intermediate"],
                &[&["intermediate", "root"], &["root-other"]]
            )
            .is_err()
        );
        // A root may issue only for timestamping, and here it does not.
        assert!(verify_tokens(&["token"], &[&["leaf", "root-server"]]).is_err());
    }

    // A token counts once however a bundle wraps it or what it adds outside its signature.
    #[test]
    fn a_bundle_cannot_repeat_a_token_and_every_token_counts() {
        let pinned: &[&[&str]] = &[&["leaf", "root"]];
        assert!(verify_tokens(&["token", "token"], pinned).is_err());
        // OpenSSL wrote these two within one second with one serial number, so they sign the
        // same TSTInfo and are one timestamp.
        assert!(verify_tokens(&["token", "token-sha1"], pinned).is_err());
        let times = verify_tokens(&["token", "token-known-key"], &[&["root"]]).unwrap();
        assert_eq!(times.len(), 2);
        assert!(times.is_sorted());
        let token = synthetic("token.der");
        let wrapped = TimeStampResponse {
            status: PkiStatusInfo {
                status: 0,
                fail_info: None,
            },
            time_stamp_token: Some(der::Any::from_der(&token).unwrap()),
        }
        .to_der()
        .unwrap();
        assert!(verify_token_bytes(std::slice::from_ref(&wrapped), pinned).is_ok());
        assert!(verify_token_bytes(&[token.clone(), wrapped], pinned).is_err());
        let unsigned = rewrapped(&token, |signed_data| {
            let mut signers = signed_data.signer_infos.0.clone().into_vec();
            signers[0].unsigned_attrs = signers[0].signed_attrs.clone();
            signed_data.signer_infos = cms::signed_data::SignerInfos(signers.try_into().unwrap());
        });
        assert!(verify_token_bytes(&[token, unsigned], pinned).is_err());
    }

    // A key usage, which RFC 3161 leaves out, must allow signing and not certificate signing.
    #[test]
    fn the_signing_certificate_may_only_sign() {
        let profile = |name: &str| {
            verify_tsa_profile(&Certificate::from_der(&synthetic(&format!("{name}.der"))).unwrap())
        };
        for accepted in ["leaf", "leaf-non-repudiation", "leaf-no-key-usage"] {
            assert!(profile(accepted).is_ok(), "{accepted}");
        }
        for refused in ["leaf-cert-sign", "leaf-key-encipherment"] {
            assert!(profile(refused).is_err(), "{refused}");
        }
    }
}
