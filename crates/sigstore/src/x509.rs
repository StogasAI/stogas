//! Certificate chains under one authority of a trusted root.
//!
//! webpki checks each certificate below the root: its validity, basic constraints, path length,
//! name constraints and signature. It reads nothing of the root beyond its name, key and name
//! constraints, and no key usage at all. This module checks the root as Go's x509 does for
//! sigstore-go, and key usage as sigstore-python does. It also checks extended key usage
//! itself, because webpki requires the purpose on every certificate authority, where RFC 5280
//! lets one leave the extension out or allow any purpose.

use crate::crypto::WEBPKI_ALGORITHMS;
use const_oid::{
    ObjectIdentifier,
    db::{rfc5280, rfc5912::ANY_EXTENDED_KEY_USAGE},
};
use rustls_pki_types::{CertificateDer, UnixTime};
use std::{collections::HashSet, time::Duration};
use webpki::{
    EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath,
    anchor_from_trusted_cert,
};
use x509_cert::{
    Certificate,
    der::{Any, Decode as _, Encode as _, Tag},
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
};

/// The extensions that a root may mark critical: those that webpki processes on the
/// certificates below it.
const KNOWN_CRITICAL: [ObjectIdentifier; 6] = [
    rfc5280::ID_CE_KEY_USAGE,
    rfc5280::ID_CE_SUBJECT_ALT_NAME,
    rfc5280::ID_CE_BASIC_CONSTRAINTS,
    rfc5280::ID_CE_NAME_CONSTRAINTS,
    rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS,
    rfc5280::ID_CE_EXT_KEY_USAGE,
];

/// One authority's chain as a trusted root lists it, leaf-most first.
pub struct Listed<'a> {
    /// A timestamp authority's own signing certificate, when the list starts with one.
    pub leaf: Option<&'a [u8]>,
    pub intermediates: &'a [Vec<u8>],
    pub root: &'a [u8],
}

impl<'a> Listed<'a> {
    /// Splits an authority's certificates as sigstore-go does: the last is the root and the
    /// others are intermediates, except that a timestamp authority's first certificate is its
    /// signing certificate when it is no certificate authority.
    pub fn new(certificates: &'a [Vec<u8>], pins_leaf: bool) -> Result<Self, String> {
        let (root, rest) = certificates
            .split_last()
            .ok_or("authority contains no certificates")?;
        let (leaf, intermediates) = match rest.split_first() {
            Some((first, others)) if pins_leaf && !is_authority(first) => {
                (Some(first.as_slice()), others)
            }
            _ => (None, rest),
        };
        Ok(Self {
            leaf,
            intermediates,
            root,
        })
    }
}

/// Verifies `leaf` up to the listed root at `time` for `usage`, and returns the public key of
/// the certificate that issued the leaf.
///
/// The caller checks the leaf's own key usage and extended key usage, which differ between
/// Fulcio and timestamp authorities.
pub fn verify(
    leaf: &[u8],
    listed: &Listed<'_>,
    time: i64,
    usage: ObjectIdentifier,
) -> Result<Vec<u8>, String> {
    let seconds = u64::try_from(time).map_err(|_| "negative validation time".to_owned())?;
    let root = Certificate::from_der(listed.root)
        .map_err(|error| format!("invalid root certificate: {error}"))?;
    let path_limit = check_root(&root, time, usage)?;
    let root_der = CertificateDer::from(listed.root);
    let anchor = anchor_from_trusted_cert(&root_der)
        .map_err(|error| format!("invalid root certificate: {error}"))?;
    // webpki tries every path, so an intermediate that may not issue for this usage is left out
    // instead of failing a chain that another intermediate completes.
    let intermediates: Vec<_> = listed
        .intermediates
        .iter()
        .filter(|der| {
            Certificate::from_der(der).is_ok_and(|certificate| issues(&certificate, usage))
        })
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let leaf = CertificateDer::from(leaf);
    let end_entity = EndEntityCert::try_from(&leaf)
        .map_err(|error| format!("invalid end-entity certificate: {error}"))?;
    let within_limit = |path: &VerifiedPath<'_>| match path_limit {
        Some(limit) if path.intermediate_certificates().count() > usize::from(limit) => {
            Err(webpki::Error::PathLenConstraintViolated)
        }
        _ => Ok(()),
    };
    let path = end_entity
        .verify_for_usage(
            WEBPKI_ALGORITHMS,
            std::slice::from_ref(&anchor),
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
            WellFormed,
            None,
            Some(&within_limit),
        )
        .map_err(|error| format!("certificate-chain validation failed: {error}"))?;
    path.intermediate_certificates().next().map_or_else(
        || {
            Any::new(
                Tag::Sequence,
                path.anchor().subject_public_key_info.as_ref(),
            )
            .and_then(|spki| spki.to_der())
            .map_err(|error| format!("could not encode the issuer key: {error}"))
        },
        |issuer| Ok(issuer.subject_public_key_info().as_ref().to_vec()),
    )
}

/// The key usage of a certificate, or `None` when it states none.
pub fn key_usage(certificate: &Certificate) -> Result<Option<KeyUsage>, String> {
    certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map(|usage| usage.map(|(_, usage)| usage))
        .map_err(|error| format!("could not parse key usage: {error}"))
}

/// Whether a certificate's extended key usage includes `usage`. Unlike a certificate authority,
/// a leaf must state its purpose.
pub fn states_usage(certificate: &Certificate, usage: ObjectIdentifier) -> Result<bool, String> {
    let extended: Option<(bool, ExtendedKeyUsage)> = certificate
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse extended key usage: {error}"))?;
    Ok(extended.is_some_and(|(_, extended)| extended.0.contains(&usage)))
}

/// Checks a root as Go's x509 does: it is valid at `time`, is a certificate authority that may
/// sign certificates for `usage`, and has no critical extension that nothing processes.
/// Returns how many intermediates may follow it.
fn check_root(
    root: &Certificate,
    time: i64,
    usage: ObjectIdentifier,
) -> Result<Option<u8>, String> {
    let validity = root.tbs_certificate().validity();
    let within = |bound: x509_cert::time::Time| {
        i64::try_from(bound.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
    };
    if time < within(validity.not_before) || time > within(validity.not_after) {
        return Err("root certificate is not valid at the validation time".into());
    }
    let extensions = root.tbs_certificate().extensions().into_iter().flatten();
    let mut seen = HashSet::new();
    for extension in extensions {
        if !seen.insert(extension.extn_id) {
            return Err("root certificate repeats an extension".into());
        }
        if extension.critical && !KNOWN_CRITICAL.contains(&extension.extn_id) {
            return Err("root certificate has an unsupported critical extension".into());
        }
    }
    let constraints: Option<(bool, BasicConstraints)> = root
        .tbs_certificate()
        .get_extension()
        .map_err(|error| format!("could not parse root basic constraints: {error}"))?;
    let Some((_, constraints)) = constraints.filter(|(_, constraints)| constraints.ca) else {
        return Err("root certificate is not a certificate authority".into());
    };
    if !issues(root, usage) {
        return Err("root certificate may not issue certificates for this usage".into());
    }
    Ok(constraints.path_len_constraint)
}

/// Whether a certificate authority may sign certificates for `usage`: its key usage, if it
/// states one, includes certificate signing, and its extended key usage, if it states one,
/// names `usage` or any purpose. A malformed or repeated extension rules it out.
fn issues(certificate: &Certificate, usage: ObjectIdentifier) -> bool {
    let signs = key_usage(certificate)
        .is_ok_and(|key_usage| key_usage.is_none_or(|key_usage| key_usage.key_cert_sign()));
    let extended: Result<Option<(bool, ExtendedKeyUsage)>, _> =
        certificate.tbs_certificate().get_extension();
    signs
        && extended.is_ok_and(|extended| {
            extended.is_none_or(|(_, extended)| {
                extended
                    .0
                    .iter()
                    .any(|purpose| *purpose == usage || *purpose == ANY_EXTENDED_KEY_USAGE)
            })
        })
}

/// Whether a certificate's basic constraints make it a certificate authority.
fn is_authority(der: &[u8]) -> bool {
    Certificate::from_der(der).is_ok_and(|certificate| {
        let constraints: Result<Option<(bool, BasicConstraints)>, _> =
            certificate.tbs_certificate().get_extension();
        constraints
            .is_ok_and(|constraints| constraints.is_some_and(|(_, constraints)| constraints.ca))
    })
}

/// Accepts any well-formed extended key usage: [`verify`]'s callers and [`issues`] check the
/// purposes themselves.
struct WellFormed;

impl ExtendedKeyUsageValidator for WellFormed {
    fn validate(&self, mut purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        purposes.try_for_each(|purpose| purpose.map(drop))
    }
}

#[cfg(test)]
mod tests;
