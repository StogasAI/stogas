//! Sigstore trusted roots with deterministic time selection.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;

// Sigstore's v0.2 adds fields that this verifier does not need, and newer roots must use it.
const MEDIA_TYPES: [&str; 3] = [
    "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
    "application/vnd.dev.sigstore.trustedroot.v0.1+json",
    "application/vnd.dev.sigstore.trustedroot.v0.2+json",
];

// Evidence delivers Sigstore's current trusted root to every released verifier, so parsing
// ignores fields and skips logs that a later Sigstore format adds. A proof that needs a
// skipped log still fails.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRootDocument {
    media_type: String,
    #[serde(default)]
    certificate_authorities: Vec<CertificateAuthority>,
    #[serde(default)]
    tlogs: Vec<TransparencyLog>,
    #[serde(default)]
    ctlogs: Vec<TransparencyLog>,
    #[serde(default)]
    timestamp_authorities: Vec<CertificateAuthority>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificateAuthority {
    cert_chain: CertificateChain,
    #[serde(default)]
    valid_for: Option<Validity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificateChain {
    certificates: Vec<CertificateEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertificateEntry {
    raw_bytes: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransparencyLog {
    #[serde(default)]
    base_url: String,
    hash_algorithm: String,
    public_key: PublicKey,
    log_id: LogId,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicKey {
    raw_bytes: String,
    key_details: String,
    #[serde(default)]
    valid_for: Option<Validity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogId {
    key_id: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Validity {
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
}

/// When a key or an authority counts, in Unix seconds; both ends are inclusive.
#[derive(Clone, Copy, Debug)]
struct Window {
    start: i64,
    end: Option<i64>,
}

impl Window {
    /// Sigstore requires the start of every validity period, so a period without one is a
    /// malformed root, not a key that was always valid.
    fn parse(validity: Option<Validity>, label: &str) -> Result<Self, String> {
        let validity = validity.unwrap_or(Validity {
            start: None,
            end: None,
        });
        let start = validity
            .start
            .as_deref()
            .map(parse_time)
            .transpose()?
            .ok_or_else(|| format!("{label} validity has no start"))?;
        let end = validity.end.as_deref().map(parse_time).transpose()?;
        if end.is_some_and(|end| end < start) {
            return Err(format!("{label} validity ends before it starts"));
        }
        Ok(Self { start, end })
    }

    fn contains(self, time: i64) -> bool {
        time >= self.start && self.end.is_none_or(|end| time <= end)
    }
}

#[derive(Clone, Debug)]
pub struct LogKey {
    pub id: Vec<u8>,
    pub spki: Vec<u8>,
    /// The host of the log's base URL: the name that signs its checkpoints, and a Rekor v2
    /// checkpoint's origin.
    pub origin: String,
    validity: Window,
}

impl LogKey {
    /// When the trusted root starts this key's validity, in Unix seconds.
    pub(crate) const fn start(&self) -> i64 {
        self.validity.start
    }
}

#[derive(Clone, Debug)]
pub struct Authority {
    pub certificates: Vec<Vec<u8>>,
    validity: Window,
}

/// Sigstore's Fulcio, Rekor, CT and timestamp keys with their validity periods.
#[derive(Clone, Debug)]
pub struct TrustedRoot {
    fulcio: Vec<Authority>,
    rekor: Vec<LogKey>,
    ct: Vec<LogKey>,
    tsa: Vec<Authority>,
}

impl TrustedRoot {
    /// Parses a Sigstore trusted root. The caller vouches for it: take it from
    /// [`crate::verify_trust_update`], or from evidence whose verification did.
    ///
    /// # Errors
    /// Rejects malformed roots, unsupported media types and duplicate keys.
    pub fn from_json(json: &str) -> Result<Self, crate::Error> {
        Self::parse(json).map_err(crate::Error::Trust)
    }

    /// Sigstore's production trusted root as the TUF fixture captured it.
    #[cfg(test)]
    pub(crate) fn production() -> &'static Self {
        static ROOT: std::sync::LazyLock<TrustedRoot> = std::sync::LazyLock::new(|| {
            TrustedRoot::complete(include_str!(
                "../../../tests/fixtures/sigstore-tuf/trusted_root.json"
            ))
            .unwrap()
        });
        &ROOT
    }

    /// Parse a trusted root that has every key type the supported proofs use.
    pub(crate) fn complete(json: &str) -> Result<Self, String> {
        let root = Self::parse(json)?;
        if root.fulcio.is_empty() || root.rekor.is_empty() || root.ct.is_empty() {
            return Err("Sigstore trusted root is incomplete".into());
        }
        Ok(root)
    }

    fn parse(json: &str) -> Result<Self, String> {
        // A repeated key could read differently in another verifier.
        let document: TrustedRootDocument = crate::strict_json::from_slice(json.as_bytes())
            .and_then(serde_json::from_value)
            .map_err(|error| format!("invalid Sigstore trusted root: {error}"))?;
        if !MEDIA_TYPES.contains(&document.media_type.as_str()) {
            return Err("unsupported Sigstore trusted-root media type".into());
        }
        let fulcio = parse_authorities(document.certificate_authorities, "Fulcio")?;
        let tsa = parse_authorities(document.timestamp_authorities, "TSA")?;
        let rekor = parse_logs(document.tlogs, "Rekor", &REKOR_KEYS)?;
        let ct = parse_logs(document.ctlogs, "CT", &CT_KEYS)?;
        Ok(Self {
            fulcio,
            rekor,
            ct,
            tsa,
        })
    }

    pub(crate) fn fulcio_authorities_at(&self, time: i64) -> Result<Vec<&Authority>, String> {
        let authorities: Vec<_> = self
            .fulcio
            .iter()
            .filter(|authority| authority.validity.contains(time))
            .collect();
        if authorities.is_empty() {
            return Err("no certificate authority was valid for the authenticated time".into());
        }
        Ok(authorities)
    }

    pub(crate) fn rekor_key_at(&self, id: &[u8], time: i64) -> Result<&LogKey, String> {
        key_at(&self.rekor, id, time, "Rekor")
    }

    pub(crate) fn ct_key_at(&self, id: &[u8], time: i64) -> Result<&LogKey, String> {
        key_at(&self.ct, id, time, "CT")
    }

    pub(crate) fn tsa_authorities_at(&self, time: i64) -> Vec<&Authority> {
        self.tsa
            .iter()
            .filter(|authority| authority.validity.contains(time))
            .collect()
    }
}

fn parse_authorities(
    authorities: Vec<CertificateAuthority>,
    label: &str,
) -> Result<Vec<Authority>, String> {
    authorities
        .into_iter()
        .map(|authority| {
            if authority.cert_chain.certificates.is_empty() {
                return Err(format!("{label} authority contains no certificates"));
            }
            let certificates = authority
                .cert_chain
                .certificates
                .into_iter()
                .map(|certificate| decode(&certificate.raw_bytes, "certificate"))
                .collect::<Result<Vec<_>, _>>()?;
            // Authorities may share a root, as each new intermediate under it adds one, but a
            // chain lists each certificate once.
            let mut hashes = HashSet::new();
            for certificate in &certificates {
                if !hashes.insert(Sha256::digest(certificate).to_vec()) {
                    return Err(format!("duplicate {label} certificate"));
                }
            }
            Ok(Authority {
                certificates,
                validity: Window::parse(authority.valid_for, label)?,
            })
        })
        .collect()
}

/// The Rekor keys whose checkpoints and entry timestamps this crate verifies.
const REKOR_KEYS: [&str; 2] = ["PKIX_ECDSA_P256_SHA_256", "PKIX_ED25519"];
/// The CT log keys whose SCT signatures RFC 6962 and RFC 9162 allow: ECDSA, Ed25519 and RSA
/// PKCS#1 v1.5.
const CT_KEYS: [&str; 6] = [
    "PKIX_ECDSA_P256_SHA_256",
    "PKIX_ECDSA_P384_SHA_384",
    "PKIX_ED25519",
    "PKIX_RSA_PKCS1V15_2048_SHA256",
    "PKIX_RSA_PKCS1V15_3072_SHA256",
    "PKIX_RSA_PKCS1V15_4096_SHA256",
];

fn parse_logs(
    logs: Vec<TransparencyLog>,
    label: &str,
    supported: &[&str],
) -> Result<Vec<LogKey>, String> {
    let mut ids = HashSet::new();
    logs.into_iter()
        .filter(|log| {
            log.hash_algorithm == "SHA2_256"
                && supported.contains(&log.public_key.key_details.as_str())
        })
        .map(|log| {
            let spki = decode(&log.public_key.raw_bytes, "log public key")?;
            let id = decode(&log.log_id.key_id, "log id")?;
            if id.len() != 32 || !ids.insert(id.clone()) {
                return Err(format!("invalid or duplicate {label} log id"));
            }
            Ok(LogKey {
                id,
                spki,
                origin: host(&log.base_url),
                validity: Window::parse(log.public_key.valid_for, label)?,
            })
        })
        .collect()
}

/// Like sigstore-go's `url.Hostname`, so `https://log2025-1.rekor.sigstore.dev` names
/// `log2025-1.rekor.sigstore.dev`. Without a scheme there is no host, so no checkpoint matches.
fn host(base_url: &str) -> String {
    let Some((_, rest)) = base_url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    host.strip_prefix('[')
        .map_or_else(
            || host.split(':').next(),
            |bracketed| bracketed.split(']').next(),
        )
        .unwrap_or_default()
        .to_owned()
}

fn key_at<'a>(keys: &'a [LogKey], id: &[u8], time: i64, label: &str) -> Result<&'a LogKey, String> {
    keys.iter()
        .find(|key| key.id == id && key.validity.contains(time))
        .ok_or_else(|| format!("no {label} key was valid for the authenticated time"))
}

fn decode(value: &str, label: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(value)
        .map_err(|error| format!("invalid base64 {label}: {error}"))
}

fn parse_time(value: &str) -> Result<i64, String> {
    crate::rfc3339::unix_time(value)
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .ok_or_else(|| format!("invalid trusted-root time {value:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CHANGE: &str = "2026-01-01T00:00:00Z";

    fn log(seed: u8, valid_for: &serde_json::Value) -> serde_json::Value {
        json!({
            "baseUrl": "https://rekor.sigstore.dev", "hashAlgorithm": "SHA2_256",
            "publicKey": {"rawBytes": STANDARD.encode([seed; 4]), "keyDetails": "PKIX_ED25519", "validFor": valid_for},
            "logId": {"keyId": STANDARD.encode([seed; 32])}
        })
    }

    fn authority(seed: u8, valid_for: &serde_json::Value) -> serde_json::Value {
        json!({
            "subject": {}, "validFor": valid_for,
            "certChain": {"certificates": [{"rawBytes": STANDARD.encode([seed; 4])}]}
        })
    }

    // Sigstore replaces a key by ending the old key's validity and adding a new key, and
    // never deletes the old one. Each proof uses the key that was valid at its logged time.
    #[test]
    fn rotated_keys_verify_only_proofs_from_their_own_validity_window() {
        let root = TrustedRoot::from_json(
            &json!({
                "mediaType": MEDIA_TYPES[0],
                "tlogs": [
                    log(1, &json!({"start": "2021-01-12T11:53:27Z", "end": CHANGE})),
                    log(2, &json!({"start": CHANGE}))
                ],
                "certificateAuthorities": [
                    authority(1, &json!({"start": "2022-04-13T20:06:15Z", "end": CHANGE})),
                    authority(2, &json!({"start": CHANGE}))
                ],
                "ctlogs": [], "timestampAuthorities": []
            })
            .to_string(),
        )
        .unwrap();
        let change = parse_time(CHANGE).unwrap();
        let (before, after) = (change - 1, change + 1);

        assert_eq!(root.rekor_key_at(&[1; 32], before).unwrap().spki, [1; 4]);
        assert!(root.rekor_key_at(&[1; 32], after).is_err());
        assert!(root.rekor_key_at(&[2; 32], before).is_err());
        assert_eq!(root.rekor_key_at(&[2; 32], after).unwrap().spki, [2; 4]);
        // The boundary second belongs to both windows, so no proof falls between them.
        assert!(root.rekor_key_at(&[1; 32], change).is_ok());
        assert!(root.rekor_key_at(&[2; 32], change).is_ok());

        let fulcio = |time| {
            root.fulcio_authorities_at(time).map(|authorities| {
                authorities
                    .iter()
                    .map(|authority| authority.certificates.clone())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(fulcio(before).unwrap(), [[vec![1; 4]]]);
        assert_eq!(fulcio(after).unwrap(), [[vec![2; 4]]]);
        assert!(fulcio(parse_time("2020-01-01T00:00:00Z").unwrap()).is_err());
    }

    // Released verifiers read whatever trusted root current evidence carries.
    #[test]
    fn later_fields_and_unsupported_logs_do_not_reject_the_root() {
        let mut p384 = log(3, &json!({}));
        p384["publicKey"]["keyDetails"] = json!("PKIX_ECDSA_P384_SHA_384");
        let always = json!({"start": "1970-01-01T00:00:00Z"});
        let mut extended = log(1, &always);
        extended["operator"] = json!("sigstore.dev");
        extended["checkpointKeyId"] = json!({"keyId": STANDARD.encode([1; 32])});
        let root = TrustedRoot::complete(
            &json!({
                "mediaType": MEDIA_TYPES[0], "tlogs": [extended, p384], "ctlogs": [log(2, &always)],
                "certificateAuthorities": [authority(1, &always)], "signingConfig": {}
            })
            .to_string(),
        )
        .unwrap();
        assert!(root.rekor_key_at(&[1; 32], 0).is_ok());
        assert!(root.rekor_key_at(&[3; 32], 0).is_err());
        assert!(root.tsa_authorities_at(0).is_empty());
        let other =
            json!({"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.2"});
        assert!(TrustedRoot::complete(&other.to_string()).is_err());
    }

    // The official suite's `trust-root-tlog-missing-validity-start_fail`: a period without its
    // start is no period, for every kind of key that a proof can use.
    #[test]
    fn every_supported_key_and_authority_needs_a_validity_start() {
        let always = json!({"start": "1970-01-01T00:00:00Z"});
        let root = |field: &str, entry: serde_json::Value| {
            let mut root = json!({
                "mediaType": MEDIA_TYPES[0], "tlogs": [log(1, &always)], "ctlogs": [log(2, &always)],
                "certificateAuthorities": [authority(1, &always)],
                "timestampAuthorities": [authority(2, &always)]
            });
            root[field].as_array_mut().unwrap().push(entry);
            TrustedRoot::from_json(&root.to_string())
        };
        for validity in [json!({}), json!({"end": CHANGE}), json!({"start": "2026"})] {
            for (field, entry) in [
                ("tlogs", log(3, &validity)),
                ("ctlogs", log(3, &validity)),
                ("certificateAuthorities", authority(3, &validity)),
                ("timestampAuthorities", authority(3, &validity)),
            ] {
                assert!(root(field, entry).is_err(), "{field}: {validity}");
            }
        }
        let mut missing = log(3, &always);
        missing["publicKey"]
            .as_object_mut()
            .unwrap()
            .remove("validFor");
        assert!(root("tlogs", missing.clone()).is_err());
        // A log that no proof can use is skipped whole, as before.
        missing["publicKey"]["keyDetails"] = json!("PKIX_ECDSA_P384_SHA_384");
        assert!(root("tlogs", missing).is_ok());
        assert!(root("tlogs", log(3, &always)).is_ok());
    }

    // Sigstore requires new trusted roots to use v0.2, which only adds fields.
    #[test]
    fn accepts_each_published_media_type() {
        let root = |media_type: &str| {
            TrustedRoot::from_json(
                &json!({"mediaType": media_type, "tlogs": [log(1, &json!({"start": CHANGE}))]})
                    .to_string(),
            )
        };
        for media_type in MEDIA_TYPES {
            assert!(root(media_type).is_ok(), "{media_type}");
        }
        for media_type in [
            "application/vnd.dev.sigstore.trustedroot.v0.3+json",
            "application/vnd.dev.sigstore.trustedroot+json;version=0.2",
            "application/vnd.dev.sigstore.trustedroot.v0.2+json ",
            "",
        ] {
            assert!(root(media_type).is_err(), "{media_type}");
        }
    }

    #[test]
    fn names_each_log_by_its_base_url_host() {
        for (base_url, origin) in [
            (
                "https://log2025-1.rekor.sigstore.dev",
                "log2025-1.rekor.sigstore.dev",
            ),
            (
                "https://log2025-1.rekor.sigstore.dev/",
                "log2025-1.rekor.sigstore.dev",
            ),
            ("https://rekor.sigstore.dev/api/v1", "rekor.sigstore.dev"),
            (
                "https://user@log.example:8443/path?query#fragment",
                "log.example",
            ),
            ("https://log.example?query", "log.example"),
            ("http://[2001:db8::1]:8080/", "2001:db8::1"),
            ("log.example", ""),
            ("", ""),
        ] {
            assert_eq!(host(base_url), origin, "{base_url}");
        }
    }

    // A repeated key could read differently in another verifier, and a period that ends before
    // it starts holds no time.
    #[test]
    fn rejects_repeated_keys_and_inverted_periods() {
        let always = json!({"start": "1970-01-01T00:00:00Z"});
        let base = json!({"mediaType": MEDIA_TYPES[0], "tlogs": [log(1, &always)]}).to_string();
        assert!(TrustedRoot::from_json(&base).is_ok());
        let repeated = base.replacen('{', r#"{"mediaType": "other", "#, 1);
        assert!(TrustedRoot::from_json(&repeated).is_err());
        let inverted = json!({"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"});
        let inverted = json!({"mediaType": MEDIA_TYPES[0], "tlogs": [log(1, &inverted)]});
        assert!(TrustedRoot::from_json(&inverted.to_string()).is_err());
    }

    // Each new intermediate under a root adds an authority that lists the root again.
    #[test]
    fn authorities_may_share_a_root_but_a_chain_lists_each_certificate_once() {
        let chain = |certificates: &[u8]| {
            let certificates: Vec<_> = certificates
                .iter()
                .map(|seed| json!({"rawBytes": STANDARD.encode([*seed; 4])}))
                .collect();
            json!({
                "subject": {}, "validFor": {"start": "1970-01-01T00:00:00Z"},
                "certChain": {"certificates": certificates}
            })
        };
        let root = |authorities: serde_json::Value| {
            TrustedRoot::from_json(
                &json!({"mediaType": MEDIA_TYPES[0], "certificateAuthorities": authorities})
                    .to_string(),
            )
        };
        assert!(root(json!([chain(&[1, 9]), chain(&[2, 9])])).is_ok());
        assert!(root(json!([chain(&[9, 9])])).is_err());
    }

    // RFC 6962 lets CT logs sign with ECDSA or RSA, and RFC 9162 with Ed25519 too.
    #[test]
    fn ct_logs_may_use_every_key_that_signs_scts() {
        let always = json!({"start": "1970-01-01T00:00:00Z"});
        for details in [
            "PKIX_ECDSA_P384_SHA_384",
            "PKIX_RSA_PKCS1V15_2048_SHA256",
            "PKIX_RSA_PKCS1V15_4096_SHA256",
            "PKIX_ED25519",
        ] {
            let mut ct = log(3, &always);
            ct["publicKey"]["keyDetails"] = json!(details);
            let root = TrustedRoot::from_json(
                &json!({"mediaType": MEDIA_TYPES[0], "ctlogs": [ct]}).to_string(),
            )
            .unwrap();
            assert!(root.ct_key_at(&[3; 32], 0).is_ok(), "{details}");
        }
    }
}
