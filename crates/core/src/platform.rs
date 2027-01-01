//! The hardware platforms that gateways run on.
//!
//! The key manifest, evidence, a release, a boot and a session each say which platform their
//! hardware data belongs to, by the same name. A platform is what one implementation verifies, so
//! new hardware that this version cannot verify, of another vendor or of a new processor
//! generation, gets a name of its own, and adding it changes no format's version. This version
//! refuses a gateway on a platform that it does not know as `newer_format`, and still verifies
//! every other gateway.

use crate::{
    format::FormatError,
    types::{AmdCollateral, AmdSevSnpPolicy, GatewayReleaseSevSnp},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use stogas_sev_snp::PlatformRule;

/// A platform that this version verifies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Platform {
    #[serde(rename = "sev_snp")]
    SevSnp,
}

impl Platform {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SevSnp => "sev_snp",
        }
    }

    /// The platform of this name, or `None` for text that names no platform.
    ///
    /// # Errors
    /// Rejects a platform that this version does not know.
    pub(crate) fn named(name: &str) -> Result<Option<Self>, FormatError> {
        if name == Self::SevSnp.name() {
            return Ok(Some(Self::SevSnp));
        }
        let names_a_platform = (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !names_a_platform {
            return Ok(None);
        }
        Err(FormatError {
            found: format!("platform {name}"),
            expected: "the platform sev_snp",
            newer: true,
        })
    }

    /// Rejects a document whose `platform` this version does not know. A missing name, and text
    /// that names no platform, are left to the document's own checks, which reject them.
    pub(crate) fn check(document: &Value) -> Result<(), FormatError> {
        document
            .get("platform")
            .and_then(Value::as_str)
            .map_or(Ok(()), |name| Self::named(name).map(drop))
    }

    /// Where the platform's reports hold the 64 bytes that the guest chose.
    const fn report_data(self) -> std::ops::Range<usize> {
        match self {
            Self::SevSnp => 0x50..0x90,
        }
    }

    /// The 64 bytes that the guest chose for the hardware to sign, from a report of the platform's
    /// size. This does not verify the report.
    pub(crate) fn read_report_data(self, report: &[u8]) -> Option<&[u8; 64]> {
        let size = match self {
            Self::SevSnp => stogas_sev_snp::REPORT_SIZE,
        };
        if report.len() != size {
            return None;
        }
        report.get(self.report_data())?.try_into().ok()
    }
}

/// The hardware that the root approves on each platform. A platform's part only names hardware
/// that gateways may run on, so leaving out one that this version does not know accepts nothing
/// more.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApprovedPlatforms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sev_snp: Option<SevSnpApproval>,
    /// Platforms that this version does not know, as they came, because the signature covers them.
    #[serde(flatten)]
    pub others: BTreeMap<String, Value>,
}

/// The rules that AMD SEV-SNP reports must meet.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SevSnpApproval {
    pub hardware_policies: Vec<AmdSevSnpPolicy>,
}

impl ApprovedPlatforms {
    /// The hardware policies as platform rules. An approval without AMD SEV-SNP has none, and a
    /// report that no rule names fails.
    ///
    /// # Errors
    /// Rejects invalid hardware policies.
    pub(crate) fn rules(&self) -> Result<Vec<PlatformRule>, crate::Error> {
        self.sev_snp.as_ref().map_or_else(
            || Ok(Vec::new()),
            |platform| crate::validate_hardware_policies(&platform.hardware_policies),
        )
    }

    /// Whether `later` still approves every chip that this approval does, under the same rules.
    pub(crate) fn kept_by(&self, later: &Self) -> bool {
        fn policies(approval: &ApprovedPlatforms) -> &[AmdSevSnpPolicy] {
            approval
                .sev_snp
                .as_ref()
                .map_or(&[], |platform| &platform.hardware_policies)
        }
        policies(self).iter().all(|policy| {
            policies(later).iter().any(|other| {
                policy.rules() == other.rules()
                    && policy
                        .chip_ids
                        .iter()
                        .all(|chip_id| other.chip_ids.binary_search(chip_id).is_ok())
            })
        })
    }
}

/// What evidence carries to verify each platform's reports. None of it approves hardware.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EvidencePlatforms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sev_snp: Option<SevSnpEvidence>,
    /// Platforms that this version does not know, as they came, because the signature covers them.
    #[serde(flatten)]
    pub others: BTreeMap<String, Value>,
}

/// AMD's certificates and revocation lists, which verify AMD SEV-SNP reports.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SevSnpEvidence {
    pub vendor_collateral: Vec<AmdCollateral>,
}

impl EvidencePlatforms {
    pub(crate) fn vendor_collateral(&self) -> &[AmdCollateral] {
        self.sev_snp
            .as_ref()
            .map_or(&[], |platform| &platform.vendor_collateral)
    }
}

/// How a gateway release starts on each platform that its image supports.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GatewayReleasePlatforms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sev_snp: Option<GatewayReleaseSevSnp>,
    /// Platforms that this version does not know, as they came, because the release's digest
    /// covers them.
    #[serde(flatten)]
    pub others: BTreeMap<String, Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn another_platform_needs_a_newer_version() {
        assert_eq!(Platform::named("sev_snp"), Ok(Some(Platform::SevSnp)));
        for name in ["tdx", "sev_snp_2", &"a".repeat(32)] {
            let error = Platform::named(name).unwrap_err();
            assert_eq!(error.code(), "newer_format");
            assert_eq!(
                error.to_string(),
                format!("this version reads the platform sev_snp, not the newer platform {name}")
            );
        }
        // An error quotes only text that a platform could be named.
        for name in ["", "SEV_SNP", "tdx ", "tdx\n", "<b>", &"a".repeat(33)] {
            assert_eq!(Platform::named(name), Ok(None), "{name:?}");
        }
    }

    #[test]
    fn a_document_names_its_platform() {
        assert_eq!(Platform::check(&json!({ "platform": "sev_snp" })), Ok(()));
        let error = Platform::check(&json!({ "platform": "tdx" })).unwrap_err();
        assert_eq!(error.code(), "newer_format");
        for document in [
            json!({}),
            json!(null),
            json!([]),
            json!({ "platform": 1 }),
            json!({ "platform": "Intel TDX" }),
        ] {
            assert_eq!(Platform::check(&document), Ok(()), "{document}");
        }
    }

    #[test]
    fn the_wire_name_is_the_name() {
        assert_eq!(json!(Platform::SevSnp), json!(Platform::SevSnp.name()));
    }

    #[test]
    fn report_data_needs_a_whole_report() {
        let mut report = vec![0; stogas_sev_snp::REPORT_SIZE];
        report[0x50..0x90].fill(7);
        assert_eq!(Platform::SevSnp.read_report_data(&report), Some(&[7; 64]));
        for size in [0, 0x50, 0x90, report.len() - 1] {
            assert_eq!(Platform::SevSnp.read_report_data(&report[..size]), None);
        }
        report.push(0);
        assert_eq!(Platform::SevSnp.read_report_data(&report), None);
    }

    #[test]
    fn unknown_platforms_come_back_as_they_came() {
        fn read<T: serde::de::DeserializeOwned + Serialize>(part: &str) {
            for value in [
                json!({}),
                json!({ "tdx": { "any": [1, null, { "nested": 1.5 }] } }),
                json!({ "sev_snp": { part: [] }, "tdx": 1 }),
            ] {
                let platforms: T = serde_json::from_value(value.clone()).unwrap();
                assert_eq!(json!(platforms), value);
            }
            // A known platform's part keeps its strict shape.
            for value in [
                json!({ "sev_snp": {} }),
                json!({ "sev_snp": { part: [], "more": 1 } }),
            ] {
                assert!(serde_json::from_value::<T>(value).is_err());
            }
        }
        read::<ApprovedPlatforms>("hardware_policies");
        read::<EvidencePlatforms>("vendor_collateral");
    }
}
