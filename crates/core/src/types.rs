use crate::{
    platform::GatewayReleasePlatforms,
    signing::{EncodedSignature, Signature},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggedDocument<T> {
    pub document: T,
    pub signature: StogasSignature,
    pub inclusion: Value,
}

/// A release manifest and the build proofs that name its files. The signed evidence that
/// lists it is the only Stogas signature over it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseEvidence<T> {
    pub document: T,
    /// GitHub's build proof, or in staging the placeholder of a local build.
    pub provenance: Value,
    /// GitLab's build proof of the same files, or in staging the placeholder of a local build.
    pub gitlab_provenance: Value,
}

/// One group of the signed hardware policy: chips that share a location, a processor and
/// firmware requirements. Masks are `0x` and 16 lowercase hexadecimal digits.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AmdSevSnpPolicy {
    pub chip_ids: Vec<String>,
    /// The company that runs the machines, as the operator states it.
    pub provider: String,
    /// The ISO 3166 code of the country, such as `FR`, or subdivision, such as `US-VA`, where
    /// the machines stand, as the operator states it.
    pub region: String,
    pub cpuid_family: u8,
    pub cpuid_model: u8,
    pub cpuid_stepping: u8,
    pub forbidden_platform_info_mask: String,
    pub minimum_tcb: stogas_sev_snp::TcbVersion,
    pub required_current_mitigation_mask: String,
    pub required_launch_mitigation_mask: String,
    pub required_platform_info_mask: String,
}

pub type AllowedCatalog = ReleaseEvidence<CatalogReleaseManifest>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogReleaseManifest {
    pub minimum_gateway_sequence: u64,
    pub artifacts: CatalogReleaseArtifacts,
    pub schema: String,
    pub sequence: u64,
    pub source: ReleaseSource,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogReleaseArtifacts {
    /// The catalog's root, which names by digest the parts that hold the rest.
    #[serde(rename = "catalog.json")]
    pub root: ReleaseArtifact,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSource {
    pub commit: String,
    pub repository: String,
    /// SHA-512 of the canonical JSON list of every source file's path, mode and SHA-512.
    pub sha512: String,
    pub tag: String,
}

pub type AllowedIgvm = ReleaseEvidence<GatewayReleaseManifest>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReleaseManifest {
    pub artifacts: GatewayReleaseArtifacts,
    pub build: GatewayReleaseBuild,
    pub minimum_catalog_sequence: u64,
    pub platforms: GatewayReleasePlatforms,
    pub source: ReleaseSource,
    pub schema: String,
    pub sequence: u64,
}

/// Every file of a gateway release except the manifest itself and the proofs of its build.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GatewayReleaseArtifacts {
    #[serde(rename = "gateway.igvm")]
    pub gateway_igvm: ReleaseArtifact,
    /// The files beside the image by name, such as the licenses and the bill of materials.
    #[serde(flatten)]
    pub others: BTreeMap<String, ReleaseArtifact>,
}

/// A file that a release manifest lists.
///
/// Build proofs, package registries and stores name it by its SHA-256. Its SHA-512 ties its bytes
/// to the Stogas signature over the manifest, so that the digest is as strong as the signature.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifact {
    pub sha256: String,
    pub sha512: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReleaseBuild {
    pub environment: GatewayReleaseBuildEnvironment,
    pub go_vendor_tree_sha512: String,
    pub go_version: String,
    pub guix_channel_commit: String,
    pub initramfs_sha512: String,
    pub input_sha512: BTreeMap<String, String>,
    pub kernel_config_sha512: String,
    pub kernel_version: String,
    pub linux_bz_image_sha512: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReleaseBuildEnvironment {
    pub lc_all: String,
    pub source_date_epoch: String,
    pub tz: String,
    pub umask: String,
}

/// How a release starts on AMD SEV-SNP.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReleaseSevSnp {
    pub check_kvm: bool,
    pub launch_measurement: String,
    pub launch_policies: LaunchPolicies,
    pub measurement_command: String,
    pub measurement_tool: String,
    pub measurement_tool_sha512: String,
    pub measurement_tool_version: String,
    /// The memory that the image's memory map describes to the guest.
    pub memory_mib: u32,
    pub vcpu_count: u16,
    pub vmm: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchValues {
    pub author_key_digest: String,
    pub family_id: String,
    pub host_data: String,
    pub id_key_digest: String,
    pub image_id: String,
    pub policy: String,
    pub vmpl: u8,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPolicies {
    pub policies: Vec<AmdSevSnpLaunchPolicy>,
    pub schema: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AmdSevSnpLaunchPolicy {
    pub launch: LaunchValues,
    pub product_name: String,
}

/// The signature of a document, with the name of the key that made it. JSON holds the name beside
/// the signature's parts.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "EncodedSignature", into = "EncodedSignature")]
pub struct StogasSignature {
    pub key_id: String,
    pub signature: Signature,
}

impl TryFrom<EncodedSignature> for StogasSignature {
    type Error = crate::signing::Error;

    fn try_from(mut encoded: EncodedSignature) -> Result<Self, Self::Error> {
        Ok(Self {
            key_id: encoded.key_id.take().ok_or(Self::Error::Encoding)?,
            signature: encoded.try_into()?,
        })
    }
}

impl From<StogasSignature> for EncodedSignature {
    fn from(signed: StogasSignature) -> Self {
        let mut encoded = Self::from(signed.signature);
        encoded.key_id = Some(signed.key_id);
        encoded
    }
}

/// Identity fields extracted from an untrusted raw report for collateral lookup only.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InspectedSnpQuote {
    pub chip_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuid_family: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuid_model: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuid_stepping: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    pub release_measurement: String,
    pub report_version: u32,
    pub reported_tcb: String,
}

/// One AMD KDS object: a product's ARK, ASK or CRL, or one platform's VCEK.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AmdCollateral {
    pub collateral_type: AmdCollateralType,
    /// The product whose ARK and ASK issue this object.
    pub ca_product_name: String,
    pub der_base64url: String,
    /// A VCEK's own KDS product, chip and reported TCB; product rows omit them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_tcb: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum AmdCollateralType {
    Ark,
    Ask,
    Crl,
    Vcek,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReleaseProvenance {
    /// GitHub's and GitLab's hosted runners each built the release and signed a proof.
    Builders,
    #[cfg(feature = "staging")]
    Staging,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerifiedRelease {
    /// When Rekor logged GitHub's build proof.
    pub github_logged_at_unix_ms: i64,
    /// When Rekor logged GitLab's build proof.
    pub gitlab_logged_at_unix_ms: i64,
    pub igvm_sha512: String,
    pub minimum_catalog_sequence: u64,
    /// How the release starts on each platform that its image supports.
    pub platforms: GatewayReleasePlatforms,
    pub provenance: ReleaseProvenance,
    pub release_tag: String,
    pub release_manifest_sha256: String,
    pub sequence: u64,
    pub source_commit: String,
    pub source_repository: String,
    pub source_sha512: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerifiedCatalogRelease {
    /// When Rekor logged GitHub's build proof.
    pub github_logged_at_unix_ms: i64,
    /// When Rekor logged GitLab's build proof.
    pub gitlab_logged_at_unix_ms: i64,
    pub minimum_gateway_sequence: u64,
    pub provenance: ReleaseProvenance,
    pub root_digest: String,
    pub root_size_bytes: u64,
    pub sequence: u64,
    pub source_commit: String,
    pub source_repository: String,
    pub source_sha512: String,
    pub source_tag: String,
}
