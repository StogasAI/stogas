#![doc = include_str!("../README.md")]

pub(crate) use stogas_sigstore::{rfc3339, strict_json};
mod curves;
mod kem;
mod mlkem;
mod types;

pub mod attestation;
pub mod authority;
pub mod channel;
mod csr;
pub mod evidence;
pub mod format;
#[cfg(feature = "gateway")]
pub mod gateway;
pub mod log_batch;
pub mod platform;
pub mod receipt;
pub mod sdk_release;
pub mod secret_release;
pub mod signing;
pub use types::*;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
#[cfg(feature = "staging")]
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
#[cfg(feature = "staging")]
use std::collections::BTreeMap;
use stogas_sev_snp::{PlatformRule, Product, guest_policy};
#[cfg(feature = "staging")]
use stogas_sigstore::read_claimed_attestation;
use stogas_sigstore::{BuildPolicy, Subject, TrustedRoot, verify_build_attestation};
use thiserror::Error;

/// Maximum serialized evidence accepted by public adapters.
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
// The formats of the release documents that evidence lists.
pub const GATEWAY_RELEASE_SCHEMA: &str = "stogas.gateway.release.v1";
pub const CATALOG_RELEASE_SCHEMA: &str = "stogas.catalog.release.v1";
pub const LAUNCH_POLICIES_SCHEMA: &str = "stogas.snp-launch-policies.v1";
const MAX_NODES: usize = 1_024;
/// Release sequences stay exact in every JSON consumer.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_VENDOR_COLLATERAL: usize = 4_096;
const MAX_CLOCK_SKEW_MS: i64 = 60_000;
/// Guest policy flags that every gateway launch sets: no page swapping, one socket and the
/// reserved bit.
const LAUNCH_REQUIRED: u64 =
    guest_policy::PAGE_SWAP_DISABLE | guest_policy::SINGLE_SOCKET | guest_policy::RESERVED_ONE;
/// Flags that no gateway launch sets: CXL, debugging and a migration agent.
const LAUNCH_FORBIDDEN: u64 =
    guest_policy::CXL_ALLOW | guest_policy::DEBUG | guest_policy::MIGRATE_MA;
/// The oldest firmware ABI that gateways launch on.
const LAUNCH_MINIMUM_ABI: (u8, u8) = (1, 58);
#[cfg(feature = "staging")]
const STAGING_PROVENANCE_TYPE: &str = "https://stogas.ai/attestations/staging-development/v1";
const STOGAS_SIGNATURE_DOMAIN: &[u8] = b"stogas signed document v1\n";

/// The flags that a product's gateway launches set. Genoa and later encrypt memory with
/// AES-256-XTS, which Milan cannot, and Turin is the first to hide ciphertext from the host.
const fn launch_required(product: Product) -> u64 {
    match product {
        Product::Milan => LAUNCH_REQUIRED,
        Product::Genoa => LAUNCH_REQUIRED | guest_policy::MEM_AES_256_XTS,
        Product::Turin => {
            LAUNCH_REQUIRED | guest_policy::MEM_AES_256_XTS | guest_policy::CIPHERTEXT_HIDING
        }
    }
}

fn validate_snp_launch_policy(policy: u64, product: Product) -> Result<(), Error> {
    if policy >> 26 != 0 {
        return Err(Error::Node(
            "authorized SNP launch policy sets reserved high bits".into(),
        ));
    }
    let required = launch_required(product);
    if policy & required != required {
        return Err(Error::Node(format!(
            "authorized SNP launch policy lacks required {product} protections"
        )));
    }
    if policy & LAUNCH_FORBIDDEN != 0 {
        return Err(Error::Node(
            "authorized SNP launch policy permits CXL, debugging, or migration".into(),
        ));
    }
    let (major, minor) = guest_policy::abi(policy);
    let (minimum_major, minimum_minor) = LAUNCH_MINIMUM_ABI;
    if (major, minor) < LAUNCH_MINIMUM_ABI {
        return Err(Error::Node(format!(
            "authorized SNP launch policy ABI {major}.{minor} is older than required {minimum_major}.{minimum_minor}"
        )));
    }
    Ok(())
}

#[cfg(feature = "staging")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingDevelopmentProvenance {
    #[serde(rename = "_type")]
    statement_type: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: StagingDevelopmentPredicate,
    subject: Vec<StagingDevelopmentSubject>,
}

#[cfg(feature = "staging")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingDevelopmentPredicate {
    environment: String,
}

#[cfg(feature = "staging")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingDevelopmentSubject {
    digest: BTreeMap<String, String>,
    name: String,
}

/// Failure to authenticate or appraise supplied evidence.
#[derive(Debug, Error)]
pub enum Error {
    #[error("input exceeds {MAX_INPUT_BYTES} bytes")]
    TooLarge,
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("unsupported or invalid evidence: {0}")]
    InvalidEvidence(String),
    #[error("release verification failed: {0}")]
    Release(String),
    #[error("node verification failed: {0}")]
    Node(String),
    #[error("response proof verification failed: {0}")]
    ResponseProof(String),
}

/// Read untrusted hardware selectors for collateral acquisition. This does not verify a report.
///
/// # Errors
/// Rejects a report that breaks AMD's encoding or comes from an unsupported processor.
pub fn inspect_snp_report(report: &[u8]) -> Result<InspectedSnpQuote, Error> {
    let report =
        stogas_sev_snp::Report::parse(report).map_err(|error| Error::Node(error.to_string()))?;
    let cpuid = report.cpuid();
    Ok(InspectedSnpQuote {
        chip_id: hex::encode(report.chip_id()),
        cpuid_family: cpuid.map(|cpuid| cpuid[0]),
        cpuid_model: cpuid.map(|cpuid| cpuid[1]),
        cpuid_stepping: cpuid.map(|cpuid| cpuid[2]),
        product_name: report.product().map(|product| product.name().into()),
        release_measurement: hex::encode(report.measurement()),
        report_version: report.version(),
        reported_tcb: hex::encode(report.reported_tcb().to_bytes()),
    })
}

/// The path on AMD's Key Distribution Service of a chip's VCEK at a reported TCB, from the
/// product, chip ID and reported TCB that a report inspection or a VCEK collateral row gives.
///
/// # Errors
/// Rejects an unsupported product, noncanonical hexadecimal and a chip or TCB that KDS does not
/// serve.
pub fn amd_vcek_path(
    product_name: &str,
    chip_id: &str,
    reported_tcb: &str,
) -> Result<String, Error> {
    fn bytes<const N: usize>(value: &str, label: &str) -> Result<[u8; N], Error> {
        is_lower_hex(value, N)
            .then(|| hex::decode(value).ok()?.try_into().ok())
            .flatten()
            .ok_or_else(|| {
                Error::Node(format!("{label} is not {N} bytes of lowercase hexadecimal"))
            })
    }
    let node = |error: stogas_sev_snp::Error| Error::Node(error.to_string());
    let product: Product = product_name.parse().map_err(node)?;
    let tcb = stogas_sev_snp::TcbVersion::from_bytes(bytes(reported_tcb, "reported TCB")?, product)
        .map_err(node)?;
    stogas_sev_snp::kds::vcek_path(product, &bytes(chip_id, "chip ID")?, tcb).map_err(node)
}

/// Check the signed hardware policy and turn its groups into platform rules. Every group lists
/// its chips, says where they stand and names their processor and minimum TCB, and groups are
/// unique and sorted. A chip in several groups, during a firmware change, stands in one place.
fn validate_hardware_policies(policies: &[AmdSevSnpPolicy]) -> Result<Vec<PlatformRule>, Error> {
    if policies.is_empty() || policies.len() > MAX_NODES {
        return Err(Error::InvalidEvidence(
            "hardware policy is empty or too large".into(),
        ));
    }
    let mut previous_group: Option<String> = None;
    let mut locations = std::collections::HashMap::new();
    let mut rules = Vec::with_capacity(policies.len());
    for policy in policies {
        if policy.chip_ids.is_empty() || policy.chip_ids.len() > MAX_NODES {
            return Err(Error::InvalidEvidence(
                "hardware policy group has no chip ids or is too large".into(),
            ));
        }
        if policy.chip_ids.iter().enumerate().any(|(index, chip_id)| {
            !is_lower_hex(chip_id, 64) || index > 0 && policy.chip_ids[index - 1] >= *chip_id
        }) {
            return Err(Error::InvalidEvidence(
                "hardware policy has an invalid, unsorted, or duplicate chip id".into(),
            ));
        }
        if !is_hosting_provider(&policy.provider) || !is_hosting_region(&policy.region) {
            return Err(Error::InvalidEvidence(
                "hardware policy has an invalid provider or region".into(),
            ));
        }
        for chip_id in &policy.chip_ids {
            let location = (policy.provider.as_str(), policy.region.as_str());
            if *locations.entry(chip_id.as_str()).or_insert(location) != location {
                return Err(Error::InvalidEvidence(
                    "hardware policy places a chip in two locations".into(),
                ));
            }
        }
        let group = canonical_json(
            &serde_json::to_value(policy)
                .map_err(|error| Error::InvalidEvidence(format!("hardware policy: {error}")))?,
        )?;
        if previous_group
            .as_ref()
            .is_some_and(|previous| previous >= &group)
        {
            return Err(Error::InvalidEvidence(
                "hardware policy groups are duplicated or not canonically ordered".into(),
            ));
        }
        previous_group = Some(group);
        let rule = platform_rule(policy)?;
        rule.validate()
            .map_err(|error| Error::InvalidEvidence(format!("hardware policy: {error}")))?;
        rules.push(rule);
    }
    Ok(rules)
}

/// The rule of one hardware policy group. Gateways accept firmware that a host updated but has
/// not committed, as long as the committed firmware meets the same minimums, so that a host can
/// apply an AMD fix without its gateways failing verification. The TCB minimum also applies to
/// the TCB that a gateway launched with.
fn platform_rule(policy: &AmdSevSnpPolicy) -> Result<PlatformRule, Error> {
    Ok(PlatformRule {
        product: None,
        cpuid_family: Some(policy.cpuid_family),
        cpuid_model: Some(policy.cpuid_model),
        cpuid_stepping: Some(policy.cpuid_stepping),
        chip_ids: policy
            .chip_ids
            .iter()
            .map(|chip_id| {
                hex::decode(chip_id)
                    .ok()
                    .and_then(|chip_id| chip_id.try_into().ok())
                    .ok_or_else(|| {
                        Error::InvalidEvidence("hardware policy chip id is invalid".into())
                    })
            })
            .collect::<Result<_, _>>()?,
        minimum_tcb: Some(policy.minimum_tcb),
        minimum_launch_tcb: None,
        minimum_firmware_version: None,
        permit_provisional_firmware: true,
        required_platform_info_mask: parse_u64_hex(
            &policy.required_platform_info_mask,
            "required platform-info mask",
        )?,
        forbidden_platform_info_mask: parse_u64_hex(
            &policy.forbidden_platform_info_mask,
            "forbidden platform-info mask",
        )?,
        required_launch_mitigation_mask: parse_u64_hex(
            &policy.required_launch_mitigation_mask,
            "required launch mitigation mask",
        )?,
        required_current_mitigation_mask: parse_u64_hex(
            &policy.required_current_mitigation_mask,
            "required current mitigation mask",
        )?,
    })
}

fn parse_u64_hex(value: &str, label: &str) -> Result<u64, Error> {
    let hex = value
        .strip_prefix("0x")
        .filter(|hex| is_lower_hex(hex, 8))
        .ok_or_else(|| Error::InvalidEvidence(format!("hardware policy {label} is invalid")))?;
    u64::from_str_radix(hex, 16)
        .map_err(|_| Error::InvalidEvidence(format!("hardware policy {label} is invalid")))
}

/// Gateways and Web reject a larger catalog root, and the catalog build refuses one.
const CATALOG_ROOT_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn validate_catalog_shape(manifest: &CatalogReleaseManifest) -> Result<(), Error> {
    if manifest.schema != CATALOG_RELEASE_SCHEMA
        || manifest.minimum_gateway_sequence == 0
        || manifest.minimum_gateway_sequence > MAX_SAFE_INTEGER
        || manifest.sequence == 0
        || manifest.sequence > MAX_SAFE_INTEGER
        || manifest.source.repository != CATALOG_BUILDERS.repository
        || manifest.source.tag != format!("catalog-v{}", manifest.sequence)
        || !is_lower_hex(&manifest.source.commit, 20)
        || !is_lower_hex(&manifest.source.sha512, 64)
        || !valid_artifact(&manifest.artifacts.root, CATALOG_ROOT_MAX_BYTES)
    {
        return Err(Error::InvalidEvidence(
            "invalid catalog release shape".into(),
        ));
    }
    Ok(())
}

fn valid_artifact(artifact: &ReleaseArtifact, maximum_bytes: u64) -> bool {
    is_lower_hex(&artifact.sha256, 32)
        && is_lower_hex(&artifact.sha512, 64)
        && (1..=maximum_bytes).contains(&artifact.size_bytes)
}

fn validate_gateway_release_manifest(manifest: &GatewayReleaseManifest) -> Result<(), Error> {
    if !gateway_release_manifest_shape_is_valid(manifest) {
        return Err(Error::InvalidEvidence(
            "invalid gateway release manifest shape".into(),
        ));
    }
    validate_gateway_release_build(&manifest.build)?;
    let Some(sev_snp) = &manifest.platforms.sev_snp else {
        return Ok(());
    };
    validate_gateway_launch_policies(&sev_snp.launch_policies)?;
    let launch_policies = canonical_json(
        &serde_json::to_value(&sev_snp.launch_policies).map_err(|error| {
            Error::InvalidEvidence(format!("launch policy serialization: {error}"))
        })?,
    )?;
    let launch_policies_sha512 = hex::encode(Sha512::digest(launch_policies.as_bytes()));
    if manifest
        .build
        .input_sha512
        .get("stogas/release/snp-launch-policies.json")
        != Some(&launch_policies_sha512)
    {
        return Err(Error::InvalidEvidence(
            "gateway launch policy artifact does not match the release manifest".into(),
        ));
    }
    Ok(())
}

fn sev_snp_launch_is_valid(sev_snp: &GatewayReleaseSevSnp) -> bool {
    sev_snp.check_kvm
        && sev_snp.vmm == "qemu-kvm"
        && sev_snp.measurement_command == "igvmmeasure --check-kvm gateway.igvm measure"
        && sev_snp.measurement_tool == "igvmmeasure"
        && !sev_snp.measurement_tool_version.is_empty()
        && sev_snp.measurement_tool_version.len() <= 100
        && is_lower_hex(&sev_snp.measurement_tool_sha512, 64)
        && is_lower_hex(&sev_snp.launch_measurement, 48)
        && sev_snp.vcpu_count > 0
        && sev_snp.vcpu_count <= 1024
        && sev_snp.memory_mib > 0
}

fn gateway_release_manifest_shape_is_valid(manifest: &GatewayReleaseManifest) -> bool {
    let build = &manifest.build;
    manifest.schema == GATEWAY_RELEASE_SCHEMA
        && manifest.source.repository == GATEWAY_BUILDERS.repository
        && gateway_release_sequence(&manifest.source.tag) == Some(manifest.sequence)
        && manifest.minimum_catalog_sequence > 0
        && manifest.minimum_catalog_sequence <= MAX_SAFE_INTEGER
        && manifest.source.tag.len() <= 100
        && is_lower_hex(&manifest.source.commit, 20)
        && is_lower_hex(&manifest.source.sha512, 64)
        && valid_artifact(&manifest.artifacts.gateway_igvm, 128 * 1024 * 1024)
        && manifest.artifacts.others.iter().all(|(name, file)| {
            sdk_release::valid_file(name, &file.sha256, &file.sha512, file.size_bytes)
        })
        && manifest
            .platforms
            .sev_snp
            .as_ref()
            .is_none_or(sev_snp_launch_is_valid)
        && build.environment.lc_all == "C"
        && build.environment.source_date_epoch == "1"
        && build.environment.tz == "UTC"
        && build.environment.umask == "022"
        && is_lower_hex(&build.guix_channel_commit, 20)
        && !build.input_sha512.is_empty()
        && build.input_sha512.len() <= 256
        && !build.go_version.is_empty()
        && build.go_version.len() <= 200
        && !build.kernel_version.is_empty()
        && build.kernel_version.len() <= 100
}

fn validate_gateway_release_build(build: &GatewayReleaseBuild) -> Result<(), Error> {
    for path in [
        "core/go.mod",
        "core/go.sum",
        "transports/go.mod",
        "transports/go.sum",
        "stogas/release/guix/cmdline.txt",
        "stogas/release/guix/dsdt.asl",
        "stogas/release/pins.lock.json",
    ] {
        if !build.input_sha512.contains_key(path) {
            return Err(Error::InvalidEvidence(format!(
                "gateway build input is absent: {path}"
            )));
        }
    }

    for digest in [
        &build.go_vendor_tree_sha512,
        &build.initramfs_sha512,
        &build.kernel_config_sha512,
        &build.linux_bz_image_sha512,
    ] {
        if !is_lower_hex(digest, 64) {
            return Err(Error::InvalidEvidence(
                "gateway release build digest is invalid".into(),
            ));
        }
    }
    if build
        .input_sha512
        .iter()
        .any(|(name, digest)| name.is_empty() || name.len() > 256 || !is_lower_hex(digest, 64))
    {
        return Err(Error::InvalidEvidence(
            "gateway release build input is invalid".into(),
        ));
    }
    Ok(())
}

fn validate_gateway_launch_policies(policies: &LaunchPolicies) -> Result<(), Error> {
    if policies.schema != LAUNCH_POLICIES_SCHEMA || policies.policies.is_empty() {
        return Err(Error::InvalidEvidence(
            "invalid gateway launch policies".into(),
        ));
    }
    let mut previous_product: Option<&str> = None;
    for policy in &policies.policies {
        let product_name = policy.product_name.as_str();
        if previous_product.is_some_and(|previous| previous >= product_name) {
            return Err(Error::InvalidEvidence(
                "gateway launch policies are duplicated or not sorted by product".into(),
            ));
        }
        previous_product = Some(product_name);
        let product = product_name.parse::<Product>().map_err(|_| {
            Error::InvalidEvidence("gateway launch policy names an unsupported AMD product".into())
        })?;
        validate_gateway_launch_policy(&policy.launch, product)?;
    }
    Ok(())
}

fn validate_gateway_launch_policy(launch: &LaunchValues, product: Product) -> Result<(), Error> {
    if !is_lower_hex(&launch.family_id, 16)
        || !is_lower_hex(&launch.image_id, 16)
        || !is_lower_hex(&launch.host_data, 32)
        || !is_lower_hex(&launch.id_key_digest, 48)
        || !is_lower_hex(&launch.author_key_digest, 48)
        || launch.vmpl != 0
        || !is_prefixed_lower_hex(&launch.policy, 8)
    {
        return Err(Error::InvalidEvidence(
            "invalid gateway launch policy".into(),
        ));
    }
    let launch_policy = u64::from_str_radix(&launch.policy[2..], 16)
        .map_err(|_| Error::InvalidEvidence("invalid SNP launch policy".into()))?;
    validate_snp_launch_policy(launch_policy, product)
        .map_err(|error| Error::InvalidEvidence(format!("invalid gateway launch policy: {error}")))
}

/// Launch values depend on the processor generation, not on the individual chip, so a new host
/// of an admitted generation needs only a hardware-policy change.
fn compatible_launch_policy(
    policies: &LaunchPolicies,
    product: Product,
) -> Result<&LaunchValues, Error> {
    policies
        .policies
        .iter()
        .find(|policy| policy.product_name == product.name())
        .map(|policy| &policy.launch)
        .ok_or_else(|| {
            Error::Node(format!(
                "the release has no launch policy for AMD {product}"
            ))
        })
}

fn gateway_release_sequence(release_tag: &str) -> Option<u64> {
    const COMPONENT_BASE: u64 = 1_000_000;
    const MAJOR_BASE: u64 = COMPONENT_BASE * COMPONENT_BASE;

    let mut parts = release_tag.strip_prefix('v')?.split('.');
    let parse = |part: &str| {
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        part.parse::<u64>().ok()
    };
    let major = parse(parts.next()?)?;
    let minor = parse(parts.next()?)?;
    let patch = parse(parts.next()?)?;
    if parts.next().is_some() || minor >= COMPONENT_BASE || patch >= COMPONENT_BASE {
        return None;
    }
    let sequence = major
        .checked_mul(MAJOR_BASE)?
        .checked_add(minor.checked_mul(COMPONENT_BASE)?)?
        .checked_add(patch)?;
    (sequence > 0 && sequence <= MAX_SAFE_INTEGER).then_some(sequence)
}

fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Up to 64 bytes of printable ASCII words separated by single spaces.
fn is_hosting_provider(value: &str) -> bool {
    value.len() <= 64
        && value
            .split(' ')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_graphic()))
}

/// An ISO 3166 code: a country's two capital letters, optionally followed by a hyphen and one to
/// three capital letters or digits that name a subdivision.
fn is_hosting_region(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2
        && bytes[..2].iter().all(u8::is_ascii_uppercase)
        && (bytes.len() == 2
            || ((4..=6).contains(&bytes.len())
                && bytes[2] == b'-'
                && bytes[3..]
                    .iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())))
}

fn is_prefixed_lower_hex(value: &str, bytes: usize) -> bool {
    value
        .strip_prefix("0x")
        .is_some_and(|hex| is_lower_hex(hex, bytes))
}

/// The release document's own file digest, which the build proof names.
fn release_manifest_sha256(manifest: &impl serde::Serialize) -> Result<String, Error> {
    let value =
        serde_json::to_value(manifest).map_err(|error| Error::Release(error.to_string()))?;
    Ok(hex::encode(Sha256::digest(
        canonical_json(&value)?.as_bytes(),
    )))
}

fn verify_catalog_release(
    catalog: &AllowedCatalog,
    trust: &TrustedRoot,
) -> Result<VerifiedCatalogRelease, Error> {
    let manifest = &catalog.document;
    validate_catalog_shape(manifest)?;
    let manifest_digest = release_manifest_sha256(manifest)?;
    let proofs = CATALOG_BUILDERS.verify(
        &manifest.source,
        &catalog_release_subjects(manifest, &manifest_digest),
        &catalog.provenance,
        catalog.gitlab_provenance.as_ref(),
        trust,
    )?;

    Ok(VerifiedCatalogRelease {
        github_logged_at_unix_ms: proofs.github_logged_at_unix_ms,
        gitlab_logged_at_unix_ms: proofs.gitlab_logged_at_unix_ms,
        minimum_gateway_sequence: manifest.minimum_gateway_sequence,
        provenance: proofs.provenance,
        root_digest: format!("sha512:{}", manifest.artifacts.root.sha512),
        root_size_bytes: manifest.artifacts.root.size_bytes,
        sequence: manifest.sequence,
        source_commit: manifest.source.commit.clone(),
        source_repository: manifest.source.repository.clone(),
        source_sha512: manifest.source.sha512.clone(),
        source_tag: manifest.source.tag.clone(),
    })
}

/// The files that each build proof of a catalog release names.
fn catalog_release_subjects<'a>(
    manifest: &'a CatalogReleaseManifest,
    manifest_sha256: &'a str,
) -> [Subject<'a>; 2] {
    [
        Subject {
            name: "catalog-release.json",
            sha256: manifest_sha256,
        },
        Subject {
            name: "catalog.json",
            sha256: &manifest.artifacts.root.sha256,
        },
    ]
}

fn verify_gateway_release(
    release: &AllowedIgvm,
    trust: &TrustedRoot,
) -> Result<VerifiedRelease, Error> {
    let manifest = &release.document;
    validate_gateway_release_manifest(manifest)?;
    let manifest_digest = release_manifest_sha256(manifest)?;
    let proofs = GATEWAY_BUILDERS.verify(
        &manifest.source,
        &gateway_release_subjects(manifest, &manifest_digest),
        &release.provenance,
        release.gitlab_provenance.as_ref(),
        trust,
    )?;

    Ok(VerifiedRelease {
        github_logged_at_unix_ms: proofs.github_logged_at_unix_ms,
        gitlab_logged_at_unix_ms: proofs.gitlab_logged_at_unix_ms,
        igvm_sha512: manifest.artifacts.gateway_igvm.sha512.clone(),
        minimum_catalog_sequence: manifest.minimum_catalog_sequence,
        platforms: manifest.platforms.clone(),
        provenance: proofs.provenance,
        release_manifest_sha256: manifest_digest,
        release_tag: manifest.source.tag.clone(),
        sequence: manifest.sequence,
        source_commit: manifest.source.commit.clone(),
        source_repository: manifest.source.repository.clone(),
        source_sha512: manifest.source.sha512.clone(),
    })
}

/// The files that each build proof of a gateway release names: the manifest and every file that
/// it lists.
fn gateway_release_subjects<'a>(
    manifest: &'a GatewayReleaseManifest,
    manifest_sha256: &'a str,
) -> Vec<Subject<'a>> {
    let artifacts = &manifest.artifacts;
    [
        Subject {
            name: "release-manifest.json",
            sha256: manifest_sha256,
        },
        Subject {
            name: "gateway.igvm",
            sha256: &artifacts.gateway_igvm.sha256,
        },
    ]
    .into_iter()
    .chain(artifacts.others.iter().map(|(name, file)| Subject {
        name,
        sha256: &file.sha256,
    }))
    .collect()
}

/// The two builders of a product's releases: a workflow in the product's GitHub repository, and the
/// CI file of the GitLab project whose hosted runners rebuild each release.
struct Builders {
    product: &'static str,
    repository: &'static str,
    workflow: &'static str,
    gitlab_repository: &'static str,
}

const GATEWAY_BUILDERS: Builders = Builders {
    product: "gateway",
    repository: "https://github.com/StogasAI/gateway",
    workflow: ".github/workflows/gateway-igvm-release.yml",
    gitlab_repository: "https://gitlab.com/stogasai/gateway",
};
const CATALOG_BUILDERS: Builders = Builders {
    product: "catalog",
    repository: "https://github.com/StogasAI/catalog",
    workflow: ".github/workflows/catalog-release.yml",
    gitlab_repository: "https://gitlab.com/stogasai/catalog",
};

/// The two build proofs of a release: who made them, and when Rekor logged each.
#[derive(Debug)]
struct BuildProofs {
    github_logged_at_unix_ms: Option<i64>,
    gitlab_logged_at_unix_ms: Option<i64>,
    provenance: ReleaseProvenance,
}

impl Builders {
    /// Verify that both builders made exactly the named files from the release's tag and commit.
    /// In staging, placeholders for the same files can stand in for both proofs.
    fn verify(
        &self,
        source: &ReleaseSource,
        subjects: &[Subject<'_>],
        github: &Value,
        gitlab: Option<&Value>,
        trust: &TrustedRoot,
    ) -> Result<BuildProofs, Error> {
        #[cfg(feature = "staging")]
        if let Some(placeholders) = read_staging_placeholders(subjects, github, gitlab)? {
            return Ok(placeholders);
        }
        let github = proof_bytes(github)?;
        let (product, repository) = (self.product, self.repository);
        let reference = format!("refs/tags/{}", source.tag);
        let policy = BuildPolicy {
            repository: repository.into(),
            workflow_identity: format!("{repository}/{}@{reference}", self.workflow),
            source_ref: reference,
            source_commit: source.commit.clone(),
            predicate_type: "https://slsa.dev/provenance/v1".into(),
        };
        let logged = verify_build_attestation(trust, &github, subjects, &policy)
            .map_err(|error| Error::Release(format!("{product} provenance: {error}")))?
            .integrated_time;
        let gitlab = gitlab
            .ok_or_else(|| Error::Release("release has no GitLab build proof".into()))
            .and_then(proof_bytes)?;
        let gitlab_logged = self.verify_gitlab(source, subjects, &gitlab, trust)?;
        Ok(BuildProofs {
            github_logged_at_unix_ms: Some(log_time_unix_ms(logged)?),
            gitlab_logged_at_unix_ms: Some(log_time_unix_ms(gitlab_logged)?),
            provenance: ReleaseProvenance::Builders,
        })
    }

    /// Verify GitLab's proof, whose certificate must name the project's CI file at the release
    /// tag and the commit that GitHub built, and return when Rekor logged it, in Unix seconds.
    fn verify_gitlab(
        &self,
        source: &ReleaseSource,
        subjects: &[Subject<'_>],
        proof: &[u8],
        trust: &TrustedRoot,
    ) -> Result<i64, Error> {
        let repository = self.gitlab_repository;
        let reference = format!("refs/tags/{}", source.tag);
        let policy = BuildPolicy {
            repository: repository.into(),
            workflow_identity: format!("{repository}//.gitlab-ci.yml@{reference}"),
            source_ref: reference,
            source_commit: source.commit.clone(),
            predicate_type: "https://slsa.dev/provenance/v1".into(),
        };
        verify_gitlab_build(trust, proof, subjects, &policy)
            .map_err(|error| Error::Release(format!("{} GitLab provenance: {error}", self.product)))
    }
}

/// Verify GitLab's build proof, which must be in Rekor v2, and return when it was logged, in Unix
/// seconds. A monitor can read every entry of a Rekor v2 log, so every proof that clients accept
/// is one that the monitor sees, and a proof made in a project's name without the publisher shows
/// up there.
pub(crate) fn verify_gitlab_build(
    trust: &TrustedRoot,
    bundle: &[u8],
    subjects: &[Subject<'_>],
    policy: &BuildPolicy,
) -> Result<i64, stogas_sigstore::Error> {
    let verified = verify_build_attestation(trust, bundle, subjects, policy)?;
    match verified.rekor_v2 {
        Some(_) => Ok(verified.integrated_time),
        None => Err(stogas_sigstore::Error::Policy(
            "GitLab's build proof is not in Rekor v2".into(),
        )),
    }
}

fn proof_bytes(proof: &Value) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(proof).map_err(|error| Error::Release(error.to_string()))
}

fn log_time_unix_ms(seconds: i64) -> Result<i64, Error> {
    seconds
        .checked_mul(1000)
        .ok_or_else(|| Error::Release("the log time of a build proof overflows".into()))
}

/// The placeholders of a local staging build, which has no builders, or nothing when GitHub's
/// proof is not one.
///
/// Each stands in one builder's place and has the form of its proof, so everything that reads
/// proofs treats both alike. A throwaway key signs it where a builder has a certificate, so anyone
/// can make one: it names the release's files and proves nothing.
#[cfg(feature = "staging")]
fn read_staging_placeholders(
    subjects: &[Subject<'_>],
    github: &Value,
    gitlab: Option<&Value>,
) -> Result<Option<BuildProofs>, Error> {
    if is_staging_development_provenance(&proof_bytes(github)?, subjects)? {
        return staging_provenance(gitlab).map(Some);
    }
    if github.pointer("/verificationMaterial/publicKey").is_none() {
        return Ok(None);
    }
    let logged_at_unix_ms = |builder: &str, proof: &Value| {
        let claimed =
            read_claimed_attestation(&proof_bytes(proof)?, subjects, STAGING_PROVENANCE_TYPE)
                .map_err(|error| Error::Release(format!("{builder} placeholder: {error}")))?;
        if claimed.predicate != serde_json::json!({ "environment": "staging", "builder": builder })
        {
            return Err(Error::Release(format!(
                "{builder} placeholder: it stands for another proof"
            )));
        }
        log_time_unix_ms(claimed.time)
    };
    let gitlab =
        gitlab.ok_or_else(|| Error::Release("release has no GitLab placeholder".into()))?;
    Ok(Some(BuildProofs {
        github_logged_at_unix_ms: Some(logged_at_unix_ms("github", github)?),
        gitlab_logged_at_unix_ms: Some(logged_at_unix_ms("gitlab", gitlab)?),
        provenance: ReleaseProvenance::Staging,
    }))
}

/// A bare statement stands in for both builders' proofs.
#[cfg(feature = "staging")]
fn staging_provenance(gitlab: Option<&Value>) -> Result<BuildProofs, Error> {
    if gitlab.is_some() {
        return Err(Error::Release(
            "a placeholder build proof excludes a GitLab build proof".into(),
        ));
    }
    Ok(BuildProofs {
        github_logged_at_unix_ms: None,
        gitlab_logged_at_unix_ms: None,
        provenance: ReleaseProvenance::Staging,
    })
}

/// Verify GitLab's build proof of a gateway release.
///
/// GitLab's hosted runners must have built the tag that the manifest names and written the same
/// manifest and every file that it lists.
///
/// # Errors
/// Rejects an invalid or oversized input, and a proof from another builder, project, tag or
/// commit, or for other files or bytes.
pub fn verify_gateway_gitlab_build(
    manifest_bytes: &[u8],
    attestation: &[u8],
    trust: &TrustedRoot,
) -> Result<(), Error> {
    if manifest_bytes.len() > MAX_INPUT_BYTES || attestation.len() > MAX_INPUT_BYTES {
        return Err(Error::Release("gateway release input is too large".into()));
    }
    let manifest: GatewayReleaseManifest = strict_json::from_slice(manifest_bytes)
        .and_then(serde_json::from_value)
        .map_err(|error| Error::Release(format!("invalid gateway release manifest: {error}")))?;
    validate_gateway_release_manifest(&manifest)?;
    GATEWAY_BUILDERS
        .verify_gitlab(
            &manifest.source,
            &gateway_release_subjects(&manifest, &hex::encode(Sha256::digest(manifest_bytes))),
            attestation,
            trust,
        )
        .map(drop)
}

/// Verify GitLab's build proof of a catalog release.
///
/// GitLab's hosted runners must have compiled the tag that the manifest names and written the
/// same manifest and catalog root.
///
/// # Errors
/// Rejects an invalid or oversized input, and a proof from another builder, project, tag or
/// commit, or for other bytes.
pub fn verify_catalog_gitlab_build(
    manifest_bytes: &[u8],
    attestation: &[u8],
    trust: &TrustedRoot,
) -> Result<(), Error> {
    if manifest_bytes.len() > MAX_INPUT_BYTES || attestation.len() > MAX_INPUT_BYTES {
        return Err(Error::Release("catalog release input is too large".into()));
    }
    let manifest: CatalogReleaseManifest = strict_json::from_slice(manifest_bytes)
        .and_then(serde_json::from_value)
        .map_err(|error| Error::Release(format!("invalid catalog release manifest: {error}")))?;
    validate_catalog_shape(&manifest)?;
    CATALOG_BUILDERS
        .verify_gitlab(
            &manifest.source,
            &catalog_release_subjects(&manifest, &hex::encode(Sha256::digest(manifest_bytes))),
            attestation,
            trust,
        )
        .map(drop)
}

#[cfg(feature = "staging")]
fn is_staging_development_provenance(
    bytes: &[u8],
    expected_subjects: &[Subject<'_>],
) -> Result<bool, Error> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| Error::Release(format!("invalid provenance JSON: {error}")))?;
    if value.get("predicateType").and_then(Value::as_str) != Some(STAGING_PROVENANCE_TYPE) {
        return Ok(false);
    }
    let statement: StagingDevelopmentProvenance =
        serde_json::from_value(value).map_err(|error| {
            Error::Release(format!("invalid staging development provenance: {error}"))
        })?;
    if statement.statement_type != "https://in-toto.io/Statement/v1"
        || statement.predicate_type != STAGING_PROVENANCE_TYPE
        || statement.predicate.environment != "staging"
        || statement.subject.len() != expected_subjects.len()
    {
        return Err(Error::Release(
            "invalid staging development provenance policy".into(),
        ));
    }
    let expected = expected_subjects
        .iter()
        .map(|subject| (subject.name.to_owned(), subject.sha256.to_owned()))
        .collect::<BTreeMap<_, _>>();
    let mut actual = BTreeMap::new();
    for subject in statement.subject {
        if subject.digest.len() != 1 {
            return Err(Error::Release(
                "staging development provenance subject digest is invalid".into(),
            ));
        }
        let Some(digest) = subject.digest.get("sha256") else {
            return Err(Error::Release(
                "staging development provenance requires SHA-256 subjects".into(),
            ));
        };
        if actual.insert(subject.name, digest.clone()).is_some() {
            return Err(Error::Release(
                "staging development provenance has duplicate subjects".into(),
            ));
        }
    }
    if actual != expected {
        return Err(Error::Release(
            "staging development provenance subjects differ".into(),
        ));
    }
    Ok(true)
}
fn verify_stogas_signature(
    public_der_b64: &str,
    payload: &[u8],
    signature_b64url: &str,
) -> Result<(), String> {
    let der = STANDARD
        .decode(public_der_b64)
        .map_err(|error| error.to_string())?;
    if STANDARD.encode(&der) != public_der_b64 {
        return Err("non-canonical Stogas public key".into());
    }
    let key = signing::public_key_from_spki(&der).map_err(|error| error.to_string())?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64url)
        .map_err(|error| error.to_string())?;
    if signature.len() > signing::MAX_SIGNATURE_BYTES
        || URL_SAFE_NO_PAD.encode(&signature) != signature_b64url
    {
        return Err("invalid Stogas signature encoding".into());
    }
    signing::verify(key, payload, &signature).map_err(|error| error.to_string())
}

fn canonical_json(value: &Value) -> Result<String, Error> {
    let mut output = serde_json_canonicalizer::to_string(value)
        .map_err(|error| Error::InvalidEvidence(format!("canonical JSON: {error}")))?;
    output.push('\n');
    Ok(output)
}

#[cfg(test)]
mod tests {

    use super::*;
    use stogas_sev_snp::PlatformFacts;

    fn production() -> &'static TrustedRoot {
        authority::sigstore_fixture().1.trusted_root()
    }

    fn milan_policies() -> Vec<AmdSevSnpPolicy> {
        serde_json::from_str(include_str!("../tests/fixtures/milan-hardware-policy.json")).unwrap()
    }

    /// The firmware state of the staging Milan host, which its policy admits.
    fn milan_facts() -> PlatformFacts {
        let registration: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/hardware-registration-v1.json"
        ))
        .unwrap();
        let report = URL_SAFE_NO_PAD
            .decode(registration["boot"]["report"].as_str().unwrap())
            .unwrap();
        stogas_sev_snp::Report::parse(&report).unwrap().facts()
    }

    fn appraise(policies: &[AmdSevSnpPolicy], facts: &PlatformFacts) -> bool {
        let rules = validate_hardware_policies(policies).unwrap();
        let chip: [u8; 64] = hex::decode(&policies[0].chip_ids[0])
            .unwrap()
            .try_into()
            .unwrap();
        PlatformRule::find(&rules, Product::Milan, &chip, facts).is_ok()
    }

    #[test]
    fn groups_exact_chip_ids_under_shared_hardware_requirements() {
        let policies = milan_policies();
        let rules = validate_hardware_policies(&policies).unwrap();
        assert_eq!(
            hex::encode(rules[0].chip_ids.concat()),
            policies[0].chip_ids[0]
        );
        assert!(appraise(&policies, &milan_facts()));
        assert!(PlatformRule::find(&rules, Product::Milan, &[0; 64], &milan_facts()).is_err());
    }

    #[test]
    fn hardware_policy_alternatives_are_unique_canonical_and_individually_valid() {
        let mut policies = milan_policies();
        let mut alternative = policies[0].clone();
        alternative.forbidden_platform_info_mask = "0x0000000000000001".into();
        policies.push(alternative);
        validate_hardware_policies(&policies).unwrap();

        let mut invalid = policies.clone();
        invalid.reverse();
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid = policies.clone();
        invalid[1] = invalid[0].clone();
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid = policies.clone();
        let repeated_chip = invalid[0].chip_ids[0].clone();
        invalid[1].chip_ids.push(repeated_chip);
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid = policies.clone();
        invalid[1].chip_ids[0] = invalid[1].chip_ids[0].to_uppercase();
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid = policies.clone();
        invalid[1].required_platform_info_mask = "0x0000000000000025".into();
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid = policies.clone();
        invalid[1].cpuid_family = 0;
        assert!(validate_hardware_policies(&invalid).is_err());
        // Every group of a chip names the same provider and region.
        invalid = policies.clone();
        invalid[1].region = "US-OR".into();
        assert!(validate_hardware_policies(&invalid).is_err());
        invalid[0].region = "US-OR".into();
        validate_hardware_policies(&invalid).unwrap();
        invalid = policies.clone();
        invalid[1].provider = "Hetzner".into();
        assert!(validate_hardware_policies(&invalid).is_err());
        let long = "x".repeat(65);
        let invalid_providers = [
            "",
            " OVHcloud",
            "OVHcloud ",
            "OVH  cloud",
            "OVH\tcloud",
            "OVHcloud\u{e9}",
            &long,
        ];
        for provider in invalid_providers {
            invalid = policies.clone();
            invalid[0].provider = provider.into();
            assert!(
                validate_hardware_policies(&invalid).is_err(),
                "{provider:?}"
            );
        }
        for provider in ["OVH US LLC", "x".repeat(64).as_str()] {
            let mut moved = policies.clone();
            for policy in &mut moved {
                policy.provider = provider.into();
            }
            validate_hardware_policies(&moved).unwrap();
        }
        for region in [
            "U", "us-VA", "USA-VA", "US-VAXX", "US_VA", "U1-VA", "US-", "USA",
        ] {
            invalid = policies.clone();
            invalid[0].region = region.into();
            assert!(validate_hardware_policies(&invalid).is_err(), "{region:?}");
        }
        for region in ["FR", "FR-75C", "GB-ENG", "DE-BY"] {
            let mut moved = policies.clone();
            for policy in &mut moved {
                policy.region = region.into();
            }
            validate_hardware_policies(&moved).unwrap();
        }
        // A Milan minimum has no FMC SPL, which only Turin's TCB carries.
        invalid = policies;
        invalid[1].minimum_tcb.fmc = Some(0);
        assert!(validate_hardware_policies(&invalid).is_err());
        assert!(validate_hardware_policies(&[]).is_err());
    }

    #[test]
    fn hardware_transitions_match_one_complete_configuration() {
        let policy = milan_policies().remove(0);
        let mut smt_on = policy.clone();
        smt_on.required_platform_info_mask = "0x0000000000000025".into();
        smt_on.minimum_tcb.microcode = 223;
        let mut smt_off = policy;
        smt_off.forbidden_platform_info_mask = "0x0000000000000001".into();
        let transition = [smt_on.clone(), smt_off.clone()];
        let only_on = [smt_on];
        let only_off = [smt_off];
        for (policies, platform_info, microcode, allowed) in [
            (&transition[..], 0x25_u64, 223, true),
            (&transition, 0x24, 222, true), // The first configuration fails, the second passes.
            (&transition, 0x25, 222, false), // Cannot borrow the SMT-off TCB minimum.
            (&transition, 0x24, 221, false),
            (&only_off, 0x25, 223, false),
            (&only_off, 0x24, 222, true),
            (&only_on, 0x24, 223, false),
            (&only_on, 0x25, 223, true),
        ] {
            let mut facts = milan_facts();
            facts.platform_info = platform_info;
            for tcb in [
                &mut facts.current_tcb,
                &mut facts.reported_tcb,
                &mut facts.committed_tcb,
                &mut facts.launch_tcb,
            ] {
                tcb.microcode = microcode;
            }
            assert_eq!(
                appraise(policies, &facts),
                allowed,
                "platform={platform_info:#x} microcode={microcode}"
            );
        }
    }

    /// A fleet of two processor generations at two providers: each chip answers only to the group
    /// that lists it, with that group's processor, minimum TCB and platform bits.
    #[test]
    fn a_mixed_fleet_holds_each_chip_to_its_own_group() {
        let milan = milan_policies().remove(0);
        let milan_chip: [u8; 64] = hex::decode(&milan.chip_ids[0]).unwrap().try_into().unwrap();
        let turin_chip = [0x11; 64];
        let mut turin = milan.clone();
        turin.chip_ids = vec![hex::encode(turin_chip)];
        turin.provider = "Hetzner".into();
        turin.region = "DE-BY".into();
        (turin.cpuid_family, turin.cpuid_model, turin.cpuid_stepping) = (26, 2, 1);
        turin.minimum_tcb.fmc = Some(1);
        turin.minimum_tcb.microcode = 80;
        turin.required_platform_info_mask = "0x0000000000000034".into();
        let mut policies = vec![milan, turin];
        policies
            .sort_by_key(|policy| canonical_json(&serde_json::to_value(policy).unwrap()).unwrap());
        let rules = validate_hardware_policies(&policies).unwrap();

        let milan_facts = milan_facts();
        let mut turin_facts = milan_facts;
        turin_facts.cpuid = Some([26, 2, 1]);
        turin_facts.platform_info = 0x34;
        for tcb in [
            &mut turin_facts.current_tcb,
            &mut turin_facts.reported_tcb,
            &mut turin_facts.committed_tcb,
            &mut turin_facts.launch_tcb,
        ] {
            tcb.fmc = Some(1);
            tcb.microcode = 80;
        }
        let admits = |product, chip: &[u8; 64], facts: &PlatformFacts| {
            PlatformRule::find(&rules, product, chip, facts).is_ok()
        };
        assert!(admits(Product::Milan, &milan_chip, &milan_facts));
        assert!(admits(Product::Turin, &turin_chip, &turin_facts));
        // Neither chip passes as the other group's processor.
        assert!(!admits(Product::Turin, &milan_chip, &turin_facts));
        assert!(!admits(Product::Milan, &turin_chip, &milan_facts));
        // The Turin chip does not get Milan's lower microcode minimum or its platform bits.
        let mut old = turin_facts;
        old.committed_tcb.microcode = 79;
        assert!(!admits(Product::Turin, &turin_chip, &old));
        let mut bits = turin_facts;
        bits.platform_info = 0x24;
        assert!(!admits(Product::Turin, &turin_chip, &bits));
    }

    #[test]
    fn hosts_may_run_uncommitted_firmware_whose_committed_version_meets_the_minimum() {
        let policies = milan_policies();
        let mut facts = milan_facts();
        facts.current_tcb.microcode += 1;
        facts.current_version.build += 1;
        assert!(appraise(&policies, &facts));
        // The host could roll back to committed firmware below the minimum.
        facts.committed_tcb.microcode = policies[0].minimum_tcb.microcode - 1;
        assert!(!appraise(&policies, &facts));
        // Committed firmware is never newer than the firmware that runs.
        let mut facts = milan_facts();
        facts.committed_version.build += 1;
        assert!(!appraise(&policies, &facts));
        // A gateway launched before the host met the minimum stays rejected.
        let mut facts = milan_facts();
        facts.launch_tcb.snp = policies[0].minimum_tcb.snp - 1;
        assert!(!appraise(&policies, &facts));
    }

    /// The onion address of an Ed25519 key, with the checksum computed for `version`.
    pub fn onion_address(key: [u8; 32], version: u8) -> String {
        let mut input = b".onion checksum".to_vec();
        input.extend_from_slice(&key);
        input.push(version);
        let mut raw = key.to_vec();
        raw.extend_from_slice(&libcrux_sha3::sha256(&input)[..2]);
        raw.push(version);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
        let mut label = String::new();
        for chunk in raw.chunks(5) {
            let bits = chunk
                .iter()
                .fold(0_u64, |bits, byte| bits << 8 | u64::from(*byte));
            for shift in (0..8).rev() {
                label.push(char::from(
                    alphabet[usize::try_from(bits >> (shift * 5) & 31).unwrap()],
                ));
            }
        }
        format!("{label}.onion")
    }

    /// How a release manifest lists a file of one byte, with digests made of the given byte.
    fn file_fixture(byte: &str) -> Value {
        serde_json::json!({ "sha256": byte.repeat(32), "sha512": byte.repeat(64), "size_bytes": 1 })
    }

    pub fn release_fixture() -> AllowedIgvm {
        let launch = serde_json::json!({
            "author_key_digest": "00".repeat(48),
            "family_id": "00".repeat(16),
            "host_data": "00".repeat(32),
            "id_key_digest": "00".repeat(48),
            "image_id": "00".repeat(16),
            "policy": "0x000000000213013a",
            "vmpl": 0
        });
        let launch_policies = serde_json::json!({
            "policies": [{
                "launch": launch,
                "product_name": "Milan"
            }],
            "schema": "stogas.snp-launch-policies.v1"
        });
        let launch_policies_bytes = canonical_json(&launch_policies).unwrap();
        let launch_policies_sha512 = hex::encode(Sha512::digest(launch_policies_bytes.as_bytes()));
        serde_json::from_value(serde_json::json!({
            "provenance": {},
            "document": {
                "artifacts": {
                    "LICENSE": file_fixture("01"),
                    "gateway.igvm": file_fixture("11"),
                    "sbom.cdx.json": file_fixture("02")
                },
                "build": {
                    "environment": { "lc_all": "C", "source_date_epoch": "1", "tz": "UTC", "umask": "022" },
                    "go_vendor_tree_sha512": "17".repeat(64),
                    "go_version": "go1.25.0",
                    "guix_channel_commit": "19".repeat(20),
                    "initramfs_sha512": "24".repeat(64),
                    "input_sha512": {
                        "stogas/release/guix/cmdline.txt": "12".repeat(64),
                        "core/go.mod": "13".repeat(64),
                        "core/go.sum": "14".repeat(64),
                        "transports/go.mod": "15".repeat(64),
                        "transports/go.sum": "16".repeat(64),
                        "stogas/release/guix/dsdt.asl": "23".repeat(64),
                        "stogas/release/pins.lock.json": "25".repeat(64),
                        "source": "20".repeat(64),
                        "stogas/release/snp-launch-policies.json": launch_policies_sha512
                    },
                    "kernel_config_sha512": "21".repeat(64),
                    "kernel_version": "6.12.0",
                    "linux_bz_image_sha512": "22".repeat(64)
                },
                "source": {
                    "commit": "33".repeat(20),
                    "repository": "https://github.com/StogasAI/gateway",
                    "sha512": "44".repeat(64),
                    "tag": "v0.0.1"
                },
                "minimum_catalog_sequence": 1,
                "platforms": { "sev_snp": {
                    "check_kvm": true,
                    "launch_measurement": "55".repeat(48),
                    "launch_policies": launch_policies,
                    "measurement_command": "igvmmeasure --check-kvm gateway.igvm measure",
                    "measurement_tool": "igvmmeasure",
                    "measurement_tool_sha512": "66".repeat(64),
                    "measurement_tool_version": "0.3.1",
                    "memory_mib": 16384,
                    "vcpu_count": 4,
                    "vmm": "qemu-kvm"
                } },
                "schema": "stogas.gateway.release.v1",
                "sequence": 1
            }
        }))
        .unwrap()
    }

    fn sev_snp(release: &mut AllowedIgvm) -> &mut GatewayReleaseSevSnp {
        release.document.platforms.sev_snp.as_mut().unwrap()
    }

    pub fn catalog_fixture() -> AllowedCatalog {
        serde_json::from_value(serde_json::json!({
            "provenance": {},
            "document": {
                "minimum_gateway_sequence": 1,
                "artifacts": {
                    "catalog.json": file_fixture("11")
                },
                "schema": "stogas.catalog.release.v1",
                "sequence": 1,
                "source": {
                    "commit": "33".repeat(20),
                    "repository": "https://github.com/StogasAI/catalog",
                    "sha512": "44".repeat(64),
                    "tag": "catalog-v1"
                }
            }
        }))
        .unwrap()
    }

    /// The placeholder proof of a local staging build, which names the release document, stored as
    /// `file`, and every file that it lists.
    pub fn placeholder_proof(document: &impl serde::Serialize, file: &str) -> Value {
        let document = serde_json::to_value(document).unwrap();
        let digest = hex::encode(Sha256::digest(canonical_json(&document).unwrap()));
        let mut subject = vec![serde_json::json!({ "name": file, "digest": { "sha256": digest } })];
        subject.extend(document["artifacts"].as_object().unwrap().iter().map(
            |(name, file)| serde_json::json!({ "name": name, "digest": { "sha256": file["sha256"] } }),
        ));
        serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://stogas.ai/attestations/staging-development/v1",
            "predicate": { "environment": "staging" },
            "subject": subject
        })
    }

    #[cfg(feature = "staging")]
    fn assert_exact_subjects(proof: &Value, accepts: impl Fn(Value) -> bool) {
        assert!(accepts(proof.clone()));
        for subject in 0..proof["subject"].as_array().unwrap().len() {
            let mut changed = proof.clone();
            changed["subject"][subject]["digest"]["sha256"] = "00".repeat(32).into();
            assert!(!accepts(changed));
            let mut missing = proof.clone();
            missing["subject"].as_array_mut().unwrap().remove(subject);
            assert!(!accepts(missing));
        }
        let mut extra = proof.clone();
        extra["subject"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "name": "extra", "digest": { "sha256": "00".repeat(32) } }));
        assert!(!accepts(extra));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let error = strict_json::from_slice(br#"{"body":1,"body":2}"#).unwrap_err();
        assert!(error.to_string().contains("duplicate JSON key"));
    }

    #[test]
    fn release_launch_policies_follow_the_rules_of_their_amd_product() {
        let launch_policies = sev_snp(&mut release_fixture()).launch_policies.clone();
        let milan = launch_policies.policies[0].clone();
        let with = |policies: Vec<AmdSevSnpLaunchPolicy>| {
            validate_gateway_launch_policies(&LaunchPolicies {
                policies,
                schema: launch_policies.schema.clone(),
            })
        };
        let product = |name: &str, policy: &str| {
            let mut entry = milan.clone();
            entry.product_name = name.into();
            entry.launch.policy = policy.into();
            entry
        };

        with(vec![
            product("Genoa", "0x000000000253013a"),
            product("Milan", "0x000000000213013a"),
            product("Turin", "0x000000000353013a"),
        ])
        .unwrap();
        for (policies, message) in [
            (vec![], "invalid gateway launch policies"),
            (
                vec![product("Milan", "0x000000000013013a")],
                "required Milan protections",
            ),
            (
                vec![product("Genoa", "0x000000000213013a")],
                "required Genoa protections",
            ),
            (
                vec![product("Turin", "0x000000000253013a")],
                "required Turin protections",
            ),
            (
                vec![product("Milan", "0x000000000213012f")],
                "ABI 1.47 is older",
            ),
            (
                vec![product("Venice", "0x000000000253013a")],
                "unsupported AMD product",
            ),
            // Siena takes Genoa's certificates and launch values.
            (
                vec![product("Siena", "0x000000000253013a")],
                "unsupported AMD product",
            ),
            (
                vec![
                    product("Milan", "0x000000000213013a"),
                    product("Genoa", "0x000000000253013a"),
                ],
                "not sorted by product",
            ),
            (
                vec![
                    product("Milan", "0x000000000213013a"),
                    product("Milan", "0x000000000213013a"),
                ],
                "duplicated",
            ),
        ] {
            let error = with(policies).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn release_manifest_rejects_nonzero_vmpl() {
        let mut release = release_fixture();
        sev_snp(&mut release).launch_policies.policies[0]
            .launch
            .vmpl = 1;
        let error = validate_gateway_release_manifest(&release.document).unwrap_err();
        assert!(error.to_string().contains("invalid gateway launch policy"));
    }

    #[test]
    fn release_manifest_describes_the_image_that_boots_without_firmware() {
        let document = serde_json::to_value(release_fixture().document).unwrap();
        let valid = |edit: &dyn Fn(&mut Value)| {
            let mut changed = document.clone();
            edit(&mut changed);
            serde_json::from_value::<GatewayReleaseManifest>(changed)
                .is_ok_and(|manifest| validate_gateway_release_manifest(&manifest).is_ok())
        };
        assert!(valid(&|_| {}));
        // The image fixes the guest's memory, so a release must state it.
        assert!(!valid(&|manifest| {
            manifest["platforms"]["sev_snp"]
                .as_object_mut()
                .unwrap()
                .remove("memory_mib");
        }));
        assert!(!valid(
            &|manifest| manifest["platforms"]["sev_snp"]["memory_mib"] = 0.into()
        ));
        assert!(!valid(
            &|manifest| manifest["build"]["initramfs_sha512"] = "24".repeat(32).into()
        ));
        assert!(!valid(&|manifest| {
            manifest["build"]["input_sha512"]
                .as_object_mut()
                .unwrap()
                .remove("stogas/release/guix/dsdt.asl");
        }));
        // A manifest of an image with firmware names digests that this format no longer has.
        assert!(!valid(
            &|manifest| manifest["build"]["ovmf_sha512"] = "24".repeat(64).into()
        ));
    }

    #[test]
    fn a_release_may_start_on_platforms_that_this_version_does_not_know() {
        let document = serde_json::to_value(release_fixture().document).unwrap();
        let read = |platforms: Value| {
            let mut changed = document.clone();
            changed["platforms"] = platforms;
            let manifest: GatewayReleaseManifest = serde_json::from_value(changed.clone()).ok()?;
            validate_gateway_release_manifest(&manifest).ok()?;
            // The digest that build proofs name covers every platform.
            assert_eq!(serde_json::to_value(&manifest).unwrap(), changed);
            Some(manifest)
        };
        let sev_snp = document["platforms"]["sev_snp"].clone();
        let tdx = serde_json::json!({ "mrtd": "11".repeat(48), "any": [1, null] });
        for (platforms, starts) in [
            (serde_json::json!({ "sev_snp": sev_snp, "tdx": tdx }), true),
            (serde_json::json!({ "tdx": tdx }), false),
        ] {
            let manifest = read(platforms).unwrap();
            assert_eq!(manifest.platforms.sev_snp.is_some(), starts);
        }
        // What this version knows stays strict beside a platform that it does not.
        let mut invalid = sev_snp;
        invalid["vcpu_count"] = 0.into();
        assert!(read(serde_json::json!({ "sev_snp": invalid, "tdx": tdx })).is_none());
        let mut outside = document.clone();
        outside["tdx"] = tdx;
        assert!(serde_json::from_value::<GatewayReleaseManifest>(outside).is_err());
    }

    #[test]
    fn release_manifest_lists_every_file_with_its_digests_and_size() {
        let document = serde_json::to_value(release_fixture().document).unwrap();
        let parse = |document: Value| {
            serde_json::from_value::<GatewayReleaseManifest>(document)
                .ok()
                .filter(|manifest| validate_gateway_release_manifest(manifest).is_ok())
        };
        let (sha256, sha512) = ("ab".repeat(32), "ab".repeat(64));
        let sized = |size: u64| serde_json::json!({ "sha256": sha256, "sha512": sha512, "size_bytes": size });
        let with = |field: &str, value: Value| {
            let mut file = sized(1);
            file[field] = value;
            file
        };
        let without = |field: &str| {
            let mut file = sized(1);
            file.as_object_mut().unwrap().remove(field);
            file
        };
        let list = |name: &str, file: Value| {
            let mut changed = document.clone();
            changed["artifacts"][name] = file;
            changed
        };
        // A client hashes the document that it parsed, so no listed file may get lost.
        let listed = list("gpl-source.tar", sized(2 * 1024 * 1024 * 1024));
        let parsed = parse(listed.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), listed);

        for (name, file) in [
            ("release-manifest.json", sized(1)),
            ("github-attestation.jsonl", sized(1)),
            ("gitlab-attestation.jsonl", sized(1)),
            ("", sized(1)),
            ("../NOTICE", sized(1)),
            ("NOTICE", with("sha256", "AB".repeat(32).into())),
            ("NOTICE", with("sha256", "ab".repeat(31).into())),
            ("NOTICE", with("sha512", "AB".repeat(64).into())),
            // A SHA-256 cannot stand in for the SHA-512.
            ("NOTICE", with("sha512", sha256.clone().into())),
            ("NOTICE", without("sha256")),
            ("NOTICE", without("sha512")),
            ("NOTICE", without("size_bytes")),
            ("NOTICE", with("url", "".into())),
            ("NOTICE", sized(0)),
            ("NOTICE", sized(2 * 1024 * 1024 * 1024 + 1)),
            ("NOTICE", Value::Null),
            ("gateway.igvm", with("sha512", sha256.clone().into())),
            ("gateway.igvm", sized(128 * 1024 * 1024 + 1)),
        ] {
            assert!(parse(list(name, file.clone())).is_none(), "{name} = {file}");
        }
        let mut without_image = document.clone();
        without_image["artifacts"]
            .as_object_mut()
            .unwrap()
            .remove("gateway.igvm");
        assert!(parse(without_image).is_none());
    }

    #[test]
    fn release_evidence_rejects_ambiguous_envelopes_and_unsupported_documents() {
        for (document, gateway) in [
            (serde_json::to_value(release_fixture()).unwrap(), true),
            (serde_json::to_value(catalog_fixture()).unwrap(), false),
        ] {
            let valid = |value: Value| {
                if gateway {
                    serde_json::from_value::<AllowedIgvm>(value).is_ok_and(|release| {
                        validate_gateway_release_manifest(&release.document).is_ok()
                    })
                } else {
                    serde_json::from_value::<AllowedCatalog>(value)
                        .is_ok_and(|release| validate_catalog_shape(&release.document).is_ok())
                }
            };
            assert!(valid(document.clone()));
            let mut extended = document.clone();
            extended["signature"] = Value::Null;
            assert!(!valid(extended));
            for schema in [Value::Null, 1.into(), "".into(), "unsupported".into()] {
                let mut changed = document.clone();
                changed["document"]["schema"] = schema;
                assert!(!valid(changed));
            }
        }
    }

    #[test]
    fn catalog_root_stays_within_the_size_that_gateways_and_web_accept() {
        for (size, valid) in [
            (0, false),
            (1, true),
            (16 * 1024 * 1024, true),
            (16 * 1024 * 1024 + 1, false),
        ] {
            let mut catalog = catalog_fixture();
            catalog.document.artifacts.root.size_bytes = size;
            assert_eq!(validate_catalog_shape(&catalog.document).is_ok(), valid);
        }
    }

    #[test]
    fn staging_release_policy_is_fixed_by_the_compiled_artifact() {
        let mut release = release_fixture();
        release.provenance = placeholder_proof(&release.document, "release-manifest.json");

        #[cfg(feature = "staging")]
        {
            let verified = verify_gateway_release(&release, production()).unwrap();
            assert!(verified.github_logged_at_unix_ms.is_none());
            assert!(matches!(verified.provenance, ReleaseProvenance::Staging));
            assert_exact_subjects(&release.provenance, |provenance| {
                let changed = AllowedIgvm {
                    provenance,
                    ..release.clone()
                };
                verify_gateway_release(&changed, production()).is_ok()
            });
        }
        #[cfg(not(feature = "staging"))]
        assert!(verify_gateway_release(&release, production()).is_err());
    }

    #[test]
    fn staging_catalog_policy_is_fixed_by_the_compiled_artifact() {
        let mut catalog = catalog_fixture();
        catalog.provenance = placeholder_proof(&catalog.document, "catalog-release.json");

        #[cfg(feature = "staging")]
        {
            let verified = verify_catalog_release(&catalog, production()).unwrap();
            assert!(verified.github_logged_at_unix_ms.is_none());
            assert!(matches!(verified.provenance, ReleaseProvenance::Staging));
            assert_exact_subjects(&catalog.provenance, |provenance| {
                let changed = AllowedCatalog {
                    provenance,
                    ..catalog.clone()
                };
                verify_catalog_release(&changed, production()).is_ok()
            });
        }
        #[cfg(not(feature = "staging"))]
        assert!(verify_catalog_release(&catalog, production()).is_err());
    }

    /// Catalog 78, which GitHub Actions and a GitLab.com hosted runner each built from its tag on
    /// December 12, 2026. Its manifest predates the SHA-512 of each file, so only its source and
    /// the names and digests of its two files come from it.
    struct BuiltCatalog {
        source: ReleaseSource,
        manifest_sha256: String,
        root_sha256: String,
        github: Value,
        gitlab: Value,
    }

    /// When Rekor logged each proof of catalog 78, in Unix milliseconds.
    const GITHUB_LOGGED: i64 = 1_797_053_705_000;
    const GITLAB_LOGGED: i64 = 1_797_054_009_000;

    impl BuiltCatalog {
        fn new() -> Self {
            let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
            let bytes = include_bytes!("../../../tests/fixtures/catalog-v78-release.json");
            let manifest = json(bytes);
            let text = |pointer: &str| manifest.pointer(pointer).unwrap().as_str().unwrap().into();
            Self {
                source: ReleaseSource {
                    commit: text("/source/commit"),
                    repository: text("/source/repository"),
                    sha512: String::new(),
                    tag: text("/source/tag"),
                },
                manifest_sha256: hex::encode(Sha256::digest(bytes)),
                root_sha256: text("/artifacts/catalog.json/sha256"),
                github: json(include_bytes!(
                    "../../../tests/fixtures/catalog-v78-github-attestation.jsonl"
                )),
                gitlab: json(include_bytes!(
                    "../../../tests/fixtures/catalog-v78-gitlab-attestation.jsonl"
                )),
            }
        }

        fn files(&self) -> [Subject<'_>; 2] {
            [
                Subject {
                    name: "catalog-release.json",
                    sha256: &self.manifest_sha256,
                },
                Subject {
                    name: "catalog.json",
                    sha256: &self.root_sha256,
                },
            ]
        }

        /// Both proofs, checked as those of the product that the builders make.
        fn verify(&self, builders: &Builders) -> Result<BuildProofs, Error> {
            let gitlab = (!self.gitlab.is_null()).then_some(&self.gitlab);
            builders.verify(
                &self.source,
                &self.files(),
                &self.github,
                gitlab,
                production(),
            )
        }
    }

    #[test]
    fn a_release_that_github_built_needs_gitlabs_proof_of_the_same_files() {
        let proofs = BuiltCatalog::new().verify(&CATALOG_BUILDERS).unwrap();
        assert!(matches!(proofs.provenance, ReleaseProvenance::Builders));
        // Rekor v1 states the time of GitHub's entry, and a timestamp dates GitLab's in Rekor v2.
        assert_eq!(proofs.github_logged_at_unix_ms, Some(GITHUB_LOGGED));
        assert_eq!(proofs.gitlab_logged_at_unix_ms, Some(GITLAB_LOGGED));

        let rejected = |builders: &Builders, edit: fn(&mut BuiltCatalog), message: &str| {
            let mut changed = BuiltCatalog::new();
            edit(&mut changed);
            let error = changed.verify(builders).unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        };
        rejected(
            &CATALOG_BUILDERS,
            |catalog| catalog.gitlab = Value::Null,
            "release has no GitLab build proof",
        );
        // Neither builder's proof stands in for the other's.
        rejected(
            &CATALOG_BUILDERS,
            |catalog| catalog.gitlab = catalog.github.clone(),
            "catalog GitLab provenance",
        );
        rejected(
            &CATALOG_BUILDERS,
            |catalog| catalog.github = catalog.gitlab.clone(),
            "catalog provenance",
        );
        // The proofs of another release, of other bytes and of another product.
        rejected(
            &CATALOG_BUILDERS,
            |catalog| catalog.source.tag = "catalog-v79".into(),
            "catalog provenance",
        );
        rejected(
            &CATALOG_BUILDERS,
            |catalog| catalog.root_sha256 = "00".repeat(32),
            "catalog provenance",
        );
        rejected(&GATEWAY_BUILDERS, |_| {}, "gateway provenance");
    }

    #[test]
    fn gitlabs_proof_names_every_file_of_the_release() {
        let catalog = BuiltCatalog::new();
        let proof = serde_json::to_vec(&catalog.gitlab).unwrap();
        let verify = |source, files: &[_]| {
            CATALOG_BUILDERS.verify_gitlab(source, files, &proof, production())
        };
        let files = catalog.files();
        verify(&catalog.source, &files).unwrap();
        let other_commit = ReleaseSource {
            commit: "33".repeat(20),
            ..catalog.source.clone()
        };
        for error in [
            verify(&catalog.source, &files[1..]),
            verify(&other_commit, &files),
        ] {
            let error = error.unwrap_err().to_string();
            assert!(error.contains("catalog GitLab provenance"), "{error}");
        }
    }

    /// The placeholders of a local staging build in GitHub's and in GitLab's place, which name the
    /// release document, stored as `file`, and every file that it lists. The log entries are those
    /// of catalog 78's proofs.
    pub fn placeholders(document: &impl serde::Serialize, file: &str) -> [Value; 2] {
        let catalog = BuiltCatalog::new();
        [("github", catalog.github), ("gitlab", catalog.gitlab)].map(|(builder, mut proof)| {
            let mut statement = placeholder_proof(document, file);
            statement["predicate"]["builder"] = builder.into();
            let material = proof["verificationMaterial"].as_object_mut().unwrap();
            material.remove("certificate").unwrap();
            material.insert(
                "publicKey".into(),
                serde_json::json!({ "hint": "00".repeat(32) }),
            );
            write_statement(proof, &statement)
        })
    }

    fn write_statement(mut proof: Value, statement: &Value) -> Value {
        proof["dsseEnvelope"]["payload"] = STANDARD.encode(statement.to_string()).into();
        proof
    }

    #[test]
    fn a_local_build_has_a_placeholder_in_each_builders_place() {
        let catalog = catalog_fixture();
        let [github, gitlab] = placeholders(&catalog.document, "catalog-release.json");
        let verify = |github: &Value, gitlab: Option<&Value>| {
            let release = AllowedCatalog {
                provenance: github.clone(),
                gitlab_provenance: gitlab.cloned(),
                ..catalog.clone()
            };
            verify_catalog_release(&release, production())
        };
        let verified = verify(&github, Some(&gitlab));
        #[cfg(not(feature = "staging"))]
        assert!(verified.is_err());
        #[cfg(feature = "staging")]
        {
            let verified = verified.unwrap();
            assert!(matches!(verified.provenance, ReleaseProvenance::Staging));
            assert_eq!(verified.github_logged_at_unix_ms, Some(GITHUB_LOGGED));
            assert_eq!(verified.gitlab_logged_at_unix_ms, Some(GITLAB_LOGGED));

            let rejected = |github: &Value, gitlab: Option<&Value>, message: &str| {
                let error = verify(github, gitlab).unwrap_err().to_string();
                assert!(error.contains(message), "{error}");
            };
            // One placeholder stands for one builder, and no builder's proof stands beside one.
            let real = BuiltCatalog::new();
            rejected(&github, None, "release has no GitLab placeholder");
            rejected(&github, Some(&github), "gitlab placeholder: it stands for");
            rejected(&gitlab, Some(&gitlab), "github placeholder: it stands for");
            rejected(&github, Some(&real.gitlab), "gitlab placeholder");
            rejected(&real.github, Some(&gitlab), "catalog provenance");
            // A placeholder has the form of the proof that it stands for, and one log entry.
            for (pointer, value) in [
                (
                    "/mediaType",
                    "application/vnd.dev.sigstore.bundle+json;version=0.2".into(),
                ),
                ("/dsseEnvelope/payloadType", "text/plain".into()),
                ("/dsseEnvelope/signatures", serde_json::json!([])),
                ("/verificationMaterial/tlogEntries", serde_json::json!([])),
            ] {
                for (place, proof) in [&github, &gitlab].into_iter().enumerate() {
                    let mut changed = proof.clone();
                    *changed.pointer_mut(pointer).unwrap() = value.clone();
                    let proofs = if place == 0 {
                        (&changed, &gitlab)
                    } else {
                        (&github, &changed)
                    };
                    rejected(proofs.0, Some(proofs.1), "placeholder: ");
                }
            }
            let mut undated = gitlab.clone();
            undated["verificationMaterial"]["timestampVerificationData"] = serde_json::json!({});
            rejected(&github, Some(&undated), "states no log time");
            // Each names staging and exactly the release's files.
            let mut production = placeholder_proof(&catalog.document, "catalog-release.json");
            production["predicate"] =
                serde_json::json!({ "environment": "production", "builder": "github" });
            rejected(
                &write_statement(github.clone(), &production),
                Some(&gitlab),
                "github placeholder: it stands for",
            );
            for (place, builder) in ["github", "gitlab"].into_iter().enumerate() {
                let mut statement = placeholder_proof(&catalog.document, "catalog-release.json");
                statement["predicate"]["builder"] = builder.into();
                assert_exact_subjects(&statement, |statement| {
                    let mut proofs = [github.clone(), gitlab.clone()];
                    proofs[place] = write_statement(proofs[place].clone(), &statement);
                    verify(&proofs[0], Some(&proofs[1])).is_ok()
                });
            }
        }
        // A gateway release takes them the same way.
        let mut gateway = release_fixture();
        let [github, gitlab] = placeholders(&gateway.document, "release-manifest.json");
        gateway.provenance = github;
        gateway.gitlab_provenance = Some(gitlab);
        assert_eq!(
            verify_gateway_release(&gateway, production()).is_ok(),
            cfg!(feature = "staging")
        );
    }

    #[cfg(feature = "staging")]
    #[test]
    fn a_placeholder_proof_excludes_gitlabs_proof() {
        let mut catalog = catalog_fixture();
        catalog.provenance = placeholder_proof(&catalog.document, "catalog-release.json");
        catalog.gitlab_provenance = Some(BuiltCatalog::new().gitlab);
        let error = verify_catalog_release(&catalog, production())
            .unwrap_err()
            .to_string();
        assert!(error.contains("excludes a GitLab build proof"), "{error}");
    }

    #[test]
    fn canonical_documents_follow_rfc8785_and_add_one_file_newline() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/canonical-json-v1.json"
        ))
        .unwrap();
        for vector in vectors {
            assert_eq!(
                canonical_json(&vector["input"]).unwrap(),
                format!("{}\n", vector["canonical"].as_str().unwrap()),
                "{}",
                vector["name"]
            );
        }
    }
    #[test]
    fn report_inspection_reads_selectors_from_reports_that_amd_defines() {
        let fixture = |name: &str| {
            std::fs::read(format!(
                "{}/../../tests/fixtures/sev-snp/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let report = fixture("gcp-milan/report-vmpl0.bin");
        let identity = inspect_snp_report(&report).unwrap();
        assert_eq!(identity.chip_id, hex::encode(&report[0x1a0..0x1e0]));
        assert_eq!(
            identity.release_measurement,
            hex::encode(&report[0x90..0xc0])
        );
        assert_eq!(identity.reported_tcb, "0400000000001fe1");
        assert_eq!(identity.report_version, 5);
        assert_eq!(identity.product_name.as_deref(), Some("Milan"));
        assert_eq!(
            (
                identity.cpuid_family,
                identity.cpuid_model,
                identity.cpuid_stepping
            ),
            (Some(0x19), Some(0x01), Some(0x01))
        );
        // KDS serves Siena's certificates as Genoa's.
        let siena = inspect_snp_report(&fixture("attestation-rs/siena-report.bin")).unwrap();
        assert_eq!(siena.product_name.as_deref(), Some("Genoa"));
        assert_eq!(siena.cpuid_model, Some(0xa0));
        // Version 2 reports carry no CPUID.
        let old = inspect_snp_report(&fixture("go-sev-guest/report.bin")).unwrap();
        assert_eq!(
            (old.report_version, old.product_name, old.cpuid_family),
            (2, None, None)
        );

        for length in [0, 0x49f, 0x4a1] {
            assert!(inspect_snp_report(&vec![0; length]).is_err());
        }
        for (offset, value) in [(0x00, 7), (0x189, 0x50), (0x4c, 1)] {
            let mut changed = report.clone();
            changed[offset] = value;
            assert!(inspect_snp_report(&changed).is_err(), "{offset:#x}");
        }
    }

    #[test]
    fn vcek_paths_follow_each_products_chip_and_tcb_layout() {
        let milan = "ab".repeat(64);
        assert_eq!(
            amd_vcek_path("Milan", &milan, "0400000000001fe1").unwrap(),
            format!("/vcek/v1/Milan/{milan}?blSPL=4&teeSPL=0&snpSPL=31&ucodeSPL=225")
        );
        let turin = format!("1e550a8ee5cf9f4d{}", "00".repeat(56));
        assert_eq!(
            amd_vcek_path("Turin", &turin, "0102030400000009").unwrap(),
            "/vcek/v1/Turin/1e550a8ee5cf9f4d?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=4&ucodeSPL=9"
        );
        for (product, chip, tcb) in [
            ("Siena", milan.as_str(), "0400000000001fe1"),
            ("Milan", &milan.to_uppercase(), "0400000000001fe1"),
            ("Turin", &milan, "0102030400000009"),
            // Milan reserves bytes 2 to 5, and KDS serves SPLs up to 127.
            ("Milan", &milan, "0400010000001fe1"),
            ("Milan", &milan, "8000000000001fe1"),
        ] {
            assert!(
                amd_vcek_path(product, chip, tcb).is_err(),
                "{product} {tcb}"
            );
        }
    }
}
