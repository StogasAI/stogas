use std::{fmt::Write as _, path::Path, time::Duration};

use anyhow::{Context as _, Result, bail};
use http::{HeaderMap, StatusCode};
use serde::Deserialize as _;
use stogas::{https::HttpsClient, network::Network};
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::{Environment, SigstoreFiles, VerifiedSigstore},
    sdk_release::{
        self, ATTESTATION, GITLAB_ATTESTATION, MANIFEST, METADATA, QUALIFICATION, SIGNATURE,
    },
};
use tokio::time::timeout;
use url::Url;

const ORIGIN_DEADLINE: Duration = Duration::from_secs(30);

/// Sigstore's keys from saved evidence, or else from current production evidence.
async fn sigstore(evidence: Option<&Path>, network: Network) -> Result<VerifiedSigstore> {
    match evidence {
        Some(path) => {
            sigstore_files(&super::read_bounded_file(path, MAX_INPUT_BYTES, "evidence").await?)
        }
        None => current_sigstore(network).await,
    }
}

/// Tries each production evidence origin in turn.
async fn current_sigstore(network: Network) -> Result<VerifiedSigstore> {
    let deadline = network.patient(ORIGIN_DEADLINE);
    let client = HttpsClient::public(network)?;
    let mut failures = Vec::new();
    for origin in Environment::Production.evidence_origins() {
        let url = Url::parse(origin)?;
        let fetched = async {
            let response = client.get(&url, HeaderMap::new()).await?;
            if response.status() != StatusCode::OK {
                bail!("HTTP {}", response.status());
            }
            sigstore_files(&response.decoded(MAX_INPUT_BYTES).await?)
        };
        let host = url.host_str().unwrap_or_default();
        match timeout(deadline, fetched).await {
            Ok(Ok(sigstore)) => return Ok(sigstore),
            Ok(Err(error)) => failures.push(format!("{host}: {error:#}")),
            Err(_) => failures.push(format!("{host}: timed out")),
        }
    }
    bail!(
        "Sigstore keys are unavailable from evidence ({})",
        failures.join("; ")
    )
}

/// Sigstore's TUF signatures authenticate the Sigstore files that evidence carries from the root
/// compiled into this CLI, so their source needs no trust.
fn sigstore_files(evidence: &[u8]) -> Result<VerifiedSigstore> {
    let evidence: serde_json::Value =
        serde_json::from_slice(evidence).context("evidence is not JSON")?;
    let files = evidence
        .pointer("/document/sigstore")
        .context("evidence carries no Sigstore files")?;
    let files = SigstoreFiles::deserialize(files).context("invalid Sigstore files")?;
    Ok(VerifiedSigstore::verify(&files)?)
}

/// Verify the release proofs and each release artifact beside them.
pub async fn verify_directory(
    directory: &Path,
    evidence: Option<&Path>,
    network: Network,
) -> Result<()> {
    let manifest_bytes = read(directory, MANIFEST).await?;
    let attestation = read(directory, ATTESTATION).await?;
    let qualification = read(directory, QUALIFICATION).await?;
    if let Some(version) = unsigned_preview(directory, &manifest_bytes) {
        bail!("{}", preview_check(directory, &version));
    }
    let signature = read(directory, SIGNATURE).await?;
    // Releases before GitLab rebuilt them have no GitLab proof, which the check then allows.
    let gitlab_attestation = match std::fs::symlink_metadata(directory.join(GITLAB_ATTESTATION)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        _ => Some(read(directory, GITLAB_ATTESTATION).await?),
    };
    // An incomplete release fails before any request.
    let sigstore = sigstore(evidence, network).await?;
    let manifest = sdk_release::verify(
        &manifest_bytes,
        &attestation,
        gitlab_attestation.as_deref(),
        &qualification,
        &signature,
        &sigstore,
    )?;
    let mut verified = verify_artifacts(directory, &manifest).await?;
    verified.sort();
    out!(
        "Verified SDK {} with {} and the Stogas signature: {} of {} artifacts",
        manifest.version,
        if gitlab_attestation.is_some() {
            "build provenance from GitHub and GitLab"
        } else {
            "GitHub provenance"
        },
        verified.len(),
        manifest.artifacts.len()
    )?;
    for name in verified {
        out!("  {name}")?;
    }
    Ok(())
}

/// The version of a pre-release whose directory has no Stogas signature: only a preview, which this
/// command cannot verify without one, is published that way.
fn unsigned_preview(directory: &Path, manifest: &[u8]) -> Option<String> {
    if directory.join(SIGNATURE).exists() {
        return None;
    }
    let manifest: sdk_release::Manifest = serde_json::from_slice(manifest).ok()?;
    // Nothing has verified the manifest, so its version may hold terminal control characters.
    manifest
        .version
        .contains('-')
        .then(|| crate::dashboard::printable(&manifest.version))
}

/// How to check a preview's files, which only their build attestations cover.
fn preview_check(directory: &Path, version: &str) -> String {
    let mut check = format!(
        "SDK {version} is a pre-release without a Stogas signature. Check each file's GitHub \
         build attestation instead: gh attestation verify <file> --repo StogasAI/stogas \
         --bundle {} --signer-workflow StogasAI/stogas/.github/workflows/release.yml \
         --source-ref refs/tags/v{version} --deny-self-hosted-runners",
        directory.join(ATTESTATION).display()
    );
    let gitlab = directory.join(GITLAB_ATTESTATION);
    if gitlab.exists() {
        let _ = write!(
            check,
            ". Check its GitLab build attestation too: cosign verify-blob-attestation <file> \
             --bundle {} --type https://slsa.dev/provenance/v1 \
             --certificate-oidc-issuer https://gitlab.com --certificate-identity \
             https://gitlab.com/stogasai/stogas//.gitlab-ci.yml@refs/tags/v{version}",
            gitlab.display()
        );
    }
    check
}

/// Check every file other than the release metadata against the manifest.
async fn verify_artifacts(
    directory: &Path,
    manifest: &sdk_release::Manifest,
) -> Result<Vec<String>> {
    let mut verified = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid file name in the release directory"))?;
        if METADATA.contains(&name.as_str()) {
            continue;
        }
        let Some(artifact) = manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.name == name)
        else {
            bail!("{name} is not part of SDK {}", manifest.version);
        };
        let metadata = std::fs::symlink_metadata(entry.path())?;
        if !metadata.is_file() || metadata.len() != artifact.size {
            bail!("SDK artifact type or size differs: {name}");
        }
        if hex::encode(super::hash_file(&entry.path(), "SDK artifact").await?) != artifact.sha256 {
            bail!("SDK artifact digest differs: {name}");
        }
        verified.push(name);
    }
    if verified.is_empty() {
        bail!(
            "Add at least one SDK {} artifact beside its proofs",
            manifest.version
        );
    }
    Ok(verified)
}

async fn read(directory: &Path, name: &str) -> Result<Vec<u8>> {
    super::read_bounded_file(&directory.join(name), MAX_INPUT_BYTES, name).await
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};
    use stogas_core::sdk_release::{METADATA, Manifest};

    use super::{unsigned_preview, verify_artifacts};

    #[test]
    fn names_an_unsigned_preview_but_no_unsigned_release() {
        let directory =
            std::env::temp_dir().join(format!("stogas-sdk-preview-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let manifest = |version: &str| {
            serde_json::to_vec(&serde_json::json!({
                "schema": "stogas.sdk-release.v1", "environment": "prod", "version": version,
                "source": {"commit": "c".repeat(40), "sha256": "d".repeat(64), "dirty": false, "epoch": 1},
                "targets": ["linux-amd64"], "artifacts": [],
            }))
            .unwrap()
        };
        assert_eq!(
            unsigned_preview(&directory, &manifest("0.1.0-alpha.1")).as_deref(),
            Some("0.1.0-alpha.1")
        );
        assert_eq!(unsigned_preview(&directory, &manifest("0.1.0")), None);
        assert_eq!(unsigned_preview(&directory, b"{"), None);
        let check = super::preview_check(&directory, "0.1.0-alpha.1");
        assert!(
            check.contains(super::ATTESTATION)
                && check.ends_with(
                    " --signer-workflow StogasAI/stogas/.github/workflows/release.yml \
                     --source-ref refs/tags/v0.1.0-alpha.1 --deny-self-hosted-runners"
                ),
            "{check}"
        );
        std::fs::write(directory.join(super::GITLAB_ATTESTATION), b"{}").unwrap();
        let check = super::preview_check(&directory, "0.1.0-alpha.6");
        assert!(
            check.ends_with(
                " --certificate-identity \
                 https://gitlab.com/stogasai/stogas//.gitlab-ci.yml@refs/tags/v0.1.0-alpha.6"
            ),
            "{check}"
        );
        std::fs::write(directory.join(super::SIGNATURE), b"{}").unwrap();
        assert_eq!(
            unsigned_preview(&directory, &manifest("0.1.0-alpha.1")),
            None
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn checks_each_downloaded_artifact_and_rejects_other_files() {
        let directory =
            std::env::temp_dir().join(format!("stogas-sdk-release-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let artifact = |name: &str, bytes: &[u8]| serde_json::json!({"name": name, "sha256": hex::encode(Sha256::digest(bytes)), "size": bytes.len()});
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "schema": "stogas.sdk-release.v1", "environment": "prod", "version": "1.0.0",
            "source": {"commit": "c".repeat(40), "sha256": "d".repeat(64), "dirty": false, "epoch": 1},
            "targets": ["linux-amd64"],
            "artifacts": [artifact("stogas-1.0.0.tgz", b"npm"), artifact("stogas.whl", b"wheel")],
        }))
        .unwrap();
        for name in METADATA {
            std::fs::write(directory.join(name), b"checked by sdk_release::verify").unwrap();
        }
        assert!(verify_artifacts(&directory, &manifest).await.is_err());
        std::fs::write(directory.join("stogas.whl"), b"wheel").unwrap();
        assert_eq!(
            verify_artifacts(&directory, &manifest).await.unwrap(),
            ["stogas.whl"]
        );
        for (name, bytes) in [
            ("stogas.whl", &b"whee!"[..]),
            ("stogas.whl", b"wheels"),
            ("README", b"wheel"),
        ] {
            std::fs::write(directory.join(name), bytes).unwrap();
            assert!(
                verify_artifacts(&directory, &manifest).await.is_err(),
                "{name}"
            );
            std::fs::remove_file(directory.join(name)).unwrap();
            std::fs::write(directory.join("stogas.whl"), b"wheel").unwrap();
        }
        #[cfg(unix)]
        {
            let outside = directory.with_extension("npm");
            std::fs::write(&outside, b"npm").unwrap();
            std::os::unix::fs::symlink(&outside, directory.join("stogas-1.0.0.tgz")).unwrap();
            assert!(verify_artifacts(&directory, &manifest).await.is_err());
            std::fs::remove_file(outside).unwrap();
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
