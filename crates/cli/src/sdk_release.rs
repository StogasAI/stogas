use std::{fmt::Write as _, path::Path, sync::Arc, time::Duration};

use crate::{files::read_bounded_file, verify::wall_clock_ms};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha512};
use stogas::network::Network;
use stogas_core::{
    MAX_INPUT_BYTES,
    authority::{Environment, VerifiedSigstore},
    evidence::Verifier,
    sdk_release::{
        self, ATTESTATION, GITLAB_ATTESTATION, MANIFEST, METADATA, QUALIFICATION, SIGNATURE,
    },
};
use tokio::io::AsyncReadExt as _;

const EVIDENCE_DEADLINE: Duration = Duration::from_secs(30);

/// Sigstore's keys from evidence that Stogas signed: saved evidence as it was when Rekor logged
/// it, or else current production evidence. A file that only looks like evidence gives none, so
/// keys that Sigstore has since withdrawn cannot come back through a copy of its old files.
async fn sigstore(evidence: Option<&Path>, network: Network) -> Result<Arc<VerifiedSigstore>> {
    let Some(path) = evidence else {
        let deadline = network.patient(EVIDENCE_DEADLINE);
        let current = stogas::current_evidence(Environment::Production, network, deadline)
            .await
            .context("current evidence is unavailable")?;
        return Ok(Arc::clone(current.evidence().sigstore()));
    };
    let bytes = read_bounded_file(path, MAX_INPUT_BYTES, "evidence").await?;
    Verifier::stogas(Environment::Production)?
        .archived_sigstore(&bytes, wall_clock_ms()?)
        .with_context(|| format!("{} is not evidence that Stogas published", path.display()))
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
    let gitlab_attestation = read(directory, GITLAB_ATTESTATION).await?;
    // An incomplete release fails before any request.
    let sigstore = sigstore(evidence, network).await?;
    let manifest = sdk_release::verify(
        &manifest_bytes,
        &attestation,
        &gitlab_attestation,
        &qualification,
        &signature,
        &sigstore,
    )?;
    let mut verified = verify_artifacts(directory, &manifest).await?;
    verified.sort();
    out!(
        "Verified {} of the {} files of SDK {}, with its GitHub and GitLab build attestations and its Stogas signature",
        verified.len(),
        manifest.artifacts.len(),
        manifest.version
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
            .map_err(|name| anyhow::anyhow!("{} is not part of the release", name.display()))?;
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
            bail!("{}", differs(&name, manifest));
        }
        if sha512(&entry.path()).await? != artifact.sha512 {
            bail!("{}", differs(&name, manifest));
        }
        verified.push(name);
    }
    if verified.is_empty() {
        bail!(
            "the directory holds only the proofs of SDK {}; download at least one of its files into it",
            manifest.version
        );
    }
    Ok(verified)
}

fn differs(name: &str, manifest: &sdk_release::Manifest) -> String {
    format!(
        "{name} is not the file that SDK {} was released with; download it again",
        manifest.version
    )
}

async fn sha512(path: &Path) -> Result<String> {
    let unread = || format!("could not read {}", path.display());
    let mut file = tokio::fs::File::open(path).await.with_context(unread)?;
    let mut digest = Sha512::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).await.with_context(unread)?;
        if read == 0 {
            return Ok(hex::encode(digest.finalize()));
        }
        digest.update(&buffer[..read]);
    }
}

async fn read(directory: &Path, name: &str) -> Result<Vec<u8>> {
    read_bounded_file(&directory.join(name), MAX_INPUT_BYTES, name).await
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha512};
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
                "source": {"commit": "c".repeat(40), "sha512": "d".repeat(128), "dirty": false, "epoch": 1},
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
        let artifact = |name: &str, bytes: &[u8]| {
            serde_json::json!({
                "name": name,
                "sha512": hex::encode(Sha512::digest(bytes)),
                "size": bytes.len(),
            })
        };
        let mut manifest: Manifest = serde_json::from_value(serde_json::json!({
            "schema": "stogas.sdk-release.v1", "environment": "prod", "version": "1.0.0",
            "source": {"commit": "c".repeat(40), "sha512": "d".repeat(128), "dirty": false, "epoch": 1},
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
        assert!(verify_artifacts(&directory, &manifest).await.is_ok());
        manifest.artifacts[1].sha512 = "0".repeat(128);
        assert!(verify_artifacts(&directory, &manifest).await.is_err());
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
