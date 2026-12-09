# stogas-sigstore

Verify the build attestations of GitHub Actions and GitLab.com: Sigstore v0.3 bundles with a DSSE envelope over an in-toto statement. The crate makes no network requests, never reads the system clock and builds for `wasm32-unknown-unknown`.

```rust,no_run
use stogas_sigstore::{BuildPolicy, Subject, TrustedRoot, verify_build_attestation};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = TrustedRoot::from_json(&std::fs::read_to_string("trusted_root.json")?)?;
    let bundles = std::fs::read("app.tar.gz.jsonl")?;
    let policy = BuildPolicy {
        repository: "https://github.com/OWNER/REPO".into(),
        workflow_identity: "https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.2.3".into(),
        source_ref: "refs/tags/v1.2.3".into(),
        source_commit: "0123456789abcdef0123456789abcdef01234567".into(),
        predicate_type: "https://slsa.dev/provenance/v1".into(),
    };
    let subjects = [Subject { name: "app.tar.gz", sha256: "<the file's lowercase SHA-256>" }];
    let verified = verify_build_attestation(&root, &bundles, &subjects, &policy)?;
    println!("logged at {}", verified.integrated_time);
    Ok(())
}
```

`gh attestation download app.tar.gz --repo OWNER/REPO` saves a file's bundles as JSON Lines. A GitLab.com project takes the identity `https://gitlab.com/GROUP/PROJECT//.gitlab-ci.yml@refs/tags/v1.2.3`. `verify_dsse_attestation` verifies any other signer by its certificate identity and OIDC issuer. The result's `certificate_claims` holds what the certificate says about the signer, such as the commit that a CI job built, for your own policy.

You vouch for `trusted_root.json`. `verify_trust_update` authenticates one from Sigstore's TUF repository at <https://tuf-repo-cdn.sigstore.dev>.

[`@stogas/sigstore`](https://www.npmjs.com/package/@stogas/sigstore) is this crate as a WebAssembly package.
