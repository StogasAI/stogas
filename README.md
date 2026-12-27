# Stogas SDK

Verify a Stogas confidential gateway before you send it credentials or prompts. One Rust core serves the CLI and the SDKs for Rust, Python, JavaScript, Go, C, Java, .NET, Ruby, and Swift.

[Documentation](https://stogas.ai/docs/sdk-overview) · [Examples](https://github.com/StogasAI/stogas/tree/main/examples) · [Security](https://github.com/StogasAI/stogas/blob/main/SECURITY.md)

## Use the CLI

Install the CLI:

```console
curl -fsSL https://raw.githubusercontent.com/StogasAI/stogas/main/install.sh | sh   # macOS and Linux
irm https://raw.githubusercontent.com/StogasAI/stogas/main/install.ps1 | iex       # Windows PowerShell
brew install stogasai/tap/stogas                                                    # Homebrew
```

Then start a local endpoint:

```console
stogas serve --security tls
```

The install script names one release and the SHA-512 of its archives, and refuses any other bytes. We set both in a signed commit, after we checked the release's build proofs. To check an archive with your own tools instead, see [Verify a release](#verify-a-release).

`stogas serve` checks the gateway's hardware attestation and build, and then prints a base URL for OpenAI clients and one for Anthropic clients, such as Claude Code. Keep the URL private. The [CLI guide](https://stogas.ai/docs/cli) lists every command and the other ways to install.

The CLI is also a container image:

```console
docker run --rm ghcr.io/stogasai/stogas <command>
```

`serve` listens on the container's own loopback address, so on Linux run it with `--network host`, or in the pod of the client that calls it.

## Use an SDK

The SDK gives your OpenAI client or HTTP library a transport that verifies the gateway. Choose a [language guide](https://stogas.ai/docs/sdk-overview) or a runnable [example](https://github.com/StogasAI/stogas/tree/main/examples).

The project is pre-1.0, so APIs can change. Some package managers install a pre-release only when you ask:

```console
pip install --pre stogas
gem install stogas --pre
dotnet add package Stogas --prerelease
cargo add stogas@<version>
npm install stogas@<version>
```

Maven and Swift also take the exact version.

## Standalone verifiers

Two parts of the core also work without Stogas, as crates and as WebAssembly packages for browsers, Node, Bun, Deno, and Workers:

| Verifies                             | Rust                                                                              | npm                                                                                  |
| ------------------------------------ | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| AMD SEV-SNP attestation reports      | [`stogas-sev-snp`](https://github.com/StogasAI/stogas/tree/main/crates/sev-snp)   | [`@stogas/sev-snp`](https://github.com/StogasAI/stogas/tree/main/packages/sev-snp)   |
| GitHub and GitLab build attestations | [`stogas-sigstore`](https://github.com/StogasAI/stogas/tree/main/crates/sigstore) | [`@stogas/sigstore`](https://github.com/StogasAI/stogas/tree/main/packages/sigstore) |

The core's implementations of two post-quantum algorithms are crates as well: [`stogas-sntrup`](https://github.com/StogasAI/stogas/tree/main/crates/sntrup) for the key exchange NTRU Prime, and [`stogas-lms`](https://github.com/StogasAI/stogas/tree/main/crates/lms) for the hash-based signatures HSS/LMS.

## Verify a release

Every file of a [release](https://github.com/StogasAI/stogas/releases) has a GitHub build attestation:

```console
gh attestation verify <file> --repo StogasAI/stogas --signer-workflow StogasAI/stogas/.github/workflows/release.yml --source-ref refs/tags/v<version> --deny-self-hosted-runners
```

For the container image, give `oci://ghcr.io/stogasai/stogas:<version>` in place of the file. A registry can move a tag to another image, so to run exactly the image that you checked, name its digest, which the release notes give:

```console
docker run --rm ghcr.io/stogasai/stogas@sha256:<digest> <command>
```

[Verify an SDK download](https://stogas.ai/docs/reproducible-builds#verify-an-sdk-download) also covers GitLab's build proof and our signature.

## Develop

Rust 1.94.1 or later builds the workspace:

```console
cargo test --locked --workspace --all-targets
```

## License

[Apache-2.0](https://github.com/StogasAI/stogas/blob/main/LICENSE).
