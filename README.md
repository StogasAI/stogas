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

`stogas serve` checks the gateway's hardware attestation and build, and then prints a base URL for OpenAI clients and one for Anthropic clients, such as Claude Code. Keep the URL private. The [CLI guide](https://stogas.ai/docs/cli) lists every command and the other ways to install.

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

## Verify a release

Every file of a [release](https://github.com/StogasAI/stogas/releases) has a GitHub build attestation:

```console
gh attestation verify <file> --repo StogasAI/stogas --signer-workflow StogasAI/stogas/.github/workflows/release.yml --source-ref refs/tags/v<version> --deny-self-hosted-runners
```

[Verify an SDK download](https://stogas.ai/docs/reproducible-builds#verify-an-sdk-download) also covers the container image and GitLab's build proof.

## Develop

Rust 1.94.1 or later builds the workspace:

```console
cargo test --locked --workspace --all-targets
```

## License

[Apache-2.0](https://github.com/StogasAI/stogas/blob/main/LICENSE).
