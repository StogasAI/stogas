# `@stogas/sigstore`

Verify the build attestations of GitHub Actions and GitLab.com in Node, Bun, Deno, browsers and Cloudflare Workers. The package is WebAssembly and makes no network requests.

```console
npm install @stogas/sigstore
```

```js
import { verify_build_attestation } from '@stogas/sigstore';

// The bundles that `gh attestation download app.tar.gz --repo OWNER/REPO` saves.
const verified = verify_build_attestation(
	attestationBytes,
	[{ name: 'app.tar.gz', sha256: fileSha256 }],
	{
		repository: 'https://github.com/OWNER/REPO',
		workflow_identity:
			'https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.2.3',
		source_ref: 'refs/tags/v1.2.3',
		source_commit: '0123456789abcdef0123456789abcdef01234567',
		predicate_type: 'https://slsa.dev/provenance/v1'
	},
	trustedRootJson
);
```

`verify_build_attestation` returns the log time, the subjects and the statement's predicate. A GitLab.com project takes the identity `https://gitlab.com/GROUP/PROJECT//.gitlab-ci.yml@refs/tags/v1.2.3`. `verify_dsse_attestation` verifies any other signer by `{ certificate_identity, certificate_oidc_issuer, predicate_type }`.

You vouch for `trustedRootJson`, Sigstore's current `trusted_root.json`. Fetch it through a TUF client.

In a browser, call the default export of `@stogas/sigstore/browser` once before use. Cloudflare Workers import `@stogas/sigstore/worker`.

[`stogas-sigstore`](https://crates.io/crates/stogas-sigstore) is the same verifier as a Rust crate.
