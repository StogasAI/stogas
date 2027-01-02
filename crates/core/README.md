# stogas-core

Verify Stogas confidential gateways offline: saved evidence, signed receipts and SDK releases. The crate performs no I/O, so the caller supplies the bytes and the time.

Most applications use [`stogas`](https://crates.io/crates/stogas), which fetches the evidence and opens the verified connection.

```rust,no_run
use stogas_core::{authority::Environment, evidence::Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Saved evidence, or the bytes that Environment::evidence_origins serve.
    let evidence = std::fs::read("evidence.json")?;
    let now_unix_ms = i64::try_from(std::time::UNIX_EPOCH.elapsed()?.as_millis())?;
    let mut verifier = Verifier::stogas(Environment::Production)?;
    let snapshot = verifier.refresh(&evidence, now_unix_ms)?;
    println!("{}", snapshot.summary());
    Ok(())
}
```

To verify a saved response, pass the boot record and the evidence that were saved with it:

```rust,no_run
use stogas_core::{
    authority::Environment,
    evidence::{BootArchive, Verifier},
    receipt::{VerifiedMetadata, request_digest, verify_buffered},
};

fn verify(
    boot: &[u8],
    evidence: &[u8],
    request: &[u8],
    response: &[u8],
) -> Result<VerifiedMetadata, Box<dyn std::error::Error>> {
    let now_unix_ms = i64::try_from(std::time::UNIX_EPOCH.elapsed()?.as_millis())?;
    let verifier = Verifier::stogas(Environment::Production)?; // Trusts the built-in root key.
    // Verifies the boot against the evidence that was valid when it was logged.
    let boot = verifier.verify_boot_archive(&BootArchive::parse(boot)?, evidence, now_unix_ms)?;
    // Verifies a buffered response that ends with its `stogas` object.
    Ok(verify_buffered(&boot, &request_digest(request)?, response)?)
}
```

## Features

- `snp` (default): AMD SEV-SNP appraisal, receipts and log batches.
- `staging`: the staging environment.
- `gateway`: the gateway's producers of these formats, which clients never need.

For `wasm32-unknown-unknown`, select `getrandom`'s browser backend:

```toml
getrandom = { version = "0.4", features = ["wasm_js"] }
```
