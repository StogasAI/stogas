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

## Features

- `snp` (default): AMD SEV-SNP appraisal, receipts and log batches.
- `staging`: the staging environment.
- `gateway`: the gateway's producers of these formats, which clients never need.

For `wasm32-unknown-unknown`, select `getrandom`'s browser backend:

```toml
getrandom = { version = "0.4", features = ["wasm_js"] }
```
