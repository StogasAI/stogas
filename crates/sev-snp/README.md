# stogas-sev-snp

Verify AMD SEV-SNP attestation reports from Milan, Genoa and Turin processors. The crate is `no_std`, makes no network requests and never reads the system clock, so it also builds for WebAssembly and bare-metal targets.

```rust,no_run
use stogas_sev_snp::{CertificateTable, PlatformRule, Policy, Product, Report, TcbVersion, verify};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A report and certificate table from configfs-tsm: outblob and auxblob.
    let report = std::fs::read("outblob")?;
    let table = std::fs::read("auxblob")?;
    let signing_key = Report::parse(&report)?.signing_key();
    let endorsements = CertificateTable::parse(&table)?.endorsements(signing_key)?;
    let policy = Policy {
        report_data: Some([0; 64]),
        vmpl: Some(0),
        platforms: vec![PlatformRule {
            product: Some(Product::Milan),
            minimum_tcb: Some(TcbVersion { fmc: None, bootloader: 4, tee: 0, snp: 29, microcode: 222 }),
            ..PlatformRule::default()
        }],
        ..Policy::default()
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let verified = verify(&report, &endorsements, &policy, now)?;
    println!("{} report signed with a {:?}", verified.product(), verified.signing_key());
    Ok(())
}
```

`verify` checks the VCEK or VLEK certificate up to AMD's pinned root, binds it to the report's chip and TCB, checks the report's signature and an optional AMD CRL, and then applies your policy. A policy field that you leave out requires nothing, except that debugging, migration agents and CXL memory stay forbidden.

When a host returns no certificate table, `kds` gives the paths of the VCEK and the CRL on AMD's Key Distribution Service.

`CertificateTable::entry` returns an entry that a host or a cloud provider added to the table under its own GUID.

The `serde` feature reads and writes policies and reports as JSON.

On `x86_64-unknown-none`, give debug builds `[profile.dev.package.sha2] opt-level = 1`, because LLVM cannot compile `sha2` there without optimization.

[`@stogas/sev-snp`](https://www.npmjs.com/package/@stogas/sev-snp) is this crate as a WebAssembly package.
