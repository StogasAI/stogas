# `@stogas/sev-snp`

Verify AMD SEV-SNP attestation reports from Milan, Genoa and Turin processors in Node, Bun, Deno, browsers and Cloudflare Workers. The package is WebAssembly and makes no network requests.

```console
npm install @stogas/sev-snp
```

```js
import { readFileSync } from 'node:fs';
import { certificate_table_endorsements, verify } from '@stogas/sev-snp';

// A report and certificate table from configfs-tsm: outblob and auxblob.
const report = readFileSync('outblob');
const endorsements = certificate_table_endorsements(readFileSync('auxblob'), report);
const verified = verify(report, endorsements, {
	report_data: expectedReportData,
	measurements: [expectedMeasurement],
	vmpl: 0,
	platforms: [{ product: 'Milan', minimum_tcb: { bootloader: 4, tee: 0, snp: 29, microcode: 222 } }]
});
```

`verify` checks the VCEK or VLEK certificate up to AMD's root, the report's signature and your policy. A failed check throws a `SevSnpError` whose `code` names it. The type declarations describe every policy field.

| Function                               | Use                                                           |
| -------------------------------------- | ------------------------------------------------------------- |
| `vcek_url(report)`                     | Where to fetch the VCEK when a host returns no certificates   |
| `crl_url(product)`                     | Where to fetch AMD's CRL, which you pass to `verify` as `crl` |
| `verify_crl(crl)`                      | A CRL's number, so that you can refuse an older CRL           |
| `parse_report(report)`                 | A report's fields, without verification                       |
| `certificate_table_entry(table, guid)` | An entry that a host added to the certificate table           |

In a browser, call the default export of `@stogas/sev-snp/browser` once before use. Cloudflare Workers import `@stogas/sev-snp/worker`.

[`stogas-sev-snp`](https://crates.io/crates/stogas-sev-snp) is the same verifier as a Rust crate.
