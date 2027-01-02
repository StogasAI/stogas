# stogas-lms

The hash-based signatures LMS and HSS for Rust ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html), [RFC 9858](https://www.rfc-editor.org/rfc/rfc9858.html), [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)). They are designed to resist quantum computers.

The crate verifies signatures with every registered set of parameters, and signs with keys that exist only in the memory of one process. It is `no_std`, has no `unsafe` code and builds for WebAssembly.

```rust
use stogas_lms::{HashFunction, Height::*, SigningKey, Tree, Width::*};

let trees = [Tree { height: H10, width: W8 }, Tree { height: H15, width: W4 }];
let mut key = SigningKey::generate(HashFunction::Sha256, trees, getrandom::fill)?;
let signature = key.sign(b"message").ok_or("the key is used up")?;
key.verifying_key().verify(b"message", &signature)?;
```

## Private keys

A private key makes a limited number of signatures, because each one uses up a one-time key. Signing two messages with the same one-time key lets anyone forge signatures. That happens when a key is restored from a backup or used in two processes, so this crate has no way to save, export or copy a private key.

- Generate a new key each time your program starts, and certify its public key with a key that you keep.
- Generate a new key after a fork, or after a virtual machine is restored from a snapshot of its memory.
- For a key that outlives the program, use [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final), which has no such limit and longer signatures, or a hardware module that counts.

## Choose the trees

A key has one to eight trees above each other. The leaves of each tree multiply the number of signatures.

| Trees, from the top                | Signatures   | Signature size | Generate the key | Sign    | Verify  |
| ---------------------------------- | ------------ | -------------- | ---------------- | ------- | ------- |
| `H10`/`W4`                         | 1,024        | 2,512 bytes    | 0.06 s           | 0.03 ms | 0.03 ms |
| `H15`/`W4`                         | 32,768       | 2,672 bytes    | 2.1 s            | 0.04 ms | 0.03 ms |
| `H10`/`W8`, `H15`/`W4`             | 33.5 million | 4,180 bytes    | 2.5 s            | 0.1 ms  | 0.3 ms  |
| `H10`/`W8` twice, `H15`/`W4`       | 34 billion   | 5,688 bytes    | 3.0 s            | 0.1 ms  | 0.6 ms  |
| `H15`/`W8`, `H10`/`W8`, `H15`/`W4` | 1.1 trillion | 5,848 bytes    | 18 s             | 0.1 ms  | 0.6 ms  |

These are times on one server core with SHA instructions. Without them SHA-256 takes four times as long, and SHAKE256 six times. No signature waits for a new tree, because the ones before it already prepared it. The 192-bit hash functions make signatures 40% shorter.

## Security

- **Tested** with the vectors of both RFCs, NIST's validation program, Cisco's reference implementation, Bouncy Castle, Botan and liboqs, including signatures that must be refused. A fuzzer looks for a changed key, message or signature that still verifies.
- **Constant time:** no branch and no memory address depends on a secret, which a test under Valgrind checks.
- **Not audited.**

## Features

Both are on by default. `std` generates a key on all cores, and `shake` adds the parameters with SHAKE256.
