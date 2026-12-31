# stogas-lms

The hash-based signatures LMS and HSS ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html), [RFC 9858](https://www.rfc-editor.org/rfc/rfc9858.html), [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)), which are meant to resist quantum computers. The crate checks signatures with every registered set of parameters, and makes them with a key that lives in the memory of one process. It is `no_std`, has no `unsafe` code and also builds for WebAssembly.

```rust
use stogas_lms::{HashFunction, Height::*, SigningKey, Tree, Width::*};

let trees = [Tree { height: H10, width: W8 }, Tree { height: H15, width: W4 }];
let mut key = SigningKey::generate(HashFunction::Sha256, trees, getrandom::fill)?;
let signature = key.sign(b"message").ok_or("the key is used up")?;
key.verifying_key().verify(b"message", &signature)?;
```

These signatures rest on the hash function alone, so they hold if the mathematics behind lattices or elliptic curves falls. The price is a private key that makes a limited number of signatures, each with a one-time key of its own. Whoever signs two messages with one of those, from a restored backup or in a second process, lets anyone forge more. So this crate has no way to save, restore or copy a private key. Make a new one each time your program starts, and certify its public key. A key that has to outlive the program belongs in a hardware module that counts for it, or uses [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final), which needs no counter and pays with longer signatures.

A key has one to eight trees above each other, and their leaves multiply. These are times of one server processor core with SHA instructions:

| Trees, from the top          | Signatures   | Bytes each | Make the key | Sign    | Verify  |
| ---------------------------- | ------------ | ---------- | ------------ | ------- | ------- |
| `H10`/`W4`                   | 1,024        | 2,512      | 0.06 s       | 0.03 ms | 0.03 ms |
| `H15`/`W4`                   | 32,768       | 2,672      | 2.1 s        | 0.04 ms | 0.03 ms |
| `H10`/`W8`, `H15`/`W4`       | 33.5 million | 4,180      | 2.5 s        | 0.1 ms  | 0.3 ms  |
| twice `H10`/`W8`, `H15`/`W4` | 34 billion   | 5,688      | 3.0 s        | 0.1 ms  | 0.6 ms  |

The feature `std` makes a key on all cores at once. No later signature waits for a tree, because each one also makes a leaf of the next tree. SHA-256 without SHA instructions takes four times as long, and SHAKE256 six times. The 192-bit hash functions make signatures 40% shorter.

- **Tested** against the vectors of both RFCs, of NIST's validation program, and of Cisco's reference implementation, Bouncy Castle, Botan and liboqs, also with the signatures that must be refused. Where one of them publishes a key's secrets, the key and its signatures come out the same, byte for byte. Another Rust crate verifies its signatures, and a fuzzer looks for a changed key, message or signature that still verifies.
- **Constant time:** no branch and no memory address depends on a secret, which a test under Valgrind checks.
- **Not audited.**

The feature `shake` adds the parameters with SHAKE256. Both features are on by default.
