# stogas-sntrup

Streamlined NTRU Prime with the parameters of `sntrup1277`, a key encapsulation mechanism (KEM) that is meant to resist quantum computers. The crate is `no_std`, has no `unsafe` code and also builds for WebAssembly.

```rust
let (private, public) = stogas_sntrup::generate(getrandom::fill)?;
let (ciphertext, sent) = stogas_sntrup::encapsulate(&public, getrandom::fill)?;
assert_eq!(private.decapsulate(&ciphertext), sent);
```

NTRU Prime rests on a lattice problem, as ML-KEM does, but in a ring without the subfields and symmetries of ML-KEM's ring. An attack on those leaves it standing. Combine it with ML-KEM instead of replacing it, and derive your key from both secrets.

|               | Bytes |
| ------------- | ----- |
| Public key    | 2,067 |
| Ciphertext    | 1,847 |
| Shared secret | 32    |

- **Tested** against the vectors of [the submission to NIST](https://ntruprime.cr.yp.to/nist.html) and against another implementation, also with malformed keys and ciphertexts.
- **Constant time:** no branch and no memory address depends on a secret, which a test under Valgrind checks.
- **Not audited.**

The arithmetic is written so that compilers turn it into vector instructions. One key pair, encapsulation and decapsulation take 1.4 ms together with AVX2 (`-C target-cpu=x86-64-v3`), and 2.6 ms without. For WebAssembly, build with `-C target-feature=+simd128`: that takes 3.8 ms instead of 28 ms.
