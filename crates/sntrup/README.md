# stogas-sntrup

Streamlined NTRU Prime for Rust with the parameters of `sntrup1277`, a key encapsulation mechanism (KEM) that is designed to resist quantum computers. The crate is `no_std`, has no `unsafe` code and builds for WebAssembly.

```rust
let (private, public) = stogas_sntrup::generate(getrandom::fill)?;
let (ciphertext, sent) = stogas_sntrup::encapsulate(&public, getrandom::fill)?;
assert_eq!(private.decapsulate(&ciphertext), sent);
```

Use it together with ML-KEM, not in its place, and derive your key from both shared secrets. Both algorithms rest on lattice problems. The ring of NTRU Prime has none of the subfields and symmetries of ML-KEM's ring, so an attack on those leaves NTRU Prime standing.

|               | Bytes |
| ------------- | ----- |
| Public key    | 2,067 |
| Ciphertext    | 1,847 |
| Shared secret | 32    |

## Performance

| Build                                                | One key pair, encapsulation and decapsulation |
| ---------------------------------------------------- | --------------------------------------------- |
| x86-64 with AVX2 (`-C target-cpu=x86-64-v3`)         | 1.4 ms                                        |
| x86-64                                               | 2.6 ms                                        |
| WebAssembly with SIMD (`-C target-feature=+simd128`) | 3.8 ms                                        |
| WebAssembly                                          | 28 ms                                         |

## Security

- **Tested** with the vectors of [the submission to NIST](https://ntruprime.cr.yp.to/nist.html) and against another implementation, including malformed keys and ciphertexts.
- **Constant time:** no branch and no memory address depends on a secret, which a test under Valgrind checks.
- **Not audited.**
