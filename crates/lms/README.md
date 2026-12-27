# stogas-lms

Hash-based signatures for a key that lives in the memory of one process: HSS/LMS with SHA-256, from [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html) and [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final). The crate has no `unsafe` code. Verification is `no_std` and also builds for WebAssembly, and the feature `signing` adds the private key.

```rust
let mut key = stogas_lms::SigningKey::new(&fresh_random_bytes);
let signature = key.sign(b"message").unwrap();
assert!(stogas_lms::verify(&key.public_key(), b"message", &signature));
```

A forger has to break SHA-256, which no quantum computer is known to do. SLH-DSA promises the same for a key that may be stored and copied, but its signatures are five times as long and take thousands of times as long to make.

An LMS key counts its signatures, and each takes a one-time key of its own. Using one of those twice, from a restored copy or in a second process, gives the key away. So a key of this crate can be neither stored nor copied: it starts from fresh random bytes and ends with its process. Use SLH-DSA for a key that has to last longer.

|            | Bytes |
| ---------- | ----- |
| Public key | 60    |
| Signature  | 5,688 |

- **Lasting:** a key makes 2^35 signatures, more than a year of them at a thousand each second. After the last one, `sign` returns `None`.
- **Tested** against the vectors of RFC 8554, and against another implementation, which accepts what this one signs.
- **Constant time:** no branch and no memory address depends on a secret, because secrets enter nothing but SHA-2.
- **Not audited.**

On one core of a server, a signature takes 0.1 ms and its verification 0.5 ms. A new key takes 2.4 seconds of one core, spread over all of them.
