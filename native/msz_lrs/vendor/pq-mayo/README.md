# pq-mayo

[![Crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
![Apache2/MIT licensed][license-image]
[![Downloads][downloads-image]][crate-link]
![build](https://github.com/mikelodder7/mayo/actions/workflows/mayo.yml/badge.svg)
![MSRV][msrv-image]

A Rust implementation of the [MAYO](https://pqmayo.org/) post-quantum signature scheme, submitted to the NIST PQC standardization process.

Includes the latest updates as suggested for [Round 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf) and 
[MAYO team NIST update with the MAYO2 tweak](https://csrc.nist.rip/csrc/media/presentations/2025/mayo/mayo-beullens_1.4_.pdf).

NOTE: MAYO-2 signature size increased from 186 B to 216 B as a result of the Round 2 findings.

## Supported Parameter Sets

| Parameter Set | Security Level | Signature Size | Public Key Size | Private Key Size |
|--------------|----------------|----------------|-----------------|-------------------|
| Mayo1        | 1              | 454 B      | 1420 B      | 24 B |
| Mayo2        | 1              | 216 B      | 4368 B      | 24 B |
| Mayo3        | 3              | 681 B      | 2986 B      | 32 B |
| Mayo5        | 5              | 964 B      | 5554 B      | 40 B |

## Performance

Benchmarked with Criterion. Times are point estimates from local runs and will
vary by CPU, compiler, and feature flags.

### Apple Silicon (`aarch64`)

Benchmarked with `-C target-cpu=native`.
Use the compact key types for minimal memory and serialized storage. Use the
expanded/context types when repeatedly signing or verifying with the same key.

| Operation | Compact | Expanded | Context |
|-----------|---------|----------|---------|
| Mayo1/keygen | 144 µs | - | - |
| Mayo2/keygen | 201 µs | - | - |
| Mayo3/keygen | 378 µs | - | - |
| Mayo5/keygen | 839 µs | - | - |
| Mayo1/sign | 447 µs | 268 µs | - |
| Mayo2/sign | 365 µs | 120 µs | - |
| Mayo3/sign | 1.04 ms | 559 µs | - |
| Mayo5/sign | 2.24 ms | 1.13 ms | - |
| Mayo1/verify | 122 µs | 90.5 µs | 87.6 µs |
| Mayo2/verify | 61.5 µs | 28.5 µs | 27.5 µs |
| Mayo3/verify | 275 µs | 191 µs | 187 µs |
| Mayo5/verify | 585 µs | 396 µs | 392 µs |

### Linux (`x86_64-unknown-linux-gnu`)

Benchmarked on an AMD Ryzen AI 9 HX 370 Zen 5 performance core (CPU affinity
pinned) with `rustc 1.98.0-nightly` and `-C target-cpu=native`.

| Operation | Compact | Expanded | Context |
|-----------|---------|----------|---------|
| Mayo1/keygen | 65.7 µs | - | - |
| Mayo2/keygen | 86.7 µs | - | - |
| Mayo3/keygen | 196 µs | - | - |
| Mayo5/keygen | 405 µs | - | - |
| Mayo1/sign | 223 µs | 143 µs | - |
| Mayo2/sign | 177 µs | 72.7 µs | - |
| Mayo3/sign | 583 µs | 350 µs | - |
| Mayo5/sign | 1.18 ms | 673 µs | - |
| Mayo1/verify | 60.5 µs | 43.3 µs | 43.1 µs |
| Mayo2/verify | 26.4 µs | 15.3 µs | 12.8 µs |
| Mayo3/verify | 169 µs | 125 µs | 123 µs |
| Mayo5/verify | 324 µs | 260 µs | 248 µs |

Run your own benchmarks:

```sh
cargo bench
```

The expanded signing key stores secret-derived expanded material for faster
repeated signing. The verification context stores public expanded material and
mutable scratch buffers for faster repeated verification.

## Usage

### Basic Sign and Verify

```rust
use pq_mayo::{KeyPair, Mayo1};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
let msg = b"hello world";

let sig = keypair.signing_key().try_sign(msg).expect("sign");
keypair.verifying_key().verify(msg, &sig).expect("verify");
```

### Using Different Parameter Sets

```rust
use pq_mayo::{KeyPair, Mayo2, Mayo3, Mayo5};
use signature::{Signer, Verifier};

let mut rng = rand::rng();

// NIST security level 1, tweaked after the wedge attack analysis
let kp2 = KeyPair::<Mayo2>::generate(&mut rng).expect("keygen");
let sig2 = kp2.signing_key().try_sign(b"message").expect("sign");
kp2.verifying_key().verify(b"message", &sig2).expect("verify");

// NIST security level 3
let kp3 = KeyPair::<Mayo3>::generate(&mut rng).expect("keygen");

// NIST security level 5
let kp5 = KeyPair::<Mayo5>::generate(&mut rng).expect("keygen");
```

### Key Serialization

Keys and signatures implement `AsRef<[u8]>` and `TryFrom<&[u8]>` for raw byte serialization:

```rust
use pq_mayo::{KeyPair, Mayo1, SigningKey, VerifyingKey, Signature};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");

// Export keys as raw bytes
let sk_bytes: &[u8] = keypair.signing_key().as_ref();
let vk_bytes: &[u8] = keypair.verifying_key().as_ref();

// Reconstruct keys from bytes
let sk = SigningKey::<Mayo1>::try_from(sk_bytes).expect("valid signing key");
let vk = VerifyingKey::<Mayo1>::try_from(vk_bytes).expect("valid verifying key");

// Sign with reconstructed key, verify with reconstructed key
let sig = sk.try_sign(b"hello").expect("sign");
vk.verify(b"hello", &sig).expect("verify");

// Signatures can also be serialized/deserialized
let sig_bytes: &[u8] = sig.as_ref();
let sig2 = Signature::<Mayo1>::try_from(sig_bytes).expect("valid signature");
```

### Deriving a Verifying Key from a Signing Key

```rust
use pq_mayo::{KeyPair, Mayo1, VerifyingKey};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");

// Derive the verifying (public) key from the signing (secret) key
let vk = VerifyingKey::<Mayo1>::from(keypair.signing_key());
let sig = keypair.signing_key().try_sign(b"test").expect("sign");
vk.verify(b"test", &sig).expect("verify");
```

### Faster Repeated Signing

Use `ExpandedSigningKey` when signing many messages with the same key. The
compact `SigningKey` remains the default storage format; the expanded form
keeps additional secret-derived material in memory and zeroizes it on drop.

```rust
use pq_mayo::{ExpandedSigningKey, KeyPair, Mayo1};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
let expanded = ExpandedSigningKey::<Mayo1>::from(keypair.signing_key());

let sig = expanded.try_sign(b"message").expect("sign");
keypair.verifying_key().verify(b"message", &sig).expect("verify");
```

### Faster Repeated Verification

Use `ExpandedVerifyingKey` to cache expanded public key material. Use
`VerificationContext` when verifying many signatures with the same public key;
it also reuses mutable scratch buffers, so verification takes `&mut self`.

```rust
use pq_mayo::{ExpandedVerifyingKey, KeyPair, Mayo1, VerificationContext};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
let msg = b"message";
let sig = keypair.signing_key().try_sign(msg).expect("sign");

let expanded = ExpandedVerifyingKey::<Mayo1>::from(keypair.verifying_key());
expanded.verify(msg, &sig).expect("verify");

let mut context = VerificationContext::<Mayo1>::from(&expanded);
context.verify(msg, &sig).expect("verify with cached scratch");
```

### Serde Support

Enable the `serde` feature for JSON/binary serialization:

```toml
[dependencies]
pq-mayo = { version = "0.6", features = ["serde"] }
```

```rust,ignore
use pq_mayo::{KeyPair, Mayo1};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");

// Serialize to JSON
let json = serde_json::to_string(&keypair).expect("serialize");
let restored: KeyPair<Mayo1> = serde_json::from_str(&json).expect("deserialize");
```

### PKCS#8 and SPKI Support

Enable the `pkcs8` feature for DER-encoded key serialization compatible with X.509 and PKCS#8 standards:

```toml
[dependencies]
pq-mayo = { version = "0.6", features = ["pkcs8"] }
```

This implements the standard RustCrypto key encoding traits:

- `EncodePrivateKey` / `DecodePrivateKey` for `KeyPair` (PKCS#8 DER)
- `DecodePrivateKey` for `SigningKey` (PKCS#8 DER)
- `EncodePublicKey` / `DecodePublicKey` for `VerifyingKey` (SPKI DER)

```rust,ignore
use pq_mayo::{KeyPair, Mayo1, SigningKey, VerifyingKey};
use pkcs8::DecodePrivateKey;
use pkcs8::EncodePrivateKey;
use pkcs8::spki::{DecodePublicKey, EncodePublicKey};
use signature::{Signer, Verifier};

let mut rng = rand::rng();
let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");

// Encode private key to PKCS#8 DER
let sk_der = keypair.to_pkcs8_der().expect("encode");

// Decode private key from PKCS#8 DER
let restored = KeyPair::<Mayo1>::from_pkcs8_der(sk_der.as_bytes()).expect("decode");

// Encode public key to SPKI DER
let vk_der = keypair.verifying_key().to_public_key_der().expect("encode");

// Decode public key from SPKI DER
let restored_vk = VerifyingKey::<Mayo1>::from_public_key_der(vk_der.as_bytes()).expect("decode");

// Sign and verify with round-tripped keys
let sig = restored.signing_key().try_sign(b"hello").expect("sign");
restored_vk.verify(b"hello", &sig).expect("verify");
```

Since MAYO has not yet been standardized by NIST, experimental OIDs from the
[Open Quantum Safe](https://openquantumsafe.org/) project are used (`1.3.9999.8.{1,2,3,5}.3`).
These will be replaced with official NIST OIDs upon standardization.

### WebAssembly Support

This crate compiles to `wasm32-unknown-unknown` using pure Rust implementations
for all cryptographic primitives. Enable the `js` feature to use the browser's
`crypto.getRandomValues` for randomness:

```toml
[dependencies]
pq-mayo = { version = "0.6", features = ["js"] }
```

## Serialization

This crate has been tested against the following `serde` compatible formats:

- [x] postcard
- [x] ciborium
- [x] serde_json
- [x] noyalib
- [x] toml

## Mitigations

There is a known fault injection attack against MAYO described in [MAYO Key Recovery by Fixing Vinegar Seeds](https://csrc.nist.gov/csrc/media/Projects/threshold-cryptography/documents/TCall-1/Vinaigrette-PW01.pdf). This code contains mitigations against this attack.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/pq-mayo.svg
[crate-link]: https://crates.io/crates/pq-mayo
[docs-image]: https://docs.rs/pq-mayo/badge.svg
[docs-link]: https://docs.rs/pq-mayo/
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[downloads-image]: https://img.shields.io/crates/d/pq-mayo.svg
[msrv-image]: https://img.shields.io/badge/rustc-1.90+-blue.svg
