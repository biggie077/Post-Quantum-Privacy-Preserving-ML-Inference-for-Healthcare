// SPDX-License-Identifier: Apache-2.0 OR MIT

//! MAYO post-quantum signature scheme.
//!
//! This crate implements the [MAYO](https://pqmayo.org/) signature scheme, a
//! post-quantum multivariate-based signature scheme submitted to the NIST PQC
//! standardization process. MAYO is based on the "oil and vinegar" trapdoor
//! and produces compact signatures with small public keys relative to other
//! multivariate schemes.
//!
//! # Supported Parameter Sets
//!
//! | Type | Security Level | Signature Size | Public Key Size | Private Key Size |
//! |------|----------------|----------------|-----------------|------------------|
//! | [`Mayo1`] | 1 | 454 B | 1,420 B | 24 B |
//! | [`Mayo2`] | 1 | 216 B | 4,368 B | 24 B |
//! | [`Mayo3`] | 3 | 681 B | 2,986 B | 32 B |
//! | [`Mayo5`] | 5 | 964 B | 5,554 B | 40 B |
//!
//! All parameter sets implement the [`MayoParameter`] trait and can be used
//! interchangeably as the generic parameter on [`KeyPair`], [`SigningKey`],
//! [`ExpandedSigningKey`], [`VerifyingKey`], [`ExpandedVerifyingKey`],
//! [`VerificationContext`], and [`Signature`].
//!
//! # Quick Start
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//! let msg = b"hello world";
//!
//! let sig = keypair.signing_key().try_sign(msg).expect("sign");
//! keypair.verifying_key().verify(msg, &sig).expect("verify");
//! ```
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1, Mayo2, Mayo3, Mayo5};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//!
//! // NIST security level 1 -- smallest signatures
//! let kp1 = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//!
//! // NIST security level 1 -- tweaked after the wedge attack analysis
//! let kp2 = KeyPair::<Mayo2>::generate(&mut rng).expect("keygen");
//! let sig = kp2.signing_key().try_sign(b"message").expect("sign");
//! kp2.verifying_key().verify(b"message", &sig).expect("verify");
//!
//! // NIST security level 3
//! let kp3 = KeyPair::<Mayo3>::generate(&mut rng).expect("keygen");
//!
//! // NIST security level 5 — strongest security
//! let kp5 = KeyPair::<Mayo5>::generate(&mut rng).expect("keygen");
//! ```
//!
//! # Key Serialization
//!
//! Keys and signatures implement [`AsRef<[u8]>`] for exporting raw bytes
//! and [`TryFrom<&[u8]>`] for importing them. This allows easy
//! integration with any transport or storage layer.
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1, SigningKey, VerifyingKey, Signature};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//!
//! // Export keys as raw bytes
//! let sk_bytes: &[u8] = keypair.signing_key().as_ref();
//! let vk_bytes: &[u8] = keypair.verifying_key().as_ref();
//!
//! // Reconstruct keys from bytes
//! let sk = SigningKey::<Mayo1>::try_from(sk_bytes).expect("valid signing key");
//! let vk = VerifyingKey::<Mayo1>::try_from(vk_bytes).expect("valid verifying key");
//!
//! // Sign with reconstructed key, verify with reconstructed key
//! let sig = sk.try_sign(b"hello").expect("sign");
//! vk.verify(b"hello", &sig).expect("verify");
//!
//! // Signatures can also be round-tripped through bytes
//! let sig_bytes: &[u8] = sig.as_ref();
//! let sig2 = Signature::<Mayo1>::try_from(sig_bytes).expect("valid signature");
//! vk.verify(b"hello", &sig2).expect("verify restored sig");
//! ```
//!
//! # Deriving a Verifying Key from a Signing Key
//!
//! A [`VerifyingKey`] can be derived from a [`SigningKey`] without
//! needing the original [`KeyPair`]. This is useful when only the
//! secret key was stored or transmitted.
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1, VerifyingKey};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//!
//! let vk = VerifyingKey::<Mayo1>::from(keypair.signing_key());
//! assert_eq!(&vk, keypair.verifying_key());
//!
//! let sig = keypair.signing_key().try_sign(b"test").expect("sign");
//! vk.verify(b"test", &sig).expect("verify");
//! ```
//!
//! # Deterministic Key Generation from a Seed
//!
//! [`KeyPair::from_seed`] generates a keypair deterministically from a
//! fixed-length seed. The seed length depends on the parameter set
//! (24 bytes for Mayo1/Mayo2, 32 bytes for Mayo3, 40 bytes for Mayo5).
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1};
//!
//! let seed = [42u8; 24]; // Mayo1 requires a 24-byte seed
//! let kp1 = KeyPair::<Mayo1>::from_seed(&seed).expect("from seed");
//! let kp2 = KeyPair::<Mayo1>::from_seed(&seed).expect("from seed");
//!
//! // Same seed always produces the same keypair
//! assert_eq!(
//!     kp1.verifying_key().as_ref(),
//!     kp2.verifying_key().as_ref()
//! );
//! ```
//!
//! # Signing with a Caller-Provided RNG
//!
//! The [`SigningKey::sign_with_rng`] method allows passing a custom
//! [`CryptoRng`](rand::CryptoRng) for salt generation. This is useful
//! for reproducible testing or when a specific entropy source is required.
//!
//! ```
//! use pq_mayo::{KeyPair, Mayo1};
//! use signature::Verifier;
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//!
//! let sig = keypair.signing_key().sign_with_rng(&mut rng, b"data").expect("sign");
//! keypair.verifying_key().verify(b"data", &sig).expect("verify");
//! ```
//!
//! # Faster Repeated Signing
//!
//! [`ExpandedSigningKey`] caches secret-derived signing material for repeated
//! signing with the same key. It keeps more sensitive material in memory than
//! [`SigningKey`], and that material is zeroized on drop.
//!
//! ```
//! use pq_mayo::{ExpandedSigningKey, KeyPair, Mayo1};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//! let expanded = ExpandedSigningKey::<Mayo1>::from(keypair.signing_key());
//!
//! let sig = expanded.try_sign(b"message").expect("sign");
//! keypair.verifying_key().verify(b"message", &sig).expect("verify");
//! ```
//!
//! # Faster Repeated Verification
//!
//! [`ExpandedVerifyingKey`] caches expanded public key material for repeated
//! verification. [`VerificationContext`] also reuses mutable scratch buffers,
//! so it verifies with `&mut self`.
//!
//! ```
//! use pq_mayo::{ExpandedVerifyingKey, KeyPair, Mayo1, VerificationContext};
//! use signature::{Signer, Verifier};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//! let msg = b"message";
//! let sig = keypair.signing_key().try_sign(msg).expect("sign");
//!
//! let expanded = ExpandedVerifyingKey::<Mayo1>::from(keypair.verifying_key());
//! expanded.verify(msg, &sig).expect("verify");
//!
//! let mut context = VerificationContext::<Mayo1>::from(&expanded);
//! context.verify(msg, &sig).expect("verify with cached scratch");
//! ```
//!
//! # Error Handling
//!
//! All fallible operations return [`error::Result<T>`](error::Result), which
//! uses the [`Error`] enum. Key and signature deserialization validate lengths
//! and will return descriptive errors on mismatch.
//!
//! ```
//! use pq_mayo::{Error, SigningKey, VerifyingKey, Signature, Mayo1};
//!
//! // Wrong-length byte slices are rejected
//! let result = SigningKey::<Mayo1>::try_from(&[0u8; 3][..]);
//! assert!(result.is_err());
//!
//! let result = VerifyingKey::<Mayo1>::try_from(&[0u8; 3][..]);
//! assert!(result.is_err());
//!
//! let result = Signature::<Mayo1>::try_from(&[0u8; 3][..]);
//! assert!(result.is_err());
//! ```
//!
//! # Serde Support
//!
//! Enable the `serde` feature for serialization with any serde-compatible
//! format. Keys and signatures are serialized as hex strings in
//! human-readable formats (JSON, TOML, YAML) and as raw bytes in binary
//! formats (postcard, CBOR).
//!
//! ```toml
//! [dependencies]
//! pq-mayo = { version = "0.6", features = ["serde"] }
//! ```
//!
//! ```rust,ignore
//! use pq_mayo::{KeyPair, Mayo1};
//!
//! let mut rng = rand::rng();
//! let keypair = KeyPair::<Mayo1>::generate(&mut rng).expect("keygen");
//!
//! // JSON (human-readable, hex-encoded)
//! let json = serde_json::to_string(&keypair).expect("serialize");
//! let restored: KeyPair<Mayo1> = serde_json::from_str(&json).expect("deserialize");
//! assert_eq!(keypair, restored);
//!
//! // Postcard (binary, compact)
//! let bytes = postcard::to_stdvec(&keypair).expect("serialize");
//! let restored: KeyPair<Mayo1> = postcard::from_bytes(&bytes).expect("deserialize");
//! assert_eq!(keypair, restored);
//! ```
//!
//! # WebAssembly Support
//!
//! This crate compiles to `wasm32-unknown-unknown` using pure Rust
//! implementations for all cryptographic primitives. Enable the `js`
//! feature to use the browser's `crypto.getRandomValues` for randomness:
//!
//! ```toml
//! [dependencies]
//! pq-mayo = { version = "0.6", features = ["js"] }
//! ```
//!
//! # Security Considerations
//!
//! - All operations are implemented in **constant time** to resist
//!   timing side-channel attacks. There are no secret-dependent branches
//!   or memory accesses.
//! - Signing keys are **zeroized on drop** via the [`zeroize`](https://docs.rs/zeroize)
//!   crate to prevent secret material from lingering in memory.
//! - The [`Debug`](core::fmt::Debug) implementation for [`SigningKey`] redacts
//!   the key bytes, printing `**FILTERED**` instead.
//!
//! # PKCS#8 and SPKI Support
//!
//! Enable the `pkcs8` feature for DER-encoded key serialization compatible
//! with X.509 and PKCS#8 standards. This implements the [`EncodePrivateKey`],
//! [`DecodePrivateKey`], [`EncodePublicKey`], and [`DecodePublicKey`] traits
//! from the [`pkcs8`](https://docs.rs/pkcs8) ecosystem.
//!
//! Since MAYO has not yet been standardized by NIST, experimental OIDs
//! from the [Open Quantum Safe](https://openquantumsafe.org/) project are
//! used. These will be replaced with official NIST OIDs upon standardization.
//!
//! ```toml
//! [dependencies]
//! pq-mayo = { version = "0.6", features = ["pkcs8"] }
//! ```
//!
//! [`EncodePrivateKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.EncodePrivateKey.html
//! [`DecodePrivateKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.DecodePrivateKey.html
//! [`EncodePublicKey`]: https://docs.rs/spki/latest/spki/trait.EncodePublicKey.html
//! [`DecodePublicKey`]: https://docs.rs/spki/latest/spki/trait.DecodePublicKey.html

mod error;
mod keypair;
mod mayo_signature;
mod params;
#[cfg(feature = "pkcs8")]
mod pkcs8;
mod signing_key;
mod verifying_key;

mod bitsliced;
mod codec;
mod echelon;
mod gf16;
mod keygen;
mod matrix_ops;
mod sample;
mod sign;
mod verify;

pub use error::{Error, Result};
pub use keypair::KeyPair;
pub use mayo_signature::Signature;
pub use params::{Mayo1, Mayo2, Mayo3, Mayo5, MayoParameter, MayoToy};
pub use signing_key::{ExpandedSigningKey, SigningKey};
pub use verifying_key::{ExpandedVerifyingKey, VerificationContext, VerifyingKey};

#[cfg(feature = "pkcs8")]
pub use crate::pkcs8::{MAYO1_OID, MAYO2_OID, MAYO3_OID, MAYO5_OID};

// ---------------------------------------------------------------------------
// ppml-healthcare patch (not part of upstream pq-mayo 0.6.0).
//
// Expanding P1||P2 from the public seed runs AES-128-CTR over ~376 KB for
// MAYO-3. Inside a zkVM that costs ~80% of a verification, so the MSZ-LRS
// guest instead receives the expanded limbs as a witness, authenticates them
// against a public digest, and verifies through `verify_with_expanded_p1_p2`.
// ---------------------------------------------------------------------------

/// Number of `u64` limbs in the expanded `P1 || P2` matrices of `P`.
pub fn expanded_p1_p2_limbs<P: MayoParameter>() -> usize {
    P::P1_LIMBS + P::P2_LIMBS
}

/// Expand the `P1 || P2` limbs of a compact MAYO public key.
pub fn expand_p1_p2_limbs<P: MayoParameter>(compact_public_key: &[u8]) -> Result<Vec<u64>> {
    if compact_public_key.len() != P::CPK_BYTES {
        return Err(Error::InvalidKeyLength {
            expected: P::CPK_BYTES,
            got: compact_public_key.len(),
        });
    }
    Ok(keygen::expand_p1_p2::<P>(&compact_public_key[..P::PK_SEED_BYTES]))
}

/// Verify `signature` on `message` with a compact public key whose `P1 || P2`
/// expansion is supplied by the caller.
///
/// The caller is responsible for ensuring `p1_p2` really is the expansion of
/// `compact_public_key`'s seed (for example by checking a digest that a
/// verifier recomputed natively). `P3` is still unpacked from the compact key.
pub fn verify_with_expanded_p1_p2<P: MayoParameter>(
    compact_public_key: &[u8],
    p1_p2: &[u64],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    if compact_public_key.len() != P::CPK_BYTES {
        return Err(Error::InvalidKeyLength {
            expected: P::CPK_BYTES,
            got: compact_public_key.len(),
        });
    }
    if p1_p2.len() != expanded_p1_p2_limbs::<P>() {
        return Err(Error::InvalidKeyLength {
            expected: expanded_p1_p2_limbs::<P>(),
            got: p1_p2.len(),
        });
    }
    if signature.len() != P::SIG_BYTES {
        return Err(Error::InvalidSignatureLength {
            expected: P::SIG_BYTES,
            got: signature.len(),
        });
    }
    let p3_vecs = P::P3_LIMBS / P::M_VEC_LIMBS;
    let mut p3 = vec![0u64; P::P3_LIMBS];
    codec::unpack_m_vecs(&compact_public_key[P::PK_SEED_BYTES..], &mut p3, p3_vecs, P::M);
    verify::mayo_verify_with_expanded_pk::<P>(message, signature, p1_p2, &p3)
}

#[cfg(feature = "serde")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use signature::Signer;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(bound(
        serialize = "T: serde::Serialize",
        deserialize = "T: serde::de::DeserializeOwned"
    ))]
    struct SerdeEnvelope<T> {
        value: T,
    }

    fn assert_serde_formats<T>(value: T)
    where
        T: serde::Serialize + DeserializeOwned + Clone + PartialEq + core::fmt::Debug + 'static,
    {
        let envelope = SerdeEnvelope { value };

        let serialized = serde_json::to_string(&envelope).expect("serialize json");
        let deserialized: SerdeEnvelope<T> =
            serde_json::from_str(&serialized).expect("deserialize json");
        assert_eq!(envelope, deserialized);

        let serialized = postcard::to_stdvec(&envelope).expect("serialize postcard");
        let deserialized: SerdeEnvelope<T> =
            postcard::from_bytes(&serialized).expect("deserialize postcard");
        assert_eq!(envelope, deserialized);

        let mut serialized = Vec::new();
        ciborium::into_writer(&envelope, &mut serialized).expect("serialize cbor");
        let deserialized: SerdeEnvelope<T> =
            ciborium::from_reader(serialized.as_slice()).expect("deserialize cbor");
        assert_eq!(envelope, deserialized);

        let serialized = toml::to_string(&envelope).expect("serialize toml");
        let deserialized: SerdeEnvelope<T> = toml::from_str(&serialized).expect("deserialize toml");
        assert_eq!(envelope, deserialized);

        let serialized = noyalib::to_string(&envelope).expect("serialize yaml");
        let deserialized: SerdeEnvelope<T> =
            noyalib::from_str(&serialized).expect("deserialize yaml");
        assert_eq!(envelope, deserialized);
    }

    fn keypair_serde<P: MayoParameter>() {
        let mut rng = rand::rng();
        let keypair = KeyPair::<P>::generate(&mut rng).expect("keygen");
        assert_serde_formats(keypair);
    }

    fn signing_key_serde<P: MayoParameter>() {
        let mut rng = rand::rng();
        let keypair = KeyPair::<P>::generate(&mut rng).expect("keygen");
        assert_serde_formats(keypair.signing_key().clone());
    }

    fn verifying_key_serde<P: MayoParameter>() {
        let mut rng = rand::rng();
        let keypair = KeyPair::<P>::generate(&mut rng).expect("keygen");
        assert_serde_formats(keypair.verifying_key().clone());
    }

    fn signature_serde<P: MayoParameter>() {
        let mut rng = rand::rng();
        let keypair = KeyPair::<P>::generate(&mut rng).expect("keygen");
        let msg = b"hello world";
        let sig = keypair.signing_key().try_sign(msg).expect("sign");
        assert_serde_formats(sig);
    }

    #[test]
    fn keypair_serde_mayo1() {
        keypair_serde::<Mayo1>();
    }
    #[test]
    fn keypair_serde_mayo2() {
        keypair_serde::<Mayo2>();
    }
    #[test]
    fn keypair_serde_mayo3() {
        keypair_serde::<Mayo3>();
    }
    #[test]
    fn keypair_serde_mayo5() {
        keypair_serde::<Mayo5>();
    }

    #[test]
    fn signing_key_serde_mayo1() {
        signing_key_serde::<Mayo1>();
    }
    #[test]
    fn signing_key_serde_mayo2() {
        signing_key_serde::<Mayo2>();
    }
    #[test]
    fn signing_key_serde_mayo3() {
        signing_key_serde::<Mayo3>();
    }
    #[test]
    fn signing_key_serde_mayo5() {
        signing_key_serde::<Mayo5>();
    }

    #[test]
    fn verifying_key_serde_mayo1() {
        verifying_key_serde::<Mayo1>();
    }
    #[test]
    fn verifying_key_serde_mayo2() {
        verifying_key_serde::<Mayo2>();
    }
    #[test]
    fn verifying_key_serde_mayo3() {
        verifying_key_serde::<Mayo3>();
    }
    #[test]
    fn verifying_key_serde_mayo5() {
        verifying_key_serde::<Mayo5>();
    }

    #[test]
    fn signature_serde_mayo1() {
        signature_serde::<Mayo1>();
    }
    #[test]
    fn signature_serde_mayo2() {
        signature_serde::<Mayo2>();
    }
    #[test]
    fn signature_serde_mayo3() {
        signature_serde::<Mayo3>();
    }
    #[test]
    fn signature_serde_mayo5() {
        signature_serde::<Mayo5>();
    }
}
