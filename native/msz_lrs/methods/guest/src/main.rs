#![no_main]
//! MSZ-LRS relation, proved inside the RISC Zero zkVM.
//!
//! Input stream (written by the host in this order):
//! 1. a `u32` byte length followed by that many raw bytes of
//!    `bincode(ProofInput)`;
//! 2. a `u32` slice: the signer's expanded MAYO `P1 || P2` limbs as
//!    little-endian words (`limbs_to_words`).
//!
//! Byte-heavy data is deliberately not read through the zkVM's default serde
//! codec, which spends one 32-bit word (and many cycles) per byte. The MAYO
//! parameter set is implied by the (homogeneous) ring's public-key size.
use msz_lrs_core::{
    MayoSet, ProofInput, PublicClaim, auth_message, commitment, digest_expanded_keys,
    digest_ring, ring_is_canonical, ring_parameter_set, tag, words_to_limbs,
};
use pq_mayo::{
    Mayo1, Mayo2, Mayo3, Mayo5, MayoParameter, MayoToy, expanded_p1_p2_limbs, verify_with_expanded_p1_p2,
};
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl, Sha256};
risc0_zkvm::guest::entry!(main);

/// Read the witness expansion, authenticate it, and verify the signature.
fn check_signature<P: MayoParameter>(
    i: &ProofInput,
    public_key: &[u8],
    message: &[u8],
    expected_digest: &[u8; 32],
) {
    let mut words = vec![0u32; 2 * expanded_p1_p2_limbs::<P>()];
    env::read_slice(&mut words);
    // Authenticate the witness expansion with the accelerated SHA-256 circuit
    // instead of re-deriving it with software AES. The verifier recomputes
    // every member's digest natively and checks `expanded_keys_digest`.
    let digest: [u8; 32] = Impl::hash_words(&words)
        .as_bytes()
        .try_into()
        .expect("SHA-256 digest is 32 bytes");
    assert_eq!(&digest, expected_digest);
    let p1_p2 = words_to_limbs(&words);
    assert!(
        verify_with_expanded_p1_p2::<P>(public_key, &p1_p2, message, &i.witness.mayo_signature)
            .is_ok()
    );
}

fn main() {
    let frame_len: u32 = env::read();
    let mut frame = vec![0u8; frame_len as usize];
    env::read_slice(&mut frame);
    let i: ProofInput = bincode::deserialize(&frame).expect("malformed proof input");

    assert!(ring_is_canonical(&i.ring));
    let set = ring_parameter_set(&i.ring).expect("ring mixes or uses unknown MAYO keys");
    assert_eq!(digest_ring(i.epoch, &i.ring), i.ring_digest);
    assert_eq!(i.expanded_key_digests.len(), i.ring.len());
    let n = i.witness.index as usize;
    assert!(n < i.ring.len());
    let row = &i.ring[n];
    assert_eq!(commitment(&i.witness.link_secret), row.commitment);
    assert_eq!(tag(i.epoch, &i.witness.link_secret), i.link_tag);

    let m = auth_message(
        i.epoch,
        &i.ring_digest,
        &i.request_digest,
        &i.scope_digest,
        &i.link_tag,
    );
    let d = &i.expanded_key_digests[n];
    match set {
        MayoSet::Mayo1 => check_signature::<Mayo1>(&i, &row.public_key, &m, d),
        MayoSet::Mayo2 => check_signature::<Mayo2>(&i, &row.public_key, &m, d),
        MayoSet::Mayo3 => check_signature::<Mayo3>(&i, &row.public_key, &m, d),
        MayoSet::Mayo5 => check_signature::<Mayo5>(&i, &row.public_key, &m, d),
        MayoSet::MayoToy => check_signature::<MayoToy>(&i, &row.public_key, &m, d),
    }
    env::commit(&PublicClaim {
        epoch: i.epoch,
        ring_digest: i.ring_digest,
        request_digest: i.request_digest,
        scope_digest: i.scope_digest,
        link_tag: i.link_tag,
        expanded_keys_digest: digest_expanded_keys(&i.ring_digest, &i.expanded_key_digests),
    });
}
