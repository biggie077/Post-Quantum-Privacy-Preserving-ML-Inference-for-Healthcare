use serde::{Deserialize, Serialize};
use risc0_zkvm::sha::{Impl, Sha256};

pub const PROTOCOL_ID: &[u8] = b"ppml-healthcare/msz-lrs/v2";
pub const MAX_RING_SIZE: usize = 32;
const MEMBER_MAGIC: &[u8] = b"MSZMEM01";
const SECRET_MAGIC: &[u8] = b"MSZKEY01";

/// Serialize `Vec<u8>` as one byte string instead of a sequence of `u8`s.
/// With bincode inside the zkVM this turns a per-byte decode loop (~15
/// cycles per byte) into a single copy.
mod byte_string {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_byte_buf(Visitor)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RingEntry {
    #[serde(with = "byte_string")]
    pub public_key: Vec<u8>,
    pub commitment: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Witness {
    pub index: u32,
    pub link_secret: [u8; 32],
    #[serde(with = "byte_string")]
    pub mayo_signature: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofInput {
    pub epoch: u64,
    pub ring: Vec<RingEntry>,
    pub ring_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub link_tag: [u8; 32],
    /// SHA-256 digest of every ring member's expanded MAYO `P1 || P2` limbs,
    /// in ring order (see [`limbs_to_words`]). Public: verifiers recompute it.
    pub expanded_key_digests: Vec<[u8; 32]>,
    pub witness: Witness,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicClaim {
    pub epoch: u64,
    pub ring_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub link_tag: [u8; 32],
    /// Binds the per-member expanded-key digests to the ring digest.
    pub expanded_keys_digest: [u8; 32],
}

/// SHA-256 of `input`. Inside the zkVM this runs on RISC Zero's SHA-256
/// accelerator (tens of cycles per block instead of thousands for software
/// SHAKE), which keeps ring hashing negligible in the proof.
fn hash32(input: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(input)
        .as_bytes()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}
fn protocol_prefix() -> Vec<u8> {
    let mut v = (PROTOCOL_ID.len() as u32).to_be_bytes().to_vec();
    v.extend(PROTOCOL_ID);
    v
}
pub fn commitment(x: &[u8; 32]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/member-commit/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend(x);
    hash32(&v)
}
pub fn tag(epoch: u64, x: &[u8; 32]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/link-tag/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend(epoch.to_be_bytes());
    v.extend(x);
    hash32(&v)
}
pub fn digest_request(message: &[u8]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/request-core/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend((message.len() as u32).to_be_bytes());
    v.extend(message);
    hash32(&v)
}
pub fn digest_scope(scope: &[u8]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/scope/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend((scope.len() as u32).to_be_bytes());
    v.extend(scope);
    hash32(&v)
}
pub fn encode_member(pk: &[u8], x: &[u8; 32]) -> Vec<u8> {
    let mut o = MEMBER_MAGIC.to_vec();
    o.extend((pk.len() as u32).to_be_bytes());
    o.extend(pk);
    o.extend(commitment(x));
    o
}
pub fn decode_member(raw: &[u8]) -> anyhow::Result<RingEntry> {
    anyhow::ensure!(
        raw.len() >= 44 && raw.starts_with(MEMBER_MAGIC),
        "invalid member row"
    );
    let n = u32::from_be_bytes(raw[8..12].try_into()?) as usize;
    anyhow::ensure!(
        n > 0 && raw.len() == 12 + n + 32,
        "non-canonical member row length"
    );
    Ok(RingEntry {
        public_key: raw[12..12 + n].to_vec(),
        commitment: raw[12 + n..].try_into()?,
    })
}
pub fn encode_secret(sk: &[u8], x: &[u8; 32]) -> Vec<u8> {
    let mut o = SECRET_MAGIC.to_vec();
    o.extend((sk.len() as u32).to_be_bytes());
    o.extend(sk);
    o.extend(x);
    o
}
pub fn decode_secret(raw: &[u8]) -> anyhow::Result<(Vec<u8>, [u8; 32])> {
    anyhow::ensure!(
        raw.len() >= 44 && raw.starts_with(SECRET_MAGIC),
        "invalid MAYO credential"
    );
    let n = u32::from_be_bytes(raw[8..12].try_into()?) as usize;
    anyhow::ensure!(
        n > 0 && raw.len() == 12 + n + 32,
        "non-canonical credential length"
    );
    Ok((raw[12..12 + n].to_vec(), raw[12 + n..].try_into()?))
}
/// MAYO parameter sets supported by the LRS, identified by compact key size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MayoSet {
    Mayo1,
    Mayo2,
    Mayo3,
    Mayo5,
    /// Tiny, insecure demo parameters (vendored `pq_mayo::MayoToy`).
    MayoToy,
}

impl MayoSet {
    /// Compact public-key length (`cpk_bytes`) of each parameter set.
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        match len {
            1420 => Some(Self::Mayo1),
            4368 => Some(Self::Mayo2),
            2986 => Some(Self::Mayo3),
            5554 => Some(Self::Mayo5),
            96 => Some(Self::MayoToy),
            _ => None,
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().replace('_', "-").as_str() {
            "MAYO-1" | "MAYO1" => Some(Self::Mayo1),
            "MAYO-2" | "MAYO2" => Some(Self::Mayo2),
            "MAYO-3" | "MAYO3" => Some(Self::Mayo3),
            "MAYO-5" | "MAYO5" => Some(Self::Mayo5),
            "MAYO-TOY" | "MAYOTOY" => Some(Self::MayoToy),
            _ => None,
        }
    }
}

/// The single parameter set shared by every ring member, if any.
pub fn ring_parameter_set(r: &[RingEntry]) -> Option<MayoSet> {
    let first = MayoSet::from_public_key_len(r.first()?.public_key.len())?;
    r.iter()
        .all(|e| MayoSet::from_public_key_len(e.public_key.len()) == Some(first))
        .then_some(first)
}

pub fn ring_is_canonical(r: &[RingEntry]) -> bool {
    r.len() >= 2
        && r.len() <= MAX_RING_SIZE
        && r.windows(2)
            .all(|w| (&w[0].public_key, &w[0].commitment) < (&w[1].public_key, &w[1].commitment))
        && r.iter().enumerate().all(|(i, a)| {
            r[i + 1..]
                .iter()
                .all(|b| a.public_key != b.public_key && a.commitment != b.commitment)
        })
}
pub fn digest_ring(epoch: u64, r: &[RingEntry]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/ring/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend(epoch.to_be_bytes());
    v.extend((r.len() as u32).to_be_bytes());
    for e in r {
        v.extend((e.public_key.len() as u32).to_be_bytes());
        v.extend(&e.public_key);
        v.extend(e.commitment);
    }
    hash32(&v)
}
/// The message MAYO signs: a SHA-256 digest of the request context. Hashing
/// first (accelerated in the zkVM) keeps MAYO's own software SHAKE256 to a
/// single block, whatever the encoding length.
pub fn auth_message(e: u64, r: &[u8; 32], m: &[u8; 32], s: &[u8; 32], t: &[u8; 32]) -> Vec<u8> {
    let mut o = b"MSZ-LRS/auth-message/v1".to_vec();
    o.extend(protocol_prefix());
    o.extend(e.to_be_bytes());
    o.extend(r);
    o.extend(m);
    o.extend(s);
    o.extend(t);
    hash32(&o).to_vec()
}

/// Digest of the ordered per-member expanded-key digests, bound to a ring.
pub fn digest_expanded_keys(ring_digest: &[u8; 32], digests: &[[u8; 32]]) -> [u8; 32] {
    let mut v = b"MSZ-LRS/expanded-keys/v1".to_vec();
    v.extend(protocol_prefix());
    v.extend(ring_digest);
    v.extend((digests.len() as u32).to_be_bytes());
    for d in digests {
        v.extend(d);
    }
    hash32(&v)
}

/// Little-endian `u32` word view of `u64` limbs (the form hashed and streamed
/// into the guest, which is a 32-bit machine).
pub fn limbs_to_words(limbs: &[u64]) -> Vec<u32> {
    let mut w = Vec::with_capacity(limbs.len() * 2);
    for l in limbs {
        w.push(*l as u32);
        w.push((*l >> 32) as u32);
    }
    w
}

/// Inverse of [`limbs_to_words`]; `words.len()` must be even.
pub fn words_to_limbs(words: &[u32]) -> Vec<u64> {
    words
        .chunks_exact(2)
        .map(|p| p[0] as u64 | ((p[1] as u64) << 32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn member_and_credential_encodings_round_trip() {
        let x = [7u8; 32];
        let pk = b"public-key";
        let row = decode_member(&encode_member(pk, &x)).unwrap();
        let (sk, decoded_x) = decode_secret(&encode_secret(b"secret-key", &x)).unwrap();
        assert_eq!(row.public_key, pk);
        assert_eq!(row.commitment, commitment(&x));
        assert_eq!(sk, b"secret-key");
        assert_eq!(decoded_x, x);
    }
    #[test]
    fn limb_word_round_trip() {
        let limbs = [0x0123_4567_89ab_cdefu64, 7, u64::MAX];
        assert_eq!(words_to_limbs(&limbs_to_words(&limbs)), limbs);
    }
    #[test]
    fn epoch_scope_changes_link_tag() {
        let x = [11u8; 32];
        assert_ne!(tag(1, &x), tag(2, &x));
        assert_eq!(tag(1, &x), tag(1, &x));
    }
    #[test]
    fn ring_order_and_duplicate_keys_are_checked() {
        let a = RingEntry {
            public_key: vec![1],
            commitment: [1; 32],
        };
        let b = RingEntry {
            public_key: vec![2],
            commitment: [2; 32],
        };
        assert!(ring_is_canonical(&[a.clone(), b.clone()]));
        assert!(!ring_is_canonical(&[b, a.clone()]));
        assert!(!ring_is_canonical(&[a.clone(), a]));
    }

    #[test]
    fn ring_digest_matches_python_interop_vector() {
        let rows = [
            RingEntry {
                public_key: vec![1, 2],
                commitment: [3; 32],
            },
            RingEntry {
                public_key: vec![4],
                commitment: [5; 32],
            },
        ];
        assert_eq!(
            hex::encode(digest_ring(7, &rows)),
            "614772d73c6554d24b334336b8c7eabb4ffd5325621349bdae42c637d17f6265"
        );
    }
}
