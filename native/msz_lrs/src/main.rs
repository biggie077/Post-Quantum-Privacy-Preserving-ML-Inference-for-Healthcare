use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bincode::Options as _;
use msz_lrs_core::{
    MayoSet, ProofInput, PublicClaim, RingEntry, Witness, auth_message, decode_member,
    decode_secret, digest_expanded_keys, digest_request, digest_ring, digest_scope, encode_member,
    encode_secret, limbs_to_words, ring_is_canonical, ring_parameter_set, tag,
};
use msz_lrs_methods::{MSZ_LRS_GUEST_ELF, MSZ_LRS_GUEST_ID};
use pq_mayo::{
    KeyPair, Mayo1, Mayo2, Mayo3, Mayo5, MayoParameter, MayoToy, SigningKey, expand_p1_p2_limbs,
};
use rand::{Rng, rng};
use risc0_zkvm::sha::{Impl, Sha256};
use risc0_zkvm::{
    ExecutorEnv, ProverOpts, Receipt, VerifierContext, default_executor, default_prover,
    sha::Digest,
};
use serde::{Deserialize, Serialize};
use signature::Signer;
use std::io::{self, Read};
use std::time::Instant;

/// Upper bound on an encoded proof accepted by `verify` (a succinct receipt is
/// ~250 KB; composite receipts grow by ~280 KB per segment).
const MAX_PROOF_BYTES: u64 = 64 * 1024 * 1024;

/// Proof-generation options supplied by the caller's configuration.
#[derive(Deserialize, Default)]
struct ProofOptions {
    /// `"prove"` (default): real zero-knowledge proof.
    /// `"dev"`: run the guest, which still checks the whole relation, but emit
    /// an unproven placeholder receipt. Insecure; for demos only. Rejected by
    /// builds with the `production` feature.
    #[serde(default)]
    proof_mode: Option<String>,
    /// `"succinct"` (default) or `"composite"`.
    #[serde(default)]
    receipt_kind: Option<String>,
    /// Optional maximum segment size as a power of two (14..=22).
    #[serde(default)]
    segment_po2: Option<u32>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Input {
    /// Backend version, guest image ID and build flavour.
    Info,
    Keygen {
        /// MAYO-1, MAYO-2, MAYO-3 (default), MAYO-5, or the insecure MAYO-TOY.
        #[serde(default)]
        parameter_set: Option<String>,
    },
    Sign {
        credential: String,
        ring: Vec<String>,
        message: String,
        scope: String,
        epoch: u64,
        #[serde(flatten)]
        options: ProofOptions,
    },
    /// Execute the guest for a `sign` request without proving, and report its
    /// cycle and segment counts. Produces no proof.
    Estimate {
        credential: String,
        ring: Vec<String>,
        message: String,
        scope: String,
        epoch: u64,
        #[serde(flatten)]
        options: ProofOptions,
    },
    Verify {
        proof: String,
        ring: Vec<String>,
        message: String,
        scope: String,
        epoch: u64,
        link_tag: String,
        #[serde(default)]
        proof_mode: Option<String>,
    },
}
#[derive(Serialize)]
struct KeyOutput {
    public_key: String,
    secret_key: String,
}
#[derive(Serialize)]
struct SignatureOutput {
    proof: String,
    link_tag: String,
}
fn b64(s: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(s).context("invalid base64 input")?)
}
fn encode<T: Serialize>(v: &T) -> Result<()> {
    println!("{}", serde_json::to_string(v)?);
    Ok(())
}

/// `true` for dev mode, after rejecting unknown values and production builds.
fn dev_mode(mode: Option<&str>) -> Result<bool> {
    let dev = match mode.unwrap_or("prove").trim().to_ascii_lowercase().as_str() {
        "prove" => false,
        "dev" => true,
        other => bail!("unsupported proof_mode {other:?} (expected \"prove\" or \"dev\")"),
    };
    ensure!(
        !(dev && cfg!(feature = "production")),
        "proof_mode \"dev\" is disabled in production builds"
    );
    Ok(dev)
}

fn parse_ring(rows: Vec<String>) -> Result<(Vec<RingEntry>, MayoSet)> {
    let ring = rows
        .iter()
        .map(|r| decode_member(&b64(r)?))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        ring_is_canonical(&ring),
        "anonymous ring must have 2..32 unique canonical members"
    );
    let set = ring_parameter_set(&ring)
        .context("ring members must all use the same supported MAYO parameter set")?;
    Ok((ring, set))
}

fn keygen<P: MayoParameter>() -> Result<(Vec<u8>, Vec<u8>, [u8; 32])> {
    let mut r = rng();
    let pair = KeyPair::<P>::generate(&mut r).context("MAYO key generation failed")?;
    let mut x = [0u8; 32];
    r.fill_bytes(&mut x);
    Ok((
        pair.verifying_key().as_ref().to_vec(),
        pair.signing_key().as_ref().to_vec(),
        x,
    ))
}

fn mayo_sign<P: MayoParameter>(sk: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let signing = SigningKey::<P>::try_from(sk).context("invalid MAYO credential")?;
    let sig = signing.try_sign(message).context("MAYO signing failed")?;
    Ok(sig.as_ref().to_vec())
}

fn expand_limbs<P: MayoParameter>(public_key: &[u8]) -> Result<Vec<u64>> {
    expand_p1_p2_limbs::<P>(public_key)
        .map_err(|e| anyhow::anyhow!("invalid MAYO public key in ring: {e}"))
}

/// Expanded `P1 || P2` limbs of a member's key as guest words, and their
/// digest as the guest computes it (SHA-256 over the little-endian words).
fn expand_member(set: MayoSet, row: &RingEntry) -> Result<(Vec<u32>, [u8; 32])> {
    let limbs = match set {
        MayoSet::Mayo1 => expand_limbs::<Mayo1>(&row.public_key)?,
        MayoSet::Mayo2 => expand_limbs::<Mayo2>(&row.public_key)?,
        MayoSet::Mayo3 => expand_limbs::<Mayo3>(&row.public_key)?,
        MayoSet::Mayo5 => expand_limbs::<Mayo5>(&row.public_key)?,
        MayoSet::MayoToy => expand_limbs::<MayoToy>(&row.public_key)?,
    };
    let words = limbs_to_words(&limbs);
    let digest = Impl::hash_words(&words)
        .as_bytes()
        .try_into()
        .expect("SHA-256 digest is 32 bytes");
    Ok((words, digest))
}

fn expanded_digests(set: MayoSet, ring: &[RingEntry]) -> Result<Vec<[u8; 32]>> {
    ring.iter().map(|r| Ok(expand_member(set, r)?.1)).collect()
}

struct Prepared {
    input: ProofInput,
    signer_words: Vec<u32>,
    claim: PublicClaim,
}

fn prepare(
    credential: &str,
    ring: Vec<String>,
    message: &str,
    scope: &str,
    epoch: u64,
) -> Result<Prepared> {
    let (ring, set) = parse_ring(ring)?;
    let (sk, x) = decode_secret(&b64(credential)?)?;
    let index = ring
        .iter()
        .position(|r| r.commitment == msz_lrs_core::commitment(&x))
        .context("credential is not enrolled in supplied ring")?;
    let rd = digest_ring(epoch, &ring);
    let md = digest_request(&b64(message)?);
    let sd = digest_scope(&b64(scope)?);
    let t = tag(epoch, &x);
    let auth = auth_message(epoch, &rd, &md, &sd, &t);
    let mayo_signature = match set {
        MayoSet::Mayo1 => mayo_sign::<Mayo1>(&sk, &auth)?,
        MayoSet::Mayo2 => mayo_sign::<Mayo2>(&sk, &auth)?,
        MayoSet::Mayo3 => mayo_sign::<Mayo3>(&sk, &auth)?,
        MayoSet::Mayo5 => mayo_sign::<Mayo5>(&sk, &auth)?,
        MayoSet::MayoToy => mayo_sign::<MayoToy>(&sk, &auth)?,
    };
    let digests = expanded_digests(set, &ring)?;
    let (signer_words, _) = expand_member(set, &ring[index])?;
    let claim = PublicClaim {
        epoch,
        ring_digest: rd,
        request_digest: md,
        scope_digest: sd,
        link_tag: t,
        expanded_keys_digest: digest_expanded_keys(&rd, &digests),
    };
    let input = ProofInput {
        epoch,
        ring,
        ring_digest: rd,
        request_digest: md,
        scope_digest: sd,
        link_tag: t,
        expanded_key_digests: digests,
        witness: Witness {
            index: index as u32,
            link_secret: x,
            mayo_signature,
        },
    };
    Ok(Prepared {
        input,
        signer_words,
        claim,
    })
}

fn guest_env(p: &Prepared, options: &ProofOptions) -> Result<ExecutorEnv<'static>> {
    let frame = bincode::serialize(&p.input).context("encode proof input")?;
    let frame_len = u32::try_from(frame.len()).context("proof input too large")?;
    let mut builder = ExecutorEnv::builder();
    builder
        .write(&frame_len)?
        .write_slice(&frame)
        .write_slice(&p.signer_words);
    // Smaller segments need less prover memory; useful on RAM-limited hosts.
    if let Some(po2) = options.segment_po2 {
        ensure!((14..=22).contains(&po2), "segment_po2 must be 14..=22");
        builder.segment_limit_po2(po2);
    }
    builder.build()
}

fn prover_opts(options: &ProofOptions) -> Result<ProverOpts> {
    let opts = match options
        .receipt_kind
        .as_deref()
        .unwrap_or("succinct")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        // Constant-size (~250 KB) proof; adds a recursion pass per segment.
        "succinct" => ProverOpts::succinct(),
        // Faster to produce but ~280 KB per segment; may exceed request limits.
        "composite" => ProverOpts::composite(),
        other => bail!("unsupported receipt_kind {other:?}"),
    };
    let dev = dev_mode(options.proof_mode.as_deref())?;
    Ok(if dev { opts.with_dev_mode(true) } else { opts })
}

fn verifier_context(dev: bool) -> VerifierContext {
    let ctx = VerifierContext::default();
    if dev { ctx.with_dev_mode(true) } else { ctx }
}

fn run() -> Result<()> {
    // Dev mode is only ever selected explicitly through `proof_mode`.
    ensure!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "RISC0_DEV_MODE is forbidden; use the proof_mode option"
    );
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    let input: Input = serde_json::from_str(&raw)?;
    match input {
        Input::Info => encode(&serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "image_id": Digest::from(MSZ_LRS_GUEST_ID).to_string(),
            "production": cfg!(feature = "production"),
            "parameter_sets": ["MAYO-1", "MAYO-2", "MAYO-3", "MAYO-5", "MAYO-TOY"],
        })),
        Input::Keygen { parameter_set } => {
            let name = parameter_set.as_deref().unwrap_or("MAYO-3");
            let set = MayoSet::from_name(name)
                .with_context(|| format!("unsupported MAYO parameter set {name:?}"))?;
            let (pk, sk, x) = match set {
                MayoSet::Mayo1 => keygen::<Mayo1>()?,
                MayoSet::Mayo2 => keygen::<Mayo2>()?,
                MayoSet::Mayo3 => keygen::<Mayo3>()?,
                MayoSet::Mayo5 => keygen::<Mayo5>()?,
                MayoSet::MayoToy => keygen::<MayoToy>()?,
            };
            encode(&KeyOutput {
                public_key: STANDARD.encode(encode_member(&pk, &x)),
                secret_key: STANDARD.encode(encode_secret(&sk, &x)),
            })
        }
        Input::Estimate {
            credential,
            ring,
            message,
            scope,
            epoch,
            options,
        } => {
            let p = prepare(&credential, ring, &message, &scope, epoch)?;
            let start = Instant::now();
            let info = default_executor()
                .execute(guest_env(&p, &options)?, MSZ_LRS_GUEST_ELF)
                .context("guest execution failed")?;
            let claim: PublicClaim = info.journal.decode()?;
            ensure!(claim == p.claim, "guest public claim mismatch");
            let user: u64 = info.segments.iter().map(|s| s.cycles as u64).sum();
            let padded: u64 = info.segments.iter().map(|s| 1u64 << s.po2).sum();
            encode(&serde_json::json!({
                "segments": info.segments.len(),
                "user_cycles": user,
                "padded_cycles": padded,
                "execute_seconds": start.elapsed().as_secs_f64(),
            }))
        }
        Input::Sign {
            credential,
            ring,
            message,
            scope,
            epoch,
            options,
        } => {
            let dev = dev_mode(options.proof_mode.as_deref())?;
            let p = prepare(&credential, ring, &message, &scope, epoch)?;
            let opts = prover_opts(&options)?;
            let start = Instant::now();
            let info = default_prover()
                .prove_with_opts(guest_env(&p, &options)?, MSZ_LRS_GUEST_ELF, &opts)
                .context("RISC Zero proving failed")?;
            eprintln!(
                "msz-lrs: {} {} segments ({} user cycles) in {:.1}s",
                if dev { "executed (dev mode, NO proof)" } else { "proved" },
                info.stats.segments,
                info.stats.user_cycles,
                start.elapsed().as_secs_f64()
            );
            let receipt = info.receipt;
            receipt
                .verify_with_context(&verifier_context(dev), MSZ_LRS_GUEST_ID)
                .context("generated proof did not verify")?;
            let claim: PublicClaim = receipt.journal.decode()?;
            ensure!(claim == p.claim, "proof public claim mismatch");
            let proof = bincode::serialize(&receipt).context("serialize proof receipt")?;
            encode(&SignatureOutput {
                proof: STANDARD.encode(proof),
                link_tag: STANDARD.encode(p.input.link_tag),
            })
        }
        Input::Verify {
            proof,
            ring,
            message,
            scope,
            epoch,
            link_tag,
            proof_mode,
        } => {
            let dev = dev_mode(proof_mode.as_deref())?;
            let (ring, set) = parse_ring(ring)?;
            let proof = b64(&proof)?;
            ensure!(
                (proof.len() as u64) <= MAX_PROOF_BYTES,
                "proof exceeds size limit"
            );
            let receipt: Receipt = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .allow_trailing_bytes()
                .with_limit(MAX_PROOF_BYTES)
                .deserialize(&proof)
                .context("malformed proof receipt")?;
            receipt
                .verify_with_context(&verifier_context(dev), MSZ_LRS_GUEST_ID)
                .context("invalid MAYO-scoped LRS proof")?;
            let claim: PublicClaim = receipt.journal.decode()?;
            let rd = digest_ring(epoch, &ring);
            let expected = PublicClaim {
                epoch,
                ring_digest: rd,
                request_digest: digest_request(&b64(&message)?),
                scope_digest: digest_scope(&b64(&scope)?),
                link_tag: b64(&link_tag)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("link tag must be 32 bytes"))?,
                // Recomputed natively: this is what makes the guest's use of a
                // witness-supplied key expansion sound.
                expanded_keys_digest: digest_expanded_keys(&rd, &expanded_digests(set, &ring)?),
            };
            ensure!(
                claim == expected,
                "proof claim does not match current request context"
            );
            encode(&serde_json::json!({"valid": true, "dev_mode": dev}))
        }
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
