# How the MAYO-scoped linkable ring signature works

This document describes the linkable ring signature (LRS) implemented in
`native/msz_lrs` and its Python boundary in
`src/ppml_healthcare/crypto/mayo_zk_lrs.py`. It explains the construction,
the exact encodings and the data flow. It is not a proof that the
construction is anonymous, unforgeable, or post-quantum secure.

For how the LRS fits into the full request/response protocol see
[docs/FLOW.md](docs/FLOW.md); for the threat model see
[docs/SECURITY.md](docs/SECURITY.md).

## 1. Construction at a glance

The implementation combines three pieces:

1. **MAYO** signs an authentication statement with the hospital's MAYO
   signing key. The parameter set is chosen by the security profile:
   MAYO-1, MAYO-2, MAYO-3, MAYO-5, or the deliberately insecure MAYO-TOY
   used for fast demonstrations.
2. A random 32-byte **link secret** is committed into the hospital's public
   membership row. A hash of that secret and the membership epoch forms the
   request's **link tag**.
3. **RISC Zero** proves, inside its zkVM, that one hidden row of the ring
   contains the MAYO key that verifies the signature, and that the same row's
   commitment opens to the secret behind the link tag.

The request carries the epoch, the link tag and the proof receipt. It does
not carry the selected row index, the MAYO signature or the link secret. The
proof's public journal contains only the epoch and the digests and tag
needed to bind it to the request and ring. This is a project-specific generic
zero-knowledge construction; it is not MAYORS, and it is not a native MAYO
ring-signature algorithm.

## 2. Mathematical objects

Let the protocol identifier be `P = "ppml-healthcare/msz-lrs/v2"`. For a byte
string `z`, define `LP(z) = U32BE(|z|) || z`, where `U32BE` / `U64BE` are
big-endian unsigned integers of four / eight bytes. Let `H(x) = SHA-256(x)`.
Domain-separation strings are used exactly as shown below.

> Version 2 replaced the earlier SHAKE256-based hashes with SHA-256 because
> RISC Zero accelerates SHA-256 in hardware; see section 6.

Each member `i` has a MAYO keypair `(pk_i, sk_i)` of the profile's parameter
set and an independently sampled 32-byte secret `x_i`. Its public membership
row is:

```text
row_i = "MSZMEM01" || U32BE(|pk_i|) || pk_i || C_i
C_i   = H("MSZ-LRS/member-commit/v1" || LP(P) || x_i)
```

The hospital's opaque credential contains its MAYO secret key and `x_i`:

```text
credential_i = "MSZKEY01" || U32BE(|sk_i|) || sk_i || x_i
```

`MSZMEM01` and `MSZKEY01` are eight-byte format markers; they are not inputs
to `C_i` or the link tag. The compact public-key length identifies the MAYO
parameter set (MAYO-1 1420 B, MAYO-2 4368 B, MAYO-3 2986 B, MAYO-5 5554 B,
MAYO-TOY 96 B), and a ring must use a single parameter set.

### Where MAYO's signature equation fits

MAYO is a multivariate quadratic signature scheme in the Oil-and-Vinegar
family. Its public key describes a quadratic map `P*` over a small finite
field. For a message `A` the signer derives a target `t` from the message and
a salt, and a signature `sigma` verifies when

```text
P*_pk(sigma) = t(A, salt)
```

The private trapdoor makes finding such a preimage practical for the signer;
finding one from the public map alone is the underlying hard problem. The
compact public key stores a seed from which the large matrices `P1` and `P2`
are expanded with AES-128-CTR, plus `P3` directly. The LRS code does not
implement the field arithmetic itself: it calls the `pq-mayo` crate (vendored,
see section 6). See the [MAYO design overview](https://pqmayo.org/about/) and
[MAYO specification resources](https://pqmayo.org/resources/).

### MAYO-TOY

`MAYO-TOY` is a parameter set added to the vendored crate: the unchanged MAYO
algorithm with tiny dimensions (`m = 16, o = 4, k = 4, v = 4`, `n = 8`) and
field polynomial `f(z) = z^16 + 8z^3 + z^2 + 1`, which is irreducible over
GF(16) = GF(2)[x]/(x^4 + x + 1) (checked with Rabin's test, which also
accepts the published MAYO-1 and MAYO-2 polynomials). Its signatures are
**forgeable**. It exists only so that a real zero-knowledge proof finishes in
about 100 seconds on a laptop CPU for demonstrations.

### Ring and link tag

For epoch `e`, the ring is `R_e = [row_1, ..., row_n]`. The implementation
accepts 2 through 32 rows, sorted by `(pk_i, C_i)`, and rejects noncanonical
order, duplicate public keys, duplicate commitments and mixed parameter sets.
Its digest is:

```text
rd = H("MSZ-LRS/ring/v1" || LP(P) || U64BE(e) ||
       U32BE(n) || LP(pk_1) || C_1 || ... || LP(pk_n) || C_n)
```

The link tag for member `i` at epoch `e` is:

```text
N_e,i = H("MSZ-LRS/link-tag/v1" || LP(P) || U64BE(e) || x_i)
```

Repeated requests from the same credential in one epoch produce the same tag;
different secrets give different tags; a new epoch changes every tag. The tag
input does not include the request, ring digest or scope; see
[section 8](#8-linkability-and-scope).

## 3. Binding the proof to a request

The hospital encodes the request authentication core as fixed-order,
length-prefixed binary fields (`protocol/messages.py:
request_authentication_message`): protocol version, epoch, ring digest,
request ID, creation and optional expiry time, model ID/version/hash, KEM
ciphertext, encrypted-feature nonce and ciphertext, and the
response-correlation token. The proof does not authenticate plaintext patient
features; it authenticates the encrypted request fields the server receives.

The native code hashes the core and the scope:

```text
md = H("MSZ-LRS/request-core/v1" || LP(P) || LP(request_core))
sd = H("MSZ-LRS/scope/v1" || LP(P) || LP(scope))
```

with the scope `ppml-healthcare/request-auth/v1`. MAYO signs a fixed-size
digest of the full statement:

```text
A       = H("MSZ-LRS/auth-message/v1" || LP(P) || U64BE(e) || rd || md || sd || N_e,i)
sigma_i = MAYO.Sign(sk_i, A)
```

Signing the 32-byte digest `A`, rather than the statement itself, keeps
MAYO's internal SHAKE256 hashing to a single block inside the zkVM. The
signature is bound to this epoch, exact ring snapshot, encrypted request,
scope and tag; changing any of them invalidates verification.

## 4. The zero-knowledge relation

### Public statement (the journal)

```text
S = (e, rd, md, sd, N, ekd)
ekd = H("MSZ-LRS/expanded-keys/v1" || LP(P) || rd || U32BE(n) || d_1 || ... || d_n)
d_j = H(P1_j || P2_j)        (expanded key of member j, as little-endian u32 words)
```

### Inputs

| Input | Visibility | Content |
| --- | --- | --- |
| `e, R_e, rd, md, sd, N, d_1..d_n` | inputs to the guest; `S` is committed | epoch, ring, digests, tag, expanded-key digests |
| `j` | **private** | ring index of the signer |
| `x` | **private** | link secret |
| `sigma` | **private** | MAYO signature |
| `P1_j || P2_j` | **private** | the signer's expanded public key |

### Guest checks

The guest (`native/msz_lrs/methods/guest/src/main.rs`) accepts exactly when:

```text
1. R_e is canonical, has 2 <= |R_e| <= 32, and uses one MAYO parameter set.
2. RingDigest(e, R_e) = rd.
3. There is one d per member, and j < |R_e|.
4. Commit(x) = commitment(R_e[j]).
5. Tag(e, x) = N.
6. H(supplied P1 || P2) = d_j.
7. MAYO.Verify(pk(R_e[j]), A(e, rd, md, sd, N), sigma) = true,
   using the supplied P1 || P2 and P3 unpacked from pk(R_e[j]).
```

The same `j` is used in checks 4, 6 and 7. This is the key relation: the
secret behind the public tag and the key that verifies the MAYO signature
must belong to one and the same enrolled row. On success the guest commits
`S` to the RISC Zero journal; it never commits the witness.

### Why the expanded key is a witness

Expanding `P1 || P2` from the public-key seed costs hundreds of kilobytes of
AES-128-CTR output, and RISC Zero has no AES accelerator: in-guest expansion
was about 80% of the original proving cost. Instead, the prover supplies the
expansion and the guest checks it against `d_j` with the accelerated SHA-256
circuit. This is sound only because the **verifier recomputes every `d_j`
itself** from the public member rows and checks `ekd`: a prover cannot
substitute a different expansion without changing `ekd`.

## 5. Operations in the code

The native executable (`native/msz_lrs/src/main.rs`) reads one JSON object on
stdin and writes one JSON object on stdout.

| Operation | Purpose |
| --- | --- |
| `keygen {parameter_set}` | Generate a MAYO keypair of the requested set and a random `x`; return the encoded row and credential |
| `sign {credential, ring, message, scope, epoch, proof_mode, receipt_kind, segment_po2}` | Find the signer's row by its commitment, compute `rd, md, sd, N, A`, MAYO-sign `A`, expand every member key and compute `d_j`, prove the guest relation, verify the receipt locally, return the bincode-encoded receipt and the tag |
| `verify {proof, ring, message, scope, epoch, link_tag, proof_mode}` | Verify the receipt for the pinned guest image ID, then require its journal to equal `S` **recomputed** from the supplied ring, request core, scope, tag and freshly expanded member keys |
| `estimate {same as sign}` | Execute the guest without proving; report cycles and segments |
| `info` | Version, guest image ID, production-build flag, supported parameter sets |

Proof options:

- `proof_mode = "prove"` produces a real receipt. `"dev"` runs the guest
  (all checks still execute) but returns an unproven placeholder receipt for
  debugging. A verifier in `prove` mode rejects such receipts; the
  `RISC0_DEV_MODE` environment variable is refused; and building with
  `--features production` compiles dev mode out entirely.
- `receipt_kind = "composite"` returns one STARK per segment (fast to make,
  about 280 KB per segment); `"succinct"` recursively compresses to a
  constant-size receipt of about 250 KB.
- `segment_po2` optionally limits segment size.

### Linking

`MayoScopedZKLRSAdapter.link(a, b)` compares the 32-byte tags in constant time
and requires equal epoch, ring digest and scope metadata. Linking does not
re-verify proofs; the server's rate limiter only stores signatures that
already passed verification.

## 6. Implementation notes

- **Versions.** RISC Zero 3.0.6 (in-process CPU prover) and `pq-mayo` 0.6.0.
- **Vendored `pq-mayo`.** `native/msz_lrs/vendor/pq-mayo` adds two public
  functions, `expand_p1_p2_limbs` and `verify_with_expanded_p1_p2`, and the
  `MayoToy` parameter set. Both the host and the guest use it through Cargo
  `[patch.crates-io]`.
- **Hashing.** All protocol hashes use RISC Zero's SHA-256 implementation,
  which is accelerated in the guest and a plain SHA-256 on the host, so both
  sides produce identical bytes. The Python adapter reproduces `rd` and `N`
  with `hashlib.sha256` (tested against fixed vectors).
- **Guest input.** Byte-heavy data is passed as a raw bincode frame and a
  `u32` word slice instead of RISC Zero's per-byte serde encoding, and byte
  fields use a single byte-string encoding.
- **Cost.** For a 2-member ring the guest runs about 0.16 M cycles for
  MAYO-TOY (one segment, about 100 s to prove on an 8-thread laptop), 1.8 M
  for MAYO-2, 11.3 M for MAYO-3 and about 25 M for MAYO-5. MAYO-3 originally
  took 65 M cycles before the expanded-key witness and SHA-256 changes.
- **Python boundary.** `MayoScopedZKLRSAdapter` invokes the executable with
  a per-operation timeout, strips `RISC0_DEV_MODE` from its environment,
  bounds and path-redacts error output, and fails closed when the executable
  is missing or returns malformed output. Member rows, credentials and
  receipts are opaque byte strings to the rest of the library.

## 7. Where ring authenticity comes from

The verifier must check proofs against the **authoritative** ring for the
epoch, not a ring chosen by the requester. In this project the membership
registry publishes each epoch with an ML-DSA signature over its number, issue
time and sorted member rows, and both hospitals and the server accept a ring
only after `verify_epoch`. The registry assigns strictly increasing epoch
numbers, so one registry never reuses an epoch number for a different ring.

## 8. Linkability and scope

There is one request-authentication scope today, so the epoch-scoped tag is
the intended repeat-detection input for that flow. The scope digest is part
of the signed statement and the journal, and `link()` requires matching scope
metadata. However, `N` is derived only from `(e, x)`, so the raw tag is the
same across scopes within an epoch; an observer who sees tags directly could
correlate them across scopes. A design needing cross-scope unlinkability
would need a different tag derivation and matching proof relation.

The tag includes the epoch but not the ring digest, so epoch numbers must be
globally unique per membership authority (the registry guarantees this for
itself). Two different authorities that reuse epoch numbers with the same
member secret would produce equal tags.

## 9. Intended properties and limits

Under the intended zero-knowledge behaviour of RISC Zero receipts, a verifier
learns that some row of the stated ring signed the request, plus the
epoch-scoped equality tag, without learning which row. This is an intended
property, not a proved claim in this repository. The membership registry
still knows which organisation owns each row; this mechanism does not hide
identity from it or prevent it from colluding with the verifier.

The implementation is research code. It lacks a formal security reduction,
an independent audit and a comparison of `pq-mayo` against the official MAYO
known-answer tests. The proof configuration and receipts have not been
independently checked for witness privacy, soundness or side channels.
MAYO-TOY is insecure by design. Using MAYO does not by itself make the whole
construction post-quantum secure; the proof system and hash assumptions also
need analysis. The native backend has been built and run end to end under
WSL (Ubuntu), with real proofs for MAYO-TOY; full MAYO-3 proofs take hours on
a laptop CPU. The unit tests cover encodings, digest agreement and the
application flow, not anonymity or unforgeability.

Use synthetic data only. Do not describe this implementation as formally
anonymous, uncrackable, production-ready, or a certified post-quantum LRS.

## 10. Relevant code

- `native/msz_lrs/core/src/lib.rs`: encodings, hashes, ring checks, statement types.
- `native/msz_lrs/src/main.rs`: key generation, MAYO signing, key expansion, proving, verification, `info`/`estimate`.
- `native/msz_lrs/methods/guest/src/main.rs`: the relation checked inside the zkVM.
- `native/msz_lrs/vendor/pq-mayo/`: patched MAYO implementation and MAYO-TOY.
- `src/ppml_healthcare/crypto/mayo_zk_lrs.py`: Python adapter, ring digest, link tag and link logic.
- `src/ppml_healthcare/protocol/messages.py`: the authenticated request core.
- `src/ppml_healthcare/hospital.py`: proof generation in `HospitalClient.prepare_request`.
- `src/ppml_healthcare/protocol/validation.py`: proof verification in the server's validation pipeline.
- `src/ppml_healthcare/registry.py`: signed epochs (`verify_epoch`).
