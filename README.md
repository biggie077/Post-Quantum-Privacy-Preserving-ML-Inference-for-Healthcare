# PPML Healthcare

Privacy-preserving ML inference between hospitals and a central server, with
**anonymous but linkable** post-quantum authentication.

A hospital sends encrypted patient features to an inference server and proves,
in zero knowledge, that it is *one of* the registered hospitals, without
revealing *which one*. Every request also carries a **link tag**, so the
server can rate-limit a hospital that sends too many requests without ever
learning its identity. The prediction comes back encrypted and signed by the
server.

> **Research prototype.** Use synthetic data only. Do not process real patient
> data or use the output for clinical decisions. The construction has not been
> formally proven or independently audited. See [docs/SECURITY.md](docs/SECURITY.md).

| Document | Contents |
| --- | --- |
| **README.md** (this file) | What it is, setup, running the demo, using the library, configuration, troubleshooting |
| [docs/API.md](docs/API.md) | Every exposed class and function, with parameters, return values and errors |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, attacks (replay, relay, tampering, ...) and how each is handled, plus known limitations |
| [docs/FLOW.md](docs/FLOW.md) | The complete protocol from setup to response, step by step, with exact message contents |

---

## Contents

1. [How it works in one minute](#how-it-works-in-one-minute)
2. [Cryptography used](#cryptography-used)
3. [Repository layout](#repository-layout)
4. [Setup](#setup)
5. [Running the demo](#running-the-demo)
6. [Using it as a library](#using-it-as-a-library)
7. [Configuration: demo vs real-world](#configuration-demo-vs-real-world)
8. [Performance](#performance)
9. [Testing](#testing)
10. [Troubleshooting](#troubleshooting)
11. [Limitations](#limitations)

---

## How it works in one minute

There are three actors:

| Actor | Library class | Responsibility |
| --- | --- | --- |
| **Membership registry** | `MembershipRegistry` | Trusted authority. Admits hospitals and publishes the *ring* (the set of hospital public keys) as numbered **epochs**, each signed with its ML-DSA key. |
| **Hospital** | `HospitalClient` | Encrypts features for the server and attaches a zero-knowledge proof of ring membership plus a link tag. |
| **Server** | `InferenceServer` | Checks every request *before* decrypting anything, runs the model, returns an encrypted, signed prediction. |

```mermaid
sequenceDiagram
    participant R as Membership registry
    participant H as Hospital
    participant S as Inference server
    H->>R: public member row (enrolment)
    R-->>H: signed epoch (ring)
    R-->>S: signed epoch (ring)
    S-->>H: server public keys + model catalogue
    H->>H: encrypt features (ML-KEM + HKDF + AES-GCM)
    H->>H: zero-knowledge proof: "a ring member signed this request"
    H->>S: request = ciphertext + proof + link tag
    S->>S: check format, epoch, model, freshness, replay, proof, rate limit
    S->>S: decrypt, validate features, run model
    S->>H: encrypted prediction + ML-DSA signature
    H->>H: verify signature, decrypt prediction
```

**Anonymity:** the proof shows that *some* member of the ring signed the
request; the signer's position, MAYO signature and secret never leave the
hospital. **Linkability:** the link tag is a hash of the hospital's secret
and the epoch number. One hospital's requests in one epoch all carry the same
tag, so the server can count them; different hospitals have different tags.
The full protocol is in [docs/FLOW.md](docs/FLOW.md).

## Cryptography used

| Purpose | Primitive | Where |
| --- | --- | --- |
| Request key exchange | ML-KEM-768 / 1024 (FIPS 203) | hospital -> server, fresh per request |
| Key derivation | HKDF-SHA-256 | request AES key from the KEM secret |
| Payload encryption | AES-128/256-GCM | features and prediction |
| Server responses and registry epochs | ML-DSA-44 / 65 / 87 (FIPS 204) | signatures |
| Anonymous authentication | MAYO signature inside a RISC Zero zkVM proof | the linkable ring signature (LRS) |
| Commitments, link tags, ring digests | SHA-256 | inside and outside the proof |
| Key export | scrypt + AES-256-GCM | passphrase-protected key files |

MAYO is a post-quantum signature scheme, **not** a ring signature by itself.
This project turns it into a linkable ring signature by proving, inside the
RISC Zero zkVM, the statement:

> "I know a ring position *i*, a link secret *x* and a MAYO signature *σ* such
> that the commitment at position *i* opens to *x*, the published link tag
> equals `SHA-256(epoch, x)`, and *σ* is a valid MAYO signature by the key at
> position *i* over this exact request."

Only the epoch, ring digest, request digest, scope digest, link tag and a
digest of the ring's expanded keys are public; *i*, *x* and *σ* stay hidden.

## Repository layout

```
demo.py                     end-to-end demo (start here)
config/ppml.toml            base configuration (demo profile), documented field by field
src/ppml_healthcare/
    __init__.py             the public API (everything you should import)
    profile.py              SecurityProfile and load_profile
    registry.py             MembershipRegistry, authority keys, verify_epoch
    hospital.py             HospitalClient and hospital credentials
    server.py               InferenceServer and server keys
    wire.py                 encode_*/decode_* transport format
    backend.py              check_backend, estimate_proof_cost
    schemas.py              message and schema types
    app.py                  `ppml-healthcare info|estimate` diagnostics CLI
    crypto/                 ML-KEM, ML-DSA, AES-GCM, HKDF, keystore, MAYO LRS adapter
    protocol/               canonical encodings, ordered validator, replay store, rate limiter
    models/                 model catalogue and the toy demo model
native/msz_lrs/             Rust prover: host binary, RISC Zero guest, shared core
    vendor/pq-mayo/         pq-mayo 0.6.0, patched (expanded-key verify, MAYO-TOY)
tests/                      unit and integration tests
docs/                       API, security and protocol-flow documentation
```

---

## Setup

The Python package runs anywhere Python 3.11+ runs. The **native prover**
(Rust + RISC Zero) is required for anything that creates or checks a proof,
and is built and tested on **Linux**. On Windows, use WSL with Ubuntu.

### 1. Get a Linux environment (Windows only)

```powershell
wsl --install -d Ubuntu
```

If Docker Desktop is installed, its `docker-desktop` distro may be the WSL
default; always name Ubuntu explicitly (`wsl -d Ubuntu`) or make it the
default:

```powershell
wsl --set-default Ubuntu
```

Open an Ubuntu shell with `wsl -d Ubuntu`. Windows drives appear under
`/mnt/<letter>`, for example `F:\Post-Quantum-Project-Sem-7` is
`/mnt/f/Post-Quantum-Project-Sem-7`. All following commands run inside
Ubuntu.

### 2. System packages

```bash
sudo apt update
sudo apt install -y build-essential curl git python3 python3-venv
```

### 3. Rust and the RISC Zero toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust (>= 1.85 for edition 2024)
source "$HOME/.cargo/env"
curl -L https://risczero.com/install | bash                      # installs `rzup`
source "$HOME/.bashrc"
rzup install                                                     # RISC Zero guest toolchain + tools
```

### 4. Build the native prover

```bash
cd /mnt/f/Post-Quantum-Project-Sem-7          # your checkout
cargo build --release --manifest-path native/msz_lrs/Cargo.toml
```

The first build compiles RISC Zero and downloads its recursion circuits (about
60 MB); it takes several minutes. The result is
`native/msz_lrs/target/release/ppml-msz-lrs`.

If the RISC Zero toolchain cannot be installed (for example `rzup` needs
glibc 2.30+, so it fails on CentOS 7), build with the prebuilt guest instead;
see `native/msz_lrs/prebuilt/README.md`:

```bash
PPML_PREBUILT_GUEST=$PWD/native/msz_lrs/prebuilt/msz-lrs-guest.bin   cargo build --release --manifest-path native/msz_lrs/Cargo.toml
```

For real deployments build the **production** flavour, which removes the
debugging-only "dev" proof mode from the binary entirely:

```bash
cargo build --release --features production --manifest-path native/msz_lrs/Cargo.toml
```

### 5. Install the Python package

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

### 6. Check everything is wired up

```bash
.venv/bin/python -m ppml_healthcare.app info
```

Expected output (versions and image ID will vary):

```
KEM ML-KEM-768 | signatures ML-DSA-44 | AES-128-GCM
LRS MAYO-TOY | proof mode prove | composite receipt
WARNING: MAYO-TOY keys are deliberately tiny and forgeable (demo only)
WARNING: signature or AES key size is below the real-world profile
Native backend: available (.../native/msz_lrs/target/release/ppml-msz-lrs)
  version 0.1.0, guest image 5962a41d..., production build: False
```

---

## Running the demo

`demo.py` runs all three actors in one process, using only the public API,
and prints every step.

From an Ubuntu shell in the repository:

```bash
.venv/bin/python demo.py
```

From Windows PowerShell:

```powershell
wsl -d Ubuntu --cd /mnt/f/Post-Quantum-Project-Sem-7 -- .venv/bin/python demo.py
```

Output (about 100 s on an 8-thread laptop; step 7 is the real proof):

```
[   0.2s] 0. Loaded profile; native prover 0.1.0 is available.
[   0.8s] 1. Registry created with an ML-DSA-44 signing key.
[   1.2s] 2. Enrolled 2 hospitals (MAYO-TOY keys); registry signed epoch 2 containing all of them.
[   1.2s] 3. Server created (ML-KEM-768 + ML-DSA-44) and accepted the registry-signed epoch.
[   1.2s] 4. Server registered model 'toy-risk' pinned to sha256 36c359f93b13b619...
[   1.2s] 5. Published server keys (3,472 B), model catalogue (374 B) and epoch (3,808 B).
[   1.2s] 6. Hospital verified epoch 2 and loaded the model catalogue.
[ 100.7s] 7. Hospital encrypted the features and proved ring membership in 99.4s (257,258-byte proof, ...).
[ 100.9s] 8. Server checked epoch, model, freshness, replay, proof and rate limit, ran the model, ...
[ 100.9s] 9. Hospital verified the server signature and decrypted the prediction: 0.34875
[ 100.9s] 10. Server counts 1 request(s) under link tag 522b23e0... but cannot tell which of the 2 hospitals sent them.
```

Options (environment variables):

| Variable | Default | Effect |
| --- | --- | --- |
| `DEMO_RING_SIZE` | 2 | Hospitals in the anonymous ring (2..32) |
| `DEMO_REQUESTS` | 1 | Requests the demo hospital sends; 2 shows that they link (each needs its own proof) |
| `PPML_<FIELD>` | from config | Override any profile field, e.g. `PPML_LRS_BITS=192` for real MAYO-3 keys |
| `PPML_CONFIG` | `config/ppml.toml` | Use another config file; `none` uses the real-world defaults |

```bash
DEMO_REQUESTS=2 .venv/bin/python demo.py        # two linked requests (~3.5 min)
PPML_PROOF_MODE=dev .venv/bin/python demo.py    # debugging: skips proof generation (seconds)
```

Diagnostics:

```bash
.venv/bin/python -m ppml_healthcare.app info                     # profile + prover status
.venv/bin/python -m ppml_healthcare.app estimate --ring-size 8   # proving cost, no proof made
```

---

## Using it as a library

```python
import ppml_healthcare as ppml

profile = ppml.SecurityProfile.demo()        # or .real(), or ppml.load_profile()

# --- Membership registry (run by a trusted authority) -----------------------
authority = ppml.generate_authority_keys(profile)
registry = ppml.MembershipRegistry(profile, authority,
                                   store=ppml.FileRegistryStore("registry.json"))

# --- Each hospital creates a credential and sends ONLY the public row --------
mine = ppml.generate_hospital_credentials(profile)
open("hospital.key", "wb").write(ppml.export_credential(mine, "a long passphrase"))
registry.enroll_hospital(mine.member_row)
registry.enroll_hospital(ppml.generate_hospital_credentials(profile).member_row)
epoch = registry.current_epoch()                 # signed; publish to everyone

# --- Server -------------------------------------------------------------------
server = ppml.InferenceServer(profile, ppml.generate_server_keys(profile),
                              authority.public_key)
server.update_epoch(epoch)                       # rejected unless the registry signed it
open("model.bin", "wb").write(b"model weights")  # stand-in for your real model artifact
model = server.register_model(
    "toy-risk", "1.0", "model.bin",              # artifact file is hashed and pinned
    ppml.toy_risk_predictor,                     # any callable: features -> number
    ppml.TOY_RISK_SCHEMA)                        # names and allowed ranges of the inputs

# --- Hospital sends a request -------------------------------------------------
client = ppml.HospitalClient(profile, mine, server.public_keys,
                             authority.public_key, epoch)
request = client.prepare_request(
    {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5}, model)

wire = ppml.encode_request(request)              # bytes: send over HTTP, gRPC, a queue...
response = server.handle_request(ppml.decode_request(wire, max_bytes=profile.max_request_bytes))
prediction = client.handle_response(response)    # verified and decrypted
```

Bring your own model by registering any function and a schema
(`my_onnx_session` stands for your own model runtime):

```python
schema = ppml.FeatureSchema((
    ppml.FeatureSpec("heart_rate", 20, 250),
    ppml.FeatureSpec("spo2", 50, 100),
))
server.register_model("sepsis-risk", "2.1", "sepsis.onnx",
                      lambda f: my_onnx_session.run(f["heart_rate"], f["spo2"]),
                      schema, expected_sha256="3f5a...")
```

Errors all derive from `ppml.PPMLHealthcareError`; a request that fails any
check raises `ppml.ProtocolRejectedError`. Every class and function is
documented in [docs/API.md](docs/API.md).

---

## Configuration: demo vs real-world

Every speed or security setting is a field of `SecurityProfile`. Three ways
to get one:

```python
ppml.SecurityProfile.demo()                       # fast proof of concept
ppml.SecurityProfile.real()                       # real-world parameters (the class defaults)
ppml.load_profile()                               # config/ppml.toml + PPML_* environment variables
ppml.SecurityProfile.real().with_overrides(lrs_bits=256)
```

[`config/ppml.toml`](config/ppml.toml) uses the same field names and ships
with the demo values; every field lists its `demo:` and `real:` value.
Precedence: class defaults < config file < `PPML_<FIELD_NAME>` variables.

| Field | Demo | Real world | Meaning |
| --- | --- | --- | --- |
| `kem_bits` | 192 | 192 or 256 | ML-KEM-768 / ML-KEM-1024 |
| `signature_bits` | 128 | 192 or 256 | ML-DSA-44 / 65 / 87 (responses and epochs) |
| `aead_bits` | 128 | 256 | AES-GCM key length |
| `lrs_bits` | 0 | 192 or 256 | MAYO-TOY (insecure) / MAYO-2 (128) / MAYO-3 / MAYO-5 |
| `proof_mode` | `prove` | `prove` | `dev` skips proof generation: debugging only |
| `receipt_kind` | `composite` | `succinct` | succinct = constant ~250 KB, adds recursion time |
| `segment_po2` | 0 | 0 | proof segment size (0 = RISC Zero default) |
| `prove_timeout_s` | 600 | 21600 | max time for one proof |
| `verify_timeout_s` | 60 | 900 | max time for keygen/verify |
| `native_executable` | `""` | path to production build | prover binary |
| `protocol_version` | `1.0` | `1.0` | must match on both sides |
| `request_ttl_s` | 600 | > proving time | request lifetime (it is timestamped before proving) |
| `clock_skew_s` | 30 | 30 | tolerated clock difference |
| `max_request_bytes` / `max_response_bytes` | 1 MiB | 1 MiB | size limits |
| `rate_limit_requests` / `rate_limit_window_s` | 60 / 60 | per capacity | requests per link tag per window |

The demo runs **the same pipeline** as real use, including a real
zero-knowledge proof; only the sizes are smaller. `MAYO-TOY` (`lrs_bits =
0`) is the same MAYO algorithm with tiny dimensions so a proof fits in one
segment; its signatures can be forged, so never use it for real keys.

All parties (registry, hospitals, server) must use profiles with the same
key sizes; mismatches are rejected when objects are constructed.

---

## Performance

Measured on an 8-thread laptop CPU (WSL, 9 GB RAM), 2-member ring. Proving
throughput is roughly 2,600 cycles per second; a GPU or a faster machine is
much faster.

| `lrs_bits` | MAYO set | Public key | Guest cycles | Segments | Real proof time |
| --- | --- | --- | --- | --- | --- |
| 0 | MAYO-TOY (insecure) | 96 B | 0.16 M | 1 | ~100 s |
| 128 | MAYO-2 | 4.4 KB | 1.8 M | 3 | ~25 min |
| 192 | MAYO-3 | 3.0 KB | 11.3 M | 14 | ~2 h |
| 256 | MAYO-5 | 5.6 KB | ~25 M | ~30 | ~4-5 h |

Everything else (key generation, encryption, proof verification, inference,
signatures) takes well under a second. Use `ppml.estimate_proof_cost(profile,
ring_size)` to measure your own setup without generating a proof.

Why it is this fast: the guest receives the MAYO public key already expanded
and checks it against a SHA-256 digest (SHA-256 is hardware-accelerated in
RISC Zero) instead of re-expanding it with software AES, which cut MAYO-3
from 65 M to 11 M cycles. The same idea is applied to every protocol hash.

---

## Testing

```bash
.venv/bin/python -m pytest        # 104 tests, a few seconds; no native prover needed
.venv/bin/python -m ruff check .
cargo test --release --manifest-path native/msz_lrs/Cargo.toml -p msz-lrs-core
```

The Python tests drive the full registry/hospital/server workflow with a
test-only LRS stub (`tests/support/lrs_stub.py`) injected through the public
`lrs=` parameter; they also cover the wire format, keystore, profile loading
and the native-adapter boundary. `demo.py` is the end-to-end test against the
real prover.

---

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `-sh: python: not found`, prompt like `Biggie:/mnt/host/...#` | You are in Docker Desktop's distro. `exit`, then `wsl -d Ubuntu`. |
| `Native prover unavailable: ... not found` | Build `native/msz_lrs` (Setup step 4) or set `PPML_NATIVE_EXECUTABLE`. |
| `request has expired by age` | Proving took longer than `request_ttl_s`. Raise it above your proving time. |
| `MAYO LRS operation 'sign' timed out` | Raise `prove_timeout_s`. |
| `request exceeds configured size limit` | Multi-segment composite proof; use `receipt_kind = "succinct"`. |
| `epoch is not signed by the registry authority` | The epoch was altered or comes from another registry; fetch it again. |
| `r0vm server is not compatible` | Only affects builds without the `prove` feature; the shipped build proves in-process. |
| Cargo cannot download in WSL | WSL networking issue. Build offline with `CARGO_NET_OFFLINE=true cargo build --release --offline` and, if needed, `RECURSION_SRC_PATH=/path/to/recursion_zkr.zip` from an earlier build. |
| Running `wsl --cd /mnt/...` from Git Bash fails | Git Bash rewrites `/mnt/...`; run from PowerShell or prefix `MSYS_NO_PATHCONV=1`. |

---

## Limitations

- **Research prototype**: no formal security proof, no audit, and the
  vendored `pq-mayo` crate has not been checked against the official MAYO-C
  known-answer tests.
- The server **sees the features** after decryption; this is encrypted
  transport with anonymous authentication, not encrypted inference.
- In-memory replay, rate-limit and pending-request stores are per process;
  multi-worker or restart-safe deployments must inject shared persistent
  stores (see [docs/SECURITY.md](docs/SECURITY.md)).
- Real-size proofs take hours on a CPU laptop.
- Network-level anonymity (IP addresses, timing) is out of scope.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model.
