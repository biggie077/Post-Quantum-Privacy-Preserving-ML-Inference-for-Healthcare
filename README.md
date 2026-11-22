# Privacy-Preserving ML Inference for Healthcare

A research prototype for a hospital client to submit encrypted feature data
to an ML inference service, authenticate through a MAYO-based linkable
ring-signature construction designed to hide which member signed, and receive
an encrypted, authenticated prediction.

> **Research prototype only. Use synthetic data. Do not process real patient
> data or use this software for clinical decisions.** The LRS and complete
> system have not received formal security proofs or independent audit.

## What the project does

The prototype assembles a local request-to-response pipeline from separate
schema, cryptography, membership, model, and protocol components. A hospital
creates an encrypted request and generates a proof intended to show that some
member of the current membership ring authorized it without disclosing the
member. The service validates the request before opening its encrypted
features, runs a deterministic toy model, and returns an encrypted prediction
signed by the server.

```mermaid
sequenceDiagram
    participant H as Hospital client
    participant R as Membership and model registries
    participant S as Inference service
    H->>H: ML-KEM encapsulation, HKDF, AES-GCM encryption
    H->>S: Encrypted request + MAYO-scoped LRS proof and link tag
    S->>R: Check current epoch, ring, and model descriptor
    S->>S: Check freshness, replay, proof, and link limit
    S->>S: Decrypt features and run toy inference
    S->>H: Encrypted prediction + ML-DSA signature
    H->>H: Verify signature and context, then decrypt prediction
```

The demo runs all components in one process with in-memory registries and
synthetic data. There is no network/API service, production membership
authority, persistent storage, or deployment configuration in this
repository. After request validation, the inference service decrypts and sees
the feature values. This is not homomorphic or multiparty encrypted inference.

## Request and response flow

1. The hospital client prepares a validated `SyntheticFeatures` value. It
   performs a fresh ML-KEM encapsulation to the service, derives an
   AES-256-GCM key with HKDF-SHA-256, and encrypts the canonical feature bytes.
2. The MAYO LRS adapter authenticates the request core, which binds request
   metadata, the encrypted payload, model descriptor, membership epoch, and
   response-correlation value. It returns a proof receipt and an epoch-scoped
   link tag.
3. The service validates request shape and size, current membership epoch,
   model registration, freshness, replay status, LRS proof, and anonymous
   rate limit before decapsulation and decryption.
4. The inference processor rechecks the model artifact hash, decrypts the
   features, and invokes the deterministic `toy-risk` model. Its score is only
   a workflow demonstration and has no clinical meaning.
5. The response builder encrypts the prediction with the request key and
   signs the response context with ML-DSA. The hospital checks the signature
   and pending request context, decrypts the result, and consumes its pending
   state.

Replay prevention and linkability rate limiting are separate: request IDs and
freshness protect against replays, while LRS tags allow repeated requests to
be associated within an epoch. The tag is intentionally linkable. Its raw
value is derived from the epoch and link secret, so epoch values must not be
reused; the current derivation also does not provide cross-scope tag
unlinkability. See the LRS explanation for details.

## MAYO-based LRS

MAYO is a signature primitive, not itself a ring signature. The project wraps
MAYO-3 in a project-specific RISC Zero proof relation: the prover proves that
one hidden membership row has both (a) a commitment opening to the secret used
for the link tag and (b) a MAYO public key that verifies the request
signature. The application exposes one LRS adapter, the native MAYO adapter;
it fails closed when its executable is unavailable.

The request format and guest journal do not expose the selected ring index,
MAYO signature, or link secret as public fields. Those values are prover
inputs to the proof, so their privacy depends on the proof system's witness
hiding behavior. That does not establish anonymity by itself. Proof soundness,
side-channel behavior, and the complete construction have not received
independent cryptographic review. The implementation uses the Rust `pq-mayo`
crate at 0.6.0 and RISC Zero 3.0.6, not the official MAYO-C implementation.
Official MAYO KAT comparison and a formal security analysis remain outstanding.

### Proving cost

Verifying a MAYO-3 signature first expands the 2,986-byte compact public key
into ~376 KB of `P1 || P2` matrices with AES-128-CTR. The zkVM has no AES
accelerator, so doing that expansion inside the guest made up ~80% of the
original 65 M-cycle (67-segment) proof. The guest now receives the signer's
expanded matrices as a private witness and authenticates them with the
accelerated SHA-256 circuit against a per-member digest. The verifier
recomputes every member's digest natively and checks the journal's
`expanded_keys_digest`, which is what keeps this sound. This uses a small
patch to `pq-mayo` 0.6.0, vendored under `native/msz_lrs/vendor/pq-mayo`
(`expand_p1_p2_limbs` and `verify_with_expanded_p1_p2`).

Further reductions inside the guest:

- The protocol hashes (ring digest, member commitment, link tag, request and
  scope digests) use SHA-256, which runs on RISC Zero's accelerator, instead
  of software SHAKE256.
- MAYO signs a 32-byte SHA-256 digest of the LRS authentication message, so
  MAYO's own software SHAKE256 stays at one block.
- Byte fields are decoded as single byte strings, not one value per byte.

The MAYO parameter set is chosen by `lrs_security_bits` in the config file and
detected from the key size by the guest. Measured on an 8-thread laptop (WSL,
9 GB), which proves roughly 2,500 cycles per second:

| Parameter set (bits) | Public key | Guest cycles | Segments | Real proof |
| --- | --- | --- | --- | --- |
| MAYO-TOY (0, insecure) | 96 B | 0.16 M | 1 (2^18) | ~100 s, 257 KB composite receipt |
| MAYO-2 (128) | 4.4 KB | 1.8 M | 3 | ~25 min |
| MAYO-3 (192) | 3.0 KB | 11.3 M | 14 | ~2 h |

**MAYO-TOY** is a parameter set added to the vendored crate. It uses the
unchanged MAYO algorithm with tiny dimensions (m = 16, o = 4, k = 4, v = 4)
and an irreducible field polynomial z^16 + 8z^3 + z^2 + 1. Its signatures
are forgeable, so it exists only so that a *real* zero-knowledge proof
finishes quickly in a demo. About 40% of its remaining cost is MAYO's two
software Keccak permutations.

The LRS equations and encodings are implemented in
[`native/msz_lrs/core/src/lib.rs`](native/msz_lrs/core/src/lib.rs); the guest
checks the proof relation in
[`native/msz_lrs/methods/guest/src/main.rs`](native/msz_lrs/methods/guest/src/main.rs).
The Python boundary is in
[`src/ppml_healthcare/crypto/mayo_zk_lrs.py`](src/ppml_healthcare/crypto/mayo_zk_lrs.py).

## Implemented components

- **Schemas and serialization:** validated request/response models and
  deterministic JSON serialization.
- **Cryptography:** provider-backed ML-KEM and ML-DSA, HKDF-SHA-256,
  AES-256-GCM, and the MAYO LRS adapter.
- **Membership and models:** in-memory epoch snapshots and model descriptors
  tied to artifact SHA-256 hashes. These registries are process-local.
- **Protocol:** hospital request builder, ordered pre-decryption validator,
  replay store, linkability limiter, inference processor, and response
  builder/handler.
- **Demo:** a synthetic local round trip using a temporary model artifact.
- **Tests:** unit and integration coverage for schemas, adapters, registries,
  request validation, inference/response flow, and fail-closed native-backend
  behavior. Protocol flow tests use a test-only LRS stub at the test boundary;
  it is not available through runtime configuration or the adapter factory.

## Requirements and how they are fulfilled

The table summarizes the project's functional requirements and maps them to
the current implementation.

“Partial” means there is prototype behavior, but the operational or security
requirement is not complete.

| ID | Requirement | Implementation and status |
| --- | --- | --- |
| FR-01 | Server ML-KEM and ML-DSA keys | Provider-backed key generation is implemented. The demo creates ephemeral keys; secure persistence and managed key loading/rotation are not provided. **Partial.** |
| FR-02 | Hospital registration and membership epochs | The in-memory registry supports add, revoke, rotate, immutable snapshots, and latest-epoch policy. There is no production enrollment authority or persistent registry. **Partial.** |
| FR-03 | Model ID, version, and artifact hash | The model registry checks the artifact SHA-256 against its descriptor before registration and inference. **Implemented in prototype.** |
| FR-04 | Fresh ML-KEM encapsulation per request | The request builder encapsulates a new shared secret for every request. **Implemented.** |
| FR-05 | KDF-derived key with canonical context | HKDF-SHA-256 derives the request key from the KEM secret and request context. **Implemented.** |
| FR-06 | AES-256-GCM feature encryption | Features are canonically encoded and encrypted with request-specific AAD. **Implemented.** |
| FR-07 | MAYO-based anonymous LRS request authentication | The Python adapter, Rust host, and RISC Zero guest implement the MAYO proof relation (MAYO-1/2/3/5) and linking tag. The native backend builds and runs under WSL/Linux. The demo completes end to end with a real, verified proof using insecure MAYO-TOY keys; real MAYO-3 proofs are CPU-bound (hours on a laptop), and the construction is unaudited. **Implemented; MAYO-3 end-to-end run and security validation outstanding.** |
| FR-08 | Epoch, freshness, replay, and rate-limit checks | The validator enforces latest epoch and freshness; process-local stores enforce replay and LRS link limits. **Implemented for one process; shared deployment state outstanding.** |
| FR-09 | Reject invalid requests before decryption/inference | Ordered validation checks format, registry context, freshness, replay, proof, and limits before KEM decapsulation. Negative-path tests cover this ordering. **Implemented in prototype.** |
| FR-10 | Validate decrypted features | The feature parser checks the expected schema, types, finite values, and ranges before inference. **Implemented.** |
| FR-11 | Encrypt prediction with request key | The response uses the pending request key, a fresh nonce, and response-specific AAD. **Implemented.** |
| FR-12 | ML-DSA response authentication | The server signs the response's canonical critical fields; the client verifies the signature. **Implemented.** |
| FR-13 | Verify response association | A request-bound correlation token is checked against local pending state and authenticated by the server signature. This is not a separate zero-knowledge response-association proof. **Partial.** |
| FR-14 | Add, revoke, and rotate membership through epochs | Registry operations publish a new immutable epoch. **Implemented in the in-memory prototype.** |
| FR-15 | Privacy-safe structured audit logs | The project has no structured audit logging subsystem. **Not implemented.** |
| FR-16 | Make dependencies and experimental cryptography explicit | Dependencies are pinned in project manifests, and the README and startup output identify the research backend and limitations. **Implemented for the current prototype.** |

The main non-functional requirements are handled as follows:

- **Cryptography and serialization:** Standard primitives use the
  `cryptography` provider, `sha3`, `pq-mayo`, and RISC Zero libraries; versions
  are recorded in `pyproject.toml` and the Rust manifests/lockfile. Schemas,
  canonical JSON, and a fixed-order binary LRS request core bind protocol
  fields. The MAYO and proof-system combination still needs independent
  validation.
- **Bounds and failures:** Request/response size limits and native subprocess
  timeouts are enforced. The application fails closed if its native LRS
  executable is missing or verification fails. In-memory replay claims and
  link-limit updates are synchronized within one process; a multi-worker
  deployment needs shared atomic storage.
- **Secrets and privacy:** The demo generates ephemeral keys and the code does
  not configure key-file permissions or persistent secret storage. Logs and
  telemetry are not a complete operational subsystem. Use synthetic inputs;
  after decryption the inference service sees the submitted feature values.
- **Testing and execution:** `pytest` covers unit and protocol flow behavior;
  test-only LRS stubbing exercises application integration without selecting a
  second runtime adapter. The native demo runs end to end with a real
  proof using MAYO-TOY keys; MAYO-3 proofs take hours on a CPU.

## Current status and limits

The Python integration and protocol flow are implemented. The native Rust
backend under `native/msz_lrs` must be built separately; it has been built and
run under WSL (Ubuntu) but not natively on Windows. When the executable is
absent, the application fails closed rather than selecting another LRS
implementation. The shipped configuration produces real proofs but uses the
insecure MAYO-TOY key size for speed. Use `lrs_security_bits = 192` and a
`production` native build before claiming any security.

The default membership and model stores, replay state, rate-limit history,
and pending hospital request keys are in memory and lost when the process
ends. The client submits de-identified feature fields, but de-identification
does not guarantee anonymity. The service sees feature values after
successful decryption. Network anonymity, traffic-analysis resistance,
persistent operational storage, clinical validation, and encrypted inference
are outside the implemented scope.

No component should be described as uncrackable, formally anonymous,
production-ready, or fully post-quantum-secure. Use only synthetic examples.

## Python library API

The package can be installed as a Python library. Stable high-level orchestration
is currently the synthetic `run_demo(settings)` example; the protocol components
are also importable from `ppml_healthcare` for applications that provide their
own registries and key lifecycle:

```python
from ppml_healthcare import (
    HospitalRequestBuilder, HospitalResponseHandler, InMemoryPendingRequestStore,
    OrderedRequestValidator, RequestInferenceProcessor, ServerResponseBuilder,
    Settings, load_settings, run_demo,
)
```

These classes are low-level building blocks and require explicit cryptographic
adapters, membership/model registries, and server keys. The included registries,
replay/rate-limit stores, and pending request store are process-local and lose
state on restart. Key provisioning and durable storage are the caller's
responsibility. The demo is the only turnkey orchestrator at present.

## Development

Python 3.11 or newer is required. Install the package and developer tools in a
virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Run the test suite and lint checks:

```powershell
python -m pytest
python -m ruff check .
```

The native LRS requires Rust/Cargo, the RISC Zero guest toolchain, and a native
C/C++ linker. On Windows, install Visual Studio Build Tools with the **Desktop
development with C++** workload, then run the build from a Developer PowerShell
or a shell where `link.exe` is on `PATH`. Build with:

```sh
cargo build --release --manifest-path native/msz_lrs/Cargo.toml
```

The native build has not been verified on every platform. A successful Rust
installation alone is insufficient if the platform linker or RISC Zero guest
toolchain is missing.

Then run the local synthetic demo:

```powershell
python -m ppml_healthcare.app demo
```

The demo requires the built release executable at
`native/msz_lrs/target/release/ppml-msz-lrs` (or the `.exe` name on Windows),
or a path set in `lrs_executable` / `PPML_LRS_EXECUTABLE`. It exits without
running the pipeline if the native backend cannot be found.

### Configuration: demo vs real-world

All speed- and security-relevant settings live in the base configuration file
[`config/ppml.toml`](config/ppml.toml): key sizes in bits (ML-KEM, ML-DSA,
AES-GCM, MAYO), proof mode, receipt kind, segment size, timeouts, request
lifetime, rate limits and demo ring size. Every field lists its preferred
`demo:` and `real:` value.

The shipped **demo** profile runs the same pipeline as real use. Every request
gets a real RISC Zero proof, which the server verifies before decrypting
anything. Only the sizes differ:

| Setting | Demo | Real world |
| --- | --- | --- |
| `lrs_security_bits` | 0 (MAYO-TOY, insecure) | 192 (MAYO-3) or 256 |
| `lrs_proof_mode` | `prove` | `prove` |
| `lrs_receipt_kind` | `composite` (one segment) | `succinct` |
| `signature_security_bits` | 128 (ML-DSA-44) | 192 (ML-DSA-65) or 256 |
| `kem_security_bits` | 192 (ML-KEM-768) | 192 or 256 |
| `aead_key_bits` | 128 | 256 |
| `request_ttl_seconds` | 600 | longer than proving time |
| `lrs_sign_timeout_seconds` | 600 | 21600 |
| `demo_request_count` | 1 (2 shows linkability) | 1 |

There is also a debugging-only `lrs_proof_mode = "dev"`. It runs the guest
(so the relation is still checked) but returns an unproven placeholder
receipt, so it gives no security. A verifier in `prove` mode rejects those
receipts, and a native backend built with
`cargo build --release --features production` refuses dev mode entirely.

Settings are layered: built-in defaults (the real-world values), then the
config file (or `--config FILE` / `PPML_CONFIG=FILE`; `PPML_CONFIG=none`
skips it), then `PPML_<FIELD_NAME>` environment variables. For example:

```powershell
python -m ppml_healthcare.app demo --config my-real.toml
```

To see how much proving work a request needs without proving it, send the
native executable an `estimate` operation with the same fields as `sign`. It
runs the guest and reports segment and cycle counts.

Configuration examples are in `.env.example`. The current package does not
load secret keys from configuration. Never commit or log cryptographic secret
keys.
