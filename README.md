# Privacy-Preserving ML Inference for Healthcare

A Python library (research prototype) for privacy-preserving ML inference
between hospitals and a central server. A hospital submits encrypted feature
data and authenticates anonymously with a MAYO-based linkable ring signature,
proved in zero knowledge, and receives an encrypted, server-signed prediction.
The server learns that *some* registered hospital sent the request, and can
rate-limit repeat senders through a linkable tag, but not which hospital it is.

> **Research prototype only. Use synthetic data. Do not process real patient
> data or use this software for clinical decisions.** The LRS and complete
> system have not received formal security proofs or independent audit.

## What the project does

The library has three actors, each with a small public API (see
[Python library API](#python-library-api)):

- **Membership registry** (`MembershipRegistry`): admits hospitals and
  publishes immutable epochs (the anonymous ring), each signed with the
  registry's ML-DSA authority key.
- **Hospital** (`HospitalClient`): encrypts features to the server and
  attaches a zero-knowledge proof that one hidden ring member authorised the
  request.
- **Server** (`InferenceServer`): validates every request before decrypting
  it, runs the registered model, and returns an encrypted, ML-DSA-signed
  prediction.

```mermaid
sequenceDiagram
    participant R as Membership registry
    participant H as Hospital client
    participant S as Inference server
    H->>R: Public member row (enrolment)
    R->>H: Signed epoch (ring)
    R->>S: Signed epoch (ring)
    H->>H: ML-KEM encapsulation, HKDF, AES-GCM encryption
    H->>S: Encrypted request + MAYO LRS proof and link tag
    S->>S: Check epoch, model, freshness, replay, proof, rate limit
    S->>S: Decrypt features and run the model
    S->>H: Encrypted prediction + ML-DSA signature
    H->>H: Verify signature and context, then decrypt prediction
```

Every speed/security trade-off lives in one `SecurityProfile`, so a fast demo
and real-world use differ only by the profile passed in. Messages have a
transport-neutral wire format (`encode_*`/`decode_*`); the library itself does
not include a network service. After validation the server decrypts and sees
the feature values: this is not homomorphic or multiparty encrypted inference.

## Request and response flow

1. The hospital validates its features against the model's published
   `FeatureSchema`, performs a fresh ML-KEM encapsulation to the server,
   derives an AES-GCM key with HKDF-SHA-256, and encrypts the canonical
   feature bytes.
2. The MAYO LRS adapter authenticates the request core, which binds request
   metadata, the encrypted payload, model descriptor, membership epoch, and
   response-correlation value. It returns a proof receipt and an epoch-scoped
   link tag.
3. The server validates request shape and size, the membership epoch (only
   registry-signed epochs are accepted), model registration, freshness,
   replay status, LRS proof, and anonymous rate limit before decapsulation
   and decryption.
4. The server rechecks the model artifact hash, decrypts the features,
   validates them against the model's schema, and calls the registered
   predictor. The bundled `toy-risk` model is a workflow demonstration with
   no clinical meaning.
5. The server encrypts the prediction with the request key and signs the
   response with ML-DSA. The hospital checks the signature and pending request
   context, decrypts the result, and only then consumes its pending state.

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

The MAYO parameter set is chosen by `lrs_bits` in the profile and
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

- **Public API** (`ppml_healthcare`): `SecurityProfile`, `MembershipRegistry`,
  `HospitalClient`, `InferenceServer`, key generation and passphrase export,
  wire encoding, and backend diagnostics.
- **Cryptography** (`crypto/`): ML-KEM, ML-DSA, AES-GCM and HKDF adapters over
  `cryptography`; a scrypt + AES-GCM keystore; the MAYO LRS adapter.
- **Protocol internals** (`protocol/`): canonical message encodings, the
  ordered pre-decryption validator, replay store, and linkability limiter.
- **Models** (`models/`): artifact-pinned model catalogue with per-model
  feature schemas and pluggable predictors; the toy demo model.
- **Native backend** (`native/msz_lrs`): Rust host and RISC Zero guest.
- **Demo** (`demo.py` in the repository root): the full registry -> hospital
  -> server workflow, using only the public API and printing every step.
- **Diagnostics CLI** (`ppml-healthcare`, `app.py`): `info` and `estimate`.
- **Tests:** unit and integration tests for every actor, the wire format,
  keystore, profile loading and the MAYO adapter boundary. Workflow tests use
  a test-only LRS stub (`tests/support/lrs_stub.py`) passed through the
  public `lrs=` parameter.

## Requirements and how they are fulfilled

The table summarizes the project's functional requirements and maps them to
the current implementation.

“Partial” means there is prototype behavior, but the operational or security
requirement is not complete.

| ID | Requirement | Implementation and status |
| --- | --- | --- |
| FR-01 | Server ML-KEM and ML-DSA keys | `generate_server_keys`, with passphrase-encrypted `export_server_keys`/`import_server_keys`. Managed key rotation is not provided. **Implemented in prototype.** |
| FR-02 | Hospital registration and membership epochs | `MembershipRegistry` enrols, revokes and rotates members, publishes ML-DSA-signed immutable epochs, and can persist through a `RegistryStore` (file store included). Hospitals and the server accept only epochs that pass `verify_epoch`. Identity vetting of enrolling hospitals is the operator's job. **Implemented in prototype.** |
| FR-03 | Model ID, version, and artifact hash | The model registry checks the artifact SHA-256 against its descriptor before registration and inference. **Implemented in prototype.** |
| FR-04 | Fresh ML-KEM encapsulation per request | The request builder encapsulates a new shared secret for every request. **Implemented.** |
| FR-05 | KDF-derived key with canonical context | HKDF-SHA-256 derives the request key from the KEM secret and request context. **Implemented.** |
| FR-06 | AES-256-GCM feature encryption | Features are canonically encoded and encrypted with request-specific AAD. **Implemented.** |
| FR-07 | MAYO-based anonymous LRS request authentication | The Python adapter, Rust host, and RISC Zero guest implement the MAYO proof relation (MAYO-1/2/3/5) and linking tag. The native backend builds and runs under WSL/Linux. The demo completes end to end with a real, verified proof using insecure MAYO-TOY keys; real MAYO-3 proofs are CPU-bound (hours on a laptop), and the construction is unaudited. **Implemented; MAYO-3 end-to-end run and security validation outstanding.** |
| FR-08 | Epoch, freshness, replay, and rate-limit checks | The validator enforces the epoch policy (`LatestEpochOnly` or `RecentEpochs`) and freshness; replay and rate-limit stores are pluggable, with process-local defaults. **Implemented; shared multi-worker stores are the deployer's choice.** |
| FR-09 | Reject invalid requests before decryption/inference | Ordered validation checks format, registry context, freshness, replay, proof, and limits before KEM decapsulation. Negative-path tests cover this ordering. **Implemented in prototype.** |
| FR-10 | Validate decrypted features | Each model has a `FeatureSchema`; both sides check names, types, finite values and ranges, and the server also requires canonical encoding. **Implemented.** |
| FR-11 | Encrypt prediction with request key | The response uses the pending request key, a fresh nonce, and response-specific AAD. **Implemented.** |
| FR-12 | ML-DSA response authentication | The server signs the response's canonical critical fields; the client verifies the signature. **Implemented.** |
| FR-13 | Verify response association | A request-bound correlation token is checked against local pending state and authenticated by the server signature. This is not a separate zero-knowledge response-association proof. **Partial.** |
| FR-14 | Add, revoke, and rotate membership through epochs | Each registry operation publishes a new signed epoch. **Implemented.** |
| FR-15 | Privacy-safe structured audit logs | The project has no structured audit logging subsystem. **Not implemented.** |
| FR-16 | Make dependencies and experimental cryptography explicit | Dependencies are pinned in project manifests, and the README and startup output identify the research backend and limitations. **Implemented for the current prototype.** |

The main non-functional requirements are handled as follows:

- **Cryptography and serialization:** Standard primitives use the
  `cryptography` provider, `pq-mayo` (vendored and patched), and RISC Zero; versions
  are recorded in `pyproject.toml` and the Rust manifests/lockfile. Schemas,
  canonical JSON, and a fixed-order binary LRS request core bind protocol
  fields. The MAYO and proof-system combination still needs independent
  validation.
- **Bounds and failures:** Request/response size limits and native subprocess
  timeouts are enforced. The application fails closed if its native LRS
  executable is missing or verification fails. In-memory replay claims and
  link-limit updates are synchronized within one process; a multi-worker
  deployment needs shared atomic storage.
- **Secrets and privacy:** Secret keys can be exported only as scrypt +
  AES-256-GCM passphrase blobs bound to their purpose; file permissions and
  secret management remain the deployer's responsibility. Logs and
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
insecure MAYO-TOY key size for speed. Use `SecurityProfile.real()` and a
`production` native build before claiming any security.

By default the replay state, rate-limit history, model catalogue and pending
hospital request keys are in memory and lost when the process ends; the
registry can persist through a `RegistryStore`, and all keys can be exported
encrypted. The client submits de-identified feature fields, but de-identification
does not guarantee anonymity. The service sees feature values after
successful decryption. Network anonymity, traffic-analysis resistance,
persistent operational storage, clinical validation, and encrypted inference
are outside the implemented scope.

No component should be described as uncrackable, formally anonymous,
production-ready, or fully post-quantum-secure. Use only synthetic examples.

## Python library API

Install the package (see [Development](#development)) and import
`ppml_healthcare`. Every function takes a `SecurityProfile`, so switching
between demo and real-world settings is a one-line change:

```python
import ppml_healthcare as ppml

profile = ppml.SecurityProfile.demo()   # or .real(), or ppml.load_profile()

# Membership registry (trusted authority)
authority = ppml.generate_authority_keys(profile)
registry = ppml.MembershipRegistry(profile, authority)

# Hospitals create credentials; only the public member row is shared
mine = ppml.generate_hospital_credentials(profile)
registry.enroll_hospital(mine.member_row)
registry.enroll_hospital(ppml.generate_hospital_credentials(profile).member_row)
epoch = registry.current_epoch()          # signed; distribute to everyone

# Server
server = ppml.InferenceServer(profile, ppml.generate_server_keys(profile),
                              authority.public_key)
server.update_epoch(epoch)
model = server.register_model("toy-risk", "1.0", "model.bin",
                              ppml.toy_risk_predictor, ppml.TOY_RISK_SCHEMA)

# Hospital request -> server -> hospital
client = ppml.HospitalClient(profile, mine, server.public_keys,
                             authority.public_key, epoch)
request = client.prepare_request(
    {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5}, model)
response = server.handle_request(request)   # use encode_*/decode_* across a network
prediction = client.handle_response(response)
```

Public functions by actor:

| Actor | Functions |
| --- | --- |
| Shared | `SecurityProfile(...)`, `.demo()`, `.real()`, `.with_overrides()`, `.describe()`, `load_profile()`, `check_backend()`, `estimate_proof_cost()`, `encode_*`/`decode_*` for requests, responses, epochs, the model catalogue and server public keys |
| Registry | `generate_authority_keys()`, `export_authority_keys()`/`import_authority_keys()`, `MembershipRegistry(...)`, `.validate_member_row()`, `.enroll_hospital()`, `.revoke_hospital()`, `.rotate_hospital_key()`, `.current_epoch()`, `.get_epoch()`, `.list_members()`, `.ring_digest()`, `.export_state()`, `.import_state()`, `verify_epoch()`, `FileRegistryStore` |
| Hospital | `generate_hospital_credentials()`, `export_credential()`/`import_credential()`, `HospitalClient(...)`, `.update_epoch()`, `.prepare_request()`, `.handle_response()`, `.my_link_tag()`, `.pending_requests()`, `.cancel_request()`, `.estimate_request_cost()` |
| Server | `generate_server_keys()`, `export_server_keys()`/`import_server_keys()`, `InferenceServer(...)`, `.public_keys`, `.update_epoch()`, `.register_model()`, `.list_models()`, `.set_rate_limit()`, `.validate_request()`, `.handle_request()`, `.link_tag_usage()`, `.expire_state()`, `LatestEpochOnly`, `RecentEpochs` |

Models are plain callables (`features -> number`) registered with a
`FeatureSchema`; the server pins each model's artifact SHA-256. Replay and
rate-limit stores, the pending-request store, the registry store and the LRS
backend are all injectable for multi-worker or test deployments. Errors
derive from `PPMLHealthcareError`.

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

Then run the end-to-end demo from the repository root (on this project's
machine, inside WSL Ubuntu, where the native prover is built):

```bash
python demo.py
```

It prints each step: registry setup, hospital enrolment, server setup and
model registration, publishing keys and the signed epoch, the hospital's
encrypted request with its zero-knowledge proof, server validation and
inference, and the verified response. Two environment variables change the
run: `DEMO_RING_SIZE` (hospitals in the ring, default 2) and `DEMO_REQUESTS`
(default 1; use 2 to see that one hospital's requests link).

The demo requires the built release executable at
`native/msz_lrs/target/release/ppml-msz-lrs` (or the `.exe` name on Windows),
or a path set in `native_executable` / `PPML_NATIVE_EXECUTABLE`. It exits
without running the pipeline if the native backend cannot be found. Two
diagnostics help: `python -m ppml_healthcare.app info` (profile and backend
status) and `python -m ppml_healthcare.app estimate --ring-size 2` (proving
cost). With the package installed they are also `ppml-healthcare info` and
`ppml-healthcare estimate`.

### Configuration: demo vs real-world

All speed- and security-relevant settings are fields of `SecurityProfile`,
and the base configuration file [`config/ppml.toml`](config/ppml.toml) uses
the same names: key sizes in bits (ML-KEM, ML-DSA, AES-GCM, MAYO), proof
mode, receipt kind, segment size, timeouts, request lifetime and rate limits.
Every field lists its preferred `demo:` and `real:` value. The file's values
equal `SecurityProfile.demo()`; the class defaults equal `.real()`.

The shipped **demo** profile runs the same pipeline as real use. Every request
gets a real RISC Zero proof, which the server verifies before decrypting
anything. Only the sizes differ:

| Setting | Demo | Real world |
| --- | --- | --- |
| `lrs_bits` | 0 (MAYO-TOY, insecure) | 192 (MAYO-3) or 256 |
| `proof_mode` | `prove` | `prove` |
| `receipt_kind` | `composite` (one segment) | `succinct` |
| `signature_bits` | 128 (ML-DSA-44) | 192 (ML-DSA-65) or 256 |
| `kem_bits` | 192 (ML-KEM-768) | 192 or 256 |
| `aead_bits` | 128 | 256 |
| `request_ttl_s` | 600 | longer than proving time |
| `prove_timeout_s` | 600 | 21600 |

There is also a debugging-only `proof_mode = "dev"`. It runs the guest
(so the relation is still checked) but returns an unproven placeholder
receipt, so it gives no security. A verifier in `prove` mode rejects those
receipts, and a native backend built with
`cargo build --release --features production` refuses dev mode entirely.

Settings are layered: built-in defaults (the real-world values), then the
config file (or `--config FILE` / `PPML_CONFIG=FILE`; `PPML_CONFIG=none`
skips it), then `PPML_<FIELD_NAME>` environment variables. For example:

```powershell
PPML_CONFIG=my-real.toml python demo.py
```

To see how much proving work a request needs without proving it, call
`ppml.estimate_proof_cost(profile, ring_size)` or run the `estimate` command;
it executes the guest once and reports cycles, segments and an approximate
proving time.

Configuration examples are in `.env.example`. The current package does not
load secret keys from configuration. Never commit or log cryptographic secret
keys.
