# API reference

Everything below is importable from the top-level package:

```python
import ppml_healthcare as ppml
```

Names not exported from `ppml_healthcare` (for example anything under
`ppml_healthcare.protocol`) are internal and may change.

Conventions used throughout:

- Every actor takes a [`SecurityProfile`](#securityprofile) first. All
  parties must use profiles with the same key sizes.
- Keys, member rows and proofs are `bytes`. Times are timezone-aware UTC
  `datetime`s.
- Secret fields (`private_key`, `secret`, `aes_key`) are hidden from `repr`,
  so they do not leak into logs by accident.
- Objects that hold messages (`RequestEnvelope`, `MembershipEpoch`, ...) are
  immutable, validated dataclasses.
- Failures raise subclasses of [`PPMLHealthcareError`](#errors).

Contents:

1. [Profile and configuration](#1-profile-and-configuration)
2. [Membership registry](#2-membership-registry)
3. [Hospital](#3-hospital)
4. [Server](#4-server)
5. [Models and feature schemas](#5-models-and-feature-schemas)
6. [Wire format](#6-wire-format)
7. [Native backend diagnostics](#7-native-backend-diagnostics)
8. [Message types](#8-message-types)
9. [Errors](#9-errors)
10. [Extension points](#10-extension-points)
11. [Command-line tools](#11-command-line-tools)

---

## 1. Profile and configuration

### `SecurityProfile`

```python
ppml.SecurityProfile(
    kem_bits=192, signature_bits=192, aead_bits=256, lrs_bits=192,
    proof_mode="prove", receipt_kind="succinct", segment_po2=0,
    prove_timeout_s=21_600, verify_timeout_s=900, native_executable="",
    protocol_version="1.0", request_ttl_s=10_800, clock_skew_s=30,
    max_request_bytes=1_048_576, max_response_bytes=1_048_576,
    rate_limit_requests=60, rate_limit_window_s=60,
)
```

Immutable bundle of every parameter that trades speed for security. The
defaults are the real-world profile. Invalid values raise
`SchemaValidationError` at construction.

| Field | Allowed values | Meaning |
| --- | --- | --- |
| `kem_bits` | 192, 256 | ML-KEM-768 or ML-KEM-1024 for request key exchange |
| `signature_bits` | 128, 192, 256 | ML-DSA-44 / 65 / 87 for server responses and registry epochs |
| `aead_bits` | 128, 256 | AES-GCM key length |
| `lrs_bits` | 0, 128, 192, 256 | MAYO-TOY (insecure demo size) / MAYO-2 / MAYO-3 / MAYO-5 |
| `proof_mode` | `"prove"`, `"dev"` | `dev` runs the guest without producing a proof (debugging only; refused by production builds) |
| `receipt_kind` | `"succinct"`, `"composite"` | succinct is constant-size (~250 KB) but slower to produce |
| `segment_po2` | 0 or 14..22 | proof segment size as a power of two; 0 = RISC Zero default (20) |
| `prove_timeout_s` | >= 1 | subprocess timeout for proof generation and estimates |
| `verify_timeout_s` | >= 1 | subprocess timeout for key generation, verification, info |
| `native_executable` | path or `""` | prover binary; `""` = `native/msz_lrs/target/release/ppml-msz-lrs` |
| `protocol_version` | 1..32 chars | must match between hospital and server |
| `request_ttl_s` | >= 1 | request lifetime; client sets `expires_at`, server enforces maximum age |
| `clock_skew_s` | >= 0 | tolerated clock difference between hospital and server |
| `max_request_bytes`, `max_response_bytes` | >= 1 | encoded size limits |
| `rate_limit_requests`, `rate_limit_window_s` | >= 1 | requests per link tag per sliding window |

**Class methods and properties**

| Member | Returns | Description |
| --- | --- | --- |
| `SecurityProfile.real()` | `SecurityProfile` | Real-world preset (same as the defaults): MAYO-3, ML-DSA-65, ML-KEM-768, AES-256, succinct proofs |
| `SecurityProfile.demo()` | `SecurityProfile` | Fast proof-of-concept preset: MAYO-TOY, ML-DSA-44, AES-128, composite proofs, 600 s TTL. Still generates real proofs |
| `profile.with_overrides(**changes)` | `SecurityProfile` | Copy with fields changed (re-validated); unknown field names raise `SchemaValidationError` |
| `profile.kem_parameter_set` | `str` | e.g. `"ML-KEM-768"` |
| `profile.signature_parameter_set` | `str` | e.g. `"ML-DSA-65"` |
| `profile.mayo_parameter_set` | `str` | e.g. `"MAYO-3"`, `"MAYO-TOY"` |
| `profile.insecure_key_sizes` | `bool` | True for MAYO-TOY |
| `profile.simulated_proofs` | `bool` | True for `proof_mode="dev"` |
| `profile.warnings()` | `tuple[str, ...]` | Human-readable warnings for settings below the real-world profile |
| `profile.describe()` | `str` | Two-line summary plus warnings |

```python
profile = ppml.SecurityProfile.real().with_overrides(lrs_bits=256, kem_bits=256)
print(profile.describe())
```

### `load_profile(path=None, env=None) -> SecurityProfile`

Builds a profile in three layers, later winning:

1. `SecurityProfile` defaults (real-world values);
2. the TOML file at `path`, else the file named by the `PPML_CONFIG`
   environment variable, else `config/ppml.toml` if it exists
   (`PPML_CONFIG=none` skips the file);
3. environment variables named `PPML_<FIELD_NAME>` (e.g. `PPML_LRS_BITS=192`).

TOML section names are only grouping; every key must be a profile field.
Unknown keys, unreadable files, invalid TOML and invalid values raise
`SchemaValidationError`.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `str \| PathLike \| None` | `None` | Config file; overrides `PPML_CONFIG` |
| `env` | `Mapping[str, str] \| None` | `os.environ` | Environment to read overrides from |

---

## 2. Membership registry

The registry is the trusted authority that decides who is in the ring. Every
change publishes a new immutable [`MembershipEpoch`](#membershipepoch), signed
with the registry's ML-DSA authority key.

### `generate_authority_keys(profile) -> AuthorityKeys`

Creates the registry's epoch-signing key pair with
`profile.signature_parameter_set`.

### `AuthorityKeys`

| Field | Type | Description |
| --- | --- | --- |
| `parameter_set` | `str` | ML-DSA parameter set |
| `public_key` | `bytes` | Publish to every hospital and server |
| `private_key` | `bytes` | Keep secret (hidden from `repr`) |

### `export_authority_keys(keys, passphrase) -> bytes` / `import_authority_keys(blob, passphrase) -> AuthorityKeys`

Passphrase-encrypted storage of the authority keys (scrypt + AES-256-GCM,
bound to the purpose `registry-authority`). The passphrase must have at least
8 characters. A wrong passphrase, corrupted blob or blob of another purpose
raises `KeystoreError`.

### `MembershipRegistry`

```python
ppml.MembershipRegistry(
    profile, authority_keys, *,
    store=None, max_ring_size=32, member_policy=None,
)
```

| Parameter | Description |
| --- | --- |
| `profile` | Security profile; its signature size must match `authority_keys` |
| `authority_keys` | From `generate_authority_keys` or `import_authority_keys` |
| `store` | Optional [`RegistryStore`](#registrystore). If it holds state, that state is loaded (every epoch signature is re-verified); otherwise epoch 0 (empty ring) is published. Every change is saved |
| `max_ring_size` | 2..32; the LRS proof supports at most 32 members |
| `member_policy` | Rules for member rows; default is MAYO rows of `profile.mayo_parameter_set`. See [extension points](#10-extension-points) |

Raises `SchemaValidationError` if the keys do not match the profile or
`max_ring_size` is out of range. Thread-safe.

| Method | Returns | Description | Errors |
| --- | --- | --- | --- |
| `authority_public_key` (property) | `bytes` | The key that signs epochs | |
| `validate_member_row(row)` | `None` | Checks a row's format and MAYO parameter set without enrolling it | `SchemaValidationError` |
| `enroll_hospital(row)` | `MembershipEpoch` | Admits a hospital's public member row and publishes a new epoch | `SchemaValidationError` (bad row), `RegistryConflictError` (already enrolled, same key or same commitment, or ring full) |
| `revoke_hospital(row)` | `MembershipEpoch` | Removes a member; publishes a new epoch without it | `UnknownMemberError` |
| `rotate_hospital_key(old_row, new_row)` | `MembershipEpoch` | Replaces a member's row in one new epoch | `SchemaValidationError`, `UnknownMemberError`, `RegistryConflictError` |
| `current_epoch()` | `MembershipEpoch` | Latest signed epoch | |
| `get_epoch(number)` | `MembershipEpoch \| None` | A historical epoch | |
| `list_members(epoch=None)` | `tuple[bytes, ...]` | Member rows of an epoch (default: current) in canonical order | `RegistryError` (unknown epoch) |
| `ring_digest(epoch=None)` | `bytes` (32) | Digest the LRS proofs of that epoch bind to | `RegistryError`, `SchemaValidationError` (fewer than 2 members) |
| `export_state()` | `bytes` | JSON with the authority public key and every signed epoch (public data, no private keys) | |
| `MembershipRegistry.import_state(state, profile, authority_keys, *, store=None, max_ring_size=32, member_policy=None)` (class method) | `MembershipRegistry` | Restores a registry, re-verifying every epoch signature; saves to `store` if given | `RegistryError` (other authority, bad format), `UntrustedEpochError` |

```python
authority = ppml.generate_authority_keys(profile)
registry = ppml.MembershipRegistry(profile, authority,
                                   store=ppml.FileRegistryStore("registry.json"))
epoch = registry.enroll_hospital(hospital_row)
```

### `verify_epoch(epoch, authority_public_key, profile) -> MembershipEpoch`

Returns `epoch` unchanged if it is authentic, otherwise raises
`UntrustedEpochError`. It checks that:

1. `registry_digest` equals SHA-256 of the epoch's canonical content;
2. the members are in canonical (sorted) order;
3. `signature` is a valid ML-DSA signature by `authority_public_key` over
   that content (with a dedicated epoch-signing context).

`HospitalClient` and `InferenceServer` call it automatically; call it
yourself when relaying epochs.

### `RegistryStore`

Protocol for persisting registry state:

```python
class RegistryStore(Protocol):
    def load(self) -> bytes | None: ...   # None = no saved state yet
    def save(self, state: bytes) -> None: ...
```

### `FileRegistryStore(path)`

Stores the state in one JSON file. `save` writes a temporary file and
atomically replaces the target.

---

## 3. Hospital

### `generate_hospital_credentials(profile, *, lrs=None) -> HospitalCredential`

Creates a MAYO key pair of `profile.lrs_bits` strength plus a random 32-byte
link secret, using the native backend (or `lrs`, see
[extension points](#10-extension-points)). Raises `BackendUnavailableError`
if the prover is not built.

### `HospitalCredential`

| Field | Type | Description |
| --- | --- | --- |
| `parameter_set` | `str` | MAYO parameter set, e.g. `"MAYO-3"` |
| `member_row` | `bytes` | **Public.** MAYO public key plus a SHA-256 commitment to the link secret. Give this to the registry |
| `secret` | `bytes` | **Secret.** MAYO signing key plus link secret. Never leaves the hospital (hidden from `repr`) |

### `export_credential(credential, passphrase) -> bytes` / `import_credential(blob, passphrase) -> HospitalCredential`

Passphrase-encrypted credential storage (purpose `hospital-credential`).
Raises `KeystoreError` on a wrong passphrase, corrupted or wrong-purpose blob,
or a passphrase shorter than 8 characters.

### `HospitalClient`

```python
ppml.HospitalClient(
    profile, credential, server_keys, registry_public_key, epoch, *,
    lrs=None, pending_store=None, now=None,
)
```

| Parameter | Description |
| --- | --- |
| `profile` | Must match the server's and registry's key sizes; its MAYO set must match the credential |
| `credential` | This hospital's `HospitalCredential` |
| `server_keys` | The server's published [`ServerPublicKeys`](#serverpublickeys) |
| `registry_public_key` | The registry's authority key; every epoch must be signed by it |
| `epoch` | The current `MembershipEpoch`; verified like `update_epoch` |
| `lrs` | LRS backend; default: native MAYO backend for `profile` |
| `pending_store` | Where per-request keys wait for responses; default in-memory |
| `now` | Clock returning UTC `datetime`, for testing |

Raises `SchemaValidationError` if the profile, credential and server keys do
not agree, and anything `update_epoch` raises.

| Method | Returns | Description | Errors |
| --- | --- | --- | --- |
| `epoch` (property) | `MembershipEpoch` | The epoch requests are made for | |
| `update_epoch(epoch)` | `None` | Switches to a newer epoch after verifying the registry signature, that this hospital is a member and that the ring has at least 2 members | `UntrustedEpochError`, `ProtocolRejectedError` (not a member, ring too small, older epoch) |
| `prepare_request(features, model)` | `RequestEnvelope` | Validates `features` against `model.feature_schema`, encrypts them to the server, generates the zero-knowledge LRS proof and stores the request key as pending. **This is the slow step** (it runs the prover) | `SchemaValidationError` (bad features or model), `BackendError` (prover failure or timeout) |
| `handle_response(response)` | `float \| int` | Verifies the server's signature, protocol version, response type, matching pending request, model and correlation token, decrypts the prediction, then consumes the pending state. A forged or corrupted response does **not** consume it | `ProtocolRejectedError` |
| `my_link_tag()` | `bytes` (32) | The link tag all of this hospital's requests carry in the current epoch (to track its own quota) | |
| `pending_requests()` | `tuple[str, ...]` | IDs of requests waiting for a response | |
| `cancel_request(request_id)` | `bool` | Forgets a pending request and its key; True if it existed | |
| `estimate_request_cost(*, cycles_per_second=2600.0)` | [`ProofCost`](#proofcost) | Runs the guest once without proving, for this credential and ring | `BackendError` |

`features` is a mapping of feature name to number, exactly the names in the
model's schema. `model` is a [`ModelInfo`](#modelinfo) from the server's
catalogue.

```python
client = ppml.HospitalClient(profile, credential, server_public_keys,
                             registry_public_key, epoch)
request = client.prepare_request({"age_years": 42, "systolic_bp": 120,
                                  "diastolic_bp": 80, "bmi": 24.5}, model)
prediction = client.handle_response(response)
```

---

## 4. Server

### `generate_server_keys(profile) -> ServerKeys`

Creates an ML-KEM key pair (`kem_bits`) for request encryption and an ML-DSA
key pair (`signature_bits`) for response signing.

### `ServerKeys`

| Field | Description |
| --- | --- |
| `kem_parameter_set`, `kem_public_key`, `kem_private_key` | ML-KEM keys (private key hidden from `repr`) |
| `signature_parameter_set`, `signature_public_key`, `signature_private_key` | ML-DSA keys (private key hidden from `repr`) |
| `public_bundle()` | Returns the [`ServerPublicKeys`](#serverpublickeys) to publish |

### `export_server_keys(keys, passphrase) -> bytes` / `import_server_keys(blob, passphrase) -> ServerKeys`

Passphrase-encrypted storage of both key pairs (purpose `server-keys`).
Raises `KeystoreError` on failure.

### `InferenceServer`

```python
ppml.InferenceServer(
    profile, keys, registry_public_key, *,
    lrs=None, replay_store=None, rate_limiter=None,
    epoch_policy=None, observer=None, now=None,
)
```

| Parameter | Description |
| --- | --- |
| `profile` | Must match `keys` (`SchemaValidationError` otherwise) |
| `keys` | This server's `ServerKeys` |
| `registry_public_key` | Every epoch passed to `update_epoch` must be signed by it |
| `lrs` | LRS backend; default: native MAYO backend for `profile` |
| `replay_store` | [`ReplayStore`](#10-extension-points); default in-memory, retaining IDs for `request_ttl_s + clock_skew_s + 60` s |
| `rate_limiter` | [`AnonymousRateLimiter`](#10-extension-points); default in-memory sliding window of `rate_limit_window_s` |
| `epoch_policy` | `LatestEpochOnly()` (default) or `RecentEpochs(n)` |
| `observer` | Receives `on_stage_complete(stage, request_id)` after each validation stage (monitoring/tests) |
| `now` | Clock returning UTC `datetime`, for testing |

| Method | Returns | Description | Errors |
| --- | --- | --- | --- |
| `public_keys` (property) | `ServerPublicKeys` | Publish to hospitals | |
| `update_epoch(epoch)` | `None` | Accepts a registry-signed epoch; keeps the last 64 for the epoch policy | `UntrustedEpochError`, `ProtocolRejectedError` (older than the newest accepted) |
| `current_epoch` (property) | `MembershipEpoch \| None` | Newest accepted epoch | |
| `register_model(model_id, version, artifact_path, predictor, feature_schema, *, expected_sha256=None)` | [`ModelInfo`](#modelinfo) | Hashes the artifact file and pins its SHA-256 (optionally checking `expected_sha256`). Re-registering identical data is a no-op | `ModelArtifactMismatchError`, `RegistryConflictError` (same ID/version, different data), `RegistryError` (missing file) |
| `list_models()` | `tuple[ModelInfo, ...]` | The catalogue to publish to hospitals | |
| `set_rate_limit(limit)` | `None` | Requests allowed per link tag per window | `SchemaValidationError` |
| `validate_request(request)` | `None` | Runs every pre-decryption check without decrypting. **Consumes** the request ID and a rate-limit slot, so do not call it before `handle_request` on the same request | `ProtocolRejectedError` |
| `handle_request(request)` | `ResponseEnvelope` | Full pipeline: validate, re-check the model artifact, decapsulate, decrypt, validate features, run the predictor, encrypt and sign the response | `ProtocolRejectedError` |
| `link_tag_usage(link_tag)` | `int` | Requests the hospital behind `link_tag` made in the current window (current epoch) | |
| `expire_state(now=None)` | `dict[str, int]` | Prunes expired replay claims and rate-limit entries; returns `{"replay_claims": n, "rate_limit_entries": m}`. Call periodically | |

Validation order inside `handle_request` (cheap checks first):

| Stage | Rejected when |
| --- | --- |
| `basic_format` | wrong protocol version, missing proof / link tag / correlation token / KEM ciphertext, ciphertext shorter than a GCM tag, encoded size above `max_request_bytes` |
| `epoch` | the epoch is unknown or not accepted by the epoch policy |
| `model` | the model ID/version is not registered or its descriptor (hash) differs |
| `freshness` | created in the future (beyond skew), older than `request_ttl_s` + skew, past `expires_at`, or a validity window longer than `request_ttl_s` |
| `replay` | the request ID was already claimed |
| `lrs_verification` | the proof does not verify for this ring, request core and link tag |
| `rate_limit` | the link tag already used `rate_limit_requests` in the window |

Then: artifact integrity, key establishment, AES-GCM authentication,
feature-schema validation, predictor errors and non-finite predictions all
raise `ProtocolRejectedError` as well.

### `LatestEpochOnly()` / `RecentEpochs(count)`

Epoch policies. `LatestEpochOnly` accepts only the newest epoch (revocation
takes effect immediately). `RecentEpochs(count)` accepts the newest `count`
epochs, a grace window for requests whose proof took longer than an epoch
change, at the cost of a revoked hospital staying usable for up to `count - 1`
more epochs.

---

## 5. Models and feature schemas

### `FeatureSpec(name, minimum, maximum)`

One numeric input. `name` is lowercase snake_case (up to 64 characters);
bounds are finite, inclusive and `minimum <= maximum`.

### `FeatureSchema(features)`

A tuple of uniquely named `FeatureSpec`s.

| Member | Description |
| --- | --- |
| `names` | `frozenset` of feature names |
| `validate(values)` | Returns the values as a `dict` if the names match **exactly** and every value is a finite number (not `bool`) within range; else raises `SchemaValidationError` |

### `ModelInfo(descriptor, feature_schema)`

What a server publishes per model: a `ModelDescriptor(model_id,
model_version, model_hash)` with the artifact's SHA-256, and its
`FeatureSchema`.

### `Predictor`

Any callable `features -> number`. It receives a read-only mapping of
validated features and must return a finite `int` or `float`; anything else
(including an exception) becomes `ProtocolRejectedError("model predictor
failed")` without leaking details to the client.

### Toy model

| Name | Description |
| --- | --- |
| `TOY_RISK_MODEL_ID` | `"toy-risk"` |
| `TOY_RISK_SCHEMA` | `age_years` 0..120, `systolic_bp` 40..300, `diastolic_bp` 20..200, `bmi` 5..100 |
| `toy_risk_predictor(features)` | Weighted normalised sum in [0, 1]. A workflow demo with no clinical meaning |

---

## 6. Wire format

Transport-neutral encoding for any channel (HTTP, gRPC, a queue, files).
Encoding is canonical JSON: sorted keys, binary fields as
`{"$bytes": "<base64>"}`, timestamps as UTC ISO-8601 with a `Z` suffix.

Decoding is strict: input larger than `max_bytes`, invalid UTF-8 or JSON,
missing or extra fields, wrong types, invalid base64 and non-UTC timestamps
raise `SchemaValidationError` before any cryptography runs. Decoding does
**not** authenticate anything; signatures and proofs are checked by the
receiving actor.

| Encode | Decode | Typical sender -> receiver |
| --- | --- | --- |
| `encode_request(request)` | `decode_request(data, *, max_bytes=16 MiB)` | hospital -> server (pass `profile.max_request_bytes`) |
| `encode_response(response)` | `decode_response(data, *, max_bytes=16 MiB)` | server -> hospital (pass `profile.max_response_bytes`) |
| `encode_epoch(epoch)` | `decode_epoch(data, *, max_bytes=16 MiB)` | registry -> hospitals and server |
| `encode_model_catalog(models)` | `decode_model_catalog(data, *, max_bytes=16 MiB)` | server -> hospitals |
| `encode_server_public_keys(keys)` | `decode_server_public_keys(data, *, max_bytes=16 MiB)` | server -> hospitals |

```python
data = ppml.encode_request(request)
request = ppml.decode_request(data, max_bytes=profile.max_request_bytes)
```

---

## 7. Native backend diagnostics

### `check_backend(profile) -> BackendInfo`

Never raises for a missing or broken backend; reports it instead.

| `BackendInfo` field | Description |
| --- | --- |
| `available` | True if the prover ran |
| `executable` | Resolved binary path, or `None` |
| `version` | Native crate version |
| `image_id` | RISC Zero guest image ID (identifies the exact proved program) |
| `production_build` | True if built with `--features production` (dev mode compiled out) |
| `error` | Reason when unavailable |

### `estimate_proof_cost(profile, ring_size=2, *, cycles_per_second=2600.0) -> ProofCost`

Generates `ring_size` throwaway credentials, runs the guest once without
proving, and reports the work. `ring_size` must be 2..32. Raises
`BackendUnavailableError` / `BackendError`.

### `ProofCost`

| Field | Description |
| --- | --- |
| `segments` | Proof segments |
| `user_cycles` | Guest instructions executed |
| `padded_cycles` | Cycles actually proved (segments are padded to powers of two) |
| `estimated_seconds` | `padded_cycles / cycles_per_second`; calibrate `cycles_per_second` for your machine |

---

## 8. Message types

### `MembershipEpoch`

| Field | Type | Description |
| --- | --- | --- |
| `epoch` | `int` | Increases by one on every membership change |
| `issued_at` | `datetime` | UTC issue time |
| `members` | `tuple[bytes, ...]` | Member rows, sorted |
| `registry_digest` | `str` | Lowercase hex SHA-256 of the canonical epoch content |
| `signature` | `bytes` | Registry ML-DSA signature over the same content |

### `ServerPublicKeys`

`kem_parameter_set`, `kem_public_key`, `signature_parameter_set`,
`signature_public_key`.

### `RequestEnvelope`

| Field | Description |
| --- | --- |
| `protocol_version` | Must equal the server's profile |
| `epoch` | Epoch the proof was made for |
| `model` | `ModelDescriptor` (ID, version, artifact hash) |
| `request_id` | Random UUID4 (canonical text) |
| `created_at`, `expires_at` | UTC timestamps; `expires_at = created_at + request_ttl_s` |
| `kem_ciphertext` | ML-KEM encapsulation to the server |
| `encrypted_features` | `EncryptedPayload(nonce, ciphertext)`, AES-GCM |
| `lrs_proof` | The serialized RISC Zero receipt |
| `response_association` | Random 32-byte correlation token |
| `link_tag` | 32-byte link tag (public) |

### `ResponseEnvelope`

| Field | Description |
| --- | --- |
| `protocol_version`, `request_id`, `model` | Copied from the request |
| `response_type` | `"prediction"` |
| `encrypted_prediction` | AES-GCM under the request key |
| `response_association` | Copied from the request |
| `server_signature` | ML-DSA signature over all other fields |

Exact byte-level contents of every signed and encrypted value are in
[FLOW.md](FLOW.md).

---

## 9. Errors

```
PPMLHealthcareError
├── SchemaValidationError (also ValueError)   bad parameter or malformed data
├── ProtocolRejectedError                     a message failed a check
│   └── UntrustedEpochError                   epoch not signed by the registry
├── BackendError                              native prover failed or timed out
│   └── BackendUnavailableError               prover binary missing or cannot start
├── KeystoreError                             wrong passphrase / bad key blob
└── RegistryError
    ├── RegistryConflictError                 duplicate member or model, ring full
    ├── UnknownMemberError                    revoking/rotating a non-member
    └── ModelArtifactMismatchError            artifact hash differs from expected
```

Rejection messages are deliberately generic; they never include feature
values, keys or the native backend's file paths.

---

## 10. Extension points

Every piece of state can be replaced, for example with shared stores for a
multi-worker deployment. Pass implementations of these protocols as keyword
arguments.

| Protocol | Methods | Used by | Default |
| --- | --- | --- | --- |
| `RegistryStore` | `load() -> bytes \| None`, `save(state)` | `MembershipRegistry(store=)` | none (in memory) |
| `MemberRowPolicy` (`ppml_healthcare.registry`) | `validate(row)`, `unique_keys(row)`, `ring_digest(ring, epoch)` | `MembershipRegistry(member_policy=)` | `MayoMemberPolicy` |
| `ReplayStore` (`ppml_healthcare.protocol.replay`) | `claim(request_id) -> bool` (atomic), `expire_before(cutoff) -> int` | `InferenceServer(replay_store=)` | `InMemoryReplayStore` |
| `AnonymousRateLimiter` (`ppml_healthcare.protocol.rate_limit`) | `accept(sig, scope, limit)`, `usage(sig, scope)`, `prune()` | `InferenceServer(rate_limiter=)` | `InMemoryLinkabilityRateLimiter` |
| `PendingRequestStore` (`ppml_healthcare.hospital`) | `put`, `get`, `remove`, `ids` | `HospitalClient(pending_store=)` | `InMemoryPendingRequestStore` |
| `EpochPolicy` (`ppml_healthcare.protocol.validation`) | `accepts(presented, latest) -> bool` | `InferenceServer(epoch_policy=)` | `LatestEpochOnly` |
| `LRSAdapter` (`ppml_healthcare.crypto.lrs`) | `generate_keypair`, `ring_digest`, `validate_member_row`, `link_tag`, `sign`, `verify`, `link` | `lrs=` on hospital and server | `MayoScopedZKLRSAdapter` |

A replacement `ReplayStore.claim` must be atomic across workers (for example
Redis `SET NX` with an expiry), otherwise two workers could both accept the
same request.

---

## 11. Command-line tools

| Command | Description |
| --- | --- |
| `python demo.py` | Full registry -> hospital -> server demo, printing every step (see the README) |
| `python -m ppml_healthcare.app info` (or `ppml-healthcare info`) | Profile summary and prover status; exit code 2 if the prover is unavailable |
| `python -m ppml_healthcare.app estimate [--ring-size N]` | Proving cost for the configured profile |
| `--config FILE` (before the command) | Use another config file |
