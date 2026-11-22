# Protocol flow, from start to end

This document walks through the whole lifecycle in order: setup, enrolment,
publishing, one request/response round trip, and ongoing operations. For each
step it says **who** acts, **which function** they call, **what is computed**
(down to the bytes that are hashed, signed or encrypted) and **what is
checked**. The step numbers match the output of `demo.py`.

Notation: `||` is concatenation, `u32(n)` / `u64(n)` are big-endian integers,
`H(x)` is SHA-256, `prefix` is `u32(len(P)) || P` with protocol ID
`P = "ppml-healthcare/msz-lrs/v2"`, and `{...}` is canonical JSON (sorted
keys, no spaces, binary as `{"$bytes": base64}`, UTC times with `Z`).

Contents:

- [Overview](#overview)
- [Phase 0: choose a profile](#phase-0-choose-a-profile)
- [Phase 1: registry setup](#phase-1-registry-setup)
- [Phase 2: hospital credentials and enrolment](#phase-2-hospital-credentials-and-enrolment)
- [Phase 3: server setup](#phase-3-server-setup)
- [Phase 4: publishing public material](#phase-4-publishing-public-material)
- [Phase 5: the hospital prepares a request](#phase-5-the-hospital-prepares-a-request)
- [Phase 6: the server validates and answers](#phase-6-the-server-validates-and-answers)
- [Phase 7: the hospital accepts the response](#phase-7-the-hospital-accepts-the-response)
- [Phase 8: ongoing operations](#phase-8-ongoing-operations)
- [Who knows what](#who-knows-what)
- [Reference: every encoding](#reference-every-encoding)

---

## Overview

```mermaid
sequenceDiagram
    autonumber
    participant R as Registry
    participant H as Hospital
    participant S as Server
    Note over R,S: Phase 0-1: profile, authority keys
    R->>R: generate_authority_keys, MembershipRegistry (epoch 0)
    Note over H,R: Phase 2: enrolment
    H->>H: generate_hospital_credentials -> (member_row, secret)
    H->>R: member_row
    R->>R: enroll_hospital -> signed epoch n
    Note over S: Phase 3: server setup
    S->>S: generate_server_keys, register_model
    R->>S: epoch n
    S->>S: update_epoch (verify signature)
    Note over H,S: Phase 4: publishing
    S->>H: server public keys, model catalogue
    R->>H: epoch n
    H->>H: HospitalClient (verify epoch)
    Note over H,S: Phase 5-7: one request
    H->>H: prepare_request: encrypt + zero-knowledge proof
    H->>S: RequestEnvelope
    S->>S: handle_request: 7 checks, decrypt, model, sign
    S->>H: ResponseEnvelope
    H->>H: handle_response: verify, decrypt
```

---

## Phase 0: choose a profile

**Everyone** constructs the same `SecurityProfile`, either in code
(`SecurityProfile.demo()` / `.real()`) or from `config/ppml.toml` with
`load_profile()`. It fixes the parameter sets (ML-KEM, ML-DSA, AES, MAYO),
proof mode, timeouts, request lifetime, size limits and rate limits. Objects
built with mismatching profiles refuse each other's keys.

`demo.py` step 0 also calls `check_backend(profile)` to make sure the native
prover runs and to print its version and guest image ID.

## Phase 1: registry setup

**Actor:** registry. **Calls:** `generate_authority_keys(profile)`,
`MembershipRegistry(profile, authority, store=...)`. *(demo step 1)*

1. An ML-DSA key pair is generated (`profile.signature_parameter_set`). The
   public key is the **authority key** that everyone will trust.
2. The registry publishes **epoch 0** with no members:
   - `record = {"epoch": 0, "issued_at": "<UTC>", "members": []}`
   - `registry_digest = hex(H(record))`
   - `signature = ML-DSA.Sign(authority_private, record, context="PPML-Healthcare-Epoch-v1")`
3. If a `store` is given, the state is saved; if the store already held state,
   it is loaded instead and every epoch signature is re-verified.

## Phase 2: hospital credentials and enrolment

**Actor:** each hospital, then the registry.
**Calls:** `generate_hospital_credentials(profile)`, then
`registry.enroll_hospital(member_row)`. *(demo step 2)*

### 2a. Credential generation (native backend, `keygen`)

1. Generate a MAYO key pair of the profile's parameter set (`pk`, `sk`).
2. Draw a random 32-byte **link secret** `x`.
3. Compute the **commitment** `c = H("MSZ-LRS/member-commit/v1" || prefix || x)`.
4. Output:
   - **member row** (public): `"MSZMEM01" || u32(len(pk)) || pk || c`
   - **credential secret** (private): `"MSZKEY01" || u32(len(sk)) || sk || x`

The hospital keeps the secret (optionally `export_credential(cred,
passphrase)` to a file) and sends **only the member row** to the registry.

### 2b. Enrolment (registry)

`enroll_hospital(row)`:

1. `validate_member_row(row)`: correct magic and lengths, and the key size
   matches the profile's MAYO parameter set.
2. Uniqueness: no current member has the same row, the same MAYO public key or
   the same commitment.
3. The ring is not full (`max_ring_size`, at most 32).
4. A new epoch `n + 1` is published with the members **sorted**, digested and
   signed exactly as in phase 1, and saved to the store.

Operators are responsible for enrolling exactly one row per real hospital.

## Phase 3: server setup

**Actor:** server. **Calls:** `generate_server_keys(profile)`,
`InferenceServer(profile, keys, authority_public_key)`,
`server.update_epoch(epoch)`, `server.register_model(...)`. *(demo steps 3-4)*

1. Generate an ML-KEM key pair (request decryption) and an ML-DSA key pair
   (response signing).
2. `update_epoch(epoch)` runs `verify_epoch`:
   - `registry_digest == hex(H(record))`
   - members are in sorted order
   - the ML-DSA signature verifies under the **authority key** (epoch context)
   - the epoch number is not older than the newest one already accepted.

   The server keeps the last 64 accepted epochs (needed for `RecentEpochs`).
3. `register_model(model_id, version, artifact_path, predictor, schema)`:
   - hashes the artifact file: `model_hash = hex(H(file bytes))`, and compares
     it with `expected_sha256` if given;
   - stores `ModelInfo(ModelDescriptor(id, version, model_hash), schema)` and
     the predictor function.

## Phase 4: publishing public material

**Actors:** server and registry publish; hospitals receive. *(demo steps 5-6)*

| Item | Producer | Encoding | Consumer check |
| --- | --- | --- | --- |
| Server public keys | `server.public_keys` | `encode_server_public_keys` | Parameter sets must match the hospital's profile; the keys themselves must come from a trusted channel |
| Model catalogue | `server.list_models()` | `encode_model_catalog` | Strict decoding; the hash will be re-checked by the server |
| Current epoch | `registry.current_epoch()` | `encode_epoch` | `verify_epoch` under the pinned authority key |
| Authority public key | `authority.public_key` | out of band | Pinned in configuration |

The hospital constructs `HospitalClient(profile, credential, server_keys,
authority_public_key, epoch)`, which runs `update_epoch(epoch)`:
`verify_epoch`, then checks that **its own member row is in the ring** and
that the ring has **at least 2 members** (a ring of 1 offers no anonymity).

## Phase 5: the hospital prepares a request

**Actor:** hospital. **Call:** `client.prepare_request(features, model)`.
*(demo step 7)*

| # | Step | Detail |
| --- | --- | --- |
| 5.1 | Validate features | `model.feature_schema.validate(features)`: exact names, finite numbers (not booleans), inside each range |
| 5.2 | Request metadata | `request_id = uuid4()`, `created_at = now (UTC)`, `expires_at = created_at + request_ttl_s` |
| 5.3 | Key encapsulation | `(kem_ciphertext, shared_secret) = ML-KEM.Encaps(server_kem_public_key)`, fresh every request |
| 5.4 | Key derivation | `aes_key = HKDF-SHA256(ikm=shared_secret, info={"protocol_version", "purpose": "request-aes-256-gcm", "request_id"}, length=aead_bits/8)` |
| 5.5 | Encrypt features | `nonce = random 12 bytes`; `ciphertext = AES-GCM(aes_key, nonce, plaintext={features}, aad={"epoch", "model", "protocol_version", "purpose": "encrypted-features", "request_id"})` |
| 5.6 | Correlation token | `response_association = random 32 bytes` |
| 5.7 | Request core | binary encoding of every field so far (see [reference](#request-core-the-bytes-the-proof-signs)), including the **ring digest** of the current epoch |
| 5.8 | Zero-knowledge proof | native `sign` (see below) returns the proof (RISC Zero receipt) and the link tag |
| 5.9 | Assemble | `RequestEnvelope(protocol_version, epoch, model, request_id, created_at, expires_at, kem_ciphertext, encrypted_features, lrs_proof, response_association, link_tag)` |
| 5.10 | Remember | `PendingRequest(request_id, protocol_version, model, aes_key, response_association)` goes into the pending store |

### 5.8 in detail: inside the prover (native `sign`)

**Host side** (`native/msz_lrs/src/main.rs`):

1. Parse and check the ring: canonical order, unique keys and commitments,
   2..32 members, one MAYO parameter set.
2. Find the hospital's position `i` by matching `commitment(x)`.
3. Compute the public values:
   - `ring_digest = H("MSZ-LRS/ring/v1" || prefix || u64(epoch) || u32(n) || for each member: u32(len(pk)) || pk || c)`
   - `request_digest = H("MSZ-LRS/request-core/v1" || prefix || u32(len(core)) || core)`
   - `scope_digest = H("MSZ-LRS/scope/v1" || prefix || u32(len(scope)) || scope)` with `scope = "ppml-healthcare/request-auth/v1"`
   - `link_tag = H("MSZ-LRS/link-tag/v1" || prefix || u64(epoch) || x)`
   - `auth = H("MSZ-LRS/auth-message/v1" || prefix || u64(epoch) || ring_digest || request_digest || scope_digest || link_tag)`
4. MAYO-sign `auth` with `sk`, giving `σ`.
5. Expand every member's MAYO public key (`P1 || P2` matrices) and compute
   `d_j = H(expanded key j as little-endian u32 words)` for each member `j`.
6. Run the guest in the RISC Zero zkVM with:
   - **public-to-be** inputs: epoch, ring, `ring_digest`, `request_digest`,
     `scope_digest`, `link_tag`, all `d_j`;
   - **private** inputs: `i`, `x`, `σ`, and the signer's expanded key.

**Guest side** (`native/msz_lrs/methods/guest/src/main.rs`) asserts, in order:

1. the ring is canonical and uses one MAYO parameter set;
2. `ring_digest` recomputes from the ring;
3. there is one `d_j` per member, and `i` is in range;
4. `commitment(x) == c_i` (the signer owns row `i`);
5. `link_tag == H(link-tag domain || epoch || x)`;
6. `H(supplied expanded key) == d_i` (SHA-256 is hardware-accelerated in RISC Zero);
7. `MAYO.Verify(pk_i, auth, σ)` using the supplied expansion.

It then commits the **public claim**:

```
PublicClaim { epoch, ring_digest, request_digest, scope_digest, link_tag,
              expanded_keys_digest = H("MSZ-LRS/expanded-keys/v1" || prefix ||
                                       ring_digest || u32(n) || d_0 || ... || d_{n-1}) }
```

The prover produces a receipt (composite or succinct, per profile), verifies
it locally, checks the claim, and returns it bincode-encoded as `lrs_proof`.
`i`, `x`, `σ` and the expanded key never appear in the receipt.

## Phase 6: the server validates and answers

**Actor:** server. **Call:** `server.handle_request(request)` (after
`decode_request(bytes, max_bytes=profile.max_request_bytes)` if it arrived
over a network). *(demo step 8)*

### 6.1 Pre-decryption checks (in this order)

| Stage | Check |
| --- | --- |
| `basic_format` | protocol version equals the profile's; proof, 32-byte link tag, correlation token and KEM ciphertext are present; the AES-GCM ciphertext is at least 16 bytes; canonical encoded size <= `max_request_bytes` |
| `epoch` | the epoch is one the server accepted, and the epoch policy allows it (default: newest only) |
| `model` | the model ID/version is registered and its descriptor (including hash) matches exactly |
| `freshness` | `created_at <= now + skew`; `now - created_at <= request_ttl_s + skew`; `expires_at > now`; `expires_at - created_at <= request_ttl_s` |
| `replay` | atomically claim `request_id`; reject if already claimed |
| `lrs_verification` | native `verify`: the receipt verifies for the guest image ID (dev receipts only if the profile is in dev mode), and its claim equals the server's own recomputation of epoch, `ring_digest` (from the server's ring), `request_digest` (from the request it received), `scope_digest`, the request's `link_tag`, and `expanded_keys_digest` (re-expanding every member key itself) |
| `rate_limit` | count earlier requests in the window whose signatures **link** (same tag, epoch, ring and scope); reject if `>= rate_limit_requests`, otherwise record this one |

The server never decrypts anything until all seven stages pass.

### 6.2 Decrypt and infer

1. Re-hash the model artifact; reject if it no longer matches the pinned hash.
2. `shared_secret = ML-KEM.Decaps(server_kem_private, kem_ciphertext)`.
3. Derive `aes_key` exactly as in step 5.4.
4. AES-GCM-decrypt the features with the same AAD as step 5.5. A wrong key
   (for example a request meant for another server) fails here.
5. Parse the plaintext strictly (no duplicate keys, no NaN) and validate it
   against the model's `FeatureSchema`; it must be the canonical encoding.
6. Call the predictor with a read-only view of the features; the result must
   be a finite number.

### 6.3 Build the response

1. `encrypted_prediction = AES-GCM(aes_key, new nonce, {"prediction": p}, aad={"model", "protocol_version", "purpose": "encrypted-prediction", "request_id", "response_association", "response_type": "prediction"})`.
2. `server_signature = ML-DSA.Sign(server_signing_private, {"encrypted_prediction", "model", "protocol_version", "request_id", "response_association", "response_type"}, context="PPML-Healthcare-Response-v1")`.
3. Check the encoded size is within `max_response_bytes` and return the
   `ResponseEnvelope`.

## Phase 7: the hospital accepts the response

**Actor:** hospital. **Call:** `client.handle_response(response)`.
*(demo step 9)*

1. Encoded size within `max_response_bytes`.
2. Verify `server_signature` with the server's published ML-DSA key over the
   same canonical fields as step 6.3.2.
3. Protocol version and response type are as expected.
4. Look up the pending request by `request_id`; its protocol version and model
   must match; `response_association` must equal the stored token (constant
   time).
5. AES-GCM-decrypt the prediction with the stored `aes_key` and the AAD of
   step 6.3.1; parse it strictly.
6. **Only now** remove the pending entry (atomically). Any earlier failure
   leaves it in place, so a forged response cannot destroy the real one.
7. Return the prediction.

*(demo step 10)* `client.my_link_tag()` recomputes the hospital's own tag, and
`server.link_tag_usage(tag)` shows how many requests the server has counted
for it in the current window, without the server knowing who it is.

## Phase 8: ongoing operations

| Event | Who | What happens |
| --- | --- | --- |
| New hospital | registry | `enroll_hospital` -> new signed epoch -> distribute to the server (`update_epoch`) and hospitals (`client.update_epoch`). Requests for the old epoch are then rejected (or accepted for `n` epochs with `RecentEpochs(n)`) |
| Hospital leaves or is compromised | registry | `revoke_hospital` -> new epoch without it; the revoked hospital cannot `update_epoch` to it |
| Key rotation | hospital + registry | new `generate_hospital_credentials`, then `rotate_hospital_key(old_row, new_row)` -> one new epoch |
| Server key rotation | server | `generate_server_keys`, new `InferenceServer`, republish `public_keys` |
| New model version | server | `register_model` with a new version; republish the catalogue |
| Housekeeping | server | call `expire_state()` periodically to prune replay claims and rate-limit entries |
| Persistence | all | `FileRegistryStore` / `export_state`; `export_credential`, `export_server_keys`, `export_authority_keys` (passphrase-encrypted) |
| Cancelled request | hospital | `cancel_request(request_id)` forgets the pending key |

Link tags are per epoch (`link_tag = H(... || epoch || x)`), so every
membership change also starts every hospital's rate-limit count afresh and
makes its future requests unlinkable to its past ones.

## Who knows what

| Value | Hospital | Registry | Server | Network |
| --- | --- | --- | --- | --- |
| Hospital MAYO secret key, link secret `x` | own only | no | no | no |
| Member rows (MAYO public keys, commitments) | yes (epoch) | yes | yes (epoch) | yes if published |
| Which member sent a request | own requests | no | **no** | **no** |
| Link tag of a request | yes | could compute only with `x` (it does not have it) | yes | yes |
| Features | own | no | yes (after decryption) | no |
| Prediction | yes | no | yes | no |
| Request AES key | yes (until response) | no | during the request | no |
| Server private keys | no | no | yes | no |
| Authority private key | no | yes | no | no |

## Reference: every encoding

### Member row and credential

```
member_row = "MSZMEM01" || u32(len(pk)) || pk || H("MSZ-LRS/member-commit/v1" || prefix || x)
credential = "MSZKEY01" || u32(len(sk)) || sk || x
```

Public-key sizes identify the MAYO set: MAYO-1 1420 B, MAYO-2 4368 B, MAYO-3
2986 B, MAYO-5 5554 B, MAYO-TOY 96 B.

### Request core (the bytes the proof signs)

```
"MSZ-LRS/request-core-encoding/v1"
|| u32(len(protocol_version)) || protocol_version
|| u64(epoch)
|| ring_digest                                  (32 bytes)
|| u32(len(request_id)) || request_id
|| u64(unix_seconds(created_at))
|| 0x00                                         if no expiry, else 0x01 || u64(unix_seconds(expires_at))
|| u32(len(model_id)) || model_id
|| u32(len(model_version)) || model_version
|| model_hash                                   (32 raw bytes)
|| u32(len(kem_ciphertext)) || kem_ciphertext
|| nonce                                        (12 bytes)
|| u32(len(ciphertext)) || ciphertext
|| u32(len(response_association)) || response_association
```

### Hashes inside the LRS

| Name | Definition |
| --- | --- |
| commitment | `H("MSZ-LRS/member-commit/v1" \|\| prefix \|\| x)` |
| link tag | `H("MSZ-LRS/link-tag/v1" \|\| prefix \|\| u64(epoch) \|\| x)` |
| ring digest | `H("MSZ-LRS/ring/v1" \|\| prefix \|\| u64(epoch) \|\| u32(n) \|\| (u32(len(pk_j)) \|\| pk_j \|\| c_j) for each j)` |
| request digest | `H("MSZ-LRS/request-core/v1" \|\| prefix \|\| u32(len(core)) \|\| core)` |
| scope digest | `H("MSZ-LRS/scope/v1" \|\| prefix \|\| u32(len(scope)) \|\| scope)` |
| auth message (MAYO-signed) | `H("MSZ-LRS/auth-message/v1" \|\| prefix \|\| u64(epoch) \|\| ring_digest \|\| request_digest \|\| scope_digest \|\| link_tag)` |
| expanded key digest | `H(P1 \|\| P2 limbs as little-endian u32 words)` per member |
| expanded keys digest | `H("MSZ-LRS/expanded-keys/v1" \|\| prefix \|\| ring_digest \|\| u32(n) \|\| d_0 \|\| ... )` |

### Canonical JSON values

| Use | Content |
| --- | --- |
| HKDF `info` | `{"protocol_version", "purpose": "request-aes-256-gcm", "request_id"}` |
| Feature AAD | `{"epoch", "model", "protocol_version", "purpose": "encrypted-features", "request_id"}` |
| Feature plaintext | `{feature_name: value, ...}` |
| Prediction AAD | `{"model", "protocol_version", "purpose": "encrypted-prediction", "request_id", "response_association", "response_type"}` |
| Prediction plaintext | `{"prediction": value}` |
| Response signature message | `{"encrypted_prediction", "model", "protocol_version", "request_id", "response_association", "response_type"}`, context `PPML-Healthcare-Response-v1` |
| Epoch record (digest and signature) | `{"epoch", "issued_at", "members"}`, context `PPML-Healthcare-Epoch-v1` |

Implementations: `src/ppml_healthcare/protocol/messages.py` (Python side),
`native/msz_lrs/core/src/lib.rs` (shared by the Rust host and the zkVM guest).
