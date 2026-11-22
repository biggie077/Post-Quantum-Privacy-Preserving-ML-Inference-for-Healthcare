# Security: threat model, attacks and defences

This document lists what the system protects, who is trusted, every attack we
considered, how each is stopped (with the exact check that stops it), and what
is **not** protected. It describes the code as it is; where a defence depends
on how you deploy the library, that is stated.

> Research prototype: no formal proof of security and no independent audit.
> Treat every "protected" below as "designed and tested to be protected".

Contents:

1. [Security goals](#1-security-goals)
2. [Actors and trust assumptions](#2-actors-and-trust-assumptions)
3. [What an observer can see](#3-what-an-observer-can-see)
4. [Attack catalogue (summary)](#4-attack-catalogue-summary)
5. [Attacks in detail](#5-attacks-in-detail)
6. [Known limitations and open risks](#6-known-limitations-and-open-risks)
7. [Deployment hardening checklist](#7-deployment-hardening-checklist)

---

## 1. Security goals

| Goal | Meaning | Mechanism |
| --- | --- | --- |
| **Authorisation** | Only enrolled hospitals can get predictions | Zero-knowledge proof of ring membership (MAYO signature + link-secret commitment) |
| **Anonymity** | The server cannot tell *which* hospital sent a request | The proof hides the ring position, the MAYO signature and the link secret |
| **Linkability** | The server can tell that two requests in the same epoch came from the same hospital, to rate-limit it | Link tag = `SHA-256("MSZ-LRS/link-tag/v1", protocol, epoch, link_secret)`, proved correct inside the zkVM |
| **Confidentiality** | Only the server can read the features; only the hospital and server can read the prediction | ML-KEM + HKDF + AES-GCM, fresh key per request |
| **Integrity** | No field of a request or response can be changed undetected | Proof binds the whole request; AES-GCM AAD; ML-DSA response signature |
| **Freshness / no replay** | A captured request or response cannot be used again | Request IDs claimed once, timestamps, pending-state consumption |
| **Membership integrity** | Nobody but the registry can change the ring | ML-DSA-signed epochs, verified by hospitals and server |
| **Model integrity** | Requests run on exactly the model the hospital asked for | Artifact SHA-256 pinned, bound into the proof, re-checked per request |
| **Post-quantum security** | Resist an attacker with a quantum computer | ML-KEM, ML-DSA, MAYO, SHA-256, AES-256, hash-based STARK proofs |

Non-goals (by design): hiding the features from the server (the server
decrypts them to run the model), proving the server computed the prediction
correctly, and network-level anonymity (IP addresses, timing).

## 2. Actors and trust assumptions

| Actor | Trusted for | Not trusted for |
| --- | --- | --- |
| **Membership registry** | Admitting only real hospitals, one key per hospital; keeping its authority key secret | Nothing else; it never sees requests |
| **Hospital** | Its own data and credential | Other hospitals' identity; a hospital may try to exceed its quota or impersonate others |
| **Server** | Running the registered model honestly, protecting its keys | Learning hospital identities (it must not be able to) |
| **Network** | Nothing | Fully adversarial: can read, drop, reorder, replay, modify and inject |

Further assumptions:

- The registry's **authority public key** and the server's **public keys**
  reach hospitals through an authentic channel (for example pinned in
  configuration or distributed with a signed release). The library verifies
  everything *signed by* those keys, but cannot authenticate the keys
  themselves.
- The cryptographic primitives (ML-KEM, ML-DSA, MAYO, SHA-256, AES-GCM,
  HKDF, scrypt) and the RISC Zero proof system are secure, and RISC Zero
  receipts are zero-knowledge as designed.
- Clocks are synchronised within `clock_skew_s`.

## 3. What an observer can see

A passive network observer sees every request and response in transit. The
server sees the same, plus the decrypted features and prediction.

| Field | Visible to observer | Visible to server | Reveals |
| --- | --- | --- | --- |
| `epoch`, `protocol_version`, `model` descriptor | yes | yes | which model and ring were used |
| `request_id`, `created_at`, `expires_at` | yes | yes | timing |
| `link_tag` | yes | yes | which requests (in this epoch) share a sender, **not** who it is |
| `response_association` | yes | yes | nothing (random correlation token) |
| `kem_ciphertext`, `encrypted_features` | ciphertext only | **plaintext features** | features only to the server |
| `lrs_proof` | yes | yes | that some ring member signed this request; nothing about which |
| `encrypted_prediction` | ciphertext only | plaintext (it created it) | |
| message sizes | yes | yes | proof size depends on the parameter set, not on the signer |

Because the link tag is public, a network observer can count requests per
anonymous sender just like the server. It still cannot identify the sender.

## 4. Attack catalogue (summary)

| # | Attack | Status | Main defence |
| --- | --- | --- | --- |
| A1 | Eavesdropping on features or predictions | Protected | ML-KEM + AES-GCM, fresh key per request |
| A2 | Replaying a captured request | Protected | Request ID claimed once + freshness window |
| A3 | Replaying a captured response | Protected | Pending state consumed once; response bound to request ID and token |
| A4 | Relay / forwarding / front-running a request | Protected (no gain) | Attacker cannot read the response; replay check stops the duplicate |
| A5 | Tampering with any request field | Protected | Proof binds the request core; AES-GCM AAD; link tag bound in the proof |
| A6 | Moving a proof to a different request, ring, epoch or server | Protected | Request digest, ring digest, epoch, scope bound in the proof; KEM binds the server |
| A7 | Tampering with or forging a response | Protected | ML-DSA signature over every response field + AES-GCM |
| A8 | Impersonation by a non-member | Protected | Proof needs the link secret and a MAYO signature of an enrolled key |
| A9 | Forging or editing the ring (epoch) | Protected | ML-DSA-signed epochs, verified on receipt |
| A10 | Rolling back to an older epoch / using a revoked key | Protected | No older epochs accepted; `LatestEpochOnly` policy |
| A11 | Swapping the model or its artifact | Protected | Artifact hash in the request, bound by the proof, re-hashed per request |
| A12 | Downgrade (dev proofs, weaker keys, other version) | Protected | Mode/profile/version checks; production build |
| A13 | Malformed or oversized input | Protected | Strict decoding, size limits, canonical encodings |
| A14 | De-anonymising a hospital from the proof | Protected (assumes ZK) | Witness never leaves the zkVM; only the public claim is revealed |
| A15 | De-anonymising by traffic analysis or a tiny ring | **Partly** | Ring size and registry honesty; network anonymity out of scope |
| A16 | Rate-limit evasion | **Partly** | One tag per hospital per epoch; relies on the registry enforcing one key per hospital |
| A17 | Denial of service | **Partly** | Cheap checks first; see the replay-store exhaustion limitation |
| A18 | Key theft (hospital, server, registry) | **Partly** | Encrypted key export; no forward secrecy for server KEM keys |
| A19 | Malicious server returns wrong predictions | **Not protected** | Signed but not verifiable; out of scope |
| A20 | Side channels | **Not evaluated** | Constant-time comparisons in Python; native code not audited |

## 5. Attacks in detail

### A1. Eavesdropping on features or predictions

**Attack.** A network observer captures requests and responses to read
patient features or predictions.

**Defence.**
- For each request the hospital performs a **fresh ML-KEM encapsulation** to
  the server's public key (`HospitalClient.prepare_request`), so every request
  has a new shared secret.
- The AES key is derived with HKDF-SHA-256 using a context that includes the
  protocol version and request ID, so keys are never reused across requests.
- Features are encrypted with AES-GCM using a random 96-bit nonce; the
  prediction is encrypted under the same request key with a new nonce.
- Only the holder of the server's ML-KEM private key can decapsulate.

**Residual risk.** No forward secrecy for the server's static KEM key (see
A18). The *server* sees the features by design.

### A2. Replaying a captured request

**Attack.** An attacker resends a valid request, to repeat an inference,
burn the hospital's rate-limit quota, or trigger work.

**Defence.** In `RequestValidator.validate` (stages `freshness` and `replay`):
- The request must be fresh: not created in the future beyond `clock_skew_s`,
  not older than `request_ttl_s + clock_skew_s`, not past its `expires_at`,
  and with a validity window no longer than `request_ttl_s`.
- Its random UUID `request_id` must not have been seen: `ReplayStore.claim`
  atomically records it. The default store keeps IDs for `request_ttl_s +
  clock_skew_s + 60` seconds, longer than any request can stay fresh, so an
  ID cannot age out of the store while its request is still acceptable.
- The ID is part of the proof's request core, the AES-GCM AAD and the KDF
  context, so a replay with a fresh ID fails proof verification.

The ID is claimed **before** the expensive proof check, so a replayed request
costs the server almost nothing.

**Tested by** `test_replayed_request_is_rejected`,
`test_expired_and_future_requests_are_rejected_before_replay`.

**Deployment note.** The default replay store is per process and in memory.
After a restart, or across several workers, a still-fresh request could be
accepted again. Production deployments must inject a shared, persistent,
atomic `ReplayStore` (see section 7).

### A3. Replaying a captured response

**Attack.** An attacker resends an old response to a hospital, or delivers
hospital A's response to hospital B.

**Defence.** In `HospitalClient.handle_response`:
- The response must match a **pending** request by `request_id`, with the same
  protocol version, model and 32-byte random `response_association` token
  (compared in constant time).
- The pending state (with the request's AES key) is **removed** after a
  successful response, so the same response is rejected the second time
  ("no matching pending request").
- Another hospital has no pending entry (and no key) for that ID.

**Tested by** `test_response_is_accepted_once`,
`test_other_hospital_cannot_use_the_response`.

### A4. Relay, forwarding and front-running

**Attack.** A man-in-the-middle forwards a hospital's request as if it were
its own, forwards it to a different server, or races it ahead of the original.

**Defence and analysis.**
- *Forwarding to the intended server:* the request is processed exactly once.
  The attacker receives the response but cannot read it (it is encrypted
  under the request key, which only the hospital and server know) and cannot
  alter it (A7). The original copy is then rejected as a replay (A2). The
  attacker gains nothing; at worst the hospital never receives its response,
  which an active network attacker can always cause (availability is not
  protected).
- *Forwarding to another server:* the ML-KEM ciphertext was made for the
  original server's key; another server's decapsulation yields an unrelated
  key (ML-KEM implicit rejection), so AES-GCM authentication fails and the
  request is rejected before inference.
- *Claiming someone else's request as one's own:* the proof only says "a ring
  member authorised this exact request"; it never names the sender, so
  re-sending it gives the relayer no credit, and the hospital's quota is
  charged only once.

### A5. Tampering with a request

**Attack.** Change the model, features, epoch, request ID, timestamps,
correlation token, KEM ciphertext or link tag in transit.

**Defence.**
- The LRS proof signs a **binary request core**
  (`protocol/messages.py: request_authentication_message`) that covers the
  protocol version, epoch, ring digest, request ID, both timestamps, model ID,
  version and hash, KEM ciphertext, AES-GCM nonce and ciphertext, and the
  correlation token. Every field except the proof itself and the link tag is
  inside it.
- The link tag is bound separately: the guest proves that the tag equals
  `SHA-256(epoch, link_secret)`, and the verifier requires the tag in the
  proof's public claim to equal the tag in the request.
- The encrypted features are additionally authenticated by AES-GCM with AAD
  over the protocol version, epoch, model and request ID.

Any change makes proof verification (or GCM) fail, and the request is
rejected before decryption or inference.

**Tested by** `test_changing_any_authenticated_field_is_rejected`
(request ID, epoch, correlation token, KEM ciphertext, link tag) and
`test_tampered_ciphertext_never_reaches_the_model`.

### A6. Moving a proof to another context

**Attack.** Reuse a valid proof with a different request, an older or larger
ring, another epoch or another purpose.

**Defence.** The proof's public claim fixes `epoch`, `ring_digest` (SHA-256
over the epoch number and every member row), `request_digest` (the request
core above), `scope_digest` (the fixed scope
`ppml-healthcare/request-auth/v1`), the link tag, and
`expanded_keys_digest`. The server recomputes all of them from the request
and its own copy of the ring and requires an exact match
(`native/msz_lrs/src/main.rs`, `verify`). The proof is also tied to the exact
guest program by its RISC Zero image ID.

### A7. Tampering with or forging a response

**Attack.** Change the prediction, model, request ID, response type or
correlation token, or send a fake response.

**Defence.** The server signs, with ML-DSA, every response field except the
signature (`response_authentication_message`). The hospital verifies the
signature first, against the server's published key, then checks the
context, then decrypts with AES-GCM (AAD over the response metadata). A
failed check leaves the pending request intact, so a forged response cannot
destroy the real one.

**Tested by** `test_server_signature_binds_every_response_field`,
`test_forged_response_does_not_consume_pending_state`.

### A8. Impersonation by a non-member

**Attack.** Someone without an enrolled credential tries to get predictions.

**Defence.** The guest program asserts that the prover knows:
- a ring position `i` and a link secret `x` whose commitment
  `SHA-256("MSZ-LRS/member-commit/v1", protocol, x)` equals the commitment in
  row `i`; and
- a MAYO signature by the public key in row `i` over
  `SHA-256(auth message)`, where the auth message binds the epoch, ring
  digest, request digest, scope digest and link tag.

Without a member's MAYO secret key and link secret this cannot be produced
(assuming MAYO is unforgeable and the proof system is sound). Members enter
the ring only through the registry.

The guest checks the signature against the signer's **expanded** public key,
which the prover supplies as a private input. It is checked against a SHA-256
digest of every member's expansion, and the server **recomputes those digests
itself** from the public member rows. A prover therefore cannot substitute a
fake expansion.

### A9. Forging or editing the ring

**Attack.** Add an attacker's key to the ring, remove a hospital, or present
different rings to different parties.

**Defence.** Each epoch carries an ML-DSA signature by the registry over the
epoch number, issue time and members, with a dedicated signing context
(`PPML-Healthcare-Epoch-v1`, so a response signature can never be passed off
as an epoch signature). `verify_epoch` also checks that the digest matches
the content and that members are canonically ordered.
`HospitalClient.update_epoch` and `InferenceServer.update_epoch` refuse
anything that fails. Restoring registry state (`import_state`, a
`RegistryStore`) re-verifies every epoch.

**Tested by** `test_unsigned_or_foreign_epochs_are_refused`.

**Residual risk.** Equivocation: a malicious registry could sign *different*
valid rings for different parties. Publishing epochs in an append-only log
would detect this; see section 6.

### A10. Rollback and revoked keys

**Attack.** Keep using an old epoch in which a now-revoked hospital was still
a member.

**Defence.** Hospitals and servers refuse to move to an older epoch. With the
default `LatestEpochOnly` policy the server accepts only requests for its
newest epoch, so revocation takes effect as soon as the server receives the
new epoch. `RecentEpochs(n)` deliberately trades this for a grace period of
`n - 1` epochs. A revoked hospital also cannot join the new epoch
(`update_epoch` checks membership).

**Tested by** `test_requests_for_a_superseded_epoch_are_rejected`,
`test_revoked_hospital_is_locked_out`, `test_clients_and_servers_refuse_older_epochs`.

### A11. Swapping the model

**Attack.** Replace the model file on the server, or trick a hospital into
using a different model than it asked for.

**Defence.** `register_model` hashes the artifact (optionally against
`expected_sha256`) and pins the digest. The digest is published in the
catalogue, included in every request, and covered by the proof. Before
decrypting, the server checks the request's model descriptor matches the
registered one and **re-hashes the artifact file**. A changed file is rejected
("integrity verification").

**Tested by** `test_modified_model_artifact_fails_closed`,
`test_register_model_can_pin_an_expected_hash`.

### A12. Downgrade

**Attack.** Get a party to accept weaker settings: unproven "dev" receipts,
smaller keys, or another protocol version.

**Defence.**
- **Dev receipts:** a verifier in `prove` mode rejects dev-mode receipts (the
  RISC Zero verifier context has dev mode off). The environment variable
  `RISC0_DEV_MODE` is refused outright. Building with
  `--features production` removes dev mode from the binary.
- **Key sizes:** clients and servers refuse keys whose parameter sets differ
  from their profile; epoch signatures are verified with the profile's ML-DSA
  set. The MAYO parameter set is detected from each member row's key size,
  every ring must be uniform, and the registry admits only the profile's set.
- **Protocol version:** checked on every request and response.

**Residual risk.** `SecurityProfile.demo()` and `lrs_bits = 0` are weak *by
choice*: `describe()` and `warnings()` flag them, and nothing prevents an
operator from configuring them.

### A13. Malformed or oversized input

**Attack.** Crash or confuse the parser, smuggle duplicate JSON keys, NaN
values or non-canonical encodings, or exhaust memory.

**Defence.**
- `decode_*` reject input over `max_bytes`, invalid UTF-8/JSON, unknown or
  missing fields, wrong types, invalid base64 and non-UTC times *before* any
  cryptography.
- Dataclass validation bounds every field (sizes, formats, UUIDs, hex
  digests).
- Requests above `max_request_bytes` are rejected in the first validation
  stage; responses above `max_response_bytes` are refused by the hospital.
- Decrypted features and predictions are parsed strictly: duplicate keys,
  NaN/Infinity, booleans as numbers, out-of-range values and non-canonical
  JSON are rejected.
- Native backend calls have timeouts, and the backend's error text is bounded
  and stripped of file paths before reaching callers.

**Tested by** `test_decoding_is_strict`,
`test_malformed_or_non_canonical_features_are_rejected`.

### A14. De-anonymising a hospital from the proof

**Attack.** The server (or an observer) analyses the proof to learn which
ring member produced it.

**Defence.** The ring position, MAYO signature, link secret and the signer's
expanded key are **private inputs** to the zkVM; only the public claim
(epoch, ring digest, request digest, scope digest, link tag, digest of all
members' expanded keys) is revealed. The guest runs the same code path for
every member. The commitment and link tag are hashes of a 256-bit random
secret, and the tag differs per epoch.

**Assumption.** RISC Zero receipts are zero-knowledge with respect to private
inputs. This project relies on that design property and has not verified it
independently. Composite receipts reveal the number and size of segments;
these depend on the parameter set and ring size, not on which member signed.

### A15. De-anonymisation by other means

**Not protected by the cryptography:**
- **Small rings.** The anonymity set is the ring. In a ring of 2, the server
  narrows the sender to two hospitals. Use large rings (up to 32).
- **Registry abuse.** The registry knows every member row. A malicious
  registry could fill a ring with keys it controls plus one real hospital,
  making that hospital identifiable. The registry is trusted; publishing and
  auditing epochs mitigates this.
- **Traffic analysis.** IP addresses, timing, request volume and feature
  patterns (the server sees the features) can identify a hospital. Use an
  anonymising network or proxy if that matters.
- **Linkability by design.** Within an epoch, all of a hospital's requests
  share a tag, so its request volume and timing pattern are visible.
  Different epochs produce unlinkable tags.

### A16. Rate-limit evasion

**Attack.** A hospital exceeds its quota.

**Defence.** All of a hospital's requests in an epoch carry the same link
tag, and the guest proves the tag is computed from the committed link
secret, so a hospital cannot make up a fresh tag. The server counts tags in a
sliding window (`rate_limit_requests` per `rate_limit_window_s`) **after**
proof verification, so only authentic requests consume quota.

**Tested by** `test_rate_limit_counts_one_hospitals_linked_requests`,
`test_requests_from_one_hospital_share_a_link_tag`.

**Limitations.**
- A hospital with **several enrolled credentials** has several tags. The
  registry must enrol exactly one row per hospital; the library rejects
  duplicate keys and duplicate commitments but cannot know real-world
  identities.
- A **new epoch** changes every tag, so per-tag counts restart at an epoch
  change.
- A key **rotation** gives the hospital a new tag (rotation goes through the
  registry, which can limit it).

### A17. Denial of service

**Attack.** Overload the server or block legitimate requests.

**Defence.** Cheap checks (format, size, epoch, model, freshness) run first;
the request ID is claimed before proof verification so replays are cheap;
proof verification takes about 0.1-0.2 s and runs only for fresh, unseen
request IDs; native calls have timeouts.

**Known limitation: replay-store exhaustion.** Because IDs are claimed before
the proof is checked, an unauthenticated sender who passes the cheap checks
(a valid-looking request for the current epoch and a registered model, with a
fresh timestamp) can record arbitrary new IDs. The default
`InMemoryReplayStore` holds at most 100,000 IDs and refuses new claims when
full, rejecting legitimate requests until entries expire (`request_ttl_s +
clock_skew_s + 60` seconds). Proof verification cost is a similar amplification
vector. Mitigate with network-level rate limiting per source, a larger
or shared replay store, and authentication of clients at the transport layer
where anonymity towards the *network operator* is not required.

### A18. Key theft

| Key stolen | Consequence | Mitigation |
| --- | --- | --- |
| Hospital credential | Attacker can act as that hospital (its requests link to the hospital's tag) | Revoke via `revoke_hospital`; store with `export_credential` (scrypt + AES-256-GCM) |
| Server ML-KEM private key | Attacker can decrypt **past and future** captured requests and their predictions: there is no forward secrecy, because hospitals encapsulate to a long-term key | Protect it (HSM / encrypted export), rotate keys periodically and republish |
| Server ML-DSA private key | Attacker can forge responses | Same; rotate and republish |
| Registry authority key | Attacker can sign arbitrary rings | Keep offline; `export_authority_keys` with a strong passphrase |

Exported key blobs are bound to their purpose (a server key file cannot be
imported as a credential); passphrases must have at least 8 characters, and
scrypt (N = 2^16, r = 8) slows guessing. Pending request keys are never
written to disk by the default store.

### A19. Malicious server

The server cannot break anonymity (A14) or forge membership, but it can
return wrong or biased predictions; the signature proves *who* answered, not
that the answer is correct. Verifiable inference is out of scope.

### A20. Side channels

Python-side secret comparisons (`link_tag`, correlation token, epoch digest)
use `hmac.compare_digest`. Primitives come from `cryptography` (OpenSSL) and
the Rust crates; the vendored `pq-mayo` and the MAYO-TOY parameters have not
been reviewed for constant-time behaviour. Proving happens on the hospital's
own machine, so timing there reveals nothing to the server beyond request
timing (A15).

### Post-quantum considerations

All public-key primitives are post-quantum: ML-KEM (FIPS 203), ML-DSA
(FIPS 204) and MAYO (a NIST additional-signature candidate). RISC Zero's
STARK receipts (composite and succinct) rely on hash functions rather than
elliptic curves. The project deliberately does **not** use RISC Zero's
Groth16 compression, which is not post-quantum. AES-128 (demo profile) offers
about 64-bit security against Grover's algorithm; the real profile uses
AES-256.

## 6. Known limitations and open risks

1. No formal security proof of the LRS construction, and no external audit.
2. `pq-mayo` 0.6.0 is a third-party Rust implementation, vendored and patched
   here; it has not been checked against the official MAYO-C known-answer
   tests.
3. MAYO-TOY (`lrs_bits = 0`) is forgeable. It exists only to make demo proofs
   fast.
4. In-memory replay, rate-limit and pending stores are per process (A2, A17).
5. Replay-store exhaustion by unauthenticated senders (A17).
6. No forward secrecy for the server's KEM key (A18).
7. The registry is fully trusted; equivocation is not detected (A9, A15).
8. Server public keys and the registry key must be distributed authentically
   outside the library.
9. The server sees features in plaintext; no verifiable inference (A19).
10. No audit logging subsystem.

## 7. Deployment hardening checklist

- [ ] Use `SecurityProfile.real()` (or stronger); confirm `profile.warnings()` is empty.
- [ ] Build the prover with `--features production`; check `check_backend(profile).production_build`.
- [ ] Pin the registry authority public key and the server public keys in hospital configuration.
- [ ] Keep the registry authority key offline; export every key only with `export_*` and strong passphrases.
- [ ] Enrol exactly one member row per real hospital; keep rings large (up to 32).
- [ ] Inject a shared, persistent, atomic `ReplayStore` and a shared `AnonymousRateLimiter` for multi-worker or restartable servers; call `expire_state()` periodically.
- [ ] Put network-level rate limiting in front of the server (A17).
- [ ] Set `request_ttl_s` just above the real proving time, and keep clocks synchronised (NTP).
- [ ] Rotate server keys periodically and republish them.
- [ ] Publish every signed epoch to an append-only, auditable location.
- [ ] Register models with `expected_sha256` from a trusted build.
