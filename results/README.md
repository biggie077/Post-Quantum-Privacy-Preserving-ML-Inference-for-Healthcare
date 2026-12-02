# Results

This folder holds the evaluation of the library: measurements of the cryptography, the zero-knowledge linkable ring signature (ZK-LRS), the full request protocol and the security checks.

```
results/
├── README.md        this file
├── run_results.py   runs every measurement and saves one folder per run
├── runs/            one folder per run_results.py run (any machine)
├── data/            CSV files: one per experiment, plus derived summaries
├── plots/           PNG figures generated from data/
└── scripts/         the scripts that produce every CSV and figure
```

## Contents

- [Running all measurements](#running-all-measurements)
- [Test machine](#test-machine)
- [Measured and projected values](#measured-and-projected-values)
- [Headline results](#headline-results)
- [Data files](#data-files)
- [Figures](#figures)
- [Scripts and how to reproduce](#scripts-and-how-to-reproduce)
- [Notes for using these results in a paper](#notes-for-using-these-results-in-a-paper)

## Running all measurements

`run_results.py` runs every measurement script and saves the whole run in its own folder, `results/runs/<name>_<config>_<date-time>/`. Run it from the repository root with the native prover built and `.venv` set up:

```bash
.venv/bin/python results/run_results.py --config toy  --name laptop        # MAYO-TOY only
.venv/bin/python results/run_results.py --config real --name a100-server   # MAYO-1, 2, 3 and 5 (hours)
```

Each run folder contains:

| File | Contents |
| --- | --- |
| `results.csv` | **Everything in one file.** Columns `run_id, machine, config, table` followed by the columns of every table; filter on `table`. It is rewritten after each step, so an interrupted run keeps what finished. |
| `run_info` rows (inside `results.csv`) | Machine and CPU model, CPUs used, memory, OS, Python, git commit, native prover and guest image ID, and each step's status and duration |
| `<table>.csv` | The same tables as separate files (`zk_proofs.csv`, `zk_cycles.csv`, `e2e_latency.csv`, ...), described under [Data files](#data-files) |
| `run.log` | Full output of every step |

The two configurations:

| Step | `toy` | `real` |
| --- | --- | --- |
| `primitives`, `protocol_overhead`, `zk_attacks`, `security_matrix` | yes | yes |
| `zk_cycles` | MAYO-TOY | all five sets |
| `e2e_latency` | demo profile (MAYO-TOY, composite) | real-world profile (MAYO-3, succinct) |
| `zk_proofs` | MAYO-TOY at rings 2–32, composite and succinct | MAYO-2 composite; MAYO-1, MAYO-2, MAYO-3 and MAYO-5 succinct at ring 2; MAYO-2 and MAYO-3 succinct at ring 32 |

Options: `--cpus 0-15,32-47` pins the run to those CPUs, `--skip STEP ...` leaves steps out, and `--out DIR` chooses the folder. `security_matrix` is skipped automatically if `pytest` is not installed. A failed step is recorded in `run_info` and the run continues. Every value is measured on the machine that runs it; nothing is projected.

## Test machine

| | |
| --- | --- |
| CPU | Intel Core i7-8550U, 4 cores / 8 threads, 1.8 GHz base, laptop |
| Memory | 9 GB available to WSL 2 |
| OS | Ubuntu on WSL 2 (Windows 10), Linux kernel 6.18 |
| Software | Python 3.14, `cryptography` 50.0.2 (ML-KEM, ML-DSA, AES-GCM), RISC Zero zkVM 3.0.6 (CPU prover), pq-mayo 0.6.0 |
| Proving | CPU only, no GPU; the prover uses all 8 threads |

All timings are wall-clock times on this machine. Proving is the only step that is CPU-bound for minutes. Every other operation finishes in milliseconds.

## Measured and projected values

Some rows were measured directly: every primitive, every protocol step, every cycle count, all MAYO-TOY proofs and one real MAYO-2 proof. Other rows are projected: proving times for MAYO-1, MAYO-3 and MAYO-5, and for ring sizes that were not proved. Those runs take between 50 minutes and over 4 hours each on this laptop, so they were stopped.

The two kinds of values are kept apart:

- **CSV files.** `data/zk_summary.csv` has a `source` column that is `measured` or `projected`.
- **Figures.** Projected values are drawn hatched (bars) or hollow (points).

**How projections are made.** The cycle count for every configuration *is* measured: the guest is executed in full without proving (`zk_cycles.csv`). A projection then turns cycles into seconds using the throughput measured on the real proofs:

```
prove_seconds = padded_cycles / throughput + per_segment_overhead × segments
```

This is a least-squares fit over the measured proofs (see `scripts/plots.py`). Measured throughput was very stable:

| Receipt kind | Padded cycles per second |
| --- | --- |
| Succinct | 1,850–1,940 (3 proofs, including MAYO-2) |
| Composite | 2,400–2,700 (5 proofs) |

So the projections are a linear extrapolation of a near-constant rate. To replace a projection with a measurement, run `scripts/zk_proofs.py` for that configuration (see below); the summary and figures pick it up automatically.

## Headline results

1. **Real parameters prove end to end.** A real succinct proof for MAYO-2 (NIST level 1, ring of 2) was generated and verified on a laptop CPU: 3 segments, 1.77M cycles, **20.3 min** to prove, **92 ms** to verify, 224,522-byte proof.
2. **Proof size does not grow with the ring.** A succinct proof is always **224,522 bytes**, for any parameter set and any ring size from 2 to 32. Its verification time is also constant, at about **70–140 ms**. Most lattice-based ring signatures grow linearly with the ring.
3. **Proving cost grows only slowly with the ring.** Going from 2 to 32 hospitals adds:

   | Parameter set | Extra cycles |
   | --- | --- |
   | MAYO-3 | +4.6% |
   | MAYO-5 | +3.6% |
   | MAYO-1 | +6.1% |
   | MAYO-2 | +37% |

   Cost is dominated by checking one MAYO signature. The per-member cost is only hashing (SHA-256 is accelerated in the zkVM).
4. **Everything except the proof is cheap.** Encrypting a request, all server checks, decryption, inference, response signing and response verification together take **under 3 ms** at the 192-bit suite. Verifying the proof adds about 0.1 s.
5. **Every attack tested was defended.** All 15 attacks in the security matrix were defended: 15 attack classes, 28 protocol tests and 13 checks against a real RISC Zero proof, with no failures.
6. **Price of anonymity.** Compared with a plain ML-DSA-65 signature, the ZK-LRS is:
   - about 10⁶× slower to produce (minutes instead of 1.3 ms)
   - about 400× slower to verify (0.09 s instead of 0.23 ms)
   - about 68× larger (225 KB instead of 3.3 KB)

   In return, the server cannot tell which hospital sent a request, but can still link and rate-limit one hospital's requests within an epoch.

## Data files

Every CSV has a header row. Times are in milliseconds (`*_ms`) or seconds (`*_s`); sizes are in bytes.

### `data/primitives.csv`: cryptographic building blocks

Produced by `scripts/primitives.py`. Each operation is timed 300 times after 3 warm-up runs. The keystore is timed 5 times, because scrypt is deliberately slow.

| Column | Meaning |
| --- | --- |
| `primitive` | Algorithm and parameter set (ML-KEM-768/1024, ML-DSA-44/65/87, AES-128/256-GCM, HKDF-SHA256, scrypt keystore) |
| `operation` | keygen, encapsulate, decapsulate, sign, verify, encrypt, decrypt, derive, seal |
| `mean_ms`, `sd_ms` | Mean and standard deviation of one operation |
| `public_key_bytes`, `secret_key_bytes`, `output_bytes` | Key sizes, and ciphertext or signature size. Secret keys are stored as seeds: 64 B for ML-KEM, 32 B for ML-DSA |

Findings:
- Every post-quantum operation takes under 2 ms.
- ML-DSA signing is the slowest primitive (0.8–1.7 ms), and its time varies run to run because signing uses rejection sampling.
- AES-GCM and HKDF take microseconds.
- Exporting a key with the scrypt keystore takes about 170 ms, by design.

### `data/protocol_overhead.csv`: protocol steps, excluding the ZK proof

Produced by `scripts/protocol_overhead.py`. The full hospital, server and registry code runs with the LRS replaced by the test stub, so these numbers are everything the protocol costs *besides* proving and verifying the RISC Zero receipt. Two suites are measured:

| Suite | Algorithms |
| --- | --- |
| 192-bit | ML-KEM-768, ML-DSA-65, AES-256-GCM |
| 256-bit | ML-KEM-1024, ML-DSA-87, AES-256-GCM |

| Column | Meaning |
| --- | --- |
| `profile` | Security suite |
| `actor` | hospital, server or registry |
| `step` | The operation (see below) |
| `mean_ms`, `sd_ms` | Mean and standard deviation over 200 runs; 25 runs for registry enrolment, because a ring holds at most 32 members |

The steps are:

| Step | What it covers |
| --- | --- |
| Verify signed epoch | Checking the registry's ML-DSA signature on the ring |
| Encrypt request | ML-KEM encapsulation, HKDF, AES-GCM encryption of the features and building the canonical request |
| Validate request | Format, epoch, model, freshness, replay and rate-limit checks |
| Full handling | Validation, decryption, inference, then encrypting and ML-DSA-signing the response |
| Verify + decrypt response | Checking the server's signature and correlation token, then decrypting |
| Model inference only | The toy risk model by itself (sub-microsecond) |
| Enrol member + sign new epoch | The registry's cost to publish a new signed ring |

At 192-bit, a request costs the hospital 0.2 ms to build and 0.35 ms to finish, and costs the server about 2 ms. Most of the server's 2 ms is the ML-DSA signature on the response.

### `data/message_sizes.csv`: bytes on the wire

Produced by `scripts/protocol_overhead.py`.

| Item | 192-bit | 256-bit |
| --- | --- | --- |
| Plaintext features (JSON) | 63 | 63 |
| ML-KEM ciphertext | 1,088 | 1,568 |
| Encrypted features (nonce + ciphertext + tag) | 91 | 91 |
| Request envelope, excluding the proof (JSON) | 2,149 | 2,789 |
| Response envelope (JSON) | 4,909 | 6,669 |
| Signed epoch, excluding member rows (JSON) | 4,616 | 6,376 |
| Server public keys (JSON) | 4,324 | 5,689 |

A full request adds the proof, base64-encoded in JSON (about 4/3 × 224,522 ≈ 300 KB for a succinct proof). The proof therefore makes up more than 99% of the request. Each member row adds the MAYO public key plus 44 bytes to the epoch (see `mayo_keygen.csv`).

### `data/mayo_keygen.csv`: MAYO credentials

Produced by `scripts/zk_cycles.py`.

| Column | Meaning |
| --- | --- |
| `parameter_set` | MAYO-TOY, -1, -2, -3, -5 |
| `public_key_bytes` | Compact MAYO public key |
| `member_row_bytes` | Public row published in the ring: magic + length + public key + 32-byte link-secret commitment |
| `credential_bytes` | Private credential: MAYO seed key + 32-byte link secret |
| `keygen_ms_incl_process_start` | Time per key, including starting the native process (about 20 ms of the total) |

### `data/zk_cycles.csv`: zkVM cost for every parameter set and ring size (all measured)

Produced by `scripts/zk_cycles.py`. This runs the real guest program on real keys and proofs without proving it, for every set in {TOY, 1, 2, 3, 5} and every ring size in {2, 4, 8, 16, 32}.

| Column | Meaning |
| --- | --- |
| `user_cycles` | RISC-V cycles the guest actually executes |
| `padded_cycles` | Cycles after padding each segment to a power of two. **This is what proving time depends on** |
| `segments` | Number of zkVM segments (at most 2^20 cycles each); each segment is proved separately |
| `execute_s` | Time to execute without proving (under 1.5 s in every case) |

Two findings stand out:
- MAYO-1 costs more cycles than MAYO-2 (4.7M against 1.8M), although both are NIST level 1. MAYO verification evaluates the public map once for each pair of the k signature vectors: k(k+1)/2 = 55 pairs for MAYO-1 (k = 10) but only 10 for MAYO-2 (k = 4). **MAYO-2 is the cheapest secure set to prove.**
- Proving time rises in steps rather than smoothly, because cycles are padded to powers of two. For example, MAYO-TOY moves from 2^18 to 2^19 padded cycles between rings of 8 and 16.

### `data/zk_proofs.csv`: real proofs (all measured)

Produced by `scripts/zk_proofs.py`. Each row is one real RISC Zero proof made with `proof_mode = "prove"`, then verified 5 times.

| Column | Meaning |
| --- | --- |
| `parameter_set`, `ring_size` | Configuration |
| `receipt_kind` | `composite` (one STARK per segment) or `succinct` (recursively compressed to one constant-size STARK) |
| `segments`, `user_cycles`, `padded_cycles` | As in `zk_cycles.csv` |
| `prove_s` | Wall-clock proving time |
| `verify_ms` | Mean native verification time |
| `proof_bytes` | Serialized receipt size |
| `cycles_per_s` | Padded cycles divided by proving time (the throughput the projections use) |

The rows measured are MAYO-TOY with composite receipts at rings 2, 4, 8, 16 and 32; MAYO-TOY with succinct receipts at rings 2 and 32; and MAYO-2 with a succinct receipt at ring 2.

A succinct receipt takes about 30% longer to prove than a composite one, because of the recursive compression. In return it is constant-size and constant-time to verify.

### `data/zk_summary.csv`: complete ZK-LRS table (measured and projected)

Produced by `scripts/plots.py`. It has one row for every parameter set × ring size × receipt kind (50 rows), with the same columns as `zk_proofs.csv` plus:
- `security`: NIST level
- `source`: `measured` or `projected` (see [Measured and projected values](#measured-and-projected-values))

Selected rows (succinct receipts):

| Set | Security | Ring | Cycles | Segments | Prove | Verify | Proof size | Source |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MAYO-TOY | insecure | 2 | 0.16M | 1 | 2.4 min | 72 ms | 224,522 B | measured |
| MAYO-TOY | insecure | 32 | 0.29M | 1 | 4.6 min | 136 ms | 224,522 B | measured |
| MAYO-2 | L1 | 2 | 1.77M | 3 | 20.3 min | 92 ms | 224,522 B | measured |
| MAYO-2 | L1 | 32 | 2.42M | 4 | 29 min | ~92 ms | 224,522 B | projected |
| MAYO-1 | L1 | 2 | 4.67M | 6 | 54 min | ~92 ms | 224,522 B | projected |
| MAYO-3 | L3 | 2 | 11.2M | 14 | 2.1 h | ~92 ms | 224,522 B | projected |
| MAYO-3 | L3 | 32 | 11.7M | 15 | 2.2 h | ~92 ms | 224,522 B | projected |
| MAYO-5 | L5 | 2 | 24.0M | 29 | 4.3 h | ~92 ms | 224,522 B | projected |

Projected composite rows scale both proof size and verification time with the number of segments. For example, MAYO-3 composite comes to about 3.6 MB and about 1.1 s to verify. That is why succinct receipts are the right choice at real parameters.

### `data/e2e_latency.csv`: one full request with a real proof

Produced by `scripts/e2e_latency.py`. It runs the shipped demo profile (MAYO-TOY, ML-KEM-768, ML-DSA-44, composite receipt) with a ring of 4 hospitals. All three actors run in one process, and the request and response go through the wire encoding.

| Step | Time |
| --- | --- |
| Registry authority keys | 0.12 s |
| MAYO credential | 0.03 s |
| Server keys | 3 ms |
| Install the epoch | under 1 ms |
| **Hospital: prepare request (encrypt + ZK proof)** | **103.4 s** |
| Server: handle request (all checks + proof verification + inference + signing) | 0.09 s |
| Hospital: verify and decrypt response | 0.4 ms |

On the wire, the request is 345,175 bytes (of which 257,258 are the proof, before base64 encoding) and the response is 3,725 bytes.

### `data/zk_attacks.csv`: attacks against a real proof

Produced by `scripts/zk_attacks.py`. One honest MAYO-TOY proof is generated with the real prover, and then each attack is presented to the real native verifier.

| Column | Meaning |
| --- | --- |
| `attack` | What was attempted |
| `expected` | Whether the attack should be accepted or rejected |
| `observed` | What the verifier did |
| `pass` | True if `observed` matched `expected` |

The verifier rejected all of these:
- Changing the request message.
- Using a different ring.
- Using a different epoch.
- Using a different scope.
- Swapping in another member's link tag.
- Flipping one bit in the receipt.
- Truncating the receipt.
- Submitting a dev-mode (unproved) receipt to a prove-mode verifier.
- A non-member signing for the ring. The prover cannot even produce a proof.

The link-tag rows check equality of tags rather than verifier decisions; "accept" means the two tags are equal:

| Case | Tags equal? | Meaning |
| --- | --- | --- |
| Same hospital, same epoch | Yes | Requests are linkable |
| Same hospital, next epoch | No | Requests are unlinkable across epochs |
| Different hospitals, same epoch | No | Hospitals cannot be confused |

All 13 checks passed.

### `data/security_matrix.csv`: attack catalogue against the evidence

Produced by `scripts/security_matrix.py`. For each attack in `docs/SECURITY.md` it records:
- the protocol tests (pytest) that perform the attack
- the real-proof checks from `zk_attacks.csv` that perform it
- how many of each passed

The pytest run covers 40 tests. They run against the real ML-KEM, ML-DSA and AES-GCM implementations; only the LRS is the stub, which is why the real-proof checks are listed separately.

| ID | Attack | Status in SECURITY.md | Protocol tests | Real-proof checks | Result |
| --- | --- | --- | --- | --- | --- |
| A1 | Eavesdropping on features or predictions | Protected | 3/3 | – | defended |
| A2 | Replaying a captured request | Protected | 2/2 | – | defended |
| A3 | Replaying a captured response | Protected | 2/2 | – | defended |
| A4 | Relay / forwarding / front-running | Protected | 2/2 | – | defended |
| A5 | Tampering with a request | Protected | 2/2 | 3/3 | defended |
| A6 | Moving a proof to another context | Protected | 1/1 | 4/4 | defended |
| A7 | Tampering with or forging a response | Protected | 2/2 | – | defended |
| A8 | Impersonation by a non-member | Protected | – | 1/1 | defended |
| A9 | Forging or editing the ring | Protected | 1/1 | 1/1 | defended |
| A10 | Rollback / revoked keys | Protected | 3/3 | – | defended |
| A11 | Swapping the model | Protected | 2/2 | – | defended |
| A12 | Downgrade | Protected | 2/2 | 1/1 | defended |
| A13 | Malformed or oversized input | Protected | 4/4 | – | defended |
| A14 | De-anonymising from the proof | Protected (assumes ZK) | – | 2/2 | defended |
| A16 | Rate-limit evasion | Partly | 2/2 | 1/1 | defended |

Some attacks are not in the matrix:
- A15 (traffic analysis), A17 (denial of service), A18 (key theft), A19 (malicious server) and A20 (side channels) are documented as partly mitigated, out of scope or not evaluated. No test can show them defended.
- The A14 result shows only that link tags carry no cross-epoch or cross-member signal. The zero-knowledge property itself comes from RISC Zero's proof system and is not tested empirically.

## Figures

All figures are in `plots/`, 150 dpi PNG, generated by `scripts/plots.py`.

### `fig1_cycles_per_parameter_set.png`

Shows the zkVM cycles needed to prove one request for each MAYO parameter set at a ring of 2, on a log scale, with the cycle count and segment count above each bar. Use it to justify the choice of parameter set:
- MAYO-2 is the cheapest secure option (1.8M cycles, 3 segments).
- MAYO-3, the default real profile, needs 11.2M cycles.
- MAYO-5 needs 24M.

All values are measured.

### `fig2_cycles_vs_ring_size.png`

- **Left:** absolute cycles against ring size (2 to 32, log₂ x-axis) for every set.
- **Right:** the same data as a percentage increase over a ring of 2.

The lines are almost flat for the real parameter sets (+3.6% to +6.1% for MAYO-1/3/5 going from 2 to 32 hospitals). The relative growth is larger for MAYO-TOY and MAYO-2 only because their fixed cost (one signature check) is small. Use this figure to argue that **anonymity-set size is almost free in proving cost**. All values are measured.

### `fig3_proving_time.png`

Shows the time to produce one succinct proof at a ring of 2 for each parameter set, on the laptop CPU (log scale, minutes). Solid bars are measured (MAYO-TOY 2.4 min, MAYO-2 20.3 min); hatched bars are projected (MAYO-1 54 min, MAYO-3 2.1 h, MAYO-5 4.3 h). This is the main cost of the scheme and should be presented together with the deployment argument in [Notes](#notes-for-using-these-results-in-a-paper).

### `fig4_proof_size_and_verification.png`

- **Left:** proof size against ring size.
- **Right:** server verification time against ring size.

Each panel shows MAYO-TOY and MAYO-3, with succinct receipts (solid lines) and composite receipts (dashed lines). Filled markers are measured; hollow markers are projected.

The succinct lines are flat at 224,522 bytes and about 0.1 s. Composite receipts grow with the number of segments (MAYO-3: about 3.6 MB, about 1 s). Use this figure for the claim that **proof size and verification time do not depend on the ring size**.

### `fig5_request_latency_breakdown.png`

Shows the cost of each step of one request for the default real configuration (192-bit suite, MAYO-3, ring of 8), as horizontal bars on a log time axis:

| Step | Cost |
| --- | --- |
| Hospital: encrypt features | 0.20 ms |
| **Hospital: ZK-LRS proof** | **about 126 min, projected** |
| Server: protocol checks | 0.12 ms |
| Server: verify proof | 92 ms |
| Server: decrypt, infer and sign | 1.9 ms |
| Hospital: verify and decrypt response | 0.35 ms |

The proof bar is labelled "[projected]" on the figure. All other bars are measured. The figure shows that the proof costs more than everything else combined by over four orders of magnitude, and that the server's work per request is about 0.1 s.

### `fig6_primitives.png`

Shows the time per operation of every primitive in `primitives.csv`, in microseconds on a log scale, with standard-deviation error bars. ML-KEM is blue, ML-DSA orange, and symmetric primitives green. All values are measured.

### `fig7_anonymity_cost.png`

Shows three panels, each comparing a plain ML-DSA-65 signature (no anonymity) with the ZK-LRS for MAYO-2, -3 and -5 at a ring of 8:
- signing or proving time
- verification time
- signature or proof size

The proving bars for the LRS are hatched because they are projected for ring 8. Verification time and size are constant for succinct receipts and come from measured proofs. Use this figure to quantify the price of anonymity (headline result 6).

## Scripts and how to reproduce

Run these from the repository root inside WSL Ubuntu, using the project's `.venv`, with the native backend built (see the main README). `plots.py` and `security_matrix.py` need only Python with `matplotlib`, `numpy` and `pytest`; on this machine they were run with the Windows Python.

| Script | Produces | Run time on this machine |
| --- | --- | --- |
| `scripts/primitives.py` | `primitives.csv` | ~30 s |
| `scripts/protocol_overhead.py` | `protocol_overhead.csv`, `message_sizes.csv` | ~10 s |
| `scripts/zk_cycles.py` | `zk_cycles.csv`, `mayo_keygen.csv` | ~30 s |
| `scripts/zk_proofs.py [SET:RING:KIND ...]` | `zk_proofs.csv` (new rows are merged in) | about 2 min per TOY proof, 20 min for MAYO-2, about 1 h for MAYO-1, 2 h for MAYO-3, 4+ h for MAYO-5 |
| `scripts/e2e_latency.py` | `e2e_latency.csv` | ~2 min |
| `scripts/zk_attacks.py` | `zk_attacks.csv` | ~3 min |
| `scripts/security_matrix.py` | `security_matrix.csv` | ~5 s |
| `scripts/plots.py` | `zk_summary.csv`, `plots/*.png` | ~5 s |
| `scripts/run_all.sh` | everything above, in order | ~1.5 h; `FULL=1` adds MAYO-3/5 proofs (+6–8 h) |
| `scripts/_common.py` | helper module (CSV writing, timing, machine info) | – |

Commands:

```bash
.venv/bin/python results/scripts/zk_cycles.py
.venv/bin/python results/scripts/zk_proofs.py MAYO-3:2:succinct     # turn a projection into a measurement
python3 results/scripts/plots.py                                     # rebuild summary and figures
```

## Notes for using these results in a paper

- **Report MAYO-TOY only as a scaling data point.** It is insecure (signatures can be forged); it exists so the full pipeline can run in minutes. The security claims rest on MAYO-2/3/5.
- **Mark projected numbers.** For example, use a dagger in tables and "projected from the measured proving throughput" in captions. Measuring MAYO-3 directly costs about two hours (`zk_proofs.py MAYO-3:2:succinct`). It is worth doing before submission, because MAYO-3 is the default real profile.
- **Why proving time is acceptable.** Proving happens on the hospital's side and isn't on the server's critical path. Requests are rate-limited per epoch. The time could be cut by an order of magnitude or more with RISC Zero's GPU (CUDA/Metal) prover or a remote proving service, which this laptop could not test. MAYO-2 gives NIST level 1 at about 20 minutes on a 2017-generation laptop CPU.
- **The server's cost is small and constant.** About 0.1 s per request for proof verification plus about 2 ms for everything else, regardless of ring size. That is roughly 10 requests per second per core.
- **What "privacy-preserving" means here.** The hospital is anonymous within its ring and unlinkable across epochs, and features and predictions are confidential in transit (ML-KEM + AES-GCM). The server does see the features in the clear in order to run the model; this is not encrypted inference (HE/MPC). State this in the threat model.
- **The hardware is low-end.** Everything was measured on a 2017-generation 15 W laptop CPU, so a server-class machine will be faster across the board.
