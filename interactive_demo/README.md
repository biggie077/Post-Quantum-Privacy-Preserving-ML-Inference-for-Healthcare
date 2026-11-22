# Interactive demo

This is a web page for walking through the whole protocol by hand. You act for each party in turn, and every message between them is shown exactly as it is sent:

- **The membership registry** signs the ring of hospitals.
- **Hospitals** generate their keys, enrol, encrypt patient data and prove their membership in zero knowledge.
- **The inference server** checks each request, runs the model and returns a signed answer.

Nothing is simulated. The page calls the real `ppml_healthcare` library and the native prover, so every proof is a real RISC Zero proof. Settings come from `config/ppml.toml`; the default demo profile uses MAYO-TOY keys with real proofs, which take about 2 minutes each on a laptop.

## Run it

The prover runs inside WSL Ubuntu, so start the demo there. It needs only the Python standard library and the project itself, nothing else to install.

```powershell
wsl -d Ubuntu --cd /mnt/f/Post-Quantum-Project-Sem-7 .venv/bin/python interactive_demo/app.py
```

Then open **http://localhost:8765** in any browser on Windows. Press Ctrl+C in the terminal to stop.

Options:
- `--port 9000` serves on another port.
- Any `PPML_*` environment variable overrides the profile, for example `PPML_RECEIPT_KIND=succinct`.

Changing `PPML_PROOF_MODE=dev` skips real proving. The page then shows a red "proofs are NOT real" chip.

## The page

| Area | What it shows |
| --- | --- |
| Header | The algorithms in use (MAYO set, ML-KEM, ML-DSA, AES-GCM), whether proofs are real, and the prover version |
| Steps bar | The six steps of the flow, with a hint for the next one |
| **Registry** | Its signing key, the ring members (public rows only), every signed epoch, and which epoch is live |
| **Hospitals** | Each hospital's credential, current epoch and link tag; a patient-feature form; its requests with proof progress and send/deliver buttons |
| **Server** | Its keys, installed ring and rate limit; the 7-stage validation pipeline for the last request; every request it saw with its link tag and result; requests counted per link tag; the decrypted model inputs |
| **Wire and event log** | Everything that happened, newest first. Each message (blue) has its exact JSON; hover a field name to see what it is for, and use "full JSON" for the complete message, including the whole proof |

**Reveal true senders** shows which hospital really sent each request. The demo can show this only because it runs every party itself; the server never learns it, and the server's columns say "unknown" by default.

## Walkthrough

1. **Set up.** The registry creates its ML-DSA signing key. The server creates its ML-KEM and ML-DSA keys, registers a toy risk model, and publishes its public keys and model catalogue.
2. **Enrol hospitals** (at least two). Each hospital generates a MAYO credential locally and sends only its public *member row* (MAYO public key + a commitment to a secret link value) to the registry. The registry adds the row and signs a new epoch.
3. **Distribute the epoch.** The registry sends the signed ring to the server and the hospitals. Each one checks the registry's signature before using it. Each hospital now has a *link tag* for this epoch.
4. **Prepare a request.** Enter patient features and click *Prepare request*. The hospital:
   - encrypts the features to the server (ML-KEM → HKDF → AES-GCM);
   - runs the zkVM guest to measure its cost;
   - generates a real proof that "some member of this signed ring MAYO-signed this exact request, and the link tag comes from that member's secret".
5. **Send to the server.** The server runs its seven checks in order: format, epoch, model, freshness, replay, proof verification, rate limit. It then decrypts the features, runs the model, and returns an encrypted, ML-DSA-signed response.
6. **Deliver the response.** The hospital checks the server's signature and correlation token, then decrypts the prediction.

## Things to try

| Try this | What happens |
| --- | --- |
| Send the same request again (*Replay*) | Rejected at `replay`: each request ID is accepted once |
| *Deliver response again* | The hospital refuses it, because the request key was deleted after the first delivery |
| Prepare a new request, then send it with *Tamper: flip one bit of the encrypted features*, *change the expiry time*, *replace the link tag* or *flip one bit inside the ZK proof* | Rejected at `lrs_verification`: the proof binds every one of these fields |
| *Tamper: ask for a different model version* | Rejected at `model` |
| Send an honest copy after a tampered one | Rejected at `replay`. The tampered copy already used up the request ID; this is a documented limitation (`docs/SECURITY.md`, A17) |
| Two requests from the same hospital | Same link tag, counted together under *Requests per link tag*. Set the rate limit to 1 to see the second one rejected at `rate_limit` |
| Requests from two different hospitals | Different link tags; the server can't tell who is who |
| Enrol another hospital and distribute, then send a request prepared earlier | Rejected at `epoch`: only the latest signed ring is accepted, and the new link tags differ from the old ones |
| Revoke a hospital, distribute, and let it send | Rejected at `epoch` (its old ring); in the new ring it is not a member and cannot make a proof |
| Add an *outsider (not enrolled)* hospital and prepare a request | Refused: its key is not in the signed ring, so no valid proof can exist |

## Files

| File | Purpose |
| --- | --- |
| `app.py` | HTTP server (standard library only) that holds the three parties and exposes their actions as small JSON endpoints |
| `static/index.html`, `static/style.css`, `static/app.js` | The page (no frameworks, no external downloads); it polls `/api/state` every second |

The demo keeps everything in memory, binds to `127.0.0.1` only, and uses synthetic data. It is a teaching tool, not a deployment.
