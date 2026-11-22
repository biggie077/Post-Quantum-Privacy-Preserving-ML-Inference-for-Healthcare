"""Per-step protocol cost and message sizes, excluding the zero-knowledge proof.

The LRS is replaced by the test stub, so these timings cover everything the
protocol does besides proving and verifying the RISC Zero receipt: KEM, KDF,
AEAD, canonical encodings, epoch signature checks, replay and rate-limit
bookkeeping, inference and response signing. Proof costs come from
zk_proofs.py.

    python results/scripts/protocol_overhead.py  ->  results/data/protocol_overhead.csv
                                                     results/data/message_sizes.csv
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from _common import timed, write_csv

import ppml_healthcare as ppml
from tests.support.lrs_stub import LRSStub, StubMemberPolicy

PATIENT = {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5}
REPEATS = 200
PROFILES = {
    "192-bit": {},
    "256-bit": {"kem_bits": 256, "signature_bits": 256},
}


def main() -> None:
    steps, sizes = [], []
    for label, overrides in PROFILES.items():
        profile = ppml.SecurityProfile.real().with_overrides(lrs_bits=0, **overrides)
        lrs = LRSStub()
        authority = ppml.generate_authority_keys(profile)
        registry = ppml.MembershipRegistry(profile, authority, member_policy=StubMemberPolicy())
        hospital = ppml.generate_hospital_credentials(profile, lrs=lrs)
        registry.enroll_hospital(hospital.member_row)
        registry.enroll_hospital(ppml.generate_hospital_credentials(profile, lrs=lrs).member_row)
        epoch = registry.current_epoch()
        server = ppml.InferenceServer(
            profile, ppml.generate_server_keys(profile), authority.public_key, lrs=lrs
        )
        server.set_rate_limit(10**9)
        server.update_epoch(epoch)
        # The server re-checks the artifact hash on every request, so it must persist.
        artifact = Path(tempfile.mkdtemp()) / "model.bin"
        artifact.write_bytes(b"synthetic model artifact")
        model = server.register_model(
            ppml.TOY_RISK_MODEL_ID, "1.0", artifact, ppml.toy_risk_predictor, ppml.TOY_RISK_SCHEMA
        )
        client = ppml.HospitalClient(
            profile, hospital, server.public_keys, authority.public_key, epoch, lrs=lrs
        )
        suite = f"{label} ({profile.kem_parameter_set}, {profile.signature_parameter_set}, AES-{profile.aead_bits}-GCM)"

        def add(actor: str, step: str, mean_sd) -> None:
            steps.append({"profile": suite, "actor": actor, "step": step,
                          "mean_ms": round(mean_sd[0], 4), "sd_ms": round(mean_sd[1], 4)})

        add("hospital", "verify signed epoch",
            timed(lambda: ppml.verify_epoch(epoch, authority.public_key, profile), REPEATS))
        add("hospital", "encrypt request (KEM+HKDF+AES-GCM)",
            timed(lambda: client.prepare_request(PATIENT, model), REPEATS))
        for request_id in client.pending_requests():
            client.cancel_request(request_id)

        batch = iter([client.prepare_request(PATIENT, model) for _ in range(REPEATS + 3)])
        add("server", "validate request (format, epoch, freshness, replay, rate limit)",
            timed(lambda: server.validate_request(next(batch)), REPEATS))
        batch = iter([client.prepare_request(PATIENT, model) for _ in range(REPEATS + 3)])
        responses = []
        add("server", "full handling (validate + decrypt + infer + sign response)",
            timed(lambda: responses.append(server.handle_request(next(batch))), REPEATS))
        replies = iter(responses)
        add("hospital", "verify + decrypt response",
            timed(lambda: client.handle_response(next(replies)), REPEATS))
        add("server", "model inference only", timed(lambda: ppml.toy_risk_predictor(PATIENT), REPEATS))
        add("registry", "enrol member + sign new epoch",
            timed(lambda: registry.enroll_hospital(LRSStub().generate_keypair()[0]), 25))  # ring cap is 32

        request = client.prepare_request(PATIENT, model)
        response = server.handle_request(request)
        request_json = ppml.encode_request(request)
        without_proof = len(request_json) - len(json.dumps(json.loads(request_json)["lrs_proof"]))
        for item, value in (
            ("plaintext features (JSON)", len(json.dumps(PATIENT, separators=(",", ":")))),
            ("KEM ciphertext", len(request.kem_ciphertext)),
            ("encrypted features (nonce + ciphertext + tag)",
             len(request.encrypted_features.nonce) + len(request.encrypted_features.ciphertext)),
            ("request envelope excluding proof (JSON)", without_proof),
            ("response envelope (JSON)", len(ppml.encode_response(response))),
            ("signed epoch with 2 members (JSON, excluding member rows)",
             len(ppml.encode_epoch(epoch)) - sum(4 * ((len(m) + 2) // 3) for m in epoch.members)),
            ("server public keys (JSON)", len(ppml.encode_server_public_keys(server.public_keys))),
        ):
            sizes.append({"profile": suite, "item": item, "bytes": value})
    write_csv("protocol_overhead.csv", steps)
    write_csv("message_sizes.csv", sizes)


if __name__ == "__main__":
    main()
