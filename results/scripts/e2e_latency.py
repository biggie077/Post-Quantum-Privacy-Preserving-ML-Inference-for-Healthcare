"""One complete request through all three actors with a real proof.

Uses the demo profile from config/ppml.toml (MAYO-TOY, real RISC Zero proof)
unless PPML_* environment variables override it, and times every step.

    python results/scripts/e2e_latency.py     ->  results/data/e2e_latency.csv
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from _common import write_csv

import ppml_healthcare as ppml

PATIENT = {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5}
RING_SIZE = int(os.environ.get("E2E_RING_SIZE", "4"))


def main() -> None:
    profile = ppml.load_profile()
    rows: list[dict[str, object]] = []

    def step(actor: str, name: str, fn):
        start = time.perf_counter()
        value = fn()
        elapsed = time.perf_counter() - start
        rows.append(
            {
                "profile": f"{profile.mayo_parameter_set}/{profile.kem_parameter_set}/"
                f"{profile.signature_parameter_set}/{profile.receipt_kind}",
                "ring_size": RING_SIZE,
                "actor": actor,
                "step": name,
                "seconds": round(elapsed, 4),
            }
        )
        print(rows[-1], flush=True)
        return value

    authority = step("registry", "generate authority keys", lambda: ppml.generate_authority_keys(profile))
    registry = ppml.MembershipRegistry(profile, authority)
    hospital = step("hospital", "generate MAYO credential", lambda: ppml.generate_hospital_credentials(profile))
    registry.enroll_hospital(hospital.member_row)
    for _ in range(RING_SIZE - 1):
        registry.enroll_hospital(ppml.generate_hospital_credentials(profile).member_row)
    epoch = step("registry", "sign epoch", registry.current_epoch)
    keys = step("server", "generate server keys", lambda: ppml.generate_server_keys(profile))
    server = ppml.InferenceServer(profile, keys, authority.public_key)
    step("server", "verify + install epoch", lambda: server.update_epoch(epoch))
    with tempfile.TemporaryDirectory() as tmp:
        artifact = Path(tmp) / "model.bin"
        artifact.write_bytes(b"synthetic model artifact")
        model = server.register_model(
            ppml.TOY_RISK_MODEL_ID, "1.0", artifact, ppml.toy_risk_predictor, ppml.TOY_RISK_SCHEMA
        )
        client = ppml.HospitalClient(profile, hospital, server.public_keys, authority.public_key, epoch)
        request = step("hospital", "prepare request (encrypt + ZK proof)", lambda: client.prepare_request(PATIENT, model))
        wire = ppml.encode_request(request)
        decoded = ppml.decode_request(wire)
        response = step("server", "handle request (validate + verify proof + infer + sign)", lambda: server.handle_request(decoded))
        response_wire = ppml.encode_response(response)
        step("hospital", "verify + decrypt response", lambda: client.handle_response(ppml.decode_response(response_wire)))
    rows.append({**rows[-1], "actor": "wire", "step": f"request bytes={len(wire)} response bytes={len(response_wire)} proof bytes={len(request.lrs_proof)}", "seconds": ""})
    write_csv("e2e_latency.csv", rows)


if __name__ == "__main__":
    main()
