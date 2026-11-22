"""End-to-end demo of the ppml_healthcare library.

Runs all three actors in one process: the membership registry, hospitals and
the inference server. It prints what happens after every step. The proof
generated in step 7 is a real RISC Zero zero-knowledge proof.

Settings come from config/ppml.toml (see ppml_healthcare.load_profile); any
field can be overridden with PPML_<FIELD_NAME>, for example PPML_LRS_BITS=192.

    python demo.py

Environment variables for this script only:
    DEMO_RING_SIZE      hospitals in the anonymous ring (default 2)
    DEMO_REQUESTS       requests the demo hospital sends (default 1; use 2 to
                        see that its requests link)

Synthetic data only. Research prototype.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

import ppml_healthcare as ppml

RING_SIZE = int(os.environ.get("DEMO_RING_SIZE", "2"))
REQUESTS = int(os.environ.get("DEMO_REQUESTS", "1"))
PATIENTS = [
    {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5},
    {"age_years": 67, "systolic_bp": 145, "diastolic_bp": 92, "bmi": 31.2},
    {"age_years": 29, "systolic_bp": 110, "diastolic_bp": 70, "bmi": 21.8},
]

_started = time.monotonic()


def step(number: int, text: str) -> None:
    print(f"[{time.monotonic() - _started:6.1f}s] {number}. {text}", flush=True)


def main() -> int:
    # 0. Settings ---------------------------------------------------------------
    profile = ppml.load_profile()
    print("PPML healthcare demo (synthetic data only)")
    print("  " + profile.describe().replace("\n", "\n  "))
    backend = ppml.check_backend(profile)
    if not backend.available:
        print(f"Native prover unavailable: {backend.error}", file=sys.stderr)
        print("Build it first: see README -> Development.", file=sys.stderr)
        return 2
    step(0, f"Loaded profile; native prover {backend.version} is available.")

    # 1. Membership registry: the authority that signs every ring (epoch) --------
    authority = ppml.generate_authority_keys(profile)
    registry = ppml.MembershipRegistry(profile, authority)
    step(1, f"Registry created with an {authority.parameter_set} signing key.")

    # 2. Hospitals: create credentials and enrol their public member rows --------
    hospital = ppml.generate_hospital_credentials(profile)
    registry.enroll_hospital(hospital.member_row)
    for _ in range(RING_SIZE - 1):
        registry.enroll_hospital(ppml.generate_hospital_credentials(profile).member_row)
    epoch = registry.current_epoch()
    step(
        2,
        f"Enrolled {RING_SIZE} hospitals ({hospital.parameter_set} keys); "
        f"registry signed epoch {epoch.epoch} containing all of them.",
    )

    with tempfile.TemporaryDirectory(prefix="ppml-demo-") as workdir:
        # 3. Server: keys, the signed ring, and a model -----------------------------
        server = ppml.InferenceServer(
            profile, ppml.generate_server_keys(profile), authority.public_key
        )
        server.update_epoch(epoch)
        step(
            3,
            f"Server created ({profile.kem_parameter_set} + {profile.signature_parameter_set})"
            " and accepted the registry-signed epoch.",
        )

        artifact = Path(workdir) / "toy-risk-model.bin"
        artifact.write_bytes(b"synthetic demonstration model artifact v1\n")
        model = server.register_model(
            ppml.TOY_RISK_MODEL_ID, "1.0", artifact, ppml.toy_risk_predictor, ppml.TOY_RISK_SCHEMA
        )
        step(
            4,
            f"Server registered model '{model.descriptor.model_id}' pinned to "
            f"sha256 {model.descriptor.model_hash[:16]}...",
        )

        # 5. Publish: everything the hospital needs travels as bytes ---------------
        published_keys = ppml.encode_server_public_keys(server.public_keys)
        published_models = ppml.encode_model_catalog(server.list_models())
        published_epoch = ppml.encode_epoch(epoch)
        step(
            5,
            f"Published server keys ({len(published_keys):,} B), model catalogue "
            f"({len(published_models):,} B) and epoch ({len(published_epoch):,} B).",
        )

        # 6. Hospital client: verifies the epoch signature before trusting the ring --
        client = ppml.HospitalClient(
            profile,
            hospital,
            ppml.decode_server_public_keys(published_keys),
            authority.public_key,
            ppml.decode_epoch(published_epoch),
        )
        catalog = ppml.decode_model_catalog(published_models)
        step(6, f"Hospital verified epoch {client.epoch.epoch} and loaded the model catalogue.")

        number = 7
        for index in range(REQUESTS):
            features = PATIENTS[index % len(PATIENTS)]
            print(f"--- request {index + 1} of {REQUESTS}: {features}")

            # 7. Hospital: encrypt features + anonymous zero-knowledge proof ----------
            began = time.monotonic()
            request = client.prepare_request(features, catalog[0])
            wire_request = ppml.encode_request(request)
            step(
                number,
                f"Hospital encrypted the features and proved ring membership in "
                f"{time.monotonic() - began:.1f}s ({len(request.lrs_proof):,}-byte proof, "
                f"link tag {request.link_tag.hex()[:16]}...).",
            )

            # 8. Server: validate everything, then decrypt and run the model ----------
            response = server.handle_request(
                ppml.decode_request(wire_request, max_bytes=profile.max_request_bytes)
            )
            wire_response = ppml.encode_response(response)
            step(
                number + 1,
                "Server checked epoch, model, freshness, replay, proof and rate "
                "limit, ran the model, and returned a signed encrypted response.",
            )

            # 9. Hospital: verify the server's signature and decrypt the result --------
            prediction = client.handle_response(
                ppml.decode_response(wire_response, max_bytes=profile.max_response_bytes)
            )
            step(
                number + 2,
                f"Hospital verified the server signature and decrypted the "
                f"prediction: {prediction}",
            )
            number += 3

        # 10. Linkability: the server can rate-limit without identifying -------------
        tag = client.my_link_tag()
        step(
            number,
            f"Server counts {server.link_tag_usage(tag)} request(s) under link tag "
            f"{tag.hex()[:16]}... (limit {profile.rate_limit_requests} per "
            f"{profile.rate_limit_window_s}s) but cannot tell which of the "
            f"{RING_SIZE} hospitals sent them.",
        )

    print(f"Demo completed in {time.monotonic() - _started:.1f}s.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ppml.PPMLHealthcareError as error:
        print(f"Demo failed: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1) from error
