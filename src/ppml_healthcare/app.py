"""Local, synthetic-only end-to-end demonstration.

Everything that affects speed or security (key sizes, proof mode, ring size,
timeouts) comes from the base configuration file ``config/ppml.toml``; see
:mod:`ppml_healthcare.config`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from datetime import timedelta
from pathlib import Path
from typing import TextIO

from ppml_healthcare.config import Settings, load_settings
from ppml_healthcare.crypto.aead import AES256GCMAdapter
from ppml_healthcare.crypto.factory import create_lrs_adapter
from ppml_healthcare.crypto.kem import CryptographyMLKEMAdapter
from ppml_healthcare.crypto.lrs import LRSSignature
from ppml_healthcare.crypto.server_signatures import CryptographyMLDSAAdapter
from ppml_healthcare.errors import AdapterNotImplementedError
from ppml_healthcare.membership.registry import InMemoryMembershipRegistry
from ppml_healthcare.models.registry import InMemoryModelRegistry
from ppml_healthcare.protocol.client import HospitalRequestBuilder, InMemoryPendingRequestStore
from ppml_healthcare.protocol.rate_limit import InMemoryLinkabilityRateLimiter
from ppml_healthcare.protocol.replay import InMemoryReplayStore
from ppml_healthcare.protocol.response import HospitalResponseHandler, ServerResponseBuilder
from ppml_healthcare.protocol.server import RequestInferenceProcessor
from ppml_healthcare.protocol.validation import OrderedRequestValidator
from ppml_healthcare.schemas import ModelDescriptor, SyntheticFeatures

_DEMO_PATIENTS = (
    SyntheticFeatures(42, 120, 80, 24.5),
    SyntheticFeatures(67, 145, 92, 31.2),
    SyntheticFeatures(29, 110, 70, 21.8),
)


def _describe(settings: Settings) -> str:
    mode = (
        "dev (SIMULATED proof: guest checked, NO zero-knowledge proof)"
        if settings.insecure_demo_proofs
        else f"prove ({settings.lrs_receipt_kind} RISC Zero receipt)"
    )
    return (
        f"   KEM {settings.kem_parameter_set} | server signature "
        f"{settings.signature_parameter_set} | AES-{settings.aead_key_bits}-GCM\n"
        f"   LRS {settings.mayo_parameter_set} in a ring of {settings.demo_ring_size} | "
        f"proof mode {mode}"
    )


def run_demo(settings: Settings, *, output: TextIO | None = None) -> float:
    """Run complete in-process request, inference, and response round trips.

    The same hospital sends ``demo_request_count`` requests so the output can
    show that they share one link tag (linkable for rate limiting) while the
    server never learns which ring member sent them.
    """
    stream = output or sys.stdout
    started_at = time.monotonic()

    def say(message: str) -> None:
        print(message, file=stream, flush=True)

    # Fail before creating state if the selected LRS backend is unavailable.
    lrs = create_lrs_adapter(settings)
    say("MAYO LRS / RISC Zero demo — research prototype; synthetic data only.")
    say(_describe(settings))
    if settings.insecure_demo_proofs:
        say(
            '   WARNING: lrs_proof_mode = "dev" skips proof generation (debug only); '
            'set it to "prove" in config/ppml.toml.'
        )
    if settings.insecure_key_sizes:
        say(
            "   NOTE: MAYO-TOY keys are deliberately tiny and forgeable (demo only). The proof "
            "is real; set lrs_security_bits = 192 in config/ppml.toml for real keys."
        )

    hospital_public_key, hospital_secret_key = lrs.generate_keypair()
    decoys = tuple(lrs.generate_keypair()[0] for _ in range(settings.demo_ring_size - 1))
    membership = InMemoryMembershipRegistry(initial_members=(hospital_public_key, *decoys))
    kem = CryptographyMLKEMAdapter(settings.kem_parameter_set)
    server_kem_keys = kem.generate_keypair()
    signer = CryptographyMLDSAAdapter(settings.signature_parameter_set)
    signing_keys = signer.generate_keypair()
    aead = AES256GCMAdapter(settings.aead_key_bits)
    pending = InMemoryPendingRequestStore()
    models = InMemoryModelRegistry()
    say(
        f"0. Enrolled {settings.demo_ring_size} hospitals and generated server keys "
        f"({time.monotonic() - started_at:.1f}s)."
    )

    request_ttl = timedelta(seconds=settings.request_ttl_seconds)
    request_ids: list[str] = []
    try:
        with tempfile.TemporaryDirectory(prefix="ppml-healthcare-demo-") as temp_dir:
            artifact_path = Path(temp_dir) / "toy-risk-model.bin"
            artifact_path.write_bytes(b"synthetic demonstration model artifact v1\n")
            descriptor = ModelDescriptor(
                model_id="toy-risk",
                model_version="1.0",
                model_hash=hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
            )
            models.register_model(descriptor, str(artifact_path))
            builder = HospitalRequestBuilder(
                protocol_version=settings.protocol_version,
                membership_epoch=membership.current_epoch(),
                hospital_secret_key=hospital_secret_key,
                model=descriptor,
                server_kem_public_key=server_kem_keys.public_key,
                lrs=lrs,
                pending_store=pending,
                settings=settings,
                kem=kem,
                aead=aead,
                request_ttl=request_ttl,
            )
            validator = OrderedRequestValidator(
                settings=settings,
                membership=membership,
                models=models,
                lrs=lrs,
                replay_store=InMemoryReplayStore(
                    # Replay claims must outlive the accepted request age.
                    retention_seconds=settings.request_ttl_seconds
                    + settings.clock_skew_seconds
                    + 60
                ),
                rate_limiter=InMemoryLinkabilityRateLimiter(
                    lrs, window_seconds=settings.rate_limit_window_seconds
                ),
                request_limit=settings.rate_limit_requests,
                request_age=request_ttl,
                allowed_clock_skew=timedelta(seconds=settings.clock_skew_seconds),
            )
            processor = RequestInferenceProcessor(
                validator=validator,
                models=models,
                server_kem_private_key=server_kem_keys.private_key,
                kem=kem,
                aead=aead,
            )
            response_builder = ServerResponseBuilder(
                settings=settings,
                server_signing_private_key=signing_keys.private_key,
                signer=signer,
                aead=aead,
            )
            response_handler = HospitalResponseHandler(
                settings=settings,
                server_signing_public_key=signing_keys.public_key,
                pending_requests=pending,
                signer=signer,
                aead=aead,
            )

            prediction = 0.0
            tags: list[bytes] = []
            for number in range(1, settings.demo_request_count + 1):
                features = _DEMO_PATIENTS[(number - 1) % len(_DEMO_PATIENTS)]
                say(f"Request {number}/{settings.demo_request_count}:")
                step = time.monotonic()
                request = builder.build_request(features)
                request_ids.append(request.request_id)
                tag = request.link_tag or b""
                tags.append(tag)
                say(
                    f"  1. Encrypted features and built LRS proof "
                    f"({len(request.lrs_proof):,} bytes, link tag {tag.hex()[:16]}…) "
                    f"in {time.monotonic() - step:.1f}s."
                )
                step = time.monotonic()
                processed = processor.process_request(request)
                say(
                    f"  2. Server checked epoch, freshness, replay, LRS proof and rate limit, "
                    f"then ran inference ({time.monotonic() - step:.1f}s)."
                )
                response = response_builder.create_response(request, processed)
                say("  3. Server encrypted and ML-DSA-signed the response.")
                prediction = response_handler.accept_response(response)
                say(f"  4. Hospital verified the response. Synthetic toy prediction: {prediction}")

            if len(tags) > 1:
                linked = lrs.link(
                    LRSSignature(
                        b"",
                        link_tag=tags[0],
                        epoch=membership.current_epoch().epoch,
                        ring_digest=None,
                        scope=b"x",
                    ),
                    LRSSignature(
                        b"",
                        link_tag=tags[1],
                        epoch=membership.current_epoch().epoch,
                        ring_digest=None,
                        scope=b"x",
                    ),
                )
                say(
                    f"Linkability: both requests carry the same link tag -> linked={linked}. "
                    f"The server can rate-limit this hospital (limit "
                    f"{settings.rate_limit_requests}/{settings.rate_limit_window_seconds}s) "
                    f"without learning which of the {settings.demo_ring_size} members it is."
                )
            say(f"Demo completed in {time.monotonic() - started_at:.1f}s.")
            return float(prediction)
    finally:
        # Also clear client-side key material if any stage fails mid-run.
        for request_id in request_ids:
            pending.remove(request_id)
        say("Ephemeral keys and temporary model artifact discarded.")


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Entry point for ``python -m ppml_healthcare.app`` and console script."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = argparse.ArgumentParser(description="Local synthetic PPML healthcare workflow demo")
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo", help="run the local request/response flow")
    demo.add_argument(
        "--config",
        help="configuration file to use instead of config/ppml.toml (overrides PPML_CONFIG)",
    )
    args = parser.parse_args(argv)
    env = dict(os.environ if environ is None else environ)
    if args.config:
        env["PPML_CONFIG"] = args.config
    try:
        settings = load_settings(env)
        run_demo(settings, output=out)
    except (AdapterNotImplementedError, ValueError) as exc:
        print(f"Demo unavailable: {exc}", file=err)
        return 2
    except Exception as exc:
        # Keep diagnostics useful without printing request contents or key material.
        print(f"Demo failed: {type(exc).__name__}: {exc}", file=err)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
