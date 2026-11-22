"""Native backend diagnostics: availability and proving-cost estimates."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ppml_healthcare.crypto.lrs import LRSAdapter
from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter, canonical_ring
from ppml_healthcare.errors import BackendError, BackendUnavailableError
from ppml_healthcare.profile import SecurityProfile
from ppml_healthcare.protocol.messages import REQUEST_AUTH_SCOPE
from ppml_healthcare.schemas import MembershipEpoch

#: Proved (padded) cycles per second measured on an 8-thread laptop CPU.
#: Pass your own figure to the estimate functions for other machines.
DEFAULT_CYCLES_PER_SECOND = 2_600.0


@dataclass(frozen=True, slots=True)
class BackendInfo:
    """Result of :func:`check_backend`."""

    available: bool
    executable: Path | None
    version: str | None = None
    image_id: str | None = None
    production_build: bool | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ProofCost:
    """Proving work for one request; ``estimated_seconds`` is approximate."""

    segments: int
    user_cycles: int
    padded_cycles: int
    estimated_seconds: float


def check_backend(profile: SecurityProfile) -> BackendInfo:
    """Report whether the native prover runs, and its version and guest image ID.

    ``production_build`` is True for binaries built with ``--features
    production``, which refuse the debugging-only dev proof mode.
    """
    try:
        adapter = MayoScopedZKLRSAdapter.from_profile(profile)
    except BackendUnavailableError as exc:
        return BackendInfo(False, None, error=str(exc))
    try:
        info = adapter.info()
    except BackendError as exc:
        return BackendInfo(False, adapter.executable, error=str(exc))
    return BackendInfo(
        available=True,
        executable=adapter.executable,
        version=str(info.get("version")),
        image_id=str(info.get("image_id")),
        production_build=bool(info.get("production")),
    )


def estimate_proof_cost(
    profile: SecurityProfile,
    ring_size: int = 2,
    *,
    cycles_per_second: float = DEFAULT_CYCLES_PER_SECOND,
) -> ProofCost:
    """Estimate proving work for a ring of ``ring_size`` with throwaway keys.

    Runs the zkVM guest once without proving (about a second).
    """
    if isinstance(ring_size, bool) or not 2 <= ring_size <= 32:
        raise ValueError("ring_size must be 2..32")
    adapter = MayoScopedZKLRSAdapter.from_profile(profile)
    keys = [adapter.generate_keypair() for _ in range(ring_size)]
    ring = canonical_ring([row for row, _ in keys])
    result = adapter.estimate(keys[0][1], ring, b"estimate", 0, REQUEST_AUTH_SCOPE)
    return _cost(result, cycles_per_second)


def estimate_with(
    lrs: LRSAdapter,
    secret: bytes,
    epoch: MembershipEpoch,
    *,
    cycles_per_second: float = DEFAULT_CYCLES_PER_SECOND,
) -> ProofCost:
    """Estimate for a real credential and ring (used by ``HospitalClient``)."""
    estimate = getattr(lrs, "estimate", None)
    if estimate is None:
        raise BackendError("this LRS backend cannot estimate proving cost")
    result = estimate(secret, epoch.members, b"estimate", epoch.epoch, REQUEST_AUTH_SCOPE)
    return _cost(result, cycles_per_second)


def _cost(result: dict[str, object], cycles_per_second: float) -> ProofCost:
    if cycles_per_second <= 0:
        raise ValueError("cycles_per_second must be positive")
    try:
        padded = int(result["padded_cycles"])  # type: ignore[arg-type]
        return ProofCost(
            segments=int(result["segments"]),  # type: ignore[arg-type]
            user_cycles=int(result["user_cycles"]),  # type: ignore[arg-type]
            padded_cycles=padded,
            estimated_seconds=round(padded / cycles_per_second, 1),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise BackendError("native backend returned a malformed estimate") from exc
