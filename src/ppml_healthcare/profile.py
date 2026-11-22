"""Security profile: every parameter that trades speed for security.

A :class:`SecurityProfile` is passed to each actor (registry, hospital, server).
Switching between a fast demonstration and real-world use means passing a
different profile, for example ``SecurityProfile.demo()`` or
``SecurityProfile.real()``, or loading one from ``config/ppml.toml``.
"""

from __future__ import annotations

import dataclasses
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ppml_healthcare.errors import SchemaValidationError

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "ppml.toml"

#: Security strength in bits -> ML-KEM parameter set. The ``cryptography``
#: provider offers no ML-KEM-512, so the smallest choice is 192 bits.
KEM_BY_BITS = {192: "ML-KEM-768", 256: "ML-KEM-1024"}
#: Security strength in bits -> ML-DSA parameter set.
SIGNATURE_BY_BITS = {128: "ML-DSA-44", 192: "ML-DSA-65", 256: "ML-DSA-87"}
#: Security strength in bits -> MAYO parameter set used inside the LRS proof.
#: 0 selects MAYO-TOY, a deliberately insecure size for fast demonstrations.
#: MAYO-2 is used for 128 bits because it is cheaper to prove than MAYO-1.
MAYO_BY_BITS = {0: "MAYO-TOY", 128: "MAYO-2", 192: "MAYO-3", 256: "MAYO-5"}
AEAD_KEY_BITS = (128, 256)
PROOF_MODES = ("prove", "dev")
RECEIPT_KINDS = ("succinct", "composite")


@dataclass(frozen=True, slots=True)
class SecurityProfile:
    """Immutable, validated bundle of security and performance parameters.

    The defaults are the real-world profile; :meth:`demo` returns the fast
    proof-of-concept profile. Use :meth:`with_overrides` to change fields.
    """

    # Key sizes (security strength in bits).
    kem_bits: int = 192
    signature_bits: int = 192
    aead_bits: int = 256
    lrs_bits: int = 192
    # Anonymous-authentication proof backend.
    proof_mode: str = "prove"
    receipt_kind: str = "succinct"
    segment_po2: int = 0
    prove_timeout_s: int = 21_600
    verify_timeout_s: int = 900
    native_executable: str = ""
    # Protocol policy.
    protocol_version: str = "1.0"
    request_ttl_s: int = 10_800
    clock_skew_s: int = 30
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 1_048_576
    rate_limit_requests: int = 60
    rate_limit_window_s: int = 60

    def __post_init__(self) -> None:
        _require_choice("kem_bits", self.kem_bits, KEM_BY_BITS)
        _require_choice("signature_bits", self.signature_bits, SIGNATURE_BY_BITS)
        _require_choice("aead_bits", self.aead_bits, AEAD_KEY_BITS)
        _require_choice("lrs_bits", self.lrs_bits, MAYO_BY_BITS)
        _require_choice("proof_mode", self.proof_mode, PROOF_MODES)
        _require_choice("receipt_kind", self.receipt_kind, RECEIPT_KINDS)
        _require_int("segment_po2", self.segment_po2, minimum=0)
        if self.segment_po2 and not 14 <= self.segment_po2 <= 22:
            raise SchemaValidationError("segment_po2 must be 0 or 14..22")
        for name in (
            "prove_timeout_s",
            "verify_timeout_s",
            "request_ttl_s",
            "max_request_bytes",
            "max_response_bytes",
            "rate_limit_requests",
            "rate_limit_window_s",
        ):
            _require_int(name, getattr(self, name), minimum=1)
        _require_int("clock_skew_s", self.clock_skew_s, minimum=0)
        if not isinstance(self.native_executable, str):
            raise SchemaValidationError("native_executable must be a string")
        if (
            not isinstance(self.protocol_version, str)
            or not self.protocol_version
            or len(self.protocol_version) > 32
        ):
            raise SchemaValidationError("protocol_version must contain 1..32 characters")

    # -- presets -----------------------------------------------------------

    @classmethod
    def real(cls) -> SecurityProfile:
        """Real-world profile: MAYO-3, ML-DSA-65, ML-KEM-768, AES-256, succinct proofs."""
        return cls()

    @classmethod
    def demo(cls) -> SecurityProfile:
        """Fast proof-of-concept profile.

        It runs the same pipeline, including a real zero-knowledge proof, with
        small sizes: insecure MAYO-TOY keys, ML-DSA-44, AES-128 and a single
        composite proof segment (about 100 s on a CPU laptop).
        """
        return cls(
            signature_bits=128,
            aead_bits=128,
            lrs_bits=0,
            receipt_kind="composite",
            prove_timeout_s=600,
            verify_timeout_s=60,
            request_ttl_s=600,
        )

    def with_overrides(self, **changes: Any) -> SecurityProfile:
        """Return a copy with the given fields changed (validated again)."""
        unknown = set(changes) - {f.name for f in dataclasses.fields(self)}
        if unknown:
            raise SchemaValidationError(f"unknown profile fields: {', '.join(sorted(unknown))}")
        return dataclasses.replace(self, **changes)

    # -- derived parameter sets ---------------------------------------------

    @property
    def kem_parameter_set(self) -> str:
        return KEM_BY_BITS[self.kem_bits]

    @property
    def signature_parameter_set(self) -> str:
        return SIGNATURE_BY_BITS[self.signature_bits]

    @property
    def mayo_parameter_set(self) -> str:
        return MAYO_BY_BITS[self.lrs_bits]

    @property
    def insecure_key_sizes(self) -> bool:
        """True when the LRS uses forgeable MAYO-TOY keys."""
        return self.lrs_bits == 0

    @property
    def simulated_proofs(self) -> bool:
        """True when proofs are not really generated (debug-only dev mode)."""
        return self.proof_mode == "dev"

    def warnings(self) -> tuple[str, ...]:
        """Human-readable warnings for settings unsuitable for real use."""
        notes = []
        if self.insecure_key_sizes:
            notes.append("MAYO-TOY keys are deliberately tiny and forgeable (demo only)")
        if self.simulated_proofs:
            notes.append('proof_mode "dev" skips proof generation (debugging only)')
        if self.signature_bits < 192 or self.aead_bits < 256:
            notes.append("signature or AES key size is below the real-world profile")
        return tuple(notes)

    def describe(self) -> str:
        """One-paragraph summary of the parameter sets and any warnings."""
        lines = [
            f"KEM {self.kem_parameter_set} | signatures {self.signature_parameter_set} | "
            f"AES-{self.aead_bits}-GCM",
            f"LRS {self.mayo_parameter_set} | proof mode {self.proof_mode} | "
            f"{self.receipt_kind} receipt",
        ]
        lines.extend(f"WARNING: {note}" for note in self.warnings())
        return "\n".join(lines)


def _require_int(name: str, value: object, *, minimum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SchemaValidationError(f"{name} must be an integer >= {minimum}")


def _require_choice(name: str, value: object, allowed: Mapping | tuple) -> None:
    if isinstance(value, bool) or value not in allowed:
        choices = ", ".join(str(v) for v in allowed)
        raise SchemaValidationError(f"{name} must be one of: {choices}")


_FIELD_TYPES = {f.name: f.type for f in dataclasses.fields(SecurityProfile)}


def _coerce(name: str, value: Any) -> Any:
    if _FIELD_TYPES[name] == "int" and isinstance(value, str):
        return int(value.strip())
    if isinstance(value, str):
        value = value.strip()
        return value.lower() if name in {"proof_mode", "receipt_kind"} else value
    return value


def read_config_file(path: str | os.PathLike[str]) -> dict[str, dict[str, Any]]:
    """Parse a TOML config file into ``{section: {key: value}}``."""
    path = Path(path)
    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except OSError as exc:
        raise SchemaValidationError(f"cannot read configuration file {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SchemaValidationError(f"invalid TOML in configuration file {path}: {exc}") from exc
    for section, table in document.items():
        if not isinstance(table, dict):
            raise SchemaValidationError(f"config entry {section!r} must be a [section] table")
    return document


def resolve_config_path(env: Mapping[str, str]) -> Path | None:
    """Config file named by ``PPML_CONFIG``, else the default file if present."""
    ref = env.get("PPML_CONFIG", "").strip()
    if ref.lower() == "none":
        return None
    if ref:
        return Path(ref).expanduser()
    return DEFAULT_CONFIG_PATH if DEFAULT_CONFIG_PATH.is_file() else None


def load_profile(
    path: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> SecurityProfile:
    """Build a profile: real-world defaults < config file < ``PPML_<FIELD>`` env vars.

    ``path`` defaults to ``PPML_CONFIG`` or ``config/ppml.toml``. Unknown keys
    are rejected so that typos cannot silently fall back to defaults.
    """
    env = os.environ if env is None else env
    config_path = Path(path) if path is not None else resolve_config_path(env)
    values: dict[str, Any] = {}
    if config_path is not None:
        for section, table in read_config_file(config_path).items():
            for key, value in table.items():
                if key not in _FIELD_TYPES:
                    raise SchemaValidationError(f"unknown configuration key {section}.{key}")
                values[key] = value
    for name in _FIELD_TYPES:
        variable = f"PPML_{name.upper()}"
        if variable in env:
            values[name] = env[variable]
    try:
        return SecurityProfile(**{name: _coerce(name, value) for name, value in values.items()})
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SchemaValidationError):
            raise
        raise SchemaValidationError(f"invalid configuration: {exc}") from exc
