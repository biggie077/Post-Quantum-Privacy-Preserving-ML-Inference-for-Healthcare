"""Validated process configuration (no secrets are ever loaded from config).

Settings come from three layers, later ones winning:

1. the safe built-in defaults on :class:`Settings` (real-world profile);
2. the base TOML file ``config/ppml.toml`` (or the file named by
   ``PPML_CONFIG``; ``PPML_CONFIG=none`` skips the file);
3. ``PPML_<FIELD_NAME>`` environment variables, e.g. ``PPML_LRS_PROOF_MODE``.

The base file ships with the fast *demo* profile selected and documents the
preferred real-world value next to every field.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from ppml_healthcare.errors import SchemaValidationError

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "ppml.toml"

# Security strength (bits) -> parameter set. ML-KEM-512 is not offered by the
# `cryptography` provider, so the KEM starts at 192 bits.
_KEM_BY_BITS = {192: "ML-KEM-768", 256: "ML-KEM-1024"}
_SIGNATURE_BY_BITS = {128: "ML-DSA-44", 192: "ML-DSA-65", 256: "ML-DSA-87"}
# MAYO-2 is used for 128 bits: same NIST level as MAYO-1 but ~2x cheaper to
# prove inside the zkVM. 0 selects MAYO-TOY: tiny, deliberately INSECURE
# parameters that let a real proof finish in well under a minute.
_MAYO_BY_BITS = {0: "MAYO-TOY", 128: "MAYO-2", 192: "MAYO-3", 256: "MAYO-5"}
_AEAD_KEY_BITS = {128, 256}

# Legacy/alternate environment variable names.
_ENV_ALIASES = {
    "environment": ("PPML_ENV",),
    "lrs_executable": ("PPML_MSZ_LRS_EXECUTABLE",),
}


@dataclass(frozen=True, slots=True)
class Settings:
    # --- general -----------------------------------------------------------
    environment: str = "development"
    protocol_version: str = "1.0"
    log_level: str = "INFO"
    # --- key sizes / security strength in bits ------------------------------
    kem_security_bits: int = 192
    signature_security_bits: int = 192
    aead_key_bits: int = 256
    lrs_security_bits: int = 192
    # --- anonymous LRS proof backend ----------------------------------------
    lrs_proof_mode: str = "prove"
    lrs_receipt_kind: str = "succinct"
    lrs_segment_po2: int = 0  # 0 = RISC Zero default (2^20 cycles)
    lrs_sign_timeout_seconds: int = 21_600
    lrs_timeout_seconds: int = 900
    lrs_executable: str = ""  # "" = native/msz_lrs/target/release/ppml-msz-lrs
    # --- protocol policy ------------------------------------------------------
    # Request lifetime used by the client (expiry) and the server (maximum age).
    # A request is timestamped before its LRS proof is generated, so this must
    # exceed the proving time.
    request_ttl_seconds: int = 300
    clock_skew_seconds: int = 30
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 1_048_576
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60
    # --- demo ---------------------------------------------------------------
    demo_ring_size: int = 2
    demo_request_count: int = 1

    def __post_init__(self) -> None:
        if self.environment not in {"development", "test"}:
            raise SchemaValidationError("environment must be development or test")
        if not self.protocol_version or len(self.protocol_version) > 32:
            raise SchemaValidationError("protocol_version must contain 1..32 characters")
        for name in (
            "max_request_bytes",
            "max_response_bytes",
            "request_ttl_seconds",
            "lrs_sign_timeout_seconds",
            "lrs_timeout_seconds",
            "rate_limit_requests",
            "rate_limit_window_seconds",
        ):
            _require_int(name, getattr(self, name), minimum=1)
        _require_int("clock_skew_seconds", self.clock_skew_seconds, minimum=0)
        _require_int("demo_ring_size", self.demo_ring_size, minimum=2)
        _require_int("demo_request_count", self.demo_request_count, minimum=1)
        if self.demo_ring_size > 32:
            raise SchemaValidationError("demo_ring_size must be 2..32")
        _require_int("lrs_segment_po2", self.lrs_segment_po2, minimum=0)
        if self.lrs_segment_po2 and not 14 <= self.lrs_segment_po2 <= 22:
            raise SchemaValidationError("lrs_segment_po2 must be 0 or 14..22")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise SchemaValidationError("unsupported log_level")
        _require_choice("kem_security_bits", self.kem_security_bits, _KEM_BY_BITS)
        _require_choice("signature_security_bits", self.signature_security_bits, _SIGNATURE_BY_BITS)
        _require_choice("aead_key_bits", self.aead_key_bits, _AEAD_KEY_BITS)
        _require_choice("lrs_security_bits", self.lrs_security_bits, _MAYO_BY_BITS)
        _require_choice("lrs_proof_mode", self.lrs_proof_mode, {"prove", "dev"})
        _require_choice("lrs_receipt_kind", self.lrs_receipt_kind, {"succinct", "composite"})
        if not isinstance(self.lrs_executable, str):
            raise SchemaValidationError("lrs_executable must be a string")

    @property
    def kem_parameter_set(self) -> str:
        return _KEM_BY_BITS[self.kem_security_bits]

    @property
    def signature_parameter_set(self) -> str:
        return _SIGNATURE_BY_BITS[self.signature_security_bits]

    @property
    def mayo_parameter_set(self) -> str:
        return _MAYO_BY_BITS[self.lrs_security_bits]

    @property
    def insecure_key_sizes(self) -> bool:
        """True when the LRS uses the toy (forgeable) MAYO parameters."""
        return self.lrs_security_bits == 0

    @property
    def insecure_demo_proofs(self) -> bool:
        """True when LRS proofs are simulated rather than really proved."""
        return self.lrs_proof_mode == "dev"


def _require_int(name: str, value: object, *, minimum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SchemaValidationError(f"{name} must be an integer >= {minimum}")


def _require_choice(name: str, value: object, allowed: Mapping | set) -> None:
    if isinstance(value, bool) or value not in allowed:
        choices = ", ".join(str(v) for v in sorted(allowed))
        raise SchemaValidationError(f"{name} must be one of: {choices}")


_FIELD_TYPES = {f.name: f.type for f in fields(Settings)}


def _coerce(name: str, value: Any) -> Any:
    """Convert config/env values to the field's declared type."""
    kind = _FIELD_TYPES[name]
    if kind == "int":
        if isinstance(value, str):
            value = int(value.strip())
        return value
    if isinstance(value, str):
        value = value.strip()
        if name == "log_level":
            return value.upper()
        if name in {"lrs_proof_mode", "lrs_receipt_kind"}:
            return value.lower()
    return value


def _read_config_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except OSError as exc:
        raise SchemaValidationError(f"cannot read configuration file {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SchemaValidationError(f"invalid TOML in configuration file {path}: {exc}") from exc
    values: dict[str, Any] = {}
    for section, table in document.items():
        if not isinstance(table, dict):
            raise SchemaValidationError(f"config entry {section!r} must be a [section] table")
        for key, value in table.items():
            if key not in _FIELD_TYPES:
                raise SchemaValidationError(f"unknown configuration key {section}.{key}")
            if key in values:
                raise SchemaValidationError(f"configuration key {key} is set twice")
            values[key] = value
    return values


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Load settings from the base config file, then environment overrides."""
    env = os.environ if environ is None else environ
    config_ref = env.get("PPML_CONFIG", "").strip()
    values: dict[str, Any] = {}
    if config_ref.lower() != "none":
        path = Path(config_ref).expanduser() if config_ref else DEFAULT_CONFIG_PATH
        if config_ref or path.is_file():
            values.update(_read_config_file(path))
    for name in _FIELD_TYPES:
        for variable in (f"PPML_{name.upper()}", *_ENV_ALIASES.get(name, ())):
            if variable in env:
                values[name] = env[variable]
                break
    try:
        return Settings(**{name: _coerce(name, value) for name, value in values.items()})
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SchemaValidationError):
            raise
        raise SchemaValidationError(f"invalid configuration: {exc}") from exc
