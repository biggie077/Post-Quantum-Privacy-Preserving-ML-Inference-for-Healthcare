"""Typed protocol envelopes, membership epochs and model feature schemas.

These models validate data shape only. They do not establish cryptographic
validity, authorization, privacy, or clinical meaning.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TypeAlias

from ppml_healthcare.errors import SchemaValidationError

_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_FEATURE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_OPAQUE_FIELD_BYTES = 16 * 1_048_576

#: Feature values submitted for one inference: ``{feature_name: number}``.
Features: TypeAlias = Mapping[str, float]
#: A model's scalar output.
Prediction: TypeAlias = float | int


def _require_nonempty_string(name: str, value: str, max_length: int = 256) -> None:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise SchemaValidationError(f"{name} must contain 1..{max_length} characters")


def _require_bytes(name: str, value: bytes, *, maximum: int = _MAX_OPAQUE_FIELD_BYTES) -> None:
    if not isinstance(value, bytes) or len(value) > maximum:
        raise SchemaValidationError(f"{name} must be bytes no larger than {maximum} bytes")


def _require_utc_datetime(name: str, value: datetime | None) -> None:
    if value is not None and (value.tzinfo is None or value.utcoffset() != UTC.utcoffset(value)):
        raise SchemaValidationError(f"{name} must be timezone-aware UTC")


def _require_request_id(value: str) -> None:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise SchemaValidationError("request_id must be a UUID string") from exc
    if str(parsed) != value.lower():
        raise SchemaValidationError("request_id must use canonical UUID text")


def _is_number(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    """One named numeric model input with an inclusive allowed range."""

    name: str
    minimum: float
    maximum: float

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _FEATURE_NAME.fullmatch(self.name):
            raise SchemaValidationError("feature name must be lowercase snake_case")
        if not _is_number(self.minimum) or not _is_number(self.maximum):
            raise SchemaValidationError("feature bounds must be numbers")
        if not (math.isfinite(self.minimum) and math.isfinite(self.maximum)):
            raise SchemaValidationError("feature bounds must be finite")
        if self.minimum > self.maximum:
            raise SchemaValidationError("feature minimum exceeds maximum")


@dataclass(frozen=True, slots=True)
class FeatureSchema:
    """The exact set of features a model accepts.

    Both the hospital (before encrypting) and the server (after decrypting)
    validate submitted features against the model's schema.
    """

    features: tuple[FeatureSpec, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.features, tuple) or not self.features:
            raise SchemaValidationError("a feature schema needs at least one FeatureSpec")
        if any(not isinstance(spec, FeatureSpec) for spec in self.features):
            raise SchemaValidationError("feature schema entries must be FeatureSpec values")
        names = [spec.name for spec in self.features]
        if len(set(names)) != len(names):
            raise SchemaValidationError("feature names must be unique")

    @property
    def names(self) -> frozenset[str]:
        return frozenset(spec.name for spec in self.features)

    def validate(self, values: Mapping[str, object]) -> dict[str, float | int]:
        """Return the values if they match the schema exactly, else raise."""
        if not isinstance(values, Mapping):
            raise SchemaValidationError("features must be a mapping of name to number")
        if set(values) != self.names:
            raise SchemaValidationError("features do not match the model's feature names")
        checked: dict[str, float | int] = {}
        for spec in self.features:
            value = values[spec.name]
            if not _is_number(value) or not math.isfinite(float(value)):
                raise SchemaValidationError(f"{spec.name} must be a finite number")
            if not spec.minimum <= value <= spec.maximum:
                raise SchemaValidationError(f"{spec.name} is outside its allowed range")
            checked[spec.name] = value
        return checked


@dataclass(frozen=True, slots=True)
class EncryptedPayload:
    """Ciphertext container. Authentication and decryption are adapter concerns."""

    nonce: bytes
    ciphertext: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.nonce, bytes) or len(self.nonce) != 12:
            raise SchemaValidationError(
                "nonce must be exactly 12 bytes for the planned GCM profile"
            )
        _require_bytes("ciphertext", self.ciphertext)


@dataclass(frozen=True, slots=True)
class ModelDescriptor:
    model_id: str
    model_version: str
    model_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.model_id, str) or not _MODEL_ID.fullmatch(self.model_id):
            raise SchemaValidationError("model_id has an invalid format")
        _require_nonempty_string("model_version", self.model_version, 64)
        if not isinstance(self.model_hash, str) or not _HEX_256.fullmatch(self.model_hash):
            raise SchemaValidationError("model_hash must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True, slots=True)
class ModelInfo:
    """What a server publishes about a model: its pinned identity and inputs."""

    descriptor: ModelDescriptor
    feature_schema: FeatureSchema

    def __post_init__(self) -> None:
        if not isinstance(self.descriptor, ModelDescriptor):
            raise SchemaValidationError("descriptor must be a ModelDescriptor")
        if not isinstance(self.feature_schema, FeatureSchema):
            raise SchemaValidationError("feature_schema must be a FeatureSchema")


@dataclass(frozen=True, slots=True)
class ServerPublicKeys:
    """What a server publishes so hospitals can encrypt to it and verify it."""

    kem_parameter_set: str
    kem_public_key: bytes
    signature_parameter_set: str
    signature_public_key: bytes

    def __post_init__(self) -> None:
        _require_nonempty_string("kem_parameter_set", self.kem_parameter_set, 32)
        _require_nonempty_string("signature_parameter_set", self.signature_parameter_set, 32)
        for name in ("kem_public_key", "signature_public_key"):
            value = getattr(self, name)
            _require_bytes(name, value)
            if not value:
                raise SchemaValidationError(f"{name} must not be empty")


@dataclass(frozen=True, slots=True)
class RequestEnvelope:
    protocol_version: str
    epoch: int
    model: ModelDescriptor
    request_id: str
    created_at: datetime
    expires_at: datetime | None
    kem_ciphertext: bytes
    encrypted_features: EncryptedPayload
    lrs_proof: bytes
    response_association: bytes | None = None
    link_tag: bytes | None = None

    def __post_init__(self) -> None:
        _require_nonempty_string("protocol_version", self.protocol_version, 32)
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 0:
            raise SchemaValidationError("epoch must be a non-negative integer")
        if not isinstance(self.model, ModelDescriptor):
            raise SchemaValidationError("model must be a ModelDescriptor")
        _require_request_id(self.request_id)
        if not isinstance(self.created_at, datetime):
            raise SchemaValidationError("created_at must be a datetime")
        _require_utc_datetime("created_at", self.created_at)
        _require_utc_datetime("expires_at", self.expires_at)
        if self.expires_at is not None and self.expires_at <= self.created_at:
            raise SchemaValidationError("expires_at must be later than created_at")
        _require_bytes("kem_ciphertext", self.kem_ciphertext)
        if not isinstance(self.encrypted_features, EncryptedPayload):
            raise SchemaValidationError("encrypted_features must be an EncryptedPayload")
        _require_bytes("lrs_proof", self.lrs_proof)
        if self.response_association is not None:
            _require_bytes("response_association", self.response_association)
        if self.link_tag is not None:
            _require_bytes("link_tag", self.link_tag)
            if len(self.link_tag) != 32:
                raise SchemaValidationError("link_tag must be 32 bytes")


@dataclass(frozen=True, slots=True)
class ResponseEnvelope:
    protocol_version: str
    request_id: str
    model: ModelDescriptor
    response_type: str
    encrypted_prediction: EncryptedPayload
    response_association: bytes | None
    server_signature: bytes

    def __post_init__(self) -> None:
        _require_nonempty_string("protocol_version", self.protocol_version, 32)
        _require_request_id(self.request_id)
        if not isinstance(self.model, ModelDescriptor):
            raise SchemaValidationError("model must be a ModelDescriptor")
        _require_nonempty_string("response_type", self.response_type, 64)
        if not isinstance(self.encrypted_prediction, EncryptedPayload):
            raise SchemaValidationError("encrypted_prediction must be an EncryptedPayload")
        if self.response_association is not None:
            _require_bytes("response_association", self.response_association)
        _require_bytes("server_signature", self.server_signature)


@dataclass(frozen=True, slots=True)
class MembershipEpoch:
    """An immutable, registry-signed snapshot of the anonymous ring.

    ``members`` are public LRS member rows in canonical (sorted) order.
    ``signature`` is the registry authority's ML-DSA signature over the
    epoch number, issue time and members; verify it with
    :func:`ppml_healthcare.verify_epoch` before trusting the snapshot.
    """

    epoch: int
    issued_at: datetime
    members: tuple[bytes, ...]
    registry_digest: str
    signature: bytes = b""

    def __post_init__(self) -> None:
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 0:
            raise SchemaValidationError("epoch must be a non-negative integer")
        _require_utc_datetime("issued_at", self.issued_at)
        if not isinstance(self.members, tuple) or any(
            not isinstance(key, bytes) for key in self.members
        ):
            raise SchemaValidationError("members must be a tuple of opaque public-key bytes")
        if len(self.members) != len(set(self.members)):
            raise SchemaValidationError("membership epoch cannot contain duplicate public keys")
        if not isinstance(self.registry_digest, str) or not _HEX_256.fullmatch(
            self.registry_digest
        ):
            raise SchemaValidationError("registry_digest must be a lowercase SHA-256 hex digest")
        _require_bytes("signature", self.signature)
