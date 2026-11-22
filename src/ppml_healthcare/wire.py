"""Wire format: turn protocol objects into bytes and back, for any transport.

Encoding is canonical JSON (sorted keys, base64 ``{"$bytes": ...}`` for
binary fields, UTC ISO-8601 timestamps). Decoding is strict: unknown or
missing fields, wrong types and oversized input are rejected before any
cryptographic processing.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeVar

from ppml_healthcare.errors import SchemaValidationError
from ppml_healthcare.schemas import (
    EncryptedPayload,
    FeatureSchema,
    FeatureSpec,
    MembershipEpoch,
    ModelDescriptor,
    ModelInfo,
    RequestEnvelope,
    ResponseEnvelope,
    ServerPublicKeys,
)
from ppml_healthcare.serialization import canonical_bytes

T = TypeVar("T")
_DEFAULT_LIMIT = 16 * 1_048_576


def encode_request(request: RequestEnvelope) -> bytes:
    return _encode(request, RequestEnvelope)


def decode_request(data: bytes, *, max_bytes: int = _DEFAULT_LIMIT) -> RequestEnvelope:
    """Parse a request; pass ``profile.max_request_bytes`` as ``max_bytes``."""
    return _decode(data, max_bytes, _request_from)


def encode_response(response: ResponseEnvelope) -> bytes:
    return _encode(response, ResponseEnvelope)


def decode_response(data: bytes, *, max_bytes: int = _DEFAULT_LIMIT) -> ResponseEnvelope:
    """Parse a response; pass ``profile.max_response_bytes`` as ``max_bytes``."""
    return _decode(data, max_bytes, _response_from)


def encode_epoch(epoch: MembershipEpoch) -> bytes:
    return _encode(epoch, MembershipEpoch)


def decode_epoch(data: bytes, *, max_bytes: int = _DEFAULT_LIMIT) -> MembershipEpoch:
    """Parse an epoch. Its signature is checked separately by ``verify_epoch``."""
    return _decode(data, max_bytes, _epoch_from)


def encode_model_catalog(models: tuple[ModelInfo, ...]) -> bytes:
    if not isinstance(models, tuple) or any(not isinstance(m, ModelInfo) for m in models):
        raise SchemaValidationError("model catalog must be a tuple of ModelInfo")
    return canonical_bytes({"models": models})


def decode_model_catalog(data: bytes, *, max_bytes: int = _DEFAULT_LIMIT) -> tuple[ModelInfo, ...]:
    def parse(obj: dict[str, Any]) -> tuple[ModelInfo, ...]:
        _expect_keys(obj, {"models"})
        return tuple(_model_info_from(_obj(m, "model")) for m in _list(obj["models"], "models"))

    return _decode(data, max_bytes, parse)


def encode_server_public_keys(keys: ServerPublicKeys) -> bytes:
    return _encode(keys, ServerPublicKeys)


def decode_server_public_keys(data: bytes, *, max_bytes: int = _DEFAULT_LIMIT) -> ServerPublicKeys:
    def parse(obj: dict[str, Any]) -> ServerPublicKeys:
        _expect_keys(
            obj,
            {
                "kem_parameter_set",
                "kem_public_key",
                "signature_parameter_set",
                "signature_public_key",
            },
        )
        return ServerPublicKeys(
            kem_parameter_set=_str(obj["kem_parameter_set"]),
            kem_public_key=_bytes(obj["kem_public_key"]),
            signature_parameter_set=_str(obj["signature_parameter_set"]),
            signature_public_key=_bytes(obj["signature_public_key"]),
        )

    return _decode(data, max_bytes, parse)


# -- encoding/decoding machinery ---------------------------------------------


def _encode(value: Any, kind: type) -> bytes:
    if not isinstance(value, kind):
        raise SchemaValidationError(f"expected a {kind.__name__}")
    return canonical_bytes(value)


def _decode(data: bytes, max_bytes: int, parse: Callable[[dict[str, Any]], T]) -> T:
    if not isinstance(data, (bytes, bytearray)):
        raise SchemaValidationError("wire data must be bytes")
    if len(data) > max_bytes:
        raise SchemaValidationError("wire message exceeds the size limit")
    try:
        obj = json.loads(bytes(data).decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SchemaValidationError("wire message is not valid JSON") from exc
    try:
        return parse(_obj(obj, "message"))
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, SchemaValidationError):
            raise
        raise SchemaValidationError(f"malformed wire message: {exc}") from exc


def _request_from(obj: dict[str, Any]) -> RequestEnvelope:
    _expect_keys(
        obj,
        {
            "protocol_version",
            "epoch",
            "model",
            "request_id",
            "created_at",
            "expires_at",
            "kem_ciphertext",
            "encrypted_features",
            "lrs_proof",
            "response_association",
            "link_tag",
        },
    )
    return RequestEnvelope(
        protocol_version=_str(obj["protocol_version"]),
        epoch=_int(obj["epoch"]),
        model=_model_from(_obj(obj["model"], "model")),
        request_id=_str(obj["request_id"]),
        created_at=_time(obj["created_at"]),
        expires_at=None if obj["expires_at"] is None else _time(obj["expires_at"]),
        kem_ciphertext=_bytes(obj["kem_ciphertext"]),
        encrypted_features=_payload_from(_obj(obj["encrypted_features"], "payload")),
        lrs_proof=_bytes(obj["lrs_proof"]),
        response_association=_optional_bytes(obj["response_association"]),
        link_tag=_optional_bytes(obj["link_tag"]),
    )


def _response_from(obj: dict[str, Any]) -> ResponseEnvelope:
    _expect_keys(
        obj,
        {
            "protocol_version",
            "request_id",
            "model",
            "response_type",
            "encrypted_prediction",
            "response_association",
            "server_signature",
        },
    )
    return ResponseEnvelope(
        protocol_version=_str(obj["protocol_version"]),
        request_id=_str(obj["request_id"]),
        model=_model_from(_obj(obj["model"], "model")),
        response_type=_str(obj["response_type"]),
        encrypted_prediction=_payload_from(_obj(obj["encrypted_prediction"], "payload")),
        response_association=_optional_bytes(obj["response_association"]),
        server_signature=_bytes(obj["server_signature"]),
    )


def _epoch_from(obj: dict[str, Any]) -> MembershipEpoch:
    _expect_keys(obj, {"epoch", "issued_at", "members", "registry_digest", "signature"})
    return MembershipEpoch(
        epoch=_int(obj["epoch"]),
        issued_at=_time(obj["issued_at"]),
        members=tuple(_bytes(m) for m in _list(obj["members"], "members")),
        registry_digest=_str(obj["registry_digest"]),
        signature=_bytes(obj["signature"]),
    )


def _model_from(obj: dict[str, Any]) -> ModelDescriptor:
    _expect_keys(obj, {"model_id", "model_version", "model_hash"})
    return ModelDescriptor(
        model_id=_str(obj["model_id"]),
        model_version=_str(obj["model_version"]),
        model_hash=_str(obj["model_hash"]),
    )


def _model_info_from(obj: dict[str, Any]) -> ModelInfo:
    _expect_keys(obj, {"descriptor", "feature_schema"})
    schema = _obj(obj["feature_schema"], "feature_schema")
    _expect_keys(schema, {"features"})
    specs = []
    for raw in _list(schema["features"], "features"):
        spec = _obj(raw, "feature")
        _expect_keys(spec, {"name", "minimum", "maximum"})
        specs.append(FeatureSpec(_str(spec["name"]), spec["minimum"], spec["maximum"]))
    return ModelInfo(
        descriptor=_model_from(_obj(obj["descriptor"], "descriptor")),
        feature_schema=FeatureSchema(tuple(specs)),
    )


def _payload_from(obj: dict[str, Any]) -> EncryptedPayload:
    _expect_keys(obj, {"nonce", "ciphertext"})
    return EncryptedPayload(nonce=_bytes(obj["nonce"]), ciphertext=_bytes(obj["ciphertext"]))


def _expect_keys(obj: dict[str, Any], keys: set[str]) -> None:
    if set(obj) != keys:
        missing, extra = keys - set(obj), set(obj) - keys
        raise SchemaValidationError(
            f"unexpected fields (missing: {sorted(missing)}, extra: {sorted(extra)})"
        )


def _obj(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SchemaValidationError(f"{what} must be a JSON object")
    return value


def _list(value: Any, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise SchemaValidationError(f"{what} must be a JSON array")
    return value


def _str(value: Any) -> str:
    if not isinstance(value, str):
        raise SchemaValidationError("expected a string")
    return value


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaValidationError("expected an integer")
    return value


def _bytes(value: Any) -> bytes:
    if (
        not isinstance(value, dict)
        or set(value) != {"$bytes"}
        or not isinstance(value["$bytes"], str)
    ):
        raise SchemaValidationError('binary fields must be {"$bytes": base64}')
    try:
        return base64.b64decode(value["$bytes"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SchemaValidationError("invalid base64 in binary field") from exc


def _optional_bytes(value: Any) -> bytes | None:
    return None if value is None else _bytes(value)


def _time(value: Any) -> datetime:
    text = _str(value)
    if not text.endswith("Z"):
        raise SchemaValidationError("timestamps must be UTC (suffix Z)")
    parsed = datetime.fromisoformat(text[:-1] + "+00:00")
    if parsed.utcoffset() != UTC.utcoffset(parsed):
        raise SchemaValidationError("timestamps must be UTC")
    return parsed
