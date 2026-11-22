"""Canonical byte encodings that the hospital and server must agree on.

Every value that is encrypted, used as AES-GCM associated data, fed to the
KDF, or signed is produced here, so that both sides derive identical bytes.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from datetime import datetime

from ppml_healthcare.errors import ProtocolRejectedError, SchemaValidationError
from ppml_healthcare.schemas import (
    FeatureSchema,
    MembershipEpoch,
    ModelDescriptor,
    Prediction,
    RequestEnvelope,
    ResponseEnvelope,
)
from ppml_healthcare.serialization import canonical_bytes

#: LRS scope for request authorization; link tags are compared within it.
REQUEST_AUTH_SCOPE = b"ppml-healthcare/request-auth/v1"
PREDICTION_RESPONSE_TYPE = "prediction"
EPOCH_SIGNATURE_CONTEXT = b"PPML-Healthcare-Epoch-v1"
RESPONSE_SIGNATURE_CONTEXT = b"PPML-Healthcare-Response-v1"


# -- request ---------------------------------------------------------------


def request_key_derivation_context(*, protocol_version: str, request_id: str) -> bytes:
    """HKDF ``info`` for the per-request AES key."""
    return canonical_bytes(
        {
            "protocol_version": protocol_version,
            "purpose": "request-aes-256-gcm",
            "request_id": request_id,
        }
    )


def request_associated_data(
    *, protocol_version: str, epoch: int, model: ModelDescriptor, request_id: str
) -> bytes:
    """AES-GCM AAD binding the encrypted features to the request metadata."""
    return canonical_bytes(
        {
            "protocol_version": protocol_version,
            "epoch": epoch,
            "model": model,
            "request_id": request_id,
            "purpose": "encrypted-features",
        }
    )


def request_authentication_message(request: RequestEnvelope, *, ring_digest: bytes) -> bytes:
    """Binary request core that the LRS proof signs.

    Covers every request field except the proof and link tag, plus the exact
    ring digest, so a proof cannot be moved to another request or ring.
    """
    if not isinstance(ring_digest, bytes) or len(ring_digest) != 32:
        raise SchemaValidationError("ring_digest must be 32 bytes")
    payload = bytearray(b"MSZ-LRS/request-core-encoding/v1")
    payload += _length_prefixed(request.protocol_version.encode("utf-8"))
    payload += request.epoch.to_bytes(8, "big")
    payload += ring_digest
    payload += _length_prefixed(request.request_id.encode("utf-8"))
    payload += _unix_seconds(request.created_at)
    if request.expires_at is None:
        payload += b"\x00"
    else:
        payload += b"\x01" + _unix_seconds(request.expires_at)
    payload += _length_prefixed(request.model.model_id.encode("utf-8"))
    payload += _length_prefixed(request.model.model_version.encode("utf-8"))
    payload += bytes.fromhex(request.model.model_hash)
    payload += _length_prefixed(request.kem_ciphertext)
    payload += request.encrypted_features.nonce
    payload += _length_prefixed(request.encrypted_features.ciphertext)
    # Binds the response-correlation token so it cannot be swapped after
    # anonymous authorization.
    payload += _length_prefixed(request.response_association or b"")
    return bytes(payload)


def encode_features(features: Mapping[str, float | int]) -> bytes:
    """Canonical plaintext for encrypted features (sorted-key JSON)."""
    return canonical_bytes(dict(features))


def decode_features(plaintext: bytes, schema: FeatureSchema) -> dict[str, float | int]:
    """Strictly parse decrypted features and validate them against ``schema``."""
    value = _strict_json_object(plaintext, "decrypted features")
    try:
        features = schema.validate(value)
    except SchemaValidationError as exc:
        raise ProtocolRejectedError("decrypted features failed schema validation") from exc
    if encode_features(features) != plaintext:
        raise ProtocolRejectedError("decrypted features are not canonically encoded")
    return features


# -- response --------------------------------------------------------------


def response_associated_data(
    *,
    protocol_version: str,
    request_id: str,
    model: ModelDescriptor,
    response_type: str,
    response_association: bytes | None,
) -> bytes:
    """AES-GCM AAD for the response metadata and its correlation token."""
    return canonical_bytes(
        {
            "protocol_version": protocol_version,
            "request_id": request_id,
            "model": model,
            "response_type": response_type,
            "response_association": response_association,
            "purpose": "encrypted-prediction",
        }
    )


def response_authentication_message(response: ResponseEnvelope) -> bytes:
    """Response fields covered by the server's ML-DSA signature."""
    return canonical_bytes(
        {
            "protocol_version": response.protocol_version,
            "request_id": response.request_id,
            "model": response.model,
            "response_type": response.response_type,
            "encrypted_prediction": response.encrypted_prediction,
            "response_association": response.response_association,
        }
    )


def validate_prediction(value: object) -> Prediction:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ProtocolRejectedError("prediction must be a finite number")
    if not math.isfinite(float(value)):
        raise ProtocolRejectedError("prediction must be a finite number")
    return value


def encode_prediction(prediction: Prediction) -> bytes:
    return canonical_bytes({"prediction": validate_prediction(prediction)})


def decode_prediction(plaintext: bytes) -> Prediction:
    value = _strict_json_object(plaintext, "decrypted prediction")
    if set(value) != {"prediction"}:
        raise ProtocolRejectedError("decrypted prediction has an invalid schema")
    prediction = validate_prediction(value["prediction"])
    if encode_prediction(prediction) != plaintext:
        raise ProtocolRejectedError("decrypted prediction is not canonical")
    return prediction


# -- membership epochs -------------------------------------------------------


def epoch_record(epoch: int, issued_at: datetime, members: tuple[bytes, ...]) -> bytes:
    """Canonical epoch content that the registry digests and signs."""
    return canonical_bytes({"epoch": epoch, "issued_at": issued_at, "members": members})


def epoch_signing_message(epoch: MembershipEpoch) -> bytes:
    return epoch_record(epoch.epoch, epoch.issued_at, epoch.members)


# -- helpers -----------------------------------------------------------------


def _length_prefixed(raw: bytes) -> bytes:
    if len(raw) >= 2**32:
        raise SchemaValidationError("request field exceeds U32 length")
    return len(raw).to_bytes(4, "big") + raw


def _unix_seconds(value: datetime) -> bytes:
    timestamp = int(value.timestamp())
    if not 0 <= timestamp < 2**64:
        raise SchemaValidationError("request timestamp is outside U64 range")
    return timestamp.to_bytes(8, "big")


def _strict_json_object(plaintext: bytes, what: str) -> dict[str, object]:
    """Parse JSON rejecting duplicate keys, NaN/Infinity and non-objects."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = item
        return result

    def reject_constant(name: str) -> None:
        raise ValueError(f"non-finite JSON constant is forbidden: {name}")

    if not isinstance(plaintext, bytes):
        raise ProtocolRejectedError(f"{what} must be bytes")
    try:
        value = json.loads(
            plaintext.decode("utf-8", errors="strict"),
            object_pairs_hook=unique,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ProtocolRejectedError(f"{what} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolRejectedError(f"{what} must be a JSON object")
    return value
