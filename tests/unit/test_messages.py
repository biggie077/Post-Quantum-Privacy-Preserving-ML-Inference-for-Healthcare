"""Strict decoding of decrypted features and predictions."""

from __future__ import annotations

import pytest

import ppml_healthcare as ppml
from ppml_healthcare.errors import ProtocolRejectedError
from ppml_healthcare.protocol.messages import (
    decode_features,
    decode_prediction,
    encode_features,
    encode_prediction,
)
from tests.conftest import PATIENT

SCHEMA = ppml.TOY_RISK_SCHEMA


def test_feature_round_trip() -> None:
    assert decode_features(encode_features(PATIENT), SCHEMA) == PATIENT


@pytest.mark.parametrize(
    "plaintext",
    [
        b"not json",
        b"[1, 2]",
        b'{"age_years": 42}',
        b'{"age_years":42,"age_years":43,"bmi":24.5,"diastolic_bp":80,"systolic_bp":120}',
        b'{"age_years":NaN,"bmi":24.5,"diastolic_bp":80,"systolic_bp":120}',
        b'{"age_years":500,"bmi":24.5,"diastolic_bp":80,"systolic_bp":120}',
        b'{"age_years":true,"bmi":24.5,"diastolic_bp":80,"systolic_bp":120}',
        b'{ "age_years":42,"bmi":24.5,"diastolic_bp":80,"systolic_bp":120}',
    ],
)
def test_malformed_or_non_canonical_features_are_rejected(plaintext: bytes) -> None:
    with pytest.raises(ProtocolRejectedError):
        decode_features(plaintext, SCHEMA)


def test_prediction_round_trip_and_strictness() -> None:
    assert decode_prediction(encode_prediction(0.25)) == 0.25
    for bad in (b'{"prediction": true}', b'{"prediction": 1, "x": 2}', b'{"prediction":NaN}'):
        with pytest.raises(ProtocolRejectedError):
            decode_prediction(bad)


def test_feature_schema_rules() -> None:
    with pytest.raises(ppml.SchemaValidationError, match="unique"):
        ppml.FeatureSchema((ppml.FeatureSpec("a", 0, 1), ppml.FeatureSpec("a", 0, 1)))
    with pytest.raises(ppml.SchemaValidationError, match="snake_case"):
        ppml.FeatureSpec("Bad Name", 0, 1)
    with pytest.raises(ppml.SchemaValidationError, match="exceeds"):
        ppml.FeatureSpec("a", 2, 1)
