"""Deterministic toy risk model used by the demo and tests (no clinical meaning)."""

from __future__ import annotations

from collections.abc import Mapping

from ppml_healthcare.schemas import FeatureSchema, FeatureSpec

TOY_RISK_MODEL_ID = "toy-risk"

#: Synthetic inputs and their accepted ranges.
TOY_RISK_SCHEMA = FeatureSchema(
    (
        FeatureSpec("age_years", 0, 120),
        FeatureSpec("systolic_bp", 40, 300),
        FeatureSpec("diastolic_bp", 20, 200),
        FeatureSpec("bmi", 5, 100),
    )
)


def toy_risk_predictor(features: Mapping[str, float]) -> float:
    """Weighted, normalised sum in [0, 1]; a workflow demo, not a clinical score."""
    score = (
        float(features["age_years"]) / 120.0 * 0.25
        + float(features["systolic_bp"]) / 300.0 * 0.35
        + float(features["diastolic_bp"]) / 200.0 * 0.15
        + float(features["bmi"]) / 100.0 * 0.25
    )
    return round(score, 6)
