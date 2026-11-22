"""Model catalogue, predictor contract and the toy demo model."""

from ppml_healthcare.models.registry import ModelCatalog, Predictor, compute_artifact_sha256
from ppml_healthcare.models.toy import TOY_RISK_MODEL_ID, TOY_RISK_SCHEMA, toy_risk_predictor

__all__ = [
    "TOY_RISK_MODEL_ID",
    "TOY_RISK_SCHEMA",
    "ModelCatalog",
    "Predictor",
    "compute_artifact_sha256",
    "toy_risk_predictor",
]
