"""Server-side catalogue of models pinned to their artifact SHA-256."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ppml_healthcare.errors import (
    ModelArtifactMismatchError,
    RegistryConflictError,
    RegistryError,
    SchemaValidationError,
)
from ppml_healthcare.schemas import FeatureSchema, ModelDescriptor, ModelInfo, Prediction

#: A model implementation: validated features in, one number out.
Predictor = Callable[[Mapping[str, float]], Prediction]


def compute_artifact_sha256(artifact_path: str | Path) -> str:
    """SHA-256 of the exact artifact bytes, streamed in bounded chunks."""
    path = Path(artifact_path)
    try:
        if not path.is_file():
            raise RegistryError("model artifact path must name a regular file")
        digest = hashlib.sha256()
        with path.open("rb") as artifact:
            for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        raise RegistryError("unable to read model artifact") from exc


@dataclass(frozen=True, slots=True)
class RegisteredModel:
    info: ModelInfo
    artifact_path: Path
    predictor: Predictor

    @property
    def descriptor(self) -> ModelDescriptor:
        return self.info.descriptor


class ModelCatalog:
    """Thread-safe, process-local catalogue; each ID/version is immutable once added."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._models: dict[tuple[str, str], RegisteredModel] = {}

    def register(
        self,
        model_id: str,
        version: str,
        artifact_path: str | Path,
        predictor: Predictor,
        feature_schema: FeatureSchema,
        expected_sha256: str | None = None,
    ) -> ModelInfo:
        if not callable(predictor):
            raise SchemaValidationError("predictor must be callable")
        try:
            path = Path(artifact_path).resolve(strict=True)
        except (OSError, TypeError) as exc:
            raise RegistryError("model artifact path does not exist") from exc
        digest = compute_artifact_sha256(path)
        if expected_sha256 is not None and expected_sha256 != digest:
            raise ModelArtifactMismatchError("model artifact hash does not match expected_sha256")
        descriptor = ModelDescriptor(model_id, version, digest)
        entry = RegisteredModel(ModelInfo(descriptor, feature_schema), path, predictor)
        with self._lock:
            existing = self._models.get((model_id, version))
            if existing is not None:
                if existing.info == entry.info and existing.artifact_path == path:
                    return existing.info
                raise RegistryConflictError("model ID/version is already registered")
            self._models[(model_id, version)] = entry
        return entry.info

    def get(self, model_id: str, version: str) -> RegisteredModel | None:
        with self._lock:
            return self._models.get((model_id, version))

    def list(self) -> tuple[ModelInfo, ...]:
        with self._lock:
            return tuple(entry.info for _, entry in sorted(self._models.items()))

    def verify_artifact(self, model_id: str, version: str) -> bool:
        """Re-hash the artifact and compare with the pinned digest."""
        entry = self.get(model_id, version)
        if entry is None:
            return False
        try:
            current = compute_artifact_sha256(entry.artifact_path)
        except RegistryError:
            return False
        return current == entry.descriptor.model_hash
