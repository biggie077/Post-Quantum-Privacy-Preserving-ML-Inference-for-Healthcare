"""Server side: keys, model catalogue, request validation and signed responses."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import MappingProxyType

from ppml_healthcare.crypto import keystore
from ppml_healthcare.crypto.aead import AESGCMAdapter
from ppml_healthcare.crypto.kdf import HKDFAdapter
from ppml_healthcare.crypto.kem import MLKEMAdapter
from ppml_healthcare.crypto.lrs import LRSAdapter, LRSSignature
from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter
from ppml_healthcare.crypto.signatures import MLDSAAdapter
from ppml_healthcare.errors import (
    KeystoreError,
    ProtocolRejectedError,
    SchemaValidationError,
)
from ppml_healthcare.models.registry import ModelCatalog, Predictor
from ppml_healthcare.profile import SecurityProfile
from ppml_healthcare.protocol.messages import (
    PREDICTION_RESPONSE_TYPE,
    REQUEST_AUTH_SCOPE,
    RESPONSE_SIGNATURE_CONTEXT,
    decode_features,
    encode_prediction,
    request_associated_data,
    request_key_derivation_context,
    response_associated_data,
    response_authentication_message,
    validate_prediction,
)
from ppml_healthcare.protocol.rate_limit import (
    AnonymousRateLimiter,
    InMemoryLinkabilityRateLimiter,
)
from ppml_healthcare.protocol.replay import InMemoryReplayStore, ReplayStore
from ppml_healthcare.protocol.validation import (
    EpochPolicy,
    LatestEpochOnly,
    RequestValidator,
    ValidationObserver,
)
from ppml_healthcare.registry import verify_epoch
from ppml_healthcare.schemas import (
    FeatureSchema,
    MembershipEpoch,
    ModelInfo,
    RequestEnvelope,
    ResponseEnvelope,
    ServerPublicKeys,
)
from ppml_healthcare.serialization import canonical_bytes

_KEPT_EPOCHS = 64


# -- keys --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ServerKeys:
    """The server's ML-KEM (request encryption) and ML-DSA (response signing) keys."""

    kem_parameter_set: str
    kem_public_key: bytes
    kem_private_key: bytes = field(repr=False)
    signature_parameter_set: str
    signature_public_key: bytes
    signature_private_key: bytes = field(repr=False)

    def public_bundle(self) -> ServerPublicKeys:
        """The public half, to publish to hospitals."""
        return ServerPublicKeys(
            kem_parameter_set=self.kem_parameter_set,
            kem_public_key=self.kem_public_key,
            signature_parameter_set=self.signature_parameter_set,
            signature_public_key=self.signature_public_key,
        )


def generate_server_keys(profile: SecurityProfile) -> ServerKeys:
    """Create ML-KEM (``kem_bits``) and ML-DSA (``signature_bits``) key pairs."""
    kem = MLKEMAdapter(profile.kem_parameter_set).generate_keypair()
    signing = MLDSAAdapter(profile.signature_parameter_set).generate_keypair()
    return ServerKeys(
        kem_parameter_set=profile.kem_parameter_set,
        kem_public_key=kem.public_key,
        kem_private_key=kem.private_key,
        signature_parameter_set=profile.signature_parameter_set,
        signature_public_key=signing.public_key,
        signature_private_key=signing.private_key,
    )


_KEY_FIELDS = (
    "kem_parameter_set",
    "kem_public_key",
    "kem_private_key",
    "signature_parameter_set",
    "signature_public_key",
    "signature_private_key",
)


def export_server_keys(keys: ServerKeys, passphrase: str) -> bytes:
    """Passphrase-encrypted blob of both server key pairs."""
    payload = {
        name: value.hex() if isinstance(value, bytes) else value
        for name in _KEY_FIELDS
        for value in (getattr(keys, name),)
    }
    return keystore.seal(json.dumps(payload).encode(), passphrase, purpose="server-keys")


def import_server_keys(blob: bytes, passphrase: str) -> ServerKeys:
    try:
        data = json.loads(keystore.unseal(blob, passphrase, purpose="server-keys"))
        return ServerKeys(
            **{
                name: data[name] if name.endswith("parameter_set") else bytes.fromhex(data[name])
                for name in _KEY_FIELDS
            }
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError("malformed server key blob") from exc


# -- server --------------------------------------------------------------------------


class InferenceServer:
    """Validate anonymous requests, run inference, return signed encrypted results.

    Args:
        profile: security profile; must match the hospitals' and registry's.
        keys: this server's :class:`ServerKeys`.
        registry_public_key: the membership registry's authority key; every
            epoch passed to :meth:`update_epoch` must be signed with it.
        lrs: LRS backend; defaults to the native MAYO backend for ``profile``.
        replay_store / rate_limiter: shared stores for multi-worker
            deployments; process-local in-memory stores by default.
        epoch_policy: which epochs are accepted; :class:`LatestEpochOnly` by
            default, :class:`RecentEpochs` for a grace window.
    """

    def __init__(
        self,
        profile: SecurityProfile,
        keys: ServerKeys,
        registry_public_key: bytes,
        *,
        lrs: LRSAdapter | None = None,
        replay_store: ReplayStore | None = None,
        rate_limiter: AnonymousRateLimiter | None = None,
        epoch_policy: EpochPolicy | None = None,
        observer: ValidationObserver | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if keys.kem_parameter_set != profile.kem_parameter_set or (
            keys.signature_parameter_set != profile.signature_parameter_set
        ):
            raise SchemaValidationError("server keys do not match the profile's key sizes")
        self._profile = profile
        self._keys = keys
        self._registry_key = registry_public_key
        self._lrs = lrs or MayoScopedZKLRSAdapter.from_profile(profile)
        self._kem = MLKEMAdapter(profile.kem_parameter_set)
        self._kdf = HKDFAdapter()
        self._aead = AESGCMAdapter(profile.aead_bits)
        self._signer = MLDSAAdapter(
            profile.signature_parameter_set, context=RESPONSE_SIGNATURE_CONTEXT
        )
        self._models = ModelCatalog()
        self._replay = replay_store or InMemoryReplayStore(
            retention_seconds=profile.request_ttl_s + profile.clock_skew_s + 60
        )
        self._rate_limiter = rate_limiter or InMemoryLinkabilityRateLimiter(
            self._lrs, window_seconds=profile.rate_limit_window_s
        )
        self._rate_limit = profile.rate_limit_requests
        self._epoch_lock = threading.RLock()
        self._epochs: dict[int, MembershipEpoch] = {}
        self._validator = RequestValidator(
            profile=profile,
            epochs=self._epochs.get,
            latest_epoch=lambda: max(self._epochs, default=None),
            models=self._models,
            lrs=self._lrs,
            replay_store=self._replay,
            rate_limiter=self._rate_limiter,
            epoch_policy=epoch_policy or LatestEpochOnly(),
            rate_limit=lambda: self._rate_limit,
            observer=observer,
            now=now,
        )

    @property
    def public_keys(self) -> ServerPublicKeys:
        return self._keys.public_bundle()

    # -- membership -------------------------------------------------------------------

    def update_epoch(self, epoch: MembershipEpoch) -> None:
        """Accept a new registry-signed membership epoch."""
        verify_epoch(epoch, self._registry_key, self._profile)
        with self._epoch_lock:
            latest = max(self._epochs, default=-1)
            if epoch.epoch < latest:
                raise ProtocolRejectedError("refusing to move to an older epoch")
            self._epochs[epoch.epoch] = epoch
            for old in [n for n in self._epochs if n <= epoch.epoch - _KEPT_EPOCHS]:
                del self._epochs[old]

    @property
    def current_epoch(self) -> MembershipEpoch | None:
        with self._epoch_lock:
            return self._epochs[max(self._epochs)] if self._epochs else None

    # -- models -----------------------------------------------------------------------

    def register_model(
        self,
        model_id: str,
        version: str,
        artifact_path: str | Path,
        predictor: Predictor,
        feature_schema: FeatureSchema,
        *,
        expected_sha256: str | None = None,
    ) -> ModelInfo:
        """Register a model; its artifact SHA-256 is pinned and re-checked per request."""
        return self._models.register(
            model_id, version, artifact_path, predictor, feature_schema, expected_sha256
        )

    def list_models(self) -> tuple[ModelInfo, ...]:
        """Model catalogue to publish to hospitals."""
        return self._models.list()

    # -- rate limits ------------------------------------------------------------------

    def set_rate_limit(self, limit: int) -> None:
        """Requests per anonymous hospital (link tag) per window."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise SchemaValidationError("limit must be a positive integer")
        self._rate_limit = limit

    def link_tag_usage(self, link_tag: bytes) -> int:
        """Requests the hospital behind ``link_tag`` made in the current window."""
        epoch = self.current_epoch
        if epoch is None or not isinstance(link_tag, bytes) or len(link_tag) != 32:
            return 0
        signature = LRSSignature(
            proof=b"",
            link_tag=link_tag,
            epoch=epoch.epoch,
            ring_digest=self._lrs.ring_digest(epoch.members, epoch.epoch),
            scope=REQUEST_AUTH_SCOPE,
        )
        return self._rate_limiter.usage(signature, REQUEST_AUTH_SCOPE)

    def expire_state(self, now: float | None = None) -> dict[str, int]:
        """Prune expired replay claims and rate-limit entries."""
        cutoff = (time.time() if now is None else now) - (
            self._profile.request_ttl_s + self._profile.clock_skew_s
        )
        return {
            "replay_claims": self._replay.expire_before(int(cutoff)),
            "rate_limit_entries": self._rate_limiter.prune(),
        }

    # -- requests ---------------------------------------------------------------------

    def validate_request(self, request: RequestEnvelope) -> None:
        """Run every pre-decryption check without decrypting.

        This consumes the request ID (replay protection) and a rate-limit
        slot, so do not call it before :meth:`handle_request` for the same
        request; use it when a request must be screened only.
        """
        self._validator.validate(request)

    def handle_request(self, request: RequestEnvelope) -> ResponseEnvelope:
        """Validate, decrypt, run inference, and return a signed, encrypted response."""
        self._validator.validate(request)
        model = self._models.get(request.model.model_id, request.model.model_version)
        if model is None or not self._models.verify_artifact(
            request.model.model_id, request.model.model_version
        ):
            raise ProtocolRejectedError("registered model artifact failed integrity verification")

        try:
            shared_secret = self._kem.decapsulate(
                self._keys.kem_private_key, request.kem_ciphertext
            )
            request_key = self._kdf.derive_key(
                shared_secret,
                request_key_derivation_context(
                    protocol_version=request.protocol_version, request_id=request.request_id
                ),
                length=self._aead.key_length,
            )
        except Exception as exc:
            raise ProtocolRejectedError("request key establishment failed") from exc
        try:
            plaintext = self._aead.decrypt(
                request_key,
                request.encrypted_features,
                request_associated_data(
                    protocol_version=request.protocol_version,
                    epoch=request.epoch,
                    model=request.model,
                    request_id=request.request_id,
                ),
            )
        except Exception as exc:
            # Also covers ML-KEM implicit rejection: a wrong key fails GCM.
            raise ProtocolRejectedError("encrypted feature payload authentication failed") from exc

        features = decode_features(plaintext, model.info.feature_schema)
        try:
            prediction = validate_prediction(model.predictor(MappingProxyType(features)))
        except ProtocolRejectedError:
            raise
        except Exception as exc:
            raise ProtocolRejectedError("model predictor failed") from exc
        return self._respond(request, request_key, prediction)

    def _respond(
        self, request: RequestEnvelope, request_key: bytes, prediction: float | int
    ) -> ResponseEnvelope:
        association = request.response_association
        encrypted = self._aead.encrypt(
            request_key,
            encode_prediction(prediction),
            response_associated_data(
                protocol_version=request.protocol_version,
                request_id=request.request_id,
                model=request.model,
                response_type=PREDICTION_RESPONSE_TYPE,
                response_association=association,
            ),
        )
        unsigned = ResponseEnvelope(
            protocol_version=request.protocol_version,
            request_id=request.request_id,
            model=request.model,
            response_type=PREDICTION_RESPONSE_TYPE,
            encrypted_prediction=encrypted,
            response_association=association,
            server_signature=b"pending",
        )
        signature = self._signer.sign(
            self._keys.signature_private_key, response_authentication_message(unsigned)
        )
        response = ResponseEnvelope(
            protocol_version=unsigned.protocol_version,
            request_id=unsigned.request_id,
            model=unsigned.model,
            response_type=unsigned.response_type,
            encrypted_prediction=encrypted,
            response_association=association,
            server_signature=signature,
        )
        if len(canonical_bytes(response)) > self._profile.max_response_bytes:
            raise ProtocolRejectedError("response exceeds configured size limit")
        return response
