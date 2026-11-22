"""Ordered checks a request must pass before the server decrypts anything.

Order: format and size, membership epoch, model, freshness, replay claim,
LRS proof, anonymous rate limit. Cheap checks run first, and the request ID
is claimed before the expensive proof check so a replay cannot force repeated
proof verification. No decapsulation, decryption or inference happens here.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from ppml_healthcare.crypto.lrs import LRSAdapter, LRSSignature
from ppml_healthcare.errors import ProtocolRejectedError
from ppml_healthcare.models.registry import ModelCatalog
from ppml_healthcare.profile import SecurityProfile
from ppml_healthcare.protocol.messages import REQUEST_AUTH_SCOPE, request_authentication_message
from ppml_healthcare.protocol.rate_limit import AnonymousRateLimiter
from ppml_healthcare.protocol.replay import ReplayStore
from ppml_healthcare.schemas import MembershipEpoch, RequestEnvelope
from ppml_healthcare.serialization import canonical_bytes


class EpochPolicy(Protocol):
    def accepts(self, presented: int, latest: int) -> bool:
        """Whether a request made for epoch ``presented`` is still acceptable."""
        ...


class LatestEpochOnly:
    """Accept only requests for the newest epoch (revocation is immediate)."""

    def accepts(self, presented: int, latest: int) -> bool:
        return presented == latest


class RecentEpochs:
    """Grace window: accept the newest ``count`` epochs.

    Useful when proving takes longer than epochs change, at the cost of a
    revoked hospital staying usable for up to ``count - 1`` more epochs.
    """

    def __init__(self, count: int) -> None:
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("count must be a positive integer")
        self.count = count

    def accepts(self, presented: int, latest: int) -> bool:
        return latest - self.count < presented <= latest


class ValidationObserver(Protocol):
    """Instrumentation hook; receives only the stage name and request ID."""

    def on_stage_complete(self, stage: str, request_id: str) -> None: ...


class RequestValidator:
    """Run the pre-decryption checks in order; raise on the first failure."""

    def __init__(
        self,
        *,
        profile: SecurityProfile,
        epochs: Callable[[int], MembershipEpoch | None],
        latest_epoch: Callable[[], int | None],
        models: ModelCatalog,
        lrs: LRSAdapter,
        replay_store: ReplayStore,
        rate_limiter: AnonymousRateLimiter,
        epoch_policy: EpochPolicy,
        rate_limit: Callable[[], int],
        observer: ValidationObserver | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._profile = profile
        self._epochs = epochs
        self._latest_epoch = latest_epoch
        self._models = models
        self._lrs = lrs
        self._replay = replay_store
        self._rate_limiter = rate_limiter
        self._epoch_policy = epoch_policy
        self._rate_limit = rate_limit
        self._observer = observer
        self._now = now or (lambda: datetime.now(UTC))

    def validate(self, request: RequestEnvelope) -> LRSSignature:
        """Return the verified LRS signature, or raise ProtocolRejectedError."""
        self._basic_format(request)
        self._stage("basic_format", request)

        latest = self._latest_epoch()
        epoch = self._epochs(request.epoch)
        if latest is None or epoch is None or not self._epoch_policy.accepts(request.epoch, latest):
            raise ProtocolRejectedError("request references an unacceptable membership epoch")
        self._stage("epoch", request)

        registered = self._models.get(request.model.model_id, request.model.model_version)
        if registered is None or registered.descriptor != request.model:
            raise ProtocolRejectedError("request model descriptor is not registered")
        self._stage("model", request)

        self._check_freshness(request)
        self._stage("freshness", request)

        try:
            claimed = self._replay.claim(request.request_id)
        except Exception as exc:
            raise ProtocolRejectedError("replay store operation failed") from exc
        if not claimed:
            raise ProtocolRejectedError("request ID has already been claimed")
        self._stage("replay", request)

        try:
            ring_digest = self._lrs.ring_digest(epoch.members, epoch.epoch)
            signature = LRSSignature(
                proof=request.lrs_proof,
                link_tag=request.link_tag,
                epoch=request.epoch,
                ring_digest=ring_digest,
                scope=REQUEST_AUTH_SCOPE,
            )
            authenticated = self._lrs.verify(
                epoch.members,
                request_authentication_message(request, ring_digest=ring_digest),
                signature,
                request.epoch,
                REQUEST_AUTH_SCOPE,
            )
        except Exception as exc:
            raise ProtocolRejectedError("LRS verification failed") from exc
        if not authenticated:
            raise ProtocolRejectedError("request authentication failed")
        self._stage("lrs_verification", request)

        try:
            accepted = self._rate_limiter.accept(signature, REQUEST_AUTH_SCOPE, self._rate_limit())
        except Exception as exc:
            raise ProtocolRejectedError("linkability rate-limit check failed") from exc
        if not accepted:
            raise ProtocolRejectedError("anonymous request limit exceeded")
        self._stage("rate_limit", request)
        return signature

    def _basic_format(self, request: RequestEnvelope) -> None:
        if not isinstance(request, RequestEnvelope):
            raise ProtocolRejectedError("request has an invalid envelope type")
        if request.protocol_version != self._profile.protocol_version:
            raise ProtocolRejectedError("unsupported protocol version")
        if not request.lrs_proof:
            raise ProtocolRejectedError("request authentication proof is missing")
        if not isinstance(request.link_tag, bytes) or len(request.link_tag) != 32:
            raise ProtocolRejectedError("anonymous request link tag is missing or malformed")
        if not request.response_association:
            raise ProtocolRejectedError("request correlation material is missing")
        if not request.kem_ciphertext:
            raise ProtocolRejectedError("KEM ciphertext is missing")
        if len(request.encrypted_features.ciphertext) < 16:
            raise ProtocolRejectedError("encrypted feature payload is too short")
        try:
            encoded = canonical_bytes(request)
        except Exception as exc:
            raise ProtocolRejectedError("request cannot be canonically encoded") from exc
        if len(encoded) > self._profile.max_request_bytes:
            raise ProtocolRejectedError("request exceeds configured size limit")

    def _check_freshness(self, request: RequestEnvelope) -> None:
        now = self._now()
        if now.tzinfo is None or now.utcoffset() != UTC.utcoffset(now):
            raise ValueError("validator clock must return timezone-aware UTC")
        max_age = timedelta(seconds=self._profile.request_ttl_s)
        skew = timedelta(seconds=self._profile.clock_skew_s)
        if request.created_at > now + skew:
            raise ProtocolRejectedError("request creation time is in the future")
        if now - request.created_at > max_age + skew:
            raise ProtocolRejectedError("request has expired by age")
        if request.expires_at is not None:
            if request.expires_at <= now:
                raise ProtocolRejectedError("request has expired")
            if request.expires_at - request.created_at > max_age:
                raise ProtocolRejectedError("request validity window exceeds policy")

    def _stage(self, stage: str, request: RequestEnvelope) -> None:
        if self._observer is not None:
            self._observer.on_stage_complete(stage, request.request_id)
