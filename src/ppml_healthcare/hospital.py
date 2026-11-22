"""Hospital side: credentials, anonymous encrypted requests, verified responses."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

from ppml_healthcare.backend import DEFAULT_CYCLES_PER_SECOND, ProofCost, estimate_with
from ppml_healthcare.crypto import keystore
from ppml_healthcare.crypto.aead import AESGCMAdapter
from ppml_healthcare.crypto.kdf import HKDFAdapter
from ppml_healthcare.crypto.kem import MLKEMAdapter
from ppml_healthcare.crypto.lrs import LRSAdapter
from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter
from ppml_healthcare.crypto.signatures import MLDSAAdapter
from ppml_healthcare.errors import (
    KeystoreError,
    ProtocolRejectedError,
    RegistryConflictError,
    SchemaValidationError,
)
from ppml_healthcare.profile import SecurityProfile
from ppml_healthcare.protocol.messages import (
    PREDICTION_RESPONSE_TYPE,
    REQUEST_AUTH_SCOPE,
    RESPONSE_SIGNATURE_CONTEXT,
    decode_prediction,
    encode_features,
    request_associated_data,
    request_authentication_message,
    request_key_derivation_context,
    response_associated_data,
    response_authentication_message,
)
from ppml_healthcare.registry import verify_epoch
from ppml_healthcare.schemas import (
    MembershipEpoch,
    ModelDescriptor,
    ModelInfo,
    Prediction,
    RequestEnvelope,
    ResponseEnvelope,
    ServerPublicKeys,
)
from ppml_healthcare.serialization import canonical_bytes

# -- credentials ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HospitalCredential:
    """A hospital's LRS identity.

    ``member_row`` is public: give it to the membership registry.
    ``secret`` (MAYO signing key plus link secret) never leaves the hospital.
    """

    parameter_set: str
    member_row: bytes
    secret: bytes = field(repr=False)


def generate_hospital_credentials(
    profile: SecurityProfile, *, lrs: LRSAdapter | None = None
) -> HospitalCredential:
    """Create a MAYO key and link secret of ``profile.lrs_bits`` strength."""
    backend = lrs or MayoScopedZKLRSAdapter.from_profile(profile)
    row, secret = backend.generate_keypair()
    return HospitalCredential(profile.mayo_parameter_set, row, secret)


def export_credential(credential: HospitalCredential, passphrase: str) -> bytes:
    """Passphrase-encrypted blob of the credential, for storage."""
    payload = json.dumps(
        {
            "parameter_set": credential.parameter_set,
            "member_row": credential.member_row.hex(),
            "secret": credential.secret.hex(),
        }
    ).encode()
    return keystore.seal(payload, passphrase, purpose="hospital-credential")


def import_credential(blob: bytes, passphrase: str) -> HospitalCredential:
    try:
        data = json.loads(keystore.unseal(blob, passphrase, purpose="hospital-credential"))
        return HospitalCredential(
            data["parameter_set"], bytes.fromhex(data["member_row"]), bytes.fromhex(data["secret"])
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError("malformed credential blob") from exc


# -- pending request state -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PendingRequest:
    """Client-only keys and correlation data kept until the response arrives."""

    request_id: str
    protocol_version: str
    model: ModelDescriptor
    aes_key: bytes = field(repr=False)
    response_association: bytes = field(repr=False)


class PendingRequestStore(Protocol):
    def put(self, pending: PendingRequest) -> None: ...

    def get(self, request_id: str) -> PendingRequest | None: ...

    def remove(self, request_id: str) -> PendingRequest | None: ...

    def ids(self) -> tuple[str, ...]: ...


class InMemoryPendingRequestStore:
    """Process-local store; pending keys are never persisted or serialised."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pending: dict[str, PendingRequest] = {}

    def put(self, pending: PendingRequest) -> None:
        with self._lock:
            if pending.request_id in self._pending:
                raise RegistryConflictError("pending request ID already exists")
            self._pending[pending.request_id] = pending

    def get(self, request_id: str) -> PendingRequest | None:
        with self._lock:
            return self._pending.get(request_id)

    def remove(self, request_id: str) -> PendingRequest | None:
        with self._lock:
            return self._pending.pop(request_id, None)

    def ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._pending)


# -- client ----------------------------------------------------------------------


class HospitalClient:
    """Send anonymous, encrypted inference requests to one server.

    Args:
        profile: security profile; must match the server's and registry's.
        credential: this hospital's credential (its row must be in ``epoch``).
        server_keys: the server's published :class:`ServerPublicKeys`.
        registry_public_key: the membership registry's authority key.
        epoch: the current membership epoch, as published by the registry.
        lrs: LRS backend; defaults to the native MAYO backend for ``profile``.
        pending_store: where per-request keys wait for responses.
    """

    def __init__(
        self,
        profile: SecurityProfile,
        credential: HospitalCredential,
        server_keys: ServerPublicKeys,
        registry_public_key: bytes,
        epoch: MembershipEpoch,
        *,
        lrs: LRSAdapter | None = None,
        pending_store: PendingRequestStore | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(credential, HospitalCredential):
            raise SchemaValidationError("credential must be a HospitalCredential")
        if credential.parameter_set != profile.mayo_parameter_set:
            raise SchemaValidationError("credential does not match the profile's LRS size")
        if server_keys.kem_parameter_set != profile.kem_parameter_set or (
            server_keys.signature_parameter_set != profile.signature_parameter_set
        ):
            raise SchemaValidationError("server keys do not match the profile's key sizes")
        self._profile = profile
        self._credential = credential
        self._server_keys = server_keys
        self._registry_key = registry_public_key
        self._lrs = lrs or MayoScopedZKLRSAdapter.from_profile(profile)
        self._pending = pending_store or InMemoryPendingRequestStore()
        self._now = now or (lambda: datetime.now(UTC))
        self._kem = MLKEMAdapter(profile.kem_parameter_set)
        self._kdf = HKDFAdapter()
        self._aead = AESGCMAdapter(profile.aead_bits)
        self._verifier = MLDSAAdapter(
            server_keys.signature_parameter_set, context=RESPONSE_SIGNATURE_CONTEXT
        )
        self._consume_lock = threading.Lock()
        self._epoch: MembershipEpoch
        self.update_epoch(epoch)

    @property
    def epoch(self) -> MembershipEpoch:
        return self._epoch

    def update_epoch(self, epoch: MembershipEpoch) -> None:
        """Switch to a newer registry-signed epoch that still contains this hospital."""
        verify_epoch(epoch, self._registry_key, self._profile)
        if self._credential.member_row not in epoch.members:
            raise ProtocolRejectedError("this hospital is not a member of the epoch")
        if len(epoch.members) < 2:
            raise ProtocolRejectedError("an anonymous ring needs at least two members")
        if hasattr(self, "_epoch") and epoch.epoch < self._epoch.epoch:
            raise ProtocolRejectedError("refusing to move to an older epoch")
        self._epoch = epoch

    def my_link_tag(self) -> bytes:
        """The link tag every request carries this epoch (for tracking your quota)."""
        return self._lrs.link_tag(self._credential.secret, self._epoch.epoch)

    def prepare_request(self, features: Mapping[str, float], model: ModelInfo) -> RequestEnvelope:
        """Encrypt ``features`` for ``model`` and attach the anonymous LRS proof.

        Generating the proof is the slow step (see ``estimate_request_cost``).
        The request key is kept until :meth:`handle_response` or
        :meth:`cancel_request`.
        """
        if not isinstance(model, ModelInfo):
            raise SchemaValidationError("model must be a ModelInfo from the server's catalogue")
        checked = model.feature_schema.validate(features)
        descriptor = model.descriptor
        version = self._profile.protocol_version
        request_id = str(uuid.uuid4())
        created_at = self._now()
        expires_at = created_at + timedelta(seconds=self._profile.request_ttl_s)

        encapsulation = self._kem.encapsulate(self._server_keys.kem_public_key)
        aes_key = self._kdf.derive_key(
            encapsulation.shared_secret,
            request_key_derivation_context(protocol_version=version, request_id=request_id),
            length=self._aead.key_length,
        )
        encrypted = self._aead.encrypt(
            aes_key,
            encode_features(checked),
            request_associated_data(
                protocol_version=version,
                epoch=self._epoch.epoch,
                model=descriptor,
                request_id=request_id,
            ),
        )
        # Workflow correlation token (authenticated by the proof and the
        # server's signature); not a separate zero-knowledge association proof.
        association = secrets.token_bytes(32)
        unsigned = RequestEnvelope(
            protocol_version=version,
            epoch=self._epoch.epoch,
            model=descriptor,
            request_id=request_id,
            created_at=created_at,
            expires_at=expires_at,
            kem_ciphertext=encapsulation.ciphertext,
            encrypted_features=encrypted,
            lrs_proof=b"pending",
            response_association=association,
        )
        ring = self._epoch.members
        signature = self._lrs.sign(
            self._credential.secret,
            ring,
            request_authentication_message(
                unsigned, ring_digest=self._lrs.ring_digest(ring, self._epoch.epoch)
            ),
            self._epoch.epoch,
            REQUEST_AUTH_SCOPE,
        )
        request = RequestEnvelope(
            protocol_version=version,
            epoch=unsigned.epoch,
            model=descriptor,
            request_id=request_id,
            created_at=created_at,
            expires_at=expires_at,
            kem_ciphertext=unsigned.kem_ciphertext,
            encrypted_features=encrypted,
            lrs_proof=signature.proof,
            response_association=association,
            link_tag=signature.link_tag,
        )
        self._pending.put(PendingRequest(request_id, version, descriptor, aes_key, association))
        return request

    def handle_response(self, response: ResponseEnvelope) -> Prediction:
        """Verify the server's signature and correlation, then decrypt the prediction.

        Pending state is consumed only after every check passes, so a forged
        or corrupted response does not destroy the real one's key.
        """
        if not isinstance(response, ResponseEnvelope):
            raise ProtocolRejectedError("response has an invalid envelope type")
        try:
            encoded = canonical_bytes(response)
        except Exception as exc:
            raise ProtocolRejectedError("response cannot be canonically encoded") from exc
        if len(encoded) > self._profile.max_response_bytes:
            raise ProtocolRejectedError("response exceeds configured size limit")
        try:
            valid = self._verifier.verify(
                self._server_keys.signature_public_key,
                response_authentication_message(response),
                response.server_signature,
            )
        except Exception as exc:
            raise ProtocolRejectedError("server response signature verification failed") from exc
        if not valid:
            raise ProtocolRejectedError("server response signature is invalid")
        if response.protocol_version != self._profile.protocol_version:
            raise ProtocolRejectedError("unsupported response protocol version")
        if response.response_type != PREDICTION_RESPONSE_TYPE:
            raise ProtocolRejectedError("unsupported response type")

        pending = self._pending.get(response.request_id)
        if pending is None:
            raise ProtocolRejectedError("response has no matching pending request")
        if response.protocol_version != pending.protocol_version or response.model != pending.model:
            raise ProtocolRejectedError("response request or model context does not match")
        if not isinstance(response.response_association, bytes) or not hmac.compare_digest(
            response.response_association, pending.response_association
        ):
            raise ProtocolRejectedError("response correlation does not match pending request")
        try:
            plaintext = self._aead.decrypt(
                pending.aes_key,
                response.encrypted_prediction,
                response_associated_data(
                    protocol_version=response.protocol_version,
                    request_id=response.request_id,
                    model=response.model,
                    response_type=response.response_type,
                    response_association=response.response_association,
                ),
            )
        except Exception as exc:
            raise ProtocolRejectedError("encrypted prediction authentication failed") from exc
        prediction = decode_prediction(plaintext)
        with self._consume_lock:
            if self._pending.remove(response.request_id) != pending:
                raise ProtocolRejectedError("pending request was already consumed")
        return prediction

    def pending_requests(self) -> tuple[str, ...]:
        """IDs of requests still waiting for a response."""
        return self._pending.ids()

    def cancel_request(self, request_id: str) -> bool:
        """Forget a pending request and its key; True if it existed."""
        return self._pending.remove(request_id) is not None

    def estimate_request_cost(
        self, *, cycles_per_second: float = DEFAULT_CYCLES_PER_SECOND
    ) -> ProofCost:
        """Proving work for one request in the current ring (runs the guest, no proof)."""
        return estimate_with(
            self._lrs, self._credential.secret, self._epoch, cycles_per_second=cycles_per_second
        )
