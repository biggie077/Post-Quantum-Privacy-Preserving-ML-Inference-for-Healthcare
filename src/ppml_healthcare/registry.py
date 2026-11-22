"""Membership registry: the authority that admits hospitals to the anonymous ring.

Every change publishes a new, immutable :class:`MembershipEpoch` signed with
the registry's ML-DSA authority key. Hospitals and the server accept a ring
only after :func:`verify_epoch`, so a tampered ring cannot smuggle in a key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from ppml_healthcare.crypto import keystore
from ppml_healthcare.crypto.mayo_zk_lrs import MAX_RING_SIZE, parse_member_row, ring_digest
from ppml_healthcare.crypto.mayo_zk_lrs import validate_member_row as _validate_mayo_row
from ppml_healthcare.crypto.signatures import MLDSAAdapter
from ppml_healthcare.errors import (
    KeystoreError,
    RegistryConflictError,
    RegistryError,
    SchemaValidationError,
    UnknownMemberError,
    UntrustedEpochError,
)
from ppml_healthcare.profile import SecurityProfile
from ppml_healthcare.protocol.messages import (
    EPOCH_SIGNATURE_CONTEXT,
    epoch_record,
    epoch_signing_message,
)
from ppml_healthcare.schemas import MembershipEpoch
from ppml_healthcare.wire import decode_epoch, encode_epoch

_STATE_FORMAT = "ppml-healthcare-registry/v1"


# -- authority keys ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuthorityKeys:
    """The registry's ML-DSA key pair. Publish ``public_key``; guard the rest."""

    parameter_set: str
    public_key: bytes
    private_key: bytes = field(repr=False)


def generate_authority_keys(profile: SecurityProfile) -> AuthorityKeys:
    """Create the registry's epoch-signing key pair (``profile.signature_bits``)."""
    pair = MLDSAAdapter(profile.signature_parameter_set).generate_keypair()
    return AuthorityKeys(profile.signature_parameter_set, pair.public_key, pair.private_key)


def export_authority_keys(keys: AuthorityKeys, passphrase: str) -> bytes:
    """Passphrase-encrypted blob of the authority key pair."""
    payload = json.dumps(
        {
            "parameter_set": keys.parameter_set,
            "public_key": keys.public_key.hex(),
            "private_key": keys.private_key.hex(),
        }
    ).encode()
    return keystore.seal(payload, passphrase, purpose="registry-authority")


def import_authority_keys(blob: bytes, passphrase: str) -> AuthorityKeys:
    try:
        data = json.loads(keystore.unseal(blob, passphrase, purpose="registry-authority"))
        return AuthorityKeys(
            data["parameter_set"],
            bytes.fromhex(data["public_key"]),
            bytes.fromhex(data["private_key"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError("malformed authority key blob") from exc


def verify_epoch(
    epoch: MembershipEpoch, authority_public_key: bytes, profile: SecurityProfile
) -> MembershipEpoch:
    """Return ``epoch`` if the registry authority signed it; else raise.

    Raises :class:`UntrustedEpochError` for a bad signature, a digest that
    does not match the content, or members that are not canonically ordered.
    """
    if not isinstance(epoch, MembershipEpoch):
        raise UntrustedEpochError("expected a MembershipEpoch")
    expected_digest = hashlib.sha256(epoch_signing_message(epoch)).hexdigest()
    if not hmac.compare_digest(epoch.registry_digest, expected_digest):
        raise UntrustedEpochError("epoch digest does not match its content")
    if epoch.members != tuple(sorted(epoch.members)):
        raise UntrustedEpochError("epoch members are not canonically ordered")
    signer = MLDSAAdapter(profile.signature_parameter_set, context=EPOCH_SIGNATURE_CONTEXT)
    try:
        valid = signer.verify(authority_public_key, epoch_signing_message(epoch), epoch.signature)
    except (TypeError, ValueError) as exc:
        raise UntrustedEpochError("epoch signature could not be checked") from exc
    if not valid:
        raise UntrustedEpochError("epoch is not signed by the registry authority")
    return epoch


# -- member-row rules and storage --------------------------------------------------


class MemberRowPolicy(Protocol):
    """Backend-specific rules for public member rows."""

    def validate(self, row: bytes) -> None:
        """Raise :class:`SchemaValidationError` for a malformed row."""
        ...

    def unique_keys(self, row: bytes) -> tuple[bytes, ...]:
        """Values that must not repeat across members (e.g. key, commitment)."""
        ...

    def ring_digest(self, ring: tuple[bytes, ...], epoch: int) -> bytes: ...


@dataclass(frozen=True, slots=True)
class MayoMemberPolicy:
    """Member rows of the MAYO LRS: right parameter set, unique key and commitment."""

    parameter_set: str

    def validate(self, row: bytes) -> None:
        _validate_mayo_row(row, self.parameter_set)

    def unique_keys(self, row: bytes) -> tuple[bytes, ...]:
        public_key, commitment = parse_member_row(row)
        return (b"pk:" + public_key, b"commit:" + commitment)

    def ring_digest(self, ring: tuple[bytes, ...], epoch: int) -> bytes:
        return ring_digest(ring, epoch)


class RegistryStore(Protocol):
    """Persistence hook; the registry saves its full state after every change."""

    def load(self) -> bytes | None: ...

    def save(self, state: bytes) -> None: ...


class FileRegistryStore:
    """Store registry state in one JSON file, replaced atomically on save."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    def load(self) -> bytes | None:
        try:
            return self._path.read_bytes()
        except FileNotFoundError:
            return None

    def save(self, state: bytes) -> None:
        temporary = self._path.with_suffix(self._path.suffix + ".tmp")
        temporary.write_bytes(state)
        os.replace(temporary, self._path)


# -- registry ------------------------------------------------------------------


class MembershipRegistry:
    """Thread-safe membership authority with signed, immutable epoch history.

    Args:
        profile: security profile (signature size and MAYO parameter set).
        authority_keys: the registry's signing keys, from
            :func:`generate_authority_keys`.
        store: optional :class:`RegistryStore`; existing state is loaded on
            construction and every change is saved.
        max_ring_size: largest ring the LRS proof supports (2..32).
        member_policy: member-row rules; defaults to MAYO rows of the
            profile's parameter set.
    """

    def __init__(
        self,
        profile: SecurityProfile,
        authority_keys: AuthorityKeys,
        *,
        store: RegistryStore | None = None,
        max_ring_size: int = MAX_RING_SIZE,
        member_policy: MemberRowPolicy | None = None,
    ) -> None:
        self._setup(profile, authority_keys, store, max_ring_size, member_policy)
        saved = store.load() if store is not None else None
        if saved is not None:
            self._load_state(saved)
        else:
            self._publish(())

    def _setup(
        self,
        profile: SecurityProfile,
        authority_keys: AuthorityKeys,
        store: RegistryStore | None,
        max_ring_size: int,
        member_policy: MemberRowPolicy | None,
    ) -> None:
        if not isinstance(authority_keys, AuthorityKeys):
            raise SchemaValidationError("authority_keys must be AuthorityKeys")
        if authority_keys.parameter_set != profile.signature_parameter_set:
            raise SchemaValidationError("authority keys do not match the profile's signature size")
        if isinstance(max_ring_size, bool) or not 2 <= max_ring_size <= MAX_RING_SIZE:
            raise SchemaValidationError(f"max_ring_size must be 2..{MAX_RING_SIZE}")
        self._profile = profile
        self._keys = authority_keys
        self._signer = MLDSAAdapter(
            profile.signature_parameter_set, context=EPOCH_SIGNATURE_CONTEXT
        )
        self._store = store
        self._max_ring_size = max_ring_size
        self._policy = member_policy or MayoMemberPolicy(profile.mayo_parameter_set)
        self._lock = threading.RLock()
        self._epochs: dict[int, MembershipEpoch] = {}

    @property
    def authority_public_key(self) -> bytes:
        return self._keys.public_key

    # -- membership changes -------------------------------------------------------

    def validate_member_row(self, row: bytes) -> None:
        """Raise unless ``row`` is a well-formed member row for this registry."""
        if not isinstance(row, bytes) or not row:
            raise SchemaValidationError("member row must be non-empty bytes")
        self._policy.validate(row)

    def enroll_hospital(self, row: bytes) -> MembershipEpoch:
        """Admit a hospital's public member row; publishes a new epoch."""
        self.validate_member_row(row)
        with self._lock:
            members = self.current_epoch().members
            self._check_unique(row, members)
            if len(members) >= self._max_ring_size:
                raise RegistryConflictError(f"ring is full ({self._max_ring_size} members)")
            return self._publish((*members, row))

    def revoke_hospital(self, row: bytes) -> MembershipEpoch:
        """Remove a hospital; publishes a new epoch without it."""
        with self._lock:
            members = self.current_epoch().members
            if row not in members:
                raise UnknownMemberError("member row is not in the current epoch")
            return self._publish(tuple(m for m in members if m != row))

    def rotate_hospital_key(self, old_row: bytes, new_row: bytes) -> MembershipEpoch:
        """Replace a hospital's row with a new one in a single new epoch."""
        if old_row == new_row:
            raise SchemaValidationError("key rotation requires a different member row")
        self.validate_member_row(new_row)
        with self._lock:
            members = self.current_epoch().members
            if old_row not in members:
                raise UnknownMemberError("old member row is not in the current epoch")
            remaining = tuple(m for m in members if m != old_row)
            self._check_unique(new_row, remaining)
            return self._publish((*remaining, new_row))

    # -- queries ---------------------------------------------------------------------

    def current_epoch(self) -> MembershipEpoch:
        with self._lock:
            return self._epochs[max(self._epochs)]

    def get_epoch(self, number: int) -> MembershipEpoch | None:
        if isinstance(number, bool) or not isinstance(number, int):
            return None
        with self._lock:
            return self._epochs.get(number)

    def list_members(self, epoch: int | None = None) -> tuple[bytes, ...]:
        snapshot = self.current_epoch() if epoch is None else self.get_epoch(epoch)
        if snapshot is None:
            raise RegistryError(f"unknown epoch {epoch}")
        return snapshot.members

    def ring_digest(self, epoch: int | None = None) -> bytes:
        """Digest that LRS proofs for this epoch bind to (needs 2+ members)."""
        snapshot = self.current_epoch() if epoch is None else self.get_epoch(epoch)
        if snapshot is None:
            raise RegistryError(f"unknown epoch {epoch}")
        return self._policy.ring_digest(snapshot.members, snapshot.epoch)

    # -- persistence -----------------------------------------------------------------

    def export_state(self) -> bytes:
        """All signed epochs as JSON (public data; no private keys)."""
        with self._lock:
            epochs = [json.loads(encode_epoch(e)) for _, e in sorted(self._epochs.items())]
        return json.dumps(
            {
                "format": _STATE_FORMAT,
                "authority_public_key": self._keys.public_key.hex(),
                "epochs": epochs,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def import_state(
        cls,
        state: bytes,
        profile: SecurityProfile,
        authority_keys: AuthorityKeys,
        *,
        store: RegistryStore | None = None,
        max_ring_size: int = MAX_RING_SIZE,
        member_policy: MemberRowPolicy | None = None,
    ) -> MembershipRegistry:
        """Restore a registry from :meth:`export_state`, re-verifying every epoch."""
        registry = cls.__new__(cls)
        registry._setup(profile, authority_keys, store, max_ring_size, member_policy)
        registry._load_state(state)
        if store is not None:
            store.save(registry.export_state())
        return registry

    # -- internals -------------------------------------------------------------------

    def _check_unique(self, row: bytes, members: tuple[bytes, ...]) -> None:
        taken = {key for member in members for key in self._policy.unique_keys(member)}
        if row in members or taken.intersection(self._policy.unique_keys(row)):
            raise RegistryConflictError("hospital key or commitment is already enrolled")

    def _publish(self, members: tuple[bytes, ...]) -> MembershipEpoch:
        with self._lock:
            number = max(self._epochs) + 1 if self._epochs else 0
            members = tuple(sorted(members))
            issued_at = datetime.now(UTC)
            record = epoch_record(number, issued_at, members)
            epoch = MembershipEpoch(
                epoch=number,
                issued_at=issued_at,
                members=members,
                registry_digest=hashlib.sha256(record).hexdigest(),
                signature=self._signer.sign(self._keys.private_key, record),
            )
            self._epochs[number] = epoch
            if self._store is not None:
                self._store.save(self.export_state())
            return epoch

    def _load_state(self, state: bytes) -> None:
        data = _json(state)
        if data.get("format") != _STATE_FORMAT:
            raise RegistryError("unrecognised registry state format")
        if data.get("authority_public_key") != self._keys.public_key.hex():
            raise RegistryError("registry state belongs to a different authority key")
        for raw in data.get("epochs", []):
            epoch = verify_epoch(
                decode_epoch(json.dumps(raw).encode()), self._keys.public_key, self._profile
            )
            self._epochs[epoch.epoch] = epoch
        if not self._epochs:
            raise RegistryError("registry state contains no epochs")


def _json(raw: bytes) -> dict:
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise RegistryError("malformed JSON state") from exc
    if not isinstance(value, dict):
        raise RegistryError("state must be a JSON object")
    return value
