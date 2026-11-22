"""Test-only LRS double: fast, deterministic, and provides NO security.

It lets protocol tests exercise the full hospital/server/registry workflow
without the native prover. Member rows are 32-byte hashes of the secret.
"""

from __future__ import annotations

import hashlib
import secrets

from ppml_healthcare.crypto.lrs import LRSSignature
from ppml_healthcare.errors import SchemaValidationError

_MAGIC = b"TEST_ONLY_LRS_STUB_V2\0"
_PROOF_SIZE = len(_MAGIC) + 8 + 32 * 5


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _row_for(secret: bytes) -> bytes:
    return _h(b"STUB-ROW\0", secret)


class LRSStub:
    """Implements the ``LRSAdapter`` contract with plain hashes."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        secret = secrets.token_bytes(32)
        return _row_for(secret), secret

    def ring_digest(self, ring: tuple[bytes, ...], epoch: int) -> bytes:
        if len(ring) < 2 or ring != tuple(sorted(set(ring))):
            raise SchemaValidationError("stub ring must be sorted, unique, 2+ rows")
        return _h(b"STUB-RING\0", epoch.to_bytes(8, "big"), *ring)

    def validate_member_row(self, row: bytes) -> None:
        StubMemberPolicy().validate(row)

    def link_tag(self, secret_key: bytes, epoch: int) -> bytes:
        return _h(b"STUB-TAG\0", secret_key, epoch.to_bytes(8, "big"))

    def sign(
        self, secret_key: bytes, ring: tuple[bytes, ...], message: bytes, epoch: int, scope: bytes
    ) -> LRSSignature:
        signer = _row_for(secret_key)
        if signer not in ring:
            raise SchemaValidationError("signer is not in the ring")
        digest = self.ring_digest(ring, epoch)
        tag = self.link_tag(secret_key, epoch)
        proof = _MAGIC + epoch.to_bytes(8, "big") + signer + digest + _h(scope) + _h(message) + tag
        return LRSSignature(proof, tag, epoch, digest, scope)

    def verify(
        self,
        ring: tuple[bytes, ...],
        message: bytes,
        signature: LRSSignature,
        epoch: int,
        scope: bytes,
    ) -> bool:
        try:
            proof_epoch, signer, digest, proof_scope, proof_message, tag = _parse(signature.proof)
            return (
                tag == signature.link_tag
                and signer in ring
                and proof_epoch == epoch
                and digest == self.ring_digest(ring, epoch)
                and proof_scope == _h(scope)
                and proof_message == _h(message)
            )
        except (TypeError, ValueError):
            return False

    def link(self, left: LRSSignature, right: LRSSignature) -> bool:
        return (
            left.link_tag is not None
            and left.link_tag == right.link_tag
            and (left.epoch, left.ring_digest, left.scope)
            == (right.epoch, right.ring_digest, right.scope)
        )


class StubMemberPolicy:
    """Registry rules for stub rows (32 bytes, unique)."""

    def validate(self, row: bytes) -> None:
        if not isinstance(row, bytes) or len(row) != 32:
            raise SchemaValidationError("stub member rows are 32 bytes")

    def unique_keys(self, row: bytes) -> tuple[bytes, ...]:
        return (row,)

    def ring_digest(self, ring: tuple[bytes, ...], epoch: int) -> bytes:
        return LRSStub().ring_digest(ring, epoch)


def _parse(proof: bytes) -> tuple[int, bytes, bytes, bytes, bytes, bytes]:
    if not isinstance(proof, bytes) or len(proof) != _PROOF_SIZE or not proof.startswith(_MAGIC):
        raise ValueError("malformed stub proof")
    offset = len(_MAGIC)
    epoch = int.from_bytes(proof[offset : offset + 8], "big")
    body = proof[offset + 8 :]
    return (epoch, *(body[i : i + 32] for i in range(0, 160, 32)))  # type: ignore[return-value]
