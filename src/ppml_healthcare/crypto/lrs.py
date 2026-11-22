"""Linkable ring signature (LRS) contract used by hospitals and the server."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class LRSSignature:
    """A ring signature (here: a zero-knowledge proof) plus its link context.

    Two signatures by the same member in the same epoch, ring and scope carry
    equal ``link_tag`` values; that is what enables anonymous rate limiting.
    """

    proof: bytes
    link_tag: bytes | None = None
    epoch: int | None = None
    ring_digest: bytes | None = None
    scope: bytes | None = None


class LRSAdapter(Protocol):
    """Contract for an LRS backend; member rows and credentials are opaque bytes."""

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return ``(public member row, secret credential)``."""
        ...

    def ring_digest(self, ring: tuple[bytes, ...], epoch: int) -> bytes:
        """32-byte digest of a canonical ring; requests bind to it."""
        ...

    def validate_member_row(self, row: bytes) -> None:
        """Raise if ``row`` is not a well-formed member row for this backend."""
        ...

    def link_tag(self, secret_key: bytes, epoch: int) -> bytes:
        """The link tag a credential's signatures carry in ``epoch``."""
        ...

    def sign(
        self, secret_key: bytes, ring: tuple[bytes, ...], message: bytes, epoch: int, scope: bytes
    ) -> LRSSignature: ...

    def verify(
        self,
        ring: tuple[bytes, ...],
        message: bytes,
        signature: LRSSignature,
        epoch: int,
        scope: bytes,
    ) -> bool: ...

    def link(self, left: LRSSignature, right: LRSSignature) -> bool: ...
