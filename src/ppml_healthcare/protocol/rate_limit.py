"""Anonymous rate limiting: count requests whose LRS signatures link."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from ppml_healthcare.crypto.lrs import LRSAdapter, LRSSignature


class AnonymousRateLimiter(Protocol):
    def accept(self, signature: LRSSignature, scope: bytes, limit: int) -> bool:
        """Record the request if the signer is under ``limit``; else refuse."""
        ...

    def usage(self, signature: LRSSignature, scope: bytes) -> int:
        """How many recorded requests in the window link to ``signature``."""
        ...

    def prune(self) -> int:
        """Drop entries older than the window; return how many were removed."""
        ...


@dataclass(frozen=True, slots=True)
class _Entry:
    timestamp: float
    scope: bytes
    signature: LRSSignature


class InMemoryLinkabilityRateLimiter:
    """Process-local sliding window based on pairwise LRS link checks.

    A multi-worker deployment needs a shared store implementing
    :class:`AnonymousRateLimiter`.
    """

    def __init__(
        self,
        lrs: LRSAdapter,
        *,
        window_seconds: float = 60.0,
        max_entries: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
            raise ValueError("window_seconds must be a positive number")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be a positive number")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        self._lrs = lrs
        self._window = float(window_seconds)
        self._max_entries = max_entries
        self._clock = clock
        self._entries: deque[_Entry] = deque()
        self._lock = threading.Lock()

    def accept(self, signature: LRSSignature, scope: bytes, limit: int) -> bool:
        if not isinstance(signature, LRSSignature) or not isinstance(scope, bytes) or not scope:
            return False
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            return False
        with self._lock:
            now = self._prune_locked()
            try:
                linked = self._count_locked(signature, scope)
            except Exception:
                # If linkability cannot be evaluated, refuse rather than
                # granting a rate-limit bypass.
                return False
            if linked >= limit or len(self._entries) >= self._max_entries:
                return False
            self._entries.append(_Entry(now, scope, signature))
            return True

    def usage(self, signature: LRSSignature, scope: bytes) -> int:
        with self._lock:
            self._prune_locked()
            return self._count_locked(signature, scope)

    def prune(self) -> int:
        with self._lock:
            before = len(self._entries)
            self._prune_locked()
            return before - len(self._entries)

    def _prune_locked(self) -> float:
        now = self._clock()
        cutoff = now - self._window
        while self._entries and self._entries[0].timestamp <= cutoff:
            self._entries.popleft()
        return now

    def _count_locked(self, signature: LRSSignature, scope: bytes) -> int:
        return sum(
            1
            for entry in self._entries
            if entry.scope == scope and self._lrs.link(signature, entry.signature)
        )
