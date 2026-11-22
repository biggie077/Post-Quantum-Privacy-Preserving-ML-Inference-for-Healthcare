"""AES-GCM adapter backed by ``cryptography`` (AES-256 by default)."""

from __future__ import annotations

import secrets
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ppml_healthcare.schemas import EncryptedPayload


class AEADAdapter(Protocol):
    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> EncryptedPayload: ...

    def decrypt(self, key: bytes, payload: EncryptedPayload, aad: bytes) -> bytes: ...


class AES256GCMAdapter:
    """Encrypt/decrypt with AES-GCM and a fresh random 96-bit nonce.

    The key length defaults to 256 bits; ``key_bits=128`` selects AES-128-GCM
    (configured through ``aead_key_bits``).
    """

    KEY_LENGTH = 32
    NONCE_LENGTH = 12

    def __init__(self, key_bits: int = 256) -> None:
        if isinstance(key_bits, bool) or key_bits not in (128, 256):
            raise ValueError("AES-GCM key_bits must be 128 or 256")
        self.key_length = key_bits // 8

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> EncryptedPayload:
        self._validate_inputs(key, plaintext, aad)
        nonce = secrets.token_bytes(self.NONCE_LENGTH)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return EncryptedPayload(nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, key: bytes, payload: EncryptedPayload, aad: bytes) -> bytes:
        if not isinstance(payload, EncryptedPayload):
            raise TypeError("payload must be an EncryptedPayload")
        self._validate_inputs(key, payload.ciphertext, aad)
        return AESGCM(key).decrypt(payload.nonce, payload.ciphertext, aad)

    def _validate_inputs(self, key: bytes, data: bytes, aad: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != self.key_length:
            raise ValueError(f"AES-GCM key must be exactly {self.key_length} bytes")
        if not isinstance(data, bytes):
            raise TypeError("plaintext/ciphertext must be bytes")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")
