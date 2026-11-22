"""Passphrase-protected export of secret key material.

Blobs are self-describing JSON: a scrypt-derived key encrypts the payload
with AES-256-GCM, and the blob's ``purpose`` is bound as associated data so
a server key file cannot be imported as a hospital credential.
"""

from __future__ import annotations

import base64
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ppml_healthcare.errors import KeystoreError

_FORMAT = "ppml-healthcare-keystore/v1"
# scrypt cost: ~64 MiB and well under a second on a laptop.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**16, 8, 1
_MIN_PASSPHRASE_CHARS = 8


def seal(payload: bytes, passphrase: str, *, purpose: str) -> bytes:
    """Encrypt ``payload`` under ``passphrase``; returns a portable blob."""
    _check_passphrase(passphrase)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive(passphrase, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    ciphertext = AESGCM(key).encrypt(nonce, payload, _aad(purpose))
    blob = {
        "format": _FORMAT,
        "purpose": purpose,
        "kdf": {"name": "scrypt", "n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P},
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }
    return json.dumps(blob, sort_keys=True, separators=(",", ":")).encode("utf-8")


def unseal(blob: bytes, passphrase: str, *, purpose: str) -> bytes:
    """Decrypt a blob from :func:`seal`; raise :class:`KeystoreError` on any failure."""
    _check_passphrase(passphrase)
    try:
        data = json.loads(blob)
        if data["format"] != _FORMAT or data["purpose"] != purpose:
            raise KeystoreError(f"blob is not a {purpose} keystore")
        kdf = data["kdf"]
        if kdf["name"] != "scrypt" or not (2**14 <= kdf["n"] <= 2**20):
            raise KeystoreError("unsupported keystore KDF parameters")
        key = _derive(passphrase, base64.b64decode(data["salt"]), kdf["n"], kdf["r"], kdf["p"])
        return AESGCM(key).decrypt(
            base64.b64decode(data["nonce"]),
            base64.b64decode(data["ciphertext"]),
            _aad(purpose),
        )
    except KeystoreError:
        raise
    except InvalidTag as exc:
        raise KeystoreError("wrong passphrase or corrupted keystore") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError("malformed keystore blob") from exc


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def _aad(purpose: str) -> bytes:
    return f"{_FORMAT}/{purpose}".encode()


def _check_passphrase(passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < _MIN_PASSPHRASE_CHARS:
        raise KeystoreError(f"passphrase must be at least {_MIN_PASSPHRASE_CHARS} characters")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")
