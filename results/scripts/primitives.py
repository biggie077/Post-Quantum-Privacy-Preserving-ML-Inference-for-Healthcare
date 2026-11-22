"""Timings and sizes of the post-quantum and symmetric building blocks.

    python results/scripts/primitives.py   ->  results/data/primitives.csv
"""

from __future__ import annotations

import os

from _common import machine, timed, write_csv

from ppml_healthcare.crypto import keystore
from ppml_healthcare.crypto.aead import AESGCMAdapter
from ppml_healthcare.crypto.kdf import HKDFAdapter
from ppml_healthcare.crypto.kem import MLKEMAdapter
from ppml_healthcare.crypto.signatures import MLDSAAdapter

REPEATS = 300
FEATURES = os.urandom(64)  # about the size of an encoded feature vector
MESSAGE = os.urandom(512)
PASSPHRASE = "benchmark passphrase"


def row(primitive, operation, mean_sd, pk="", sk="", out="") -> dict[str, object]:
    return {
        "primitive": primitive,
        "operation": operation,
        "mean_ms": round(mean_sd[0], 4),
        "sd_ms": round(mean_sd[1], 4),
        "public_key_bytes": pk,
        "secret_key_bytes": sk,
        "output_bytes": out,
    }


def main() -> None:
    print(machine())
    rows = []
    for name in ("ML-KEM-768", "ML-KEM-1024"):
        kem = MLKEMAdapter(name)
        keys = kem.generate_keypair()
        enc = kem.encapsulate(keys.public_key)
        pk, sk, ct = len(keys.public_key), len(keys.private_key), len(enc.ciphertext)
        rows += [
            row(name, "keygen", timed(kem.generate_keypair, REPEATS), pk, sk),
            row(name, "encapsulate", timed(lambda: kem.encapsulate(keys.public_key), REPEATS), pk, sk, ct),
            row(name, "decapsulate",
                timed(lambda: kem.decapsulate(keys.private_key, enc.ciphertext), REPEATS), pk, sk, 32),
        ]
    for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        dsa = MLDSAAdapter(name)
        keys = dsa.generate_keypair()
        sig = dsa.sign(keys.private_key, MESSAGE)
        pk, sk, out = len(keys.public_key), len(keys.private_key), len(sig)
        rows += [
            row(name, "keygen", timed(dsa.generate_keypair, REPEATS), pk, sk, out),
            row(name, "sign", timed(lambda: dsa.sign(keys.private_key, MESSAGE), REPEATS), pk, sk, out),
            row(name, "verify", timed(lambda: dsa.verify(keys.public_key, MESSAGE, sig), REPEATS), pk, sk, out),
        ]
    for bits in (128, 256):
        aead = AESGCMAdapter(bits)
        key = os.urandom(bits // 8)
        payload = aead.encrypt(key, FEATURES, b"aad")
        size = len(payload.nonce) + len(payload.ciphertext)
        name = f"AES-{bits}-GCM"
        rows += [
            row(name, "encrypt 64 B", timed(lambda: aead.encrypt(key, FEATURES, b"aad"), REPEATS), out=size),
            row(name, "decrypt 64 B", timed(lambda: aead.decrypt(key, payload, b"aad"), REPEATS), out=64),
        ]
    kdf = HKDFAdapter()
    secret = os.urandom(32)
    rows.append(row("HKDF-SHA256", "derive 32 B", timed(lambda: kdf.derive_key(secret, b"ctx"), REPEATS), out=32))
    blob = keystore.seal(os.urandom(64), PASSPHRASE, purpose="benchmark")
    rows.append(
        row("scrypt + AES-GCM keystore", "seal (key export)",
            timed(lambda: keystore.seal(os.urandom(64), PASSPHRASE, purpose="benchmark"), 5, 1),
            out=len(blob))
    )
    write_csv("primitives.csv", rows)


if __name__ == "__main__":
    main()
