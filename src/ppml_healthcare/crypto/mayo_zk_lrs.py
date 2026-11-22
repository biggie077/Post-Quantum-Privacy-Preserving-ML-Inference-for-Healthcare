"""Project-owned Python boundary for the MAYO-3/RISC Zero LRS backend."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
from pathlib import Path

from ppml_healthcare.config import Settings
from ppml_healthcare.crypto.lrs import LRSSignature


class MayoScopedZKLRSAdapter:
    """Invoke the native zero-knowledge backend using a strict JSON pipe.

    Membership rows and credentials are versioned opaque binary values made by
    the native backend. The credential contains a MAYO secret key and random
    link secret; only its enrolled row is public.
    """

    protocol_id = b"ppml-healthcare/msz-lrs/v2"

    def __init__(
        self,
        executable: str | os.PathLike[str] | None = None,
        *,
        parameter_set: str = "MAYO-3",
        proof_mode: str = "prove",
        receipt_kind: str = "succinct",
        segment_po2: int = 0,
        sign_timeout_seconds: int = 21_600,
        timeout_seconds: int = 900,
    ) -> None:
        if parameter_set not in {"MAYO-1", "MAYO-2", "MAYO-3", "MAYO-5", "MAYO-TOY"}:
            raise ValueError("unsupported MAYO parameter set")
        if proof_mode not in {"prove", "dev"}:
            raise ValueError("proof_mode must be 'prove' or 'dev'")
        if receipt_kind not in {"succinct", "composite"}:
            raise ValueError("receipt_kind must be 'succinct' or 'composite'")
        for name, value in (
            ("sign_timeout_seconds", sign_timeout_seconds),
            ("timeout_seconds", timeout_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self.parameter_set = parameter_set
        self.proof_mode = proof_mode
        self._receipt_kind = receipt_kind
        self._segment_po2 = segment_po2
        self._sign_timeout = sign_timeout_seconds
        self._timeout = timeout_seconds
        configured = executable or os.environ.get("PPML_MSZ_LRS_EXECUTABLE")
        if configured:
            self._executable = Path(configured).expanduser().resolve()
        else:
            root = Path(__file__).resolve().parents[3]
            name = "ppml-msz-lrs.exe" if os.name == "nt" else "ppml-msz-lrs"
            self._executable = root / "native" / "msz_lrs" / "target" / "release" / name
        if not self._executable.is_file():
            raise FileNotFoundError(f"MAYO LRS executable not found: {self._executable}")

    @classmethod
    def from_settings(cls, settings: Settings) -> MayoScopedZKLRSAdapter:
        """Build the adapter from the validated configuration."""
        return cls(
            settings.lrs_executable or None,
            parameter_set=settings.mayo_parameter_set,
            proof_mode=settings.lrs_proof_mode,
            receipt_kind=settings.lrs_receipt_kind,
            segment_po2=settings.lrs_segment_po2,
            sign_timeout_seconds=settings.lrs_sign_timeout_seconds,
            timeout_seconds=settings.lrs_timeout_seconds,
        )

    def _timeout_seconds(self, operation: object) -> int:
        """Per-operation subprocess timeout.

        Proof generation (``sign``) can take hours on a CPU-only host in
        ``prove`` mode, so it has its own budget; key generation and
        verification keep a tight bound.
        """
        return self._sign_timeout if operation == "sign" else self._timeout

    def _call(self, request: dict[str, object]) -> dict[str, object]:
        operation = request.get("op", "unknown")
        timeout_seconds = self._timeout_seconds(operation)
        env = os.environ.copy()
        env.pop("RISC0_DEV_MODE", None)
        try:
            result = subprocess.run(
                [str(self._executable)],
                input=json.dumps(request, separators=(",", ":")).encode("utf-8"),
                capture_output=True,
                check=False,
                timeout=timeout_seconds,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"MAYO LRS backend operation {operation!r} timed out after "
                f"{timeout_seconds} seconds"
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"MAYO LRS backend operation {operation!r} could not start ({type(exc).__name__})"
            ) from exc
        if result.returncode != 0:
            # Bound and redact native diagnostics before exposing them to a caller.
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            detail = re.sub(r"(?:[A-Za-z]:)?[/\\][^\s:]+", "<path>", detail)
            detail = re.sub(r"\s+", " ", detail)[:400]
            suffix = f": {detail}" if detail else ""
            raise RuntimeError(
                f"MAYO LRS backend operation {operation!r} exited "
                f"with status {result.returncode}{suffix}"
            )
        try:
            value = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("MAYO LRS backend returned malformed output") from exc
        if not isinstance(value, dict):
            raise RuntimeError("MAYO LRS backend returned a non-object result")
        return value

    @staticmethod
    def _b64(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    @staticmethod
    def _unb64(value: object, field: str) -> bytes:
        if not isinstance(value, str):
            raise RuntimeError(f"native LRS result omitted {field}")
        try:
            return base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise RuntimeError(f"native LRS returned invalid {field}") from exc

    def generate_keypair(self) -> tuple[bytes, bytes]:
        result = self._call({"op": "keygen", "parameter_set": self.parameter_set})
        return self._unb64(result.get("public_key"), "public_key"), self._unb64(
            result.get("secret_key"), "secret_key"
        )

    @staticmethod
    def ring_digest(ring: tuple[bytes, ...], epoch: int) -> bytes:
        """Hash canonical MAYO membership rows exactly as the guest does."""
        if not isinstance(ring, tuple) or not 2 <= len(ring) <= 32:
            raise ValueError("anonymous MAYO ring must contain 2..32 rows")
        encoded_rows: list[bytes] = []
        previous: tuple[bytes, bytes] | None = None
        public_keys: set[bytes] = set()
        commitments: set[bytes] = set()
        for row in ring:
            if not isinstance(row, bytes) or len(row) < 44 or not row.startswith(b"MSZMEM01"):
                raise ValueError("invalid MAYO membership row")
            key_len = int.from_bytes(row[8:12], "big")
            if key_len == 0 or len(row) != 12 + key_len + 32:
                raise ValueError("invalid MAYO membership row length")
            public_key, commitment = row[12 : 12 + key_len], row[-32:]
            current = (public_key, commitment)
            if previous is not None and previous >= current:
                raise ValueError("MAYO ring rows are not in canonical order")
            if public_key in public_keys or commitment in commitments:
                raise ValueError("MAYO ring contains duplicate members or commitments")
            previous = current
            public_keys.add(public_key)
            commitments.add(commitment)
            encoded_rows.append(row[8:])
        payload = bytearray(b"MSZ-LRS/ring/v1")
        protocol = MayoScopedZKLRSAdapter.protocol_id
        payload.extend(len(protocol).to_bytes(4, "big"))
        payload.extend(protocol)
        payload.extend(epoch.to_bytes(8, "big"))
        payload.extend(len(ring).to_bytes(4, "big"))
        payload.extend(b"".join(encoded_rows))
        return hashlib.sha256(payload).digest()

    def sign(
        self,
        secret_key: bytes,
        ring: tuple[bytes, ...],
        message: bytes,
        epoch: int,
        scope: bytes,
    ) -> LRSSignature:
        if (
            not isinstance(secret_key, bytes)
            or not isinstance(message, bytes)
            or not isinstance(scope, bytes)
        ):
            raise ValueError("credential, message, and scope must be bytes")
        result = self._call(
            {
                "op": "sign",
                "credential": self._b64(secret_key),
                "ring": [self._b64(row) for row in ring],
                "message": self._b64(message),
                "scope": self._b64(scope),
                "epoch": epoch,
                "proof_mode": self.proof_mode,
                "receipt_kind": self._receipt_kind,
                **({"segment_po2": self._segment_po2} if self._segment_po2 else {}),
            }
        )
        link_tag = self._unb64(result.get("link_tag"), "link_tag")
        if len(link_tag) != 32:
            raise RuntimeError("native LRS returned an invalid link tag")
        return LRSSignature(
            proof=self._unb64(result.get("proof"), "proof"),
            link_tag=link_tag,
            epoch=epoch,
            ring_digest=self.ring_digest(ring, epoch),
            scope=scope,
        )

    def verify(
        self,
        ring: tuple[bytes, ...],
        message: bytes,
        signature: LRSSignature,
        epoch: int,
        scope: bytes,
    ) -> bool:
        if (
            not isinstance(signature, LRSSignature)
            or not isinstance(signature.proof, bytes)
            or not isinstance(signature.link_tag, bytes)
            or len(signature.link_tag) != 32
        ):
            return False
        try:
            expected_ring_digest = self.ring_digest(ring, epoch)
        except (OverflowError, ValueError):
            return False
        if signature.ring_digest is not None and not hmac.compare_digest(
            signature.ring_digest, expected_ring_digest
        ):
            return False
        try:
            result = self._call(
                {
                    "op": "verify",
                    "proof": self._b64(signature.proof),
                    "ring": [self._b64(row) for row in ring],
                    "message": self._b64(message),
                    "scope": self._b64(scope),
                    "epoch": epoch,
                    "link_tag": self._b64(signature.link_tag),
                    "proof_mode": self.proof_mode,
                }
            )
            return result.get("valid") is True
        except (RuntimeError, ValueError, TypeError):
            return False

    def link(self, left: LRSSignature, right: LRSSignature) -> bool:
        if not isinstance(left, LRSSignature) or not isinstance(right, LRSSignature):
            return False
        if (
            not isinstance(left.link_tag, bytes)
            or not isinstance(right.link_tag, bytes)
            or len(left.link_tag) != 32
            or len(right.link_tag) != 32
            or left.epoch != right.epoch
            or left.ring_digest != right.ring_digest
            or left.scope != right.scope
        ):
            return False
        return hmac.compare_digest(left.link_tag, right.link_tag)
