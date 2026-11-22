"""Python boundary for the native MAYO / RISC Zero linkable ring signature.

The native executable (``native/msz_lrs``) generates MAYO credentials and
proves, inside the RISC Zero zkVM, that one hidden ring member signed the
request and owns the link secret behind the published link tag.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
from pathlib import Path

from ppml_healthcare.crypto.lrs import LRSSignature
from ppml_healthcare.errors import BackendError, BackendUnavailableError, SchemaValidationError
from ppml_healthcare.profile import SecurityProfile

PROTOCOL_ID = b"ppml-healthcare/msz-lrs/v2"
MEMBER_MAGIC = b"MSZMEM01"
CREDENTIAL_MAGIC = b"MSZKEY01"
MAX_RING_SIZE = 32
#: Compact MAYO public-key size per parameter set (identifies the set).
PUBLIC_KEY_BYTES = {
    "MAYO-1": 1420,
    "MAYO-2": 4368,
    "MAYO-3": 2986,
    "MAYO-5": 5554,
    "MAYO-TOY": 96,
}
_SET_BY_KEY_BYTES = {size: name for name, size in PUBLIC_KEY_BYTES.items()}
DEFAULT_EXECUTABLE = (
    Path(__file__).resolve().parents[3]
    / "native"
    / "msz_lrs"
    / "target"
    / "release"
    / ("ppml-msz-lrs.exe" if os.name == "nt" else "ppml-msz-lrs")
)


def parse_member_row(row: bytes) -> tuple[bytes, bytes]:
    """Split a member row into ``(MAYO public key, link-secret commitment)``."""
    if not isinstance(row, bytes) or len(row) < 44 or not row.startswith(MEMBER_MAGIC):
        raise SchemaValidationError("invalid MAYO member row")
    key_len = int.from_bytes(row[8:12], "big")
    if key_len == 0 or len(row) != 12 + key_len + 32:
        raise SchemaValidationError("invalid MAYO member row length")
    return row[12 : 12 + key_len], row[-32:]


def member_parameter_set(row: bytes) -> str:
    """MAYO parameter set of a member row, identified by its key size."""
    public_key, _ = parse_member_row(row)
    try:
        return _SET_BY_KEY_BYTES[len(public_key)]
    except KeyError as exc:
        raise SchemaValidationError("member row uses an unknown MAYO key size") from exc


def validate_member_row(row: bytes, parameter_set: str) -> None:
    """Raise unless ``row`` is a well-formed member row of ``parameter_set``."""
    if member_parameter_set(row) != parameter_set:
        raise SchemaValidationError(f"member row is not a {parameter_set} key")


def ring_digest(ring: tuple[bytes, ...], epoch: int) -> bytes:
    """SHA-256 ring digest, byte-for-byte identical to the zkVM guest's."""
    if not isinstance(ring, tuple) or not 2 <= len(ring) <= MAX_RING_SIZE:
        raise SchemaValidationError(f"anonymous ring must contain 2..{MAX_RING_SIZE} rows")
    previous: tuple[bytes, bytes] | None = None
    public_keys: set[bytes] = set()
    commitments: set[bytes] = set()
    for row in ring:
        current = parse_member_row(row)
        if previous is not None and previous >= current:
            raise SchemaValidationError("ring rows are not in canonical order")
        if current[0] in public_keys or current[1] in commitments:
            raise SchemaValidationError("ring contains duplicate members or commitments")
        previous = current
        public_keys.add(current[0])
        commitments.add(current[1])
    payload = bytearray(b"MSZ-LRS/ring/v1")
    payload += len(PROTOCOL_ID).to_bytes(4, "big") + PROTOCOL_ID
    payload += epoch.to_bytes(8, "big")
    payload += len(ring).to_bytes(4, "big")
    payload += b"".join(row[8:] for row in ring)
    return hashlib.sha256(payload).digest()


def credential_link_secret(credential: bytes) -> bytes:
    """The 32-byte link secret stored at the end of a MAYO credential."""
    if (
        not isinstance(credential, bytes)
        or len(credential) < 44
        or not credential.startswith(CREDENTIAL_MAGIC)
    ):
        raise SchemaValidationError("invalid MAYO credential")
    key_len = int.from_bytes(credential[8:12], "big")
    if key_len == 0 or len(credential) != 12 + key_len + 32:
        raise SchemaValidationError("invalid MAYO credential length")
    return credential[-32:]


def link_tag(credential: bytes, epoch: int) -> bytes:
    """The link tag this credential's proofs carry in ``epoch`` (guest-identical)."""
    payload = bytearray(b"MSZ-LRS/link-tag/v1")
    payload += len(PROTOCOL_ID).to_bytes(4, "big") + PROTOCOL_ID
    payload += epoch.to_bytes(8, "big")
    payload += credential_link_secret(credential)
    return hashlib.sha256(payload).digest()


def canonical_ring(rows: tuple[bytes, ...] | list[bytes]) -> tuple[bytes, ...]:
    """Member rows in the order the ring digest and guest require."""
    return tuple(sorted(rows, key=parse_member_row))


class MayoScopedZKLRSAdapter:
    """Drive the native backend through a strict JSON stdin/stdout pipe.

    Member rows and credentials are opaque binary values produced by the
    backend. A credential holds a MAYO secret key and a random link secret;
    only its member row is public.
    """

    def __init__(
        self,
        executable: str | os.PathLike[str] | None = None,
        *,
        parameter_set: str = "MAYO-3",
        proof_mode: str = "prove",
        receipt_kind: str = "succinct",
        segment_po2: int = 0,
        prove_timeout_s: int = 21_600,
        verify_timeout_s: int = 900,
    ) -> None:
        if parameter_set not in PUBLIC_KEY_BYTES:
            raise SchemaValidationError("unsupported MAYO parameter set")
        if proof_mode not in ("prove", "dev"):
            raise SchemaValidationError("proof_mode must be 'prove' or 'dev'")
        if receipt_kind not in ("succinct", "composite"):
            raise SchemaValidationError("receipt_kind must be 'succinct' or 'composite'")
        for name, value in (
            ("prove_timeout_s", prove_timeout_s),
            ("verify_timeout_s", verify_timeout_s),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise SchemaValidationError(f"{name} must be a positive integer")
        self.parameter_set = parameter_set
        self.proof_mode = proof_mode
        self._receipt_kind = receipt_kind
        self._segment_po2 = segment_po2
        self._prove_timeout = prove_timeout_s
        self._verify_timeout = verify_timeout_s
        self._executable = (
            Path(executable).expanduser().resolve() if executable else DEFAULT_EXECUTABLE
        )
        if not self._executable.is_file():
            raise BackendUnavailableError(
                f"MAYO LRS executable not found at {self._executable}; "
                "build native/msz_lrs (see README)"
            )

    @classmethod
    def from_profile(cls, profile: SecurityProfile) -> MayoScopedZKLRSAdapter:
        return cls(
            profile.native_executable or None,
            parameter_set=profile.mayo_parameter_set,
            proof_mode=profile.proof_mode,
            receipt_kind=profile.receipt_kind,
            segment_po2=profile.segment_po2,
            prove_timeout_s=profile.prove_timeout_s,
            verify_timeout_s=profile.verify_timeout_s,
        )

    @property
    def executable(self) -> Path:
        return self._executable

    # -- LRSAdapter ---------------------------------------------------------

    def generate_keypair(self) -> tuple[bytes, bytes]:
        result = self._call({"op": "keygen", "parameter_set": self.parameter_set})
        return _unb64(result.get("public_key"), "public_key"), _unb64(
            result.get("secret_key"), "secret_key"
        )

    @staticmethod
    def ring_digest(ring: tuple[bytes, ...], epoch: int) -> bytes:
        return ring_digest(ring, epoch)

    def validate_member_row(self, row: bytes) -> None:
        validate_member_row(row, self.parameter_set)

    @staticmethod
    def link_tag(secret_key: bytes, epoch: int) -> bytes:
        return link_tag(secret_key, epoch)

    def sign(
        self, secret_key: bytes, ring: tuple[bytes, ...], message: bytes, epoch: int, scope: bytes
    ) -> LRSSignature:
        if not all(isinstance(v, bytes) for v in (secret_key, message, scope)):
            raise SchemaValidationError("credential, message, and scope must be bytes")
        result = self._call(
            {"op": "sign", **self._proof_request(secret_key, ring, message, epoch, scope)}
        )
        link_tag = _unb64(result.get("link_tag"), "link_tag")
        if len(link_tag) != 32:
            raise BackendError("native LRS returned an invalid link tag")
        return LRSSignature(
            proof=_unb64(result.get("proof"), "proof"),
            link_tag=link_tag,
            epoch=epoch,
            ring_digest=ring_digest(ring, epoch),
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
            expected_digest = ring_digest(ring, epoch)
        except (OverflowError, ValueError):
            return False
        if signature.ring_digest is not None and not hmac.compare_digest(
            signature.ring_digest, expected_digest
        ):
            return False
        try:
            result = self._call(
                {
                    "op": "verify",
                    "proof": _b64(signature.proof),
                    "ring": [_b64(row) for row in ring],
                    "message": _b64(message),
                    "scope": _b64(scope),
                    "epoch": epoch,
                    "link_tag": _b64(signature.link_tag),
                    "proof_mode": self.proof_mode,
                }
            )
        except (BackendError, ValueError, TypeError):
            return False
        return result.get("valid") is True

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

    # -- diagnostics ----------------------------------------------------------

    def info(self) -> dict[str, object]:
        """Native backend version, guest image ID and build flavour."""
        return self._call({"op": "info"})

    def estimate(
        self, secret_key: bytes, ring: tuple[bytes, ...], message: bytes, epoch: int, scope: bytes
    ) -> dict[str, object]:
        """Execute the guest without proving; report cycles and segments."""
        return self._call(
            {"op": "estimate", **self._proof_request(secret_key, ring, message, epoch, scope)}
        )

    # -- internals ------------------------------------------------------------

    def _proof_request(
        self, secret_key: bytes, ring: tuple[bytes, ...], message: bytes, epoch: int, scope: bytes
    ) -> dict[str, object]:
        request: dict[str, object] = {
            "credential": _b64(secret_key),
            "ring": [_b64(row) for row in ring],
            "message": _b64(message),
            "scope": _b64(scope),
            "epoch": epoch,
            "proof_mode": self.proof_mode,
            "receipt_kind": self._receipt_kind,
        }
        if self._segment_po2:
            request["segment_po2"] = self._segment_po2
        return request

    def _timeout_for(self, operation: object) -> int:
        """Proving can take hours on a CPU; everything else is quick."""
        return self._prove_timeout if operation in ("sign", "estimate") else self._verify_timeout

    def _call(self, request: dict[str, object]) -> dict[str, object]:
        operation = request.get("op", "unknown")
        timeout = self._timeout_for(operation)
        env = os.environ.copy()
        env.pop("RISC0_DEV_MODE", None)
        try:
            result = subprocess.run(
                [str(self._executable)],
                input=json.dumps(request, separators=(",", ":")).encode("utf-8"),
                capture_output=True,
                check=False,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise BackendError(
                f"MAYO LRS operation {operation!r} timed out after {timeout} s"
            ) from exc
        except OSError as exc:
            raise BackendUnavailableError(
                f"MAYO LRS operation {operation!r} could not start ({type(exc).__name__})"
            ) from exc
        if result.returncode != 0:
            # Bound and redact native diagnostics before exposing them.
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            detail = re.sub(r"(?:[A-Za-z]:)?[/\\][^\s:]+", "<path>", detail)
            detail = re.sub(r"\s+", " ", detail)[:400]
            raise BackendError(
                f"MAYO LRS operation {operation!r} failed (status {result.returncode})"
                + (f": {detail}" if detail else "")
            )
        try:
            value = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackendError("MAYO LRS backend returned malformed output") from exc
        if not isinstance(value, dict):
            raise BackendError("MAYO LRS backend returned a non-object result")
        return value


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise BackendError(f"native LRS result omitted {field}")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise BackendError(f"native LRS returned invalid {field}") from exc
