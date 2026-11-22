"""Python boundary of the native MAYO LRS (no native binary required)."""

from __future__ import annotations

import base64
import hashlib

import pytest

import ppml_healthcare as ppml
from ppml_healthcare.crypto.lrs import LRSSignature
from ppml_healthcare.crypto.mayo_zk_lrs import (
    PROTOCOL_ID,
    MayoScopedZKLRSAdapter,
    canonical_ring,
    link_tag,
    member_parameter_set,
    ring_digest,
)


def _row(key: bytes, commitment: bytes) -> bytes:
    return b"MSZMEM01" + len(key).to_bytes(4, "big") + key + commitment


@pytest.fixture
def adapter(tmp_path) -> MayoScopedZKLRSAdapter:
    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    return MayoScopedZKLRSAdapter(binary, parameter_set="MAYO-TOY", proof_mode="dev")


def test_from_profile_maps_every_option(tmp_path) -> None:
    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    profile = ppml.SecurityProfile.demo().with_overrides(
        native_executable=str(binary), prove_timeout_s=42, verify_timeout_s=7
    )
    adapter = MayoScopedZKLRSAdapter.from_profile(profile)
    assert (adapter.parameter_set, adapter.proof_mode) == ("MAYO-TOY", "prove")
    assert adapter._timeout_for("sign") == 42
    assert adapter._timeout_for("estimate") == 42
    assert adapter._timeout_for("verify") == 7


def test_missing_executable_fails_closed(tmp_path) -> None:
    with pytest.raises(ppml.BackendUnavailableError):
        MayoScopedZKLRSAdapter(tmp_path / "missing")


def test_invalid_options_are_rejected(tmp_path) -> None:
    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    with pytest.raises(ppml.SchemaValidationError):
        MayoScopedZKLRSAdapter(binary, proof_mode="fake")
    with pytest.raises(ppml.SchemaValidationError):
        MayoScopedZKLRSAdapter(binary, parameter_set="MAYO-9")
    with pytest.raises(ppml.SchemaValidationError):
        MayoScopedZKLRSAdapter(binary, prove_timeout_s=0)


def test_requests_carry_profile_options(monkeypatch, adapter) -> None:
    calls = []

    def call(payload):
        calls.append(payload)
        if payload["op"] == "keygen":
            return {"public_key": "cm93", "secret_key": "c2Vj"}
        return {
            "proof": "cHJvb2Y=",
            "link_tag": base64.b64encode(b"T" * 32).decode(),
            "valid": True,
        }

    monkeypatch.setattr(adapter, "_call", call)
    assert adapter.generate_keypair() == (b"row", b"sec")
    ring = canonical_ring([_row(b"k" * 96, b"C" * 32), _row(b"q" * 96, b"D" * 32)])
    signature = adapter.sign(b"credential", ring, b"m", 1, b"s")
    assert adapter.verify(ring, b"m", signature, 1, b"s")
    assert calls[0]["parameter_set"] == "MAYO-TOY"
    assert calls[1]["proof_mode"] == calls[2]["proof_mode"] == "dev"
    assert calls[1]["receipt_kind"] == "succinct"


def test_ring_digest_matches_the_native_interop_vector() -> None:
    first = _row(b"\x01\x02", b"\x03" * 32)
    second = _row(b"\x04", b"\x05" * 32)
    assert ring_digest((first, second), 7).hex() == (
        "614772d73c6554d24b334336b8c7eabb4ffd5325621349bdae42c637d17f6265"
    )
    with pytest.raises(ppml.SchemaValidationError, match="canonical order"):
        ring_digest((second, first), 7)


def test_link_tag_matches_guest_definition() -> None:
    secret = b"\x07" * 32
    credential = b"MSZKEY01" + (24).to_bytes(4, "big") + b"s" * 24 + secret
    expected = hashlib.sha256(
        b"MSZ-LRS/link-tag/v1"
        + len(PROTOCOL_ID).to_bytes(4, "big")
        + PROTOCOL_ID
        + (5).to_bytes(8, "big")
        + secret
    ).digest()
    assert link_tag(credential, 5) == expected
    with pytest.raises(ppml.SchemaValidationError):
        link_tag(b"garbage", 5)


def test_member_parameter_set_is_detected_from_key_size() -> None:
    assert member_parameter_set(_row(b"k" * 2986, b"C" * 32)) == "MAYO-3"
    with pytest.raises(ppml.SchemaValidationError):
        member_parameter_set(_row(b"k" * 7, b"C" * 32))


def test_link_requires_same_tag_epoch_ring_and_scope(adapter) -> None:
    left = LRSSignature(b"a", link_tag=b"A" * 32, epoch=3, ring_digest=b"r", scope=b"s")
    assert adapter.link(left, LRSSignature(b"b", b"A" * 32, 3, b"r", b"s"))
    assert not adapter.link(left, LRSSignature(b"b", b"B" * 32, 3, b"r", b"s"))
    assert not adapter.link(left, LRSSignature(b"b", b"A" * 32, 4, b"r", b"s"))
    assert not adapter.link(left, LRSSignature(b"b", b"A" * 32, 3, b"x", b"s"))


def test_check_backend_reports_missing_binary(tmp_path) -> None:
    profile = ppml.SecurityProfile.demo().with_overrides(
        native_executable=str(tmp_path / "missing")
    )
    info = ppml.check_backend(profile)
    assert not info.available and "not found" in (info.error or "")
