import base64

from ppml_healthcare.crypto.lrs import LRSSignature
from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter


def test_native_adapter_serializes_opaque_credentials_and_proof(monkeypatch, tmp_path) -> None:
    binary = tmp_path / "backend.exe"
    binary.write_bytes(b"stub")
    adapter = MayoScopedZKLRSAdapter(binary)
    calls = []
    row = b"MSZMEM01" + len(b"pk").to_bytes(4, "big") + b"pk" + b"C" * 32

    def call(payload):
        calls.append(payload)
        if payload["op"] == "keygen":
            return {
                "public_key": base64.b64encode(row).decode(),
                "secret_key": base64.b64encode(b"credential").decode(),
            }
        return {
            "proof": base64.b64encode(b"receipt").decode(),
            "link_tag": base64.b64encode(b"T" * 32).decode(),
            "valid": payload.get("message") == base64.b64encode(b"request").decode(),
        }

    monkeypatch.setattr(adapter, "_call", call)
    public, secret = adapter.generate_keypair()
    other = b"MSZMEM01" + len(b"qk").to_bytes(4, "big") + b"qk" + b"D" * 32
    ring = (public, other)
    signature = adapter.sign(secret, ring, b"request", 7, b"request-scope")

    assert public == row
    assert secret == b"credential"
    assert signature.proof == b"receipt"
    assert signature.link_tag == b"T" * 32
    assert calls[1]["credential"] == base64.b64encode(secret).decode()
    assert adapter.verify(ring, b"request", signature, 7, b"request-scope")
    assert not adapter.verify(ring, b"tampered", signature, 7, b"request-scope")


def test_native_link_uses_epoch_scoped_tag_in_constant_time() -> None:
    left = LRSSignature(b"proof-a", link_tag=b"A" * 32, epoch=3, scope=b"request")
    same = LRSSignature(b"proof-b", link_tag=b"A" * 32, epoch=3, scope=b"request")
    other_member = LRSSignature(b"proof-c", link_tag=b"B" * 32, epoch=3, scope=b"request")
    other_epoch = LRSSignature(b"proof-d", link_tag=b"A" * 32, epoch=4, scope=b"request")
    adapter = MayoScopedZKLRSAdapter.__new__(MayoScopedZKLRSAdapter)

    assert adapter.link(left, same)
    assert not adapter.link(left, other_member)
    assert not adapter.link(left, other_epoch)


def test_ring_digest_uses_the_native_canonical_encoding() -> None:
    first = b"MSZMEM01" + (2).to_bytes(4, "big") + b"\x01\x02" + b"\x03" * 32
    second = b"MSZMEM01" + (1).to_bytes(4, "big") + b"\x04" + b"\x05" * 32
    assert MayoScopedZKLRSAdapter.ring_digest((first, second), 7).hex() == (
        "614772d73c6554d24b334336b8c7eabb4ffd5325621349bdae42c637d17f6265"
    )


def test_adapter_options_come_from_settings(tmp_path) -> None:
    from ppml_healthcare.config import Settings

    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    settings = Settings(
        lrs_executable=str(binary),
        lrs_security_bits=128,
        lrs_proof_mode="dev",
        lrs_sign_timeout_seconds=42,
        lrs_timeout_seconds=7,
    )
    adapter = MayoScopedZKLRSAdapter.from_settings(settings)
    assert adapter.parameter_set == "MAYO-2"
    assert adapter.proof_mode == "dev"
    assert adapter._timeout_seconds("sign") == 42
    assert adapter._timeout_seconds("verify") == 7


def test_proof_mode_is_sent_to_sign_and_verify(monkeypatch, tmp_path) -> None:
    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    adapter = MayoScopedZKLRSAdapter(binary, proof_mode="dev", parameter_set="MAYO-2")
    calls = []

    def call(payload):
        calls.append(payload)
        tag = base64.b64encode(b"T" * 32).decode()
        return {"proof": "cHJvb2Y=", "link_tag": tag, "valid": True}

    monkeypatch.setattr(adapter, "_call", call)
    rows = tuple(
        b"MSZMEM01" + len(k).to_bytes(4, "big") + k + c * 32
        for k, c in ((b"pk", b"C"), (b"qk", b"D"))
    )
    signature = adapter.sign(b"credential", rows, b"m", 1, b"s")
    assert adapter.verify(rows, b"m", signature, 1, b"s")
    assert calls[0]["proof_mode"] == "dev" and calls[1]["proof_mode"] == "dev"


def test_toy_parameter_set_is_accepted(tmp_path) -> None:
    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    assert MayoScopedZKLRSAdapter(binary, parameter_set="MAYO-TOY").parameter_set == "MAYO-TOY"


def test_invalid_adapter_options_are_rejected(tmp_path) -> None:
    import pytest

    binary = tmp_path / "backend"
    binary.write_bytes(b"stub")
    with pytest.raises(ValueError):
        MayoScopedZKLRSAdapter(binary, proof_mode="fake")
    with pytest.raises(ValueError):
        MayoScopedZKLRSAdapter(binary, sign_timeout_seconds=0)
