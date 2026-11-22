"""Base configuration file loading and key-size mapping."""

import pytest

from ppml_healthcare.config import DEFAULT_CONFIG_PATH, Settings, load_settings
from ppml_healthcare.crypto.aead import AES256GCMAdapter
from ppml_healthcare.errors import SchemaValidationError


def test_shipped_config_runs_real_proofs_with_small_keys() -> None:
    assert DEFAULT_CONFIG_PATH.is_file()
    settings = load_settings({})
    assert settings.lrs_proof_mode == "prove"
    assert not settings.insecure_demo_proofs
    assert settings.insecure_key_sizes
    assert settings.mayo_parameter_set == "MAYO-TOY"
    assert settings.lrs_receipt_kind == "composite"
    assert settings.signature_parameter_set == "ML-DSA-44"
    assert settings.aead_key_bits == 128
    assert settings.demo_ring_size == 2


def test_builtin_defaults_are_the_real_world_profile() -> None:
    settings = load_settings({"PPML_CONFIG": "none"})
    assert settings == Settings()
    assert settings.lrs_proof_mode == "prove"
    assert settings.mayo_parameter_set == "MAYO-3"
    assert settings.kem_parameter_set == "ML-KEM-768"
    assert settings.signature_parameter_set == "ML-DSA-65"
    assert settings.aead_key_bits == 256


def test_environment_overrides_the_file() -> None:
    settings = load_settings({"PPML_LRS_PROOF_MODE": "PROVE", "PPML_LRS_SECURITY_BITS": "256"})
    assert settings.lrs_proof_mode == "prove"
    assert settings.mayo_parameter_set == "MAYO-5"


def test_custom_file_and_unknown_keys(tmp_path) -> None:
    good = tmp_path / "real.toml"
    good.write_text('[key_sizes]\nkem_security_bits = 256\n[lrs_proof]\nlrs_proof_mode = "prove"\n')
    settings = load_settings({"PPML_CONFIG": str(good)})
    assert settings.kem_parameter_set == "ML-KEM-1024"
    assert settings.lrs_proof_mode == "prove"
    bad = tmp_path / "bad.toml"
    bad.write_text("[lrs_proof]\nproof_speed = 11\n")
    with pytest.raises(SchemaValidationError, match="unknown configuration key"):
        load_settings({"PPML_CONFIG": str(bad)})
    with pytest.raises(SchemaValidationError, match="cannot read"):
        load_settings({"PPML_CONFIG": str(tmp_path / "missing.toml")})


@pytest.mark.parametrize(
    "field, value",
    [
        ("kem_security_bits", 128),
        ("signature_security_bits", 100),
        ("aead_key_bits", 192),
        ("lrs_security_bits", 64),
        ("lrs_security_bits", 1),
        ("lrs_proof_mode", "fast"),
        ("demo_ring_size", 1),
        ("lrs_segment_po2", 30),
    ],
)
def test_invalid_values_are_rejected(field, value) -> None:
    with pytest.raises(SchemaValidationError):
        Settings(**{field: value})


def test_aes_128_round_trip() -> None:
    adapter = AES256GCMAdapter(128)
    key = b"k" * 16
    payload = adapter.encrypt(key, b"data", b"aad")
    assert adapter.decrypt(key, payload, b"aad") == b"data"
    with pytest.raises(ValueError):
        adapter.encrypt(b"k" * 32, b"data", b"aad")
