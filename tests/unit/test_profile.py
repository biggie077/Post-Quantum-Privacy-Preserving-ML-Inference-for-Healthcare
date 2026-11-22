"""SecurityProfile presets, validation and config-file loading."""

from __future__ import annotations

import pytest

import ppml_healthcare as ppml
from ppml_healthcare.profile import DEFAULT_CONFIG_PATH


def test_presets() -> None:
    real, demo = ppml.SecurityProfile.real(), ppml.SecurityProfile.demo()
    assert real == ppml.SecurityProfile()
    assert (real.mayo_parameter_set, real.signature_parameter_set) == ("MAYO-3", "ML-DSA-65")
    assert (real.kem_parameter_set, real.aead_bits, real.receipt_kind) == (
        "ML-KEM-768",
        256,
        "succinct",
    )
    assert real.warnings() == ()
    assert demo.mayo_parameter_set == "MAYO-TOY" and demo.insecure_key_sizes
    assert demo.proof_mode == "prove" and not demo.simulated_proofs
    assert "forgeable" in demo.describe()


def test_with_overrides_revalidates() -> None:
    profile = ppml.SecurityProfile.real().with_overrides(lrs_bits=256, kem_bits=256)
    assert (profile.mayo_parameter_set, profile.kem_parameter_set) == ("MAYO-5", "ML-KEM-1024")
    with pytest.raises(ppml.SchemaValidationError, match="unknown profile fields"):
        profile.with_overrides(colour="blue")
    with pytest.raises(ppml.SchemaValidationError):
        profile.with_overrides(aead_bits=192)


@pytest.mark.parametrize(
    "field, value",
    [
        ("kem_bits", 128),
        ("signature_bits", 100),
        ("aead_bits", 192),
        ("lrs_bits", 64),
        ("proof_mode", "fast"),
        ("receipt_kind", "tiny"),
        ("segment_po2", 30),
        ("request_ttl_s", 0),
        ("clock_skew_s", -1),
        ("protocol_version", ""),
    ],
)
def test_invalid_values_are_rejected(field, value) -> None:
    with pytest.raises(ppml.SchemaValidationError):
        ppml.SecurityProfile(**{field: value})


def test_shipped_config_file_equals_demo_preset() -> None:
    assert DEFAULT_CONFIG_PATH.is_file()
    assert ppml.load_profile(env={}) == ppml.SecurityProfile.demo()


def test_without_a_file_the_real_profile_is_used() -> None:
    assert ppml.load_profile(env={"PPML_CONFIG": "none"}) == ppml.SecurityProfile.real()


def test_environment_overrides_the_file() -> None:
    profile = ppml.load_profile(env={"PPML_LRS_BITS": "192", "PPML_PROOF_MODE": "DEV"})
    assert profile.mayo_parameter_set == "MAYO-3"
    assert profile.proof_mode == "dev"


def test_custom_files_and_errors(tmp_path) -> None:
    good = tmp_path / "real.toml"
    good.write_text("[key_sizes]\nkem_bits = 256\n[protocol]\nrequest_ttl_s = 900\n")
    assert ppml.load_profile(good, env={}).kem_parameter_set == "ML-KEM-1024"

    bad = tmp_path / "bad.toml"
    bad.write_text("[lrs_proof]\nproof_speed = 11\n")
    with pytest.raises(ppml.SchemaValidationError, match="unknown configuration key"):
        ppml.load_profile(bad, env={})
    with pytest.raises(ppml.SchemaValidationError, match="cannot read"):
        ppml.load_profile(tmp_path / "missing.toml", env={})
    broken = tmp_path / "broken.toml"
    broken.write_text("kem_bits = [")
    with pytest.raises(ppml.SchemaValidationError, match="invalid TOML"):
        ppml.load_profile(broken, env={})
