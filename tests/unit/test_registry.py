"""Membership registry: signed epochs, membership rules and persistence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

import ppml_healthcare as ppml
from ppml_healthcare.crypto.mayo_zk_lrs import PUBLIC_KEY_BYTES
from ppml_healthcare.registry import MayoMemberPolicy
from tests.support.lrs_stub import LRSStub, StubMemberPolicy


@pytest.fixture
def authority(profile: ppml.SecurityProfile) -> ppml.AuthorityKeys:
    return ppml.generate_authority_keys(profile)


@pytest.fixture
def registry(profile, authority) -> ppml.MembershipRegistry:
    return ppml.MembershipRegistry(profile, authority, member_policy=StubMemberPolicy())


def row() -> bytes:
    return LRSStub().generate_keypair()[0]


def test_each_change_publishes_a_new_signed_epoch_and_keeps_history(profile, registry) -> None:
    a, b, c = row(), row(), row()
    first = registry.enroll_hospital(a)
    second = registry.enroll_hospital(b)
    third = registry.rotate_hospital_key(a, c)
    fourth = registry.revoke_hospital(b)

    assert [e.epoch for e in (first, second, third, fourth)] == [1, 2, 3, 4]
    assert registry.get_epoch(2).members == tuple(sorted((a, b)))
    assert registry.list_members() == (c,)
    for epoch in (first, second, third, fourth):
        assert ppml.verify_epoch(epoch, registry.authority_public_key, profile) is epoch


def test_duplicates_unknown_members_and_bad_rows_are_rejected(registry) -> None:
    a = row()
    registry.enroll_hospital(a)
    with pytest.raises(ppml.RegistryConflictError):
        registry.enroll_hospital(a)
    with pytest.raises(ppml.UnknownMemberError):
        registry.revoke_hospital(row())
    with pytest.raises(ppml.SchemaValidationError):
        registry.enroll_hospital(b"short")
    with pytest.raises(ppml.SchemaValidationError):
        registry.rotate_hospital_key(a, a)


def test_ring_size_is_capped(profile, authority) -> None:
    registry = ppml.MembershipRegistry(
        profile, authority, member_policy=StubMemberPolicy(), max_ring_size=2
    )
    registry.enroll_hospital(row())
    registry.enroll_hospital(row())
    with pytest.raises(ppml.RegistryConflictError, match="full"):
        registry.enroll_hospital(row())


def test_concurrent_enrolments_get_distinct_epochs(registry) -> None:
    with ThreadPoolExecutor(max_workers=8) as pool:
        epochs = list(pool.map(lambda _: registry.enroll_hospital(row()).epoch, range(16)))
    assert sorted(epochs) == list(range(1, 17))
    assert len(registry.list_members()) == 16


def test_ring_digest_needs_two_members(registry) -> None:
    registry.enroll_hospital(row())
    with pytest.raises(ppml.SchemaValidationError):
        registry.ring_digest()
    registry.enroll_hospital(row())
    assert len(registry.ring_digest()) == 32


def test_authority_keys_must_match_profile(profile, authority) -> None:
    with pytest.raises(ppml.SchemaValidationError):
        ppml.MembershipRegistry(profile.with_overrides(signature_bits=256), authority)


def test_export_import_round_trip_reverifies_signatures(profile, authority, registry) -> None:
    registry.enroll_hospital(row())
    registry.enroll_hospital(row())
    restored = ppml.MembershipRegistry.import_state(
        registry.export_state(), profile, authority, member_policy=StubMemberPolicy()
    )
    assert restored.current_epoch() == registry.current_epoch()
    other = ppml.generate_authority_keys(profile)
    with pytest.raises(ppml.RegistryError, match="different authority"):
        ppml.MembershipRegistry.import_state(registry.export_state(), profile, other)


def test_file_store_persists_across_restarts(profile, authority, tmp_path) -> None:
    store = ppml.FileRegistryStore(tmp_path / "registry.json")
    first = ppml.MembershipRegistry(
        profile, authority, store=store, member_policy=StubMemberPolicy()
    )
    member = row()
    first.enroll_hospital(member)
    second = ppml.MembershipRegistry(
        profile, authority, store=store, member_policy=StubMemberPolicy()
    )
    assert second.list_members() == (member,)
    assert second.current_epoch().epoch == 1


def test_mayo_policy_checks_parameter_set_and_uniqueness() -> None:
    def mayo_row(set_name: str, fill: int, commit: int) -> bytes:
        size = PUBLIC_KEY_BYTES[set_name]
        return b"MSZMEM01" + size.to_bytes(4, "big") + bytes([fill]) * size + bytes([commit]) * 32

    policy = MayoMemberPolicy("MAYO-TOY")
    policy.validate(mayo_row("MAYO-TOY", 1, 1))
    with pytest.raises(ppml.SchemaValidationError, match="MAYO-TOY"):
        policy.validate(mayo_row("MAYO-3", 1, 1))
    with pytest.raises(ppml.SchemaValidationError):
        policy.validate(b"MSZMEM01" + b"\x00" * 40)

    profile = ppml.SecurityProfile.demo()
    registry = ppml.MembershipRegistry(profile, ppml.generate_authority_keys(profile))
    registry.enroll_hospital(mayo_row("MAYO-TOY", 1, 1))
    with pytest.raises(ppml.RegistryConflictError):  # same commitment, new key
        registry.enroll_hospital(mayo_row("MAYO-TOY", 2, 1))
