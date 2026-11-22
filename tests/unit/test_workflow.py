"""End-to-end hospital/server behaviour through the public API (LRS stub)."""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest

import ppml_healthcare as ppml
from ppml_healthcare.schemas import EncryptedPayload
from tests.conftest import PATIENT, Clock, World

VALIDATION_ORDER = [
    "basic_format",
    "epoch",
    "model",
    "freshness",
    "replay",
    "lrs_verification",
    "rate_limit",
]


def test_round_trip_returns_the_toy_prediction(world: World) -> None:
    client = world.client()
    request = client.prepare_request(PATIENT, world.model)
    assert client.pending_requests() == (request.request_id,)

    response = world.server.handle_request(request)
    prediction = client.handle_response(response)

    assert prediction == ppml.toy_risk_predictor(PATIENT)
    assert world.stages.stages == VALIDATION_ORDER
    assert client.pending_requests() == ()


def test_requests_use_fresh_ids_keys_and_nonces(world: World) -> None:
    client = world.client()
    first = client.prepare_request(PATIENT, world.model)
    second = client.prepare_request(PATIENT, world.model)
    assert first.request_id != second.request_id
    assert first.kem_ciphertext != second.kem_ciphertext
    assert first.encrypted_features.nonce != second.encrypted_features.nonce
    assert first.encrypted_features.ciphertext != second.encrypted_features.ciphertext


def test_features_are_checked_against_the_model_schema_before_sending(world: World) -> None:
    client = world.client()
    with pytest.raises(ppml.SchemaValidationError):
        client.prepare_request({**PATIENT, "bmi": 500}, world.model)
    with pytest.raises(ppml.SchemaValidationError):
        client.prepare_request({"age_years": 42}, world.model)
    with pytest.raises(ppml.SchemaValidationError):
        client.prepare_request({**PATIENT, "name": 1}, world.model)
    assert client.pending_requests() == ()


@pytest.mark.parametrize(
    "change",
    [
        {"request_id": "00000000-0000-4000-8000-000000000000"},
        {"epoch": 99},
        {"response_association": b"x" * 32},
        {"kem_ciphertext": b"tampered"},
        {"link_tag": b"\x00" * 32},
    ],
)
def test_changing_any_authenticated_field_is_rejected(world: World, change: dict) -> None:
    request = world.client().prepare_request(PATIENT, world.model)
    with pytest.raises(ppml.ProtocolRejectedError):
        world.server.handle_request(dataclasses.replace(request, **change))


def test_tampered_ciphertext_never_reaches_the_model(world: World) -> None:
    calls = []
    artifact = world.artifact.with_name("other.bin")
    artifact.write_bytes(b"other model")
    model = world.server.register_model(
        "spy", "1", artifact, lambda f: calls.append(f) or 0.5, ppml.TOY_RISK_SCHEMA
    )
    request = world.client().prepare_request(PATIENT, model)
    payload = request.encrypted_features
    flipped = bytes([payload.ciphertext[0] ^ 1]) + payload.ciphertext[1:]
    bad = dataclasses.replace(request, encrypted_features=EncryptedPayload(payload.nonce, flipped))
    with pytest.raises(ppml.ProtocolRejectedError):
        world.server.handle_request(bad)
    assert calls == []


def test_replayed_request_is_rejected(world: World) -> None:
    request = world.client().prepare_request(PATIENT, world.model)
    world.server.handle_request(request)
    with pytest.raises(ppml.ProtocolRejectedError, match="already been claimed"):
        world.server.handle_request(request)


def test_expired_and_future_requests_are_rejected_before_replay(world: World) -> None:
    client = world.client()
    request = client.prepare_request(PATIENT, world.model)
    world.clock.now += timedelta(seconds=world.profile.request_ttl_s + 60)
    with pytest.raises(ppml.ProtocolRejectedError, match="expired"):
        world.server.handle_request(request)
    assert "replay" not in world.stages.stages

    ahead = Clock()
    ahead.now = world.clock.now + timedelta(hours=1)
    future_client = ppml.HospitalClient(
        world.profile,
        world.hospital_a,
        world.server.public_keys,
        world.authority.public_key,
        world.registry.current_epoch(),
        lrs=world.lrs,
        now=ahead,
    )
    with pytest.raises(ppml.ProtocolRejectedError, match="future"):
        world.server.handle_request(future_client.prepare_request(PATIENT, world.model))


def test_unregistered_model_is_rejected(world: World) -> None:
    fake = ppml.ModelInfo(
        dataclasses.replace(world.model.descriptor, model_version="9"), ppml.TOY_RISK_SCHEMA
    )
    request = world.client().prepare_request(PATIENT, fake)
    with pytest.raises(ppml.ProtocolRejectedError, match="not registered"):
        world.server.handle_request(request)


def test_modified_model_artifact_fails_closed(world: World) -> None:
    request = world.client().prepare_request(PATIENT, world.model)
    world.artifact.write_bytes(b"swapped artifact")
    with pytest.raises(ppml.ProtocolRejectedError, match="integrity"):
        world.server.handle_request(request)


def test_request_size_limit(world: World) -> None:
    small = world.profile.with_overrides(max_request_bytes=200)
    server = ppml.InferenceServer(
        small, world.server_keys, world.authority.public_key, lrs=world.lrs
    )
    server.update_epoch(world.registry.current_epoch())
    with pytest.raises(ppml.ProtocolRejectedError, match="size limit"):
        server.handle_request(world.client().prepare_request(PATIENT, world.model))


def test_rate_limit_counts_one_hospitals_linked_requests(world: World) -> None:
    world.server.set_rate_limit(2)
    client_a, client_b = world.client(), world.client(world.hospital_b)
    for _ in range(2):
        world.server.handle_request(client_a.prepare_request(PATIENT, world.model))
    with pytest.raises(ppml.ProtocolRejectedError, match="limit exceeded"):
        world.server.handle_request(client_a.prepare_request(PATIENT, world.model))
    # Another hospital is unaffected, and usage is visible per link tag only.
    world.server.handle_request(client_b.prepare_request(PATIENT, world.model))
    assert world.server.link_tag_usage(client_a.my_link_tag()) == 2
    assert world.server.link_tag_usage(client_b.my_link_tag()) == 1


def test_requests_from_one_hospital_share_a_link_tag(world: World) -> None:
    client = world.client()
    first = client.prepare_request(PATIENT, world.model)
    second = client.prepare_request(PATIENT, world.model)
    other = world.client(world.hospital_b).prepare_request(PATIENT, world.model)
    assert first.link_tag == second.link_tag == client.my_link_tag()
    assert other.link_tag != first.link_tag


def test_expire_state_prunes_replay_claims(world: World) -> None:
    world.server.handle_request(world.client().prepare_request(PATIENT, world.model))
    pruned = world.server.expire_state(now=10**12)
    assert pruned["replay_claims"] == 1


# -- epochs ------------------------------------------------------------------------


def test_requests_for_a_superseded_epoch_are_rejected(world: World) -> None:
    request = world.client().prepare_request(PATIENT, world.model)
    world.registry.enroll_hospital(world.lrs.generate_keypair()[0])
    world.server.update_epoch(world.registry.current_epoch())
    with pytest.raises(ppml.ProtocolRejectedError, match="epoch"):
        world.server.handle_request(request)


def test_recent_epochs_policy_gives_a_grace_window(world: World) -> None:
    server = ppml.InferenceServer(
        world.profile,
        world.server_keys,
        world.authority.public_key,
        lrs=world.lrs,
        epoch_policy=ppml.RecentEpochs(2),
        now=world.clock,
    )
    server.update_epoch(world.registry.current_epoch())
    server.register_model(
        ppml.TOY_RISK_MODEL_ID,
        "1.0",
        world.artifact,
        ppml.toy_risk_predictor,
        ppml.TOY_RISK_SCHEMA,
    )
    request = world.client().prepare_request(PATIENT, world.model)
    world.registry.enroll_hospital(world.lrs.generate_keypair()[0])
    server.update_epoch(world.registry.current_epoch())
    assert server.handle_request(request).request_id == request.request_id


def test_revoked_hospital_is_locked_out(world: World) -> None:
    revoked_client = world.client()
    world.registry.enroll_hospital(world.lrs.generate_keypair()[0])
    world.registry.revoke_hospital(world.hospital_a.member_row)
    world.server.update_epoch(world.registry.current_epoch())
    # Its old-epoch request is refused, and it cannot join the new epoch.
    with pytest.raises(ppml.ProtocolRejectedError, match="epoch"):
        world.server.handle_request(revoked_client.prepare_request(PATIENT, world.model))
    with pytest.raises(ppml.ProtocolRejectedError, match="not a member"):
        revoked_client.update_epoch(world.registry.current_epoch())


def test_unsigned_or_foreign_epochs_are_refused(world: World) -> None:
    epoch = world.registry.current_epoch()
    forged = dataclasses.replace(epoch, members=(*epoch.members, b"\xff" * 32))
    with pytest.raises(ppml.UntrustedEpochError):
        world.server.update_epoch(forged)
    other = ppml.generate_authority_keys(world.profile)
    with pytest.raises(ppml.UntrustedEpochError):
        ppml.verify_epoch(epoch, other.public_key, world.profile)


def test_clients_and_servers_refuse_older_epochs(world: World) -> None:
    old = world.registry.current_epoch()
    world.registry.enroll_hospital(world.lrs.generate_keypair()[0])
    world.server.update_epoch(world.registry.current_epoch())
    with pytest.raises(ppml.ProtocolRejectedError, match="older epoch"):
        world.server.update_epoch(old)


# -- responses ---------------------------------------------------------------------


@pytest.fixture
def exchange(world: World):
    client = world.client()
    request = client.prepare_request(PATIENT, world.model)
    return client, request, world.server.handle_request(request)


@pytest.mark.parametrize(
    "change",
    [
        {"protocol_version": "2.0"},
        {"response_type": "other"},
        {"response_association": b"y" * 32},
        {"request_id": "00000000-0000-4000-8000-000000000000"},
    ],
)
def test_server_signature_binds_every_response_field(exchange, change: dict) -> None:
    client, _, response = exchange
    with pytest.raises(ppml.ProtocolRejectedError, match="signature"):
        client.handle_response(dataclasses.replace(response, **change))


def test_forged_response_does_not_consume_pending_state(exchange) -> None:
    client, request, response = exchange
    with pytest.raises(ppml.ProtocolRejectedError):
        client.handle_response(dataclasses.replace(response, server_signature=b"forged"))
    assert client.pending_requests() == (request.request_id,)
    assert client.handle_response(response) == ppml.toy_risk_predictor(PATIENT)


def test_response_is_accepted_once(exchange) -> None:
    client, _, response = exchange
    client.handle_response(response)
    with pytest.raises(ppml.ProtocolRejectedError, match="no matching pending"):
        client.handle_response(response)


def test_other_hospital_cannot_use_the_response(world: World, exchange) -> None:
    _, _, response = exchange
    with pytest.raises(ppml.ProtocolRejectedError, match="no matching pending"):
        world.client(world.hospital_b).handle_response(response)


def test_cancelled_request_cannot_be_completed(exchange) -> None:
    client, request, response = exchange
    assert client.cancel_request(request.request_id)
    with pytest.raises(ppml.ProtocolRejectedError):
        client.handle_response(response)


def test_mismatched_profiles_are_rejected_early(world: World) -> None:
    other = world.profile.with_overrides(kem_bits=256)
    with pytest.raises(ppml.SchemaValidationError):
        ppml.HospitalClient(
            other,
            world.hospital_a,
            world.server.public_keys,
            world.authority.public_key,
            world.registry.current_epoch(),
            lrs=world.lrs,
        )
    with pytest.raises(ppml.SchemaValidationError):
        ppml.InferenceServer(other, world.server_keys, world.authority.public_key, lrs=world.lrs)


def test_predictor_failures_are_contained(world: World) -> None:
    artifact = world.artifact.with_name("broken.bin")
    artifact.write_bytes(b"broken")

    def broken(features):
        raise RuntimeError("model crashed")

    model = world.server.register_model("broken", "1", artifact, broken, ppml.TOY_RISK_SCHEMA)
    with pytest.raises(ppml.ProtocolRejectedError, match="predictor failed"):
        world.server.handle_request(world.client().prepare_request(PATIENT, model))


def test_register_model_can_pin_an_expected_hash(world: World) -> None:
    with pytest.raises(ppml.ModelArtifactMismatchError):
        world.server.register_model(
            "pinned",
            "1",
            world.artifact,
            ppml.toy_risk_predictor,
            ppml.TOY_RISK_SCHEMA,
            expected_sha256="0" * 64,
        )
    info = world.server.register_model(
        "pinned",
        "1",
        world.artifact,
        ppml.toy_risk_predictor,
        ppml.TOY_RISK_SCHEMA,
        expected_sha256=world.model.descriptor.model_hash,
    )
    assert info in world.server.list_models()
