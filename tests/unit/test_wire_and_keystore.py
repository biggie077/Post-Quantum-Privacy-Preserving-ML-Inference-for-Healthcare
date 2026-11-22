"""Wire-format round trips and strictness; passphrase key export."""

from __future__ import annotations

import json

import pytest

import ppml_healthcare as ppml
from tests.conftest import PATIENT, World


def test_request_response_epoch_catalog_and_keys_round_trip(world: World) -> None:
    client = world.client()
    request = client.prepare_request(PATIENT, world.model)
    assert ppml.decode_request(ppml.encode_request(request)) == request

    response = world.server.handle_request(request)
    assert ppml.decode_response(ppml.encode_response(response)) == response

    epoch = world.registry.current_epoch()
    assert ppml.decode_epoch(ppml.encode_epoch(epoch)) == epoch

    catalog = world.server.list_models()
    assert ppml.decode_model_catalog(ppml.encode_model_catalog(catalog)) == catalog

    keys = world.server.public_keys
    assert ppml.decode_server_public_keys(ppml.encode_server_public_keys(keys)) == keys

    # A decoded response still completes the exchange.
    decoded = ppml.decode_response(ppml.encode_response(response))
    assert client.handle_response(decoded) == ppml.toy_risk_predictor(PATIENT)


def test_decoding_is_strict(world: World) -> None:
    data = json.loads(ppml.encode_epoch(world.registry.current_epoch()))
    with pytest.raises(ppml.SchemaValidationError, match="extra"):
        ppml.decode_epoch(json.dumps({**data, "admin": True}).encode())
    with pytest.raises(ppml.SchemaValidationError, match="missing"):
        ppml.decode_epoch(json.dumps({k: v for k, v in data.items() if k != "signature"}).encode())
    with pytest.raises(ppml.SchemaValidationError, match="base64"):
        ppml.decode_epoch(json.dumps({**data, "signature": {"$bytes": "!!!"}}).encode())
    with pytest.raises(ppml.SchemaValidationError, match="UTC"):
        ppml.decode_epoch(json.dumps({**data, "issued_at": "2026-01-01T00:00:00"}).encode())
    with pytest.raises(ppml.SchemaValidationError, match="size limit"):
        ppml.decode_epoch(ppml.encode_epoch(world.registry.current_epoch()), max_bytes=10)
    with pytest.raises(ppml.SchemaValidationError, match="JSON"):
        ppml.decode_request(b"\xff not json")


def test_credential_export_import(world: World) -> None:
    blob = ppml.export_credential(world.hospital_a, "correct horse battery")
    assert world.hospital_a.secret.hex() not in blob.decode()
    assert ppml.import_credential(blob, "correct horse battery") == world.hospital_a
    with pytest.raises(ppml.KeystoreError, match="wrong passphrase"):
        ppml.import_credential(blob, "wrong passphrase!")


def test_server_and_authority_key_export_import(world: World) -> None:
    server_blob = ppml.export_server_keys(world.server_keys, "server passphrase")
    assert ppml.import_server_keys(server_blob, "server passphrase") == world.server_keys
    authority_blob = ppml.export_authority_keys(world.authority, "registry passphrase")
    assert ppml.import_authority_keys(authority_blob, "registry passphrase") == world.authority


def test_key_blobs_are_bound_to_their_purpose(world: World) -> None:
    blob = ppml.export_server_keys(world.server_keys, "shared passphrase")
    with pytest.raises(ppml.KeystoreError, match="not a hospital-credential"):
        ppml.import_credential(blob, "shared passphrase")
    with pytest.raises(ppml.KeystoreError, match="at least"):
        ppml.export_credential(world.hospital_a, "short")
    with pytest.raises(ppml.KeystoreError, match="malformed"):
        ppml.import_credential(b"{}", "shared passphrase")
