"""Shared fixtures: a registry, two hospitals and a server wired with the LRS stub."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

import ppml_healthcare as ppml
from tests.support.lrs_stub import LRSStub, StubMemberPolicy

PATIENT = {"age_years": 42, "systolic_bp": 120, "diastolic_bp": 80, "bmi": 24.5}


class Clock:
    """Controllable UTC clock for freshness tests."""

    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now


class StageRecorder:
    def __init__(self) -> None:
        self.stages: list[str] = []

    def on_stage_complete(self, stage: str, request_id: str) -> None:
        self.stages.append(stage)


@dataclass
class World:
    profile: ppml.SecurityProfile
    lrs: LRSStub
    authority: ppml.AuthorityKeys
    registry: ppml.MembershipRegistry
    hospital_a: ppml.HospitalCredential
    hospital_b: ppml.HospitalCredential
    server: ppml.InferenceServer
    server_keys: ppml.ServerKeys
    model: ppml.ModelInfo
    artifact: Path
    clock: Clock
    stages: StageRecorder

    def client(self, credential: ppml.HospitalCredential | None = None) -> ppml.HospitalClient:
        return ppml.HospitalClient(
            self.profile,
            credential or self.hospital_a,
            self.server.public_keys,
            self.authority.public_key,
            self.registry.current_epoch(),
            lrs=self.lrs,
            now=self.clock,
        )


@pytest.fixture
def profile() -> ppml.SecurityProfile:
    # Real-world key sizes keep the tests honest about the production path;
    # the stub replaces only the slow native LRS.
    return ppml.SecurityProfile.real().with_overrides(lrs_bits=0, request_ttl_s=300)


@pytest.fixture
def world(profile: ppml.SecurityProfile, tmp_path: Path) -> World:
    lrs = LRSStub()
    authority = ppml.generate_authority_keys(profile)
    registry = ppml.MembershipRegistry(profile, authority, member_policy=StubMemberPolicy())
    hospital_a = ppml.generate_hospital_credentials(profile, lrs=lrs)
    hospital_b = ppml.generate_hospital_credentials(profile, lrs=lrs)
    registry.enroll_hospital(hospital_a.member_row)
    registry.enroll_hospital(hospital_b.member_row)
    clock = Clock()
    stages = StageRecorder()
    keys = ppml.generate_server_keys(profile)
    server = ppml.InferenceServer(
        profile, keys, authority.public_key, lrs=lrs, observer=stages, now=clock
    )
    server.update_epoch(registry.current_epoch())
    artifact = tmp_path / "model.bin"
    artifact.write_bytes(b"synthetic model artifact")
    model = server.register_model(
        ppml.TOY_RISK_MODEL_ID, "1.0", artifact, ppml.toy_risk_predictor, ppml.TOY_RISK_SCHEMA
    )
    return World(
        profile,
        lrs,
        authority,
        registry,
        hospital_a,
        hospital_b,
        server,
        keys,
        model,
        artifact,
        clock,
        stages,
    )
