"""Interactive, transparent end-to-end demo of the ppml_healthcare library.

A small web app (Python standard library only) that drives the real library:
the membership registry, any number of hospitals and the inference server
run in this process, and every message between them is shown exactly as it
is encoded on the wire. Proofs are real RISC Zero proofs made by the native
backend, using the profile from config/ppml.toml (override with PPML_*).

    python interactive_demo/app.py [--port 8765]

then open http://localhost:8765. Run it where the native backend runs (WSL).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import itertools
import os
import json
import secrets
import sys
import tempfile
import threading
import time
import traceback
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ppml_healthcare as ppml  # noqa: E402
from ppml_healthcare.backend import estimate_with  # noqa: E402
from ppml_healthcare.crypto.mayo_zk_lrs import (  # noqa: E402
    MayoScopedZKLRSAdapter,
    parse_member_row,
)

STATIC = Path(__file__).resolve().parent / "static"
STAGES = ["basic_format", "epoch", "model", "freshness", "replay", "lrs_verification", "rate_limit"]
ATTACKS = {
    "none": "Honest delivery",
    "replay": "Replay: resend the exact bytes of an earlier request",
    "tamper_features": "Tamper: flip one bit of the encrypted features",
    "extend_expiry": "Tamper: change the expiry time by one second",
    "swap_link_tag": "Tamper: replace the link tag with a random one",
    "corrupt_proof": "Tamper: flip one bit inside the ZK proof",
    "wrong_model": "Tamper: ask for a different model version",
}


def short_hex(data: bytes, n: int = 8) -> str:
    return data[:n].hex() + "…" if len(data) > n else data.hex()


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def preview(value: Any) -> Any:
    """Shorten a wire-format JSON value for display ({"$bytes": b64} -> summary)."""
    if isinstance(value, dict):
        if set(value) == {"$bytes"}:
            raw = base64.b64decode(value["$bytes"])
            b64 = value["$bytes"]
            return {"$bytes": b64 if len(b64) <= 64 else b64[:48] + "…", "$len": len(raw)}
        return {k: preview(v) for k, v in value.items()}
    if isinstance(value, list):
        return [preview(v) for v in value]
    return value


class Recorder:
    """Server validation observer: records which stages passed."""

    def __init__(self) -> None:
        self.passed: dict[str, list[str]] = {}

    def on_stage_complete(self, stage: str, request_id: str) -> None:
        self.passed.setdefault(request_id, []).append(stage)


class Demo:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.profile = ppml.load_profile()
        self.backend = ppml.check_backend(self.profile)
        self.seq = itertools.count(1)
        self.log: list[dict[str, Any]] = []
        self.payloads: dict[int, Any] = {}
        self.reset()

    # -- state -----------------------------------------------------------------------------

    def reset(self) -> None:
        with self.lock:
            self.log.clear()
            self.payloads.clear()
            self.authority = None
            self.registry = None
            self.server = None
            self.server_keys = None
            self.model = None
            self.model_inputs: list[dict[str, float]] = []
            self.recorder = Recorder()
            self.hospitals: dict[str, dict[str, Any]] = {}
            self.requests: dict[str, dict[str, Any]] = {}
            self.server_seen: list[dict[str, Any]] = []
            self.published_epoch = 0
            self.rate_limit = self.profile.rate_limit_requests
            self.event("system", "info", "Demo reset", self.profile.describe())

    def event(self, actor: str, kind: str, title: str, detail: str = "",
              payload: Any = None, sender: str = "", receiver: str = "") -> None:
        entry = {
            "seq": next(self.seq),
            "time": datetime.now().strftime("%H:%M:%S"),
            "actor": actor,
            "kind": kind,
            "title": title,
            "detail": detail,
            "from": sender,
            "to": receiver,
        }
        if payload is not None:
            entry["payload"] = preview(payload)
            entry["payload_id"] = entry["seq"]
            entry["payload_bytes"] = len(json.dumps(payload, separators=(",", ":")))
            self.payloads[entry["seq"]] = payload
        self.log.append(entry)

    def state(self) -> dict[str, Any]:
        with self.lock:
            registry = None
            if self.registry is not None:
                epoch = self.registry.current_epoch() if self.registry.list_members() else None
                registry = {
                    "authority_key": {"algorithm": self.authority.parameter_set,
                                      "bytes": len(self.authority.public_key),
                                      "fingerprint": fingerprint(self.authority.public_key)},
                    "epoch": epoch.epoch if epoch else 0,
                    "published_epoch": self.published_epoch,
                    "epochs": [
                        {"epoch": e.epoch, "members": len(e.members),
                         "issued_at": e.issued_at.astimezone().strftime("%H:%M:%S"),
                         "signature_bytes": len(e.signature)}
                        for e in (self.registry.get_epoch(n) for n in range(1, (epoch.epoch if epoch else 0) + 1))
                    ][::-1],
                    "members": [self.member_view(row) for row in self.registry.list_members()],
                }
            server = None
            if self.server is not None:
                current = self.server.current_epoch
                tags: dict[str, dict[str, Any]] = {}
                for seen in self.server_seen:
                    if seen["link_tag"] and seen["accepted"]:
                        tag = tags.setdefault(seen["link_tag"], {"count": 0, "truth": seen["truth"]})
                        tag["count"] += 1
                server = {
                    "epoch": current.epoch if current else None,
                    "ring_size": len(current.members) if current else 0,
                    "kem": {"algorithm": self.server_keys.kem_parameter_set,
                            "bytes": len(self.server_keys.kem_public_key),
                            "fingerprint": fingerprint(self.server_keys.kem_public_key)},
                    "signature": {"algorithm": self.server_keys.signature_parameter_set,
                                  "bytes": len(self.server_keys.signature_public_key),
                                  "fingerprint": fingerprint(self.server_keys.signature_public_key)},
                    "model": {"id": self.model.descriptor.model_id,
                              "version": self.model.descriptor.model_version,
                              "hash": self.model.descriptor.model_hash[:16] + "…",
                              "features": [f.name for f in self.model.feature_schema.features]},
                    "rate_limit": self.rate_limit,
                    "seen": self.server_seen[::-1],
                    "link_tags": [{"tag": t, **v} for t, v in tags.items()],
                    "model_inputs": self.model_inputs[::-1][:10],
                }
            return {
                "profile": {
                    "mayo": self.profile.mayo_parameter_set,
                    "kem": self.profile.kem_parameter_set,
                    "signature": self.profile.signature_parameter_set,
                    "aead_bits": self.profile.aead_bits,
                    "proof_mode": self.profile.proof_mode,
                    "receipt_kind": self.profile.receipt_kind,
                    "warnings": list(self.profile.warnings()),
                },
                "backend": {"available": self.backend.available, "version": self.backend.version,
                            "image_id": self.backend.image_id, "error": self.backend.error},
                "ready": self.server is not None,
                "registry": registry,
                "server": server,
                "hospitals": [self.hospital_view(name) for name in self.hospitals],
                "requests": [self.request_view(r) for r in self.requests.values()][::-1],
                "attacks": ATTACKS,
                "log": self.log[-300:],
            }

    def member_view(self, row: bytes) -> dict[str, Any]:
        public_key, commitment = parse_member_row(row)
        owner = next((n for n, h in self.hospitals.items() if h["credential"].member_row == row), "?")
        return {"owner": owner, "row_bytes": len(row), "public_key_bytes": len(public_key),
                "public_key": short_hex(public_key), "commitment": short_hex(commitment, 12)}

    def hospital_view(self, name: str) -> dict[str, Any]:
        h = self.hospitals[name]
        cred = h["credential"]
        members = self.registry.list_members() if self.registry else ()
        client = h.get("client")
        return {
            "name": name,
            "status": "member" if cred.member_row in members else h["status"],
            "parameter_set": cred.parameter_set,
            "row_fingerprint": fingerprint(cred.member_row),
            "credential_bytes": len(cred.secret),
            "client_epoch": client.epoch.epoch if client else None,
            "link_tag": h.get("link_tag"),
        }

    def request_view(self, r: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in r.items() if not k.startswith("_")}

    # -- actions ---------------------------------------------------------------------------

    def setup(self, _: dict[str, Any]) -> str:
        with self.lock:
            if self.server is not None:
                return "already set up"
            p = self.profile
            self.authority = ppml.generate_authority_keys(p)
            self.event("registry", "ok", "Registry created its signing key",
                       f"{self.authority.parameter_set} key pair; public key "
                       f"{len(self.authority.public_key)} B, fingerprint {fingerprint(self.authority.public_key)}. "
                       "Every ring (epoch) it publishes is signed with this key.")
            self.registry = ppml.MembershipRegistry(p, self.authority)
            self.server_keys = ppml.generate_server_keys(p)
            self.server = ppml.InferenceServer(p, self.server_keys, self.authority.public_key,
                                               observer=self.recorder)
            self.server.set_rate_limit(self.rate_limit)
            artifact = Path(tempfile.mkdtemp(prefix="ppml-demo-")) / "toy-risk-model.bin"
            artifact.write_bytes(b"synthetic toy risk model artifact v1")

            def predictor(features):
                self.model_inputs.append(dict(features))
                return ppml.toy_risk_predictor(features)

            self.model = self.server.register_model(
                ppml.TOY_RISK_MODEL_ID, "1.0", artifact, predictor, ppml.TOY_RISK_SCHEMA)
            self.event("server", "ok", "Server generated its keys and registered a model",
                       f"{p.kem_parameter_set} (hospitals encrypt to it) and {p.signature_parameter_set} "
                       f"(it signs every response). Model {self.model.descriptor.model_id} v1.0, "
                       f"artifact SHA-256 {self.model.descriptor.model_hash[:16]}… pinned.")
            self.event("wire", "message", "Server publishes its public keys", "",
                       json.loads(ppml.encode_server_public_keys(self.server.public_keys)),
                       "server", "hospitals")
            self.event("wire", "message", "Server publishes its model catalogue", "",
                       json.loads(ppml.encode_model_catalog(self.server.list_models())),
                       "server", "hospitals")
            return "set up"

    def add_hospital(self, body: dict[str, Any]) -> str:
        name = str(body.get("name", "")).strip()[:40] or f"Hospital {len(self.hospitals) + 1}"
        enroll = bool(body.get("enroll", True))
        with self.lock:
            self.require_setup()
            if name in self.hospitals:
                raise ValueError(f"{name} already exists")
        start = time.perf_counter()
        credential = ppml.generate_hospital_credentials(self.profile)
        elapsed = time.perf_counter() - start
        public_key, commitment = parse_member_row(credential.member_row)
        with self.lock:
            self.hospitals[name] = {"credential": credential, "status": "not enrolled"}
            self.event(f"hospital:{name}", "ok", f"{name} generated a {credential.parameter_set} credential",
                       f"In {elapsed * 1000:.0f} ms. Private: MAYO secret key + 32-byte link secret x "
                       f"({len(credential.secret)} B, never leaves the hospital). Public member row: "
                       f"MAYO public key ({len(public_key)} B) + commitment H(x) = {short_hex(commitment, 12)}.")
            if not enroll:
                self.event(f"hospital:{name}", "warn", f"{name} is NOT enrolled",
                           "It has valid-looking keys but is not in the registry's ring (an outsider).")
                return name
            self.event("wire", "message", f"{name} submits its public member row to the registry",
                       "Over an authenticated enrolment channel (out of band). Only public data is sent.",
                       {"member_row": {"$bytes": base64.b64encode(credential.member_row).decode()}},
                       f"hospital:{name}", "registry")
            epoch = self.registry.enroll_hospital(credential.member_row)
            self.hospitals[name]["status"] = "member"
            self.publish_note(epoch, f"enrolled {name}")
        return name

    def revoke(self, body: dict[str, Any]) -> str:
        name = body.get("name")
        with self.lock:
            h = self.hospitals[name]
            epoch = self.registry.revoke_hospital(h["credential"].member_row)
            h["status"] = "revoked"
            self.publish_note(epoch, f"revoked {name}")
        return name

    def publish_note(self, epoch: ppml.MembershipEpoch, why: str) -> None:
        self.event("registry", "ok", f"Registry signed epoch {epoch.epoch} ({why})",
                   f"Ring of {len(epoch.members)} member rows, signed with "
                   f"{self.authority.parameter_set} ({len(epoch.signature)} B signature). "
                   "Server and hospitals keep using the old epoch until it is distributed.",
                   json.loads(ppml.encode_epoch(epoch)), "registry", "registry")

    def distribute(self, _: dict[str, Any]) -> str:
        with self.lock:
            self.require_setup()
            epoch = self.registry.current_epoch()
            wire = ppml.encode_epoch(epoch)
            self.event("wire", "message", f"Registry distributes epoch {epoch.epoch}",
                       f"{len(wire):,} bytes. Each receiver verifies the registry's signature before using it.",
                       json.loads(wire), "registry", "server + hospitals")
            received = ppml.decode_epoch(wire)
            self.server.update_epoch(received)
            self.event("server", "ok", f"Server verified and installed epoch {epoch.epoch}",
                       f"Registry signature valid; ring of {len(epoch.members)}. Requests for older "
                       "epochs will now be rejected (LatestEpochOnly).")
            self.published_epoch = epoch.epoch
            for name, h in self.hospitals.items():
                if h["credential"].member_row not in epoch.members:
                    continue
                if "client" not in h:
                    if len(epoch.members) < 2:
                        continue
                    h["client"] = ppml.HospitalClient(
                        self.profile, h["credential"], self.server.public_keys,
                        self.authority.public_key, received)
                else:
                    h["client"].update_epoch(received)
                h["link_tag"] = short_hex(h["client"].my_link_tag(), 10)
                self.event(f"hospital:{name}", "ok", f"{name} verified epoch {epoch.epoch}",
                           f"It is one of {len(epoch.members)} ring members. Its link tag for this "
                           f"epoch is H(epoch, x) = {h['link_tag']} (changes every epoch).")
            if len(epoch.members) < 2:
                self.event("system", "warn", "A ring needs at least 2 members",
                           "Enrol another hospital so requests can be anonymous.")
        return str(epoch.epoch)

    def prepare(self, body: dict[str, Any]) -> str:
        name = body.get("hospital")
        features = {k: float(v) for k, v in dict(body.get("features", {})).items()}
        with self.lock:
            self.require_setup()
            h = self.hospitals.get(name)
            if h is None:
                raise ValueError("unknown hospital")
            client = h.get("client")
            if client is None:
                # Outsider (or not yet distributed): build a client with the
                # public epoch anyway, as an attacker could.
                epoch = self.server.current_epoch
                if epoch is None or len(epoch.members) < 2:
                    raise ValueError("distribute an epoch with at least 2 members first")
                try:
                    client = ppml.HospitalClient(self.profile, h["credential"], self.server.public_keys,
                                                 self.authority.public_key, epoch)
                except ppml.PPMLHealthcareError as exc:
                    self.event(f"hospital:{name}", "error", f"{name} cannot create a request",
                               f"{exc}. Its member row is not in the registry-signed ring, so there is "
                               "no MAYO key in the ring it can sign for: a valid proof cannot exist.")
                    return "refused"
                h["client"] = client
            request_id = f"r{len(self.requests) + 1}"
            record = {"id": request_id, "hospital": name, "status": "proving", "epoch": client.epoch.epoch,
                      "features": features, "started_ms": time.time() * 1000, "ring_size": len(client.epoch.members)}
            self.requests[request_id] = record
            self.event(f"hospital:{name}", "info", f"{name} is preparing request {request_id}",
                       f"Features (plaintext, stays local): {json.dumps(features)}. Steps: ML-KEM "
                       f"encapsulation to the server key → HKDF → AES-{self.profile.aead_bits}-GCM encryption "
                       f"→ RISC Zero proof that 'one member of the {record['ring_size']}-member ring "
                       "signed this request' (the proof is the slow step).")
        threading.Thread(target=self._prove, args=(record, client, features), daemon=True).start()
        return request_id

    def _prove(self, record: dict[str, Any], client: ppml.HospitalClient, features: dict[str, float]) -> None:
        name = record["hospital"]
        try:
            lrs = MayoScopedZKLRSAdapter.from_profile(self.profile)
            cost = estimate_with(lrs, self.hospitals[name]["credential"].secret, client.epoch)
            with self.lock:
                record["cost"] = {"cycles": cost.user_cycles, "segments": cost.segments,
                                  "estimated_s": cost.estimated_seconds}
                self.event(f"hospital:{name}", "info", f"zkVM guest for {record['id']}: "
                           f"{cost.user_cycles:,} cycles in {cost.segments} segment(s)",
                           f"Now proving with RISC Zero ({self.profile.proof_mode}, {self.profile.receipt_kind} "
                           f"receipt); roughly {cost.estimated_seconds:.0f} s on a laptop CPU.")
            start = time.perf_counter()
            request = client.prepare_request(features, self.model)
            elapsed = time.perf_counter() - start
            wire = ppml.encode_request(request)
            with self.lock:
                record.update(status="ready", prove_s=round(elapsed, 1), request_bytes=len(wire),
                              proof_bytes=len(request.lrs_proof), link_tag=short_hex(request.link_tag, 10),
                              request_id=request.request_id, _wire=wire)
                self.event(f"hospital:{name}", "ok", f"{record['id']} ready: proof generated in {elapsed:.1f} s",
                           f"Proof {len(request.lrs_proof):,} B; whole request {len(wire):,} B. "
                           f"Public claim bound by the proof: epoch {request.epoch}, ring digest, "
                           f"request digest, scope, link tag {record['link_tag']}. "
                           "Nothing in it identifies which member signed.")
        except Exception as exc:  # shown to the user
            with self.lock:
                record.update(status="failed", error=f"{type(exc).__name__}: {exc}")
                self.event(f"hospital:{name}", "error", f"{record['id']}: could not create a proof",
                           f"{type(exc).__name__}: {exc}")

    def send(self, body: dict[str, Any]) -> str:
        record = self.requests[body.get("request")]
        attack = body.get("attack", "none")
        if attack not in ATTACKS:
            raise ValueError("unknown attack")
        with self.lock:
            if "_wire" not in record:
                raise ValueError("request is not ready")
            wire = record["_wire"]
            data = json.loads(wire)
            if attack != "none" and attack != "replay":
                data = self.tamper(data, attack)
                wire = json.dumps(data).encode()
            label = "sends" if attack in ("none", "replay") else "→ attacker modifies and forwards"
            self.event("wire", "message" if attack == "none" else "attack",
                       f"{record['id']}: {ATTACKS[attack] if attack != 'none' else 'request'} ({len(wire):,} B)",
                       "The server sees only this message. Nothing in it names the hospital (the name in brackets is shown by the demo, not sent)."
                       + ("" if attack in ("none", "replay") else " A modified copy still uses up the request ID at the replay check, so the honest copy sent afterwards is refused (documented limitation)."),
                       data, f"anonymous ring member ({record['hospital']})" if attack == "none" else "attacker", "server")
            sent = record.setdefault("sends", [])
            outcome = {"attack": attack, "stages": [], "accepted": False}
            sent.append(outcome)
            try:
                request = ppml.decode_request(wire)
                response = self.server.handle_request(request)
            except ppml.PPMLHealthcareError as exc:
                passed = self.recorder.passed.get(record.get("request_id"), [])
                self.recorder.passed.pop(record.get("request_id"), None)
                failed = STAGES[len(passed)] if len(passed) < len(STAGES) else "decrypt/inference"
                outcome.update(stages=passed, failed_at=failed, error=str(exc))
                self.server_seen.append({"id": record["id"], "link_tag": record.get("link_tag"),
                                         "accepted": False, "failed_at": failed, "reason": str(exc),
                                         "truth": record["hospital"], "attack": attack})
                self.event("server", "error", f"Server REJECTED {record['id']} at '{failed}'",
                           f"Passed: {', '.join(passed) or 'nothing'}. Reason: {exc}")
                return "rejected"
            passed = self.recorder.passed.pop(request.request_id, [])
            outcome.update(stages=passed, accepted=True)
            response_wire = ppml.encode_response(response)
            record.update(status="answered", _response=response_wire)
            self.server_seen.append({"id": record["id"], "link_tag": record["link_tag"], "accepted": True,
                                     "truth": record["hospital"], "attack": attack,
                                     "usage": self.server.link_tag_usage(request.link_tag)})
            self.event("server", "ok", f"Server ACCEPTED {record['id']}",
                       f"All checks passed ({' → '.join(passed)}). The ZK proof verified against the "
                       f"signed ring of {record['ring_size']}. Decrypted features, ran the model, encrypted "
                       f"the prediction with the request key and signed the response "
                       f"({self.profile.signature_parameter_set}).")
            self.event("wire", "message", f"{record['id']}: signed, encrypted response ({len(response_wire):,} B)",
                       "", json.loads(response_wire), "server", f"hospital:{record['hospital']}")
        return "accepted"

    @staticmethod
    def tamper(data: dict[str, Any], attack: str) -> dict[str, Any]:
        def flip(b64: str) -> str:
            raw = bytearray(base64.b64decode(b64))
            raw[len(raw) // 2] ^= 0x01
            return base64.b64encode(raw).decode()

        data = json.loads(json.dumps(data))
        if attack == "tamper_features":
            data["encrypted_features"]["ciphertext"]["$bytes"] = flip(data["encrypted_features"]["ciphertext"]["$bytes"])
        elif attack == "extend_expiry":
            expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00"))
            data["expires_at"] = (expires - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        elif attack == "swap_link_tag":
            data["link_tag"]["$bytes"] = base64.b64encode(secrets.token_bytes(32)).decode()
        elif attack == "corrupt_proof":
            data["lrs_proof"]["$bytes"] = flip(data["lrs_proof"]["$bytes"])
        elif attack == "wrong_model":
            data["model"]["model_version"] = "2.0"
        return data

    def deliver(self, body: dict[str, Any]) -> str:
        record = self.requests[body.get("request")]
        name = record["hospital"]
        with self.lock:
            if "_response" not in record:
                raise ValueError("no response to deliver")
            client = self.hospitals[name]["client"]
            try:
                prediction = client.handle_response(ppml.decode_response(record["_response"]))
            except ppml.PPMLHealthcareError as exc:
                self.event(f"hospital:{name}", "error", f"{name} rejected the response to {record['id']}",
                           f"{type(exc).__name__}: {exc}")
                return "rejected"
            record.update(status="done", prediction=prediction)
            self.event(f"hospital:{name}", "ok", f"{name} got the prediction for {record['id']}: {prediction}",
                       "Verified the server's ML-DSA signature over every response field, matched the "
                       "request ID and correlation token, then decrypted with the request key. "
                       "The key is deleted now, so a replayed response is refused.")
        return str(prediction)

    def set_rate(self, body: dict[str, Any]) -> str:
        with self.lock:
            self.require_setup()
            self.rate_limit = int(body.get("limit", 60))
            self.server.set_rate_limit(self.rate_limit)
            self.event("server", "info", f"Rate limit set to {self.rate_limit} requests per link tag per window",
                       "Applied per anonymous hospital: requests with the same link tag are counted together.")
        return str(self.rate_limit)

    def require_setup(self) -> None:
        if self.server is None:
            raise ValueError("click 'Set up registry and server' first")


DEMO: Demo


class Handler(BaseHTTPRequestHandler):
    routes = {
        "/api/setup": "setup", "/api/hospital": "add_hospital", "/api/revoke": "revoke",
        "/api/distribute": "distribute", "/api/prepare": "prepare", "/api/send": "send",
        "/api/deliver": "deliver", "/api/rate-limit": "set_rate",
    }

    def log_message(self, *_: Any) -> None:  # quiet
        pass

    def reply(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/state":
            self.reply(200, json.dumps(DEMO.state()).encode())
        elif self.path.startswith("/api/payload/"):
            payload = DEMO.payloads.get(int(self.path.rsplit("/", 1)[1]))
            self.reply(200 if payload is not None else 404, json.dumps(payload, indent=2).encode())
        else:
            name = "index.html" if self.path in ("/", "") else self.path.lstrip("/")
            path = (STATIC / name).resolve()
            if STATIC not in path.parents or not path.is_file():
                self.reply(404, b"not found", "text/plain")
                return
            kind = {"html": "text/html", "js": "text/javascript", "css": "text/css"}[path.suffix[1:]]
            self.reply(200, path.read_bytes(), kind + "; charset=utf-8")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/reset":
            DEMO.reset()
            self.reply(200, b'{"result":"reset"}')
            return
        action = self.routes.get(self.path)
        if action is None:
            self.reply(404, b'{"error":"unknown action"}')
            return
        try:
            result = getattr(DEMO, action)(body)
            self.reply(200, json.dumps({"result": result}).encode())
        except (ValueError, KeyError, ppml.PPMLHealthcareError) as exc:
            with DEMO.lock:
                DEMO.event("system", "error", f"{action} failed", f"{type(exc).__name__}: {exc}")
            self.reply(HTTPStatus.BAD_REQUEST, json.dumps({"error": str(exc)}).encode())
        except Exception as exc:
            traceback.print_exc()
            self.reply(500, json.dumps({"error": f"{type(exc).__name__}: {exc}"}).encode())


def main() -> None:
    global DEMO
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8765)))
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    DEMO = Demo()
    if not DEMO.backend.available:
        print(f"warning: native prover unavailable: {DEMO.backend.error}", file=sys.stderr)
    print(f"PPML interactive demo on http://localhost:{args.port}  (Ctrl+C to stop)")
    print("  " + DEMO.profile.describe().replace("\n", "\n  "))
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
