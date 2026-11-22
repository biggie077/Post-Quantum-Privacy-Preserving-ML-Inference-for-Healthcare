"""Attack catalogue (docs/SECURITY.md) mapped to the tests that exercise it.

Runs the mapped pytest tests, records pass/fail per attack, and folds in the
real-proof attack results from zk_attacks.csv when present.

    python results/scripts/security_matrix.py  ->  results/data/security_matrix.csv
"""

from __future__ import annotations

import csv
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from _common import DATA, ROOT, write_csv

# (id, attack, status, defence, tests, zk_attack_rows)
ATTACKS = [
    ("A1", "Eavesdropping on features or predictions", "Protected", "ML-KEM + AES-GCM, fresh key per request",
     ["test_ciphertext_nonce_aad_and_key_tampering_fail_authentication",
      "test_requests_use_fresh_ids_keys_and_nonces",
      "test_wrong_private_key_does_not_recover_original_secret"], []),
    ("A2", "Replaying a captured request", "Protected", "Request ID claimed once + freshness window",
     ["test_replayed_request_is_rejected", "test_expired_and_future_requests_are_rejected_before_replay"], []),
    ("A3", "Replaying a captured response", "Protected", "Pending state consumed once",
     ["test_response_is_accepted_once", "test_cancelled_request_cannot_be_completed"], []),
    ("A4", "Relay / forwarding / front-running", "Protected", "Response readable only by the requester; replay check",
     ["test_other_hospital_cannot_use_the_response", "test_replayed_request_is_rejected"], []),
    ("A5", "Tampering with a request", "Protected", "Proof binds request core; AES-GCM AAD",
     ["test_changing_any_authenticated_field_is_rejected", "test_tampered_ciphertext_never_reaches_the_model"],
     ["request message changed (tampering)", "one bit flipped in the receipt", "truncated receipt"]),
    ("A6", "Moving a proof to another context", "Protected", "Ring, epoch, scope, request digest in the proof",
     ["test_changing_any_authenticated_field_is_rejected"],
     ["different ring (ring substitution)", "different epoch (rollback / move)",
      "different scope (cross-context reuse)", "link tag swapped for another member's"]),
    ("A7", "Tampering with / forging a response", "Protected", "ML-DSA signature over every field",
     ["test_server_signature_binds_every_response_field", "test_forged_response_does_not_consume_pending_state"], []),
    ("A8", "Impersonation by a non-member", "Protected", "MAYO signature of an enrolled key + link secret",
     [], ["non-member signs for the ring (impersonation)"]),
    ("A9", "Forging or editing the ring", "Protected", "ML-DSA-signed epochs",
     ["test_unsigned_or_foreign_epochs_are_refused"], ["different ring (ring substitution)"]),
    ("A10", "Rollback / revoked keys", "Protected", "Latest epoch only",
     ["test_requests_for_a_superseded_epoch_are_rejected", "test_revoked_hospital_is_locked_out",
      "test_clients_and_servers_refuse_older_epochs"], []),
    ("A11", "Swapping the model", "Protected", "Artifact hash bound and re-checked",
     ["test_modified_model_artifact_fails_closed", "test_register_model_can_pin_an_expected_hash"], []),
    ("A12", "Downgrade", "Protected", "Profile/version checks; production build",
     ["test_mismatched_profiles_are_rejected_early", "test_requests_carry_profile_options"],
     ["dev-mode (unproved) receipt sent to a prove-mode verifier"]),
    ("A13", "Malformed or oversized input", "Protected", "Strict decoding, size limits",
     ["test_decoding_is_strict", "test_malformed_or_non_canonical_features_are_rejected",
      "test_request_size_limit", "test_rejects_non_finite_out_of_range_and_boolean_values"], []),
    ("A14", "De-anonymising from the proof", "Protected (assumes ZK)", "Witness stays in the zkVM; per-epoch tags",
     [], ["same member, next epoch: link tags equal (should be unlinkable)",
          "different members, same epoch: link tags equal"]),
    ("A16", "Rate-limit evasion", "Partly", "One link tag per hospital per epoch",
     ["test_rate_limit_counts_one_hospitals_linked_requests", "test_requests_from_one_hospital_share_a_link_tag"],
     ["same member, same epoch: link tags equal (linkable)"]),
]


def run_tests(names: set[str]) -> dict[str, bool]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}",
             "-k", " or ".join(sorted(names)), "tests"],
            cwd=ROOT, check=False,
        )
        results = {}
        for case in ET.parse(report).getroot().iter("testcase"):
            name = case.get("name", "").split("[")[0]
            ok = not any(child.tag in ("failure", "error", "skipped") for child in case)
            results[name] = results.get(name, True) and ok
        return results


def main() -> None:
    names = {test for attack in ATTACKS for test in attack[4]}
    results = run_tests(names)
    zk: dict[str, bool] = {}
    zk_path = DATA / "zk_attacks.csv"
    if zk_path.is_file():
        with zk_path.open(encoding="utf-8") as handle:
            zk = {row["attack"]: row["pass"] == "True" for row in csv.DictReader(handle)}
    rows = []
    for ident, attack, status, defence, tests, zk_rows in ATTACKS:
        test_ok = [results.get(t, False) for t in tests]
        zk_ok = [zk.get(r, False) for r in zk_rows]
        rows.append({
            "id": ident, "attack": attack, "status": status, "defence": defence,
            "protocol_tests": len(tests), "protocol_tests_passed": sum(test_ok),
            "real_proof_checks": len(zk_rows), "real_proof_checks_passed": sum(zk_ok),
            "result": "defended" if all(test_ok + zk_ok) and (tests or zk_rows) else "FAILED",
            "tests": "; ".join(tests + zk_rows),
        })
    write_csv("security_matrix.csv", rows)


if __name__ == "__main__":
    main()
