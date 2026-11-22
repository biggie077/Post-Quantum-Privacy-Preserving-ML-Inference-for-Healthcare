"""Real RISC Zero proofs: proving time, verification time and proof size.

Each configuration is ``SET:RING_SIZE:RECEIPT_KIND``. Results are merged into
results/data/zk_proofs.csv, so long runs (MAYO-3, MAYO-5) can be done
separately, for example overnight:

    python results/scripts/zk_proofs.py                       # default set
    python results/scripts/zk_proofs.py MAYO-3:2:succinct MAYO-5:2:succinct

Proving runs on the CPU in this process's machine; nothing is simulated
(proof_mode = "prove").
"""

from __future__ import annotations

import csv
import sys
import time

from _common import DATA, write_csv

from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter, canonical_ring
from ppml_healthcare.protocol.messages import REQUEST_AUTH_SCOPE

DEFAULT = [
    "MAYO-TOY:2:composite",
    "MAYO-TOY:4:composite",
    "MAYO-TOY:8:composite",
    "MAYO-TOY:16:composite",
    "MAYO-TOY:32:composite",
    "MAYO-TOY:2:succinct",
    "MAYO-TOY:32:succinct",
    "MAYO-2:2:succinct",
]
OUT = "zk_proofs.csv"
VERIFY_REPEATS = 5


def measure(config: str) -> dict[str, object]:
    name, ring_size, kind = config.split(":")
    n = int(ring_size)
    adapter = MayoScopedZKLRSAdapter(
        parameter_set=name, receipt_kind=kind, prove_timeout_s=6 * 3600
    )
    keys = [adapter.generate_keypair() for _ in range(n)]
    ring = canonical_ring([row for row, _ in keys])
    message = b"benchmark request authentication message"
    cost = adapter.estimate(keys[0][1], ring, message, 1, REQUEST_AUTH_SCOPE)
    start = time.perf_counter()
    signature = adapter.sign(keys[0][1], ring, message, 1, REQUEST_AUTH_SCOPE)
    prove_s = time.perf_counter() - start
    verify = []
    for _ in range(VERIFY_REPEATS):
        start = time.perf_counter()
        assert adapter.verify(ring, message, signature, 1, REQUEST_AUTH_SCOPE)
        verify.append(time.perf_counter() - start)
    row = {
        "parameter_set": name,
        "ring_size": n,
        "receipt_kind": kind,
        "segments": cost["segments"],
        "user_cycles": cost["user_cycles"],
        "padded_cycles": cost["padded_cycles"],
        "prove_s": round(prove_s, 1),
        "verify_ms": round(1000 * sum(verify) / len(verify), 1),
        "proof_bytes": len(signature.proof),
        "cycles_per_s": round(int(cost["padded_cycles"]) / prove_s),
    }
    print(row, flush=True)
    return row


def main(configs: list[str]) -> None:
    existing: dict[tuple[str, str, str], dict[str, object]] = {}
    path = DATA / OUT
    if path.is_file():
        with path.open(encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                existing[(row["parameter_set"], row["ring_size"], row["receipt_kind"])] = row
    for config in configs:
        row = measure(config)
        existing[(str(row["parameter_set"]), str(row["ring_size"]), str(row["receipt_kind"]))] = row
        write_csv(OUT, list(existing.values()))


if __name__ == "__main__":
    main(sys.argv[1:] or DEFAULT)
