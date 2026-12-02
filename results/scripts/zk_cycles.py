"""zkVM guest cost for every MAYO parameter set and ring size.

Executes the guest without proving (``estimate`` op) and records user and
padded cycles and segment counts. Also times native MAYO key generation.

    python results/scripts/zk_cycles.py        ->  results/data/zk_cycles.csv
                                                   results/data/mayo_keygen.csv
"""

from __future__ import annotations

import sys
import time

from _common import write_csv

from ppml_healthcare.crypto.mayo_zk_lrs import (
    PUBLIC_KEY_BYTES,
    MayoScopedZKLRSAdapter,
    canonical_ring,
)
from ppml_healthcare.protocol.messages import REQUEST_AUTH_SCOPE

SETS = ["MAYO-TOY", "MAYO-1", "MAYO-2", "MAYO-3", "MAYO-5"]
RING_SIZES = [2, 4, 8, 16, 32]


def main(sets: list[str]) -> None:
    cycles, keygen = [], []
    for name in sets:
        adapter = MayoScopedZKLRSAdapter(parameter_set=name)
        start = time.perf_counter()
        keys = [adapter.generate_keypair() for _ in range(max(RING_SIZES))]
        per_key_ms = (time.perf_counter() - start) * 1000 / len(keys)
        keygen.append(
            {
                "parameter_set": name,
                "public_key_bytes": PUBLIC_KEY_BYTES[name],
                "member_row_bytes": len(keys[0][0]),
                "credential_bytes": len(keys[0][1]),
                "keygen_ms_incl_process_start": round(per_key_ms, 1),
            }
        )
        for n in RING_SIZES:
            ring = canonical_ring([row for row, _ in keys[:n]])
            result = adapter.estimate(keys[0][1], ring, b"benchmark", 1, REQUEST_AUTH_SCOPE)
            row = {
                "parameter_set": name,
                "ring_size": n,
                "user_cycles": result["user_cycles"],
                "padded_cycles": result["padded_cycles"],
                "segments": result["segments"],
                "execute_s": round(float(result["execute_seconds"]), 3),
            }
            print(row, flush=True)
            cycles.append(row)
    write_csv("zk_cycles.csv", cycles)
    write_csv("mayo_keygen.csv", keygen)


if __name__ == "__main__":
    main(sys.argv[1:] or SETS)
