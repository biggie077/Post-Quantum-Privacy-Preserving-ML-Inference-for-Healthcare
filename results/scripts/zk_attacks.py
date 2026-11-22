"""Attacks against a real RISC Zero LRS proof (not the test stub).

Generates one honest MAYO-TOY proof, then checks that the native verifier
rejects every modified context, and that link tags behave as specified.

    python results/scripts/zk_attacks.py   ->  results/data/zk_attacks.csv
"""

from __future__ import annotations

import dataclasses

from _common import write_csv

from ppml_healthcare.crypto.mayo_zk_lrs import MayoScopedZKLRSAdapter, canonical_ring
from ppml_healthcare.errors import BackendError, SchemaValidationError
from ppml_healthcare.protocol.messages import REQUEST_AUTH_SCOPE

SET = "MAYO-TOY"
EPOCH = 7
MESSAGE = b"request authentication message"


def main() -> None:
    lrs = MayoScopedZKLRSAdapter(parameter_set=SET, receipt_kind="composite")
    keys = [lrs.generate_keypair() for _ in range(4)]
    ring = canonical_ring([row for row, _ in keys])
    signer = keys[0][1]
    honest = lrs.sign(signer, ring, MESSAGE, EPOCH, REQUEST_AUTH_SCOPE)
    rows: list[dict[str, object]] = []

    def check(attack: str, accepted: bool, expected: bool = False) -> None:
        rows.append(
            {
                "attack": attack,
                "expected": "accept" if expected else "reject",
                "observed": "accept" if accepted else "reject",
                "pass": accepted == expected,
            }
        )
        print(rows[-1], flush=True)

    def verify(ring_=ring, message=MESSAGE, signature=honest, epoch=EPOCH, scope=REQUEST_AUTH_SCOPE):
        return lrs.verify(ring_, message, signature, epoch, scope)

    check("honest proof", verify(), expected=True)
    check("request message changed (tampering)", verify(message=MESSAGE + b"!"))
    other_ring = canonical_ring([row for row, _ in keys[:3]] + [lrs.generate_keypair()[0]])
    check("different ring (ring substitution)", verify(ring_=other_ring))
    check("different epoch (rollback / move)", verify(epoch=EPOCH + 1))
    check("different scope (cross-context reuse)", verify(scope=b"other-application"))
    other_tag = lrs.link_tag(keys[1][1], EPOCH)
    check("link tag swapped for another member's",
          verify(signature=dataclasses.replace(honest, link_tag=other_tag, ring_digest=None)))
    proof = bytearray(honest.proof)
    proof[len(proof) // 2] ^= 0x01
    check("one bit flipped in the receipt", verify(signature=dataclasses.replace(honest, proof=bytes(proof))))
    check("truncated receipt", verify(signature=dataclasses.replace(honest, proof=honest.proof[:-64])))

    dev = MayoScopedZKLRSAdapter(parameter_set=SET, proof_mode="dev")
    try:
        fake = dev.sign(signer, ring, MESSAGE, EPOCH, REQUEST_AUTH_SCOPE)
        check("dev-mode (unproved) receipt sent to a prove-mode verifier", verify(signature=fake))
    except BackendError:
        check("dev-mode (unproved) receipt sent to a prove-mode verifier", False)

    outsider = lrs.generate_keypair()[1]
    try:
        forged = lrs.sign(outsider, ring, MESSAGE, EPOCH, REQUEST_AUTH_SCOPE)
        check("non-member signs for the ring (impersonation)", verify(signature=forged))
    except (BackendError, SchemaValidationError):
        check("non-member signs for the ring (impersonation)", False)

    second = lrs.sign(signer, ring, b"another request", EPOCH, REQUEST_AUTH_SCOPE)
    check("same member, same epoch: link tags equal (linkable)",
          second.link_tag == honest.link_tag, expected=True)
    check("same member, next epoch: link tags equal (should be unlinkable)",
          lrs.link_tag(signer, EPOCH + 1) == honest.link_tag)
    check("different members, same epoch: link tags equal",
          lrs.link_tag(keys[1][1], EPOCH) == honest.link_tag)
    write_csv("zk_attacks.csv", rows)


if __name__ == "__main__":
    main()
