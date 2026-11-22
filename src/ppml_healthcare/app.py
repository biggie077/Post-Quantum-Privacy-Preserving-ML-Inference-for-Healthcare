"""Command-line diagnostics for the ppml_healthcare library.

``ppml-healthcare info``                     profile summary and native backend status
``ppml-healthcare estimate [--ring-size N]`` proving cost for the configured profile

(Also runnable as ``python -m ppml_healthcare.app``.) The end-to-end demo is
``demo.py`` in the repository root.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from typing import TextIO

import ppml_healthcare as ppml


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = argparse.ArgumentParser(description="ppml_healthcare diagnostics")
    parser.add_argument("--config", help="config file instead of config/ppml.toml")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info", help="show the profile and native backend status")
    estimate = commands.add_parser("estimate", help="estimate proving cost")
    estimate.add_argument("--ring-size", type=int, default=2, help="hospitals in the ring")
    args = parser.parse_args(argv)

    env = dict(os.environ if environ is None else environ)
    if args.config:
        env["PPML_CONFIG"] = args.config
    try:
        profile = ppml.load_profile(env=env)
        if args.command == "info":
            return _info(profile, out)
        cost = ppml.estimate_proof_cost(profile, args.ring_size)
        print(
            f"{profile.mayo_parameter_set}, ring of {args.ring_size}: "
            f"{cost.user_cycles:,} cycles in {cost.segments} segment(s); "
            f"about {cost.estimated_seconds:.0f}s to prove on a laptop CPU",
            file=out,
        )
        return 0
    except ppml.BackendUnavailableError as exc:
        print(f"Native backend unavailable: {exc}", file=err)
        return 2
    except (ppml.SchemaValidationError, ValueError) as exc:
        print(f"Invalid configuration: {exc}", file=err)
        return 2
    except ppml.PPMLHealthcareError as exc:
        print(f"Failed: {type(exc).__name__}: {exc}", file=err)
        return 1


def _info(profile: ppml.SecurityProfile, out: TextIO) -> int:
    info = ppml.check_backend(profile)
    print(profile.describe(), file=out)
    state = "available" if info.available else "UNAVAILABLE"
    print(f"Native backend: {state} ({info.executable or 'not found'})", file=out)
    if info.available:
        print(
            f"  version {info.version}, guest image {info.image_id}, "
            f"production build: {info.production_build}",
            file=out,
        )
        return 0
    print(f"  {info.error}", file=out)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
