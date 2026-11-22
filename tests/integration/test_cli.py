"""Diagnostics CLI and the root demo script fail closed without the native backend."""

from __future__ import annotations

import os
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest

from ppml_healthcare.app import main

ROOT = Path(__file__).resolve().parents[2]
MISSING = {"PPML_NATIVE_EXECUTABLE": "/nonexistent/ppml-msz-lrs"}


def run(argv: list[str], env: dict[str, str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    return main(argv, environ=env, stdout=out, stderr=err), out.getvalue(), err.getvalue()


def test_info_reports_unavailable_backend() -> None:
    code, out, _ = run(["info"], MISSING)
    assert code == 2
    assert "UNAVAILABLE" in out and "MAYO-TOY" in out


def test_estimate_without_backend_fails_closed() -> None:
    code, _, err = run(["estimate"], MISSING)
    assert code == 2 and "unavailable" in err


def test_invalid_configuration_is_reported(tmp_path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("[key_sizes]\nlrs_bits = 7\n")
    code, _, err = run(["--config", str(bad), "info"], {})
    assert code == 2 and "Invalid configuration" in err


def test_unknown_command_exits() -> None:
    with pytest.raises(SystemExit):
        main(["demo"], environ={}, stdout=StringIO(), stderr=StringIO())


def test_demo_script_fails_closed_without_backend() -> None:
    env = {**os.environ, **MISSING, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, str(ROOT / "demo.py")],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert result.returncode == 2
    assert "Native prover unavailable" in result.stderr
