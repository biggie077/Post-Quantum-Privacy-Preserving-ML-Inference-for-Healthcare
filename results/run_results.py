"""Run every measurement for the paper and save it, one folder per run.

    python results/run_results.py --config toy  --name laptop      # MAYO-TOY only
    python results/run_results.py --config real --name a100-server  # all MAYO sets (hours)

Options:
    --cpus 0-15,32-47   pin this run (and every child process) to these CPUs
    --out DIR           output folder (default results/runs/<name>_<config>_<time>)
    --skip STEP ...     leave out steps, e.g. --skip security_matrix

Each step is one script in results/scripts, run with this Python, writing its
CSV into the run folder. A step that fails is recorded and the run goes on.
When everything is done, all tables are merged into ``results.csv``:

    run_id, machine, config, table, <columns of every table>

so one file holds the whole run. Filter on ``table`` (zk_proofs, zk_cycles,
e2e_latency, ...). The ``run_info`` table records the machine, CPUs used,
software versions, guest image ID, git commit and each step's status and time.

Nothing is estimated or projected: every value comes from running the code on
this machine (proof_mode = "prove"). Run it from the repository root, where
the native prover is built and the virtual environment is set up.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import os
import platform
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "results" / "scripts"

TOY_PROOFS = [
    "MAYO-TOY:2:composite",
    "MAYO-TOY:4:composite",
    "MAYO-TOY:8:composite",
    "MAYO-TOY:16:composite",
    "MAYO-TOY:32:composite",
    "MAYO-TOY:2:succinct",
    "MAYO-TOY:32:succinct",
]
REAL_PROOFS = [
    "MAYO-2:2:composite",
    "MAYO-1:2:succinct",
    "MAYO-2:2:succinct",
    "MAYO-2:32:succinct",
    "MAYO-3:2:succinct",
    "MAYO-3:32:succinct",
    "MAYO-5:2:succinct",
]

# (step, script, arguments, extra environment); quick steps first, so a long
# proof that is interrupted leaves everything before it saved.
CONFIGS: dict[str, list[tuple[str, str, list[str], dict[str, str]]]] = {
    "toy": [
        ("primitives", "primitives.py", [], {}),
        ("protocol_overhead", "protocol_overhead.py", [], {}),
        ("zk_cycles", "zk_cycles.py", ["MAYO-TOY"], {}),
        ("zk_attacks", "zk_attacks.py", [], {}),
        ("security_matrix", "security_matrix.py", [], {}),
        ("e2e_latency", "e2e_latency.py", [], {}),
        ("zk_proofs", "zk_proofs.py", TOY_PROOFS, {}),
    ],
    "real": [
        ("primitives", "primitives.py", [], {}),
        ("protocol_overhead", "protocol_overhead.py", [], {}),
        ("zk_cycles", "zk_cycles.py", [], {}),
        ("zk_attacks", "zk_attacks.py", [], {}),
        ("security_matrix", "security_matrix.py", [], {}),
        # The real-world profile: MAYO-3, ML-DSA-65, AES-256, succinct receipts.
        ("e2e_latency", "e2e_latency.py", [], {"PPML_CONFIG": "none"}),
        ("zk_proofs", "zk_proofs.py", REAL_PROOFS, {}),
    ],
}


def parse_cpus(text: str) -> set[int]:
    cpus: set[int] = set()
    for part in text.split(","):
        low, _, high = part.partition("-")
        cpus.update(range(int(low), int(high or low) + 1))
    return cpus


def capture(command: list[str]) -> str:
    try:
        out = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
        return (out.stdout + out.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable ({exc})"


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def memory_gb() -> str:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                return f"{int(line.split()[1]) / 1024 / 1024:.1f}"
    except OSError:
        pass
    return ""


def run_info(args: argparse.Namespace, run_id: str) -> list[tuple[str, str]]:
    try:
        usable = len(os.sched_getaffinity(0))
    except AttributeError:
        usable = os.cpu_count() or 0
    backend = capture([sys.executable, "-m", "ppml_healthcare.app", "info"])
    commit = capture(["git", "rev-parse", "--short", "HEAD"])
    # Only code that affects measurements counts as "modified"; ignore line
    # endings and file modes (a Windows checkout read from WSL differs in both).
    dirty = capture(["git", "-c", "core.autocrlf=true", "-c", "core.filemode=false",
                     "status", "--porcelain", "--untracked-files=no", "--",
                     "src", "native", "config", "results/scripts", "results/run_results.py"])
    return [
        ("run_id", run_id),
        ("machine", args.name),
        ("config", args.config),
        ("hostname", socket.gethostname()),
        ("cpu_model", cpu_model()),
        ("logical_cpus_total", str(os.cpu_count())),
        ("logical_cpus_used", str(usable)),
        ("cpu_list", args.cpus or "all"),
        ("memory_gb", memory_gb()),
        ("os", f"{platform.system()} {platform.release()}"),
        ("python", platform.python_version()),
        ("git_commit", commit + (" (modified)" if dirty else "")),
        ("native_backend", " / ".join(line.strip() for line in backend.splitlines()[-2:])),
    ]


def run_step(step: str, script: str, argv: list[str], env: dict[str, str], out: Path,
             log) -> tuple[str, float]:
    if step == "security_matrix" and importlib.util.find_spec("pytest") is None:
        print(f"--- {step}: skipped (pytest is not installed in this Python)", flush=True)
        return "skipped: pytest not installed", 0.0
    print(f"--- {step} started {datetime.now():%H:%M:%S}", flush=True)
    start = time.perf_counter()
    with subprocess.Popen(
        [sys.executable, "-u", str(SCRIPTS / script), *argv],
        cwd=ROOT,
        env={**os.environ, **env, "PPML_RESULTS_DIR": str(out)},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        for line in process.stdout:
            sys.stdout.write(line)
            log.write(line)
        code = process.wait()
    seconds = time.perf_counter() - start
    status = "ok" if code == 0 else f"failed (exit {code})"
    print(f"--- {step}: {status} in {seconds:.0f} s", flush=True)
    return status, seconds


def combine(out: Path, run_id: str, name: str, config: str,
            info: list[tuple[str, str]]) -> Path:
    tables: list[tuple[str, list[dict[str, str]]]] = [
        ("run_info", [{"key": k, "value": v} for k, v in info])
    ]
    for path in sorted(out.glob("*.csv")):
        if path.name == "results.csv":
            continue
        with path.open(encoding="utf-8") as handle:
            tables.append((path.stem, list(csv.DictReader(handle))))
    columns: list[str] = []
    for _, rows in tables:
        for row in rows:
            columns += [c for c in row if c not in columns]
    target = out / "results.csv"
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["run_id", "machine", "config", "table", *columns])
        writer.writeheader()
        for table, rows in tables:
            for row in rows:
                writer.writerow({"run_id": run_id, "machine": name, "config": config,
                                 "table": table, **row})
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", choices=sorted(CONFIGS), required=True)
    parser.add_argument("--name", default=socket.gethostname(), help="machine label, e.g. laptop")
    parser.add_argument("--cpus", help="CPU list for taskset-style pinning, e.g. 0-15,32-47")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--skip", nargs="*", default=[], choices=[s for s, *_ in CONFIGS["real"]])
    args = parser.parse_args()

    if args.cpus:
        os.sched_setaffinity(0, parse_cpus(args.cpus))  # inherited by every step
    run_id = f"{args.name}_{args.config}_{datetime.now():%Y%m%d-%H%M}"
    out = (args.out or ROOT / "results" / "runs" / run_id).resolve()
    out.mkdir(parents=True, exist_ok=True)
    info = run_info(args, run_id)
    for key, value in info:
        print(f"{key:>20}: {value}")

    started = time.perf_counter()
    with (out / "run.log").open("w", encoding="utf-8") as log:
        for step, script, argv, env in CONFIGS[args.config]:
            if step in args.skip:
                info.append((f"step_{step}", "skipped by --skip"))
                continue
            status, seconds = run_step(step, script, argv, env, out, log)
            info.append((f"step_{step}", f"{status}; {seconds:.1f} s"))
            combine(out, run_id, args.name, args.config, info)  # keep results.csv current
    info.append(("total_seconds", f"{time.perf_counter() - started:.0f}"))
    target = combine(out, run_id, args.name, args.config, info)
    print(f"\nAll results: {target}")
    failed = [k for k, v in info if k.startswith("step_") and v.startswith("failed")]
    if failed:
        print(f"Failed steps: {', '.join(failed)} (see {out / 'run.log'})")
        sys.exit(1)


if __name__ == "__main__":
    main()
