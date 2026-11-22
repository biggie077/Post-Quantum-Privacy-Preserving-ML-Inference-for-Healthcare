#!/usr/bin/env bash
# Regenerate every result. Run from the repository root inside WSL (Ubuntu),
# with the native backend built (see README -> Development).
#
#   bash results/scripts/run_all.sh            # about 1.5 h on an 8-thread laptop
#   FULL=1 bash results/scripts/run_all.sh     # also proves MAYO-3 and MAYO-5 (several hours)
#
# The plots and the security matrix run under any Python with matplotlib,
# numpy and pytest (set PLOT_PYTHON, for example to the Windows python.exe).
set -euo pipefail
PY=${PY:-.venv/bin/python}
PLOT_PYTHON=${PLOT_PYTHON:-python3}

$PY results/scripts/primitives.py
$PY results/scripts/protocol_overhead.py
$PY results/scripts/zk_cycles.py
$PY results/scripts/zk_proofs.py
$PY results/scripts/zk_proofs.py MAYO-1:2:succinct
if [[ "${FULL:-0}" == 1 ]]; then
  $PY results/scripts/zk_proofs.py MAYO-3:2:succinct MAYO-3:8:succinct MAYO-5:2:succinct
fi
$PY results/scripts/e2e_latency.py
$PY results/scripts/zk_attacks.py
$PLOT_PYTHON results/scripts/security_matrix.py
$PLOT_PYTHON results/scripts/plots.py
