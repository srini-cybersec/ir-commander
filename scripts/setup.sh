#!/usr/bin/env bash
# Local development bootstrap for IR-Commander.
set -euo pipefail

PYTHON="${PYTHON:-python3}"
echo "[*] Creating virtual environment (.venv)"
"$PYTHON" -m venv .venv

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing IR-Commander with dev extras"
pip install --upgrade pip >/dev/null
pip install -e ".[dev]"

echo "[*] Running the test suite"
pytest tests/ -q

echo
echo "[+] Ready. Try:"
echo "    ir-commander triage examples/sample_incident/ --assume-year 2026"
