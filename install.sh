#!/usr/bin/env bash
# NonPE Analyser - Linux/macOS installer. Usage: ./install.sh [--ci]
set -euo pipefail
cd "$(dirname "$0")"
PY=""
for c in python3.13 python3.12 python3.11 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if (3,11) <= sys.version_info[:2] <= (3,13) else 1)'; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  echo "[ERROR] Python 3.11-3.13 not found." >&2; exit 1
fi
echo "Using $PY"
[ -x .venv/bin/python ] || "$PY" -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check -q --upgrade pip
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt
.venv/bin/python -m pip install --disable-pip-version-check -r requirements-optional.txt || echo "[warn] optional extras failed"
.venv/bin/python NonPE_Analyser.py --setup || echo "[warn] setup reported problems"
echo "Done. Start with ./start.sh"
