#!/usr/bin/env bash
# NonPE Analyser - start the local web UI (127.0.0.1 only).
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then echo "Run ./install.sh first." >&2; exit 1; fi
exec .venv/bin/python NonPE_Analyser.py "$@"
