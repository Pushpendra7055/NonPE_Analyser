"""Assemble NonPE_Analyser.py from src/NN_*.py parts.

Usage:
    python tools/build.py                          # all parts -> NonPE_Analyser.py
    python tools/build.py --parts 00,05,40,99 --out <path>   # partial build for testing

Parts are concatenated in numeric order. ``from __future__ import annotations``
is kept only in part 00. The result is compiled to check syntax and written
atomically, so concurrent builds never leave a half-written file.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
FUTURE = re.compile(r"^from __future__ import annotations\s*$", re.M)


def parts(selected: set[str] | None) -> list[Path]:
    out = sorted(p for p in SRC.glob("[0-9][0-9]*_*.py"))
    if selected:
        out = [p for p in out if p.name[:2] in selected or p.stem in selected]
    return out


def build(selected: set[str] | None, out: Path) -> Path:
    chunks = []
    for i, p in enumerate(parts(selected)):
        text = p.read_text(encoding="utf-8")
        if not p.name.startswith("00_"):
            text = FUTURE.sub("", text)
        chunks.append(f"# ----- part: {p.name} " + "-" * max(0, 60 - len(p.name)) + "\n" + text.rstrip() + "\n")
        if i == 0 and not p.name.startswith("00_"):
            raise SystemExit("part 00_core.py must be included")
    source = "\n\n".join(chunks)
    compile(source, str(out), "exec")
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out.parent), prefix=".build_")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(source)
    os.replace(tmp, out)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", help="comma list of part numbers (00 and 99 always added)")
    ap.add_argument("--out", default=str(ROOT / "NonPE_Analyser.py"))
    a = ap.parse_args()
    sel = None
    if a.parts:
        sel = {s.strip() for s in a.parts.split(",") if s.strip()} | {"00", "05", "99"}
    path = build(sel, Path(a.out))
    print(f"built {path} from {len(parts(sel))} parts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
