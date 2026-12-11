"""Write a coverage badge from coverage.py's JSON report. Used by CI:

    python scripts/coverage_badge.py coverage.json coverage.svg
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from web.badge import coverage_badge  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    report, output = Path(argv[1]), Path(argv[2])
    percent = float(json.loads(report.read_text(encoding="utf-8"))["totals"]["percent_covered"])
    output.write_text(coverage_badge(percent), encoding="utf-8")
    print(f"coverage {percent:.1f}% -> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
