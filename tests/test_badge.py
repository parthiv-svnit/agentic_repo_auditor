"""SVG badges: colours, escaping, and the CI coverage-badge script."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from web.badge import coverage_badge, render_badge, security_badge

ROOT = Path(__file__).resolve().parents[1]


def test_security_badge_shows_score_and_grade_colour():
    svg = security_badge(93, "A")
    assert "93/100 A" in svg and "#2ea043" in svg and svg.startswith("<svg")


def test_coverage_badge_floors_the_percentage_and_picks_a_colour():
    assert "89%" in coverage_badge(89.9) and "#3fa34d" in coverage_badge(89.9)
    assert "#2ea043" in coverage_badge(92.4)
    assert "#cf222e" in coverage_badge(12)


def test_badge_text_is_escaped():
    svg = render_badge("<script>", "a&b", "#fff")
    assert "<script>" not in svg and "&lt;script&gt;" in svg and "a&amp;b" in svg


def test_coverage_badge_script_reads_coverage_json(tmp_path):
    spec = importlib.util.spec_from_file_location("coverage_badge", ROOT / "scripts" / "coverage_badge.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = tmp_path / "coverage.json"
    report.write_text(json.dumps({"totals": {"percent_covered": 91.7}}), encoding="utf-8")
    assert module.main(["coverage_badge.py", str(report), str(tmp_path / "badge.svg")]) == 0
    assert "91%" in (tmp_path / "badge.svg").read_text(encoding="utf-8")
    assert module.main(["coverage_badge.py"]) == 2
