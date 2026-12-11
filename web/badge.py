"""Shields-style SVG badges: the security score of a shared report, and test coverage (CI).

Only numbers and fixed labels go into the SVG, and both are escaped anyway, so a
badge cannot carry injected markup.
"""

from __future__ import annotations

from html import escape

GRADE_COLOR = {"A": "#2ea043", "B": "#3fa34d", "C": "#bf8700", "D": "#d1661f", "F": "#cf222e"}
COVERAGE_COLOR = ((90, "#2ea043"), (80, "#3fa34d"), (70, "#bf8700"), (60, "#d1661f"), (0, "#cf222e"))
CHAR_WIDTH = 6.6  # average glyph width of 11px Verdana, which badges conventionally use


def _width(text: str) -> int:
    return int(len(text) * CHAR_WIDTH) + 12


def render_badge(label: str, value: str, color: str) -> str:
    left, right = _width(label), _width(value)
    total = left + right
    label, value, color = escape(label), escape(value), escape(color)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" \
aria-label="{label}: {value}"><title>{label}: {value}</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\
<stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="{left}" height="20" fill="#555"/>\
<rect x="{left}" width="{right}" height="20" fill="{color}"/><rect width="{total}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="{left / 2}" y="14">{label}</text><text x="{left + right / 2}" y="14">{value}</text></g></svg>"""


def security_badge(score: int, grade: str) -> str:
    return render_badge("security", f"{score}/100 {grade}", GRADE_COLOR.get(grade, "#6e7781"))


def coverage_badge(percent: float) -> str:
    color = next(color for floor, color in COVERAGE_COLOR if percent >= floor)
    return render_badge("coverage", f"{int(percent)}%", color)  # floor, never round 89.6% up to 90%
