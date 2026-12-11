"""SVG badges: colours and escaping."""

from __future__ import annotations

from web.badge import render_badge, security_badge


def test_security_badge_shows_score_and_grade_colour():
    svg = security_badge(93, "A")
    assert "93/100 A" in svg and "#2ea043" in svg and svg.startswith("<svg")


def test_unknown_grade_falls_back_to_grey():
    assert "#6e7781" in security_badge(50, "?")


def test_badge_text_is_escaped():
    svg = render_badge("<script>", "a&b", "#fff")
    assert "<script>" not in svg and "&lt;script&gt;" in svg and "a&amp;b" in svg
