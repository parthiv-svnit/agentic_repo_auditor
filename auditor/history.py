"""Persist finished reports as JSON so they can be reopened without re-running.

Reports are stored as structured JSON (not rendered Markdown), so a reloaded
report has the same interactive views, exports and SARIF output as a fresh one.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from auditor.models import AuditReport

MAX_REPORTS = 100


def history_dir() -> Path:
    return Path(os.getenv("AUDITOR_HISTORY_DIR", ".audit_history")).resolve()


def save_report(report: AuditReport, directory: Path | None = None) -> Path:
    directory = directory or history_dir()
    directory.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", report.target).strip("-")[:60] or "target"
    path = directory / f"{report.generated_at:%Y%m%d-%H%M%S}_{slug}.json"
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    for stale in list_reports(directory)[MAX_REPORTS:]:
        stale.unlink(missing_ok=True)
    return path


def list_reports(directory: Path | None = None) -> list[Path]:
    directory = directory or history_dir()
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*.json"), reverse=True)


def load_report(path: Path, directory: Path | None = None) -> AuditReport:
    directory = (directory or history_dir()).resolve()
    resolved = path.resolve()
    if directory not in resolved.parents:
        raise ValueError("Report path is outside the history directory.")
    return AuditReport.model_validate_json(resolved.read_text(encoding="utf-8"))
