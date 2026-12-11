"""Core data model shared by every layer.

Everything that crosses a layer boundary is a Pydantic model, so a finished
report is plain JSON (history, CLI output, SARIF export) and can be reloaded
without re-running an audit.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric order used for sorting and thresholds (critical = 4)."""
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: object, default: Severity | None = None) -> Severity:
        """Tolerant parser for LLM output ("High", "CRITICAL", "moderate", ...)."""
        text = str(value or "").strip().lower()
        aliases = {"moderate": "medium", "warning": "medium", "minor": "low",
                   "major": "high", "severe": "critical", "informational": "info"}
        text = aliases.get(text, text)
        try:
            return cls(text)
        except ValueError:
            if default is not None:
                return default
            raise


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Category(StrEnum):
    SECURITY = "security"
    QUALITY = "quality"


class Source(StrEnum):
    STATIC = "static"  # produced by a deterministic rule
    LLM = "llm"  # reported by an agent and verified against the source


# An `auditor: ignore` comment with its comment token, removed before fingerprinting (see suppress.py).
_SUPPRESSION_COMMENT = re.compile(r"\s*(?:#|//|/\*|<!--|--|;)?\s*auditor:\s*ignore[^\n]*", re.IGNORECASE)


class Status(StrEnum):
    OPEN = "open"
    FALSE_POSITIVE = "false_positive"  # static finding dismissed by triage
    UNVERIFIED = "unverified"  # LLM claim rejected by the grounding check
    SUPPRESSED = "suppressed"  # silenced by an `auditor: ignore` comment in the source


Confidence = Literal["high", "medium", "low"]
RiskLevel = Literal["critical", "high", "medium", "low", "none"]


class Finding(BaseModel):
    """One issue at one location. Static and LLM findings share this shape."""

    id: str = ""  # short reference such as "F007", assigned after analysis
    rule_id: str  # e.g. "py.subprocess-shell", "secret.aws-access-key", "llm.security"
    title: str
    severity: Severity
    category: Category
    source: Source
    file: str
    line: int = Field(ge=1)
    end_line: int | None = None
    cwe: str | None = None
    message: str
    evidence: str = ""  # code at the location; secrets are always masked
    recommendation: str = ""
    fix: str | None = None  # suggested replacement code (LLM findings)
    confidence: Confidence = "high"
    status: Status = Status.OPEN
    triage_note: str | None = None

    @property
    def fingerprint(self) -> str:
        """Location-independent identity used to dedupe and to track a finding
        across runs (SARIF partialFingerprints). Line numbers are excluded on
        purpose so that adding code above a finding does not change it."""
        evidence = _SUPPRESSION_COMMENT.sub("", self.evidence)  # adding `auditor: ignore` keeps the identity
        basis = f"{self.rule_id}|{self.file}|{' '.join(evidence.split())}"
        return hashlib.sha256(basis.encode()).hexdigest()[:16]

    @property
    def is_active(self) -> bool:
        return self.status == Status.OPEN


class SourceFile(BaseModel):
    path: str  # POSIX-style path relative to the repository root
    language: str
    content: str
    size_bytes: int

    @property
    def lines(self) -> list[str]:
        return self.content.splitlines()


class Repository(BaseModel):
    name: str
    origin: str  # "local:<path>", "upload", "github:<owner>/<repo>@<ref>"
    files: list[SourceFile]
    skipped: dict[str, int] = Field(default_factory=dict)  # reason -> count

    def get(self, path: str) -> SourceFile | None:
        return next((f for f in self.files if f.path == path), None)


class FunctionMetrics(BaseModel):
    file: str
    name: str
    line: int
    end_line: int
    complexity: int  # McCabe cyclomatic complexity
    length: int
    max_nesting: int
    params: int


class FileMetrics(BaseModel):
    path: str
    language: str
    loc: int  # physical lines
    sloc: int  # non-blank, non-comment lines
    functions: int = 0
    max_complexity: int = 0


class CodeMetrics(BaseModel):
    files: list[FileMetrics] = Field(default_factory=list)
    hotspots: list[FunctionMetrics] = Field(default_factory=list)  # most complex
    languages: dict[str, int] = Field(default_factory=dict)  # language -> files
    total_loc: int = 0
    total_sloc: int = 0
    python_functions: int = 0
    avg_complexity: float = 0.0


class RemediationStep(BaseModel):
    priority: int
    action: str
    finding_ids: list[str] = Field(default_factory=list)


class ExecutiveSummary(BaseModel):
    headline: str
    overview: str
    strengths: list[str] = Field(default_factory=list)
    remediation_plan: list[RemediationStep] = Field(default_factory=list)
    generated_by: Literal["llm", "rules"] = "rules"


class Scorecard(BaseModel):
    security_score: int
    security_grade: str
    quality_score: int
    quality_grade: str
    risk_level: RiskLevel
    counts: dict[str, int] = Field(default_factory=dict)  # severity -> open findings


class LLMRunInfo(BaseModel):
    provider: str
    model: str
    context_tokens: int = 0  # estimated tokens of code sent per review task
    files_in_context: int = 0
    files_total: int = 0
    context_files: list[str] = Field(default_factory=list)  # exactly which files the agents saw
    claims_total: int = 0
    claims_verified: int = 0
    claims_rejected: int = 0
    claims_duplicate: int = 0
    triaged: int = 0
    dismissed: int = 0
    disputed: int = 0
    error: str | None = None


class StageTiming(BaseModel):
    stage: str
    seconds: float


class AuditReport(BaseModel):
    schema_version: str = "2"
    tool_version: str
    generated_at: datetime
    target: str
    origin: str
    mode: Literal["static", "hybrid"]
    files_scanned: int
    skipped: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding]
    metrics: CodeMetrics
    scorecard: Scorecard
    summary: ExecutiveSummary
    llm: LLMRunInfo | None = None
    timings: list[StageTiming] = Field(default_factory=list)

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.is_active]

    def findings_at_or_above(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.active_findings if f.severity.rank >= threshold.rank]
