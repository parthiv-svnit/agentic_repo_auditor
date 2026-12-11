"""Deterministic static analysis: runs every analyzer over every file.

This layer is fast (no network), reproducible, and covers 100% of the
repository. Its findings are the ground truth the LLM agents triage.
"""

from __future__ import annotations

import ast
import warnings
from collections import Counter
from dataclasses import dataclass

from auditor.analyzers.complexity import analyze_python_metrics, line_metrics
from auditor.analyzers.patterns import analyze_patterns
from auditor.analyzers.python_rules import analyze_python
from auditor.analyzers.secrets import dotenv_is_gitignored, redact, scan_secrets
from auditor.models import (
    Category,
    CodeMetrics,
    FileMetrics,
    Finding,
    FunctionMetrics,
    Repository,
    Severity,
    Source,
    SourceFile,
)

HOTSPOT_LIMIT = 15


@dataclass
class StaticResult:
    findings: list[Finding]
    metrics: CodeMetrics


def sort_key(finding: Finding) -> tuple:
    return (-finding.severity.rank, finding.category != Category.SECURITY, finding.file, finding.line)


def finalize(findings: list[Finding], prefix: str = "F") -> list[Finding]:
    """Dedupe, mask any secret that slipped into evidence, sort, assign IDs."""
    unique: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.rule_id, finding.file, finding.line), finding)
    ordered = sorted(unique.values(), key=sort_key)
    for number, finding in enumerate(ordered, start=1):
        finding.id = f"{prefix}{number:03d}"
        if finding.evidence:
            finding.evidence, _ = redact(finding.evidence)
    return ordered


def _parse_python(source: str, path: str) -> tuple[ast.AST | None, SyntaxError | None]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)  # e.g. invalid escapes in old code
            return ast.parse(source, filename=path), None
    except SyntaxError as exc:
        return None, exc
    except ValueError as exc:  # e.g. NUL bytes
        return None, SyntaxError(str(exc))


def _syntax_error_finding(path: str, error: SyntaxError) -> Finding:
    return Finding(
        rule_id="quality.syntax-error", title="File does not parse", severity=Severity.INFO,
        category=Category.QUALITY, source=Source.STATIC, file=path, line=max(1, error.lineno or 1),
        message=f"Python could not parse this file ({error.msg}); AST rules were skipped for it.",
        recommendation="Fix the syntax error, or exclude the file if it is not Python 3.",
    )


def _analyze_file(file: SourceFile, env_gitignored: bool) -> tuple[list[Finding], FileMetrics, list[FunctionMetrics]]:
    findings = scan_secrets(file, env_gitignored=env_gitignored)
    if file.language != "python":
        return findings + analyze_patterns(file), line_metrics(file), []
    tree, error = _parse_python(file.content, file.path)
    if tree is None:
        return [*findings, _syntax_error_finding(file.path, error or SyntaxError("unknown error"))], \
            line_metrics(file), []
    metrics, functions, quality = analyze_python_metrics(tree, file)
    return findings + analyze_python(tree, file) + quality, metrics, functions


def _aggregate_metrics(repo: Repository, files: list[FileMetrics], functions: list[FunctionMetrics]) -> CodeMetrics:
    complexities = [f.complexity for f in functions]
    return CodeMetrics(
        files=files,
        hotspots=sorted(functions, key=lambda f: (-f.complexity, -f.length))[:HOTSPOT_LIMIT],
        languages=dict(Counter(f.language for f in repo.files).most_common()),
        total_loc=sum(m.loc for m in files),
        total_sloc=sum(m.sloc for m in files),
        python_functions=len(functions),
        avg_complexity=round(sum(complexities) / len(complexities), 2) if complexities else 0.0,
    )


def run_static_analysis(repo: Repository) -> StaticResult:
    env_gitignored = dotenv_is_gitignored(repo)
    findings: list[Finding] = []
    file_metrics: list[FileMetrics] = []
    functions: list[FunctionMetrics] = []
    for file in repo.files:
        file_findings, metrics, file_functions = _analyze_file(file, env_gitignored)
        findings += file_findings
        file_metrics.append(metrics)
        functions += file_functions
    return StaticResult(findings=finalize(findings), metrics=_aggregate_metrics(repo, file_metrics, functions))
