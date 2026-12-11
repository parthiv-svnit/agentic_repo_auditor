"""Pack the most audit-worthy code into a fixed LLM token budget.

Static analysis covers every file, but an LLM can only read so much (and
Groq's free tier allows ~8k tokens per minute). This module decides *which*
code the agents see:

1. **Rank** files by risk: static findings (weighted by severity), complexity
   hotspots, security-sensitive paths (auth, db, api, upload, ...), and file
   kind (code > config > docs; tests are down-weighted).
2. **Pack** greedily by rank. A file that fits is included whole; a file that
   does not fit but has findings contributes focused excerpts (a window of
   lines around each finding) instead of being dropped.
3. **Render** with line numbers so agents can cite exact locations, and
   remember exactly which lines were shown so the grounding step can reject
   claims about code the model never saw.

Secrets are redacted before rendering, and real env files are never sent.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field

from auditor.analyzers import StaticResult
from auditor.analyzers.secrets import redact
from auditor.ingest import CODE_LANGUAGES, is_dotenv, is_test_path
from auditor.models import Finding, Repository, Severity, SourceFile

CHARS_PER_TOKEN = 3.5  # conservative for code; real tokenizers average 3.5-4.5
EXCERPT_RADIUS = 12  # lines of context on each side of a finding
MIN_USEFUL_TOKENS = 250

_SEVERITY_WEIGHT = {Severity.CRITICAL: 10, Severity.HIGH: 6, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}
_SENSITIVE_PATH = re.compile(
    r"auth|login|logout|session|token|password|crypt|secret|admin|permission|role|user|account|"
    r"api|route|view|controller|handler|endpoint|middleware|upload|download|file|db|sql|query|"
    r"model|repository|payment|billing|webhook|config|settings|server|app|main|cli|shell|exec",
    re.IGNORECASE,
)
_EXCLUDED_LANGUAGES = frozenset({"dotenv", "ignore", "json", "xml"})


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN)


@dataclass
class ContextFile:
    path: str
    lines: list[str]  # the redacted content the model saw (full file, 0-indexed)
    ranges: list[tuple[int, int]]  # 1-based inclusive line ranges that were shown
    complete: bool

    def shows(self, line: int, slack: int = 0) -> bool:
        return any(start - slack <= line <= end + slack for start, end in self.ranges)


@dataclass
class LLMContext:
    text: str
    files: dict[str, ContextFile] = field(default_factory=dict)
    omitted: list[str] = field(default_factory=list)
    tokens: int = 0
    redactions: int = 0


def file_priority(file: SourceFile, findings: list[Finding], max_complexity: int) -> float:
    score = sum(_SEVERITY_WEIGHT[f.severity] for f in findings)
    score += min(max_complexity, 30) / 3
    if _SENSITIVE_PATH.search(file.path):
        score += 4
    if file.language in CODE_LANGUAGES:
        score += 3
    elif file.language in {"markdown", "html", "css"}:
        score *= 0.3
    if is_test_path(file.path):
        score *= 0.4
    return score


def _neutralise(line: str) -> str:
    return line.replace("</file", "<\\/file")


def _render(path: str, lines: list[str], ranges: list[tuple[int, int]], complete: bool) -> str:
    """Numbered listing inside <file> delimiters. A closing tag inside the code
    is neutralised so untrusted code cannot break out of its delimiter."""
    width = len(str(len(lines)))
    gap = "." * width
    out = [f'<file path="{path}" lines="{len(lines)}" complete="{str(complete).lower()}">']
    previous_end = 0
    for start, end in ranges:
        if start > previous_end + 1:
            out.append(f"{gap} | ... lines {previous_end + 1}-{start - 1} omitted ...")
        out.extend(f"{n:>{width}} | {_neutralise(lines[n - 1])}" for n in range(start, end + 1))
        previous_end = end
    if previous_end < len(lines):
        out.append(f"{gap} | ... lines {previous_end + 1}-{len(lines)} omitted ...")
    out.append("</file>")
    return "\n".join(out)


def merge_windows(lines_of_interest: list[int], radius: int, total: int) -> list[tuple[int, int]]:
    """Turn finding lines into merged, clamped [start, end] windows."""
    windows: list[tuple[int, int]] = []
    for line in sorted(set(lines_of_interest)):
        start, end = max(1, line - radius), min(total, line + radius)
        if windows and start <= windows[-1][1] + 1:
            windows[-1] = (windows[-1][0], max(windows[-1][1], end))
        else:
            windows.append((start, end))
    return windows


def _shrink_to_budget(path: str, lines: list[str], ranges: list[tuple[int, int]],
                      budget: int) -> tuple[list[tuple[int, int]], str] | None:
    """Drop trailing windows (and finally truncate the first) until it fits."""
    while ranges:
        rendered = _render(path, lines, ranges, complete=False)
        if estimate_tokens(rendered) <= budget:
            return ranges, rendered
        start, end = ranges[-1]
        if len(ranges) > 1:
            ranges = ranges[:-1]
        elif end - start > 20:
            ranges = [(start, start + (end - start) // 2)]
        else:
            return None
    return None


def _rank(repo: Repository, static: StaticResult, by_file: dict[str, list[Finding]]) -> list[SourceFile]:
    complexity = {m.path: m.max_complexity for m in static.metrics.files}
    candidates = [f for f in repo.files if f.language not in _EXCLUDED_LANGUAGES and not is_dotenv(f.path)]
    return sorted(candidates, key=lambda f: (-file_priority(f, by_file[f.path], complexity.get(f.path, 0)), f.path))


def _pack(file: SourceFile, findings: list[Finding], budget: int) -> tuple[ContextFile, str, int] | None:
    """Fit one file into `budget` tokens: whole if possible, else excerpts around findings."""
    content, redactions = redact(file.content, file.language)
    lines = content.splitlines() or [""]
    full = [(1, len(lines))]
    rendered = _render(file.path, lines, full, complete=True)
    if estimate_tokens(rendered) <= budget:
        return ContextFile(file.path, lines, full, complete=True), rendered, redactions
    interest = [f.line for f in findings] or [1]
    shrunk = _shrink_to_budget(file.path, lines, merge_windows(interest, EXCERPT_RADIUS, len(lines)), budget)
    if shrunk is None:
        return None
    ranges, rendered = shrunk
    return ContextFile(file.path, lines, ranges, complete=False), rendered, redactions


def build_context(repo: Repository, static: StaticResult, budget_tokens: int) -> LLMContext:
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in static.findings:
        by_file[finding.file].append(finding)

    context = LLMContext(text="")
    blocks: list[str] = []
    remaining = budget_tokens
    for file in _rank(repo, static, by_file):
        packed = _pack(file, by_file[file.path], remaining) if remaining >= MIN_USEFUL_TOKENS else None
        if packed is None:
            context.omitted.append(file.path)
            continue
        context_file, rendered, redactions = packed
        blocks.append(rendered)
        remaining -= estimate_tokens(rendered)
        context.redactions += redactions
        context.files[file.path] = context_file
    context.text = "\n\n".join(blocks)
    context.tokens = budget_tokens - remaining
    return context
