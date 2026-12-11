"""Code metrics: McCabe cyclomatic complexity, nesting depth and size.

Python gets full per-function metrics from the AST. Other languages get
line-based size metrics only (the LLM reviewers cover their structure).

Cyclomatic complexity = 1 + number of decision points, counted as:
``if``/``elif``, ``for``, ``while``, ``except``, conditional expressions,
``case`` arms, each extra operand of ``and``/``or``, and each ``for``/``if``
inside a comprehension. Nested functions and classes are measured separately.
"""

from __future__ import annotations

import ast

from auditor.ingest import is_test_path
from auditor.models import (
    Category,
    FileMetrics,
    Finding,
    FunctionMetrics,
    Severity,
    Source,
    SourceFile,
)

COMPLEXITY_THRESHOLD = 10  # McCabe's original recommendation
LENGTH_THRESHOLD = 60
NESTING_THRESHOLD = 4
PARAMS_THRESHOLD = 6
LARGE_FILE_SLOC = 800

_DECISIONS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler)
_NESTING = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.Match)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--", ";")


def _walk_own_body(node: ast.AST):
    """Yield descendants without entering nested functions/classes."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        child = stack.pop()
        yield child
        if not isinstance(child, _SCOPES):
            stack.extend(ast.iter_child_nodes(child))


def cyclomatic_complexity(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    complexity = 1
    for node in _walk_own_body(func):
        if isinstance(node, _DECISIONS):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += len(node.values) - 1
        elif isinstance(node, ast.comprehension):
            complexity += 1 + len(node.ifs)
        elif isinstance(node, ast.match_case):
            complexity += 1
    return complexity


def max_nesting(node: ast.AST, depth: int = 0) -> int:
    deepest = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _SCOPES):
            continue
        nests = isinstance(child, _NESTING)
        # `elif` is an If inside the parent's orelse; it is not one level deeper.
        is_elif = isinstance(node, ast.If) and isinstance(child, ast.If) and node.orelse == [child]
        child_depth = depth + 1 if nests and not is_elif else depth
        deepest = max(deepest, max_nesting(child, child_depth))
    return deepest


def _param_count(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    args = func.args
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if names and names[0] in {"self", "cls"}:
        names = names[1:]
    return len(names)


def _is_overload_stub(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """``@typing.overload`` signatures are type declarations, not code: a long
    parameter list there is not a maintainability problem (real-run false positive)."""
    return any((d.id if isinstance(d, ast.Name) else getattr(d, "attr", "")) == "overload" for d in func.decorator_list)


def _sloc(lines: list[str]) -> int:
    return sum(1 for line in lines if line.strip() and not line.strip().startswith(_COMMENT_PREFIXES))


def line_metrics(file: SourceFile) -> FileMetrics:
    lines = file.lines
    return FileMetrics(path=file.path, language=file.language, loc=len(lines), sloc=_sloc(lines))


def _function_finding(file: SourceFile, fn: FunctionMetrics) -> Finding | None:
    problems = []
    if fn.complexity > COMPLEXITY_THRESHOLD:
        problems.append(f"cyclomatic complexity {fn.complexity} (> {COMPLEXITY_THRESHOLD})")
    if fn.length > LENGTH_THRESHOLD:
        problems.append(f"{fn.length} lines long (> {LENGTH_THRESHOLD})")
    if fn.max_nesting > NESTING_THRESHOLD:
        problems.append(f"nesting depth {fn.max_nesting} (> {NESTING_THRESHOLD})")
    if fn.params > PARAMS_THRESHOLD:
        problems.append(f"{fn.params} parameters (> {PARAMS_THRESHOLD})")
    if not problems:
        return None
    severe = fn.complexity > 2 * COMPLEXITY_THRESHOLD or fn.length > 150
    lines = file.lines
    return Finding(
        rule_id="quality.complex-function",
        title=f"Complex function `{fn.name}`",
        severity=Severity.MEDIUM if severe else Severity.LOW,
        category=Category.QUALITY,
        source=Source.STATIC,
        file=file.path,
        line=fn.line,
        end_line=fn.end_line,
        message=f"`{fn.name}` has " + ", ".join(problems) + ". Complex functions are harder "
                "to test and are statistically more defect-prone.",
        evidence=lines[fn.line - 1].strip()[:200] if fn.line <= len(lines) else "",
        recommendation="Split it into smaller functions with single responsibilities; "
                       "replace nested conditionals with guard clauses or a dispatch table.",
    )


def analyze_python_metrics(tree: ast.AST, file: SourceFile) -> tuple[FileMetrics, list[FunctionMetrics], list[Finding]]:
    functions: list[FunctionMetrics] = []
    findings: list[Finding] = []
    in_tests = is_test_path(file.path)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or _is_overload_stub(node):
            continue
        end = node.end_lineno or node.lineno
        fn = FunctionMetrics(
            file=file.path,
            name=node.name,
            line=node.lineno,
            end_line=end,
            complexity=cyclomatic_complexity(node),
            length=end - node.lineno + 1,
            max_nesting=max_nesting(node),
            params=_param_count(node),
        )
        functions.append(fn)
        finding = None if in_tests else _function_finding(file, fn)  # arrange/act/assert tests run long
        if finding:
            findings.append(finding)

    metrics = line_metrics(file)
    metrics.functions = len(functions)
    metrics.max_complexity = max((f.complexity for f in functions), default=0)
    if metrics.sloc > LARGE_FILE_SLOC:
        findings.append(Finding(
            rule_id="quality.large-module", title="Very large module", severity=Severity.LOW,
            category=Category.QUALITY, source=Source.STATIC, file=file.path, line=1,
            message=f"{metrics.sloc} source lines in one module (> {LARGE_FILE_SLOC}).",
            evidence=file.lines[0].strip()[:200] if file.lines else "",
            recommendation="Split it into cohesive modules along responsibility boundaries.",
        ))
    return metrics, functions, findings
