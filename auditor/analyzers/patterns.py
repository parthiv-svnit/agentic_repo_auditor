"""Line-based rules for languages without an AST analyzer here, plus
structural checks for Dockerfiles and GitHub Actions workflows.

Regex rules are intentionally narrow (high precision, modest recall); the
LLM security reviewer is responsible for the long tail.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from auditor.models import Category, Confidence, Finding, Severity, Source, SourceFile

JS_LIKE = frozenset({"javascript", "typescript", "vue", "svelte", "html"})
JVM = frozenset({"java", "kotlin", "scala"})
SQL_HOSTS = JS_LIKE | JVM | frozenset({"go", "csharp", "php", "ruby", "dart", "rust", "swift"})
SHELLISH = frozenset({"shell", "dockerfile", "makefile", "yaml", "powershell"})
_COMMENT = re.compile(r"^\s*(//|#|\*|/\*|<!--|--)")


@dataclass(frozen=True)
class Check:
    """What a finding says, independent of how it was detected."""

    id: str
    title: str
    severity: Severity
    cwe: str | None
    message: str
    recommendation: str
    confidence: Confidence = "medium"

    def at(self, file: SourceFile, line: int) -> Finding:
        lines = file.lines
        return Finding(
            rule_id=self.id, title=self.title, severity=self.severity, category=Category.SECURITY,
            source=Source.STATIC, file=file.path, line=line, cwe=self.cwe, message=self.message,
            evidence=lines[line - 1].strip()[:200] if 0 < line <= len(lines) else "",
            recommendation=self.recommendation, confidence=self.confidence,
        )


@dataclass(frozen=True)
class PatternRule:
    check: Check
    languages: frozenset[str]
    pattern: re.Pattern[str]
    requires: re.Pattern[str] | None = None  # the file must also contain this


RULES: tuple[PatternRule, ...] = (
    PatternRule(
        Check("js.eval", "Dynamic code evaluation", Severity.HIGH, "CWE-95",
              "eval()/new Function() executes strings as code.",
              "Parse data with JSON.parse and use explicit logic instead of evaluating strings."),
        JS_LIKE, re.compile(r"(?<![\w.$])(?:eval\s*\(|new\s+Function\s*\()")),
    PatternRule(
        Check("js.html-injection", "Unsanitised HTML sink", Severity.MEDIUM, "CWE-79",
              "Assigning runtime strings to an HTML sink allows cross-site scripting.",
              "Use textContent, or sanitise with DOMPurify before inserting HTML."),
        JS_LIKE, re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\binsertAdjacentHTML\s*\(|"
                            r"\bdocument\.write(?:ln)?\s*\(|\bv-html\s*=")),
    PatternRule(
        Check("js.react-dangerous-html", "dangerouslySetInnerHTML", Severity.MEDIUM, "CWE-79",
              "React's escape hatch renders raw HTML.",
              "Render data as JSX text, or sanitise it with DOMPurify first."),
        JS_LIKE, re.compile(r"dangerouslySetInnerHTML\s*=")),
    PatternRule(
        Check("js.command-injection", "Shell command built from strings", Severity.HIGH, "CWE-78",
              "A shell command is assembled from runtime values and run through child_process.",
              "Use execFile/spawn with an argument array and no shell."),
        JS_LIKE, re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
        requires=re.compile(r"child_process")),
    PatternRule(
        Check("sql.string-built", "SQL built from strings", Severity.HIGH, "CWE-89",
              "The SQL statement is concatenated with runtime values.",
              "Use parameterised queries / prepared statements with bound parameters."),
        SQL_HOSTS, re.compile(r"""(["'`])\s*(?:select\b|insert\s+into\b|update\s+\w+\s+set\b|delete\s+from\b)"""
                              r"""(?:(?!\1)[^\n])*?(?:\1\s*\+|\$\{)""", re.IGNORECASE)),
    PatternRule(
        Check("go.sql-sprintf", "SQL built with fmt.Sprintf", Severity.HIGH, "CWE-89",
              "The SQL statement is formatted with runtime values.",
              "Use db.Query(sql, args...) with placeholders."),
        frozenset({"go"}), re.compile(r"""Sprintf\(\s*"(?i:select|insert|update|delete)\b[^"]*%[sdvq]""")),
    PatternRule(
        Check("tls.verify-disabled", "TLS verification disabled", Severity.MEDIUM, "CWE-295",
              "Certificate validation is turned off, enabling man-in-the-middle attacks.",
              "Keep verification on; trust a private CA explicitly if needed."),
        JS_LIKE | JVM | frozenset({"go"}),
        re.compile(r"InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|"
                   r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")),
    PatternRule(
        Check("java.command-exec", "Runtime.exec", Severity.MEDIUM, "CWE-78",
              "Commands executed through Runtime.exec are injection-prone when they include input.",
              "Use ProcessBuilder with an argument list and validate inputs."),
        JVM, re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(")),
    PatternRule(
        Check("java.deserialization", "Java native deserialization", Severity.MEDIUM, "CWE-502",
              "Native Java deserialization of untrusted data enables remote code execution gadgets.",
              "Use a data format like JSON, or an ObjectInputFilter allow-list."),
        JVM, re.compile(r"new\s+ObjectInputStream\s*\(")),
    PatternRule(
        Check("crypto.weak-hash", "Weak hash algorithm", Severity.LOW, "CWE-327",
              "MD5/SHA-1 are not collision resistant.",
              "Use SHA-256 or better (bcrypt/argon2 for passwords)."),
        JS_LIKE | JVM | frozenset({"go", "csharp", "php"}),
        re.compile(r"""createHash\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|"""
                   r"""\b(?:md5|sha1)\.New\(""")),
    PatternRule(
        Check("supply-chain.curl-pipe-shell", "Remote script piped to a shell", Severity.MEDIUM, "CWE-494",
              "A script is downloaded and executed without an integrity check.",
              "Download to a file, verify a pinned checksum or signature, then execute."),
        SHELLISH, re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")),
    PatternRule(
        Check("docker.secret-in-env", "Secret baked into image", Severity.MEDIUM, "CWE-798",
              "ENV/ARG values are stored in the image layers and visible via `docker history`.",
              "Pass secrets at runtime (env vars, --secret mounts) instead of building them in."),
        frozenset({"dockerfile"}),
        re.compile(r"^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_KEY|APIKEY)\w*[= ]\S+", re.IGNORECASE)),
)

ROOT_CONTAINER = Check(
    "docker.runs-as-root", "Container runs as root", Severity.LOW, "CWE-250",
    "The final image stage never switches to a non-root USER, so a compromise of the app is a "
    "root compromise of the container.",
    "Create an unprivileged user and add `USER <name>` before the entrypoint.", confidence="high")

SCRIPT_INJECTION = Check(
    "gha.script-injection", "GitHub Actions script injection", Severity.HIGH, "CWE-78",
    "An attacker-controlled event field (title, body, branch name, ...) is expanded directly into a "
    "shell script, so a crafted PR or issue can run commands in CI with access to its secrets.",
    "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and use \"$TITLE\".",
    confidence="high")

UNPINNED_ACTION = Check(
    "gha.unpinned-action", "Unpinned third-party action", Severity.LOW, "CWE-829",
    "The action is referenced by a moving branch, so upstream changes run in your CI unreviewed.",
    "Pin actions to a release tag or, better, a full commit SHA.")


def _scan_rules(file: SourceFile) -> Iterator[Finding]:
    rules = [r for r in RULES if file.language in r.languages
             and (r.requires is None or r.requires.search(file.content))]
    if not rules:
        return
    for number, line in enumerate(file.lines, start=1):
        if _COMMENT.match(line):
            continue
        for rule in rules:
            if rule.pattern.search(line):
                yield rule.check.at(file, number)


def _scan_dockerfile(file: SourceFile) -> Iterator[Finding]:
    instructions = [(number, line.split(None, 1)[0].upper())
                    for number, line in enumerate(file.lines, start=1)
                    if line.strip() and not line.lstrip().startswith("#")]
    stages = [number for number, word in instructions if word == "FROM"]
    if stages and not any(word == "USER" and number > stages[-1] for number, word in instructions):
        yield ROOT_CONTAINER.at(file, stages[-1])


_GHA_UNTRUSTED = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|review_comment|discussion|"
    r"head_commit|commits|pages)[\w.\[\]*]*\.(?:title|body|message|name|email|label|ref|head_ref|"
    r"default_branch|page_name))\s*\}\}"
)
_GHA_RUN = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")
_GHA_USES = re.compile(r"^\s*(?:-\s+)?uses:\s*([\w.-]+/[\w./-]+)(?:@([\w.-]+))?")
_BLOCK_SCALARS = frozenset({"|", ">", "|-", ">-", "|+", ">+"})


def _script_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Yield (line number, text) for every line of shell inside a `run:` step."""
    block_indent: int | None = None
    for number, line in enumerate(lines, start=1):
        indent = len(line) - len(line.lstrip())
        if block_indent is not None and line.strip() and indent <= block_indent:
            block_indent = None
        run = _GHA_RUN.match(line)
        if run is None:
            if block_indent is not None:
                yield number, line
        elif run.group(2).strip() in _BLOCK_SCALARS:
            block_indent = len(run.group(1))
        else:
            yield number, run.group(2)


def _scan_workflow(file: SourceFile) -> Iterator[Finding]:
    for number, script in _script_lines(file.lines):
        if _GHA_UNTRUSTED.search(script):
            yield SCRIPT_INJECTION.at(file, number)
    for number, line in enumerate(file.lines, start=1):
        uses = _GHA_USES.match(line)
        local = uses is not None and uses.group(1).startswith(".")
        if uses and not local and (uses.group(2) or "") in {"", "main", "master", "latest"}:
            yield UNPINNED_ACTION.at(file, number)


def analyze_patterns(file: SourceFile) -> list[Finding]:
    findings = list(_scan_rules(file))
    if file.language == "dockerfile":
        findings += _scan_dockerfile(file)
    if file.language == "yaml" and file.path.startswith(".github/workflows/"):
        findings += _scan_workflow(file)
    return findings
