"""AST-based security and reliability rules for Python.

Why an AST instead of regexes: the parser knows about imports and aliases
(``from subprocess import run as sh``), keyword arguments (``shell=True``) and
whether an argument is a constant or a string built at runtime (f-string,
``+``, ``%``, ``.format()``). That removes most of the false positives a
line-based grep would produce.

A light intra-function dataflow step resolves a variable to the expressions
assigned to it earlier in the same function, so
``q = f"SELECT ... {uid}"; cur.execute(q)`` is still caught.

Each call-site rule is a small ``_check_*`` method registered in
``CALL_CHECKS``; adding a rule means adding one method and one ``Rule``.
"""

from __future__ import annotations

import ast
import re
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field

from auditor.models import Category, Confidence, Finding, Severity, Source, SourceFile


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str | None
    message: str
    recommendation: str
    category: Category = Category.SECURITY


RULES: dict[str, Rule] = {rule.id: rule for rule in (
    Rule("py.eval-exec", "Dynamic code execution", Severity.HIGH, "CWE-95",
         "eval()/exec() runs a runtime-built string as Python code. If any part of it is "
         "attacker-influenced this is arbitrary code execution.",
         "Use ast.literal_eval for data, or an explicit dispatch table instead of executing strings."),
    Rule("py.insecure-deserialization", "Unsafe deserialization", Severity.HIGH, "CWE-502",
         "pickle/marshal/shelve-style loaders execute code embedded in the data they load.",
         "Never unpickle untrusted data; use JSON or a schema-validated format instead."),
    Rule("py.yaml-unsafe-load", "Unsafe YAML load", Severity.HIGH, "CWE-502",
         "yaml.load without SafeLoader can construct arbitrary Python objects.",
         "Use yaml.safe_load(...) or pass Loader=yaml.SafeLoader."),
    Rule("py.os-command", "OS command execution", Severity.HIGH, "CWE-78",
         "The command is passed to a system shell.",
         "Use subprocess.run([...], shell=False) with an argument list and validate inputs."),
    Rule("py.subprocess-shell", "subprocess with shell=True", Severity.HIGH, "CWE-78",
         "shell=True interprets the command through /bin/sh, so metacharacters in any "
         "interpolated value lead to command injection.",
         "Pass an argument list with shell=False (the default)."),
    Rule("py.sql-injection", "SQL built with string formatting", Severity.HIGH, "CWE-89",
         "The SQL statement is assembled with an f-string, concatenation or %-formatting "
         "and then executed, so user input can change the query.",
         "Use parameterised queries: cursor.execute('... WHERE id = %s', (user_id,))."),
    Rule("py.ssti", "Server-side template injection", Severity.HIGH, "CWE-1336",
         "A template is compiled from a runtime string; template syntax in user input executes on the server.",
         "Render fixed template files and pass user data only as context variables."),
    Rule("py.jwt-no-verify", "JWT signature not verified", Severity.HIGH, "CWE-347",
         "Tokens are decoded without verifying their signature, so anyone can forge them.",
         "Call jwt.decode with the key and an explicit algorithms=[...] list; keep verification on."),
    Rule("py.tls-verify-disabled", "TLS certificate verification disabled", Severity.MEDIUM, "CWE-295",
         "Certificate checks are turned off, which allows man-in-the-middle attacks.",
         "Remove verify=False; point verify= at a CA bundle if you need a private CA."),
    Rule("py.streamlit-unsafe-html", "Unescaped HTML rendered", Severity.MEDIUM, "CWE-79",
         "Runtime values are interpolated into HTML rendered with unsafe_allow_html=True, "
         "which allows cross-site scripting.",
         "Escape interpolated values with html.escape(...) or render them with st.text/st.code."),
    Rule("py.debug-enabled", "Debug mode enabled", Severity.MEDIUM, "CWE-489",
         "Running with debug=True exposes an interactive debugger / stack traces.",
         "Drive debug mode from configuration and keep it off in production."),
    Rule("py.insecure-tempfile", "Insecure temporary file", Severity.MEDIUM, "CWE-377",
         "tempfile.mktemp() returns a name that another process can create first (race condition).",
         "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp()."),
    Rule("py.weak-hash", "Weak hash algorithm", Severity.LOW, "CWE-327",
         "MD5/SHA-1 are broken for security purposes (collisions are practical).",
         "Use hashlib.sha256 (or bcrypt/argon2 for passwords); pass usedforsecurity=False for checksums."),
    Rule("py.swallowed-exception", "Exception silently swallowed", Severity.LOW, "CWE-390",
         "The handler discards the exception, hiding failures and making incidents hard to debug.",
         "Catch the narrowest exception type and log or re-raise it.", Category.QUALITY),
    Rule("py.bare-except", "Bare except clause", Severity.LOW, "CWE-396",
         "A bare `except:` also catches KeyboardInterrupt and SystemExit.",
         "Catch specific exceptions (or at least `except Exception`).", Category.QUALITY),
    Rule("py.mutable-default", "Mutable default argument", Severity.LOW, None,
         "Default values are evaluated once, so a mutable default is shared between calls.",
         "Default to None and create the list/dict inside the function.", Category.QUALITY),
)}

_DESERIALIZERS = frozenset({
    "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.load", "_pickle.loads",
    "dill.load", "dill.loads", "marshal.load", "marshal.loads", "shelve.open",
    "jsonpickle.decode", "pandas.read_pickle", "joblib.load",
})
_SHELL_FUNCS = frozenset({"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput"})
_SUBPROCESS_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw", "mogrify"})
_SQL_FUNCS = frozenset({"sqlalchemy.text", "sqlalchemy.sql.text"})
_TEMPLATE_FUNCS = frozenset({"jinja2.Template", "flask.render_template_string", "render_template_string"})
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "request", "stream"})
_SQL_KEYWORDS = re.compile(r"\b(select|insert|update|delete|where|from|drop|create|alter|merge|values)\b", re.I)
_ESCAPE_FUNCS = re.compile(r"(escape|quote|clean|sanitize|sanitise|bleach)", re.I)


# ----------------------------------------------------------------------------- expression helpers


def _dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):  # requests.Session().get -> "requests.Session().get"
        base = _dotted(node.func)
        return f"{base}()" if base else None
    return None


def _is_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp):
        return _is_constant(node.left) and _is_constant(node.right)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_constant(e) for e in node.elts)
    return False


def _is_str_literal(node: ast.AST) -> bool:
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr)


def _is_string_building(node: ast.AST) -> bool:
    """f-string with placeholders, str + expr, str % expr, or "...".format(expr)."""
    if isinstance(node, ast.JoinedStr):
        return not _is_constant(node)
    if isinstance(node, ast.BinOp):
        return _is_concatenation(node)
    if isinstance(node, ast.Call):
        return _is_format_call(node)
    return False


def _is_concatenation(node: ast.BinOp) -> bool:
    if not isinstance(node.op, (ast.Add, ast.Mod)) or _is_constant(node):
        return False
    return any(_is_str_literal(side) or _is_string_building(side) for side in (node.left, node.right))


def _is_format_call(node: ast.Call) -> bool:
    func = node.func
    is_format = isinstance(func, ast.Attribute) and func.attr == "format" and _is_str_literal(func.value)
    return is_format and bool(node.args or node.keywords)


def _literal_text(node: ast.AST) -> str:
    """Concatenate the constant string fragments of an expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_literal_text(v) for v in node.values)
    if isinstance(node, ast.BinOp):
        return f"{_literal_text(node.left)} {_literal_text(node.right)}"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _literal_text(node.func.value)
    return ""


def _interpolated_values(node: ast.AST) -> list[ast.AST]:
    """The runtime (non-literal) parts of a string-building expression."""
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
    if isinstance(node, ast.BinOp):
        return [part for side in (node.left, node.right) for part in _concat_parts(side)]
    if isinstance(node, ast.Call):
        return [*node.args, *(k.value for k in node.keywords)]
    return []


def _concat_parts(side: ast.AST) -> list[ast.AST]:
    if isinstance(side, (ast.BinOp, ast.JoinedStr)):
        return _interpolated_values(side)  # flatten "a" + x + "b" + y
    if isinstance(side, ast.Tuple):
        return list(side.elts)  # "%s %s" % (x, y)
    return [] if _is_str_literal(side) else [side]


def _constant_parts(node: ast.AST) -> list[ast.AST] | None:
    """Sub-expressions whose constancy decides this node's, or None if it can never be constant."""
    if isinstance(node, ast.JoinedStr):
        return [v.value if isinstance(v, ast.FormattedValue) else v for v in node.values]
    if isinstance(node, ast.BinOp):
        return [node.left, node.right]
    if isinstance(node, ast.IfExp):
        return [node.body, node.orelse]
    if isinstance(node, (ast.Tuple, ast.List)):
        return list(node.elts)
    return None


def _is_escaped(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        name = (_dotted(node.func) or "").rsplit(".", 1)[-1]
        return bool(_ESCAPE_FUNCS.search(name))
    return _is_constant(node)


@dataclass
class _Call:
    node: ast.Call
    name: str  # import-resolved dotted name, e.g. "subprocess.run"
    attr: str | None  # method name for attribute calls, e.g. "execute"
    kwargs: dict[str, ast.expr] = field(default_factory=dict)

    @property
    def first(self) -> ast.expr | None:
        return self.node.args[0] if self.node.args else None

    @property
    def line(self) -> int:
        return self.node.lineno

    def kw_is(self, key: str, value: object) -> bool:
        node = self.kwargs.get(key)
        return isinstance(node, ast.Constant) and node.value is value


# ----------------------------------------------------------------------------- visitor


class _Visitor(ast.NodeVisitor):
    def __init__(self, file: SourceFile) -> None:
        self.file = file
        self.lines = file.lines
        self.aliases: dict[str, str] = {}
        # One dict per function scope: variable -> [(line, assigned expression)]
        self.scopes: list[dict[str, list[tuple[int, ast.expr]]]] = [{}]
        self.findings: list[Finding] = []

    def report(self, rule_id: str, node: ast.AST, detail: str = "", *,
               severity: Severity | None = None, confidence: Confidence = "high") -> None:
        rule = RULES[rule_id]
        line = getattr(node, "lineno", 1)
        self.findings.append(Finding(
            rule_id=rule.id, title=rule.title, severity=severity or rule.severity,
            category=rule.category, source=Source.STATIC, file=self.file.path, line=line,
            end_line=getattr(node, "end_lineno", None), cwe=rule.cwe,
            message=f"{rule.message} {detail}".strip(), evidence=self.snippet(node),
            recommendation=rule.recommendation, confidence=confidence,
        ))

    def snippet(self, node: ast.AST, max_lines: int = 4) -> str:
        """Source of the flagged node (first few lines), dedented for display."""
        start = getattr(node, "lineno", 1)
        end = min(getattr(node, "end_lineno", None) or start, start + max_lines - 1, len(self.lines))
        return textwrap.dedent("\n".join(self.lines[start - 1:end])).strip()[:400]

    # ---------------------------------------------------------------- name & dataflow resolution

    def qualified(self, func: ast.AST | None) -> str:
        """Resolve a call target through import aliases: `sp.run` -> `subprocess.run`."""
        dotted = _dotted(func)
        if not dotted:
            return ""
        head, _, rest = dotted.partition(".")
        head = self.aliases.get(head, head)
        return f"{head}.{rest}" if rest else head

    def assigned_values(self, name: str, before_line: int) -> list[ast.expr]:
        for scope in (self.scopes[-1], self.scopes[0]):
            values = [v for line, v in scope.get(name, []) if line < before_line]
            if values:
                return values
        return []

    def resolve(self, node: ast.AST, line: int) -> list[ast.AST]:
        """A variable resolves to everything assigned to it earlier; anything else to itself."""
        if isinstance(node, ast.Name):
            return list(self.assigned_values(node.id, line))
        return [node]

    def provably_constant(self, node: ast.AST, line: int, depth: int = 0) -> bool:
        """Constant propagation: True only if every value this expression can take is
        built from literals (through assignments, +, f-strings and x if c else y).
        Function parameters and calls are never constant, so user input stays tainted."""
        if depth > 5:
            return False
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            values = self.assigned_values(node.id, line)
            return bool(values) and all(self.provably_constant(v, line, depth + 1) for v in values)
        parts = _constant_parts(node)
        return parts is not None and all(self.provably_constant(p, line, depth + 1) for p in parts)

    def tainted_sql(self, value: ast.AST, line: int) -> bool:
        """SQL text assembled at runtime from at least one non-constant part."""
        if not _is_string_building(value) or not _SQL_KEYWORDS.search(_literal_text(value)):
            return False
        return not all(self.provably_constant(part, line) for part in _interpolated_values(value))

    def is_dynamic(self, node: ast.AST, line: int) -> bool:
        return not self.provably_constant(node, line)

    def unescaped_html(self, node: ast.AST, line: int) -> bool:
        return any(
            _is_string_building(value) and not all(_is_escaped(v) for v in _interpolated_values(value))
            for value in self.resolve(node, line)
        )

    # ---------------------------------------------------------------- imports & scopes

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            top = alias.name.split(".")[0]
            self.aliases[alias.asname or top] = alias.name if alias.asname else top

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for alias in node.names:
                self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for default in [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]:
            empty_ctor = (isinstance(default, ast.Call) and isinstance(default.func, ast.Name)
                          and default.func.id in {"list", "dict", "set"} and not default.args)
            if isinstance(default, (ast.List, ast.Dict, ast.Set)) or empty_ctor:
                self.report("py.mutable-default", default, f"(in `{node.name}`)")
        self.scopes.append({})
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _record(self, target: ast.AST, line: int, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.scopes[-1].setdefault(target.id, []).append((line, value))

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._record(target, node.lineno, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._record(node.target, node.lineno, node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, (ast.Add, ast.Mod)):
            # `q += f"... {x}"` is recorded as `q = q + f"... {x}"`
            self._record(node.target, node.lineno,
                         ast.BinOp(left=ast.Name(id=node.target.id), op=node.op, right=node.value))
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        body_is_noop = all(
            isinstance(stmt, (ast.Pass, ast.Continue))
            or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
            for stmt in node.body
        )
        broad = node.type is None or _dotted(node.type) in {"Exception", "BaseException"}
        if body_is_noop and broad:
            self.report("py.swallowed-exception", node)
        elif node.type is None:
            self.report("py.bare-except", node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call = _Call(
            node=node,
            name=self.qualified(node.func),
            attr=node.func.attr if isinstance(node.func, ast.Attribute) else None,
            kwargs={k.arg: k.value for k in node.keywords if k.arg},
        )
        for check in CALL_CHECKS:
            check(self, call)
        self.generic_visit(node)

    # ---------------------------------------------------------------- call-site rules

    def _check_eval(self, call: _Call) -> None:
        if call.name in {"eval", "exec"} and call.first is not None and self.is_dynamic(call.first, call.line):
            self.report("py.eval-exec", call.node)

    def _check_deserialization(self, call: _Call) -> None:
        if call.name in _DESERIALIZERS:
            self.report("py.insecure-deserialization", call.node, f"(`{call.name}`)")

    def _check_yaml(self, call: _Call) -> None:
        if call.name in {"yaml.unsafe_load", "yaml.unsafe_load_all"}:
            self.report("py.yaml-unsafe-load", call.node)
        elif call.name in {"yaml.load", "yaml.load_all"}:
            args = call.node.args
            loader = call.kwargs.get("Loader") or (args[1] if len(args) > 1 else None)
            if not self.qualified(loader).endswith(("SafeLoader", "CSafeLoader", "BaseLoader")):
                self.report("py.yaml-unsafe-load", call.node)

    def _report_command(self, rule_id: str, call: _Call) -> None:
        if call.first is not None and self.is_dynamic(call.first, call.line):
            self.report(rule_id, call.node, "The command includes runtime values.")
        else:
            self.report(rule_id, call.node, "The command is constant, so the risk is low.",
                        severity=Severity.LOW, confidence="medium")

    def _check_shell(self, call: _Call) -> None:
        if call.name in _SHELL_FUNCS:
            self._report_command("py.os-command", call)
        elif (call.name.startswith("subprocess.") and call.name.rsplit(".", 1)[-1] in _SUBPROCESS_FUNCS
              and call.kw_is("shell", True)):
            self._report_command("py.subprocess-shell", call)

    def _check_sql(self, call: _Call) -> None:
        if call.first is None or not (call.attr in _SQL_METHODS or call.name in _SQL_FUNCS):
            return
        if any(self.tainted_sql(value, call.line) for value in self.resolve(call.first, call.line)):
            self.report("py.sql-injection", call.node)

    def _check_template(self, call: _Call) -> None:
        if call.name in _TEMPLATE_FUNCS and call.first is not None and self.is_dynamic(call.first, call.line):
            self.report("py.ssti", call.node)

    def _check_jwt(self, call: _Call) -> None:
        if call.name != "jwt.decode":
            return
        options = call.kwargs.get("options")
        disabled_in_options = isinstance(options, ast.Dict) and any(
            isinstance(k, ast.Constant) and k.value == "verify_signature"
            and isinstance(v, ast.Constant) and v.value is False
            for k, v in zip(options.keys, options.values, strict=True)
        )
        if call.kw_is("verify", False) or disabled_in_options:
            self.report("py.jwt-no-verify", call.node)

    def _check_weak_hash(self, call: _Call) -> None:
        weak_ctor = call.name in {"hashlib.md5", "hashlib.sha1"}
        weak_new = (call.name == "hashlib.new" and isinstance(call.first, ast.Constant)
                    and str(call.first.value).lower() in {"md5", "sha1"})
        if (weak_ctor or weak_new) and not call.kw_is("usedforsecurity", False):
            self.report("py.weak-hash", call.node, f"(`{call.name}`)", confidence="medium")

    def _check_tls(self, call: _Call) -> None:
        http_call = call.name.startswith(("requests.", "httpx.")) or call.attr in _HTTP_VERBS
        if call.name == "ssl._create_unverified_context" or (http_call and call.kw_is("verify", False)):
            self.report("py.tls-verify-disabled", call.node)

    def _check_misc(self, call: _Call) -> None:
        if call.name == "tempfile.mktemp":
            self.report("py.insecure-tempfile", call.node)
        if call.attr == "run" and call.kw_is("debug", True):
            self.report("py.debug-enabled", call.node)

    def _check_unsafe_html(self, call: _Call) -> None:
        if call.kw_is("unsafe_allow_html", True) and call.first is not None \
                and self.unescaped_html(call.first, call.line):
            self.report("py.streamlit-unsafe-html", call.node)


CALL_CHECKS: tuple[Callable[[_Visitor, _Call], None], ...] = (
    _Visitor._check_eval,
    _Visitor._check_deserialization,
    _Visitor._check_yaml,
    _Visitor._check_shell,
    _Visitor._check_sql,
    _Visitor._check_template,
    _Visitor._check_jwt,
    _Visitor._check_weak_hash,
    _Visitor._check_tls,
    _Visitor._check_misc,
    _Visitor._check_unsafe_html,
)


def analyze_python(tree: ast.AST, file: SourceFile) -> list[Finding]:
    visitor = _Visitor(file)
    visitor.visit(tree)
    return visitor.findings
