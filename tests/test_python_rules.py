from __future__ import annotations

import ast
import textwrap

import pytest
from conftest import make_file

from auditor.analyzers.python_rules import analyze_python
from auditor.models import Finding, Severity


def scan(code: str) -> list[Finding]:
    code = textwrap.dedent(code)
    return analyze_python(ast.parse(code), make_file("module.py", code))


def rules(code: str) -> list[str]:
    return [f.rule_id for f in scan(code)]


@pytest.mark.parametrize(("code", "rule"), [
    ('def f(c, uid):\n    c.execute(f"SELECT * FROM t WHERE id = {uid}")', "py.sql-injection"),
    ('def f(c, uid):\n    q = "SELECT * FROM t WHERE id = " + uid\n    c.execute(q)', "py.sql-injection"),
    ('def f(c, uid):\n    q = "SELECT * FROM t"\n    q += f" WHERE id = {uid}"\n    c.execute(q)', "py.sql-injection"),
    ('def f(c, uid):\n    c.execute("DELETE FROM t WHERE id = %s" % uid)', "py.sql-injection"),
    ("import subprocess\nsubprocess.run('tar ' + name, shell=True)", "py.subprocess-shell"),
    ("from subprocess import run as sh\nsh(cmd, shell=True)", "py.subprocess-shell"),
    ("import os\nos.system(cmd)", "py.os-command"),
    ("import pickle as pk\npk.loads(blob)", "py.insecure-deserialization"),
    ("import yaml\nyaml.load(stream)", "py.yaml-unsafe-load"),
    ("import yaml\nyaml.load(stream, Loader=yaml.FullLoader)", "py.yaml-unsafe-load"),
    ("import requests\nrequests.get(url, verify=False)", "py.tls-verify-disabled"),
    ("from flask import render_template_string\nrender_template_string(tpl)", "py.ssti"),
    ("app.run(debug=True)", "py.debug-enabled"),
    ("import hashlib\nhashlib.md5(data)", "py.weak-hash"),
    ("import tempfile\ntempfile.mktemp()", "py.insecure-tempfile"),
    ('import jwt\njwt.decode(t, options={"verify_signature": False})', "py.jwt-no-verify"),
    ("eval(user_input)", "py.eval-exec"),
    ('st.markdown(f"<div>{name}</div>", unsafe_allow_html=True)', "py.streamlit-unsafe-html"),
    ('html = "<b>" + name + "</b>"\nst.markdown(html, unsafe_allow_html=True)', "py.streamlit-unsafe-html"),
    ("try:\n    go()\nexcept Exception:\n    pass", "py.swallowed-exception"),
    ("try:\n    go()\nexcept:\n    log()", "py.bare-except"),
    ("def f(items=[]):\n    return items", "py.mutable-default"),
])
def test_detects(code: str, rule: str):
    assert rule in rules(code)


@pytest.mark.parametrize("code", [
    'def f(c, uid):\n    c.execute("SELECT * FROM t WHERE id = %s", (uid,))',
    'def f(c):\n    c.execute("SELECT " + "1")',
    'def f(log, name):\n    log.execute(f"hello {name}")',  # not SQL
    "import subprocess\nsubprocess.run(['ls', '-la'])",
    "import yaml\nyaml.safe_load(stream)",
    "import yaml\nyaml.load(stream, Loader=yaml.SafeLoader)",
    "import requests\nrequests.get(url)",
    "import hashlib\nhashlib.md5(data, usedforsecurity=False)",
    "eval('1 + 1')",
    'import html\nst.markdown(f"<b>{html.escape(name)}</b>", unsafe_allow_html=True)',
    'st.markdown("<style>.x {color: red}</style>", unsafe_allow_html=True)',
    'st.markdown(f"**{name}**")',  # no unsafe_allow_html
    "try:\n    go()\nexcept ValueError:\n    pass",
    # constant propagation: interpolating values built only from literals is safe
    'COLS = "id, name"\ndef f(c, full):\n    cols = COLS + (", email" if full else "")\n'
    '    c.execute(f"SELECT {cols} FROM users WHERE id = ?", (1,))',
    "def f(items=None):\n    return items or []",
])
def test_does_not_flag_safe_code(code: str):
    assert rules(code) == []


def test_parameters_stay_tainted_through_constant_propagation():
    code = 'COLS = "id"\ndef f(c, table):\n    sql = f"SELECT {COLS} FROM {table}"\n    c.execute(sql)'
    assert rules(code) == ["py.sql-injection"]


def test_constant_shell_commands_are_low_severity():
    [finding] = scan("import os\nCMD = 'uptime'\nos.system(CMD)")
    assert finding.severity == Severity.LOW
    [finding] = scan("import subprocess\nsubprocess.run('ls -la', shell=True)")
    assert finding.severity == Severity.LOW


def test_dynamic_shell_command_is_high_with_cwe_and_location():
    [finding] = scan("import subprocess\n\n\ndef go(name):\n    subprocess.call('rm ' + name, shell=True)")
    assert finding.severity == Severity.HIGH
    assert finding.cwe == "CWE-78" and finding.line == 5
    assert "subprocess.call" in finding.evidence


def test_multiline_call_evidence_includes_continuation_lines():
    [finding] = scan('st.markdown(\n    f"<p>{user}</p>",\n    unsafe_allow_html=True,\n)')
    assert finding.evidence.splitlines()[1].strip().startswith('f"<p>{user}</p>"')
