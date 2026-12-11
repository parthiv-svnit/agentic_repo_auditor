from __future__ import annotations

import ast
import textwrap

from conftest import make_file

from auditor.analyzers.complexity import analyze_python_metrics, cyclomatic_complexity, max_nesting

BRANCHY = '''
def branchy(items, flag, other):
    if flag and other:            # +1 if, +1 and
        pass
    elif flag:                    # +1
        pass
    for item in items:            # +1
        try:
            item.go()
        except ValueError:        # +1
            pass
    return [i for i in items if i]  # +1 for, +1 if
'''


def function(code: str) -> ast.FunctionDef:
    return next(n for n in ast.walk(ast.parse(textwrap.dedent(code))) if isinstance(n, ast.FunctionDef))


def test_cyclomatic_complexity_counts_each_decision_point():
    assert cyclomatic_complexity(function(BRANCHY)) == 8


def test_nested_functions_are_measured_separately():
    code = "def outer():\n    def inner(x):\n        if x:\n            return 1\n    return inner"
    assert cyclomatic_complexity(function(code)) == 1


def test_elif_chains_do_not_count_as_nesting():
    chain = "def f(x):\n" + "".join(f"    {'if' if i == 0 else 'elif'} x == {i}:\n        pass\n" for i in range(6))
    assert max_nesting(function(chain)) == 1
    nested = ("def f(a):\n    if a:\n        for b in a:\n"
              "            while b:\n                with b:\n                    pass")
    assert max_nesting(function(nested)) == 4


def test_complex_functions_are_reported_with_metrics():
    many_branches = "def busy(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(12))
    code = many_branches + "\n\ndef simple(self, a, b):\n    return a + b\n"
    metrics, functions, findings = analyze_python_metrics(ast.parse(code), make_file("m.py", code))
    by_name = {f.name: f for f in functions}
    assert by_name["busy"].complexity == 13
    assert by_name["simple"].params == 2  # `self` is not counted
    assert metrics.functions == 2 and metrics.max_complexity == 13
    assert [f.rule_id for f in findings] == ["quality.complex-function"]
    assert "busy" in findings[0].title


def test_overload_stubs_are_not_measured():
    code = ("import typing\n\n\nclass S:\n    @typing.overload\n"
            "    def __init__(self, a, b, c, d, e, f, g, h) -> None: ...\n\n"
            "    def __init__(self, *args):\n        self.args = args\n")
    _, functions, findings = analyze_python_metrics(ast.parse(code), make_file("s.py", code))
    assert [f.params for f in functions] == [0] and findings == []
