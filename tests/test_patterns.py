from __future__ import annotations

from conftest import DOCKERFILE, FRONTEND_JS, WORKFLOW, make_file

from auditor.analyzers.patterns import analyze_patterns


def rules(path: str, content: str) -> list[tuple[str, int]]:
    return [(f.rule_id, f.line) for f in analyze_patterns(make_file(path, content))]


def test_javascript_sinks_and_comment_skipping():
    found = rules("web/frontend.js", FRONTEND_JS)
    assert ("js.html-injection", 4) in found
    assert ("js.command-injection", 8) in found
    assert not any(rule == "js.eval" for rule, _ in found)  # only mentioned in a comment


def test_command_injection_requires_child_process():
    assert rules("a.js", "const m = /x/.exec(`${input}`);\n") == []


def test_sql_concatenation_in_other_languages():
    java = 'String q = "SELECT * FROM users WHERE name = \'" + name + "\'";\n'
    js = "db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
    safe = 'db.query("SELECT * FROM users WHERE id = ?", [id]);\n'
    assert rules("Repo.java", java) == [("sql.string-built", 1)]
    assert rules("repo.ts", js) == [("sql.string-built", 1)]
    assert rules("repo.ts", safe) == []


def test_dockerfile_root_user_and_curl_pipe():
    found = rules("Dockerfile", DOCKERFILE)
    assert ("docker.runs-as-root", 1) in found
    assert ("supply-chain.curl-pipe-shell", 3) in found


def test_dockerfile_user_must_be_in_final_stage():
    builder_only = "FROM python AS build\nUSER app\nFROM python:3.11-slim\nCMD [\"x\"]\n"
    final_user = "FROM python AS build\nFROM python:3.11-slim\nUSER app\nCMD [\"x\"]\n"
    assert [r for r, _ in rules("Dockerfile", builder_only)] == ["docker.runs-as-root"]
    assert rules("Dockerfile", final_user) == []


def test_workflow_script_injection_only_inside_run_blocks():
    found = rules(".github/workflows/triage.yml", WORKFLOW)
    assert [line for rule, line in found if rule == "gha.script-injection"] == [12]  # not the if:/env: uses


def test_workflow_action_pinning():
    found = rules(".github/workflows/triage.yml", WORKFLOW)
    assert ("gha.unpinned-action", 8) in found
    assert ("gha.unpinned-action", 7) not in found  # @v4 is a release tag
    assert rules(".github/workflows/x.yml", "steps:\n  - uses: ./.github/actions/local\n") == []


def test_workflow_rules_only_apply_to_workflow_files():
    assert rules("docs/example.yml", WORKFLOW) == []
