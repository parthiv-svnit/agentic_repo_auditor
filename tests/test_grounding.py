from __future__ import annotations

import pytest
from conftest import make_repo

from auditor.analyzers import run_static_analysis
from auditor.context import build_context
from auditor.grounding import apply_triage, ground_claims, issue_classes, normalise
from auditor.models import Category, Severity, Status
from auditor.review import LLMFinding, TriageVerdict

SERVICE = '''\
import os


def read_upload(name):
    path = os.path.join("/srv/uploads", name)
    with open(path) as handle:
        return handle.read()


def is_admin(user):
    return user.get("role") == "admin"
'''


@pytest.fixture
def setup():
    repo = make_repo({"api/service.py": SERVICE})
    static = run_static_analysis(repo)
    return build_context(repo, static, 4000), static


def claim(**overrides) -> LLMFinding:
    data = {"file": "api/service.py", "line": 5, "title": "Path traversal", "severity": "high",
            "evidence": 'path = os.path.join("/srv/uploads", name)', "explanation": "name can contain ../"}
    data.update(overrides)
    return LLMFinding.model_validate(data)


def ground(ctx, static, *claims, category=Category.SECURITY):
    return ground_claims([(c, category) for c in claims], ctx, static.findings)


def test_exact_evidence_at_cited_line_is_verified(setup):
    outcome = ground(*setup, claim())
    [finding] = outcome.verified
    assert (finding.file, finding.line, finding.confidence) == ("api/service.py", 5, "high")
    assert finding.status == Status.OPEN
    assert finding.evidence == 'path = os.path.join("/srv/uploads", name)'


def test_wrong_line_number_is_corrected(setup):
    [finding] = ground(*setup, claim(line=40)).verified
    assert finding.line == 5 and finding.confidence == "medium"
    assert "corrected from 40 to 5" in finding.triage_note


def test_rejects_the_v1_pickle_hallucination(setup):
    """v1 reported `pickle` usage in a file that never imported pickle."""
    outcome = ground(*setup, claim(title="Insecure deserialization", evidence="data = pickle.loads(blob)"))
    assert outcome.verified == []
    [rejected] = outcome.rejected
    assert rejected.status == Status.UNVERIFIED and "does not appear" in rejected.triage_note


def test_rejects_files_the_model_never_saw(setup):
    [rejected] = ground(*setup, claim(file="audit_crew.py")).rejected
    assert "not in the reviewed code" in rejected.triage_note


def test_rejects_claims_without_evidence(setup):
    [rejected] = ground(*setup, claim(evidence="")).rejected
    assert "No code evidence" in rejected.triage_note


def test_tolerates_copied_margins_paths_and_whitespace(setup):
    outcome = ground(*setup,
                     claim(file="./service.py", evidence='5 |     path = os.path.join("/srv/uploads",  name)'),
                     claim(file="api\\service.py", line=11, evidence="return user.get('role') == 'admin'",
                           title="Weak role check"))
    assert [f.line for f in outcome.verified] == [5, 11]  # second one matched fuzzily (quote style)


def test_short_fragments_do_not_match_arbitrary_lines(setup):
    assert ground(*setup, claim(evidence="name")).verified == []


def test_llm_cannot_raise_severity_to_critical(setup):
    [finding] = ground(*setup, claim(severity="CRITICAL")).verified
    assert finding.severity == Severity.HIGH


def test_duplicates_of_static_findings_are_dropped():
    repo = make_repo({"db.py": 'def get(c, uid):\n    c.execute(f"SELECT * FROM t WHERE id = {uid}")\n'})
    static = run_static_analysis(repo)
    ctx = build_context(repo, static, 2000)
    evidence = 'c.execute(f"SELECT * FROM t WHERE id = {uid}")'
    duplicate = claim(file="db.py", line=2, title="SQL injection in get()", evidence=evidence)
    different_bug = claim(file="db.py", line=2, title="Missing authorization check", cwe="CWE-284", evidence=evidence)
    outcome = ground(ctx, static, duplicate, different_bug)
    assert outcome.duplicates == 1
    assert [f.title for f in outcome.verified] == ["Missing authorization check"]


def test_cross_category_duplicates_are_dropped():
    """Real-run regression: the architect re-reported security findings as quality issues."""
    repo = make_repo({"db.py": 'def get(c, uid):\n    c.execute(f"SELECT * FROM t WHERE id = {uid}")\n'})
    static = run_static_analysis(repo)
    ctx = build_context(repo, static, 2000)
    same_spot = claim(file="db.py", line=2, title="SQL injection",
                      evidence='c.execute(f"SELECT * FROM t WHERE id = {uid}")')
    outcome = ground(ctx, static, same_spot, category=Category.QUALITY)
    assert outcome.verified == [] and outcome.duplicates == 1


def triage_fixture():
    findings = run_static_analysis(make_repo({
        "jobs.py": "import subprocess\n\n\ndef run(name):\n    subprocess.run('tar ' + name, shell=True)\n",
        "tools.py": "import subprocess\nsubprocess.run('uptime', shell=True)\n",
    })).findings
    dynamic = next(f for f in findings if f.file == "jobs.py")  # HIGH, confidence high
    constant = next(f for f in findings if f.file == "tools.py")  # LOW, confidence medium
    critical = dynamic.model_copy(update={"id": "F999", "severity": Severity.CRITICAL, "confidence": "medium"})
    return dynamic, constant, critical


def test_triage_can_dismiss_low_severity_noise():
    _, constant, _ = triage_fixture()
    result = apply_triage([constant], [TriageVerdict(id=constant.id, verdict="false_positive",
                                                     rationale="constant command")], asked={constant.id})
    assert (result.triaged, result.dismissed, result.disputed) == (1, 1, 0)
    assert constant.status == Status.FALSE_POSITIVE and constant.triage_note == "constant command"


def test_triage_cannot_silence_high_confidence_or_critical_findings():
    """Real-run regression: the agent dismissed a genuine GitHub Actions script injection."""
    dynamic, _, critical = triage_fixture()
    verdicts = [TriageVerdict(id=dynamic.id, verdict="false_positive", rationale="looks internal"),
                TriageVerdict(id="F999", verdict="false_positive", rationale="looks fake"),
                TriageVerdict(id="F404", verdict="confirmed")]
    result = apply_triage([dynamic, critical], verdicts, asked={dynamic.id, "F999"})
    assert (result.triaged, result.dismissed, result.disputed) == (2, 0, 2)
    for finding in (dynamic, critical):
        assert finding.status == Status.OPEN and "Disputed" in finding.triage_note
    assert dynamic.confidence == "high"  # an LLM opinion does not move the score of a protected finding


def test_triage_ignores_findings_we_did_not_ask_about():
    findings = run_static_analysis(make_repo({"x.py": "import os\nos.system(cmd)\n"})).findings
    result = apply_triage(findings, [TriageVerdict(id=findings[0].id, verdict="false_positive")], asked=set())
    assert result.triaged == 0 and findings[0].status == Status.OPEN


def test_issue_classes_merge_equivalent_cwes():
    debug_static = run_static_analysis(make_repo({"a.py": "app.run(debug=True)\n"})).findings[0]
    from_llm = debug_static.model_copy(update={"title": "Debug mode enabled in production", "cwe": "CWE-215"})
    assert issue_classes(debug_static) & issue_classes(from_llm) == {"CWE-489"}


@pytest.mark.parametrize(("llm_title", "rule_id"), [
    ("Mutable default argument in refund()", "py.mutable-default"),
    ("File download path concatenation without validation", "llm.security"),
])
def test_differently_worded_duplicates_share_an_issue_class(llm_title, rule_id):
    """Real-run regressions: wording that slipped past dedup in the sample report."""
    base = run_static_analysis(make_repo({"a.py": "def f(x=[]):\n    return x\n"})).findings[0]
    other = base.model_copy(update={"rule_id": rule_id, "title": "Path traversal" if rule_id == "llm.security"
                                    else base.title, "cwe": "CWE-22" if rule_id == "llm.security" else None})
    claim_like = base.model_copy(update={"rule_id": "llm.quality", "title": llm_title, "cwe": None})
    assert issue_classes(claim_like) & issue_classes(other)


def test_normalise():
    assert normalise("  12 |   x  =   1 ") == "x = 1"
