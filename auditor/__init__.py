"""AgenticRepo-Auditor: hybrid static-analysis + multi-agent LLM code auditor.

The package is split into layers that depend only on the layers above them:

    ingest      -> load files safely (local dir, upload, zip, GitHub URL)
    analyzers   -> deterministic SAST rules, secret scanning, AST metrics
    context     -> rank files and pack the riskiest code into a token budget
    crew        -> CrewAI agents review the packed context (lazy import)
    grounding   -> reject LLM claims that cannot be found in the source
    scoring     -> deterministic scores, grades and risk level
    report/sarif-> Markdown, JSON and SARIF 2.1.0 output

Only ``crew`` imports CrewAI, so static-only scans (CLI, CI) start instantly
and need nothing beyond Pydantic.
"""

__version__ = "2.0.0"
