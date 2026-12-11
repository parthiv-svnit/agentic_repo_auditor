"""Command-line interface; also usable as a CI quality gate.

    python -m auditor scan .                                # static only, offline
    python -m auditor scan . --llm --provider groq          # hybrid (needs GROQ_API_KEY)
    python -m auditor scan https://github.com/owner/repo --format sarif -o audit.sarif
    python -m auditor scan . --fail-on high                 # exit 1 if any open high/critical

Exit codes: 0 = passed, 1 = findings at/above --fail-on, 2 = usage or input error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor import __version__
from auditor.ingest import allowed_roots_from_env, load_target
from auditor.llm import PROVIDERS, ProviderConfig
from auditor.models import AuditReport, Severity
from auditor.pipeline import run_audit
from auditor.report import render_json, render_markdown
from auditor.sarif import to_sarif


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m auditor", description="Hybrid static + multi-agent code auditor.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="audit a directory, file, .zip or GitHub URL")
    scan.add_argument("target", help="path, .zip file, or https://github.com/owner/repo")
    scan.add_argument("--llm", action="store_true", help="add the multi-agent LLM review (needs an API key)")
    scan.add_argument("--provider", choices=sorted(PROVIDERS), default="groq")
    scan.add_argument("--model", help="override the provider's default model")
    scan.add_argument("--budget", type=int, help="tokens of code sent to each review agent")
    scan.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    scan.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    scan.add_argument("--fail-on", choices=[s.value for s in Severity] + ["none"], default="none",
                      help="exit with status 1 if an open finding has at least this severity")
    scan.add_argument("-q", "--quiet", action="store_true", help="no progress output on stderr")
    scan.add_argument("--no-suppress", action="store_true",
                      help="ignore `auditor: ignore` comments and report every finding")
    return parser


def _render(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), indent=2)
    return render_markdown(report)


def _provider(args: argparse.Namespace) -> ProviderConfig | None:
    if not args.llm:
        return None
    from dotenv import load_dotenv  # only needed for LLM runs

    load_dotenv()
    config = ProviderConfig.create(args.provider, model=args.model, context_budget=args.budget)
    if not config.ready:
        raise ValueError(f"--llm needs an API key: set {config.spec.api_key_env}")
    return config


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)

    def progress(stage: str, message: str) -> None:
        if not args.quiet:
            print(f"[{stage}] {message}", file=sys.stderr)

    try:
        provider = _provider(args)
        repo = load_target(args.target, allowed_roots=allowed_roots_from_env())
        report = run_audit(repo, provider, progress=progress, honor_suppressions=not args.no_suppress)
    except ValueError as exc:  # IngestError and configuration problems
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = _render(report, args.format)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        progress("output", f"Wrote {args.format} report to {args.output}")
    else:
        sys.stdout.write(rendered + "\n")

    card = report.scorecard
    progress("result", f"risk={card.risk_level} security={card.security_score} ({card.security_grade}) "
                       f"quality={card.quality_score} ({card.quality_grade}) open={len(report.active_findings)}")
    if args.fail_on != "none":
        blocking = report.findings_at_or_above(Severity(args.fail_on))
        if blocking:
            progress("gate", f"FAILED: {len(blocking)} open finding(s) at or above '{args.fail_on}'")
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
