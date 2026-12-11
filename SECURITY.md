# Security policy

AgenticRepo-Auditor is a security tool, so its own security matters. Thank you for helping keep
it and its users safe.

## Reporting a vulnerability

**Please do not open a public issue for security problems.** Report them privately through
GitHub instead:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**
   ([direct link](https://github.com/parthiv-svnit/agentic_repo_auditor/security/advisories/new)).
3. Describe the problem, the affected part (engine, CLI, website or deployment configuration), the
   steps to reproduce it, and the impact you expect.

This is a personal project maintained on a best-effort basis. You can expect an acknowledgement
within 7 days, and a fix or mitigation plan as soon as the issue is understood. Reporters are
credited in the advisory unless they prefer not to be.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

## Scope

In scope:

- the analysis engine and CLI (`auditor/`), for example a crafted repository or archive that
  escapes the ingest limits, reads files outside the upload, or makes the server request
  internal addresses;
- the website and API (`web/`): authentication, sessions, CSRF, access to other users' audits,
  handling of API keys;
- the Docker image, CI workflow and deployment configuration in this repository;
- the live demo at <https://agentic-repo-auditor.onrender.com>, tested with your own guest or
  test accounts only.

Out of scope:

- denial-of-service or load testing against the live demo, and social engineering;
- issues the auditor *reports* in other people's code (report those to that project);
- vulnerabilities in third-party dependencies that are already public upstream (Dependabot
  tracks those);
- the deliberate limits of free tiers (rate limits, daily quotas, sleeping instances).

## How the project protects itself

The [security model](README.md#security-model) and the threat model in
[docs/DESIGN.md](docs/DESIGN.md#6-securing-the-auditor-itself) describe the protections in place.
Dependencies are locked with hashes and updated by Dependabot, and every push is audited by the
project's own engine in CI.
