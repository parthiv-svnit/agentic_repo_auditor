# AgenticRepo-Auditor 🛡️

[![CI](https://github.com/parthiv-svnit/agentic_repo_auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/parthiv-svnit/agentic_repo_auditor/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/web-FastAPI-009688.svg)](https://fastapi.tiangolo.com)
[![CrewAI](https://img.shields.io/badge/agents-CrewAI-orange.svg)](https://crewai.com)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-6f42c1.svg)](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)
[![Branch coverage ≥ 90%, enforced in CI](https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen.svg)](https://github.com/parthiv-svnit/agentic_repo_auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**AI code review that has to show its work.**

AgenticRepo-Auditor audits a code repository for security vulnerabilities and code-quality problems.
46 deterministic rules scan every file in seconds. A team of AI agents (CrewAI) then triages those
results and hunts for logic flaws that no rule can express. Finally, a **grounding verifier** rejects
every AI claim whose quoted code does not actually exist in the repository, so hallucinated findings
never reach the report.

It ships three ways:

- a **website** with sign-in, live progress and shareable reports;
- a **command-line tool**;
- a **GitHub Actions quality gate** that outputs SARIF for GitHub code scanning.

**🌐 Live site: <https://agentic-repo-auditor.onrender.com>**
([sample report](https://agentic-repo-auditor.onrender.com/r/sample), no sign-in needed). It runs on
Render's free plan, so the first visit after a quiet period can take about a minute to wake up.

![Landing page](docs/images/landing.png)

---

## Contents

- [Why this project exists](#why-this-project-exists)
- [Features](#features)
- [What a report looks like](#what-a-report-looks-like)
- [How it works](#how-it-works)
- [Tech stack](#tech-stack)
- [Getting started](#getting-started)
- [Using the website](#using-the-website)
- [Using the command line](#using-the-command-line)
- [Using it in CI (GitHub Actions)](#using-it-in-ci-github-actions)
- [AI providers and API keys](#ai-providers-and-api-keys)
- [Rule catalog](#rule-catalog)
- [REST API](#rest-api)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Deployment](#deployment)
- [Project structure](#project-structure)
- [Development and testing](#development-and-testing)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

---

## Why this project exists

There are two common ways to review code automatically, and both fail in a predictable way:

| Approach | Strength | Weakness |
|---|---|---|
| **Static analysis** (rules) | Fast, repeatable, never invents anything | Noisy, and blind to logic flaws such as a missing authorization check |
| **LLM review** ("send the code to a model") | Understands intent and finds logic bugs | Hallucinates: it reports code that does not exist |

Version 1 of this project was a plain LLM wrapper. Its own saved report claimed that `audit_crew.py`
used `pickle`; that file never imported it. Version 2 makes each approach check the other:

- the **rules** give the AI a grounded list of candidates to triage;
- the **AI** adds findings that rules cannot express, but only with quoted evidence;
- the **grounding verifier** throws away any claim whose evidence is not in the source;
- **trust boundaries in code** stop the AI from silencing serious rule findings or inventing critical ones.

The full reasoning, trade-offs and lessons learned are in [docs/DESIGN.md](docs/DESIGN.md).

## Features

### Analysis engine
- **46 deterministic rules**: Python AST rules with import-alias resolution, intra-function dataflow
  and constant propagation; secret detection from token formats plus Shannon entropy;
  JavaScript/TypeScript, Java and Go rules; Dockerfile and GitHub Actions checks; McCabe complexity.
- **Selective GitHub fetching**: downloads only auditable source files through the Git Trees API, so
  even very large repositories work (a 400 MB repository with 5 MB of code costs about 5 MB).
- **Deterministic scoring**: security and quality scores (0-100) with letter grades and a risk level,
  computed from verified findings only.
- **Exports**: Markdown, JSON and **SARIF 2.1.0**.
- **Inline suppressions** (`# auditor: ignore[rule-id]`) that a repository cannot abuse to hide
  problems: suppressed findings stay visible, and critical ones cannot be suppressed.

### AI review
- **Three CrewAI agents**: a Principal Architect (design and reliability), an AppSec Lead (triage
  plus new vulnerabilities) and an Audit Lead (executive summary and remediation plan).
- **Grounding verification**: every claim's quoted evidence is matched against the lines the model
  saw. Wrong line numbers are corrected, invented code is rejected, duplicates are merged.
- **Five providers**: Groq (free, default), Google Gemini, OpenRouter, OpenAI and Anthropic Claude,
  plus local Ollama from the CLI.
- **Built for free tiers**: token-budgeted context packing, a tokens-per-minute limiter, retries for
  rate limits, and graceful fallback to static-only results if the model fails.

### Website
- **Sign in** with email and password, a one-click guest account, or GitHub.
- **Audit** a public GitHub repository or an uploaded `.zip`, and watch every stage stream in live.
- **Bring your own API key** for any provider, with a "Get a key" link, a **Test key** button and an
  optional "remember on this device".
- **Interactive reports**: scores, an AI summary with clickable finding references, filterable
  findings with evidence and fixes, an **audit trail** showing what the AI saw and decided, and metrics.
- **Track progress**: each report compares itself with your previous audit of the same repository
  (new, fixed and unchanged findings, plus score changes).
- **Act on findings**: jump to the exact line on GitHub or open a pre-filled GitHub issue.
- **Share** a report as a public link, **embed a security badge** in a README, or **print/save as PDF**.
- Cancel or re-run audits, search and filter your history, and manage your account.

## What a report looks like

The [sample report](web/data/sample_report.json) is a real run of the full pipeline against a
deliberately vulnerable Flask shop. It can be regenerated with
[`scripts/build_sample_report.py`](scripts/build_sample_report.py).

![Sample report](docs/images/report.png)

In that run:

- **Static rules** found the pattern-level issues: a hard-coded AWS key, SQL injection, `pickle`,
  server-side template injection, `shell=True`, a GitHub Actions script injection, a container
  running as root, and more.
- **The agents** added flaws that no rule can express, each verified against the code: an admin
  endpoint with no authorization check, path traversal in an invoice download, SSRF in a webhook
  tester, and a brute-forceable login.
- **The trust boundary held**: the security agent argued that the GitHub Actions injection was
  harmless. It is not. Because the finding came from a high-confidence rule, it stayed open as
  *disputed* for a human to decide.

| Sign in: email, guest or GitHub | Pick a provider, bring your own key |
|---|---|
| ![Login](docs/images/login.png) | ![New audit](docs/images/new-audit.png) |
| **Live progress over Server-Sent Events** | **Audit trail: what the AI saw and decided** |
| ![Live progress](docs/images/progress.png) | ![Audit trail](docs/images/trail.png) |

## How it works

```mermaid
flowchart LR
    A["GitHub URL · .zip upload · local path (CLI)"] --> B["Ingest<br/>selective fetch, zip-slip and SSRF safe"]
    B --> C["Static analysis<br/>46 rules: AST, secrets, patterns, metrics"]
    C --> D["Context packer<br/>risk-ranked, token-budgeted,<br/>secrets redacted"]
    D --> E["Architect agent<br/>design & reliability"]
    D --> F["AppSec agent<br/>triage + new vulnerabilities"]
    E --> G["Grounding verifier<br/>quoted evidence must exist"]
    F --> G
    G --> H["Deterministic scoring"]
    C --> H
    H --> I["Audit-lead agent<br/>summary from verified findings only"]
    I --> J["Website · Markdown · JSON · SARIF"]
```

1. **Ingest.** For GitHub repositories, one Git Trees API call lists every path and size. The same
   filters used for local scans run on that metadata, and only auditable source files within a byte
   budget are downloaded, in parallel, over keep-alive connections, pinned to one commit. Uploads and
   local folders go through file-count and size limits and zip-slip protection.
2. **Static analysis** runs every rule over every file in seconds, fully offline.
3. **Context packing** ranks files by risk and fits the most important code into the model's token
   budget, including excerpts around each finding. Secrets are redacted and `.env` files are never sent.
4. **Agent review.** The Architect and AppSec agents give a verdict on each static candidate
   (confirm, dismiss or dispute) and look for authorization gaps, SSRF, path traversal and other
   logic flaws. Their output is validated against a schema.
5. **Grounding** checks each claim's quoted evidence against the exact lines the model saw. It fixes
   wrong line numbers, rejects invented code, and merges duplicates by issue class (CWE).
6. **Scoring** is a pure function of the verified findings. The Audit Lead writes the summary
   afterwards, so no unverified claim can reach it.

### Trust boundaries, enforced in code

| The AI may | The AI may not |
|---|---|
| Dismiss low-severity or heuristic findings as false positives | Silence a critical finding, or a high-severity finding from a high-confidence rule. It can only mark it *disputed* |
| Report new findings, with quoted evidence | Get a finding into the report without evidence that exists in the source |
| Write the executive summary from verified results | Reference invented finding IDs, or see unverified claims |
| Rate severity up to High | Create a Critical finding (reserved for deterministic evidence) |

Each of these rules exists because a live run produced exactly that failure. See
[Lessons from live runs](docs/DESIGN.md#lessons-from-live-runs).

## Tech stack

| Layer | Technology |
|---|---|
| Analysis engine | Python 3.11+, `ast`, Pydantic v2 (the static core has no other dependency) |
| AI agents | CrewAI, LiteLLM (Groq, Gemini, OpenRouter, OpenAI, Anthropic, Ollama) |
| Web backend | FastAPI, Uvicorn, Server-Sent Events, SQLite (WAL mode) |
| Front end | Vanilla JavaScript ES modules, HTML, CSS: no framework, no build step |
| Auth | scrypt password hashing, server-side sessions, GitHub OAuth |
| Output | Markdown, JSON, SARIF 2.1.0, SVG badges |
| Quality | pytest (251 tests, over 90% branch coverage), Ruff (including bandit and McCabe rules), self-audit in CI |
| Deployment | Docker (non-root, multi-stage), Render blueprint, GitHub Actions |

## Getting started

### Prerequisites

- **Python 3.11 or newer**
- **git**
- *Optional:* a free **Groq API key** from <https://console.groq.com/keys> for AI reviews. Static
  analysis needs no key at all.

### Install and run locally

With [uv](https://docs.astral.sh/uv/getting-started/installation/) (recommended: installs the exact
locked versions):

```bash
git clone https://github.com/parthiv-svnit/agentic_repo_auditor.git
cd agentic_repo_auditor
uv sync --extra web             # creates .venv from uv.lock
cp .env.example .env            # Windows: copy .env.example .env; then paste your GROQ_API_KEY
uv run uvicorn web.main:create_app --factory --reload
```

With plain pip (compatible versions rather than the exact lock):

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -e ".[web]"
uvicorn web.main:create_app --factory --reload
```

Open <http://localhost:8000>.

### Configure `.env`

Only one value matters for local use:

```ini
GROQ_API_KEY=gsk_your_key_here
```

Without it, everything still works except AI reviews on the shared key. Users can always paste their
own key on the **New audit** page. Every other setting is optional and listed under
[Configuration](#configuration).

## Using the website

1. Open the site and click **Audit a repository**.
2. Sign in: **Continue as guest** (one click), create an account with email and password, or use
   **Continue with GitHub** (if configured). A guest account can later be saved as a full account
   without losing its audits.
3. On **New audit**, either paste a public GitHub URL (for example
   `https://github.com/pallets/itsdangerous`) or switch to **Upload .zip**.
4. Choose whether to include the **AI agent review**:
   - **Off**: static analysis only, finished in seconds.
   - **On**: pick a provider. Groq works with the shared free key. For any other provider, paste your
     own key (use **Get a key** to create one, then **Test key** to check it).
5. Click **Start audit** and watch each stage live. You can **cancel** at any time.
6. Read the report:
   - scores, risk level and the AI-written summary (click a finding ID to jump to it);
   - the **Findings** tab: filter by severity, category or source, then expand a finding for its
     evidence, recommendation, suggested fix, **View on GitHub** and **Open issue**;
   - the **Audit trail** tab: which files the AI read, and which claims were verified, rejected or
     disputed, and why;
   - the **Metrics** tab: file, line and complexity statistics.
7. Share it: **Share** makes a public link, **Badge** copies README badge markdown, and the export
   buttons download **MD**, **JSON**, **SARIF** or a **PDF**.
8. Fix things and **Run again**: the new report shows what changed since the previous one.

## Using the command line

The CLI uses the same engine as the website.

```bash
python -m auditor scan .                                   # static only: offline, seconds
python -m auditor scan . --llm                             # add the AI agents (uses GROQ_API_KEY)
python -m auditor scan . --llm --provider anthropic        # or gemini, openrouter, openai, ollama
python -m auditor scan https://github.com/owner/repo --llm --format md -o report.md
python -m auditor scan project.zip --format json -o report.json
python -m auditor scan . --format sarif -o audit.sarif --fail-on high   # CI gate
```

| Option | Meaning |
|---|---|
| `target` | A folder, a file, a `.zip`, or `https://github.com/owner/repo` |
| `--llm` | Add the multi-agent AI review (needs an API key, except for Ollama) |
| `--provider` | `groq` (default), `gemini`, `openrouter`, `openai`, `anthropic` or `ollama` |
| `--model` | Override the provider's default model |
| `--budget` | Tokens of code sent to each review agent |
| `--format` | `md` (default), `json` or `sarif` |
| `-o`, `--output` | Write the report to a file instead of stdout |
| `--fail-on` | Exit with status 1 if an open finding is at least this severe (`critical`, `high`, `medium`, `low`, `info`, `none`) |
| `-q`, `--quiet` | No progress output |
| `--no-suppress` | Ignore `auditor: ignore` comments and report every finding |

Exit codes: `0` passed, `1` findings at or above `--fail-on`, `2` invalid input or configuration.

### Suppressing a finding

When a finding is a deliberate, reviewed choice, mark it in the code with a comment, in any comment
syntax (`#`, `//`, `/* */`, `<!-- -->`):

```python
digest = hashlib.md5(data).hexdigest()  # auditor: ignore[py.weak-hash] cache key, not security

# auditor: ignore[py.subprocess-shell, py.os-command]
subprocess.run(FIXED_COMMAND, shell=True)

legacy_call()  # auditor: ignore   (no list: every rule on this line)
```

- The comment applies to its own line, or to the next line when it is on a line of its own.
- Rule IDs come from the [rule catalog](#rule-catalog) and accept `*` wildcards (`secret.*`).
- Suppressed findings leave the scores, the `--fail-on` gate and SARIF, but they **stay listed in
  the report** (in the Audit trail tab on the website), so a repository cannot quietly hide
  problems from someone auditing it.
- **Critical findings cannot be suppressed.** Use `--no-suppress` to ignore every comment.

## Using it in CI (GitHub Actions)

The static engine needs only Pydantic, so the gate installs in seconds:

```yaml
- run: pip install pydantic
- run: python -m auditor scan . --format sarif -o audit.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with: { sarif_file: audit.sarif }
```

Findings then appear in the repository's **Security → Code scanning** tab and as annotations on pull
requests. This repository audits itself on every push in exactly this way
([ci.yml](.github/workflows/ci.yml)).

## AI providers and API keys

| Provider | Get a key | Cost | Default model |
|---|---|---|---|
| Groq (default) | <https://console.groq.com/keys> | Free tier | `groq/openai/gpt-oss-120b` |
| Google Gemini | <https://aistudio.google.com/apikey> | Free tier | `gemini/gemini-2.5-flash` |
| OpenRouter | <https://openrouter.ai/keys> | Free models available | `openrouter/meta-llama/llama-3.3-70b-instruct:free` |
| OpenAI | <https://platform.openai.com/api-keys> | Paid | `gpt-4.1-mini` |
| Anthropic Claude | <https://console.anthropic.com/settings/keys> | Paid | `anthropic/claude-sonnet-5-5` |
| Ollama (CLI only) | None, runs locally: <https://ollama.com/download> | Free | `ollama/llama3.2` |

- **On the website**, pick a provider on the **New audit** page and paste the key.
- **On the command line**, put the key in `.env` under the variable shown in
  [`.env.example`](.env.example) (`GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`,
  `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`).

How keys are handled on the website:

- A key is sent only with the audit that uses it, kept in memory for that audit, and never written to
  the database or logs.
- "Remember this key on this device" is opt-in and stores the key only in your browser. You can
  forget saved keys on the **Account** page.
- Audits on your own key do not use the shared daily AI quota.

## Rule catalog

<details>
<summary><strong>All 46 rules</strong> (click to expand)</summary>

**Python (AST-based, 16 rules)**

| Rule | Detects | Severity | CWE |
|---|---|---|---|
| `py.eval-exec` | `eval` / `exec` on dynamic input | High | CWE-95 |
| `py.insecure-deserialization` | `pickle`, `marshal`, `shelve`-style loaders that execute embedded code | High | CWE-502 |
| `py.yaml-unsafe-load` | `yaml.load` without a safe loader | High | CWE-502 |
| `py.os-command` | `os.system`, `os.popen` and similar | High | CWE-78 |
| `py.subprocess-shell` | `subprocess` with `shell=True` | High | CWE-78 |
| `py.sql-injection` | SQL built with f-strings, `%` or `+`, traced through variables | High | CWE-89 |
| `py.ssti` | Templates rendered from user-controlled strings | High | CWE-1336 |
| `py.jwt-no-verify` | JWT decoded without signature verification | High | CWE-347 |
| `py.tls-verify-disabled` | `verify=False` and unverified SSL contexts | Medium | CWE-295 |
| `py.streamlit-unsafe-html` | Runtime values in HTML rendered with Streamlit's `unsafe_allow_html=True` | Medium | CWE-79 |
| `py.debug-enabled` | Running with `debug=True` | Medium | CWE-489 |
| `py.insecure-tempfile` | `tempfile.mktemp` | Medium | CWE-377 |
| `py.weak-hash` | MD5 / SHA-1 used for security | Low | CWE-327 |
| `py.swallowed-exception` | Exception handlers that silently discard the error | Low | CWE-390 |
| `py.bare-except` | Bare `except:` clause | Low | CWE-396 |
| `py.mutable-default` | Mutable default arguments | Low | |

**Secrets (format + entropy, 12 rules)**

`secret.private-key`, `secret.aws-access-key`, `secret.github-token`, `secret.stripe-live-key`,
`secret.groq-api-key`, `secret.anthropic-api-key`, `secret.openai-api-key`, `secret.google-api-key`,
`secret.slack-token`, `secret.jwt`, `secret.url-credentials`, `secret.hardcoded-credential`.
Placeholders such as `your-api-key` are ignored, and generic matches inside test code are downgraded to Low
as likely fixtures, to keep false positives low.

**Other languages, containers and CI (15 rules)**

| Rule | Detects |
|---|---|
| `js.eval` | Dynamic code evaluation in JavaScript/TypeScript |
| `js.html-injection` | Unsanitised HTML sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `v-html`) |
| `js.react-dangerous-html` | `dangerouslySetInnerHTML` |
| `js.command-injection` | Shell commands built from strings (`child_process`) |
| `sql.string-built` | SQL concatenated with runtime values in non-Python code |
| `go.sql-sprintf` | SQL built with `fmt.Sprintf` |
| `tls.verify-disabled` | TLS verification disabled in JS, Java or Go |
| `java.command-exec` | `Runtime.getRuntime().exec(...)` |
| `java.deserialization` | Java native deserialization (`ObjectInputStream`) |
| `crypto.weak-hash` | MD5 / SHA-1 in JS, Java or Go |
| `supply-chain.curl-pipe-shell` | Remote scripts piped to a shell (`curl ... \| sh`) |
| `docker.secret-in-env` | Secrets baked into an image with `ENV` / `ARG` |
| `docker.runs-as-root` | Final image stage never switches to a non-root `USER` |
| `gha.script-injection` | Untrusted GitHub event data expanded inside `run:` |
| `gha.unpinned-action` | Third-party actions referenced by a moving branch instead of a tag or commit SHA |

**Quality (3 rules)**

`quality.complex-function` (McCabe complexity), `quality.large-module`, `quality.syntax-error`.

</details>

The AI agents add findings beyond this catalog (for example, a missing authorization check); those
are labelled **AI** in the report and are always backed by verified evidence.

## REST API

Interactive documentation is served at **`/api/docs`** (OpenAPI). The main endpoints:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/auth/register` · `/auth/login` · `/auth/guest` · `/auth/logout` | Email, password and guest sign-in |
| `GET` | `/auth/github/login` | Start GitHub sign-in |
| `GET` | `/api/me` | Current user, enabled features and quotas |
| `GET` | `/api/providers` | AI providers, key links and default models |
| `POST` | `/api/providers/test` | Check an API key (rate-limited) |
| `POST` | `/api/audits` | Start an audit of a GitHub URL |
| `POST` | `/api/audits/upload` | Start an audit of an uploaded `.zip` |
| `GET` | `/api/audits` | Your audit history |
| `GET` | `/api/audits/{id}` | Status, report and comparison with the previous audit |
| `GET` | `/api/audits/{id}/events` | Live progress (Server-Sent Events) |
| `POST` | `/api/audits/{id}/cancel` | Cancel a queued or running audit |
| `PATCH` · `DELETE` | `/api/audits/{id}` | Make a report public or private · delete it |
| `GET` | `/api/reports/{id}` | A shared report |
| `GET` | `/api/reports/{id}/export?format=md\|json\|sarif` | Download a report |
| `GET` | `/api/reports/{id}/badge.svg` | Security-score badge for a public report |
| `GET` | `/healthz` | Health check |

Example: start a static-only audit from a script, reusing a session cookie.

```bash
curl -X POST https://<your-site>/api/audits \
  -H "Content-Type: application/json" -H "Origin: https://<your-site>" \
  -b "ara_session=<token>" \
  -d '{"github_url": "https://github.com/pallets/itsdangerous", "ai": false}'
```

## Configuration

All settings are environment variables. For local development, put them in `.env`.

| Variable | Default | Purpose |
|---|---|---|
| `GROQ_API_KEY` | (none) | Shared key for free AI reviews |
| `GROQ_MODEL` | `groq/openai/gpt-oss-120b` | Model used with the shared key |
| `PUBLIC_URL` | (none) | Public site URL: enables secure cookies, HSTS and GitHub sign-in redirects |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | (none) | Enables "Continue with GitHub" |
| `GITHUB_TOKEN` | (none) | GitHub API token for guests and email users; **required on shared hosts such as Render** |
| `AUDITOR_DAILY_AUDITS` | `20` | Audits per user per 24 hours |
| `AUDITOR_DAILY_AI_AUDITS` | `5` | AI audits per user per 24 hours on the shared key |
| `AUDITOR_GLOBAL_DAILY_AI_AUDITS` | `150` | AI audits per 24 hours on the shared key, across all users |
| `AUDITOR_MAX_WORKERS` | `2` | Audits that run at the same time (use `1` on 512 MB hosts) |
| `AUDITOR_MAX_UPLOAD_MB` | `20` | Maximum `.zip` upload size |
| `AUDITOR_DB_PATH` | `data/auditor.db` | SQLite database file |

The complete list, including sign-in switches and abuse limits, is in
[docs/DEPLOY.md](docs/DEPLOY.md#all-settings).

## Security model

A security tool has to be secure itself. Main protections:

| Area | Protection |
|---|---|
| Browser | Strict Content-Security-Policy with no inline scripts, `frame-ancestors 'none'`, HSTS when served over HTTPS; the front end never uses `innerHTML` |
| CSRF | Every state-changing request must carry a matching `Origin` header |
| Sessions | Random tokens; only their SHA-256 hashes are stored. Cookies are `HttpOnly`, `SameSite=Lax` and `Secure` over HTTPS |
| Passwords | scrypt hashing; a dummy check for unknown emails so response time does not reveal which accounts exist; 5 failed attempts per email and per IP per 15 minutes |
| GitHub sign-in | OAuth `state` check; requests **no** scopes |
| Uploads | Size and file-count limits, zip-slip protection |
| Fetching | GitHub-only host allow-list (including redirects), commit pinning, byte budgets |
| Model choice | Model names must keep their provider's prefix, so a user cannot point the server at its own network (SSRF); Ollama is CLI-only |
| API keys | Never stored on the server; key tests require sign-in and are limited to 10 per hour |
| Data sent to AI | Secrets are redacted and `.env` files are never sent |
| Abuse | Per-user and global quotas, a bounded job queue, per-IP sign-up limits |
| Container | Non-root user; the image copies an explicit file allow-list, so `.env` can never be baked in |
| Supply chain | Dependencies locked with SHA-256 hashes and installed with `--require-hashes`; base image pinned by digest; Dependabot updates all three monthly and raises security fixes at once; the project audits itself in CI and must pass `--fail-on high` |

The threat model is in [docs/DESIGN.md](docs/DESIGN.md#6-securing-the-auditor-itself).

## Deployment

The app is a single Docker container. The quickest free option is **Render**:

1. Push the repository to GitHub.
2. On [render.com](https://render.com), choose **New → Blueprint** and select the repository.
   Render reads [`render.yaml`](render.yaml).
3. Set `GROQ_API_KEY` and `GITHUB_TOKEN` when asked (a
   [fine-grained token](https://github.com/settings/personal-access-tokens/new) with read-only
   access to public repositories), and leave the rest empty.
4. After the first deploy, set `PUBLIC_URL` to the service URL and redeploy.
5. *Optional:* create a GitHub OAuth App and set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

Or run it on any Docker host:

```bash
docker build -t agentic-repo-auditor .
docker run -d -p 8000:8000 -e GROQ_API_KEY=gsk_... -e PUBLIC_URL=https://auditor.example.com \
  -v auditor-data:/data agentic-repo-auditor
```

[docs/DEPLOY.md](docs/DEPLOY.md) has the full guide: Render free-plan limits, Docker hosts, Hugging
Face Spaces, GitHub OAuth setup, every setting, and troubleshooting.

## Project structure

```text
auditor/                    # the analysis engine (CrewAI is imported only in crew.py)
├── models.py               # findings, severities, report schema, fingerprints
├── ingest.py               # local folders, uploads, zips: limits, zip-slip protection
├── github.py               # selective GitHub fetch: Trees API, budgets, keep-alive, retries
├── analyzers/              # secrets.py · python_rules.py · patterns.py · complexity.py
├── context.py              # risk ranking and token-budget packing
├── llm.py                  # provider registry, key and model validation
├── ratelimit.py            # sliding-window tokens-per-minute limiter, retry policy
├── review.py · crew.py     # agent schemas and prompts · CrewAI agents with schema guardrails
├── grounding.py            # evidence verification, issue-class dedup, triage policy
├── scoring.py              # deterministic scores, grades and risk level
├── pipeline.py             # orchestrates the stages, progress, cancellation
├── report.py · sarif.py    # Markdown and SARIF 2.1.0 output
├── compare.py · history.py # audit-to-audit comparison · local CLI history
└── cli.py                  # python -m auditor scan ...
web/                        # the website
├── main.py                 # app factory, pages, static files, health check
├── api.py · auth.py        # REST API · sign-in, sessions, account management
├── jobs.py · db.py         # background audit queue · SQLite store and migrations
├── passwords.py            # scrypt hashing, password and email rules
├── security.py             # CSP, security headers, CSRF origin check
├── badge.py · config.py    # SVG badge · settings from environment variables
├── data/sample_report.json # the sample report shown on the site
└── static/                 # HTML, CSS and ES-module JavaScript (no build step)
tests/                      # 251 tests: analyzers, GitHub fetch, grounding, web API, auth
scripts/                    # build_sample_report.py
docs/                       # DESIGN.md · DEPLOY.md · screenshots
```

## Development and testing

```bash
uv sync --extra web                               # runtime + dev tools, exactly as locked
uv run ruff check .                               # lint, including bandit security (S) and complexity (C90) rules
uv run pytest                                     # 251 tests, no network or API keys needed
uv run pytest --cov                               # with branch coverage (CI fails below 90%)
uv run python -m auditor scan . --fail-on high    # the project must pass its own audit
```

**Dependencies are locked.** `pyproject.toml` lists the direct dependencies (the static core needs
only pydantic; the `llm` and `web` extras add CrewAI and FastAPI; the `dev` group adds the test
tools). `uv.lock` pins every package, including transitive ones, with SHA-256 hashes, for every
platform and Python 3.11+. CI installs with `uv sync --locked`, which fails if the lock is out of
date, and the Docker build installs the exported lock with `pip --require-hashes`, so production
gets exactly the tested versions. To change a dependency, edit `pyproject.toml` and run `uv lock`.
Dependabot proposes updates to the lock, the GitHub Actions and the Docker images every month, and
security fixes as soon as an advisory is published.

The test suite covers every analyzer, the GitHub fetcher (with mocked HTTP), context packing,
grounding and trust boundaries, scoring, every report format, provider validation, the rate limiter,
the full pipeline with a fake reviewer, and the web API: sign-in, throttling, CSRF, quotas, own keys,
cancellation, comparison, sharing and badges. CI runs it on Python 3.11 and 3.13 with **branch
coverage** (over 90%) and fails if it drops below 90%, so the coverage badge above holds for every
green build of `main`; the exact figure for each run is in its job summary.

## Limitations and roadmap

**Current limitations**

- Dataflow analysis stays inside one function; cross-file taint tracking is left to the agents.
- Non-Python languages use focused regex rules, not full parsers.
- AI output varies between runs. Grounding guarantees that reported AI findings point at real code,
  not that the review is complete.
- Job state lives in one process, so the web app runs as a single instance (see
  [DESIGN.md](docs/DESIGN.md#11-the-web-application) for how it would scale out).

**Ideas for the future**

- Cross-file taint analysis for Python.
- Tree-sitter parsers for JavaScript, Java and Go.
- A GitHub App that comments on pull requests.
- Postgres and a Redis-backed job queue for horizontal scaling.

## Troubleshooting

| Problem | Fix |
|---|---|
| "No Groq key available: running static analysis only" | Set `GROQ_API_KEY`, or paste your own key on the New audit page |
| "Groq rejected this API key" (or another provider) | Create a new key with the **Get a key** link and use **Test key** |
| A provider rate-limit or daily-limit message | Free tiers have per-minute and per-day limits; wait, or use your own key or another provider |
| "GitHub API rate limit reached" | Set `GITHUB_TOKEN` on the server (essential on Render), or sign in with GitHub |
| "You already have an audit in progress" | Each user runs one audit at a time; wait for it to finish or cancel it |
| The deployed site takes a minute to load | Render's free plan sleeps after 15 idle minutes; the first request wakes it |

More deployment issues are covered in [docs/DEPLOY.md](docs/DEPLOY.md#troubleshooting).

## Contributing

1. Fork the repository and create a branch.
2. Make your change, with tests.
3. Run `ruff check .`, `pytest` and `python -m auditor scan . --fail-on high`.
4. Open a pull request describing the change.

New rules go in `auditor/analyzers/`, with a positive and a negative test case in `tests/`.

Found a security problem? Please report it privately as described in [SECURITY.md](SECURITY.md)
rather than opening an issue.

## License

[MIT](LICENSE) © Parthiv Dave
