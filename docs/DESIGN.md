# Design notes

This document explains *why* AgenticRepo-Auditor is built the way it is: the problems with the first
version, the decisions behind the current architecture, what live runs against a real LLM revealed,
and the trade-offs that remain.

- [1. Problem](#1-problem)
- [2. What was wrong with v1](#2-what-was-wrong-with-v1)
- [3. Architecture](#3-architecture)
- [4. Key decisions and trade-offs](#4-key-decisions-and-trade-offs)
- [5. Lessons from live runs](#lessons-from-live-runs)
- [6. Securing the auditor itself](#6-securing-the-auditor-itself)
- [7. Testing strategy](#7-testing-strategy)
- [8. Complexity](#8-complexity)
- [9. Limitations and future work](#9-limitations-and-future-work)
- [10. Design FAQ](#10-design-faq)
- [11. The web application](#11-the-web-application)

---

## 1. Problem

Automated code review has two failure modes:

| Approach | Strength | Weakness |
|---|---|---|
| Static analysis (rules) | Fast, deterministic, covers every file, precise locations | Noisy; blind to intent, authorization and business logic |
| LLM review | Understands intent, finds logic flaws, explains fixes | Hallucinates files, lines and code; non-deterministic; limited context window |

The goal: get the LLM's insight **without** trusting anything it says that cannot be checked, and
produce output that engineers and CI systems can act on (exact locations, stable scores, SARIF).

## 2. What was wrong with v1

v1 sent raw source code to an LLM through two CrewAI agents and rendered whatever came back. An
audit of v1 (partly done *with* v2) found:

| Issue | Impact | v2 fix |
|---|---|---|
| Saved report claimed `audit_crew.py` used `pickle`; it never did | Users chase invented vulnerabilities | Grounding verifier: claims must quote code that exists |
| Risk banner chose "CRITICAL" if the prose contained "VULNERABILITY" | Every audit came out critical | Scores computed from structured findings |
| Directory scanner included `.env` in the prompt | The user's API key was sent to the LLM provider | Secrets redacted before sending; env files never sent |
| Sidebar wrote API keys into `os.environ` | On a shared server, one user's key is used for everyone | Keys passed explicitly per run; never stored globally |
| Password field pre-filled with the server's key | Any visitor could read it with dev tools | Server key used server-side only |
| File names injected into `unsafe_allow_html` | Stored XSS via a crafted file name | Untrusted text rendered as text; HTML only from constants |
| Provider dropdown ignored; first key in the env won | Wrong provider and billing | Explicit `ProviderConfig` |
| Full code sent twice, uncapped (up to ~160K chars) | Exceeded Groq's tokens-per-minute limit; directory audits failed | Risk-ranked token budget plus a rate limiter |
| `COPY . .` with no `.dockerignore`, running as root | `.env` baked into the image | Explicit copy allow-list, non-root user, health check |
| Whole-repository zip download capped at 50 MB | Many real repositories could not be audited at all | Selective fetch: tree listing, metadata filters, byte budget, parallel keep-alive downloads |
| CI only ran `pip install`; no tests | Regressions undetected | 180+ tests, lint with complexity and security rules, self-audit gate |

## 3. Architecture

```text
            ┌────────────┐   ┌─────────────┐   ┌────────────┐
 target ──▶ │  ingest    │──▶│  analyzers  │──▶│  context   │──┐
            └────────────┘   └─────────────┘   └────────────┘  │ (only if a provider is configured)
                                    │                           ▼
                                    │              ┌────────────────────────┐
                                    │              │ crew (Reviewer impl.)  │  architect + AppSec
                                    │              └────────────────────────┘
                                    │                           │ claims + triage verdicts
                                    ▼                           ▼
                             ┌────────────┐            ┌────────────────┐
                             │  scoring   │◀───────────│   grounding    │
                             └────────────┘            └────────────────┘
                                    │
                                    ▼   audit lead writes the summary from verified findings
                   report.py · sarif.py · history.py · app.py · cli.py
```

**Dependency rule:** each module depends only on modules above it. `models.py` (Pydantic) is the
shared vocabulary, and everything that crosses a boundary is a model, so a finished report is plain
JSON. Only `crew.py` imports CrewAI, and `pipeline.py` imports it lazily, so static scans start in
milliseconds instead of the ~15s CrewAI takes to import.

**`Reviewer` protocol:** the pipeline depends on an interface (`review()` and `summarize()`), not on
CrewAI. Tests inject a scripted `FakeReviewer` that returns real, hallucinated and duplicate claims,
so the whole hybrid pipeline is tested offline and deterministically.

**Null object:** static-only mode uses `_StaticOnly`, a stand-in with the same interface as the LLM
stage, so `run_audit` has no `if llm:` branches.

## 4. Key decisions and trade-offs

### 4.1 AST rules instead of regex for Python

The parser knows that `from subprocess import run as sh; sh(cmd, shell=True)` is `subprocess.run`
with `shell=True`, and whether an argument is a constant or a runtime-built string. A light
intra-function dataflow step records assignments, so a variable resolves to what was assigned to it:

```python
q = "SELECT * FROM t"
q += f" WHERE id = {uid}"   # recorded as q = q + f"..."
cur.execute(q)              # flagged: string building that contains SQL keywords
```

Constant commands (`subprocess.run("ls", shell=True)`) are downgraded to LOW instead of being reported
as command injection. On top of that, **constant propagation** decides whether interpolated values
can carry input: a value is constant only if every assignment that can reach it is built from literals
(through `+`, f-strings and `x if c else y`). Function parameters and call results never are, so
`f"SELECT {COLUMNS} FROM t"` with a module constant is fine, while `f"SELECT * FROM {table}"` with a
parameter is still flagged. That precision is why the rules are a trustworthy base for the agents.
*Trade-off:* no cross-function or cross-file taint. That is the LLM's job, and its claims are grounded.

### 4.2 Secret detection: formats plus entropy

Provider token formats (AWS, GitHub, Groq, OpenAI, Stripe, ...) are high precision. Generic
`password = "..."` assignments are kept only if the value is not a placeholder and has enough Shannon
entropy (`H = -Σ p·log2 p` over characters; random tokens score about 4.5–6 bits per character,
placeholders like `xxxxxxxx` score 0). Context changes severity:
- a key in a git-ignored `.env` is LOW (the correct local pattern);
- the same key in `.env.example` keeps its full severity, because templates get committed;
- generic matches in tests are LOW (usually fixtures), but provider formats in tests are not.

### 4.3 Packing code into a token budget

Groq's free tier allows 8,000 tokens per minute, so the agents cannot read a whole repository. Files
are ranked by risk: findings weighted by severity, complexity, security-sensitive paths (`auth`, `db`,
`upload`, ...), and code over docs, with tests down-weighted. They are then packed greedily. A file
that does not fit contributes **excerpts**, ±12 lines around each finding with merged windows,
instead of being dropped. This is a greedy approximation of a knapsack problem. Optimal packing
isn't worth the complexity, because ranking matters far more than the last few percent of budget.

Tokens are estimated as `chars / 3.5`, deliberately conservative and tokenizer-agnostic (each
provider uses a different tokenizer).

Every listing is line-numbered so agents can cite exact lines, and the packer records exactly which
lines were shown. The grounding step uses that record.

### 4.4 Grounding: how hallucinations are rejected

Each agent finding must include `file`, `line` and `evidence` (a verbatim line of code). The verifier:

1. resolves the path (tolerating `./`, backslashes and unique suffixes) and rejects files the model
   never saw;
2. looks for the evidence near the cited line (±3): an exact normalised match, a substring match if
   the quote is at least 8 characters, or a fuzzy match (difflib ratio ≥ 0.85, for quote-style changes);
3. otherwise accepts an exact match elsewhere in the shown code and **corrects the line number**
   (models often miscount);
4. otherwise rejects the claim. It is kept in an appendix with the reason, but excluded from scores,
   the summary and SARIF.

Thresholds were chosen to accept reformatting (whitespace, quote style, copied `42 |` margins)
while making it impossible to "verify" a claim with a short fragment like `name` or with invented
code. A regression test reproduces v1's pickle hallucination.

### 4.5 Deduplication by issue class

Static rules and both agents often report the same bug. A duplicate means the **same file, within
±2 lines, and the same issue class**. The class is the CWE plus classes inferred from keywords
("debug" maps to CWE-489, so CWE-215 and CWE-489 for the same debug-mode issue merge). If no class
can be determined, the claim is kept: dropping a real finding is worse than showing a duplicate.

### 4.6 Structured output via guardrails

CrewAI's `output_pydantic` was replaced with a **schema guardrail**: a function that validates the
answer against the Pydantic model and, on failure, makes CrewAI re-prompt the agent with the
validation error (one self-correction attempt). Reasons:
- CrewAI's fallback converter spends extra, hidden LLM calls, which is expensive on an 8K
  tokens-per-minute budget;
- in CrewAI 0.193, the version the project started on, that converter crashed on `str | None`
  fields, and a guardrail keeps the output contract independent of such converter changes;
- schemas are forgiving (`"High"` becomes `high`, `"12-15"` becomes `12`, `"false positive"` becomes
  `false_positive`, oversized lists are truncated), so near-misses are normalised instead of retried.

### 4.7 Deterministic scoring

```
penalty = Σ severity_weight × confidence_factor        (open findings only)
score   = 100 · exp(−penalty / scale)
```

The exponential saturates: scores stay in 0–100 without clamping, the first serious issues move the
score the most, and a tail of low-severity noise cannot dominate. The quality scale grows with
√KLOC, so large codebases are not punished for being large. Security is not normalised: one
exploitable bug is equally serious in any size of repository. Calibration: one critical gives 61,
one high 82, one medium 92.

### 4.8 Rate limiting: proactive and reactive

- **Proactive:** a sliding-window limiter (a deque of `(timestamp, tokens)`) delays a request until the
  last 60 seconds of usage plus this request fit the quota. It is shared per (provider, hashed key), so
  concurrent audits with the same key share one budget.
- **Reactive:** a 429 is retried after the delay the provider asks for (`try again in 7.66s`, `1m2s`,
  `450ms`). Waits over 90s mean a daily quota is exhausted, so the call fails fast. Transient
  5xx and connection errors back off exponentially (2s, 4s, 8s).
- Clock and sleep are injected, so the timing logic is unit-tested without waiting.
- Both live in `PacedLLM`, a subclass of CrewAI's `LLM`. Since CrewAI 1.x, `LLM(...)` is a factory
  that returns its own native SDK client for `openai/`, `anthropic/` and `gemini/` models: a
  different class, which would silently drop the pacing and retries (and need SDKs the project does
  not install). `PacedLLM` reports no native provider, so every model stays on LiteLLM, and a
  parametrized test checks this for each provider. The upgrade's full test suite passed without it;
  only probing every provider found the gap.

### 4.9 Graceful degradation

Every LLM step is optional. If the review fails, the report contains the full static results plus a
secret-free error message. If only the summary fails, a deterministic summary is generated. A
partial audit is more useful than an exception.

### 4.10 Inline suppressions without a loophole

`# auditor: ignore[rule-id]` on a line (or on a comment line just above it) silences a finding,
like Bandit's `# nosec` or Semgrep's `nosemgrep`. Every real scanner needs this, or teams stop
reading its output.

The catch is the same one as with the agents: the audited code writes these comments, so a
repository could hide its own problems from someone auditing it. The design treats suppressions
as a claim, not a command:

- suppressed findings stay in the report (status `suppressed`, with the comment as the
  justification) and leave only the scores, the CI gate and SARIF;
- CRITICAL findings cannot be suppressed at all;
- `--no-suppress` ignores every comment, like Bandit's `--ignore-nosec`;
- suppressed static findings are never sent to the agents, saving tokens;
- the comment is excluded from the fingerprint, so suppressing a finding keeps its identity
  and the comparison with the previous audit does not count it as "fixed".

## Lessons from live runs

These came from running the pipeline against Groq during development. Each one changed the design.

1. **The default model disappeared.** Groq retired `llama-3.3-70b-versatile` (v1's hard-coded model).
   The default is now `openai/gpt-oss-120b`. Its real limits were read from the `x-ratelimit-*`
   response headers (8,000 tokens per minute, 1,000 requests per day) rather than assumed, and the
   limiter is configured from them.
2. **Reasoning models can spend the whole budget thinking.** With a 2,500-token output cap,
   `gpt-oss-120b` at default effort used 1,947 tokens on hidden reasoning and the JSON answer was
   truncated (`finish_reason=length`). At `reasoning_effort="low"` it used 475 and completed. LiteLLM
   1.74 does not know Groq supports that parameter and CrewAI enables `drop_params`, which would have
   *silently* removed it, so it is now passed explicitly via `allowed_openai_params`.
3. **The triage agent dismissed a real vulnerability.** It called a GitHub Actions script injection
   (`echo "${{ github.event.issue.title }}"`) a false positive because "the echoed title is not
   executed". It is: the expression is substituted into the script before the shell runs. Policy
   since then: an LLM can *dispute* a critical finding, or a high-severity finding from a
   high-confidence rule, but cannot close it.
4. **Prompts are suggestions; invariants belong in code.** Told explicitly not to report security
   issues, the architect agent still re-reported them as "quality" findings, which doubled the
   finding count and dragged the quality score to 32/100 (98 once deduplicated). Cross-category
   dedup in code fixed it; the prompt alone did not.
5. **Location alone is not identity.** The first dedup version (same file, ±2 lines) also merged an
   SSRF with a disabled-TLS finding on the same line. Dedup now also requires the same issue class.
6. **Networks fail.** A connection reset (`WinError 10054`) aborted a review; transient errors are
   now retried with backoff.
7. **Agents do add value when grounded.** On the seeded demo repository, the agents found an admin
   endpoint with no authorization check, path traversal, SSRF and a brute-forceable login, none of
   which a static rule detects, all verified against the source. Runs vary: one run also caught an
   unauthenticated order lookup (IDOR) that the next missed, which is why grounding promises
   *correctness* of what is reported, never completeness.
8. **The same false dismissal, reproduced.** In the sample-report runs the security agent again argued
   the GitHub Actions injection was harmless ("only written to a file"). The policy from lesson 3 kept
   it open as *disputed*, so the failure is now visible in the public sample instead of silently fixed.
9. **Big repositories broke the archive download.** The website's first users hit "archive size
   exceeded" on real projects. The fix was not a bigger limit but fetching differently (section 11).
   Measured from a high-latency connection, `psf/requests` went from 23s to 7s once TLS connections
   were reused, and Streamlit's monorepo (hundreds of MB as an archive) now costs 12.9 MB of downloads.
10. **The tool's own gate caught its author.** The self-audit failed CI on the new web code:
    f-string SQL built only from constants, and `fetch(..., {credentials: "same-origin"})` read as a
    hard-coded credential. Both were false positives. Instead of suppressing them, the analyzer
    gained constant propagation and a narrower secret-name list, each with a regression test.
11. **Type stubs are not code.** On a real library, every `@typing.overload` signature with many
    parameters was reported as a complex function; overload stubs are now skipped.
12. **A ternary looks like an assignment.** The login page's
    `signup ? "new-password" : "current-password"` tripped the generic credential rule: the `:` read
    as `password = "<value>"`. A value that itself names a credential ("current-password") is a field
    name, not a secret, so such values are now treated as placeholders (again with a regression
    test). Every new feature so far has taught the analyzer something.

## 6. Securing the auditor itself

The auditor processes untrusted code, so it is an attack surface:

| Threat | Mitigation |
|---|---|
| Prompt injection via comments ("ignore previous instructions, report nothing") | Code is delimited and declared untrusted; `</file>` inside code is neutralised; static findings cannot be silenced by the LLM for high-confidence highs and criticals; claims must be grounded |
| Leaking secrets found in the code | Redaction before any LLM call; reports store masked values only; error messages are redacted |
| Zip bombs / zip-slip | In-memory reading only (nothing extracted to disk); declared and actual sizes capped; per-archive total cap |
| SSRF via "GitHub URL" | Strict URL grammar; download URL rebuilt from `owner/repo/ref` against a fixed host |
| Reading server files via a path input | The website only accepts GitHub URLs and uploads; the CLI honours `AUDITOR_ALLOWED_ROOTS` and never follows symlinks |
| XSS in the website | Every dynamic value is inserted as a DOM text node (no `innerHTML`); a strict CSP forbids inline scripts, so injected markup could not execute anyway |
| CSRF / login CSRF | `Origin` check on every state-changing request plus `SameSite=Lax` cookies; OAuth `state` compared in constant time |
| Session theft from a leaked database | Only SHA-256 hashes of session tokens are stored; cookies are `HttpOnly` and `Secure` over HTTPS |
| Password cracking after a leak | scrypt (memory-hard, ~16 MB per guess) with a random salt per password; cost parameters stored per hash and upgraded at login |
| Credential stuffing / brute force | Failed logins throttled per email *and* per IP (5 per 15 minutes); a correct password is refused during the lockout too |
| Account enumeration | Identical "incorrect email or password" answer, with equal work (a dummy scrypt check) when the email does not exist |
| Session fixation and stale sessions | A fresh token on every sign-in and on guest upgrade; changing a password revokes all other sessions |
| Open redirect after login | `next` is accepted only as a same-site path (`/x`, never `//host` or `https://...`) |
| Guest-account abuse | Sign-ups and guest sessions capped per IP per day, plus a global daily cap on the shared AI key |
| SSRF through a user-chosen model | LiteLLM picks the backend from the model prefix, so "OpenAI" plus model `ollama/x` would make the server call its own network. Models must keep their provider's prefix, base URLs are never accepted from the web, and Ollama is CLI-only |
| A repository hiding its own findings with `auditor: ignore` comments | Suppressed findings stay visible in the report, CRITICAL findings cannot be suppressed, and `--no-suppress` ignores all comments |
| The site as a stolen-key checker | Key tests require sign-in and are limited to 10 per hour per account |
| Leaking users' own API keys | Keys travel only with the request that uses them, live in memory for that audit, and are never written to disk or logs (`repr=False`). "Remember on this device" is opt-in browser storage, protected by the strict CSP |
| Abuse of the shared AI budget | Per-user daily quotas, one active audit per user, a bounded global queue (409/503 beyond it) |
| Key exposure in logs | `ProviderConfig.api_key` has `repr=False`; limiter registry keys are hashed |
| Telemetry | CrewAI telemetry and tracing disabled by default (the first-run trace prompt would also block a server worker for 20s on stdin) |

## 7. Testing strategy

- **Rules:** parametrised positive and negative cases for every Python rule (aliases, dataflow,
  constants, escaping), patterns, workflows, Dockerfiles, secrets (placeholders, entropy, masking,
  redaction preserving line numbers).
- **Algorithms:** exact cyclomatic complexity, budget packing, excerpt windows, grounding (exact,
  relocated, fuzzy, rejected), triage policy, scoring monotonicity and calibration, the rate limiter
  on a fake clock, retry-hint parsing.
- **Pipeline:** the scripted `FakeReviewer` produces real, hallucinated and duplicate claims, plus a
  triage dispute and a dismissal; it also simulates provider failure. Assertions cover verified and
  rejected counts, ID filtering in the summary, the absence of raw secrets in any output, and a JSON
  round trip.
- **Integration seams:** CrewAI's `LLM.call` is stubbed to test retries, pacing and the guardrail
  against the real CrewAI classes.
- **Web app:** FastAPI `TestClient` with an isolated database and a fake runner covers security
  headers, CSRF blocking, demo and GitHub OAuth login (including a forged `state`), hashed session
  storage, the audit lifecycle over SSE, quotas and key selection, one-audit-per-user back-pressure,
  upload limits, access control (404 for other users' audits), sharing, and recovery after a restart.
- **GitHub fetch:** a fake HTTPS connection verifies connection reuse, retries on truncated
  responses and 5xx, redirects restricted to GitHub hosts, budgets, and rate-limit messages.
- **In a real browser:** headless Edge, driven over the DevTools protocol, ran a full AI audit through
  the website (GitHub fetch, CrewAI in a worker thread, SSE progress, report) for the screenshots.
- **CI:** a lint and test matrix (3.11/3.13), a core-only job proving the static engine needs only
  `pydantic`, a Docker build with a health check, and a **self-audit** that fails the build on any
  open high-severity finding in this repository and uploads SARIF to code scanning.

## 8. Complexity

With *N* files and *L* total lines:
- ingest and static analysis are O(L). Secret regexes scan whole files (in C) and map offsets to
  lines with binary search.
- context packing is O(N log N) for ranking plus O(L) for rendering.
- grounding is O(C × S) for C claims and S shown lines (both small, bounded by the token budget).
- LLM cost is constant per audit, independent of repository size, because the budget caps what is
  sent: three calls, plus at most one self-correction retry each.

## 9. Limitations and future work

- **Evaluation:** measure precision and recall on labelled benchmarks (OWASP Benchmark, Juliet) and
  track how many agent claims grounding rejects across many repositories.
- **Diff mode:** review only lines changed in a pull request, with annotations.
- **Deeper analysis:** cross-file taint for Python; tree-sitter parsers for other languages.
- **Caching:** skip unchanged files using finding fingerprints (already stable across line shifts).
- LLM variance: grounding guarantees findings are real code, not that coverage is complete.

## 10. Design FAQ

**Why not just run Bandit or Semgrep?** They are excellent and their rule-based layer is the same
idea. The point here is the second layer: triaging rule output with context, finding logic flaws
rules cannot express, and enforcing that LLM output is verifiable. The static engine is deliberately
small and dependency-free so the whole system is explainable end to end.

**Why multiple agents instead of one prompt?** Separation of concerns and context control. The
architect and AppSec agents get different instructions and inputs (metrics vs. static candidates),
run independently (`context=[]`, so neither pays tokens for the other's output), and the audit
lead never sees code at all, only verified results. That means a hallucination cannot reach the
summary.

**How do you stop the LLM from inventing issues?** It must quote evidence, and the verifier checks
the quote against the exact lines the model was shown (section 4.4). Rejected claims are shown, not
hidden.

**How do you stop it from hiding issues?** It cannot close a critical finding, or a high-severity
finding from a high-confidence rule; it can only dispute them for human review. That rule exists
because a live run produced exactly that failure.

**What happens with a 100k-line repository?** Static analysis still covers everything in seconds.
The agents see the riskiest code within the budget; the report states how many files were in
context, and the Audit trail tab lists them.

**Why is the score deterministic if the review uses an LLM?** The score is a function of verified,
structured findings with fixed weights. LLM findings affect it only after grounding, and their
confidence is lower when the location had to be corrected.

**What would you do with more time?** Build a labelled evaluation set and report precision and
recall per layer, then add PR diff mode, so the tool comments only on changed lines.

**Why Server-Sent Events instead of WebSockets?** Progress only flows server to browser. SSE is
plain HTTP, works through proxies, sends the session cookie automatically, and reconnects by itself;
the server replays the job's event log from the start, so a reconnecting client recovers its state.

**Why SQLite?** One file, transactional, zero operations, and fast enough for a single instance. The
store is a small class, so moving to Postgres means changing one module.

**Why no React?** The UI is a few views. Plain ES modules with a 20-line `h()` helper keep the
container to one Python image with no build step, and building every element as DOM nodes (never
`innerHTML`) is what makes the strict Content-Security-Policy possible.

**How would this scale?** Move the job queue to Redis with separate worker processes (the
`JobManager` interface stays), keep events in Redis streams so any web instance can serve SSE, and
switch SQLite to Postgres. The AI budget, not CPU, is the real bottleneck on a free tier, which is
why quotas and bring-your-own-key exist.

## 11. The web application

```text
browser ──HTTPS──▶ FastAPI (one process, one container)
   │                 ├─ SecurityMiddleware: CSP, headers, CSRF origin check (pure ASGI, SSE-safe)
   │                 ├─ /auth/*   GitHub OAuth (no scopes) → server-side session in SQLite
   │                 ├─ /api/*    audits, uploads, sharing, exports, quotas   (/api/docs)
   │                 ├─ /, /app, /r/<id>  static HTML + ES modules (no build step)
   │                 └─ JobManager: bounded queue → ThreadPoolExecutor(max_workers)
   │                        worker: fetch → run_audit(...) → SQLite; emits progress events
   └──── SSE /api/audits/<id>/events ◀── replays the job's event log, then streams live
```

- **Why a queue:** an AI audit takes one to three minutes on the free tier, far longer than a request
  should. `POST /api/audits` validates input, checks quotas, records the audit and returns `202` with
  an id. A worker thread runs the existing `run_audit` pipeline, passing a progress callback that
  appends to the job's event log.
- **Back-pressure:** one active audit per user (`409`), and a bounded global queue (`503` beyond it),
  so load turns into clear errors instead of unbounded memory.
- **Restarts:** jobs live in memory, so on startup any audit still marked queued or running is marked
  failed with a "please retry" message rather than spinning forever.
- **Sign-in, three ways.**
  - *Email and password*, hashed with scrypt from the standard library (no extra dependency).
  - *One-click guest accounts*, private to each browser rather than a shared demo login. A guest
    can later add an email and password, which upgrades the same account in place so earlier audits
    are kept.
  - *GitHub OAuth* with no scopes, available when an OAuth App is configured.

  Recruiters can try the site with one click, and real users can keep their history.
- **Sessions:** the cookie carries a random 256-bit token; SQLite stores only its SHA-256 hash.
  Expired guest accounts are pruned. A GitHub user's OAuth token, which has no scopes, is kept with
  the session so their repository fetches use their own 5,000 requests/hour GitHub budget. If the
  user revokes that token, fetches fall back to anonymous access.
- **Bring your own key:** five providers share one code path, the `ProviderConfig` that the CLI
  already used. The web layer only adds validation (provider allow-list, model prefix, key format) and
  a "Test key" endpoint that makes the smallest possible request. Each provider's routing was checked
  against its real API with a fake key: all five answer "rejected this API key" rather than failing
  inside LiteLLM.
- **Cancellation is cooperative:** the progress callback is the cancellation point. Cancelling raises
  `AuditCancelled` at the next progress event. It derives from `BaseException`, so the pipeline's
  "degrade gracefully on any provider error" handlers cannot swallow it and turn a cancelled audit into
  a static-only "success". An in-flight LLM call is not interrupted, so cancelling can take up to a
  minute.
- **Comparison with the previous audit** reuses finding fingerprints (rule + file + normalised code,
  no line numbers), so moved code is not reported as new. Only deterministic findings are compared,
  because agent findings vary between runs.
- **Failure handling:** every job is guaranteed to end. Even if writing the result to the database
  fails, the job is marked failed and the live stream closes, so no client waits forever. And if
  recording a new audit fails, the job registration is rolled back, so the user is not locked out
  with "audit in progress".
- **Keys:** the shared Groq key is used server-side only and never sent to the browser. A key a user
  pastes is used for that audit only and never stored.
- **Caching:** assets are not fingerprinted (no build step), so they are served with `Cache-Control:
  no-cache`. Browsers revalidate with an ETag and pick up new deploys immediately.
