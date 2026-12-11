# Deploying the website

The app is one Docker container: a FastAPI server that serves the website,
the API and the background audit workers, with SQLite for storage. Any host
that runs a Docker container with about 512 MB of RAM can run it.

Email/password sign-in and guest accounts work out of the box. What you configure:

| What | Where | Used for |
|---|---|---|
| Groq API key (recommended: powers the free shared AI reviews) | [console.groq.com/keys](https://console.groq.com/keys) (free) | `GROQ_API_KEY` |
| A public URL (**recommended**) | given by your host, e.g. `https://my-auditor.onrender.com` | `PUBLIC_URL`: secure cookies, link previews, OAuth redirects |
| A GitHub token (**required on Render and other shared hosts**) | GitHub → Settings → Developer settings → [Fine-grained tokens](https://github.com/settings/personal-access-tokens/new): "Public repositories (read-only)", no permissions | `GITHUB_TOKEN`: lets guests and email users audit GitHub repositories (see below) |
| GitHub OAuth App (*optional*) | GitHub → Settings → Developer settings → OAuth Apps | adds "Continue with GitHub" (`GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`) |

---

## Option A: Render (recommended, free)

1. Push this repository to your GitHub account.
2. On [render.com](https://render.com), choose **New → Blueprint** and select the repository. Render reads
   [`render.yaml`](../render.yaml) and creates a Docker web service with a `/healthz` health check.
3. When asked for environment variables, set `GROQ_API_KEY` and `GITHUB_TOKEN`
   ([why](#why-github_token-is-required-on-shared-hosts)). Leave the others empty for now.
4. After the first deploy, copy the service URL (e.g. `https://agentic-repo-auditor.onrender.com`), set
   it as `PUBLIC_URL`, and redeploy. Email and guest sign-in already work at this point.
5. *Optional:* [create the GitHub OAuth App](#creating-the-github-oauth-app-optional) with that URL, set
   `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`, and redeploy to add "Continue with GitHub".

### Why `GITHUB_TOKEN` is required on shared hosts

Listing a repository's files uses the GitHub API. Without a token, GitHub allows **60 requests per
hour per IP address**, and on Render (and most free hosts) many services share the same outbound
IP addresses, so other people's traffic can use up that allowance before your first audit. Audits
then fail with "GitHub API rate limit reached". Users who sign in with GitHub use their own token,
but guests and email users rely on `GITHUB_TOKEN`, which raises the limit to **5,000 requests per
hour**. Each audit uses about three API requests; the files themselves are downloaded from
`raw.githubusercontent.com`, which does not count.

To create one: GitHub → **Settings → Developer settings → Personal access tokens → Fine-grained
tokens → Generate new token**. Choose **Public repositories (read-only)** and grant no
permissions, then add it on Render under **Environment** as `GITHUB_TOKEN` and choose **Save and
deploy**. The token can only read public data, so leaking it would expose nothing.

Free-plan behaviour to know about:

- **It sleeps after 15 idle minutes**, and the first visit afterwards takes about a minute to wake up.
- **The disk is not persistent**, so users, sessions and saved audits reset on each deploy or restart.
  The landing page and the sample report are unaffected. Add a Render disk mounted at `/data` if you
  need persistence.
- **There is 512 MB of RAM**, so `render.yaml` sets `AUDITOR_MAX_WORKERS=1` (one audit at a time;
  others queue).

## Option B: any Docker host (VM, Railway, Fly.io, Koyeb, ...)

```bash
docker build -t agentic-repo-auditor .
docker run -d -p 8000:8000 \
  -e PUBLIC_URL=https://auditor.example.com \
  -e GROQ_API_KEY=gsk_... \
  -e GITHUB_CLIENT_ID=... -e GITHUB_CLIENT_SECRET=... \
  -v auditor-data:/data \
  agentic-repo-auditor
```

Put it behind HTTPS (a platform proxy, Caddy, or nginx). The container trusts `X-Forwarded-*` headers
from the proxy, and the `/data` volume keeps the SQLite database across restarts.

## Option C: Hugging Face Spaces (free, 16 GB RAM)

1. Create a Space with the **Docker** SDK.
2. Push this repository to the Space, with this header added to the top of the Space's `README.md`:
   ```yaml
   ---
   title: AgenticRepo-Auditor
   sdk: docker
   app_port: 8000
   ---
   ```
3. Under **Settings → Variables and secrets**, add `GROQ_API_KEY`, `GITHUB_CLIENT_ID`,
   `GITHUB_CLIENT_SECRET` and `PUBLIC_URL=https://<user>-<space>.hf.space`.
4. Share the direct `*.hf.space` URL. The huggingface.co page shows the app inside a frame, and the
   app deliberately refuses to be framed (clickjacking protection); browsers also block sign-in
   cookies inside third-party frames.

---

## Creating the GitHub OAuth App (optional)

GitHub → **Settings → Developer settings → OAuth Apps → New OAuth App**:

| Field | Value |
|---|---|
| Application name | AgenticRepo-Auditor |
| Homepage URL | your `PUBLIC_URL`, e.g. `https://agentic-repo-auditor.onrender.com` |
| Authorization callback URL | `PUBLIC_URL` + `/auth/github/callback` |

Then copy the **Client ID**, click **Generate a new client secret**, and set both as environment
variables. The app requests **no OAuth scopes**: users grant access to their public profile only.

## All settings

| Variable | Default | Purpose |
|---|---|---|
| `PUBLIC_URL` | (none) | Site URL; required for GitHub login behind a proxy, and enables `Secure` cookies and HSTS |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | (none) | GitHub sign-in; without them the button is hidden |
| `GROQ_API_KEY` | (none) | Shared key for AI reviews; without it audits run static-only unless users bring a key |
| `GROQ_MODEL` | `groq/openai/gpt-oss-120b` | Model for the agents |
| `GITHUB_TOKEN` | (none) | GitHub API token for guests and email users (GitHub sign-in tokens are used first). **Required on shared hosts such as Render** |
| `AUDITOR_DAILY_AUDITS` | `20` | Audits per user per 24 hours |
| `AUDITOR_DAILY_AI_AUDITS` | `5` | AI audits per user per 24 hours on the shared key (own keys are unlimited) |
| `AUDITOR_GLOBAL_DAILY_AI_AUDITS` | `150` | AI audits per 24 hours on the shared key across *all* users (protects the provider's daily quota) |
| `AUDITOR_PASSWORD_LOGIN` | `true` | Email + password accounts |
| `AUDITOR_GUEST_LOGIN` | `true` | One-click private guest accounts |
| `AUDITOR_SIGNUPS_PER_IP_PER_DAY` | `10` | New accounts and guest sessions per IP address per day |
| `AUDITOR_MAX_WORKERS` | `2` | Concurrent audits (use `1` on 512 MB plans) |
| `AUDITOR_MAX_QUEUE` | `20` | Audits queued or running before new ones get "busy, try later" |
| `AUDITOR_MAX_UPLOAD_MB` | `20` | Maximum `.zip` upload size |
| `AUDITOR_DB_PATH` | `data/auditor.db` (`/data/auditor.db` in Docker) | SQLite database file |

## Running it locally

```bash
uv sync --extra web            # or, without uv: pip install -e ".[web]"
# .env: GROQ_API_KEY=gsk_...
uv run uvicorn web.main:create_app --factory --reload
```

Open <http://localhost:8000>, click **Audit a repository**, then **Continue as guest** or create an account.

## Checking a deployment

- `GET /healthz` returns `{"status": "ok"}`.
- `/r/sample` renders the sample report without signing in.
- `/api/docs` shows the interactive API documentation.
- `/login` → **Continue as guest**, then audit `https://github.com/pallets/itsdangerous`. A static-only audit takes seconds;
  an AI audit takes 1-3 minutes on the free Groq tier, because of deliberate pacing for its
  tokens-per-minute limit.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| GitHub says "redirect_uri is not associated with this application" | The OAuth App's callback URL must be exactly `PUBLIC_URL/auth/github/callback` |
| GitHub sign-in loops back with "That sign-in attempt expired" | `PUBLIC_URL` is missing or has the wrong scheme or host |
| "Too many new accounts from this network today" | The per-IP sign-up limit; raise `AUDITOR_SIGNUPS_PER_IP_PER_DAY` if many users share one network |
| Audits say "No Groq key available: running static analysis only" | Set `GROQ_API_KEY`, or users can paste their own key for Groq, Gemini, OpenRouter, OpenAI or Claude on the New audit page |
| "GitHub API rate limit reached" | Set `GITHUB_TOKEN` ([details](#why-github_token-is-required-on-shared-hosts)); shared hosts exhaust GitHub's 60-requests-per-hour limit for unauthenticated calls. Users who sign in with GitHub use their own limit |
| Out-of-memory restarts on a small plan | Set `AUDITOR_MAX_WORKERS=1` |
