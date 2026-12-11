"""Shared fixtures.

Fake credentials are generated at runtime instead of being written in the
source, so the repository never contains strings that look like real secrets
(which would trip GitHub push protection and our own self-audit).
"""

from __future__ import annotations

import random
import string
from pathlib import Path

import pytest

from auditor.ingest import detect_language
from auditor.models import Repository, SourceFile

ALNUM = string.ascii_letters + string.digits


def fake_token(prefix: str, length: int, alphabet: str = ALNUM, seed: int = 7) -> str:
    rng = random.Random(seed)
    return prefix + "".join(rng.choice(alphabet) for _ in range(length))


def groq_key() -> str:
    return fake_token("gsk_", 52)


def aws_key() -> str:
    return fake_token("AKIA", 16, string.ascii_uppercase + string.digits)


def assignment(name: str, value: str) -> str:
    """`name = "value"` built at runtime (keeps literal credentials out of the source)."""
    return f'{name} = "{value}"'


def make_file(path: str, content: str) -> SourceFile:
    return SourceFile(path=path, language=detect_language(path) or "text", content=content,
                      size_bytes=len(content.encode()))


def make_repo(files: dict[str, str], name: str = "demo") -> Repository:
    return Repository(name=name, origin="test", files=[make_file(p, c) for p, c in sorted(files.items())])


VULNERABLE_APP = '''\
import os
import pickle
import subprocess as sp
import yaml
import requests
from flask import Flask, request, render_template_string

app = Flask(__name__)


def get_user(conn, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return conn.execute(query).fetchone()


def run_report(name):
    sp.run("generate-report " + name, shell=True)


def load_session(blob):
    return pickle.loads(blob)


def read_config(path):
    with open(path) as handle:
        return yaml.load(handle)


def fetch(url):
    return requests.get(url, verify=False)


@app.route("/hello")
def hello():
    return render_template_string(request.args.get("tpl", ""))


def delete_file(name):
    os.remove(os.path.join("/srv/uploads", name))


if __name__ == "__main__":
    app.run(debug=True)
'''

SAFE_APP = '''\
import subprocess
import yaml


def get_user(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()


def list_files():
    return subprocess.run(["ls", "-la"], check=True, capture_output=True)


def read_config(path):
    with open(path) as handle:
        return yaml.safe_load(handle)
'''

FRONTEND_JS = '''\
const { exec } = require("child_process");

function render(comment) {
  document.getElementById("out").innerHTML = comment.body;
}

function convert(file) {
  exec(`convert ${file} out.png`);
}

// eval(notExecuted) in a comment is ignored
'''

DOCKERFILE = '''\
FROM python:3.11-slim
COPY . /app
RUN curl -fsSL https://example.com/install.sh | sh
CMD ["python", "/app/app.py"]
'''

WORKFLOW = '''\
name: triage
on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/some-action@main
      - name: Echo title
        run: |
          echo "New issue"
          echo "${{ github.event.issue.title }}"
      - name: Safe usage
        if: ${{ github.event.issue.title != '' }}
        env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "$TITLE"
'''


@pytest.fixture
def vulnerable_dir(tmp_path: Path) -> Path:
    files = {
        "app.py": VULNERABLE_APP,
        "safe.py": SAFE_APP,
        "web/frontend.js": FRONTEND_JS,
        "Dockerfile": DOCKERFILE,
        ".github/workflows/triage.yml": WORKFLOW,
        "config.py": f'{assignment("AWS_ACCESS_KEY_ID", aws_key())}\n',
        ".env": f"GROQ_API_KEY={groq_key()}\n",
        ".gitignore": ".env\n__pycache__/\n",
        "node_modules/lib/index.js": "eval(x)\n",
        "venv/lib/site.py": "import pickle\npickle.loads(b'')\n",
        "package-lock.json": "{}\n",
    }
    for rel, content in files.items():
        path = tmp_path / "project" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    (tmp_path / "project" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binary")
    return tmp_path / "project"
