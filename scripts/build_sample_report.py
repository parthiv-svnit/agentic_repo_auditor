"""Regenerate web/data/sample_report.json: a real hybrid audit of a demo app.

The demo ("ShopLite") is a deliberately vulnerable Flask shop. It mixes issues
the static rules catch (SQL injection, pickle, SSTI, secrets, Docker, CI) with
logic flaws only the agents can find (IDOR, a missing admin check, path
traversal, SSRF). Sources live in this script and fake secrets are generated
at runtime, so the repository never contains secret-shaped strings.

    python scripts/build_sample_report.py          # needs GROQ_API_KEY
"""

from __future__ import annotations

import random
import string
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

from auditor.ingest import load_directory  # noqa: E402
from auditor.llm import ProviderConfig  # noqa: E402
from auditor.pipeline import run_audit  # noqa: E402
from auditor.report import render_json  # noqa: E402


def fake(prefix: str, length: int, alphabet: str = string.ascii_uppercase + string.digits) -> str:
    rng = random.Random(42)  # noqa: S311 - deterministic fake value, not a secret
    return prefix + "".join(rng.choice(alphabet) for _ in range(length))


APP = '''\
import base64
import os
import pickle
import sqlite3

import requests
from flask import Flask, jsonify, render_template_string, request, send_file, session

from config import SECRET_KEY

app = Flask(__name__)
app.secret_key = SECRET_KEY
db = sqlite3.connect("shop.db", check_same_thread=False)


def current_user():
    blob = request.cookies.get("profile")
    return pickle.loads(base64.b64decode(blob)) if blob else None


@app.post("/login")
def login():
    name = request.form["username"]
    password = request.form["password"]
    row = db.execute(f"SELECT id, role FROM users WHERE name = '{name}' AND password = '{password}'").fetchone()
    if row is None:
        return jsonify(error="invalid credentials"), 401
    session["user_id"], session["role"] = row
    return jsonify(ok=True)


@app.get("/orders/<int:order_id>")
def get_order(order_id):
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return jsonify(order=order)


@app.get("/admin/users")
def list_users():
    users = db.execute("SELECT id, name, email FROM users").fetchall()
    return jsonify(users=users)


@app.get("/invoices/download")
def download_invoice():
    name = request.args.get("file", "")
    return send_file(os.path.join("/srv/invoices", name))


@app.post("/webhooks/test")
def test_webhook():
    target = request.json["url"]
    response = requests.get(target, timeout=5, verify=False)
    return jsonify(status=response.status_code, body=response.text[:200])


@app.get("/preview")
def preview():
    return render_template_string(request.args.get("template", "Hello"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
'''

PAYMENTS = '''\
import hashlib
import subprocess

import yaml


def load_rules(path):
    with open(path) as handle:
        return yaml.load(handle)


def sign(payload):
    return hashlib.md5(payload.encode()).hexdigest()


def export_ledger(month):
    subprocess.run("pg_dump shop --table=ledger_" + month + " > /tmp/ledger.sql", shell=True, check=True)


def refund(order, amount, reason, notify=True, audit_log=[]):
    try:
        if amount <= 0:
            return False
        if order["status"] == "shipped":
            if amount > order["total"]:
                return False
            elif reason == "damaged":
                if notify:
                    audit_log.append(("refund", order["id"]))
                return True
            elif reason == "late" and order["express"]:
                return amount <= order["shipping"]
        elif order["status"] == "pending":
            return True
        return False
    except:
        return False
'''

CART_JS = '''\
async function renderCart() {
  const response = await fetch("/api/cart");
  const cart = eval("(" + (await response.text()) + ")");
  const list = document.getElementById("cart");
  for (const item of cart.items) {
    list.innerHTML += `<li>${item.name} x ${item.quantity}</li>`;
  }
}
'''

DOCKERFILE = '''\
FROM python:3.11
WORKDIR /app
COPY . .
RUN curl -fsSL https://example.com/install-tools.sh | sh
RUN pip install -r requirements.txt
CMD ["python", "app.py"]
'''

WORKFLOW = '''\
name: release-notes
on: pull_request
jobs:
  notes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/changelog-action@main
      - name: Draft notes
        run: |
          echo "Release candidate"
          echo "${{ github.event.pull_request.title }}" >> NOTES.md
'''


def write_demo(root: Path) -> None:
    config = (f'SECRET_KEY = "{fake("", 24, string.ascii_letters + string.digits)}"\n'
              f'AWS_ACCESS_KEY_ID = "{fake("AKIA", 16)}"\n'
              'DATABASE_URL = "sqlite:///shop.db"\n')
    files = {"app.py": APP, "config.py": config, "services/payments.py": PAYMENTS, "static/cart.js": CART_JS,
             "Dockerfile": DOCKERFILE, ".github/workflows/release.yml": WORKFLOW,
             "requirements.txt": "flask==3.0.3\nrequests==2.32.3\npyyaml==6.0.1\n"}
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def main() -> None:
    load_dotenv(ROOT / ".env")
    config = ProviderConfig.create("groq")
    if not config.ready:
        raise SystemExit("Set GROQ_API_KEY to build the sample report.")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "shoplite"
        write_demo(root)
        report = run_audit(load_directory(root), config, progress=lambda stage, msg: print(f"[{stage}] {msg}"))
    if report.mode != "hybrid":
        raise SystemExit(f"LLM stage failed ({report.llm.error if report.llm else 'no provider'}); not saving.")
    payload = render_json(report)
    if fake("AKIA", 16) in payload:
        raise SystemExit("Refusing to save: a raw secret leaked into the report.")
    out = ROOT / "web" / "data" / "sample_report.json"
    out.write_text(payload, encoding="utf-8")
    print(f"Saved {out.relative_to(ROOT)}: {len(report.active_findings)} open findings, "
          f"risk {report.scorecard.risk_level}, {report.llm.claims_verified}/{report.llm.claims_total} claims verified")


if __name__ == "__main__":
    main()
