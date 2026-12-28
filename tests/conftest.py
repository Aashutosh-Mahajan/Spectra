"""A small shop with planted defects, written fresh for each test that asks for it."""

from __future__ import annotations

from pathlib import Path

import pytest

SHOP = {
    "app/__init__.py": "",
    "app/db.py": '''\
import sqlite3


def connect():
    return sqlite3.connect("shop.db")


def fetch(sql, args=()):
    """Run a query and return all rows."""
    with connect() as db:
        return db.execute(sql, args).fetchall()


def find_products(term):
    return fetch("SELECT id, name, price FROM products WHERE name LIKE '%" + term + "%'")
''',
    "app/auth.py": '''\
from functools import wraps

from flask import g, jsonify, request

from app import db


def current_user():
    token = request.headers.get("X-Session", "")
    rows = db.fetch("SELECT user_id, role FROM sessions WHERE token = ?", (token,))
    return {"id": rows[0][0], "role": rows[0][1]} if rows else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = current_user()
        if g.user is None:
            return jsonify(error="login required"), 401
        return view(*args, **kwargs)
    return wrapped
''',
    "app/routes.py": '''\
import os

from flask import Flask, g, jsonify, request, send_file

from app import db
from app.auth import login_required
from app.billing import redeem

app = Flask(__name__)
UPLOADS = "/srv/shop/uploads"


@app.get("/search")
def search():
    term = request.args.get("q", "")
    return jsonify(db.find_products(term))


@app.get("/orders/<int:order_id>")
@login_required
def order(order_id):
    rows = db.fetch("SELECT id, user_id, total, address FROM orders WHERE id = ?", (order_id,))
    if not rows:
        return jsonify(error="not found"), 404
    return jsonify(rows[0])


@app.get("/my/orders")
@login_required
def my_orders():
    return jsonify(db.fetch("SELECT id, total FROM orders WHERE user_id = ?", (g.user["id"],)))


@app.get("/files")
@login_required
def download():
    name = request.args["name"]
    return send_file(os.path.join(UPLOADS, name))


@app.post("/admin/refund")
@login_required
def refund():
    data = request.get_json()
    with db.connect() as conn:
        conn.execute("UPDATE orders SET refunded = 1 WHERE id = ?", (data["order_id"],))
    return jsonify(ok=True)


@app.post("/coupons/redeem")
@login_required
def redeem_coupon():
    return jsonify(balance=redeem(g.user["id"], request.get_json()["code"]))
''',
    "app/billing.py": '''\
from app import db


def redeem(user_id, code):
    """Credit a single-use coupon to the user's balance."""
    rows = db.fetch("SELECT value, used FROM coupons WHERE code = ?", (code,))
    if not rows or rows[0][1]:
        raise ValueError("coupon is not valid")
    value = rows[0][0]
    balance = db.fetch("SELECT balance FROM users WHERE id = ?", (user_id,))[0][0]
    with db.connect() as conn:
        conn.execute("UPDATE users SET balance = ? WHERE id = ?", (balance + value, user_id))
        conn.execute("UPDATE coupons SET used = 1 WHERE code = ?", (code,))
    return balance + value
''',
    "web/profile.js": '''\
const params = new URLSearchParams(location.search);

async function showProfile() {
  const res = await fetch(`/api/users/${encodeURIComponent(params.get("id"))}`);
  const user = await res.json();
  document.querySelector("#name").textContent = user.name;
  document.querySelector("#greeting").innerHTML = "Hello " + params.get("nick");
}

showProfile();
''',
    ".github/workflows/triage.yml": '''\
name: triage
on: issues
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue ${{ github.event.issue.title }}"
''',
    "Dockerfile": '''\
FROM python:latest
COPY . /srv/shop
RUN pip install -r /srv/shop/requirements.txt
CMD ["python", "-m", "app.routes"]
''',
    "requirements.txt": "flask==3.1.2\n",
    "tests/test_db.py": "from app import db\n\n\ndef test_products():\n    assert db.find_products('') is not None\n",
    "README.md": "# Shop\n\nA small shop.\n",
}


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8", newline="\n")
    return root


@pytest.fixture(autouse=True)
def own_home(tmp_path_factory, monkeypatch):
    """No test reads or writes the developer's own Spectra settings."""
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path_factory.mktemp("spectra-home")))
    monkeypatch.setenv("SPECTRA_BROWSER", "none")  # no browser for each of the many audits


@pytest.fixture
def shop(tmp_path) -> Path:
    return write_tree(tmp_path / "shop", SHOP)
