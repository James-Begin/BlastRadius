"""Exercise the complete backend contract through the installed command entry point."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _command(root: Path, *arguments: str) -> dict:
    result = subprocess.run(
        [sys.executable, "-m", "blastradius", *arguments, "--json"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_cross_stack_backend_lifecycle(tmp_path: Path) -> None:
    """Index real history, explain static impact, audit edits and export persistent evidence."""
    sources = {
        "api/__init__.py": "",
        "api/pricing.py": "def total(quantity):\n    return quantity * 2500\n",
        "api/main.py": (
            "import os\nfrom fastapi import FastAPI\nfrom .pricing import total\n"
            "app = FastAPI()\n@app.post('/checkout')\ndef checkout():\n"
            "    return total(1) if os.getenv('CHECKOUT_ENABLED') else 0\n"
        ),
        "web/checkout.ts": (
            "export const checkout = () => fetch('/checkout', { method: 'POST' });\n"
        ),
        "web/app.ts": "import { checkout } from './checkout';\nexport const order = checkout;\n",
        "tests/test_checkout.py": "from api.main import checkout\n",
        "docs/contract.md": "Checkout response contract.\n",
        ".env.example": "CHECKOUT_ENABLED=true\nPAYMENT_API_KEY=backend-secret-canary-741\n",
        ".gitignore": ".blastradius/\n",
    }
    for name, content in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "Backend Test")
    _git(tmp_path, "config", "user.email", "backend@example.invalid")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "Initial fixture")
    for revision in range(3):
        for name in ("api/main.py", "docs/contract.md"):
            path = tmp_path / name
            path.write_text(path.read_text() + f"\n# revision {revision}\n")
        _git(tmp_path, "add", "api/main.py", "docs/contract.md")
        _git(tmp_path, "commit", "-qm", f"Update API and contract {revision}")

    snapshot = _command(tmp_path, "index", ".", "--seed", ".blastradius/project.seed.json")
    assert snapshot["metadata"]["history"]["commits_scanned"] == 4
    assert snapshot["metadata"]["git"]["commit"] == _git(tmp_path, "rev-parse", "HEAD")
    database = tmp_path / ".blastradius/project.rl"
    assert database.is_file()
    assert b"backend-secret-canary-741" not in database.read_bytes()

    impact = _command(tmp_path, "impact", "api/pricing.py", "--hops", "3")
    assert {item["path"]: item["hops"] for item in impact["affected"]} == {
        "api/main.py": 1,
        "web/checkout.ts": 2,
        "tests/test_checkout.py": 2,
        "web/app.ts": 3,
    }
    assert impact["suggested_tests"] == ["tests/test_checkout.py"]
    assert any(
        step.get("kind") == "http" for item in impact["affected"] for step in item["evidence"]
    )

    endpoint = _command(tmp_path, "impact", "Endpoint:POST /checkout")
    assert {item["path"] for item in endpoint["affected"]} == {
        "api/main.py",
        "web/checkout.ts",
        "web/app.ts",
        "tests/test_checkout.py",
    }
    env = _command(tmp_path, "impact", "EnvVar:CHECKOUT_ENABLED")
    assert "api/main.py" in {item["path"] for item in env["affected"]}
    matches = _command(tmp_path, "search", "checkout")["matches"]
    assert "Endpoint:POST /checkout" in {item["id"] for item in matches}

    api = tmp_path / "api/main.py"
    api.write_text(api.read_text() + "\n# audited change\n")
    _git(tmp_path, "add", "api/main.py")
    audit = _command(tmp_path, "audit", ".")
    assert audit["changed_files"] == ["api/main.py"]
    ghost = next(
        item for item in audit["co_change_warnings"] if item["partner"] == "docs/contract.md"
    )
    assert ghost["evidence"]["shared_commits"] == 4
    assert ghost["evidence"]["confidence"] == 1.0
    assert ghost["evidence"]["last_sha"] == _git(tmp_path, "rev-parse", "HEAD")
    assert "docs/contract.md" not in {item["path"] for item in audit["affected"]}

    exported = tmp_path / ".blastradius/export.seed.json"
    export = subprocess.run(
        [sys.executable, "-m", "blastradius", "export", str(exported)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert export.returncode == 0, export.stderr
    seed = tmp_path / ".blastradius/project.seed.json"
    assert json.loads(exported.read_text()) == json.loads(seed.read_text())
    assert "backend-secret-canary-741" not in exported.read_text()
