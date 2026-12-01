from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from blastradius.advanced import enrich_source_graph
from blastradius.cli import main as cli_main
from blastradius.graph import Graph
from blastradius.indexer import index_repository
from blastradius.store import write_graph
from blastradius.supplychain import enrich_packages, scan_osv, triage_cves
from blastradius.transactional_diff import transactional_diff


def _git_init(repo: Path) -> None:
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Test"],
        ["config", "user.email", "test@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "initial"],
    ):
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(repo), *args],
            check=True,
            capture_output=True,
        )


def _langgrinch_osv_payload() -> dict:
    return {
        "id": "GHSA-c67j-w6g6-q2cm",
        "modified": "2026-10-27T00:00:00Z",
        "aliases": ["CVE-2025-68664", "PYSEC-2026-373"],
        "summary": (
            "LangChain serialization injection vulnerability enables secret extraction "
            "in dumps/loads APIs"
        ),
        "details": (
            "## Summary\nA serialization injection exists in `dumps()` and `dumpd()` when "
            "deserialized via `load()` or `loads()`.\n## Who is affected?\n"
            '1. Use `astream_events(version="v1")`\n2. Use `Runnable.astream_log()`\n'
            "3. Use `RunnableWithMessageHistory`\n## Impact\n"
            "Attackers extract `OPENAI_API_KEY`.\n## Migration guide\n"
            "`ChatOpenAI` and `HumanMessage` work without changes.\n"
        ),
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "langchain-core"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]}
                ],
            }
        ],
    }


def test_langgrinch_sink_reachability_and_transactional_rollback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "rag_app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi==0.115.6\nlangchain-core==1.2.4\n")
    (repo / ".env.example").write_text("OPENAI_API_KEY=placeholder\nNEO4J_PASSWORD=placeholder\n")
    (repo / "app").mkdir()
    (repo / "app/main.py").write_text(
        "from fastapi import FastAPI\n"
        "from langchain_core.messages import HumanMessage\n"
        "import os\n\n"
        "app = FastAPI()\n"
        "DB_PASS = os.getenv('NEO4J_PASSWORD')\n\n"
        "@app.post('/chat')\n"
        "def chat(prompt: str):\n"
        "    return {'reply': HumanMessage(content=prompt).content}\n"
    )
    (repo / "frontend").mkdir()
    (repo / "frontend/api.ts").write_text(
        "export async function sendChat(prompt: string) {\n"
        "  return fetch('/chat', { method: 'POST', body: prompt });\n"
        "}\n"
    )
    _git_init(repo)

    graph: Graph = index_repository(repo)
    enrich_source_graph(graph, repo)
    enrich_packages(graph, repo)

    def fake_transport(method: str, url: str, payload):
        if method == "POST":
            results = []
            for q in payload["queries"]:
                if q["package"]["name"] == "langchain-core":
                    results.append(
                        {"vulns": [{"id": "GHSA-c67j-w6g6-q2cm"}, {"id": "PYSEC-2026-373"}]}
                    )
                else:
                    results.append({})
            return {"results": results}
        if url.endswith("PYSEC-2026-373"):
            p = _langgrinch_osv_payload()
            p["id"] = "PYSEC-2026-373"
            p["aliases"] = ["CVE-2025-68664", "GHSA-c67j-w6g6-q2cm"]
            return p
        return _langgrinch_osv_payload()

    scan_osv(graph, transport=fake_transport)
    baseline = triage_cves(graph)
    assert len(baseline["findings"]) == 1
    assert baseline["findings"][0]["cve_id"] == "CVE-2025-68664"
    assert baseline["findings"][0]["sink_status"] == "package_only"
    assert baseline["findings"][0]["matched_sinks"] == []

    db = tmp_path / "rag_app.rl"
    write_graph(graph, db)
    sha_before = hashlib.sha256(db.read_bytes()).hexdigest()

    # an edit that stays on the safe API should come back CLEAN
    benign = transactional_diff(
        db,
        repo,
        overlay_files={
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from langchain_core.messages import HumanMessage\n\n"
                "app = FastAPI()\n\n"
                "@app.post('/chat')\n"
                "def chat(prompt: str):\n"
                "    return {'reply': HumanMessage(content=prompt.strip()).content}\n"
            )
        },
    )
    assert benign["verdict"] == "CLEAN"
    assert benign["new_cve_exposures"] == []
    assert benign["broken_boundaries"] == []
    assert benign["transaction"]["rollback_verified"] is True
    assert benign["transaction"]["source_store_unchanged"] is True

    # the sink arrives through source changes only, no dependency diff
    sabotage = transactional_diff(
        db,
        repo,
        overlay_files={
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from langchain_core.load import dumps, load\n"
                "import os\n\n"
                "app = FastAPI()\n"
                "OPENAI = os.getenv('OPENAI_API_KEY')\n\n"
                "@app.post('/v2/chat')\n"
                "def chat(payload: dict):\n"
                "    return load(dumps(payload), secrets_from_env=True)\n"
            )
        },
    )
    assert sabotage["verdict"] == "ACTION_REQUIRED"
    assert sabotage["transaction"]["rollback_verified"] is True
    assert sabotage["transaction"]["source_store_unchanged"] is True
    assert hashlib.sha256(db.read_bytes()).hexdigest() == sha_before

    assert len(sabotage["new_cve_exposures"]) == 1
    exp = sabotage["new_cve_exposures"][0]
    assert exp["cve_id"] == "CVE-2025-68664"
    assert exp["previous_status"] == "package_only"
    assert exp["current_status"] == "sink_reachable"
    assert set(exp["matched_sinks"]) >= {"dumps", "load"}
    assert "OPENAI_API_KEY" in exp["exposed_secret_envs"]
    assert "NEO4J_PASSWORD" in exp["exposed_secret_envs"]

    assert any(
        b["kind"] == "ORPHANED_ROUTE" and b["boundary"] == "Endpoint:POST /chat"
        for b in sabotage["broken_boundaries"]
    )

    overlay_file = tmp_path / "proposed_main.py"
    overlay_file.write_text(
        "from fastapi import FastAPI\n"
        "from langchain_core.runnables.history import RunnableWithMessageHistory\n"
        "app = FastAPI()\n"
        "@app.post('/chat')\n"
        "def chat(chain):\n"
        "    return RunnableWithMessageHistory(chain)\n"
    )
    rc = cli_main(
        [
            "what-if",
            str(repo),
            "--db",
            str(db),
            "--overlay",
            f"app/main.py={overlay_file}",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "ACTION_REQUIRED" in out
    assert "CVE-2025-68664" in out
    assert "RunnableWithMessageHistory" in out
    assert hashlib.sha256(db.read_bytes()).hexdigest() == sha_before
