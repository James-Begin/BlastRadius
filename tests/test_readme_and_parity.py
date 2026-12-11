"""Verify README Cypher snippets, committed .rl stores, and Python/CLI parity on Relate 1.6.0."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import relate

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
LGB_DB = ROOT / "demos" / "llm-graph-builder.rl"


def _extract_readme_cypher(marker: str) -> str:
    text = README.read_text(encoding="utf-8")
    pattern = re.compile(
        r"relate --load [^\n]+--mode table -c \"\n(.*?)\"",
        re.DOTALL,
    )
    for match in pattern.finditer(text):
        query = match.group(1).strip()
        if marker in query:
            return query
    raise AssertionError(f"Could not locate README query containing {marker!r}")


def _run_python_query(db: Path, query: str) -> list[dict[str, object]]:
    conn = relate.connect(str(db), read_only=True)
    try:
        cur = conn.execute(query)
        cols = [d[0] for d in cur.description]
        return [
            dict(row) if isinstance(row, dict) else dict(zip(cols, row, strict=True))
            for row in cur.fetchall()
        ]
    finally:
        conn.close()


def _run_cli_query(binary: str, db: Path, query: str) -> list[dict[str, object]]:
    proc = subprocess.run(
        [binary, "--database", str(db), "--read-only", "--mode", "jsonl", "-c", query],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    rows: list[dict[str, object]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            rows.append(json.loads(line))
    return rows


def test_readme_orphaned_route_query_matches_documented_output():
    query = _extract_readme_cypher("CALLS_ROUTE")
    rows = _run_python_query(LGB_DB, query)
    assert rows == [
        {
            "caller": "backend/locustperf.py",
            "line": 41,
            "route": "GET /sources_list",
        }
    ]


def test_readme_hybrid_fulltext_vector_query_matches_documented_output():
    query = _extract_readme_cypher("VECTOR INDEX symbol_vec")
    rows = _run_python_query(LGB_DB, query)
    assert len(rows) == 5
    by_id = {row["id"]: row for row in rows}
    assert by_id["Endpoint:POST /sources_list"]["matched_by"] == ["fulltext"]
    assert by_id["Endpoint:GET /sources_list"]["matched_by"] == ["fulltext"]
    assert by_id["Symbol:backend/score.py:get_source_list:337"]["matched_by"] == ["vector"]
    assert by_id["Symbol:backend/src/main.py:get_source_list_from_graph:740"]["matched_by"] == [
        "vector"
    ]
    score_self = float(by_id["Symbol:backend/score.py:get_source_list:337"]["top_score"])
    score_helper = float(
        by_id["Symbol:backend/src/main.py:get_source_list_from_graph:740"]["top_score"]
    )
    assert score_self == pytest.approx(1.0, abs=1e-3)
    assert score_helper == pytest.approx(0.939, abs=1e-3)


def test_all_committed_rl_stores_open_readonly_with_indexes():
    stores = [
        ROOT / "demos" / "checkout.rl",
        ROOT / "demos" / "llm-graph-builder.rl",
        ROOT / "demos" / "fastapi-fullstack.rl",
        ROOT / "demos" / "opentelemetry-demo.rl",
        ROOT / "demos" / "replays" / "r1" / "baseline.rl",
        ROOT / "demos" / "replays" / "r2" / "baseline.rl",
        ROOT / "demos" / "replays" / "r3" / "baseline.rl",
    ]
    for db in stores:
        assert db.exists(), f"Missing committed store: {db}"
        rows = _run_python_query(db, "MATCH (n:Entity) RETURN count(n) AS count")
        assert rows[0]["count"] > 0, f"Empty store: {db}"
        indexes = {row["name"] for row in _run_python_query(db, "SHOW INDEXES")}
        assert "entity_id_key" in indexes, f"Missing entity_id_key in {db}"
        assert "search_entities" in indexes, f"Missing search_entities in {db}"


def test_stock_relate_cli_matches_python_on_readme_queries():
    binary = os.environ.get("RELATE_BINARY")
    if not binary:
        pytest.skip("Set RELATE_BINARY to run stock Relate CLI parity checks")
    for marker in ("CALLS_ROUTE", "VECTOR INDEX symbol_vec"):
        query = _extract_readme_cypher(marker)
        py_rows = _run_python_query(LGB_DB, query)
        cli_rows = _run_cli_query(binary, LGB_DB, query)
        assert cli_rows == py_rows, f"CLI vs Python parity mismatch for {marker}"


def test_hard51_offline_verifier_matches_docs():
    proc = subprocess.run(
        ["python3", str(ROOT / "benchmarks" / "verify_hard51.py"), "--check-readme"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"verify_hard51.py failed:\n{proc.stdout}\n{proc.stderr}"
