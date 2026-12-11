"""Independent plain-Python oracle verifying Relate Cypher invariants on all 3 committed repos.

This module shares no query code with ``blastradius``: it reads raw exported graph JSON
(``web/public/seeds/*.seed.json``) with Python standard-library sets/dicts only, computes
five graph invariants from scratch, and asserts 100% row-for-row agreement against live
Cypher queries executed on the committed ``demos/*.rl`` stores with ``relate-db``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import relate

ROOT = Path(__file__).resolve().parents[1]
REPOS = ("llm-graph-builder", "fastapi-fullstack", "opentelemetry-demo")


def _load_seed(repo: str) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    data = json.loads((ROOT / "web" / "public" / "seeds" / f"{repo}.seed.json").read_text("utf-8"))
    nodes = {n["id"]: n for n in data["nodes"]}
    return nodes, data["edges"]


def _query_rl(repo: str, cypher: str) -> list[dict[str, Any]]:
    conn = relate.connect(str(ROOT / "demos" / f"{repo}.rl"), read_only=True)
    try:
        cur = conn.execute(cypher)
        return [row.to_dict() for row in cur.fetchall()]
    finally:
        conn.close()


def _oracle_orphaned_routes(
    nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]]
) -> set[tuple[str, int | None, str]]:
    exposed = {e["target"] for e in edges if e["type"] == "EXPOSES_ROUTE"}
    out: set[tuple[str, int | None, str]] = set()
    for e in edges:
        if e["type"] != "CALLS_ROUTE":
            continue
        src = nodes.get(e["source"])
        dst = nodes.get(e["target"])
        if not src or not dst or src.get("label") != "File" or dst.get("label") != "Endpoint":
            continue
        if dst["properties"].get("origin") is not None or e["target"] in exposed:
            continue
        out.add((src["properties"]["path"], e["properties"].get("line"), dst["properties"]["name"]))
    return out


def _oracle_orphaned_contracts(
    nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]]
) -> set[tuple[str, str, str]]:
    declared = {e["target"] for e in edges if e["type"] == "DECLARES_CONTRACT"}
    out: set[tuple[str, str, str]] = set()
    for e in edges:
        if e["type"] not in {"READS_CONTRACT", "WRITES_CONTRACT"}:
            continue
        src = nodes.get(e["source"])
        dst = nodes.get(e["target"])
        if not src or not dst or src.get("label") != "File" or dst.get("label") != "Contract":
            continue
        if e["target"] in declared:
            continue
        out.add((src["properties"]["path"], e["type"], dst["id"]))
    return out


def _oracle_undeclared_envs(
    nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]]
) -> set[tuple[str, str]]:
    declared = {e["target"] for e in edges if e["type"] == "DECLARES_ENV"}
    out: set[tuple[str, str]] = set()
    for e in edges:
        if e["type"] != "READS_ENV" or e["properties"].get("has_default"):
            continue
        src = nodes.get(e["source"])
        dst = nodes.get(e["target"])
        if not src or not dst or src.get("label") != "File" or dst.get("label") != "EnvVar":
            continue
        if dst["properties"].get("service") is not None or e["target"] in declared:
            continue
        out.add((src["properties"]["path"], dst["properties"]["name"]))
    return out


def _oracle_missing_service_envs(
    nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]]
) -> set[tuple[str, str, str]]:
    declared = {e["target"] for e in edges if e["type"] == "DECLARES_ENV"}
    svcs_with_env = {
        e["source"]
        for e in edges
        if e["type"] == "DECLARES_ENV" and nodes.get(e["source"], {}).get("label") == "Service"
    }
    out: set[tuple[str, str, str]] = set()
    for e in edges:
        if e["type"] != "READS_ENV" or e["properties"].get("has_default"):
            continue
        src = nodes.get(e["source"])
        dst = nodes.get(e["target"])
        if not src or not dst or src.get("label") != "File" or dst.get("label") != "EnvVar":
            continue
        svc_id = dst["properties"].get("service")
        if not svc_id or e["target"] in declared or svc_id not in svcs_with_env:
            continue
        svc_name = nodes[svc_id]["properties"]["name"]
        out.add((src["properties"]["path"], svc_name, dst["properties"]["name"]))
    return out


def _oracle_exposed_advisories(
    nodes: dict[str, dict[str, Any]], edges: list[dict[str, Any]]
) -> set[tuple[str, str, str, str]]:
    file_routes: dict[str, set[str]] = {}
    file_pkgs: dict[str, set[str]] = {}
    pkg_vulns: dict[str, set[str]] = {}
    for e in edges:
        t = e["type"]
        if t == "EXPOSES_ROUTE":
            file_routes.setdefault(e["source"], set()).add(e["target"])
        elif t == "IMPORTS_PKG":
            file_pkgs.setdefault(e["source"], set()).add(e["target"])
        elif t == "AFFECTS":
            pkg_vulns.setdefault(e["target"], set()).add(e["source"])
    out: set[tuple[str, str, str, str]] = set()
    for fid, eps in file_routes.items():
        fnode = nodes.get(fid)
        if not fnode or fnode.get("label") != "File":
            continue
        for pid in file_pkgs.get(fid, ()):
            pnode = nodes.get(pid)
            if not pnode or pnode.get("label") != "Package":
                continue
            for vid in pkg_vulns.get(pid, ()):
                vnode = nodes.get(vid)
                if not vnode or vnode.get("label") != "Vulnerability":
                    continue
                for eid in eps:
                    enode = nodes.get(eid)
                    if enode and enode.get("label") == "Endpoint":
                        out.add(
                            (
                                enode["properties"]["name"],
                                fnode["properties"]["path"],
                                pnode["properties"]["name"],
                                vnode["properties"]["name"],
                            )
                        )
    return out


@pytest.mark.parametrize("repo", REPOS)
def test_oracle_matches_relate_orphaned_routes(repo: str) -> None:
    nodes, edges = _load_seed(repo)
    expected = _oracle_orphaned_routes(nodes, edges)
    rows = _query_rl(
        repo,
        "MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint) "
        "WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e) "
        "RETURN f.path AS caller, c.line AS line, e.name AS route",
    )
    actual = {(r["caller"], r["line"], r["route"]) for r in rows}
    assert actual == expected


@pytest.mark.parametrize("repo", REPOS)
def test_oracle_matches_relate_orphaned_contracts(repo: str) -> None:
    nodes, edges = _load_seed(repo)
    expected = _oracle_orphaned_contracts(nodes, edges)
    rows = _query_rl(
        repo,
        "MATCH (f:File)-[r:READS_CONTRACT|WRITES_CONTRACT]->(c:Contract) "
        "WHERE NOT EXISTS { MATCH (:Entity)-[:DECLARES_CONTRACT]->(c) } "
        "RETURN f.path AS file, type(r) AS rel, c.id AS cid",
    )
    actual = {(r["file"], r["rel"], r["cid"]) for r in rows}
    assert actual == expected


@pytest.mark.parametrize("repo", REPOS)
def test_oracle_matches_relate_undeclared_envs(repo: str) -> None:
    nodes, edges = _load_seed(repo)
    expected = _oracle_undeclared_envs(nodes, edges)
    rows = _query_rl(
        repo,
        "MATCH (f:File)-[r:READS_ENV]->(e:EnvVar) "
        "WHERE e.service IS NULL AND coalesce(r.has_default, false) = false "
        "AND NOT EXISTS { MATCH (:Entity)-[:DECLARES_ENV]->(e) } "
        "RETURN f.path AS file, e.name AS env_name",
    )
    actual = {(r["file"], r["env_name"]) for r in rows}
    assert actual == expected


@pytest.mark.parametrize("repo", REPOS)
def test_oracle_matches_relate_missing_service_envs(repo: str) -> None:
    nodes, edges = _load_seed(repo)
    expected = _oracle_missing_service_envs(nodes, edges)
    rows = _query_rl(
        repo,
        "MATCH (f:File)-[r:READS_ENV]->(e:EnvVar) "
        "WHERE e.service IS NOT NULL AND coalesce(r.has_default, false) = false "
        "AND NOT EXISTS { MATCH (:Entity)-[:DECLARES_ENV]->(e) } "
        "MATCH (svc:Service {id: e.service}) "
        "WHERE EXISTS { MATCH (svc)-[:DECLARES_ENV]->(:EnvVar) } "
        "RETURN f.path AS file, svc.name AS service_name, e.name AS env_name",
    )
    actual = {(r["file"], r["service_name"], r["env_name"]) for r in rows}
    assert actual == expected


@pytest.mark.parametrize("repo", REPOS)
def test_oracle_matches_relate_exposed_advisories(repo: str) -> None:
    nodes, edges = _load_seed(repo)
    expected = _oracle_exposed_advisories(nodes, edges)
    rows = _query_rl(
        repo,
        "MATCH (ep:Endpoint)<-[:EXPOSES_ROUTE]-(f:File)-[:IMPORTS_PKG]->(p:Package)"
        "<-[:AFFECTS]-(v:Vulnerability) "
        "RETURN ep.name AS route, f.path AS file, p.name AS package, v.name AS advisory",
    )
    actual = {(r["route"], r["file"], r["package"], r["advisory"]) for r in rows}
    assert actual == expected
