"""The real pipeline writing to a native database, with fake model and OSV
transports so nothing leaves the machine."""

import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from blastradius import search, supplychain
from blastradius.graph import Graph
from blastradius.pipeline import build_graph
from blastradius.queries import ImpactAnalyzer
from blastradius.store import export_seed, read_graph, write_graph


def git(root: Path, *arguments: str, environment: dict | None = None) -> str:
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *arguments],
        env={**os.environ, **(environment or {})},
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def checkout_repository(tmp_path):
    root = tmp_path / "repository"
    root.mkdir()
    files = {
        "compose.yaml": "services:\n  api:\n    build: ./api\n    env_file: ./api/runtime.env\n"
        "  web:\n    build: ./web\n",
        "api/__init__.py": "",
        "api/runtime.env": "FEATURE_ENABLED=private-runtime-value\n",
        "api/requirements.txt": "requests==2.31.0\n",
        "api/pricing.py": "import requests\ndef checkout_total():\n"
        "    return requests.get('https://rates.example.invalid/price').json()\n",
        "api/models.py": "from sqlmodel import SQLModel\nclass Order(SQLModel, table=True):\n"
        "    __tablename__='orders'\n    id: int\n",
        "api/routes.py": "import os\nfrom fastapi import APIRouter\n"
        "from .pricing import checkout_total as total\nfrom .models import Order\n"
        "from sqlmodel import select\nfrom generated.shop_pb2 import CheckoutRequest\n"
        "router=APIRouter(prefix='/v1')\n@router.post('/checkout')\n"
        "def checkout(session, key='private-default-value'):\n"
        "    enabled=os.getenv('FEATURE_ENABLED')\n    request=CheckoutRequest()\n"
        "    session.exec(select(Order))\n    return total()\n",
        "api/main.py": "from fastapi import FastAPI\nfrom .routes import router\n"
        "app=FastAPI()\napp.include_router(router, prefix='/api')\n",
        "schema.sql": "CREATE TABLE orders (id integer);\n",
        "shop.proto": 'syntax="proto3"; package shop; message CheckoutRequest { string id=1; }\n',
        "web/api.ts": "export function submit_checkout() { return fetch("
        "'http://api:8000/api/v1/checkout', {method:'POST'}); }\n",
        "web/app.ts": "import {submit_checkout as submit} from './api';\n"
        "export function checkout_screen() { return submit(); }\n",
    }
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    git(root, "init", "-b", "main")
    git(root, "config", "user.name", "Acceptance Author")
    git(root, "config", "user.email", "acceptance@example.invalid")
    for index, relative in enumerate((None, "api/pricing.py", "api/routes.py")):
        if relative:
            with (root / relative).open("a") as stream:
                stream.write(f"# Revision {index}\n")
        date = (datetime.now(timezone.utc) - timedelta(days=2 - index)).isoformat()
        git(root, "add", "--all")
        git(
            root,
            "commit",
            "-m",
            f"Checkout revision {index}",
            environment={
                "GIT_AUTHOR_DATE": date,
                "GIT_COMMITTER_DATE": date,
            },
        )
    return root


class CheckoutEncoder:
    def __init__(self):
        self.texts = []

    def embed(self, texts):
        for text in texts:
            self.texts.append(text)
            yield [1.0, 0.0, 0.0] if "checkout" in text.lower() else [0.0, 1.0, 0.0]


def fake_osv(requests: list):
    def transport(method, url, payload):
        requests.append((method, url, payload))
        if method == "POST" and url.endswith("/querybatch"):
            return {
                "results": [{"vulns": [{"id": "GHSA-local-checkout", "modified": "fixture"}]}]
                * len(payload["queries"])
            }
        if method == "GET" and url.endswith("/vulns/GHSA-local-checkout"):
            return {
                "id": "GHSA-local-checkout",
                "summary": "Fixture requests advisory",
                "aliases": ["CVE-2026-12345"],
                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                "affected": [
                    {"package": {"ecosystem": "PyPI", "name": "requests"}, "versions": ["2.31.0"]}
                ],
            }
        raise AssertionError(f"Unexpected fixture API request: {method} {url}")

    return transport


def test_complete_git_pipeline_native_roots_search_seed_and_privacy(
    checkout_repository, tmp_path, monkeypatch
):
    encoder, requests = CheckoutEncoder(), []
    monkeypatch.setattr(search, "_model", lambda _path, **_kwargs: encoder)
    monkeypatch.setattr(supplychain, "_http", fake_osv(requests))
    graph = build_graph(
        checkout_repository, scan_cves=True, embeddings=True, cache_dir=tmp_path / "cache"
    )
    database = tmp_path / "checkout.rl"
    write_graph(graph, database)
    saved = read_graph(database)
    assert saved.to_dict() == graph.to_dict()
    package = next(
        node.id
        for node in graph.nodes.values()
        if node.label == "Package" and node.properties["name"] == "requests"
    )
    assert graph.nodes[package].properties["version"] == "2.31.0"
    assert any(
        edge.source == "File:api/pricing.py" and edge.target == package
        for edge in graph.edges
        if edge.type == "IMPORTS_PKG"
    )
    expected = {"api/routes.py", "web/api.ts", "web/app.ts"}
    analyzer = ImpactAnalyzer(database)
    for target in (
        "Contract:sql:orders",
        "Contract:proto:shop.CheckoutRequest",
        "Service:compose.yaml:api",
        package,
        "Vulnerability:GHSA-local-checkout",
    ):
        report = analyzer.impact([target], hops=5)
        assert {item["path"] for item in report["affected"]} >= expected, target
    symbol_report = analyzer.impact(["Symbol:api/pricing.py:checkout_total:2"], hops=5)
    assert any(item["name"] == "checkout" for item in symbol_report["affected_symbols"])
    assert {item["path"] for item in symbol_report["affected"]} >= expected
    triage = supplychain.triage_cves(saved)
    assert triage["counts"]["reachable"] == 1
    finding = triage["reachable"][0]
    assert finding["evidence"]["nodes"][-1] == package
    assert "File:api/routes.py" in finding["evidence"]["nodes"]
    assert "File:api/pricing.py" in finding["evidence"]["nodes"]
    assert requests[0][2]["queries"] == [
        {"package": {"ecosystem": "PyPI", "name": "requests"}, "version": "2.31.0"}
    ]
    result = search.search_code_graph(database, "checkout payment", limit=50)
    assert any(
        item["id"] == "Symbol:api/pricing.py:checkout_total:2"
        and "vector" in {reason["kind"] for reason in item["reasons"]}
        for item in result["matches"]
    )
    lexical = search.search_code_graph(database, "checkout_total", semantic=False)
    assert any(
        item["id"] == "Symbol:api/pricing.py:checkout_total:2"
        and "fulltext" in {reason["kind"] for reason in item["reasons"]}
        for item in lexical["matches"]
    )
    seed = tmp_path / "checkout.seed.json"
    export_seed(saved, seed)
    assert Graph.from_dict(json.loads(seed.read_text())).to_dict() == saved.to_dict()
    assert len([node for node in saved.nodes.values() if node.label == "Commit"]) == 3
    assert saved.nodes["File:api/pricing.py"].properties["churn_90d"] == 2
    serialized = json.dumps(saved.to_dict())
    assert "acceptance@example.invalid" not in serialized
    assert "private-runtime-value" not in serialized
    assert "private-default-value" not in serialized
    assert not any("private-" in text for text in encoder.texts)
    assert all("embedding" not in item["properties"] for item in result["matches"])


def test_pipeline_defaults_are_offline_and_history_can_be_disabled(
    checkout_repository, monkeypatch
):
    def forbidden(*args, **kwargs):
        raise AssertionError("Default indexing attempted optional model/network work")

    monkeypatch.setattr(supplychain, "_http", forbidden)
    monkeypatch.setattr(search, "_model", forbidden)
    graph = build_graph(checkout_repository, history=False)
    assert any(node.label == "Package" for node in graph.nodes.values())
    assert not any(
        node.label in {"Commit", "Author", "Vulnerability"} for node in graph.nodes.values()
    )
    assert "embedding" not in graph.metadata and "osv" not in graph.metadata
    assert not any("embedding" in node.properties for node in graph.nodes.values())


@pytest.mark.parametrize(
    "name,value",
    [
        ("max_commits", 0),
        ("max_commits", True),
        ("max_commits", 10001),
        ("max_symbols", 0),
        ("max_symbols", True),
    ],
)
def test_pipeline_invalid_bounds_are_rejected_even_for_disabled_optional_passes(
    tmp_path, name, value
):
    (tmp_path / "main.py").write_text("VALUE=1\n")
    with pytest.raises(ValueError, match=name):
        build_graph(tmp_path, history=False, **{name: value})


@pytest.mark.parametrize("vectors", [[], [[1.0]], [[float("nan"), 1.0, 0.0]]])
def test_invalid_semantic_encoder_falls_back_to_real_fulltext(
    checkout_repository, tmp_path, monkeypatch, vectors
):
    graph = build_graph(checkout_repository, history=False)
    search.embed_symbols(graph, model=CheckoutEncoder())
    database = tmp_path / "checkout.rl"
    write_graph(graph, database)

    class EmptyEncoder:
        def embed(self, _texts):
            return iter(vectors)

    monkeypatch.setattr(search, "_model", lambda _path, **_kwargs: EmptyEncoder())
    result = search.search_code_graph(database, "checkout total")
    assert result["matches"]
    assert any("Semantic search unavailable" in warning for warning in result["warnings"])
    assert any(
        reason["kind"] == "fulltext" for item in result["matches"] for reason in item["reasons"]
    )
