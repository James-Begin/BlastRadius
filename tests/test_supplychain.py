from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius import supplychain
from blastradius.graph import Graph
from blastradius.indexer import index_repository
from blastradius.supplychain import enrich_packages, scan_osv, triage_cves


def write(root: Path, name: str, content) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content) if isinstance(content, dict) else content)


def packages(graph: Graph, name: str | None = None):
    return [
        node
        for node in graph.nodes.values()
        if node.label == "Package" and (name is None or node.properties["name"] == name)
    ]


def package(graph: Graph, name: str, version: str = "1.0.0", **properties) -> str:
    return graph.add_node(
        "Package",
        f"npm:{name}@{version}",
        name=name,
        version=version,
        ecosystem="npm",
        version_known=True,
        **properties,
    )


def advisory(name: str = "leaf", advisory_id: str = "GHSA-test-0001") -> dict:
    return {
        "id": advisory_id,
        "modified": "2026-11-14T00:00:00Z",
        "summary": "Fixture advisory",
        "aliases": ["CVE-2026-12345"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
            }
        ],
    }


def static_entrypoint(graph: Graph, file: str) -> str:
    node = graph.add_node("Endpoint", "GET /fixture", method="GET", path="/fixture")
    graph.add_edge(f"File:{file}", "EXPOSES_ROUTE", node, file=file, line=1)
    return node


@pytest.mark.parametrize("version", [1, 2, 3])
def test_npm_lock_versions_preserve_nested_resolution_and_transitive_paths(tmp_path: Path, version):
    write(tmp_path, "package.json", {"dependencies": {"wrapper": "^1.0.0"}})
    if version == 1:
        lock = {
            "lockfileVersion": 1,
            "dependencies": {
                "wrapper": {
                    "version": "1.0.0",
                    "requires": {"leaf": "^1"},
                    "dependencies": {"leaf": {"version": "1.0.0"}},
                },
                "leaf": {"version": "2.0.0"},
            },
        }
    else:
        lock = {
            "lockfileVersion": version,
            "packages": {
                "": {"dependencies": {"wrapper": "^1.0.0"}},
                "node_modules/wrapper": {"version": "1.0.0", "dependencies": {"leaf": "^1"}},
                "node_modules/wrapper/node_modules/leaf": {"version": "1.0.0"},
                "node_modules/leaf": {"version": "2.0.0"},
            },
        }
    write(tmp_path, "package-lock.json", lock)
    write(tmp_path, "src/api.ts", 'import wrapper from "wrapper";\nwrapper();\n')
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert len(packages(graph)) == 3
    wrapper = packages(graph, "wrapper")[0]
    nested = next(node for node in packages(graph, "leaf") if node.properties["version"] == "1.0.0")
    hoisted = next(
        node for node in packages(graph, "leaf") if node.properties["version"] == "2.0.0"
    )
    assert wrapper.properties["is_direct"] is True
    assert any(
        edge.source == wrapper.id and edge.target == nested.id and edge.type == "DEPENDS_ON"
        for edge in graph.edges
    )
    assert not any(edge.source == wrapper.id and edge.target == hoisted.id for edge in graph.edges)
    assert any(
        edge.source == "File:src/api.ts"
        and edge.target == wrapper.id
        and edge.type == "IMPORTS_PKG"
        for edge in graph.edges
    )
    static_entrypoint(graph, "src/api.ts")
    vulnerability = graph.add_node("Vulnerability", "fixture", name="fixture")
    graph.add_edge(vulnerability, "AFFECTS", nested.id)
    graph.add_edge(vulnerability, "AFFECTS", hoisted.id)
    result = triage_cves(graph)
    assert result["counts"] == {"reachable": 1, "unknown": 0, "not_observed": 1}
    assert result["reachable"][0]["evidence"]["nodes"] == [
        "Endpoint:GET /fixture",
        "File:src/api.ts",
        wrapper.id,
        nested.id,
    ]


def test_package_json_exact_and_unresolved_ranges_are_not_fabricated(tmp_path: Path):
    write(
        tmp_path,
        "package.json",
        {
            "dependencies": {
                "exact": "1.2.3",
                "ranged": "^2.0",
                "private": "https://user:private-token@example.invalid/a.tgz",
            }
        },
    )
    write(tmp_path, "main.js", 'import exact from "exact";\nimport("ranged");\n')
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert packages(graph, "exact")[0].properties["version_known"] is True
    assert packages(graph, "ranged")[0].properties["version_known"] is False
    assert graph.metadata["supplychain"]["incomplete"] is True
    serialized = json.dumps(graph.to_dict())
    assert "private-token" not in serialized
    assert "example.invalid" not in serialized
    seen = []
    scan_osv(
        graph, transport=lambda method, url, payload: seen.append(payload) or {"results": [{}]}
    )
    assert len(seen[0]["queries"]) == 1
    assert graph.metadata["osv"]["not_scannable_packages"] == 2
    assert graph.metadata["osv"]["complete"] is False


def test_python_pins_uv_dependencies_aliases_and_scope(tmp_path: Path):
    write(
        tmp_path,
        "backend/requirements.txt",
        "PyYAML==6.0.1\nrequests>=2\n-e https://user:secret@example.invalid/pkg\n",
    )
    write(
        tmp_path,
        "backend/uv.lock",
        """version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{name = "requests"}]
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://user:secret@example.invalid/simple" }
dependencies = [{name = "urllib3"}]
[[package]]
name = "urllib3"
version = "1.26.5"
source = { registry = "https://pypi.org/simple" }
""",
    )
    write(tmp_path, "backend/main.py", "import yaml\nimport requests\n")
    write(tmp_path, "other/requirements.txt", "requests==2.30.0\n")
    write(tmp_path, "other/main.py", "import requests\n")
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    requests = next(
        node for node in packages(graph, "requests") if node.properties["scope"] == "backend"
    )
    urllib3 = packages(graph, "urllib3")[0]
    assert requests.properties["is_direct"] is True
    assert any(
        edge.source == requests.id and edge.target == urllib3.id and edge.type == "DEPENDS_ON"
        for edge in graph.edges
    )
    imported = [
        graph.nodes[edge.target]
        for edge in graph.edges
        if edge.source == "File:backend/main.py" and edge.type == "IMPORTS_PKG"
    ]
    assert {node.properties["name"] for node in imported} == {"pyyaml", "requests"}
    assert all(node.properties["scope"] == "backend" for node in imported)
    assert "secret" not in json.dumps(graph.to_dict())


def test_local_python_import_and_type_only_ts_do_not_create_package_path(tmp_path: Path):
    write(tmp_path, "requirements.txt", "requests==2.31.0\n")
    write(tmp_path, "requests.py", "value = 1\n")
    write(tmp_path, "main.py", "import requests\n")
    write(tmp_path, "package.json", {"dependencies": {"types": "1.0.0"}})
    write(
        tmp_path,
        "main.ts",
        'import type { Thing } from "types";\nexport type { Thing } from "types";\n',
    )
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert not any(edge.type == "IMPORTS_PKG" for edge in graph.edges)


def test_enrichment_is_repeatable_and_preserves_file_dependencies(tmp_path: Path):
    write(tmp_path, "package.json", {"dependencies": {"one": "1.0.0"}})
    write(tmp_path, "main.ts", 'import {go} from "./local"; import one from "one";\n')
    write(tmp_path, "local.ts", "export function go() {}\n")
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    first = graph.to_dict()
    enrich_packages(graph, tmp_path)
    assert graph.to_dict() == first
    write(tmp_path, "package.json", {"dependencies": {"two": "2.0.0"}})
    enrich_packages(graph, tmp_path)
    assert not packages(graph, "one")
    assert len(packages(graph, "two")) == 1
    assert any(
        edge.type == "DEPENDS_ON"
        and edge.source == "File:main.ts"
        and edge.target == "File:local.ts"
        for edge in graph.edges
    )
    graph.to_dict()


def test_malformed_manifests_are_warnings_without_source_leakage(tmp_path: Path):
    write(tmp_path, "package-lock.json", {"lockfileVersion": []})
    write(tmp_path, "uv.lock", 'package = "bad"\n')
    write(tmp_path, "requirements.txt", "invalid@@https://user:secret@example.invalid/\n")
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert graph.metadata["supplychain"]["incomplete"] is True
    assert "secret" not in json.dumps(graph.to_dict())


def test_osv_batch_hydrates_details_scores_and_reuses_cache(tmp_path: Path):
    graph = Graph()
    target = package(graph, "leaf")
    calls = []

    def transport(method, url, payload):
        calls.append((method, url, payload))
        return (
            {"results": [{"vulns": [{"id": "GHSA-test-0001", "modified": "v1"}]}]}
            if method == "POST"
            else advisory()
        )

    scan_osv(graph, cache_dir=tmp_path / "cache", transport=transport)
    assert [method for method, _, _ in calls] == ["POST", "GET"]
    assert graph.nodes["Vulnerability:GHSA-test-0001"].properties["cvss"] == 9.8
    affects = next(edge for edge in graph.edges if edge.type == "AFFECTS")
    assert affects.target == target
    assert affects.properties["fixed_versions"] == ["1.2.0"]
    assert graph.metadata["osv"]["complete"] is True
    calls.clear()
    scan_osv(graph, cache_dir=tmp_path / "cache", transport=transport)
    assert calls == []
    assert graph.metadata["osv"]["cached_responses"] == 2
    assert len([edge for edge in graph.edges if edge.type == "AFFECTS"]) == 1
    graph.to_dict()


def test_osv_paginates_only_queries_with_next_tokens():
    graph = Graph()
    package(graph, "a")
    package(graph, "b")
    posts = []

    def transport(method, url, payload):
        if method == "GET":
            return advisory("a", url.rsplit("/", 1)[-1])
        posts.append(payload)
        if len(posts) == 1:
            return {
                "results": [{"vulns": [{"id": "GHSA-test-0001"}], "next_page_token": "next"}, {}]
            }
        return {"results": [{"vulns": [{"id": "GHSA-test-0002"}]}]}

    scan_osv(graph, transport=transport)
    assert len(posts[0]["queries"]) == 2
    assert posts[1]["queries"] == [
        {"package": {"ecosystem": "npm", "name": "a"}, "version": "1.0.0", "page_token": "next"}
    ]
    assert len([node for node in graph.nodes.values() if node.label == "Vulnerability"]) == 2
    assert graph.metadata["osv"]["complete"] is True


@pytest.mark.parametrize("failure", ["batch", "details", "shape", "repeated_token"])
def test_osv_failures_never_report_complete_clean_coverage(failure):
    graph = Graph()
    target = package(graph, "leaf")

    def transport(method, url, payload):
        if failure == "batch" or (failure == "details" and method == "GET"):
            raise OSError("offline")
        if failure == "shape":
            return {"results": []}
        if failure == "repeated_token":
            return {"results": [{"next_page_token": "same"}]}
        return {"results": [{"vulns": [{"id": "GHSA-test-0001"}]}]}

    scan_osv(graph, transport=transport)
    assert graph.metadata["osv"]["complete"] is False
    assert graph.nodes[target].properties["osv_status"] != "scanned"
    assert any(warning.startswith("OSV:") for warning in graph.warnings)


def test_osv_bounds_unique_package_queries(monkeypatch):
    monkeypatch.setattr(supplychain, "MAX_PACKAGES", 2)
    monkeypatch.setattr(supplychain, "BATCH_SIZE", 3)
    graph = Graph()
    for name in "abcd":
        package(graph, name)
    queried = []

    def transport(method, url, payload):
        queried.extend(payload["queries"])
        return {"results": [{} for _ in payload["queries"]]}

    scan_osv(graph, transport=transport)
    assert len(queried) == 2
    assert graph.metadata["osv"]["failed_packages"] == 2
    assert graph.metadata["osv"]["complete"] is False


def test_osv_invalid_scores_withdrawn_and_mismatched_records_are_safe():
    for mode in ("score", "withdrawn", "mismatch"):
        graph = Graph()
        package(graph, "leaf")
        detail = advisory("other" if mode == "mismatch" else "leaf")
        detail["severity"] = [{"type": "CVSS_V3", "score": "CVSS:3.1/invalid"}]
        if mode == "withdrawn":
            detail["withdrawn"] = "2026-11-14T00:00:00Z"
        scan_osv(
            graph,
            transport=lambda method, url, payload, detail=detail: (
                {"results": [{"vulns": [{"id": detail["id"]}]}]} if method == "POST" else detail
            ),
        )
        vulns = [node for node in graph.nodes.values() if node.label == "Vulnerability"]
        if mode == "score":
            assert vulns[0].properties["severity"] == "UNKNOWN"
        else:
            assert vulns == []
        if mode == "mismatch":
            assert graph.metadata["osv"]["complete"] is False


def test_triage_distinguishes_dormant_imports_and_unobserved_packages():
    graph = Graph()
    exposed = graph.add_node("File", "route.py", path="route.py")
    helper = graph.add_node("File", "helper.py", path="helper.py")
    dormant = graph.add_node("File", "script.py", path="script.py")
    static_entrypoint(graph, "route.py")
    direct, transitive = package(graph, "direct"), package(graph, "transitive")
    imported, unused = package(graph, "dormant"), package(graph, "unused")
    graph.add_edge(exposed, "IMPORTS", helper)
    graph.add_edge(helper, "IMPORTS_PKG", direct)
    graph.add_edge(direct, "DEPENDS_ON", transitive)
    graph.add_edge(dormant, "IMPORTS_PKG", imported)
    graph.add_edge(transitive, "DEPENDS_ON", direct)  # cycle terminates
    vulnerability = graph.add_node("Vulnerability", "fixture", name="fixture", severity="HIGH")
    for target in (transitive, imported, unused):
        graph.add_edge(vulnerability, "AFFECTS", target)
    result = triage_cves(graph)
    assert result["counts"] == {"reachable": 1, "unknown": 1, "not_observed": 1}
    assert result["reachable"][0]["evidence"]["nodes"] == [
        "Endpoint:GET /fixture",
        exposed,
        helper,
        direct,
        transitive,
    ]
    assert all(
        "safety" in finding["interpretation"]
        for finding in result["unknown"] + result["not_observed"]
    )
    graph.metadata["osv"] = {"complete": False}
    assert triage_cves(graph)["counts"] == {"reachable": 1, "unknown": 2, "not_observed": 0}


def test_symbol_endpoint_paths_and_per_package_severity():
    graph = Graph()
    source = graph.add_node("File", "api.py", path="api.py")
    symbol = graph.add_node("Symbol", "handler", name="handler")
    endpoint = graph.add_node("Endpoint", "GET /", method="GET", path="/")
    target = package(graph, "leaf")
    graph.add_edge(source, "DECLARES", symbol)
    graph.add_edge(symbol, "EXPOSES_ROUTE", endpoint)
    graph.add_edge(source, "IMPORTS_PKG", target)
    vulnerability = graph.add_node(
        "Vulnerability", "fixture", name="fixture", severity="LOW", cvss=2.0
    )
    graph.add_edge(
        vulnerability, "AFFECTS", target, severity="HIGH", cvss=8.1, fixed_versions=["2.0.0"]
    )
    finding = triage_cves(graph)["reachable"][0]
    assert finding["evidence"]["nodes"] == [endpoint, symbol, source, target]
    assert finding["severity"] == "HIGH"
    assert finding["cvss"] == 8.1


def test_npm_workspace_uses_ancestor_lock_versions(tmp_path: Path):
    write(tmp_path, "package.json", {"workspaces": ["apps/web"]})
    write(tmp_path, "apps/web/package.json", {"dependencies": {"leaf": "^1.0.0"}})
    write(
        tmp_path,
        "package-lock.json",
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"workspaces": ["apps/web"]},
                "apps/web": {"dependencies": {"leaf": "^1.0.0"}},
                "node_modules/leaf": {"version": "1.0.0"},
            },
        },
    )
    write(tmp_path, "apps/web/main.ts", 'import leaf from "leaf";\n')
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert len(packages(graph, "leaf")) == 1
    leaf = packages(graph, "leaf")[0]
    assert leaf.properties["version_known"] is True
    assert leaf.properties["is_direct"] is True
    assert any(
        edge.source == "File:apps/web/main.ts"
        and edge.target == leaf.id
        and edge.type == "IMPORTS_PKG"
        for edge in graph.edges
    )


def test_identical_npm_versions_in_different_scopes_share_osv_query_not_graph_identity(
    tmp_path: Path,
):
    for scope in ("one", "two"):
        write(tmp_path, f"{scope}/package.json", {"dependencies": {"leaf": "1.0.0"}})
        write(tmp_path, f"{scope}/main.ts", 'import leaf from "leaf";\n')
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert len(packages(graph, "leaf")) == 2
    assert len({node.id for node in packages(graph, "leaf")}) == 2
    queries = []

    def transport(method, url, payload):
        if method == "POST":
            queries.extend(payload["queries"])
            return {"results": [{"vulns": [{"id": "GHSA-test-0001"}]}]}
        return advisory()

    scan_osv(graph, transport=transport)
    assert len(queries) == 1
    assert len([edge for edge in graph.edges if edge.type == "AFFECTS"]) == 2


def test_osv_affected_severity_overrides_global_and_is_preserved_per_package():
    graph = Graph()
    package(graph, "a")
    package(graph, "b")
    detail = advisory("a")
    detail["severity"] = [{"score": "3.0"}]
    detail["affected"][0]["severity"] = [{"score": "9.8"}]
    detail["affected"].append(
        {
            "package": {"ecosystem": "npm", "name": "b"},
            "severity": [{"score": "4.2"}],
            "ranges": None,
        }
    )

    def transport(method, url, payload):
        if method == "POST":
            return {"results": [{"vulns": [{"id": detail["id"]}]} for _ in payload["queries"]]}
        return detail

    scan_osv(graph, transport=transport)
    findings = {finding["package"]: finding for finding in triage_cves(graph)["findings"]}
    assert findings["a"]["cvss"] == 9.8
    assert findings["b"]["cvss"] == 4.2
    assert graph.nodes["Vulnerability:GHSA-test-0001"].properties["cvss"] == 9.8


def test_corrupt_osv_cache_is_replaced_without_crashing(tmp_path: Path):
    graph = Graph()
    package(graph, "leaf")

    def transport(method, url, payload):
        return {"results": [{}]}

    scan_osv(graph, cache_dir=tmp_path / "cache", transport=transport)
    cache_file = next((tmp_path / "cache").glob("*.json"))
    cache_file.write_text("[]")
    scan_osv(graph, cache_dir=tmp_path / "cache", transport=transport)
    assert graph.metadata["osv"]["complete"] is True
    assert graph.metadata["osv"]["network_requests"] == 1


def test_osv_advisory_limit_and_invalid_package_metadata_are_explicit(monkeypatch):
    monkeypatch.setattr(supplychain, "MAX_ADVISORIES", 1)
    graph = Graph()
    package(graph, "leaf")
    graph.add_node("Package", "invalid", name=["not-a-string"], version="1.0.0", ecosystem="npm")

    def transport(method, url, payload):
        if method == "POST":
            return {"results": [{"vulns": [{"id": "GHSA-test-0001"}, {"id": "GHSA-test-0002"}]}]}
        return advisory()

    scan_osv(graph, transport=transport)
    assert graph.metadata["osv"]["complete"] is False
    assert graph.metadata["osv"]["not_scannable_packages"] == 1
    assert len([node for node in graph.nodes.values() if node.label == "Vulnerability"]) == 1


def test_failed_rescan_removes_stale_advisories():
    graph = Graph()
    package(graph, "leaf")
    scan_osv(
        graph,
        transport=lambda method, url, payload: (
            {"results": [{"vulns": [{"id": "GHSA-test-0001"}]}]} if method == "POST" else advisory()
        ),
    )
    assert any(node.label == "Vulnerability" for node in graph.nodes.values())

    def offline(method, url, payload):
        raise OSError("offline")

    scan_osv(graph, transport=offline)
    assert not any(node.label == "Vulnerability" for node in graph.nodes.values())
    assert graph.metadata["osv"]["complete"] is False
    graph.to_dict()


def test_ecosystem_scoped_completeness_pip_index_flags_and_namespace_imports(tmp_path: Path):
    write(
        tmp_path,
        "backend/requirements.txt",
        "--extra-index-url https://download.pytorch.org/whl/cpu\n"
        "opentelemetry-api==1.27.0\npyjwt==2.9.0\n",
    )
    write(
        tmp_path,
        "backend/api.py",
        "from opentelemetry import trace\n@app.get('/health')\ndef health():\n    return {}\n",
    )
    write(tmp_path, "frontend/package.json", {"dependencies": {"react": "^19.0.0"}})
    write(tmp_path, "experiments/big.csv", "x" * 1_100_000)
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert not any("unsupported requirements entry" in w for w in graph.warnings)
    assert graph.metadata["supplychain"]["incomplete_ecosystems"] == ["npm"]
    otel = packages(graph, "opentelemetry-api")[0]
    assert packages(graph, "pyjwt")
    react_pkg = packages(graph, "react")[0]
    assert any(
        edge.source == "File:backend/api.py"
        and edge.target == otel.id
        and edge.type == "IMPORTS_PKG"
        for edge in graph.edges
    )
    scan_osv(
        graph,
        transport=lambda method, url, payload: (
            {"results": [{"vulns": [{"id": "GHSA-pypi-0001"}]} for _ in payload["queries"]]}
            if method == "POST"
            else {
                "id": "GHSA-pypi-0001",
                "summary": "Fixture PyPI advisory",
                "affected": [
                    {"package": {"ecosystem": "PyPI", "name": "opentelemetry-api"}},
                    {"package": {"ecosystem": "PyPI", "name": "pyjwt"}},
                ],
            }
        ),
    )
    v_npm = graph.add_node("Vulnerability", "GHSA-npm-0001", name="GHSA-npm-0001")
    graph.add_edge(v_npm, "AFFECTS", react_pkg.id)
    triage = triage_cves(graph)
    by_pkg = {f["package"]: f["state"] for f in triage["findings"]}
    assert by_pkg == {
        "opentelemetry-api": "reachable",
        "pyjwt": "not_observed",
        "react": "unknown",
    }


def test_polyglot_lockfiles_yarn_go_cargo_gemfile_poetry_and_osv(tmp_path: Path):
    write(tmp_path, "frontend/package.json", '{"dependencies": {"axios": "^1.6.0"}}\n')
    write(
        tmp_path,
        "frontend/yarn.lock",
        '# yarn lockfile v1\n\naxios@^1.6.0:\n  version "1.6.2"\n',
    )
    write(tmp_path, "frontend/api.ts", "import axios from 'axios';\nexport default axios;\n")
    write(
        tmp_path,
        "catalog/go.mod",
        "module example.com/catalog\n\ngo 1.22\n\nrequire (\n\tgithub.com/lib/pq v1.10.9\n)\n",
    )
    write(
        tmp_path,
        "catalog/main.go",
        'package main\nimport _ "github.com/lib/pq"\nfunc main() {}\n',
    )
    write(
        tmp_path,
        "shipping/Cargo.lock",
        'version = 3\n\n[[package]]\nname = "shipping"\nversion = "0.1.0"\n'
        'dependencies = ["tokio"]\n\n[[package]]\nname = "tokio"\nversion = "1.36.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
    )
    write(
        tmp_path,
        "shipping/main.rs",
        'use tokio::net::TcpListener;\n#[post("/ship")]\nasync fn ship() {}\n',
    )
    write(
        tmp_path,
        "email/Gemfile.lock",
        "GEM\n  specs:\n    sinatra (3.2.0)\n\nDEPENDENCIES\n  sinatra\n",
    )
    write(
        tmp_path,
        "email/app.rb",
        'require "sinatra"\npost "/mail" do\n  "ok"\nend\n',
    )
    graph = index_repository(tmp_path)
    enrich_packages(graph, tmp_path)
    assert not graph.metadata["supplychain"]["incomplete"]
    assert set(graph.metadata["supplychain"]["formats"]) == {
        "Cargo.lock",
        "Gemfile.lock",
        "go.mod",
        "yarn.lock",
    }
    pkg_imports = {(e.source, e.target) for e in graph.edges if e.type == "IMPORTS_PKG"}
    assert ("File:frontend/api.ts", packages(graph, "axios")[0].id) in pkg_imports
    assert ("File:catalog/main.go", packages(graph, "github.com/lib/pq")[0].id) in pkg_imports
    assert ("File:shipping/main.rs", packages(graph, "tokio")[0].id) in pkg_imports
    assert ("File:email/app.rb", packages(graph, "sinatra")[0].id) in pkg_imports
    scan_osv(
        graph,
        transport=lambda method, url, payload: (
            {
                "results": [
                    {"vulns": [{"id": "GO-2024-0001"}] if q["package"]["ecosystem"] == "Go" else []}
                    for q in payload["queries"]
                ]
            }
            if method == "POST"
            else {
                "id": "GO-2024-0001",
                "summary": "Go subpackage advisory",
                "affected": [{"package": {"ecosystem": "Go", "name": "github.com/lib/pq/oid"}}],
            }
        ),
    )
    triage = triage_cves(graph)
    assert len(triage["findings"]) == 1
    assert triage["findings"][0]["ecosystem"] == "Go"
