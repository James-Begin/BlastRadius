from __future__ import annotations

import importlib.util
import json
from collections import Counter
from pathlib import Path

import pytest

from blastradius.graph import Graph
from blastradius.queries import ImpactAnalyzer
from blastradius.store import read_graph
from blastradius.supplychain import triage_cves, triage_database

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("demo_builder", ROOT / "scripts/build_demos.py")
assert SPEC and SPEC.loader
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


def edge_key(edge) -> tuple:
    return edge.source, edge.type, edge.target, json.dumps(edge.properties, sort_keys=True)


@pytest.fixture(scope="module", params=BUILDER.REPOSITORIES, ids=lambda item: item["id"])
def demo(request):
    item = request.param
    catalog = json.loads((ROOT / "web/public/seeds/catalog.json").read_text())
    record = next(record for record in catalog if record["id"] == item["id"])
    browser_path = ROOT / "web/public" / record["path"]
    browser = Graph.from_dict(json.loads(browser_path.read_text()))
    native_path = ROOT / "demos" / f"{item['id']}.rl"
    native = read_graph(native_path)
    return item, record, browser_path, browser, native_path, native


def test_catalog_contains_three_pinned_real_repositories():
    catalog = json.loads((ROOT / "web/public/seeds/catalog.json").read_text())
    assert [record["id"] for record in catalog] == [item["id"] for item in BUILDER.REPOSITORIES]
    assert len({record["revision"] for record in catalog}) == 3


def test_scenario_fallback_names_actual_entity_and_prefers_contract():
    graph = Graph()
    env = graph.add_node("EnvVar", "ACTUAL_KEY", name="ACTUAL_KEY")
    contract = graph.add_node("Contract", "sql:items", name="items", kind="sql_table")
    scenarios = BUILDER.scenarios(graph, "MISSING_KEY")
    assert scenarios[0]["target"] == contract
    assert next(row for row in scenarios if row["target"] == env)["title"] == "ACTUAL_KEY"


def test_demo_provenance_source_presence_and_file_sizes(demo):
    item, record, browser_path, browser, native_path, native = demo
    assert 0 < browser_path.stat().st_size < 2_000_000
    assert 0 < native_path.stat().st_size < 100_000_000
    assert record["bytes"] == browser_path.stat().st_size
    assert record["native_bytes"] == native_path.stat().st_size
    assert record["repository"] == item["repository"]
    assert record["revision"] == item["revision"]
    assert native.metadata["git"]["commit"] == item["revision"]
    assert browser.metadata["demo"]["revision"] == item["revision"]
    assert browser.metadata["demo"]["url"] == f"https://github.com/{item['repository']}"
    assert native.metadata["demo"] == browser.metadata["demo"]
    files = {node.properties["path"] for node in native.nodes.values() if node.label == "File"}
    assert len(files) >= 100
    assert any(path.endswith(".py") for path in files)
    assert any(path.endswith((".ts", ".tsx", ".js")) for path in files)
    assert all(not Path(path).is_absolute() and ".." not in Path(path).parts for path in files)
    licenses = list((ROOT / "demos/licenses").glob(f"{item['id']}-LICENSE*"))
    assert licenses and all(license.stat().st_size > 500 for license in licenses)
    assert (ROOT / "demos" / browser_path.name).read_bytes() == browser_path.read_bytes()


def test_browser_is_truthful_native_subset_and_keeps_all_source_files(demo):
    _, record, _, browser, _, native = demo
    assert browser.nodes.keys() <= native.nodes.keys()
    for node_id, node in browser.nodes.items():
        original = native.nodes[node_id]
        assert node.label == original.label
        assert node.properties.items() <= original.properties.items()
    original_edges = {edge_key(edge) for edge in native.edges}
    assert all(edge_key(edge) in original_edges for edge in browser.edges)
    for label in ("File", "Vulnerability"):
        assert {node.id for node in browser.nodes.values() if node.label == label} == {
            node.id for node in native.nodes.values() if node.label == label
        }
    assert {edge_key(edge) for edge in browser.edges if edge.type == "AFFECTS"} == {
        edge_key(edge) for edge in native.edges if edge.type == "AFFECTS"
    }
    counts = Counter(node.label for node in browser.nodes.values())
    assert record["labels"] == counts
    assert record["nodes"] == len(browser.nodes)
    assert record["edges"] == len(browser.edges)
    coverage = browser.metadata["browser_coverage"]
    assert coverage["native_nodes"] == len(native.nodes)
    assert coverage["native_edges"] == len(native.edges)
    assert coverage["edges_omitted"] == len(native.edges) - len(browser.edges)
    native_counts = Counter(node.label for node in native.nodes.values())
    assert coverage["nodes_omitted"] == {
        label: count - counts[label]
        for label, count in native_counts.items()
        if count != counts[label]
    }
    if counts["Package"] != native_counts["Package"]:
        assert coverage["package_inventory"] != "complete"
        assert any("Browser package inventory" in warning for warning in browser.warnings)


def test_browser_preserves_advisory_findings_and_actual_evidence_paths(demo):
    _, record, _, browser, native_path, native = demo
    browser_triage, native_triage = triage_cves(browser), triage_cves(native)
    assert triage_database(native_path) == native_triage
    assert record["advisories"] == native_triage["counts"] == browser_triage["counts"]

    def finding_key(finding):
        return finding["vulnerability_id"], finding["package_id"], finding["state"]

    assert {finding_key(finding) for finding in browser_triage["findings"]} == {
        finding_key(finding) for finding in native_triage["findings"]
    }
    for finding in browser_triage["reachable"]:
        assert all(node in native.nodes for node in finding["evidence"]["nodes"])
        assert native.nodes[finding["entrypoint"]].label == "Endpoint"
    assert native.metadata["osv"]["unique_packages"] > 0


def test_scenarios_and_semantic_coverage_reference_existing_entities(demo):
    _, _, _, browser, _, native = demo
    assert len(browser.metadata["scenarios"]) >= 2
    for scenario in browser.metadata["scenarios"]:
        assert scenario["target"] in browser.nodes
        assert scenario["mode"] in {"impact", "ghost", "cves"}
    vectors = [node for node in browser.nodes.values() if "embedding" in node.properties]
    native_vectors = [node for node in native.nodes.values() if "embedding" in node.properties]
    assert 0 < len(vectors) <= 32
    assert browser.metadata["browser_coverage"]["vectors"] == len(vectors)
    assert browser.metadata["browser_coverage"]["native_vectors"] == len(native_vectors)
    assert browser.metadata["embedding"]["symbols"] == len(vectors)
    assert all(len(node.properties["embedding"]) == 384 for node in vectors)
    assert len(native_vectors) >= len(vectors)


def test_compaction_keeps_source_and_advisory_paths_when_unused_inventory_is_pruned():
    graph = Graph()
    source = graph.add_node("File", "api.py", path="api.py")
    manifest = graph.add_node("File", "package-lock.json", path="package-lock.json")
    endpoint = graph.add_node("Endpoint", "GET /", name="GET /", method="GET", path="/")
    graph.add_edge(source, "EXPOSES_ROUTE", endpoint)
    direct = graph.add_node("Package", "direct", name="direct")
    affected = graph.add_node("Package", "affected", name="affected")
    vulnerability = graph.add_node("Vulnerability", "advisory", name="advisory")
    graph.add_edge(source, "IMPORTS_PKG", direct)
    graph.add_edge(direct, "DEPENDS_ON", affected)
    graph.add_edge(vulnerability, "AFFECTS", affected)
    for index in range(300):
        node = graph.add_node("Package", f"unused-{index}", name=f"unused-{index}")
        graph.add_edge(manifest, "DECLARES_PACKAGE", node)
    browser = Graph.from_dict(BUILDER.compact(graph, max_bytes=20_000))
    assert {source, manifest, direct, affected, vulnerability} <= browser.nodes.keys()
    assert triage_cves(graph)["counts"] == triage_cves(browser)["counts"]
    assert browser.metadata["browser_coverage"]["package_inventory"] != "complete"


def test_compaction_does_not_silently_drop_essential_files_to_meet_arbitrary_limit():
    graph = Graph()
    graph.add_node("File", "must-remain.py", path="must-remain.py")
    with pytest.raises(ValueError, match="explicit source scope"):
        BUILDER.compact(graph, max_bytes=30)


def test_rebuilt_demos_satisfy_real_source_bugfix_acceptance(demo):
    item, _, _, browser, native_path, native = demo
    for graph in (native, browser):
        counts = Counter(edge.type for edge in graph.edges)
        assert counts["CO_CHANGED_WITH"] > 0
        assert counts["CALLS_ROUTE"] > 0
        if item["id"] == "llm-graph-builder":
            readers = {
                edge.source
                for edge in graph.edges
                if edge.type == "READS_ENV"
                and edge.target == "EnvVar:TRACK_USER_USAGE"
                and edge.source.startswith("File:")
            }
            assert readers == {
                "File:backend/score.py",
                "File:backend/src/main.py",
                "File:backend/src/communities.py",
                "File:backend/src/shared/common_fn.py",
            }
            assert any(
                edge.source == "File:frontend/src/services/PollingAPI.ts"
                and edge.type == "CALLS_ROUTE"
                and edge.target == "Endpoint:GET /document_status/{file_name}"
                for edge in graph.edges
            )
        elif item["id"] == "opentelemetry-demo":
            assert counts["OWNS_FILE"] > 0
            assert not any("Shared Compose build context" in warning for warning in graph.warnings)
            assert native.metadata["history"]["commits_scanned"] == 1000
        else:
            assert not any("Python syntax error" in warning for warning in graph.warnings)
            assert any(
                edge.source == "File:backend/app/core/config.py"
                and edge.type == "READS_ENV"
                and edge.target == "EnvVar:DATABASE_URL"
                for edge in graph.edges
            )
            assert any(
                edge.source == "File:frontend/src/client/sdk.gen.ts"
                and edge.type == "DEPENDS_ON"
                and edge.properties.get("kind") == "http"
                and edge.target.startswith("File:backend/app/api/")
                for edge in graph.edges
            )
    if item["id"] == "llm-graph-builder":
        affected = ImpactAnalyzer(native_path).impact(["EnvVar:TRACK_USER_USAGE"])["affected"]
        assert "backend/src/auth_middleware.py" not in {row["path"] for row in affected}
