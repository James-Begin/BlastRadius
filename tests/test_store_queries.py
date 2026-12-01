from __future__ import annotations

import json
from pathlib import Path

import pytest
import relate

from blastradius.graph import Graph
from blastradius.queries import AmbiguousEntity, EntityNotFound, ImpactAnalyzer
from blastradius.store import export_seed, read_graph, write_graph


def file(graph: Graph, path: str) -> str:
    return graph.add_node("File", path, path=path, name=Path(path).name)


def save(graph: Graph, tmp_path: Path) -> Path:
    database = tmp_path / "project.rl"
    write_graph(graph, database)
    return database


def test_native_store_roundtrip_and_atomic_reindex(tmp_path: Path) -> None:
    graph = Graph(metadata={"repository": "example", "history": {"commits_scanned": 3}})
    source = file(graph, "src/naïve's file.py")
    target = file(graph, "lib/core.py")
    graph.nodes[source].properties.update(lines=42, tracked=True, score=0.75, tags=["api", "test"])
    graph.add_edge(source, "DEPENDS_ON", target, kind="import", line=12)
    graph.warnings.extend(["Unresolved import: external", "Unresolved import: external"])

    database = save(graph, tmp_path)

    assert database.is_file()
    assert read_graph(database).to_dict() == graph.to_dict()
    with relate.connect(str(database), read_only=True) as connection:
        assert connection.execute("MATCH (n:Entity) RETURN count(n) AS n").single()["n"] == 2
        assert (
            connection.execute(
                "MATCH (:File)-[r:DEPENDS_ON]->(:File) RETURN r.line AS line"
            ).single()["line"]
            == 12
        )

    replacement = Graph(metadata={"repository": "updated"})
    file(replacement, "new.py")
    write_graph(replacement, database)
    assert read_graph(database).to_dict() == replacement.to_dict()
    assert list(tmp_path.glob(".blastradius-*.rl")) == []


def test_unrelated_native_store_is_preserved(tmp_path: Path) -> None:
    database = tmp_path / "unrelated.rl"
    with relate.connect(str(database)) as connection:
        connection.execute("CREATE (:Important {value: 'keep me'})")
    graph = Graph()
    file(graph, "a.py")

    with pytest.raises(ValueError, match="supported BlastRadius store"):
        write_graph(graph, database)

    with relate.connect(str(database), read_only=True) as connection:
        assert connection.execute("MATCH (n:Important) RETURN n.value AS value").single() == {
            "value": "keep me"
        }


def test_portable_seed_roundtrip_is_deterministic(tmp_path: Path) -> None:
    graph = Graph(metadata={"repository": "demo"}, warnings=["B", "A", "B"])
    second = file(graph, "z.py")
    first = file(graph, "a.py")
    graph.add_edge(second, "DEPENDS_ON", first, line=2)
    seed = tmp_path / "seeds" / "demo.seed.json"

    export_seed(graph, seed)
    first_export = seed.read_bytes()
    recovered = Graph.from_dict(json.loads(first_export))
    export_seed(recovered, seed)

    assert recovered.to_dict() == graph.to_dict()
    assert seed.read_bytes() == first_export


@pytest.fixture
def dependency_database(tmp_path: Path) -> Path:
    graph = Graph()
    for path in ["core.py", "a.py", "b.py", "direct.py", "tests/test_api.py", "unused.py"]:
        file(graph, path)
    for source, target in [
        ("a.py", "core.py"),
        ("b.py", "a.py"),
        ("direct.py", "core.py"),
        ("direct.py", "b.py"),
        ("tests/test_api.py", "b.py"),
        ("core.py", "direct.py"),
    ]:
        graph.add_edge(f"File:{source}", "DEPENDS_ON", f"File:{target}", kind="import")
    graph.add_edge(
        "File:core.py", "CO_CHANGED_WITH", "File:unused.py", confidence=0.8, shared_commits=4
    )
    return save(graph, tmp_path)


def test_impact_is_transitive_bounded_and_cycle_safe(dependency_database: Path) -> None:
    analyzer = ImpactAnalyzer(dependency_database)

    shallow = analyzer.impact(["core.py"], hops=1)
    deep = analyzer.impact(["File:core.py"], hops=3)

    assert [(item["path"], item["hops"]) for item in shallow["affected"]] == [
        ("a.py", 1),
        ("direct.py", 1),
    ]
    assert [(item["path"], item["hops"]) for item in deep["affected"]] == [
        ("a.py", 1),
        ("direct.py", 1),
        ("b.py", 2),
        ("tests/test_api.py", 3),
    ]
    assert deep["suggested_tests"] == ["tests/test_api.py"]
    assert deep["truncated"] is False
    assert deep["engine_elapsed_ms"] >= 0
    assert deep["co_change_warnings"][0]["partner"] == "unused.py"
    assert all(item["path"] != "unused.py" for item in deep["affected"])


def test_impact_returns_shortest_deterministic_evidence(dependency_database: Path) -> None:
    analyzer = ImpactAnalyzer(dependency_database)

    result = analyzer.impact(["File:core.py"], hops=8)
    repeated = analyzer.impact(["File:core.py"], hops=8)

    assert result["affected"] == repeated["affected"]
    direct = next(item for item in result["affected"] if item["path"] == "direct.py")
    assert direct["hops"] == 1
    assert direct["evidence"] == [
        {
            "source": "File:direct.py",
            "target": "File:core.py",
            "type": "DEPENDS_ON",
            "kind": "import",
        }
    ]
    test = next(item for item in result["affected"] if item["path"] == "tests/test_api.py")
    assert [step["source"] for step in test["evidence"]] == [
        "File:a.py",
        "File:b.py",
        "File:tests/test_api.py",
    ]


def test_multiple_roots_deduplicate_and_keep_shortest_path(dependency_database: Path) -> None:
    result = ImpactAnalyzer(dependency_database).impact(["core.py", "a.py", "core.py"], hops=3)

    assert [root["id"] for root in result["roots"]] == ["File:core.py", "File:a.py"]
    assert [(item["path"], item["hops"]) for item in result["affected"]] == [
        ("b.py", 1),
        ("direct.py", 1),
        ("tests/test_api.py", 2),
    ]


def boundary_graph() -> Graph:
    graph = Graph()
    api = file(graph, "api/main.py")
    web = file(graph, "web/client.ts")
    config = file(graph, "compose.yaml")
    test = file(graph, "tests/test_api.py")
    env = graph.add_node("EnvVar", "TRACK_USAGE", name="TRACK_USAGE")
    endpoint = graph.add_node("Endpoint", "GET:/usage", method="GET", path="/usage")
    symbol = graph.add_node("Symbol", "api/main.py:handler", name="handler", file="api/main.py")
    graph.add_edge(api, "DECLARES", symbol)
    graph.add_edge(api, "READS_ENV", env, line=8)
    graph.add_edge(config, "DECLARES_ENV", env, line=4)
    graph.add_edge(api, "EXPOSES_ROUTE", endpoint, line=12)
    graph.add_edge(web, "CALLS_ROUTE", endpoint, line=20)
    graph.add_edge(web, "DEPENDS_ON", api, kind="http", endpoint="GET:/usage")
    graph.add_edge(test, "DEPENDS_ON", api, kind="import")
    return graph


def test_environment_and_endpoint_traverse_cross_boundary_files(tmp_path: Path) -> None:
    analyzer = ImpactAnalyzer(save(boundary_graph(), tmp_path))

    env = analyzer.impact(["TRACK_USAGE"], hops=2)
    endpoint = analyzer.impact(["Endpoint:GET:/usage"], hops=2)

    assert [(item["path"], item["hops"]) for item in env["affected"]] == [
        ("api/main.py", 1),
        ("compose.yaml", 1),
        ("tests/test_api.py", 2),
        ("web/client.ts", 2),
    ]
    assert env["affected"][0]["evidence"][0]["type"] == "READS_ENV"
    assert [(item["path"], item["hops"]) for item in endpoint["affected"]] == [
        ("api/main.py", 1),
        ("web/client.ts", 1),
        ("tests/test_api.py", 2),
    ]
    assert endpoint["affected"][1]["evidence"][0]["type"] == "CALLS_ROUTE"


def test_symbol_resolves_its_declaring_file_as_anchor(tmp_path: Path) -> None:
    result = ImpactAnalyzer(save(boundary_graph(), tmp_path)).impact(["handler"], hops=1)

    assert [item["path"] for item in result["affected"]] == ["tests/test_api.py", "web/client.ts"]


def test_resolution_reports_unknown_and_ambiguous_entities(tmp_path: Path) -> None:
    graph = boundary_graph()
    graph.add_node("Symbol", "other.py:handler", name="handler", file="other.py")
    analyzer = ImpactAnalyzer(save(graph, tmp_path))

    with pytest.raises(EntityNotFound, match="No indexed entity"):
        analyzer.impact(["File:missing.py"])
    with pytest.raises(AmbiguousEntity, match="use an exact id") as error:
        analyzer.impact(["handler"])
    assert "Symbol:api/main.py:handler, Symbol:other.py:handler" in str(error.value)
    assert analyzer.impact(["Symbol:api/main.py:handler"])["roots"][0]["id"] == (
        "Symbol:api/main.py:handler"
    )


def test_search_uses_native_parameterized_case_insensitive_query(tmp_path: Path) -> None:
    analyzer = ImpactAnalyzer(save(boundary_graph(), tmp_path))

    matches = analyzer.search("API/MAIN", limit=1)

    assert [item["id"] for item in matches["matches"]] == ["File:api/main.py"]
    assert matches["engine_elapsed_ms"] >= 0
    assert analyzer.search("' OR true //")["matches"] == []


def test_result_limit_is_deterministic(dependency_database: Path) -> None:
    result = ImpactAnalyzer(dependency_database).impact(["core.py"], hops=8, max_results=1)

    assert [item["path"] for item in result["affected"]] == ["a.py"]
    assert result["truncated"] is True


def test_result_limit_also_applies_to_initial_boundary_fanout(tmp_path: Path) -> None:
    result = ImpactAnalyzer(save(boundary_graph(), tmp_path)).impact(
        ["TRACK_USAGE"], hops=1, max_results=1
    )

    assert [item["path"] for item in result["affected"]] == ["api/main.py"]
    assert result["truncated"] is True


@pytest.mark.parametrize("kwargs", [{"hops": 0}, {"hops": 9}, {"max_results": 0}])
def test_impact_rejects_invalid_bounds(dependency_database: Path, kwargs: dict) -> None:
    with pytest.raises(ValueError):
        ImpactAnalyzer(dependency_database).impact(["core.py"], **kwargs)


def test_mixed_boundary_and_file_roots_share_one_capped_frontier(tmp_path: Path) -> None:
    graph = Graph()
    root = file(graph, "root.py")
    earlier = file(graph, "a.py")
    later = file(graph, "z.py")
    env = graph.add_node("EnvVar", "KEY", name="KEY")
    graph.add_edge(earlier, "DEPENDS_ON", root)
    graph.add_edge(later, "READS_ENV", env)
    analyzer = ImpactAnalyzer(save(graph, tmp_path))

    result = analyzer.impact(["KEY", "root.py"], max_results=1)

    assert [item["path"] for item in result["affected"]] == ["a.py"]
    assert result["truncated"] is True


def test_evidence_ties_ignore_root_order_and_preserve_structural_fields(tmp_path: Path) -> None:
    graph = Graph()
    root = file(graph, "root.py")
    dependent = file(graph, "dependent.py")
    env = graph.add_node("EnvVar", "KEY", name="KEY")
    graph.add_edge(dependent, "READS_ENV", env, line=5)
    graph.add_edge(dependent, "DEPENDS_ON", root, line=9)
    graph.add_edge(dependent, "DEPENDS_ON", root, line=2)
    graph.edges[-1].properties.update(source="spoofed", target="spoofed", type="spoofed")
    analyzer = ImpactAnalyzer(save(graph, tmp_path))

    left = analyzer.impact(["KEY", "root.py"])
    right = analyzer.impact(["root.py", "KEY"])

    assert left["affected"] == right["affected"]
    assert left["affected"][0]["hops"] == 1
    assert left["affected"][0]["evidence"][0]["source"] == "File:dependent.py"


def test_parallel_dependencies_choose_stable_evidence_independent_of_insert_order(
    tmp_path: Path,
) -> None:
    graph = Graph()
    root = file(graph, "root.py")
    dependent = file(graph, "dependent.py")
    graph.add_edge(dependent, "DEPENDS_ON", root, line=9)
    graph.add_edge(dependent, "DEPENDS_ON", root, line=2)
    database = save(graph, tmp_path)
    first = ImpactAnalyzer(database).impact([root])["affected"]
    graph.edges.reverse()
    write_graph(graph, database)
    second = ImpactAnalyzer(database).impact([root])["affected"]
    assert first == second
    assert first[0]["evidence"][0]["line"] == 2


def test_root_aliases_resolve_to_one_entity(dependency_database: Path) -> None:
    result = ImpactAnalyzer(dependency_database).impact(["core.py", "File:core.py"])
    assert [root["id"] for root in result["roots"]] == ["File:core.py"]


@pytest.mark.parametrize("kwargs", [{"hops": 1.5}, {"hops": True}, {"max_results": 1.5}])
def test_impact_rejects_noninteger_bounds(dependency_database: Path, kwargs: dict) -> None:
    with pytest.raises(ValueError):
        ImpactAnalyzer(dependency_database).impact(["core.py"], **kwargs)


@pytest.mark.parametrize("entities", ["core.py", [None], [1], [], [""]])
def test_impact_rejects_invalid_entity_arguments(dependency_database: Path, entities) -> None:
    with pytest.raises(ValueError):
        ImpactAnalyzer(dependency_database).impact(entities)


def test_search_validates_public_argument_types(dependency_database: Path) -> None:
    analyzer = ImpactAnalyzer(dependency_database)
    for text, limit in [(None, 1), ("core", True), ("core", 1.5)]:
        with pytest.raises(ValueError):
            analyzer.search(text, limit=limit)


def test_orphan_symbol_and_unsupported_root_fail_explicitly(tmp_path: Path) -> None:
    graph = Graph()
    symbol = graph.add_node("Symbol", "orphan", name="orphan")
    service = graph.add_node("Unsupported", "future", name="future")
    analyzer = ImpactAnalyzer(save(graph, tmp_path))
    with pytest.raises(ValueError, match="one declaring File"):
        analyzer.impact([symbol])
    with pytest.raises(ValueError, match="unsupported"):
        analyzer.impact([service])


def test_public_analyzer_rejects_an_unrelated_native_database(tmp_path: Path) -> None:
    database = tmp_path / "unrelated.rl"
    with relate.connect(str(database)) as connection:
        connection.execute("CREATE (:Entity:File {id: 'File:a.py', path: 'a.py'})")
    analyzer = ImpactAnalyzer(database)
    for query in (lambda: analyzer.impact(["a.py"]), lambda: analyzer.search("a")):
        with pytest.raises(ValueError, match="supported BlastRadius store"):
            query()


def test_native_roundtrip_preserves_supported_property_types(tmp_path: Path) -> None:
    graph = Graph(metadata={"nullable": None, "nested": {"items": [1, "two", None]}})
    node = file(graph, "a.py")
    graph.nodes[node].properties.update(
        low=-(2**63),
        high=2**63 - 1,
        flag=True,
        fraction=0.125,
        empty=[],
        ints=[1, 2],
        floats=[0.5, 1.25],
        flags=[True, False],
        strings=["one", "two"],
    )
    assert read_graph(save(graph, tmp_path)).to_dict() == graph.to_dict()


def test_invalid_mutated_graph_does_not_replace_existing_store(tmp_path: Path) -> None:
    graph = Graph()
    file(graph, "a.py")
    database = save(graph, tmp_path)
    before = database.read_bytes()
    graph.nodes["File:a.py"].properties["nullable"] = None
    with pytest.raises(ValueError, match="without null"):
        write_graph(graph, database)
    assert database.read_bytes() == before
    assert list(tmp_path.glob(".blastradius-*")) == []


def test_native_write_failure_keeps_previous_snapshot_and_cleans_temporary_file(
    tmp_path: Path,
    monkeypatch,
) -> None:
    graph = Graph()
    file(graph, "a.py")
    database = save(graph, tmp_path)
    before = database.read_bytes()
    native_connect = relate.connect

    class FailingConnection:
        def __init__(self, *args, **kwargs):
            self.inner = native_connect(*args, **kwargs)

        def __enter__(self):
            self.inner.__enter__()
            return self

        def __exit__(self, *args):
            return self.inner.__exit__(*args)

        @property
        def autocommit(self):
            return self.inner.autocommit

        @autocommit.setter
        def autocommit(self, value):
            self.inner.autocommit = value

        def execute(self, statement, *args):
            if statement.startswith("CREATE (:BlastRadiusSnapshot"):
                raise OSError("simulated interrupted write")
            return self.inner.execute(statement, *args)

    monkeypatch.setattr("blastradius.store.relate.connect", FailingConnection)
    with pytest.raises(OSError, match="interrupted"):
        write_graph(graph, database)
    assert database.read_bytes() == before
    assert list(tmp_path.glob(".blastradius-*")) == []


def test_seed_replace_failure_keeps_previous_export(tmp_path: Path, monkeypatch) -> None:
    graph = Graph()
    file(graph, "a.py")
    destination = tmp_path / "seed.json"
    export_seed(graph, destination)
    before = destination.read_bytes()
    original_replace = Path.replace

    def fail_replace(path, target):
        if path.suffix == ".json" and path.name.startswith(".blastradius-"):
            raise OSError("simulated interrupted export")
        return original_replace(path, target)

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(OSError, match="interrupted"):
        export_seed(graph, destination)
    assert destination.read_bytes() == before
    assert list(tmp_path.glob(".blastradius-*")) == []


def test_malformed_native_snapshot_fails_cleanly(tmp_path: Path) -> None:
    database = tmp_path / "malformed.rl"
    with relate.connect(str(database)) as connection:
        connection.execute(
            "CREATE (:BlastRadiusSnapshot {id: 'snapshot', schema_version: 1, "
            "metadata: 'null', warnings: '[]'})"
        )
    with pytest.raises(ValueError, match="metadata must be a map"):
        read_graph(database)


def test_ghost_details_are_bounded_and_old_seed_provenance_is_explicitly_unavailable(
    tmp_path: Path,
) -> None:
    graph = Graph()
    left = file(graph, "source.py")
    right = file(graph, "partner.py")
    graph.add_edge(left, "CO_CHANGED_WITH", right, shared_commits=3, confidence=1.0)
    database = save(graph, tmp_path)
    legacy = ImpactAnalyzer(database).impact([left])["co_change_warnings"][0]
    assert legacy["author_evidence"] == {"available": False, "complete": False}
    assert legacy["sample_commits"] == []
    assert legacy["sample_subjects_available"] is False
    graph.remove_edges("CO_CHANGED_WITH")
    graph.add_edge(
        left,
        "CO_CHANGED_WITH",
        right,
        shared_commits=3,
        confidence=1.0,
        author_overlap=0.5,
        primary_author_overlap=True,
        shared_author_count=1,
        author_evidence_complete=True,
        source_primary_authors=["Shared"],
        target_primary_authors=["Shared"],
        shared_authors=["Shared"],
        sample_commit_shas=["a" * 40, "b" * 40],
        sample_commit_subjects=["Change one", "Change two"],
    )
    write_graph(graph, database)
    actual = ImpactAnalyzer(database).impact([left])["co_change_warnings"][0]
    assert actual["author_evidence"]["overlap"] == 0.5
    assert actual["author_evidence"]["primary_overlap"] is True
    assert actual["author_evidence"]["shared_authors"] == ["Shared"]
    assert actual["sample_commits"] == [
        {"sha": "a" * 40, "subject": "Change one"},
        {"sha": "b" * 40, "subject": "Change two"},
    ]


def test_provider_manifests_do_not_contaminate_unrelated_keys_routes_or_contracts(
    tmp_path: Path,
) -> None:
    graph = Graph()
    manifest = file(graph, "example.env")
    reader_a = file(graph, "a.py")
    reader_b = file(graph, "b.py")
    router = file(graph, "router.py")
    router_test = file(graph, "tests/test_router.py")
    caller_a = file(graph, "client_a.ts")
    caller_b = file(graph, "client_b.ts")
    schema = file(graph, "schema.sql")
    users_repo = file(graph, "users_repo.py")
    orders_repo = file(graph, "orders_repo.py")

    key_a = graph.add_node("EnvVar", "KEY_A", name="KEY_A")
    key_b = graph.add_node("EnvVar", "KEY_B", name="KEY_B")
    graph.add_edge(manifest, "DECLARES_ENV", key_a, line=1)
    graph.add_edge(manifest, "DECLARES_ENV", key_b, line=2)
    graph.add_edge(reader_a, "READS_ENV", key_a, line=1)
    graph.add_edge(reader_b, "READS_ENV", key_b, line=1)
    graph.add_edge(reader_a, "DEPENDS_ON", manifest, kind="env")
    graph.add_edge(reader_b, "DEPENDS_ON", manifest, kind="env")

    route_a = graph.add_node("Endpoint", "GET /a", method="GET", path="/a")
    route_b = graph.add_node("Endpoint", "GET /b", method="GET", path="/b")
    graph.add_edge(router, "EXPOSES_ROUTE", route_a, line=10)
    graph.add_edge(router, "EXPOSES_ROUTE", route_b, line=20)
    graph.add_edge(caller_a, "CALLS_ROUTE", route_a, line=1)
    graph.add_edge(caller_b, "CALLS_ROUTE", route_b, line=1)
    graph.add_edge(caller_a, "DEPENDS_ON", router, kind="http")
    graph.add_edge(caller_b, "DEPENDS_ON", router, kind="http")
    graph.add_edge(router_test, "DEPENDS_ON", router, kind="import")

    users = graph.add_node("Contract", "sql:users", name="users", kind="sql_table")
    orders = graph.add_node("Contract", "sql:orders", name="orders", kind="sql_table")
    graph.add_edge(schema, "DECLARES_CONTRACT", users, line=1)
    graph.add_edge(schema, "DECLARES_CONTRACT", orders, line=2)
    graph.add_edge(users_repo, "READS_CONTRACT", users, line=1)
    graph.add_edge(orders_repo, "READS_CONTRACT", orders, line=1)
    graph.add_edge(users_repo, "DEPENDS_ON", schema, kind="contract")
    graph.add_edge(orders_repo, "DEPENDS_ON", schema, kind="contract")

    analyzer = ImpactAnalyzer(save(graph, tmp_path))
    assert {item["path"] for item in analyzer.impact(["EnvVar:KEY_A"])["affected"]} == {
        "a.py",
        "example.env",
    }
    assert {item["path"] for item in analyzer.impact(["File:example.env"])["affected"]} == {
        "a.py",
        "b.py",
    }
    assert {item["path"] for item in analyzer.impact(["Endpoint:GET /a"])["affected"]} == {
        "client_a.ts",
        "router.py",
        "tests/test_router.py",
    }
    assert {item["path"] for item in analyzer.impact(["Contract:sql:users"])["affected"]} == {
        "schema.sql",
        "users_repo.py",
    }
