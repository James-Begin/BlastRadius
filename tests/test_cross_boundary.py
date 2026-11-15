"""Positive and negative acceptance checks across the public polyglot fixture."""

import json
from pathlib import Path

from blastradius.pipeline import build_graph
from blastradius.queries import ImpactAnalyzer
from blastradius.store import read_graph, write_graph

FIXTURE = Path(__file__).resolve().parents[1] / "examples/polyglot-shop"


def test_polyglot_service_database_http_and_migration_boundaries(tmp_path):
    graph = build_graph(FIXTURE, history=False)
    database = tmp_path / "integration.rl"
    write_graph(graph, database)
    assert read_graph(database).to_dict() == graph.to_dict()
    analyzer = ImpactAnalyzer(database)

    def affected(target):
        report = analyzer.impact([target], hops=5)
        witnesses = {(edge.source, edge.type, edge.target) for edge in graph.edges}
        for item in report["affected"]:
            for step in item["evidence"]:
                assert (step["source"], step["type"], step["target"]) in witnesses
        return {item["path"] for item in report["affected"]}

    def declared(file):
        return next(
            edge.target
            for edge in graph.edges
            if edge.source == f"File:{file}" and edge.type == "DECLARES_CONTRACT"
        )

    orders, support = declared("orders/schema.sql"), declared("support/schema.sql")
    assert orders != support
    expected = {
        "orders/api.py",
        "orders/models.py",
        "orders/main.py",
        "web/api.ts",
        "web/app.ts",
        "reporting/query.py",
    }
    for target in [orders, "File:orders/migration.py", "File:orders/schema.sql"]:
        paths = affected(target)
        assert paths >= expected - {target.removeprefix("File:")}
        assert not any(path.startswith("support/") for path in paths)
    assert affected(support) == {"support/schema.sql", "support/api.py"}

    env_paths = affected("EnvVar:compose.yaml:orders:FEATURE_ENABLED")
    assert env_paths >= {"compose.yaml", "orders/api.py", "web/api.ts", "web/app.ts"}
    assert "support/api.py" not in env_paths
    assert "support/api.py" in affected("File:compose.yaml")

    calls = [
        edge
        for edge in graph.edges
        if edge.source == "File:web/api.ts" and edge.type == "CALLS_ROUTE"
    ]
    assert calls
    resolved_calls = [edge for edge in calls if graph.nodes[edge.target].properties.get("service")]
    assert resolved_calls
    assert all(
        graph.nodes[edge.target].properties.get("service") == "Service:compose.yaml:orders"
        for edge in resolved_calls
    )

    proto = affected("Contract:proto:shop.OrderRequest")
    assert proto >= {
        "orders/api.py",
        "web/api.ts",
        "go/client.go",
        "java/Client.java",
        "csharp/Client.cs",
    }
    assert "unrelated.py" not in proto
    assert "support/api.py" not in proto
    assert "unrelated.py" in affected("File:schemas/shop.proto")
    assert "fixture-private" not in json.dumps(graph.to_dict())


def test_ddl_is_a_schema_provider_but_dml_is_not(tmp_path):
    (tmp_path / "schema.sql").write_text("CREATE TABLE users (id integer);\n")
    (tmp_path / "alter.sql").write_text("ALTER TABLE users ADD name text;\n")
    (tmp_path / "insert.py").write_text(
        'def save(db):\n    db.execute("INSERT INTO users VALUES (1)")\n'
    )
    (tmp_path / "read.py").write_text(
        'def read(db):\n    return db.execute("SELECT * FROM users")\n'
    )
    graph = build_graph(tmp_path, history=False)
    paths = {(edge.source, edge.target) for edge in graph.edges if edge.type == "DEPENDS_ON"}
    assert ("File:read.py", "File:alter.sql") in paths
    assert ("File:read.py", "File:insert.py") not in paths


def test_contract_root_does_not_expand_other_tables_in_the_same_schema_file(tmp_path):
    (tmp_path / "schema.sql").write_text(
        "CREATE TABLE users (id integer);\nCREATE TABLE products (id integer);\n"
    )
    (tmp_path / "users.py").write_text('db.execute("SELECT * FROM users")\n')
    (tmp_path / "products.ts").write_text('db.query("SELECT * FROM products");\n')
    database = tmp_path / "tables.rl"
    write_graph(build_graph(tmp_path, history=False), database)
    analyzer = ImpactAnalyzer(database)
    selected = analyzer.impact(["Contract:sql:users"], hops=3)
    assert {item["path"] for item in selected["affected"]} == {"schema.sql", "users.py"}
    whole_file = analyzer.impact(["File:schema.sql"], hops=3)
    assert {item["path"] for item in whole_file["affected"]} == {"users.py", "products.ts"}
