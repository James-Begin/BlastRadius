from pathlib import Path

from blastradius.graph import Graph
from blastradius.queries import ImpactAnalyzer
from blastradius.store import write_graph


def test_contract_service_package_and_vulnerability_roots(tmp_path: Path):
    graph = Graph()
    file = graph.add_node("File", "api.py", path="api.py", name="api.py")
    client = graph.add_node("File", "web.ts", path="web.ts", name="web.ts")
    graph.add_edge(client, "DEPENDS_ON", file, kind="http")
    contract = graph.add_node("Contract", "sql:users", name="users", kind="sql")
    graph.add_edge(file, "READS_CONTRACT", contract, file="api.py", line=1)
    service = graph.add_node("Service", "api", name="api")
    graph.add_edge(service, "OWNS_FILE", file)
    direct = graph.add_node("Package", "direct", name="direct")
    vulnerable = graph.add_node("Package", "transitive", name="transitive")
    advisory = graph.add_node("Vulnerability", "TEST-ADVISORY", name="TEST-ADVISORY")
    graph.add_edge(file, "IMPORTS_PKG", direct)
    graph.add_edge(direct, "DEPENDS_ON", vulnerable)
    graph.add_edge(advisory, "AFFECTS", vulnerable)
    database = tmp_path / "extended.rl"
    write_graph(graph, database)
    for root in (contract, service, direct, vulnerable, advisory):
        result = ImpactAnalyzer(database).impact([root])
        assert {item["path"] for item in result["affected"]} == {"api.py", "web.ts"}


def test_symbol_callers_have_real_paths_and_do_not_follow_cycles(tmp_path: Path):
    graph = Graph()
    file = graph.add_node("File", "api.py", path="api.py", name="api.py")
    symbols = [graph.add_node("Symbol", key, name=key, file="api.py") for key in ("a", "b", "c")]
    for symbol in symbols:
        graph.add_edge(file, "DECLARES", symbol)
    graph.add_edge(symbols[1], "CALLS", symbols[0], file="api.py", line=5)
    graph.add_edge(symbols[2], "CALLS", symbols[1], file="api.py", line=9)
    graph.add_edge(symbols[0], "CALLS", symbols[2], file="api.py", line=12)
    database = tmp_path / "symbols.rl"
    write_graph(graph, database)
    result = ImpactAnalyzer(database).impact([symbols[0]])
    assert [(item["name"], item["hops"]) for item in result["affected_symbols"]] == [
        ("b", 1),
        ("c", 2),
    ]
