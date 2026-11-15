from pathlib import Path

import pytest

from blastradius.graph import Graph
from blastradius.search import embed_symbols, search_code_graph
from blastradius.store import read_graph, write_graph


class Encoder:
    def embed(self, texts):
        for text in texts:
            yield [1.0, 0.0] if "token" in text else [0.0, 1.0]


def test_real_native_fulltext_and_vector_fusion(tmp_path: Path):
    graph = Graph()
    graph.add_node("File", "config.py", name="config.py", path="config.py")
    a = graph.add_node("Symbol", "reset", name="reset_tokens", file="config.py")
    graph.add_node("Symbol", "users", name="create_user", file="config.py")
    embed_symbols(graph, model=Encoder(), queries=["token quota"])
    database = tmp_path / "search.rl"
    write_graph(graph, database)
    result = search_code_graph(database, "token quota")
    assert result["matches"][0]["id"] == a
    assert any(reason["kind"] == "vector" for reason in result["matches"][0]["reasons"])
    assert "embedding" not in result["matches"][0]["properties"]
    assert read_graph(database).to_dict() == graph.to_dict()
    lexical = search_code_graph(database, "reset tokens", semantic=False)
    assert lexical["matches"][0]["id"] == a
    assert any(reason["kind"] == "fulltext" for reason in lexical["matches"][0]["reasons"])


def test_search_handles_punctuation_and_limits_without_query_injection(tmp_path: Path):
    graph = Graph()
    graph.add_node("EnvVar", "CHECKOUT_ENABLED", name="CHECKOUT_ENABLED")
    database = tmp_path / "search.rl"
    write_graph(graph, database)
    result = search_code_graph(database, "CHECKOUT_ENABLED", semantic=False)
    assert [item["id"] for item in result["matches"]] == ["EnvVar:CHECKOUT_ENABLED"]
    search_code_graph(database, "') DELETE n // AND (", semantic=False)
    assert len(read_graph(database).nodes) == 1
    with pytest.raises(ValueError):
        search_code_graph(database, "x", limit=True)
    with pytest.raises(ValueError):
        search_code_graph(database, "x", query_vector=[1.0])


def test_embedding_cap_is_explicit_and_inconsistent_vectors_rejected():
    graph = Graph()
    graph.add_node("Symbol", "a", name="token")
    graph.add_node("Symbol", "b", name="user")
    embed_symbols(graph, model=Encoder(), max_symbols=1)
    assert graph.metadata["embedding"]["symbols"] == 1
    assert any("limited" in warning for warning in graph.warnings)

    class BadEncoder:
        def embed(self, texts):
            yield [float("nan")]

    with pytest.raises(ValueError):
        embed_symbols(graph, model=BadEncoder())


def test_search_uses_only_a_local_model_and_falls_back_without_it(tmp_path, monkeypatch):
    graph = Graph()
    graph.add_node("Symbol", "reset", name="reset_tokens")
    embed_symbols(graph, model=Encoder())
    database = tmp_path / "search.rl"
    write_graph(graph, database)
    calls = []

    def missing_model(cache_dir, *, local_files_only=False):
        calls.append(local_files_only)
        raise ValueError("Model is not cached")

    monkeypatch.setattr("blastradius.search._model", missing_model)
    result = search_code_graph(database, "reset_tokens")
    assert calls == [True]
    assert result["matches"][0]["id"] == "Symbol:reset"
    assert all(
        reason["kind"] != "vector" for match in result["matches"] for reason in match["reasons"]
    )
    assert result["warnings"]


def test_search_does_not_materialize_unrelated_relationships(tmp_path, monkeypatch):
    graph = Graph()
    graph.add_node("File", "target.py", path="target.py", name="target.py")
    database = tmp_path / "search.rl"
    write_graph(graph, database)

    def forbidden(*args, **kwargs):
        raise AssertionError(
            "Search must use snapshot metadata and indexes, not load the whole graph"
        )

    monkeypatch.setattr("blastradius.store.read_graph", forbidden)
    result = search_code_graph(database, "target.py", semantic=False)
    assert result["matches"][0]["id"] == "File:target.py"
