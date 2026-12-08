from __future__ import annotations

from copy import deepcopy

import pytest

from blastradius.graph import Edge, Graph


def seed() -> dict:
    graph = Graph(metadata={"nested": {"nullable": None}}, warnings=["Warning"])
    left = graph.add_node("File", "a.py", path="a.py")
    right = graph.add_node("File", "b.py", path="b.py")
    graph.add_edge(left, "DEPENDS_ON", right, line=1)
    return graph.to_dict()


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {"schema_version": True, "nodes": [], "edges": []},
        {"schema_version": 1.0, "nodes": [], "edges": []},
        {"schema_version": 1, "nodes": {}, "edges": []},
        {"schema_version": 1, "nodes": [], "edges": {}},
        {"schema_version": 1, "nodes": [{}], "edges": []},
        {"schema_version": 1, "nodes": [{"id": [], "label": "File"}], "edges": []},
        {"schema_version": 1, "nodes": [{"id": "File:a", "label": []}], "edges": []},
        {"schema_version": 1, "nodes": [], "edges": [{}]},
    ],
)
def test_malformed_seeds_raise_value_error(data) -> None:
    with pytest.raises(ValueError):
        Graph.from_dict(data)


@pytest.mark.parametrize("field,value", [("metadata", []), ("warnings", "warning")])
def test_seed_container_types_are_validated(field: str, value) -> None:
    data = seed()
    data[field] = value
    with pytest.raises(ValueError):
        Graph.from_dict(data)


@pytest.mark.parametrize(
    "value",
    [None, {"nested": "map"}, [1, "mixed"], [None], [[1]], 2**63, float("nan"), float("inf")],
)
def test_properties_that_cannot_roundtrip_native_storage_are_rejected(value) -> None:
    with pytest.raises(ValueError):
        Graph().add_node("Example", "key", value=value)


def test_seed_rejects_dangling_edges_duplicate_ids_and_reserved_label() -> None:
    data = seed()
    data["edges"][0]["target"] = "File:missing.py"
    with pytest.raises(ValueError, match="existing node"):
        Graph.from_dict(data)
    data = seed()
    data["nodes"].append(deepcopy(data["nodes"][0]))
    with pytest.raises(ValueError, match="duplicate"):
        Graph.from_dict(data)
    with pytest.raises(ValueError, match="reserved"):
        Graph().add_node("Entity", "reserved")


def test_export_snapshot_and_import_are_detached_from_mutable_inputs() -> None:
    data = seed()
    graph = Graph.from_dict(data)
    data["metadata"]["nested"]["nullable"] = "changed"
    data["nodes"][0]["properties"]["path"] = "changed"
    exported = graph.to_dict()
    exported["metadata"]["nested"]["nullable"] = "also changed"
    assert graph.metadata == {"nested": {"nullable": None}}
    assert graph.nodes["File:a.py"].properties["path"] == "a.py"


def test_mutated_graph_is_revalidated_before_serialization() -> None:
    graph = Graph.from_dict(seed())
    graph.edges.append(Edge("File:a.py", "DEPENDENCY) CREATE (:Injected", "File:b.py"))
    with pytest.raises(ValueError, match="relationship type"):
        graph.to_dict()


def test_remove_edges_rebuilds_duplicate_registry_and_preserves_other_types() -> None:
    graph = Graph.from_dict(seed())
    graph.add_edge("File:a.py", "CO_CHANGED_WITH", "File:b.py", support=3)
    graph.remove_edges("CO_CHANGED_WITH")
    graph.add_edge("File:a.py", "CO_CHANGED_WITH", "File:b.py", support=3)
    graph.add_edge("File:a.py", "CO_CHANGED_WITH", "File:b.py", support=3)
    assert [edge.type for edge in graph.edges] == ["DEPENDS_ON", "CO_CHANGED_WITH"]


def test_non_json_metadata_fails_cleanly() -> None:
    for metadata in ({1: "coerced key"}, {"nan": float("nan")}, {"set": {1, 2}}):
        with pytest.raises(ValueError):
            Graph(metadata=metadata).to_dict()


def test_cyclic_or_deeply_nested_metadata_fails_without_recursion_errors() -> None:
    cyclic = {}
    cyclic["self"] = cyclic
    with pytest.raises(ValueError, match="nested"):
        Graph.from_dict({**seed(), "metadata": cyclic})
    nested = {}
    for _ in range(150):
        nested = {"child": nested}
    with pytest.raises(ValueError, match="nested"):
        Graph(metadata=nested).to_dict()
