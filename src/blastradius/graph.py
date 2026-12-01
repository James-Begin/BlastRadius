"""Portable graph model shared by extractors, native storage and future browser clients."""

from __future__ import annotations

import json
import math
import re
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = 1
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def _identifier(value: Any, description: str) -> None:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError(f"Invalid {description}: {value!r}")


def _json_value(value: Any, depth: int = 0) -> None:
    """Validate metadata without silently coercing keys or non-JSON values."""
    if depth > 100:
        raise ValueError("Metadata is nested too deeply")
    if value is None or type(value) in {str, bool, int}:
        return
    if type(value) is float and math.isfinite(value):
        return
    if isinstance(value, list):
        for item in value:
            _json_value(item, depth + 1)
        return
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        for item in value.values():
            _json_value(item, depth + 1)
        return
    raise ValueError("Metadata must contain finite JSON values and string map keys")


def _properties(properties: Any) -> None:
    if not isinstance(properties, dict) or any(not isinstance(key, str) for key in properties):
        raise ValueError("Properties must be a map with string keys")
    for value in properties.values():
        values = value if isinstance(value, list) else [value]
        if isinstance(value, list) and len({type(item) for item in value}) > 1:
            raise ValueError("Property lists must have one scalar type")
        for item in values:
            if type(item) not in {str, bool, int, float}:
                raise ValueError(
                    "Properties must be scalars or homogeneous scalar lists, without null"
                )
            if type(item) is int and not -(2**63) <= item < 2**63:
                raise ValueError("Integer properties must fit a signed 64-bit value")
            if type(item) is float and not math.isfinite(item):
                raise ValueError("Float properties must be finite")


def _edge_identity(source: str, relation: str, target: str, properties: dict[str, Any]) -> tuple:
    return (
        source,
        relation,
        target,
        tuple(
            sorted(
                (
                    k,
                    (list, tuple((type(x), x) for x in v)) if isinstance(v, list) else (type(v), v),
                )
                for k, v in properties.items()
            )
        ),
    )


@dataclass
class Node:
    id: str
    label: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class Edge:
    source: str
    type: str
    target: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    _edge_keys: set[tuple] = field(default_factory=set, repr=False)

    def add_node(self, label: str, key: str, **properties: Any) -> str:
        _identifier(label, "node label")
        if label == "Entity":
            raise ValueError("Entity is a reserved storage label")
        if not isinstance(key, str) or not key:
            raise ValueError("Node keys must be nonempty strings")
        _properties(properties)
        if "id" in properties:
            raise ValueError("Node ids are assigned from their label and key")
        node_id = f"{label}:{key}"
        existing = self.nodes.get(node_id)
        if existing is None:
            self.nodes[node_id] = Node(node_id, label, properties)
        else:
            existing.properties.update(properties)
        return node_id

    def add_edge(self, source: str, relation: str, target: str, **properties: Any) -> None:
        _identifier(relation, "relationship type")
        _properties(properties)
        if not isinstance(source, str) or not isinstance(target, str):
            raise ValueError("Relationship endpoints must be node id strings")
        if source not in self.nodes or target not in self.nodes:
            raise ValueError(f"Relationship has an unknown node: {source} -> {target}")
        edge = Edge(source, relation, target, properties)
        key = _edge_identity(source, relation, target, properties)
        if key not in self._edge_keys:
            self.edges.append(edge)
            self._edge_keys.add(key)

    def remove_edges(self, relation: str) -> None:
        """Remove one relationship type and keep subsequent duplicate checks correct."""
        _identifier(relation, "relationship type")
        self.edges = [edge for edge in self.edges if edge.type != relation]
        self._edge_keys = {
            _edge_identity(edge.source, edge.type, edge.target, edge.properties)
            for edge in self.edges
        }

    def _validate(self) -> None:
        if not isinstance(self.metadata, dict):
            raise ValueError("Graph metadata must be a map")
        try:
            _json_value(self.metadata)
        except RecursionError as error:
            raise ValueError("Graph metadata must not be cyclic or excessively nested") from error
        if not isinstance(self.warnings, list) or any(
            not isinstance(warning, str) for warning in self.warnings
        ):
            raise ValueError("Graph warnings must be a list of strings")
        if not isinstance(self.nodes, dict) or not isinstance(self.edges, list):
            raise ValueError("Graph nodes must be a map and edges must be a list")
        for node_id, node in self.nodes.items():
            if not isinstance(node, Node) or node_id != node.id:
                raise ValueError("Node map keys must match their node ids")
            _identifier(node.label, "node label")
            if node.label == "Entity":
                raise ValueError("Entity is a reserved storage label")
            prefix = f"{node.label}:"
            if not isinstance(node.id, str) or not node.id.startswith(prefix) or node.id == prefix:
                raise ValueError("Node ids must contain their label and a nonempty key")
            _properties(node.properties)
            if "id" in node.properties:
                raise ValueError("Node ids are assigned from their label and key")
            if node.label == "File" and not isinstance(node.properties.get("path"), str):
                raise ValueError(f"File nodes must have a path string: {node.id}")
        for edge in self.edges:
            if not isinstance(edge, Edge):
                raise ValueError("Graph edges must be Edge values")
            _identifier(edge.type, "relationship type")
            _properties(edge.properties)
            if (
                not isinstance(edge.source, str)
                or not isinstance(edge.target, str)
                or edge.source not in self.nodes
                or edge.target not in self.nodes
            ):
                raise ValueError("Relationships must refer to existing node ids")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "schema_version": SCHEMA_VERSION,
            "metadata": deepcopy(self.metadata),
            "nodes": [asdict(self.nodes[key]) for key in sorted(self.nodes)],
            "edges": sorted(
                (asdict(edge) for edge in self.edges),
                key=lambda edge: json.dumps(edge, sort_keys=True),
            ),
            "warnings": sorted(set(self.warnings)),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Graph:
        if not isinstance(data, dict):
            raise ValueError("A graph seed must be an object")
        version = data.get("schema_version")
        if type(version) is not int or version != SCHEMA_VERSION:
            raise ValueError(f"Unsupported seed schema: {version}")
        if not isinstance(data.get("nodes"), list) or not isinstance(data.get("edges"), list):
            raise ValueError("A graph seed requires nodes and edges lists")
        graph = cls(metadata=data.get("metadata", {}), warnings=data.get("warnings", []))
        for item in data["nodes"]:
            if not isinstance(item, dict) or not {"id", "label"} <= item.keys():
                raise ValueError("Invalid seed node")
            if set(item) - {"id", "label", "properties"}:
                raise ValueError("Unknown seed node fields")
            node_id = item["id"]
            if not isinstance(node_id, str) or node_id in graph.nodes:
                raise ValueError(f"Invalid or duplicate node id: {node_id!r}")
            graph.nodes[node_id] = Node(node_id, item["label"], item.get("properties", {}))
        pending = data["edges"]
        for item in pending:
            if not isinstance(item, dict) or not {"source", "type", "target"} <= item.keys():
                raise ValueError("Invalid seed edge")
            if set(item) - {"source", "type", "target", "properties"}:
                raise ValueError("Unknown seed edge fields")
            graph.edges.append(
                Edge(
                    item["source"],
                    item["type"],
                    item["target"],
                    item.get("properties", {}),
                )
            )
        graph._validate()
        graph.metadata = deepcopy(graph.metadata)
        graph.warnings = list(graph.warnings)
        for node in graph.nodes.values():
            node.properties = deepcopy(node.properties)
        edges = graph.edges
        graph.edges = []
        for edge in edges:
            edge.properties = deepcopy(edge.properties)
            key = _edge_identity(edge.source, edge.type, edge.target, edge.properties)
            if key not in graph._edge_keys:
                graph.edges.append(edge)
                graph._edge_keys.add(key)
        return graph
