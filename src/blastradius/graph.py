"""Portable graph model shared by extractors, native storage and future browser clients."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = 1
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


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
    _edge_keys: set[str] = field(default_factory=set, repr=False)

    def add_node(self, label: str, key: str, **properties: Any) -> str:
        if not IDENTIFIER.fullmatch(label):
            raise ValueError(f"Invalid node label: {label}")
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
        if not IDENTIFIER.fullmatch(relation):
            raise ValueError(f"Invalid relationship type: {relation}")
        if source not in self.nodes or target not in self.nodes:
            raise ValueError(f"Relationship has an unknown node: {source} -> {target}")
        edge = Edge(source, relation, target, properties)
        key = json.dumps(asdict(edge), sort_keys=True)
        if key not in self._edge_keys:
            self.edges.append(edge)
            self._edge_keys.add(key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "metadata": self.metadata,
            "nodes": [asdict(self.nodes[key]) for key in sorted(self.nodes)],
            "edges": sorted(
                (asdict(edge) for edge in self.edges),
                key=lambda edge: json.dumps(edge, sort_keys=True),
            ),
            "warnings": sorted(set(self.warnings)),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Graph:
        if data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"Unsupported seed schema: {data.get('schema_version')}")
        graph = cls(metadata=data.get("metadata", {}), warnings=data.get("warnings", []))
        for item in data["nodes"]:
            node = Node(**item)
            if not IDENTIFIER.fullmatch(node.label) or "id" in node.properties:
                raise ValueError("Invalid seed node")
            if not node.id.startswith(f"{node.label}:") or node.id in graph.nodes:
                raise ValueError(f"Invalid or duplicate node id: {node.id}")
            graph.nodes[node.id] = node
        for item in data["edges"]:
            edge = Edge(**item)
            graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
        return graph
