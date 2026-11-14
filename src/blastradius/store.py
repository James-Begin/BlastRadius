"""Native Relate persistence and portable, versioned seed export."""

from __future__ import annotations

import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path

import relate

from .graph import SCHEMA_VERSION, Graph
from .paths import validate_output_path, validate_seed_destination


def read_graph(database: Path) -> Graph:
    with relate.connect(str(database), read_only=True) as connection:
        snapshots = connection.execute(
            "MATCH (s:BlastRadiusSnapshot {id: 'snapshot'}) RETURN s.schema_version AS version, "
            "s.metadata AS metadata, s.warnings AS warnings"
        ).fetchall()
        if (
            len(snapshots) != 1
            or type(snapshots[0]["version"]) is not int
            or snapshots[0]["version"] != SCHEMA_VERSION
        ):
            raise ValueError("Not a supported BlastRadius store; index the repository again")
        snapshot = snapshots[0]
        try:
            metadata = json.loads(snapshot["metadata"])
            warnings = json.loads(snapshot["warnings"])
        except (TypeError, ValueError, RecursionError) as error:
            raise ValueError("Invalid BlastRadius snapshot metadata; index again") from error
        data = {
            "schema_version": snapshot["version"],
            "metadata": metadata,
            "warnings": warnings,
            "nodes": [],
            "edges": [],
        }
        for row in connection.execute(
            "MATCH (n:Entity) RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties"
        ).fetchall():
            properties = dict(row["properties"])
            if "id" not in properties:
                raise ValueError("Invalid entity without an id; index the repository again")
            properties.pop("id")
            labels = [label for label in row["labels"] if label != "Entity"]
            if len(labels) != 1:
                raise ValueError(f"Invalid entity labels: {row['id']}")
            data["nodes"].append({"id": row["id"], "label": labels[0], "properties": properties})
        data["edges"] = [
            row.to_dict()
            for row in connection.execute(
                "MATCH (s:Entity)-[r]->(t:Entity) RETURN s.id AS source, type(r) AS type, "
                "t.id AS target, properties(r) AS properties"
            ).fetchall()
        ]
        return Graph.from_dict(data)


def write_graph(graph: Graph, database: Path) -> None:
    """Build a fresh store, then replace the previous BlastRadius snapshot atomically."""
    database = Path(database)
    validate_output_path(database)
    # Public dataclasses can have been mutated since add_node/add_edge validated
    # them. Validate and detach the entire snapshot before interpolating identifiers.
    graph = Graph.from_dict(graph.to_dict())
    database = database.resolve()
    if database.suffix != ".rl":
        raise ValueError("The database path must end in .rl")
    database.parent.mkdir(parents=True, exist_ok=True)
    if database.exists():
        read_graph(database)  # Never replace an unrelated graph database.
    descriptor, temporary = tempfile.mkstemp(
        prefix=".blastradius-", suffix=".rl", dir=database.parent
    )
    os.close(descriptor)
    path = Path(temporary)
    path.unlink()  # Relate must initialize the store itself.
    try:
        with relate.connect(str(path)) as connection:
            connection.autocommit = False
            connection.execute("CREATE CONSTRAINT entity_id_key FOR (n:Entity) REQUIRE n.id IS KEY")
            labels: dict[str, list[dict]] = defaultdict(list)
            for node in graph.nodes.values():
                labels[node.label].append({"id": node.id, "properties": node.properties})
            for label, nodes in sorted(labels.items()):
                connection.execute(
                    f"UNWIND $nodes AS node CREATE (n:Entity:{label}) "
                    "SET n = node.properties SET n.id = node.id",
                    {"nodes": nodes},
                )
            relations: dict[str, list[dict]] = defaultdict(list)
            for edge in graph.edges:
                relations[edge.type].append(
                    {"source": edge.source, "target": edge.target, "properties": edge.properties}
                )
            for relation, edges in sorted(relations.items()):
                connection.execute(
                    "UNWIND $edges AS edge "
                    "MATCH (s:Entity {id: edge.source}), (t:Entity {id: edge.target}) "
                    f"CREATE (s)-[r:{relation}]->(t) SET r = edge.properties",
                    {"edges": edges},
                )
            connection.execute(
                "CREATE (:BlastRadiusSnapshot {id: 'snapshot', schema_version: $version, "
                "metadata: $metadata, warnings: $warnings})",
                {
                    "version": SCHEMA_VERSION,
                    "metadata": json.dumps(graph.metadata, sort_keys=True),
                    "warnings": json.dumps(sorted(set(graph.warnings))),
                },
            )
            from .search import create_search_indexes

            create_search_indexes(connection, graph)
            connection.commit()
        path.replace(database)
    finally:
        path.unlink(missing_ok=True)


def export_seed(graph: Graph, destination: Path) -> None:
    destination = Path(destination)
    validate_seed_destination(destination)
    content = json.dumps(graph.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".blastradius-", suffix=".seed.json", dir=destination.parent
    )
    path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(content)
        path.replace(destination)
    finally:
        path.unlink(missing_ok=True)
