"""Native Relate persistence and portable, versioned seed export."""

from __future__ import annotations

import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path

import relate

from .graph import SCHEMA_VERSION, Graph, _edge_identity, _json_value
from .paths import validate_output_path, validate_seed_destination


def _parse_snapshot(connection) -> tuple[dict, list[str], float]:
    cursor = connection.execute(
        "MATCH (s:BlastRadiusSnapshot {id: 'snapshot'}) RETURN s.schema_version AS version, "
        "s.metadata AS metadata, s.warnings AS warnings"
    )
    snapshots = cursor.fetchall()
    elapsed_ms = cursor.consume().elapsed_ms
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
    if not isinstance(metadata, dict):
        raise ValueError("Graph metadata must be a map")
    _json_value(metadata)
    if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
        raise ValueError("Graph warnings must be a list of strings")
    return metadata, warnings, elapsed_ms


def read_snapshot_info(database: Path) -> tuple[dict, list[str], float]:
    """Read and validate snapshot metadata/warnings without deserializing all nodes and vectors."""
    with relate.connect(str(database), read_only=True) as connection:
        return _parse_snapshot(connection)


def read_graph(database: Path) -> Graph:
    with relate.connect(str(database), read_only=True) as connection:
        metadata, warnings, _ = _parse_snapshot(connection)
        data = {
            "schema_version": SCHEMA_VERSION,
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
    # them. Revalidate the entire snapshot before interpolating identifiers.
    graph._validate()
    database = database.resolve()
    if database.suffix != ".rl":
        raise ValueError("The database path must end in .rl")
    database.parent.mkdir(parents=True, exist_ok=True)
    if database.exists():
        read_snapshot_info(database)  # Never replace an unrelated graph database.
    descriptor, temporary = tempfile.mkstemp(
        prefix=".blastradius-", suffix=".rl", dir=database.parent
    )
    os.close(descriptor)
    path = Path(temporary)
    path.unlink()  # Relate must initialize the store itself.
    try:
        with relate.connect(str(path)) as connection:
            connection.execute("CREATE CONSTRAINT entity_id_key FOR (n:Entity) REQUIRE n.id IS KEY")
            labels: dict[str, list[dict]] = defaultdict(list)
            for node in graph.nodes.values():
                labels[node.label].append({"id": node.id, "properties": node.properties})
            batch_size = 5000
            for label, nodes in sorted(labels.items()):
                for idx in range(0, len(nodes), batch_size):
                    connection.execute(
                        f"UNWIND $nodes AS node CREATE (n:Entity:{label}) "
                        "SET n = node.properties SET n.id = node.id",
                        {"nodes": nodes[idx : idx + batch_size]},
                    )
            relations: dict[str, list[dict]] = defaultdict(list)
            seen_edges: set[tuple] = set()
            for edge in graph.edges:
                ekey = _edge_identity(edge.source, edge.type, edge.target, edge.properties)
                if ekey not in seen_edges:
                    seen_edges.add(ekey)
                    relations[edge.type].append(
                        {
                            "source": edge.source,
                            "target": edge.target,
                            "properties": edge.properties,
                        }
                    )
            for relation, edges in sorted(relations.items()):
                for idx in range(0, len(edges), batch_size):
                    connection.execute(
                        "UNWIND $edges AS edge "
                        "MATCH (s:Entity {id: edge.source}), (t:Entity {id: edge.target}) "
                        f"CREATE (s)-[r:{relation}]->(t) SET r = edge.properties",
                        {"edges": edges[idx : idx + batch_size]},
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
            preview_flags = {
                part.strip()
                for part in os.environ.get("RELATE_PREVIEW", "").split(",")
                if part.strip()
            }
            ontology_file = Path(__file__).resolve().parents[2] / "ontology.yaml"
            if "ontology" in preview_flags and ontology_file.is_file():
                connection.execute(
                    "CALL db.ontology.set($ontology)",
                    {"ontology": ontology_file.read_text(encoding="utf-8")},
                )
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
