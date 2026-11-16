"""Native Relate persistence and portable, versioned seed export."""

from __future__ import annotations

import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path

import relate
from relate.exceptions import DataError

from .graph import SCHEMA_VERSION, Graph
from .paths import validate_output_path, validate_seed_destination


def _snapshot(connection, elapsed: list | None = None) -> dict:
    cursor = connection.execute(
        "MATCH (s:BlastRadiusSnapshot {id: 'snapshot'}) RETURN s.schema_version AS version, "
        "s.metadata AS metadata, s.warnings AS warnings"
    )
    snapshots = cursor.fetchall()
    if elapsed is not None:
        elapsed.append(cursor.consume().elapsed_ms)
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
    Graph.from_dict(data)  # Validate metadata/warnings without reading entities.
    return data


def read_snapshot_info(database: Path) -> dict:
    elapsed = []
    if hasattr(database, "execute"):
        data = _snapshot(database, elapsed)
    else:
        with relate.connect(str(database), read_only=True) as connection:
            data = _snapshot(connection, elapsed)
    return {
        **{key: data[key] for key in ("schema_version", "metadata", "warnings")},
        "engine_elapsed_ms": sum(elapsed),
    }


def read_metadata(database: Path) -> dict:
    """Read validated snapshot metadata without materializing the repository graph."""
    return read_snapshot_info(database)["metadata"]


def _pages(connection, query: str, bounds_query: str, maximum: int = 1000):
    bounds = connection.execute(bounds_query, {"after": -1}).single()
    if bounds["first"] is None:
        return
    after, last = bounds["first"] - 1, bounds["last"]
    while after < last:
        end = min(last, after + maximum)
        try:
            rows = connection.execute(query, {"after": after, "end": end}).fetchall()
        except DataError:
            if maximum == 1:
                raise
            maximum = max(1, maximum // 2)
            continue
        yield from rows
        after = end
        if not rows:
            # Deleted native ids can leave large holes. Jump to the next actual
            # id rather than issuing one query for every empty numeric range.
            bounds = connection.execute(bounds_query, {"after": after}).single()
            if bounds["first"] is None:
                break
            after = bounds["first"] - 1


def read_graph(database: Path) -> Graph:
    with relate.connect(str(database), read_only=True) as connection:
        data = _snapshot(connection)
        for row in _pages(
            connection,
            "MATCH (n:Entity) WHERE id(n)>$after AND id(n)<=$end "
            "RETURN n.id AS id,labels(n) AS labels,properties(n) AS properties",
            "MATCH(n:Entity) WHERE id(n)>$after RETURN min(id(n)) AS first,max(id(n)) AS last",
        ):
            properties = dict(row["properties"])
            if "id" not in properties:
                raise ValueError("Invalid entity without an id; index the repository again")
            properties.pop("id")
            labels = [label for label in row["labels"] if label != "Entity"]
            if len(labels) != 1:
                raise ValueError(f"Invalid entity labels: {row['id']}")
            data["nodes"].append({"id": row["id"], "label": labels[0], "properties": properties})
        for row in _pages(
            connection,
            "MATCH (s:Entity)-[r]->(t:Entity) WHERE id(r)>$after AND id(r)<=$end "
            "RETURN s.id AS source,type(r) AS type,t.id AS target,properties(r) AS properties",
            "MATCH(:Entity)-[r]->(:Entity) WHERE id(r)>$after "
            "RETURN min(id(r)) AS first,max(id(r)) AS last",
            maximum=5000,
        ):
            edge = row.to_dict()
            data["edges"].append(edge)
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
        read_snapshot_info(database)  # Never replace an unrelated graph database.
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
            native_ids = {}
            for node in graph.nodes.values():
                labels[node.label].append({"id": node.id, "properties": node.properties})
            for label, nodes in sorted(labels.items()):
                for start in range(0, len(nodes), 500):
                    created = connection.execute(
                        f"UNWIND $nodes AS node CREATE (n:Entity:{label}) "
                        "SET n = node.properties SET n.id = node.id "
                        "RETURN n.id AS portable, id(n) AS native",
                        {"nodes": nodes[start : start + 500]},
                    )
                    native_ids.update((row["portable"], row["native"]) for row in created)
                    # The temporary store is unpublished. Bounded commits avoid
                    # Relate's 64 MB per-WAL-record cap; file replacement below
                    # still publishes the complete snapshot atomically.
                    connection.commit()
            relations: dict[str, list[dict]] = defaultdict(list)
            for edge in graph.edges:
                relations[edge.type].append(
                    {
                        "source": native_ids[edge.source],
                        "target": native_ids[edge.target],
                        "properties": edge.properties,
                    }
                )
            for relation, edges in sorted(relations.items()):
                for start in range(0, len(edges), 500):
                    connection.execute(
                        "UNWIND $edges AS edge "
                        "MATCH (s), (t) WHERE id(s)=edge.source AND id(t)=edge.target "
                        f"CREATE (s)-[r:{relation}]->(t) SET r = edge.properties",
                        {"edges": edges[start : start + 500]},
                    )
                    connection.commit()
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
