"""Bounded breadth-first impact traversal executed through native Relate Cypher."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import relate

from .graph import SCHEMA_VERSION


class EntityNotFound(ValueError):
    pass


class AmbiguousEntity(ValueError):
    pass


class ImpactAnalyzer:
    def __init__(self, database: Path):
        self.database = database
        self.elapsed_ms = 0.0

    def _query(self, connection, statement: str, params: dict) -> list[dict]:
        cursor = connection.execute(statement, params)
        rows = [row.to_dict() for row in cursor.fetchall()]
        self.elapsed_ms += cursor.consume().elapsed_ms
        return rows

    def _resolve(self, connection, entity: str) -> dict:
        rows = self._query(
            connection,
            "MATCH (n:Entity) WHERE n.id = $entity RETURN n.id AS id, labels(n) AS labels, "
            "properties(n) AS properties",
            {"entity": entity},
        )
        if not rows:
            rows = self._query(
                connection,
                "MATCH (n:Entity) WHERE n.name = $entity OR n.path = $entity "
                "RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties ORDER BY n.id",
                {"entity": entity},
            )
        if not rows:
            raise EntityNotFound(
                f"No indexed entity matches {entity!r}. Use 'blast-radius search'."
            )
        if len(rows) > 1:
            raise AmbiguousEntity(
                f"Multiple entities match {entity!r}; use an exact id: "
                + ", ".join(row["id"] for row in rows)
            )
        return rows[0]

    def _check_store(self, connection) -> None:
        rows = self._query(
            connection,
            "MATCH (s:BlastRadiusSnapshot {id: 'snapshot'}) RETURN s.schema_version AS version",
            {},
        )
        if (
            len(rows) != 1
            or type(rows[0]["version"]) is not int
            or rows[0]["version"] != SCHEMA_VERSION
        ):
            raise ValueError("Not a supported BlastRadius store; index the repository again")

    def impact(self, entities: list[str], *, hops: int = 3, max_results: int = 500) -> dict:
        if type(hops) is not int or not 1 <= hops <= 8:
            raise ValueError("hops must be between 1 and 8")
        if type(max_results) is not int or max_results < 1:
            raise ValueError("max_results must be positive")
        if (
            not isinstance(entities, (list, tuple))
            or not entities
            or any(not isinstance(entity, str) or not entity for entity in entities)
        ):
            raise ValueError("At least one entity id or name string is required")
        self.elapsed_ms = 0.0
        with relate.connect(str(self.database), read_only=True) as connection:
            self._check_store(connection)
            resolved = [self._resolve(connection, entity) for entity in dict.fromkeys(entities)]
            roots = list({root["id"]: root for root in resolved}.values())
            paths: dict[str, list[dict]] = {}
            file_names: dict[str, str] = {}
            anchors: set[str] = set()
            seeds: dict[str, list[dict]] = {}

            def evidence_key(path: list[dict]) -> str:
                return json.dumps(path, sort_keys=True)

            def remember_file(node_id: str, path: Any) -> None:
                if not isinstance(path, str):
                    raise ValueError(f"Invalid File path in saved index: {node_id}")
                file_names[node_id] = path

            # Resolve anchors before growing a single breadth-first frontier.
            # Seed and dependency candidates at the same depth compete together
            # for the result cap, with deterministic evidence ties.
            for root in sorted(roots, key=lambda item: item["id"]):
                root_id = root["id"]
                labels = root["labels"]
                if "File" in labels:
                    paths[root_id] = []
                    remember_file(root_id, root["properties"].get("path"))
                    anchors.add(root_id)
                elif "Symbol" in labels:
                    rows = self._query(
                        connection,
                        "MATCH (f:File)-[:DECLARES]->(s:Entity {id: $id}) "
                        "RETURN DISTINCT f.id AS id, f.path AS path ORDER BY f.id",
                        {"id": root_id},
                    )
                    if len(rows) != 1:
                        raise ValueError(
                            f"Symbol must have one declaring File in the index: {root_id}"
                        )
                    for row in rows:
                        paths[row["id"]] = []
                        remember_file(row["id"], row["path"])
                        anchors.add(row["id"])
                elif "EnvVar" in labels or "Endpoint" in labels:
                    rows = self._query(
                        connection,
                        "MATCH (f:File)-[r:READS_ENV|DECLARES_ENV|CALLS_ROUTE|EXPOSES_ROUTE]->"
                        "(n:Entity {id: $id}) RETURN f.id AS id, f.path AS path, "
                        "type(r) AS type, properties(r) AS evidence ORDER BY f.id, type(r)",
                        {"id": root_id},
                    )
                    for row in sorted(rows, key=lambda item: json.dumps(item, sort_keys=True)):
                        candidate = [
                            {
                                **row["evidence"],
                                "source": row["id"],
                                "target": root_id,
                                "type": row["type"],
                            }
                        ]
                        previous = seeds.get(row["id"])
                        if previous is None or evidence_key(candidate) < evidence_key(previous):
                            seeds[row["id"]] = candidate
                        remember_file(row["id"], row["path"])
                else:
                    raise ValueError(f"Impact is unsupported for this entity type: {root_id}")
            changed_files = sorted(anchors | set(seeds))
            truncated = False
            # Each frontier contains only files at one depth. Every file is visited once.
            for depth in range(hops):
                frontier = sorted(node for node, path in paths.items() if len(path) == depth)
                candidates = dict(seeds) if depth == 0 else {}
                rows = []
                if frontier:
                    rows = self._query(
                        connection,
                        "MATCH (f:File)-[r:DEPENDS_ON]->(target:File) WHERE target.id IN $frontier "
                        "RETURN f.id AS id, f.path AS path, target.id AS target, "
                        "properties(r) AS evidence ORDER BY f.id, target.id",
                        {"frontier": frontier},
                    )
                for row in rows:
                    if row["id"] in paths:
                        continue
                    candidate = paths[row["target"]] + [
                        {
                            **row["evidence"],
                            "source": row["id"],
                            "target": row["target"],
                            "type": "DEPENDS_ON",
                        }
                    ]
                    previous = candidates.get(row["id"])
                    if previous is None or evidence_key(candidate) < evidence_key(previous):
                        candidates[row["id"]] = candidate
                    remember_file(row["id"], row["path"])
                candidates = {node: path for node, path in candidates.items() if node not in paths}
                available = max_results - (len(paths) - len(anchors))
                ordered = sorted(candidates)
                truncated |= len(ordered) > available
                for node in ordered[:available]:
                    paths[node] = candidates[node]
            ghosts = self._query(
                connection,
                "MATCH (f:File)-[r:CO_CHANGED_WITH]->(partner:File) WHERE f.id IN $files "
                "RETURN f.path AS source, partner.path AS partner, partner.id AS id, "
                "properties(r) AS evidence ORDER BY f.path, partner.path",
                {"files": changed_files},
            )
            affected = [
                {"id": node, "path": file_names[node], "hops": len(path), "evidence": path}
                for node, path in sorted(paths.items(), key=lambda item: (len(item[1]), item[0]))
                if node not in anchors
            ]
            return {
                "roots": roots,
                "affected": affected,
                "co_change_warnings": [
                    ghost
                    for ghost in sorted(ghosts, key=lambda row: json.dumps(row, sort_keys=True))
                    if ghost["id"] not in paths
                ],
                "suggested_tests": sorted(
                    {file_names[node] for node in paths if _is_test(file_names[node])}
                ),
                "hops": hops,
                "truncated": truncated,
                "engine_elapsed_ms": round(self.elapsed_ms, 4),
            }

    def search(self, text: str, *, limit: int = 25) -> dict[str, Any]:
        if not isinstance(text, str):
            raise ValueError("Search text must be a string")
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        self.elapsed_ms = 0.0
        with relate.connect(str(self.database), read_only=True) as connection:
            self._check_store(connection)
            rows = self._query(
                connection,
                "MATCH (n:Entity) WHERE toLower(n.id) CONTAINS toLower($text) "
                "RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties "
                "ORDER BY n.id LIMIT $limit",
                {"text": text, "limit": limit},
            )
        return {"matches": rows, "engine_elapsed_ms": round(self.elapsed_ms, 4)}


def _is_test(path: str) -> bool:
    name = Path(path).name
    return (
        "tests" in Path(path).parts
        or "__tests__" in Path(path).parts
        or name.startswith("test_")
        or name.endswith("_test.py")
        or any(marker in name for marker in (".test.", ".spec."))
    )
