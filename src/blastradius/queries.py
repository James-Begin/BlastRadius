"""Bounded breadth-first impact traversal executed through native Relate Cypher."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import relate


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

    def impact(self, entities: list[str], *, hops: int = 3, max_results: int = 500) -> dict:
        if not 1 <= hops <= 8:
            raise ValueError("hops must be between 1 and 8")
        if max_results < 1:
            raise ValueError("max_results must be positive")
        if not entities:
            raise ValueError("At least one entity is required")
        self.elapsed_ms = 0.0
        with relate.connect(str(self.database), read_only=True) as connection:
            roots = [self._resolve(connection, entity) for entity in dict.fromkeys(entities)]
            paths: dict[str, list[dict]] = {}
            file_names: dict[str, str] = {}
            anchors: set[str] = set()
            for root in roots:
                root_id = root["id"]
                labels = root["labels"]
                if "File" in labels:
                    paths[root_id] = []
                    file_names[root_id] = root["properties"]["path"]
                    anchors.add(root_id)
                elif "Symbol" in labels:
                    rows = self._query(
                        connection,
                        "MATCH (f:File)-[:DECLARES]->(s:Entity {id: $id}) "
                        "RETURN f.id AS id, f.path AS path",
                        {"id": root_id},
                    )
                    for row in rows:
                        paths[row["id"]] = []
                        file_names[row["id"]] = row["path"]
                        anchors.add(row["id"])
                else:
                    rows = self._query(
                        connection,
                        "MATCH (f:File)-[r:READS_ENV|DECLARES_ENV|CALLS_ROUTE|EXPOSES_ROUTE]->"
                        "(n:Entity {id: $id}) RETURN f.id AS id, f.path AS path, "
                        "type(r) AS type, properties(r) AS evidence ORDER BY f.id, type(r)",
                        {"id": root_id},
                    )
                    for row in rows:
                        paths.setdefault(
                            row["id"],
                            [
                                {
                                    "source": row["id"],
                                    "target": root_id,
                                    "type": row["type"],
                                    **row["evidence"],
                                }
                            ],
                        )
                        file_names[row["id"]] = row["path"]
            changed_files = sorted(paths)
            initial_affected = sorted(set(paths) - anchors)
            truncated = len(initial_affected) > max_results
            if truncated:
                retained = anchors | set(initial_affected[:max_results])
                paths = {node: path for node, path in paths.items() if node in retained}
                file_names = {node: path for node, path in file_names.items() if node in retained}
            # Each frontier contains only files at one depth. Every file is visited once.
            for depth in range(hops):
                frontier = sorted(node for node, path in paths.items() if len(path) == depth)
                if not frontier:
                    continue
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
                    if len(paths) - len(anchors) >= max_results:
                        truncated = True
                        continue
                    paths[row["id"]] = paths[row["target"]] + [
                        {
                            "source": row["id"],
                            "target": row["target"],
                            "type": "DEPENDS_ON",
                            **row["evidence"],
                        }
                    ]
                    file_names[row["id"]] = row["path"]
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
                "co_change_warnings": [ghost for ghost in ghosts if ghost["id"] not in paths],
                "suggested_tests": sorted({path for path in file_names.values() if _is_test(path)}),
                "hops": hops,
                "truncated": truncated,
                "engine_elapsed_ms": round(self.elapsed_ms, 4),
            }

    def search(self, text: str, *, limit: int = 25) -> dict[str, Any]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        self.elapsed_ms = 0.0
        with relate.connect(str(self.database), read_only=True) as connection:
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
