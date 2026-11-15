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


def _ghost_details(row: dict) -> dict:
    """Expose optional bounded provenance without inventing it for old seeds."""
    evidence = row.get("evidence", {})
    ratio = evidence.get("author_overlap")
    available = (
        type(ratio) in {int, float}
        and 0 <= ratio <= 1
        and type(evidence.get("primary_author_overlap")) is bool
        and type(evidence.get("shared_author_count")) is int
        and evidence["shared_author_count"] >= 0
    )
    author_evidence = {"available": available, "complete": False}
    if available:
        author_evidence.update(
            {
                "complete": evidence.get("author_evidence_complete") is True,
                "overlap": ratio,
                "primary_overlap": evidence["primary_author_overlap"],
                "shared_author_count": evidence["shared_author_count"],
            }
        )
        for key in ("source_primary_authors", "target_primary_authors", "shared_authors"):
            values = evidence.get(key)
            author_evidence[key] = (
                values[:3]
                if isinstance(values, list) and all(isinstance(value, str) for value in values)
                else []
            )
    shas, subjects = evidence.get("sample_commit_shas"), evidence.get("sample_commit_subjects")
    samples = []
    if isinstance(shas, list) and isinstance(subjects, list):
        for sha, subject in zip(shas[:3], subjects[:3], strict=False):
            if isinstance(sha, str) and sha and isinstance(subject, str):
                samples.append({"sha": sha, "subject": subject})
    return {
        **row,
        "author_evidence": author_evidence,
        "sample_commits": samples,
        "sample_subjects_available": bool(samples),
    }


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

    def _package_files(self, connection, root: dict) -> list[dict]:
        root_id = root["id"]
        initial = (
            [{"id": root_id}]
            if "Package" in root["labels"]
            else self._query(
                connection,
                "MATCH (v:Entity {id:$id})-[:AFFECTS]->(p:Package) RETURN p.id AS id",
                {"id": root_id},
            )
        )
        chains = {row["id"]: [row["id"]] for row in initial}
        frontier = sorted(chains)
        for _ in range(12):
            if not frontier:
                break
            rows = self._query(
                connection,
                "MATCH (p:Package)-[:DEPENDS_ON]->(target:Package) WHERE target.id IN $ids "
                "RETURN p.id AS id,target.id AS target ORDER BY p.id,target.id",
                {"ids": frontier},
            )
            following = []
            for row in rows:
                if row["id"] not in chains:
                    chains[row["id"]] = [row["id"], *chains[row["target"]]]
                    following.append(row["id"])
            frontier = following
        rows = self._query(
            connection,
            "MATCH (f:File)-[:IMPORTS_PKG]->(p:Package) WHERE p.id IN $ids "
            "RETURN f.id AS id,f.path AS path,p.id AS package ORDER BY f.id,p.id",
            {"ids": sorted(chains)},
        )
        return [
            {
                **row,
                "type": "PACKAGE_REACHABILITY",
                "evidence": {
                    "kind": "package",
                    "package_chain": chains[row["package"]],
                    "evidence": "Observed package dependency chain (at most 12 package hops)",
                },
            }
            for row in rows
        ]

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
            terminal_declarations: set[str] = set()
            propagating_seeds: set[str] = set()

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
                elif any(
                    label in labels
                    for label in (
                        "EnvVar",
                        "Endpoint",
                        "Contract",
                        "Service",
                        "Package",
                        "Vulnerability",
                    )
                ):
                    if "Service" in labels:
                        rows = self._query(
                            connection,
                            "MATCH (s:Entity {id:$id})-[r:OWNS_FILE]->(f:File) "
                            "RETURN f.id AS id,f.path AS path,type(r) AS type, "
                            "properties(r) AS evidence",
                            {"id": root_id},
                        )
                    elif "Package" in labels or "Vulnerability" in labels:
                        rows = self._package_files(connection, root)
                    else:
                        rows = (
                            self._query(
                                connection,
                                "MATCH (f:File)-[r:READS_ENV|DECLARES_ENV|"
                                "CALLS_ROUTE|EXPOSES_ROUTE]->"
                                "(n:Entity {id: $id}) RETURN f.id AS id, f.path AS path, "
                                "type(r) AS type, properties(r) AS evidence ORDER BY f.id, type(r)",
                                {"id": root_id},
                            )
                            if "Contract" not in labels
                            else self._query(
                                connection,
                                "MATCH (f:File)-[r:READS_CONTRACT|WRITES_CONTRACT|"
                                "DECLARES_CONTRACT]->"
                                "(n:Entity {id:$id}) RETURN f.id AS id,f.path AS path,"
                                "type(r) AS type,"
                                "properties(r) AS evidence ORDER BY f.id,type(r)",
                                {"id": root_id},
                            )
                        )
                    # A data schema can declare several independent contracts.
                    # Code declarations (for example SQLModel) still propagate
                    # through their file imports and API consumers.
                    declarations = {
                        row["id"]
                        for row in rows
                        if row["type"] == "DECLARES_CONTRACT"
                        and row["path"].lower().endswith((".proto", ".sql"))
                    }
                    for row in sorted(rows, key=lambda item: json.dumps(item, sort_keys=True)):
                        if ("Contract" in labels and row["id"] in declarations) or (
                            "EnvVar" in labels
                            and root["properties"].get("service")
                            and row["type"] == "DECLARES_ENV"
                        ):
                            terminal_declarations.add(row["id"])
                        else:
                            propagating_seeds.add(row["id"])
                        candidate = [
                            {
                                **row["evidence"],
                                "source": root_id if "Service" in labels else row["id"],
                                "target": row["id"] if "Service" in labels else root_id,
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
                frontier = sorted(
                    node
                    for node, path in paths.items()
                    if len(path) == depth
                    and (
                        node not in terminal_declarations
                        or node in propagating_seeds
                        or node in anchors
                    )
                )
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
            symbol_paths: dict[str, list[dict]] = {
                root["id"]: [] for root in roots if "Symbol" in root["labels"]
            }
            affected_symbols = []
            for depth in range(hops):
                frontier = [node for node, path in symbol_paths.items() if len(path) == depth]
                if not frontier:
                    break
                rows = self._query(
                    connection,
                    "MATCH (caller:Symbol)-[r:CALLS]->(target:Symbol) WHERE target.id IN $ids "
                    "RETURN caller.id AS id,caller.name AS name,caller.file AS file,"
                    "target.id AS target,properties(r) AS evidence ORDER BY caller.id,target.id",
                    {"ids": frontier},
                )
                for row in sorted(rows, key=lambda item: json.dumps(item, sort_keys=True)):
                    if row["id"] in symbol_paths or len(affected_symbols) >= max_results:
                        continue
                    path = symbol_paths[row["target"]] + [
                        {
                            **row["evidence"],
                            "source": row["id"],
                            "target": row["target"],
                            "type": "CALLS",
                        }
                    ]
                    symbol_paths[row["id"]] = path
                    affected_symbols.append(
                        {
                            "id": row["id"],
                            "name": row["name"],
                            "file": row["file"],
                            "hops": len(path),
                            "evidence": path,
                        }
                    )
            return {
                "roots": roots,
                "affected": affected,
                "affected_symbols": affected_symbols,
                "co_change_warnings": [
                    _ghost_details(ghost)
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
