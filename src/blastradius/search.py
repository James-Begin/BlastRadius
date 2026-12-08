"""Native full-text/vector search with optional local CPU embeddings."""

from __future__ import annotations

import math
import re
from contextlib import nullcontext
from functools import lru_cache
from pathlib import Path
from typing import Any

import relate

from .graph import Graph

MODEL = "BAAI/bge-small-en-v1.5"
DIMENSIONS = 384
FULLTEXT_DDL = (
    "CREATE FULLTEXT INDEX search_entities IF NOT EXISTS FOR (n:Entity) "
    "ON EACH [n.id,n.name,n.path,n.signature,n.summary]"
)


@lru_cache(maxsize=4)
def _model(cache_dir: str, local_files_only: bool = False):
    try:
        from fastembed import TextEmbedding
    except ImportError as error:
        raise ValueError("Local semantic search requires: uv sync --extra semantic") from error
    if not local_files_only:
        cpath = Path(cache_dir)
        if cpath.is_dir() and any(cpath.iterdir()):
            try:
                return TextEmbedding(
                    model_name=MODEL, cache_dir=cache_dir, threads=2, local_files_only=True
                )
            except Exception:
                pass
    return TextEmbedding(
        model_name=MODEL, cache_dir=cache_dir, threads=2, local_files_only=local_files_only
    )


def embed_symbols(
    graph: Graph,
    *,
    cache_dir: Path = Path(".blastradius/models"),
    max_symbols: int = 2000,
    queries: list[str] | None = None,
    model=None,
) -> None:
    """Embed sanitized symbol metadata; raw source bodies/env values never leave the parser."""
    if type(max_symbols) is not int or max_symbols < 1:
        raise ValueError("max_symbols must be a positive integer")
    encoder = model or _model(str(cache_dir.resolve()))
    symbols = sorted(
        (node for node in graph.nodes.values() if node.label == "Symbol"), key=lambda node: node.id
    )
    selected = symbols[:max_symbols]
    text = [
        " ".join(
            str(node.properties.get(key, "")) for key in ("name", "kind", "file", "signature")
        ).replace("_", " ")
        for node in selected
    ]
    vectors = list(encoder.embed(text)) if text else []
    if len(vectors) != len(selected):
        raise ValueError("Embedding model returned a different number of vectors")
    dimensions = None
    for node, vector in zip(selected, vectors, strict=True):
        values = [float(value) for value in vector]
        if not values or not all(math.isfinite(value) for value in values):
            raise ValueError("Embedding model returned an invalid vector")
        dimensions = dimensions or len(values)
        if len(values) != dimensions:
            raise ValueError("Embedding vector dimensions differ")
        node.properties["embedding"] = values
    query_vectors = {}
    if queries:
        for query, vector in zip(queries, encoder.embed(queries), strict=True):
            values = [float(value) for value in vector]
            if dimensions is not None and len(values) != dimensions:
                raise ValueError("Query vector dimensions differ")
            if not all(math.isfinite(value) for value in values):
                raise ValueError("Invalid query vector")
            query_vectors[query] = values
    graph.metadata["embedding"] = {
        "model": MODEL,
        "dimensions": dimensions or DIMENSIONS,
        "symbols": len(selected),
        "query_vectors": query_vectors,
    }
    if len(symbols) > max_symbols:
        graph.warnings.append(f"Semantic coverage limited to {max_symbols} indexed symbols")


def create_search_indexes(connection, graph: Graph) -> None:
    connection.execute(FULLTEXT_DDL)
    dimensions = {
        len(node.properties["embedding"])
        for node in graph.nodes.values()
        if node.label == "Symbol" and "embedding" in node.properties
    }
    if dimensions:
        if len(dimensions) != 1 or not 1 <= next(iter(dimensions)) <= 4096:
            raise ValueError("Embedding dimensions must agree and be between 1 and 4096")
        connection.execute(
            "CREATE VECTOR INDEX symbol_vec IF NOT EXISTS FOR (s:Symbol) ON (s.embedding) "
            "OPTIONS {indexConfig: {'vector.dimensions': $dimensions}}",
            {"dimensions": next(iter(dimensions))},
        )


def search_code_graph(
    database: Path,
    query: str,
    limit: int = 25,
    *,
    semantic: bool = True,
    query_vector: list[float] | None = None,
    cache_dir: Path = Path(".blastradius/models"),
    connection: Any = None,
    snapshot_meta: dict[str, Any] | None = None,
    cached_indexes: set[str] | None = None,
) -> dict[str, Any]:
    """Fuse exact ids, BM25 and optional vector rankings using reciprocal rank fusion."""
    if not isinstance(query, str) or len(query) > 2000:
        raise ValueError("Query must be a string of at most 2000 characters")
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200")
    from .store import _parse_snapshot

    warnings = []
    explicit_vector = query_vector is not None
    elapsed = 0.0

    def run(conn, statement: str, params: dict) -> list[dict]:
        nonlocal elapsed
        cursor = conn.execute(statement, params)
        rows = [row.to_dict() for row in cursor.fetchall()]
        elapsed += cursor.consume().elapsed_ms
        return rows

    cm = (
        nullcontext(connection)
        if connection is not None
        else relate.connect(str(database), read_only=True)
    )
    with cm as connection:
        if snapshot_meta is not None:
            metadata, meta_elapsed = snapshot_meta, 0.0
        else:
            metadata, _, meta_elapsed = _parse_snapshot(connection)
        elapsed += meta_elapsed
        embedding = metadata.get("embedding", {})
        if query_vector is None and semantic and embedding.get("symbols", 0):
            cached = embedding.get("query_vectors", {}).get(query)
            if cached:
                query_vector = cached
            else:
                try:
                    query_vector = [
                        float(value)
                        for value in next(
                            _model(str(cache_dir.resolve()), local_files_only=True).embed([query])
                        )
                    ]
                except (ValueError, RuntimeError, OSError, StopIteration, TypeError) as error:
                    warnings.append(
                        f"Semantic search unavailable: {type(error).__name__}; "
                        "full-text remains active"
                    )
        if query_vector is not None:
            if (
                not isinstance(query_vector, list)
                or len(query_vector) != embedding.get("dimensions")
                or any(
                    type(value) not in {int, float} or not math.isfinite(value)
                    for value in query_vector
                )
            ):
                if explicit_vector:
                    raise ValueError("Query vector must match the indexed embedding dimensions")
                query_vector = None
                warnings.append(
                    "Semantic search unavailable: invalid model vector; full-text remains active"
                )

        indexes = (
            cached_indexes
            if cached_indexes is not None
            else {row["name"] for row in run(connection, "SHOW INDEXES", {})}
        )
        terms = " ".join(re.findall(r"\w+", query.lower()))
        branches = [
            "MATCH (n:Entity) WHERE toLower(n.id) CONTAINS toLower($raw_query) "
            "WITH n ORDER BY n.id LIMIT $limit "
            "WITH collect({node: n, raw_score: 1.0}) AS rows "
            "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx "
            "RETURN rows[idx].node AS n, 'exact' AS kind, rows[idx].raw_score AS raw_score, "
            "1.0 / (61 + idx) AS rrf"
        ]
        params: dict[str, Any] = {"raw_query": query, "limit": limit}
        if "search_entities" in indexes and terms:
            branches.append(
                "MATCH (n:Entity) SEARCH n IN "
                "(FULLTEXT INDEX search_entities FOR $query LIMIT $limit) SCORE AS score "
                "WITH n, score ORDER BY score DESC, n.id "
                "WITH collect({node: n, raw_score: score}) AS rows "
                "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx "
                "RETURN rows[idx].node AS n, 'fulltext' AS kind, "
                "rows[idx].raw_score AS raw_score, 1.0 / (61 + idx) AS rrf"
            )
            params["query"] = terms
        if query_vector is not None and "symbol_vec" in indexes:
            branches.append(
                "MATCH (n:Symbol) SEARCH n IN "
                "(VECTOR INDEX symbol_vec FOR $vector LIMIT $limit) SCORE AS score "
                "WITH n, score ORDER BY score DESC, n.id "
                "WITH collect({node: n, raw_score: score}) AS rows "
                "UNWIND CASE WHEN size(rows) = 0 THEN [] ELSE range(0, size(rows) - 1) END AS idx "
                "RETURN rows[idx].node AS n, 'vector' AS kind, "
                "rows[idx].raw_score AS raw_score, 1.0 / (61 + idx) AS rrf"
            )
            params["vector"] = query_vector
        cypher = (
            "CALL () {\n  " + "\n  UNION ALL\n  ".join(branches) + "\n}\n"
            "WITH n, sum(rrf) AS score, collect({kind: kind, score: raw_score}) AS reasons, "
            "max(CASE WHEN kind = 'exact' THEN 1 ELSE 0 END) AS is_exact\n"
            "RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties, score, reasons\n"
            "ORDER BY is_exact DESC, score DESC, id ASC\n"
            "LIMIT $limit"
        )
        ordered = run(connection, cypher, params)
    for item in ordered:
        item["properties"] = dict(item["properties"])
        item["properties"].pop("embedding", None)
    return {"matches": ordered, "engine_elapsed_ms": round(elapsed, 4), "warnings": warnings}
