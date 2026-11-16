"""Native full-text/vector search with optional local CPU embeddings."""

from __future__ import annotations

import math
import re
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


@lru_cache(maxsize=2)
def _model(cache_dir: str, local_files_only: bool = False):
    try:
        from fastembed import TextEmbedding
    except ImportError as error:
        raise ValueError("Local semantic search requires: uv sync --extra semantic") from error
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
) -> dict[str, Any]:
    """Fuse exact ids, BM25 and optional vector rankings using reciprocal rank fusion."""
    if not isinstance(query, str) or len(query) > 2000:
        raise ValueError("Query must be a string of at most 2000 characters")
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200")
    from .store import read_snapshot_info

    with relate.connect(str(database), read_only=True) as connection:
        info = read_snapshot_info(connection)
        embedding = info["metadata"].get("embedding", {})
        warnings = []
        explicit_vector = query_vector is not None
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
        elapsed = info["engine_elapsed_ms"]
        matches: dict[str, dict] = {}

        def absorb(rows, reason: str) -> None:
            for rank, row in enumerate(rows, 1):
                item = matches.setdefault(row["id"], {**row, "reasons": [], "score": 0.0})
                item["score"] += 1.0 / (60 + rank)
                item["reasons"].append({"kind": reason, "score": row.get("raw_score", 1.0)})

        def run(statement: str, params: dict) -> list[dict]:
            nonlocal elapsed
            cursor = connection.execute(statement, params)
            rows = [row.to_dict() for row in cursor.fetchall()]
            elapsed += cursor.consume().elapsed_ms
            return rows

        absorb(
            run(
                "MATCH (n:Entity) WHERE toLower(n.id) CONTAINS toLower($query) "
                "RETURN n.id AS id, labels(n) AS labels, properties(n) AS properties "
                "ORDER BY n.id LIMIT $limit",
                {"query": query, "limit": limit},
            ),
            "exact",
        )
        indexes = {row["name"] for row in run("SHOW INDEXES", {})}
        terms = " ".join(re.findall(r"\w+", query.lower()))
        if "search_entities" in indexes and terms:
            absorb(
                run(
                    "MATCH (n:Entity) SEARCH n IN "
                    "(FULLTEXT INDEX search_entities FOR $query LIMIT $limit) "
                    "SCORE AS score RETURN n.id AS id, labels(n) AS labels, "
                    "properties(n) AS properties, "
                    "score AS raw_score ORDER BY raw_score DESC,n.id",
                    {"query": terms, "limit": limit},
                ),
                "fulltext",
            )
        if query_vector is not None and "symbol_vec" in indexes:
            absorb(
                run(
                    "MATCH (n:Symbol) SEARCH n IN "
                    "(VECTOR INDEX symbol_vec FOR $vector LIMIT $limit) "
                    "SCORE AS score RETURN n.id AS id, labels(n) AS labels, "
                    "properties(n) AS properties, "
                    "score AS raw_score ORDER BY raw_score DESC,n.id",
                    {"vector": query_vector, "limit": limit},
                ),
                "vector",
            )
        ordered = sorted(
            matches.values(),
            key=lambda item: (
                -int(any(reason["kind"] == "exact" for reason in item["reasons"])),
                -item["score"],
                item["id"],
            ),
        )[:limit]
        for item in ordered:
            item["properties"].pop("embedding", None)
            item.pop("raw_score", None)
        return {"matches": ordered, "engine_elapsed_ms": round(elapsed, 4), "warnings": warnings}
