"""Reproduce a local native benchmark and provenance-backed, bounded browser slice.

No source repository is executed. History, OSV and embeddings are disabled. Large
artifacts stay under .blastradius by default and should never be committed.
"""

from __future__ import annotations

import argparse
import json
import resource
import subprocess
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

import relate

from blastradius.graph import Graph
from blastradius.pipeline import build_graph
from blastradius.queries import ImpactAnalyzer
from blastradius.search import search_code_graph
from blastradius.store import read_graph, write_graph


def encoded(value) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def browser_slice(graph: Graph, target: str) -> dict:
    """Retain original entities and one original witness per relationship triple."""
    adjacent = {
        edge.source for edge in graph.edges if edge.target == target and edge.type == "DEPENDS_ON"
    }
    priority = sorted(
        graph.nodes.values(),
        key=lambda node: (
            0 if node.id == target else 1 if node.id in adjacent else 2,
            node.label != "File",
            node.id,
        ),
    )
    metadata = {
        "demo": dict(graph.metadata["demo"]),
        "browser_coverage": {
            "native_nodes": len(graph.nodes),
            "native_edges": len(graph.edges),
            "selection": "Target and incoming files first; then sorted files/entities",
            "relationships": "One original witness per retained triple, subject to byte cap",
            "package_inventory": "partial; no advisory or semantic coverage claimed",
            "max_nodes": 15_000,
            "max_edges": 100_000,
        },
        "scenarios": [{"title": "Large repository impact", "target": target, "mode": "impact"}],
    }
    seed = {
        "schema_version": 1,
        "metadata": metadata,
        "warnings": [
            "QA browser subset: node, relationship and byte limits omit native evidence.",
            "No history, OSV scan or embeddings were requested for this benchmark.",
        ],
        "nodes": [],
        "edges": [],
    }
    remaining = 7_990_000 - len(encoded(seed).encode())
    retained = set()
    for node in priority:
        row = {"id": node.id, "label": node.label, "properties": node.properties}
        size = len(encoded(row).encode()) + 1
        if len(retained) >= 15_000:
            break
        if remaining - size < 1_000_000:  # Reserve space for relationship evidence.
            continue
        seed["nodes"].append(row)
        retained.add(node.id)
        remaining -= size
    if target not in retained:
        raise ValueError("The selected target could not fit in a bounded browser seed")
    seen = set()
    for incoming in (True, False):
        for edge in graph.edges:
            if (edge.target == target) != incoming:
                continue
            key = edge.source, edge.type, edge.target
            if edge.source not in retained or edge.target not in retained or key in seen:
                continue
            row = {
                "source": edge.source,
                "type": edge.type,
                "target": edge.target,
                "properties": edge.properties,
            }
            size = len(encoded(row).encode()) + 1
            if len(seen) >= 100_000:
                break
            if size > remaining:
                continue
            seed["edges"].append(row)
            seen.add(key)
            remaining -= size
    assert len(encoded(seed).encode()) < 8_000_000
    Graph.from_dict(seed)
    return seed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--target", required=True, help="Repository-relative indexed file path")
    parser.add_argument("--output", type=Path, default=Path(".blastradius/qa-stress"))
    parser.add_argument("--full-seed", action="store_true")
    parser.add_argument("--verify-full-read", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    repository = args.repository.resolve()
    revision = subprocess.check_output(
        ["git", "-C", str(repository), "rev-parse", "HEAD"], text=True
    ).strip()
    target = f"File:{args.target}"
    started = perf_counter()
    graph = build_graph(repository, history=False)
    metrics = {"revision": revision, "indexed_seconds": round(perf_counter() - started, 3)}
    if target not in graph.nodes:
        raise ValueError(f"Target was not indexed: {args.target}")
    graph.metadata["demo"] = {
        "repository": repository.name,
        "revision": revision,
        "description": "Pinned full checkout; local large-repository QA benchmark",
    }
    metrics.update(
        nodes=len(graph.nodes),
        edges=len(graph.edges),
        labels=dict(Counter(node.label for node in graph.nodes.values())),
    )
    print(encoded({"stage": "indexed", **metrics}), flush=True)
    database = args.output / "full.rl"
    started = perf_counter()
    write_graph(graph, database)
    metrics["native_write_seconds"] = round(perf_counter() - started, 3)
    metrics["native_bytes"] = database.stat().st_size
    (args.output / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    if args.full_seed:
        (args.output / "full.seed.json").write_text(encoded(graph.to_dict()) + "\n")
    seed = browser_slice(graph, target)
    browser = args.output / "browser.seed.json"
    browser.write_text(encoded(seed) + "\n")
    metrics["browser"] = {
        "nodes": len(seed["nodes"]),
        "edges": len(seed["edges"]),
        "bytes": browser.stat().st_size,
    }
    del graph, seed
    with relate.connect(str(database), read_only=True) as connection:
        actual = connection.execute("MATCH(n:Entity) RETURN count(n) AS count").single()["count"]
        assert actual == metrics["nodes"]
        actual = connection.execute(
            "MATCH(:Entity)-[r]->(:Entity) RETURN count(r) AS count"
        ).single()["count"]
        assert actual == metrics["edges"]
    started = perf_counter()
    impact = ImpactAnalyzer(database).impact([target], hops=5, max_results=1000)
    metrics["impact"] = {
        "seconds": round(perf_counter() - started, 3),
        "affected": len(impact["affected"]),
        "truncated": impact["truncated"],
        "engine_ms": impact["engine_elapsed_ms"],
    }
    started = perf_counter()
    search = search_code_graph(database, Path(args.target).stem, semantic=False)
    metrics["search"] = {
        "seconds": round(perf_counter() - started, 3),
        "matches": len(search["matches"]),
    }
    if args.verify_full_read:
        started = perf_counter()
        restored = read_graph(database)
        assert len(restored.nodes) == metrics["nodes"]
        assert len(restored.edges) == metrics["edges"]
        metrics["full_read_seconds"] = round(perf_counter() - started, 3)
        del restored
    metrics["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
        1 if sys.platform == "darwin" else 1024
    )
    (args.output / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    print(encoded({"stage": "complete", **metrics}), flush=True)


if __name__ == "__main__":
    main()
