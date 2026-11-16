"""Rebuild pinned, provenance-labelled native and compact browser demo datasets."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter, defaultdict, deque
from copy import deepcopy
from pathlib import Path

from blastradius.graph import Graph
from blastradius.pipeline import build_graph
from blastradius.store import read_graph, write_graph
from blastradius.supplychain import triage_cves

ROOT = Path(__file__).resolve().parents[1]
REPOSITORIES = [
    {
        "id": "llm-graph-builder",
        "repository": "neo4j-labs/llm-graph-builder",
        "revision": "a728de68d8c75720081816d47b5900a84d93fdcf",
        "env": "TRACK_USER_USAGE",
        "description": "FastAPI, React and scheduled token-reset jobs",
    },
    {
        "id": "opentelemetry-demo",
        "history_commits": 1000,
        "repository": "open-telemetry/opentelemetry-demo",
        "revision": "b825c7c257268081dcfeff52d0f053fce1ef2561",
        "env": "OTEL_SERVICE_NAME",
        "description": "Polyglot services and shared Protobuf contracts",
    },
    {
        "id": "fastapi-fullstack",
        "parser_python": "3.14",
        "repository": "fastapi/full-stack-fastapi-template",
        "revision": "aabb90126964a164e02aff39e7c385bb0598236d",
        "env": "DATABASE_URL",
        "description": "SQLModel, Alembic migrations and a typed web client",
    },
]


def compact(graph: Graph, max_bytes: int = 2_000_000) -> dict:
    max_bytes -= 2  # Leave room for the final newline and a strict less-than size limit.
    data = deepcopy(graph.to_dict())
    original_context = [
        edge for edge in data["edges"] if edge["type"] in {"CO_CHANGED_WITH", "OWNS_FILE"}
    ]
    # Native stores retain complete provenance and all vectors. Browser seeds retain
    # temporal-edge evidence without hydrating every historical commit/author node.
    data["nodes"] = [node for node in data["nodes"] if node["label"] not in {"Commit", "Author"}]
    vector_nodes = [node for node in data["nodes"] if "embedding" in node["properties"]]
    queries = graph.metadata.get("embedding", {}).get("query_vectors", {})
    # Keep examples relevant to the shipped semantic queries, rather than whichever
    # symbols happen to sort first by filename. Source vectors remain unchanged.
    keep_vectors = set()
    for query in sorted(queries):
        vector = queries[query]
        ranked = sorted(
            vector_nodes,
            key=lambda node: (
                -sum(
                    left * right
                    for left, right in zip(node["properties"]["embedding"], vector, strict=True)
                ),
                node["id"],
            ),
        )
        keep_vectors.update(node["id"] for node in ranked[:6])
    keep_vectors.update(node["id"] for node in vector_nodes[: max(0, 32 - len(keep_vectors))])
    for node in vector_nodes:
        if node["id"] not in keep_vectors:
            node["properties"].pop("embedding")
    if "embedding" in data["metadata"]:
        data["metadata"]["embedding"]["symbols"] = len(keep_vectors)
    coverage = {
        "vectors": len(keep_vectors),
        "native_vectors": len(vector_nodes),
        "historical_nodes_omitted": True,
        "symbol_limit": None,
        "package_inventory": "complete",
        "native_nodes": len(graph.nodes),
        "native_edges": len(graph.edges),
    }
    data["metadata"]["browser_coverage"] = coverage

    def reconcile():
        ids = {node["id"] for node in data["nodes"]}
        data["edges"] = [
            edge for edge in data["edges"] if edge["source"] in ids and edge["target"] in ids
        ]

    def encoded():
        return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()

    reconcile()
    if len(encoded()) > max_bytes:
        symbols = [node for node in data["nodes"] if node["label"] == "Symbol"]
        important = {
            edge["source"]
            for edge in data["edges"]
            if edge["type"] in {"EXPOSES_ROUTE", "CALLS_ROUTE", "READS_CONTRACT", "WRITES_CONTRACT"}
        } | keep_vectors
        for cap in (500, 250, 100, 0):
            selected = important | {node["id"] for node in symbols[:cap]}
            data["nodes"] = [
                node
                for node in data["nodes"]
                if node["label"] != "Symbol" or node["id"] in selected
            ]
            reconcile()
            coverage["symbol_limit"] = cap
            if len(encoded()) <= max_bytes:
                break
    if len(encoded()) > max_bytes:
        for node in vector_nodes:
            node["properties"].pop("embedding", None)
        coverage["vectors"] = 0
        if "embedding" in data["metadata"]:
            data["metadata"]["embedding"]["symbols"] = 0
    if len(encoded()) > max_bytes:
        temporal = sorted(
            (edge for edge in data["edges"] if edge["type"] == "CO_CHANGED_WITH"),
            key=lambda edge: (
                -edge["properties"].get("confidence", 0),
                -edge["properties"].get("shared_commits", 0),
                edge["source"],
                edge["target"],
            ),
        )
        for cap in (200, 50, 0):
            selected = temporal[:cap]
            data["edges"] = [
                edge for edge in data["edges"] if edge["type"] != "CO_CHANGED_WITH"
            ] + selected
            coverage["temporal_edges_retained"] = len(selected)
            if len(encoded()) <= max_bytes:
                break
    if len(encoded()) > max_bytes:
        # Keep every source file and advisory plus the complete dependency closure
        # of all observed imports. This preserves every observed CVE proof path,
        # while honestly omitting unused lockfile inventory from the browser.
        packages = {node["id"] for node in data["nodes"] if node["label"] == "Package"}
        retained = {
            edge["target"]
            for edge in data["edges"]
            if edge["type"] in {"IMPORTS_PKG", "AFFECTS"} and edge["target"] in packages
        }
        for _ in range(len(packages)):
            expanded = retained | {
                edge["target"]
                for edge in data["edges"]
                if edge["type"] == "DEPENDS_ON"
                and edge["source"] in retained
                and edge["target"] in packages
            }
            if expanded == retained:
                break
            retained = expanded
        data["nodes"] = [
            node for node in data["nodes"] if node["label"] != "Package" or node["id"] in retained
        ]
        reconcile()
        coverage["package_inventory"] = "observed-import closure and all advisory targets"
    if len(encoded()) > max_bytes:
        packages = {node["id"] for node in data["nodes"] if node["label"] == "Package"}
        imports = {edge["target"] for edge in data["edges"] if edge["type"] == "IMPORTS_PKG"}
        targets = {edge["target"] for edge in data["edges"] if edge["type"] == "AFFECTS"}
        forward, reverse = defaultdict(set), defaultdict(set)
        for edge in data["edges"]:
            if (
                edge["type"] == "DEPENDS_ON"
                and edge["source"] in packages
                and edge["target"] in packages
            ):
                forward[edge["source"]].add(edge["target"])
                reverse[edge["target"]].add(edge["source"])

        def closure(roots, adjacency):
            visited = set(roots)
            queue = deque(roots)
            while queue:
                for node in sorted(adjacency[queue.popleft()]):
                    if node not in visited:
                        visited.add(node)
                        queue.append(node)
            return visited

        retained = imports | targets | (closure(imports, forward) & closure(targets, reverse))
        preferred_env = data["metadata"].get("demo", {}).get("env", "")
        data["nodes"] = [
            node
            for node in data["nodes"]
            if (node["label"] != "Package" or node["id"] in retained)
            and (
                node["label"] != "EnvVar"
                or not node["properties"].get("service")
                or node["properties"].get("name") == preferred_env
            )
        ]
        for node in data["nodes"]:
            if node["label"] == "File":
                node["properties"].pop("services", None)
        reconcile()
        unique = {}
        for edge in sorted(data["edges"], key=lambda edge: json.dumps(edge, sort_keys=True)):
            if edge["type"] != "OWNS_FILE":
                properties = edge["properties"]
                context = (
                    (properties.get("kind"), tuple(properties.get("env_keys", [])))
                    if edge["type"] == "DEPENDS_ON"
                    else (bool(properties.get("reader_symbol")),)
                    if edge["type"] == "READS_ENV"
                    else ()
                )
                unique.setdefault((edge["source"], edge["type"], edge["target"], context), edge)
        data["edges"] = list(unique.values())
        coverage.update(
            {
                "package_inventory": "direct imports and every dependency path to advisory targets",
                "environment_scope": (
                    "global keys and service-scoped variants of the featured environment key"
                ),
                "service_ownership_omitted": True,
                "parallel_evidence": (
                    "one actual native witness per relationship and dependency/environment scope"
                ),
            }
        )
        # Reuse the semantic sample when the curated inventory frees enough room.
        by_id = {node["id"]: node for node in data["nodes"]}
        for node_id in sorted(keep_vectors & by_id.keys()):
            by_id[node_id]["properties"]["embedding"] = graph.nodes[node_id].properties["embedding"]
            if len(encoded()) > max_bytes - 10_000:
                by_id[node_id]["properties"].pop("embedding")
                break
    # Earlier size reductions may remove history/ownership before inventory
    # curation frees space. Restore real witnesses rather than leave empty modes.
    ids = {node["id"] for node in data["nodes"]}
    present = {(edge["source"], edge["type"], edge["target"]) for edge in data["edges"]}
    for edge in sorted(
        original_context,
        key=lambda edge: (
            edge["type"] != "CO_CHANGED_WITH",
            -edge["properties"].get("confidence", 0)
            if isinstance(edge["properties"].get("confidence"), (float, int))
            else 0,
            edge["source"],
            edge["target"],
        ),
    ):
        key = edge["source"], edge["type"], edge["target"]
        if edge["source"] not in ids or edge["target"] not in ids or key in present:
            continue
        data["edges"].append(edge)
        if len(encoded()) > max_bytes - 10_000:
            data["edges"].pop()
        else:
            present.add(key)
    coverage["temporal_edges_retained"] = sum(
        edge["type"] == "CO_CHANGED_WITH" for edge in data["edges"]
    )
    coverage["service_ownership_retained"] = sum(
        edge["type"] == "OWNS_FILE" for edge in data["edges"]
    )
    coverage["service_ownership_omitted"] = coverage["service_ownership_retained"] < sum(
        edge.type == "OWNS_FILE" for edge in graph.edges
    )
    final_labels = Counter(node["label"] for node in data["nodes"])
    native_labels = Counter(node.label for node in graph.nodes.values())
    coverage["nodes_omitted"] = {
        label: count - final_labels[label]
        for label, count in native_labels.items()
        if count != final_labels[label]
    }
    coverage["edges_omitted"] = len(graph.edges) - len(data["edges"])
    coverage["vectors"] = sum("embedding" in node["properties"] for node in data["nodes"])
    if "embedding" in data["metadata"]:
        data["metadata"]["embedding"]["symbols"] = coverage["vectors"]
    data["warnings"].append(
        f"Browser dataset is compacted: {coverage['vectors']} of {len(vector_nodes)} semantic "
        f"vectors; {coverage['edges_omitted']} native edges omitted. "
        "Full graph is in the .rl store."
    )
    if coverage["package_inventory"] != "complete":
        data["warnings"].append(
            f"Browser package inventory: {coverage['package_inventory']}. "
            "Other lockfile inventory is available in the native store."
        )
    if coverage.get("service_ownership_omitted"):
        data["warnings"].append(
            "Browser environment scope: global keys and all service variants of the featured key. "
            "Complete service ownership and duplicate witnesses remain in the native store."
        )
    preferred_env = data["metadata"].get("demo", {}).get("env", "")
    data["metadata"]["scenarios"] = scenarios(Graph.from_dict(data), preferred_env)
    if len(encoded()) > max_bytes:
        raise ValueError(
            f"Browser dataset exceeds {max_bytes} bytes after disclosed compaction; "
            "choose an explicit source scope instead of silently dropping evidence"
        )
    Graph.from_dict(data)
    return data


def scenarios(graph: Graph, preferred_env: str) -> list[dict]:
    nodes = sorted(graph.nodes.values(), key=lambda node: node.id)
    candidates = [node for node in nodes if node.label == "EnvVar"]
    preferred = next((node for node in candidates if node.id == f"EnvVar:{preferred_env}"), None)
    env = preferred or next(iter(candidates), None)
    ghost = next(
        iter(
            sorted(
                (edge for edge in graph.edges if edge.type == "CO_CHANGED_WITH"),
                key=lambda edge: (-edge.properties.get("confidence", 0), edge.source),
            )
        ),
        None,
    )
    boundary = next((node for node in nodes if node.label == "Contract"), None)
    boundary = boundary or next(
        (node for node in nodes if node.label == "Endpoint" and "origin" not in node.properties),
        None,
    )
    advisory = next((node for node in nodes if node.label == "Vulnerability"), None)
    result = []
    for title, mode, target in (
        (
            env.properties.get("name", "Environment") if env else "Environment",
            "impact",
            env.id if env else None,
        ),
        ("Hidden co-change", "ghost", ghost.source if ghost else None),
        ("Cross-language contract", "impact", boundary.id if boundary else None),
        ("Advisory reachability", "cves", advisory.id if advisory else None),
    ):
        if target:
            result.append({"title": title, "mode": mode, "target": target})
    if preferred is None and boundary is not None and boundary.label == "Contract":
        contract = next(row for row in result if row["target"] == boundary.id)
        result.remove(contract)
        result.insert(0, contract)
    return result


def main():
    if sys.version_info < (3, 12):
        raise SystemExit("Demo rebuilding requires Python 3.12+ to parse upstream syntax")
    parser = argparse.ArgumentParser()
    parser.add_argument("--sources", type=Path, default=ROOT.parent)
    parser.add_argument("--only", choices=[item["id"] for item in REPOSITORIES])
    parser.add_argument(
        "--max-commits", type=int, help="Override the per-repository history window"
    )
    parser.add_argument("--skip-osv", action="store_true")
    parser.add_argument("--skip-embeddings", action="store_true")
    parser.add_argument(
        "--reuse-native", action="store_true", help="Only recompact matching pinned native stores"
    )
    args = parser.parse_args()
    for item in REPOSITORIES:
        if not args.only or args.only == item["id"]:
            minimum = tuple(map(int, item.get("parser_python", "3.12").split(".")))
            if sys.version_info[:2] < minimum:
                raise SystemExit(
                    f"{item['id']} requires Python {item['parser_python']}+ "
                    "for current source syntax"
                )
    seeds = ROOT / "web/public/seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    catalog_path = seeds / "catalog.json"
    catalog = json.loads(catalog_path.read_text()) if catalog_path.exists() else []
    for item in REPOSITORIES:
        if args.only and item["id"] != args.only:
            continue
        source = args.sources / item["id"]
        if not source.is_dir():
            raise ValueError(f"Clone {item['repository']} at {item['revision']} into {source}")
        revision = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip()
        if revision != item["revision"]:
            raise ValueError(f"Unexpected source revision for {item['id']}: {revision}")
        native = ROOT / "demos" / f"{item['id']}.rl"
        if args.reuse_native:
            graph = read_graph(native)
            if graph.metadata.get("demo", {}).get("revision") != revision:
                raise ValueError(f"Native dataset revision differs for {item['id']}")
            if not args.skip_embeddings and "embedding" not in graph.metadata:
                raise ValueError(f"Native dataset has no embeddings: {item['id']}")
            if not args.skip_osv and "osv" not in graph.metadata:
                raise ValueError(f"Native dataset has no OSV scan: {item['id']}")
        else:
            history_window = (
                args.max_commits
                if args.max_commits is not None
                else item.get("history_commits", 300)
            )
            available = int(
                subprocess.check_output(
                    ["git", "-C", str(source), "rev-list", "--count", "--no-merges", "HEAD"],
                    text=True,
                )
            )
            if available < history_window:
                raise ValueError(
                    f"Fetch deeper history for {item['id']}: {available} available; "
                    f"{history_window} required"
                )
            graph = build_graph(
                source,
                max_commits=history_window,
                scan_cves=not args.skip_osv,
                embeddings=not args.skip_embeddings,
                cache_dir=ROOT / ".blastradius",
            )
        graph.metadata["demo"] = {**item, "url": f"https://github.com/{item['repository']}"}
        graph.metadata["scenarios"] = scenarios(graph, item["env"])
        if not args.reuse_native:
            write_graph(graph, native)
        if native.stat().st_size >= 100_000_000:
            raise ValueError(f"Native dataset exceeds GitHub's 100 MB file limit: {native}")
        data = compact(graph)
        seed = seeds / f"{item['id']}.seed.json"
        seed.write_text(json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n")
        # The same portable browser seed is available to native/agent consumers.
        (ROOT / "demos" / seed.name).write_bytes(seed.read_bytes())
        for license in source.glob("*"):
            if license.is_file() and license.name.lower().startswith("license"):
                target = ROOT / "demos/licenses" / f"{item['id']}-{license.name}"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(license.read_bytes())
        record = {
            **item,
            "path": f"seeds/{seed.name}",
            "nodes": len(data["nodes"]),
            "edges": len(data["edges"]),
            "bytes": seed.stat().st_size,
            "native_bytes": native.stat().st_size,
            "source_url": graph.metadata["demo"]["url"],
            "labels": dict(Counter(node["label"] for node in data["nodes"])),
            "advisories": triage_cves(graph)["counts"],
        }
        catalog = [row for row in catalog if row["id"] != item["id"]] + [record]
        catalog.sort(key=lambda row: [entry["id"] for entry in REPOSITORIES].index(row["id"]))
        catalog_path.write_text(json.dumps(catalog, indent=2) + "\n")
        print(json.dumps(record), flush=True)


if __name__ == "__main__":
    main()
