"""Portable commit provenance and file churn, alongside the co-change materialization."""

from __future__ import annotations

import hashlib
import math
import os
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .graph import Graph
from .history import _safe_history_text

PROVIDER = "commit-provenance"


def _clear_previous(graph: Graph) -> None:
    """Replace our window without deleting records supplied by another provider."""
    legacy = "commit_provenance" in graph.metadata
    owned = {
        node.id
        for node in graph.nodes.values()
        if node.label in {"Author", "Commit"}
        and (
            node.properties.get("generated_by") == PROVIDER
            or (legacy and not node.properties.get("provider"))
        )
    }
    for relation in {
        edge.type for edge in graph.edges if edge.source in owned or edge.target in owned
    }:
        retained = [
            edge
            for edge in graph.edges
            if edge.type == relation
            and not (
                edge.properties.get("generated_by") == PROVIDER
                or (
                    edge.type in {"AUTHORED", "TOUCHED"}
                    and (edge.source in owned or edge.target in owned)
                    and not edge.properties.get("provider")
                )
            )
        ]
        graph.remove_edges(relation)
        for edge in retained:
            graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
    referenced = {node for edge in graph.edges for node in (edge.source, edge.target)}
    for node_id in owned:
        if node_id not in referenced and not graph.nodes[node_id].properties.get("provider"):
            del graph.nodes[node_id]
        else:
            graph.nodes[node_id].properties.pop("generated_by", None)
    for node in graph.nodes.values():
        if node.label == "File":
            for key in ("author_count", "churn_90d", "hotspot_score"):
                node.properties.pop(key, None)
    graph.metadata.pop("commit_provenance", None)
    graph.warnings[:] = [
        warning
        for warning in graph.warnings
        if not warning.startswith(("Commit provenance unavailable", "Commit provenance:"))
    ]


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, check=True, timeout=30
    ).stdout


def add_commit_history(graph: Graph, root: Path, max_commits: int = 200) -> None:
    if type(max_commits) is not int or not 1 <= max_commits <= 10000:
        raise ValueError("max_commits must be between 1 and 10000")
    _clear_previous(graph)
    files = {
        node.properties["path"]: node.id for node in graph.nodes.values() if node.label == "File"
    }
    authors: dict[str, set[str]] = defaultdict(set)
    churn: dict[str, int] = defaultdict(int)
    cutoff = datetime.now(timezone.utc).timestamp() - 90 * 86400
    try:
        top = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel")).removesuffix("\n"))
        prefix = root.resolve().relative_to(top.resolve())
        shallow = _git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"
        commits = _git(root, "rev-list", "--no-merges", f"--max-count={max_commits + 1}", "HEAD")
        commit_ids = commits.splitlines()
        indexed = 0
        seen_authors = set()
        for raw_sha in commit_ids[:max_commits]:
            sha = raw_sha.decode("ascii")
            paths = _git(
                top,
                "diff-tree",
                "--root",
                "--no-commit-id",
                "--name-only",
                "--no-renames",
                "--no-ext-diff",
                "-r",
                "-z",
                sha,
                "--",
            )
            touched = []
            for raw in paths.split(b"\0"):
                if not raw:
                    continue
                try:
                    relative = Path(os.fsdecode(raw)).relative_to(prefix).as_posix()
                except ValueError:
                    continue
                if relative in files:
                    touched.append(files[relative])
            if not touched:
                continue
            indexed += 1
            fields = _git(top, "show", "-s", "--format=%an%x00%ae%x00%at%x00%s", sha).split(
                b"\0", 3
            )
            name, email, authored, subject = [
                field.decode("utf-8", errors="replace").strip() for field in fields
            ]
            author_key = hashlib.sha256(email.lower().encode()).hexdigest()
            author = f"Author:{author_key}"
            if author not in seen_authors:
                graph.add_node(
                    "Author",
                    author_key,
                    name=_safe_history_text(name, 64) or "Unknown author",
                    generated_by=PROVIDER,
                )
                seen_authors.add(author)
            subject = _safe_history_text(subject)
            commit = graph.add_node(
                "Commit",
                sha,
                name=sha[:8],
                sha=sha,
                subject=subject,
                timestamp=int(authored),
                generated_by=PROVIDER,
            )
            graph.add_edge(author, "AUTHORED", commit, generated_by=PROVIDER)
            for file in sorted(set(touched)):
                graph.add_edge(commit, "TOUCHED", file, generated_by=PROVIDER)
                authors[file].add(author_key)
                if int(authored) >= cutoff:
                    churn[file] += 1
        for file in files.values():
            graph.nodes[file].properties.update(
                {
                    "author_count": len(authors[file]),
                    "churn_90d": churn[file],
                    "hotspot_score": round(churn[file] * math.log2(len(authors[file]) + 2), 3),
                }
            )
        truncated = len(commit_ids) > max_commits
        graph.metadata["commit_provenance"] = {
            "max_commits": max_commits,
            "emails_retained": False,
            "available": True,
            "commits_scanned": min(len(commit_ids), max_commits),
            "commits_indexed": indexed,
            "truncated": truncated,
            "shallow": shallow,
        }
        if truncated or shallow:
            graph.warnings.append(
                "Commit provenance: author counts and 90-day churn reflect only the "
                "available scanned history window"
            )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        _clear_previous(graph)
        graph.metadata["commit_provenance"] = {
            "max_commits": max_commits,
            "emails_retained": False,
            "available": False,
        }
        graph.warnings.append(f"Commit provenance unavailable ({type(error).__name__})")
