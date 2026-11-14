"""Temporal co-change evidence, kept separate from static dependencies."""

from __future__ import annotations

import os
import subprocess
from collections import Counter
from itertools import combinations
from pathlib import Path

from .graph import Graph

MAX_CHANGESET = 50


def _git(repo: Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout


def add_cochange_edges(
    graph: Graph,
    repo: Path,
    *,
    max_commits: int = 200,
    min_shared: int = 3,
    min_confidence: float = 0.5,
) -> None:
    """Add directional historical associations between statically disconnected files.

    Confidence is P(target changed | source changed) in the scanned non-merge
    history. A large commit is excluded from both numerator and denominator.
    This association is evidence to investigate, never a proven dependency.
    """
    if max_commits < 1 or min_shared < 1 or not 0 <= min_confidence <= 1:
        raise ValueError("History limits must be positive and confidence must be between 0 and 1")

    files = {
        node.properties["path"]: node.id
        for node in graph.nodes.values()
        if node.label == "File" and isinstance(node.properties.get("path"), str)
    }
    if not files:
        return

    # Static connectivity is unbounded and undirected: an indirect import chain
    # already explains coupling, irrespective of the direction of its edges.
    parents = {node_id: node_id for node_id in files.values()}

    def find(node_id: str) -> str:
        while parents[node_id] != node_id:
            parents[node_id] = parents[parents[node_id]]
            node_id = parents[node_id]
        return node_id

    for edge in graph.edges:
        if edge.type == "DEPENDS_ON" and edge.source in parents and edge.target in parents:
            parents[find(edge.source)] = find(edge.target)

    counts: Counter[str] = Counter()
    shared: Counter[tuple[str, str]] = Counter()
    latest: dict[tuple[str, str], str] = {}
    skipped = 0
    scanned = 0
    try:
        # Commit hashes contain no whitespace; filenames always use NUL framing.
        # Reading each tree separately avoids treating a filename as a log marker.
        root_text = os.fsdecode(_git(repo, "rev-parse", "--show-toplevel"))
        git_root = Path(root_text.removesuffix("\n")).resolve()
        prefix = repo.resolve().relative_to(git_root)
        commits = _git(repo, "rev-list", "--no-merges", f"--max-count={max_commits}", "HEAD")
        for raw_sha in commits.splitlines():
            sha = raw_sha.decode("ascii")
            raw_paths = _git(
                git_root,
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "--no-renames",
                "--no-ext-diff",
                "-r",
                "--root",
                "-z",
                sha,
                "--",
            )
            paths = {os.fsdecode(path) for path in raw_paths.split(b"\0") if path}
            scanned += 1
            if len(paths) > MAX_CHANGESET:
                skipped += 1
                continue
            changed = set()
            for path in paths:
                try:
                    relative = Path(path).relative_to(prefix).as_posix()
                except ValueError:
                    continue
                if relative in files:
                    changed.add(files[relative])
            counts.update(changed)
            for pair in combinations(sorted(changed), 2):
                if find(pair[0]) != find(pair[1]):
                    shared[pair] += 1
                    latest.setdefault(pair, sha)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        graph.warnings.append(f"Git co-change history unavailable ({type(error).__name__})")
        return

    graph.metadata["history"] = {
        "commits_scanned": scanned,
        "max_commits": max_commits,
        "large_commits_skipped": skipped,
        "min_shared": min_shared,
        "min_confidence": min_confidence,
    }
    if skipped:
        graph.warnings.append(
            f"Git co-change: skipped {skipped} commits touching more than {MAX_CHANGESET} files"
        )
    for (left, right), support in sorted(shared.items()):
        if support < min_shared:
            continue
        jaccard = support / (counts[left] + counts[right] - support)
        for source, target in ((left, right), (right, left)):
            confidence = support / counts[source]
            if confidence >= min_confidence:
                graph.add_edge(
                    source,
                    "CO_CHANGED_WITH",
                    target,
                    shared_commits=support,
                    support=support,
                    confidence=confidence,
                    jaccard=jaccard,
                    last_sha=latest[(left, right)],
                )
