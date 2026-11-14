"""Optional composition with Relate's signed, first-party git-to-graph extension."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

import relate

from .graph import Graph
from .history import _safe_history_text


def add_first_party_git(
    graph: Graph,
    repository: Path,
    *,
    relate_binary: str | Path,
    config_home: Path | None = None,
    max_commits: int = 200,
) -> None:
    """Run an already-installed extension in a temporary separate native store.

    The host's writer lease is never reused or opened by this child process.
    This helper installs nothing. Person emails become hashed Author ids;
    deleted/unindexed file paths are not introduced into the source graph.
    """
    if type(max_commits) is not int or not 1 <= max_commits <= 10000:
        raise ValueError("max_commits must be between 1 and 10000")
    root = Path(repository).resolve()
    if not root.is_dir():
        raise ValueError("The first-party Git repository must be an existing directory")
    environment = {**os.environ, "DO_NOT_TRACK": "1"}
    if config_home is not None:
        environment["XDG_CONFIG_HOME"] = str(Path(config_home).resolve())
    with tempfile.TemporaryDirectory(prefix="blastradius-git-") as temporary:
        database = Path(temporary) / "git.rl"
        try:
            subprocess.run(
                [
                    str(relate_binary),
                    "run",
                    "git-to-graph",
                    str(root),
                    "--max-commits",
                    str(max_commits),
                    "--max-changeset",
                    "50",
                    "--database",
                    str(database),
                ],
                env=environment,
                capture_output=True,
                check=True,
                timeout=120,
            )
        except subprocess.CalledProcessError as error:
            detail = error.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(
                "Relate git-to-graph failed. Install the signed first-party extension "
                "in the configured XDG_CONFIG_HOME first. " + detail
            ) from error
        except subprocess.TimeoutExpired as error:
            raise ValueError("Relate git-to-graph exceeded its 120-second limit") from error
        with relate.connect(str(database), read_only=True) as connection:
            commits = connection.execute(
                "MATCH (c:Commit) RETURN c.sha AS sha, c.subject AS subject, "
                "c.authored_at AS authored_at, c.files_changed AS files_changed ORDER BY c.sha"
            ).fetchall()
            authors = connection.execute(
                "MATCH (p:Person)-[:AUTHORED]->(c:Commit) RETURN p.email AS email, "
                "p.name AS name, c.sha AS sha ORDER BY p.email,c.sha"
            ).fetchall()
            touches = connection.execute(
                "MATCH (c:Commit)-[:TOUCHED]->(f:File) RETURN c.sha AS sha, "
                "f.path AS path ORDER BY c.sha,f.path"
            ).fetchall()
            pairs = connection.execute(
                "MATCH (a:File)-[r:CO_CHANGED]->(b:File) RETURN a.path AS source, "
                "b.path AS target, r.count AS count ORDER BY a.path,b.path"
            ).fetchall()

    def indexed_file(path: str) -> str | None:
        try:
            relative = Path(path).relative_to(root).as_posix()
        except (TypeError, ValueError):
            return None
        node_id = f"File:{relative}"
        node = graph.nodes.get(node_id)
        return node_id if node is not None and node.label == "File" else None

    for row in commits:
        authored = row["authored_at"]
        graph.add_node(
            "Commit",
            row["sha"],
            sha=row["sha"],
            subject=_safe_history_text(row["subject"] or ""),
            authored_at=authored.isoformat() if hasattr(authored, "isoformat") else str(authored),
            files_changed=row["files_changed"],
            provider="relate git-to-graph",
        )
    author_ids = set()
    for row in authors:
        digest = hashlib.sha256((row["email"] or "").lower().encode("utf-8")).hexdigest()
        author = graph.add_node(
            "Author",
            digest,
            name=_safe_history_text(row["name"] or "", 64),
            provider="relate git-to-graph",
        )
        author_ids.add(author)
        graph.add_edge(author, "AUTHORED", f"Commit:{row['sha']}", provider="relate git-to-graph")
    touched = 0
    for row in touches:
        if target := indexed_file(row["path"]):
            graph.add_edge(
                f"Commit:{row['sha']}", "TOUCHED", target, provider="relate git-to-graph"
            )
            touched += 1
    for row in pairs:
        source, target = indexed_file(row["source"]), indexed_file(row["target"])
        if source and target:
            graph.add_edge(
                source, "CO_CHANGED", target, count=row["count"], provider="relate git-to-graph"
            )
    graph.metadata["git_extension"] = {
        "provider": "relate git-to-graph",
        "max_commits": max_commits,
        "commits": len(commits),
        "authors": len(author_ids),
        "touches": touched,
    }
