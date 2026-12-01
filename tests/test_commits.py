"""Commit history pulled from real git, including re-indexing and subdirectory scopes."""

import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from blastradius.commits import add_commit_history
from blastradius.graph import Graph
from blastradius.indexer import index_repository


def git(root: Path, *arguments: str, environment: dict | None = None) -> str:
    result = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *arguments],
        env={**os.environ, **(environment or {})},
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def repository(root: Path) -> None:
    root.mkdir()
    git(root, "init", "-b", "main")
    git(root, "config", "user.name", "Fixture Author")
    git(root, "config", "user.email", "fixture-author@example.invalid")


def commit(
    root: Path,
    files: dict[str, str],
    subject: str,
    *,
    days: int = 0,
    author: str = "Fixture Author",
    email: str = "fixture-author@example.invalid",
) -> str:
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    timestamp = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    environment = {
        "GIT_AUTHOR_NAME": author,
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": author,
        "GIT_COMMITTER_EMAIL": email,
        "GIT_AUTHOR_DATE": timestamp,
        "GIT_COMMITTER_DATE": timestamp,
    }
    git(root, "add", "--all")
    git(root, "commit", "-m", subject, environment=environment)
    return git(root, "rev-parse", "HEAD")


def ids(graph: Graph, label: str) -> set[str]:
    return {node.id for node in graph.nodes.values() if node.label == label}


def test_real_commit_authorship_churn_and_scoped_paths_without_emails(tmp_path):
    root = tmp_path / "repository"
    repository(root)
    old = commit(
        root, {"api/a.py": "VALUE=1\n", "api/b.py": "VALUE=0\n"}, "Initial source", days=100
    )
    recent = commit(
        root,
        {"api/a.py": "VALUE=2\n"},
        "Rotate https://user:private-password@example.invalid/config?token=private-query "
        "token=private-token owner@private.invalid",
        days=7,
        author="Owner owner@private.invalid",
    )
    latest = commit(
        root,
        {"api/a.py": "VALUE=3\n"},
        "Revise source",
        days=1,
        author="Second Author",
        email="second-author@example.invalid",
    )
    commit(root, {"web/unrelated.py": "VALUE=9\n"}, "Unrelated service")
    graph = index_repository(root / "api")
    add_commit_history(graph, root / "api")
    assert ids(graph, "Commit") == {f"Commit:{old}", f"Commit:{recent}", f"Commit:{latest}"}
    assert len(ids(graph, "Author")) == 2
    assert graph.nodes["File:a.py"].properties["author_count"] == 2
    assert graph.nodes["File:a.py"].properties["churn_90d"] == 2
    assert graph.nodes["File:b.py"].properties["author_count"] == 1
    assert graph.nodes["File:b.py"].properties["churn_90d"] == 0
    assert graph.nodes["File:b.py"].properties["hotspot_score"] == 0
    touched = {(edge.source, edge.target) for edge in graph.edges if edge.type == "TOUCHED"}
    assert touched == {
        (f"Commit:{old}", "File:a.py"),
        (f"Commit:{old}", "File:b.py"),
        (f"Commit:{recent}", "File:a.py"),
        (f"Commit:{latest}", "File:a.py"),
    }
    serialized = json.dumps(graph.to_dict())
    assert "fixture-author@example.invalid" not in serialized
    assert "second-author@example.invalid" not in serialized
    assert "private-password" not in serialized
    assert "private-token" not in serialized
    assert "private-query" not in serialized
    assert "owner@private.invalid" not in serialized
    assert "https://example.invalid/config" in serialized


def test_reanalysis_replaces_previous_history_window_and_author_counts(tmp_path):
    root = tmp_path / "repository"
    repository(root)
    commit(root, {"a.py": "VALUE=1\n"}, "First", author="First", email="first@example.invalid")
    latest = commit(
        root, {"a.py": "VALUE=2\n"}, "Second", author="Second", email="second@example.invalid"
    )
    graph = index_repository(root)
    add_commit_history(graph, root, max_commits=100)
    assert len(ids(graph, "Commit")) == 2
    add_commit_history(graph, root, max_commits=1)
    assert ids(graph, "Commit") == {f"Commit:{latest}"}
    assert len(ids(graph, "Author")) == 1
    assert graph.nodes["File:a.py"].properties["author_count"] == 1
    assert graph.nodes["File:a.py"].properties["churn_90d"] == 1
    assert graph.metadata["commit_provenance"]["truncated"] is True


def test_git_failure_removes_stale_provenance_and_churn_but_preserves_other_providers(tmp_path):
    root = tmp_path / "repository"
    repository(root)
    commit(root, {"a.py": "VALUE=1\n"}, "First")
    graph = index_repository(root)
    foreign_author = graph.add_node("Author", "external", name="External", provider="other")
    foreign_commit = graph.add_node("Commit", "external", name="External", provider="other")
    graph.add_edge(foreign_author, "AUTHORED", foreign_commit, provider="other")
    add_commit_history(graph, root)
    shutil.rmtree(root / ".git")
    add_commit_history(graph, root)
    assert ids(graph, "Commit") == {foreign_commit}
    assert ids(graph, "Author") == {foreign_author}
    assert "churn_90d" not in graph.nodes["File:a.py"].properties
    assert "author_count" not in graph.nodes["File:a.py"].properties
    assert graph.metadata.get("commit_provenance", {}).get("available") is not True
    assert any("provenance unavailable" in warning for warning in graph.warnings)


def test_latest_name_is_retained_for_one_hashed_author_identity(tmp_path):
    root = tmp_path / "repository"
    repository(root)
    commit(root, {"a.py": "VALUE=1\n"}, "First", author="Previous Name")
    commit(root, {"a.py": "VALUE=2\n"}, "Second", author="Current Name")
    graph = index_repository(root)
    add_commit_history(graph, root)
    author = next(node for node in graph.nodes.values() if node.label == "Author")
    assert author.properties["name"] == "Current Name"
    assert graph.nodes["File:a.py"].properties["author_count"] == 1


def test_git_nul_paths_preserve_unicode_and_newlines(tmp_path):
    root = tmp_path / "repository"
    repository(root)
    path = "api/odd\nnaïve.py"
    sha = commit(root, {path: "VALUE=1\n"}, "Unusual filename")
    graph = index_repository(root)
    add_commit_history(graph, root)
    assert any(
        edge.source == f"Commit:{sha}" and edge.target == f"File:{path}"
        for edge in graph.edges
        if edge.type == "TOUCHED"
    )


@pytest.mark.parametrize("maximum", [0, -1, True, 1.0, "1", 10001])
def test_provenance_rejects_invalid_windows_before_mutating_graph(tmp_path, maximum):
    graph = Graph()
    graph.add_node("File", "a.py", path="a.py")
    before = graph.to_dict()
    with pytest.raises(ValueError, match="max_commits"):
        add_commit_history(graph, tmp_path, max_commits=maximum)
    assert graph.to_dict() == before
