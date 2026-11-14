from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from blastradius.graph import Graph
from blastradius.history import add_cochange_edges


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.name", "History Test")
    git(tmp_path, "config", "user.email", "history@example.invalid")
    return tmp_path


def commit(repo: Path, *paths: str) -> str:
    for name in paths:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        previous = path.read_text() if path.exists() else ""
        path.write_text(previous + "change\n")
    git(repo, "add", "--", *paths)
    git(repo, "commit", "-m", "fixture change")
    return git(repo, "rev-parse", "HEAD")


def graph_for(*paths: str) -> Graph:
    graph = Graph()
    for path in paths:
        graph.add_node("File", path, path=path)
    return graph


def test_cochange_has_directional_confidence_and_latest_evidence(repo: Path) -> None:
    for _ in range(3):
        last_pair_sha = commit(repo, "backend.py", "browser.ts")
    commit(repo, "backend.py")
    graph = graph_for("backend.py", "browser.ts")

    add_cochange_edges(graph, repo, min_confidence=0.8)

    assert len(graph.edges) == 1
    edge = graph.edges[0]
    assert (edge.source, edge.type, edge.target) == (
        "File:browser.ts",
        "CO_CHANGED_WITH",
        "File:backend.py",
    )
    assert edge.properties == {
        "shared_commits": 3,
        "support": 3,
        "confidence": 1.0,
        "jaccard": 0.75,
        "last_sha": last_pair_sha,
    }
    assert graph.metadata["history"]["commits_scanned"] == 4


def test_static_connection_exclusion_is_undirected_and_unbounded(repo: Path) -> None:
    for _ in range(3):
        commit(repo, "a.py", "f.py")
    paths = [f"{name}.py" for name in "abcdef"]
    graph = graph_for(*paths)
    for index, (left, right) in enumerate(zip(paths, paths[1:], strict=False)):
        source, target = (left, right) if index % 2 else (right, left)
        graph.add_edge(f"File:{source}", "DEPENDS_ON", f"File:{target}")

    add_cochange_edges(graph, repo)

    assert all(edge.type != "CO_CHANGED_WITH" for edge in graph.edges)


def test_nul_delimited_filenames_and_only_current_files(repo: Path) -> None:
    special = "nested/a\nwith space.py"
    for _ in range(3):
        commit(repo, special, "b.ts", "deleted.py")
    graph = graph_for(special, "b.ts")

    add_cochange_edges(graph, repo)

    assert len(graph.nodes) == 2
    assert len(graph.edges) == 2
    assert {edge.properties["support"] for edge in graph.edges} == {3}


def test_large_commits_are_excluded_from_support_and_denominators(repo: Path) -> None:
    commit(repo, "a.py", "b.py")
    commit(repo, "a.py", *[f"bulk/{i}.py" for i in range(50)])
    graph = graph_for("a.py", "b.py")

    add_cochange_edges(graph, repo, min_shared=1)

    assert len(graph.edges) == 2
    assert {edge.properties["confidence"] for edge in graph.edges} == {1.0}
    assert graph.metadata["history"]["large_commits_skipped"] == 1
    assert any("more than 50 files" in warning for warning in graph.warnings)


def test_subdirectory_paths_and_commit_window(repo: Path) -> None:
    commit(repo, "app/a.py", "app/b.py", "outside.py")
    commit(repo, "app/a.py")
    graph = graph_for("a.py", "b.py", "outside.py")

    add_cochange_edges(graph, repo / "app", max_commits=1, min_shared=1)

    assert graph.edges == []
    assert graph.metadata["history"]["commits_scanned"] == 1


def test_merge_commits_are_not_counted_as_shared_changes(repo: Path) -> None:
    commit(repo, "base.txt")
    git(repo, "checkout", "-b", "feature")
    commit(repo, "a.py")
    git(repo, "checkout", "main")
    commit(repo, "b.py")
    git(repo, "merge", "--no-ff", "feature", "-m", "fixture merge")
    graph = graph_for("a.py", "b.py")

    add_cochange_edges(graph, repo, min_shared=1)

    assert graph.edges == []
    assert graph.metadata["history"]["commits_scanned"] == 3


def test_non_git_repository_reports_missing_history(tmp_path: Path) -> None:
    graph = graph_for("a.py")

    add_cochange_edges(graph, tmp_path)

    assert graph.edges == []
    assert graph.warnings == ["Git co-change history unavailable (CalledProcessError)"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_commits": 0},
        {"max_commits": 1.5},
        {"max_commits": True},
        {"min_shared": 0},
        {"min_shared": 1.5},
        {"min_confidence": 1.1},
        {"min_confidence": float("nan")},
        {"min_confidence": "0.5"},
        {"min_confidence": True},
    ],
)
def test_invalid_limits_are_rejected(repo: Path, kwargs: dict) -> None:
    with pytest.raises(ValueError):
        add_cochange_edges(Graph(), repo, **kwargs)


def test_reanalysis_replaces_previous_window_and_associations(repo: Path) -> None:
    for _ in range(3):
        commit(repo, "a.py", "b.py")
    commit(repo, "a.py")
    graph = graph_for("a.py", "b.py")
    graph.warnings.append("An unrelated parser warning")
    add_cochange_edges(graph, repo)
    assert len(graph.edges) == 2

    add_cochange_edges(graph, repo, max_commits=1)

    assert graph.edges == []
    assert graph.metadata["history"]["commits_scanned"] == 1
    assert graph.metadata["history"]["truncated"] is True
    assert "An unrelated parser warning" in graph.warnings
    assert sum("history window" in warning for warning in graph.warnings) == 1
    add_cochange_edges(graph, repo, max_commits=1)
    assert sum("history window" in warning for warning in graph.warnings) == 1


def test_reanalysis_clears_stale_associations_when_git_is_unavailable(
    repo: Path, tmp_path_factory
) -> None:
    for _ in range(3):
        commit(repo, "a.py", "b.py")
    graph = graph_for("a.py", "b.py")
    add_cochange_edges(graph, repo)
    assert len(graph.edges) == 2
    add_cochange_edges(graph, tmp_path_factory.mktemp("not-git"))
    assert graph.edges == []
    assert "history" not in graph.metadata
    assert graph.warnings == ["Git co-change history unavailable (CalledProcessError)"]


def test_history_reports_shallow_coverage(repo: Path, tmp_path_factory) -> None:
    for _ in range(3):
        commit(repo, "a.py", "b.py")
    clone = tmp_path_factory.mktemp("shallow") / "repo"
    subprocess.run(
        ["git", "clone", "--depth", "1", repo.as_uri(), str(clone)],
        check=True,
        capture_output=True,
    )
    graph = graph_for("a.py", "b.py")
    add_cochange_edges(graph, clone, min_shared=1)
    assert graph.metadata["history"]["shallow"] is True
    assert any("shallow repository history" in warning for warning in graph.warnings)


def test_history_reports_eligible_and_large_commit_counts(repo: Path) -> None:
    commit(repo, "a.py", "b.py")
    commit(repo, "unindexed.txt")
    commit(repo, "a.py", *[f"bulk/{i}.py" for i in range(50)])
    graph = graph_for("a.py", "b.py")
    add_cochange_edges(graph, repo, min_shared=1)
    metadata = graph.metadata["history"]
    assert metadata["commits_scanned"] == 3
    assert metadata["commits_analyzed"] == 2
    assert metadata["commits_with_indexed_files"] == 1
    assert metadata["large_commits_skipped"] == 1
    assert metadata["truncated"] is False
