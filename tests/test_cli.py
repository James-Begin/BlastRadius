from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.graph import Graph
from blastradius.store import read_graph, write_graph


def git(repo: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments],
        capture_output=True,
        check=True,
        text=True,
    ).stdout


@pytest.fixture
def project(tmp_path: Path) -> Path:
    repo = tmp_path / "shop"
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend").mkdir()
    (repo / "backend" / "__init__.py").write_text("")
    (repo / "backend" / "config.py").write_text(
        'import os\nenabled = os.getenv("CHECKOUT_ENABLED")\n'
    )
    (repo / "backend" / "main.py").write_text(
        'from .config import enabled\n\n@app.post("/checkout")\n'
        'def checkout():\n    return {"enabled": enabled}\n'
    )
    (repo / "frontend" / "api.ts").write_text(
        'export function checkout() { return fetch("/checkout", {method: "POST"}); }\n'
    )
    (repo / "frontend" / "main.ts").write_text('import { checkout } from "./api";\ncheckout();\n')
    (repo / ".env.example").write_text("CHECKOUT_ENABLED=true\n")
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "Initial files")
    return repo


def index(project: Path, database: Path, capsys, *options: str) -> dict:
    assert main(["index", str(project), "--db", str(database), "--json", *options]) == 0
    output = capsys.readouterr()
    assert output.err == ""
    return json.loads(output.out)


def test_index_impact_search_and_export_end_to_end(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    seed = tmp_path / "shop.seed.json"
    result = index(project, database, capsys, "--seed", str(seed), "--no-history")
    assert result["labels"]["File"] >= 5
    assert result["labels"]["EnvVar"] == 1
    assert database.is_file()
    assert result["metadata"]["git"]["indexed_subdirectory"] == ""
    assert result["metadata"]["git"]["root_commits"] == [git(project, "rev-parse", "HEAD").strip()]
    assert Graph.from_dict(json.loads(seed.read_text())).to_dict() == read_graph(database).to_dict()

    assert main(["impact", "backend/main.py", "--db", str(database), "--json"]) == 0
    impact = json.loads(capsys.readouterr().out)
    assert {item["path"] for item in impact["affected"]} >= {"frontend/api.ts", "frontend/main.ts"}
    assert any(
        step.get("kind") == "http" for item in impact["affected"] for step in item["evidence"]
    )

    assert main(["search", "CHECKOUT_ENABLED", "--db", str(database), "--json"]) == 0
    matches = json.loads(capsys.readouterr().out)["matches"]
    assert [match["id"] for match in matches] == ["EnvVar:CHECKOUT_ENABLED"]

    exported = tmp_path / "export.seed.json"
    assert main(["export", str(exported), "--db", str(database)]) == 0
    assert json.loads(exported.read_text()) == json.loads(seed.read_text())
    assert "Exported" in capsys.readouterr().out


def test_text_impact_includes_evidence_and_engine_time(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    assert main(["impact", "backend/main.py", "--db", str(database)]) == 0
    output = capsys.readouterr()
    assert "frontend/api.ts" in output.out
    assert "http:" in output.out
    assert "Relate query time:" in output.out


def test_audit_combines_staged_and_unstaged_tracked_changes(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    config = project / "backend" / "config.py"
    config.write_text(config.read_text() + "# staged change\n")
    git(project, "add", "backend/config.py")
    backend = project / "backend" / "main.py"
    backend.write_text(backend.read_text() + "# unstaged change\n")
    (project / "new.py").write_text("# new staged file absent from index\n")
    git(project, "add", "new.py")
    (project / "untracked.py").write_text("# intentionally excluded from tracked audit\n")

    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed_files"] == ["backend/config.py", "backend/main.py", "new.py"]
    assert result["unindexed_changes"] == ["new.py"]
    assert any("incomplete" in warning for warning in result["warnings"])
    assert {item["path"] for item in result["affected"]} >= {"frontend/api.ts", "frontend/main.ts"}


def test_empty_audit_is_valid_but_rejects_invalid_depth(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed_files"] == []
    assert result["affected"] == []
    assert main(["audit", str(project), "--db", str(database), "--hops", "0"]) == 1
    assert "hops must be between" in capsys.readouterr().err


def test_audit_includes_staged_change_reverted_only_in_worktree(
    project: Path, tmp_path: Path, capsys
):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    backend = project / "backend" / "main.py"
    original = backend.read_text()
    backend.write_text(original + "# This change is still staged for commit\n")
    git(project, "add", "backend/main.py")
    backend.write_text(original)
    assert git(project, "diff", "HEAD", "--name-only") == ""
    assert git(project, "status", "--porcelain").startswith("MM backend/main.py")

    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed_files"] == ["backend/main.py"]
    assert {item["path"] for item in result["affected"]} >= {"frontend/api.ts", "frontend/main.ts"}


def test_audit_keeps_both_paths_for_staged_rename(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    git(project, "mv", "backend/main.py", "backend/renamed.py")
    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["changed_files"] == ["backend/main.py", "backend/renamed.py"]
    assert result["unindexed_changes"] == ["backend/renamed.py"]
    assert "frontend/api.ts" in {item["path"] for item in result["affected"]}


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["impact", "missing.py"], "blast-radius:"),
        (["index", "missing-repository"], "Repository directory does not exist"),
        (["index", ".", "--max-commits", "0"], "max-commits must be between"),
    ],
)
def test_errors_are_actionable_and_have_no_traceback(tmp_path: Path, capsys, arguments, message):
    database = tmp_path / "missing.rl"
    assert main([*arguments, "--db", str(database)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert message in output.err
    assert "Traceback" not in output.err
    assert not database.exists()


def test_invalid_impact_and_search_values_fail_cleanly(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    for arguments, message in [
        (["impact", "backend/main.py", "--hops", "9"], "hops must be between"),
        (["impact", "not-indexed"], "No indexed entity matches"),
        (["search", "checkout", "--limit", "0"], "limit must be between"),
        (["audit", str(project), "--base", "no-such-ref"], "Git command failed"),
        (["audit", str(project / "backend")], "must be the Git repository root"),
    ]:
        assert main([*arguments, "--db", str(database)]) == 1
        output = capsys.readouterr()
        assert message in output.err
        assert "Traceback" not in output.err


def test_cannot_export_over_native_database(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    before = database.read_bytes()
    assert main(["export", str(database), "--db", str(database)]) == 1
    assert "must differ" in capsys.readouterr().err
    assert database.read_bytes() == before
    assert main(["index", str(project), "--db", str(database), "--seed", str(database)]) == 1
    assert "different paths" in capsys.readouterr().err
    assert database.read_bytes() == before


def test_audit_rejects_different_repository_with_matching_paths(
    project: Path, tmp_path: Path, capsys
):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    other = tmp_path / "other"
    (other / "backend").mkdir(parents=True)
    (other / "backend" / "main.py").write_text("# Different project with the same path\n")
    git(other, "init", "-q")
    git(other, "config", "user.name", "Test")
    git(other, "config", "user.email", "test@example.invalid")
    git(other, "add", ".")
    git(other, "commit", "-qm", "Different project")
    (other / "backend" / "main.py").write_text("# Different project changed\n")
    assert main(["audit", str(other), "--db", str(database), "--json"]) == 1
    assert "different Git repository" in capsys.readouterr().err


def test_audit_warns_when_head_changed_since_index(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "shop.rl"
    index(project, database, capsys, "--no-history")
    git(project, "commit", "--allow-empty", "-qm", "A newer snapshot")
    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert any("different Git commit" in warning for warning in result["warnings"])


def test_audit_rejects_index_of_repository_subdirectory(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "backend.rl"
    index(project / "backend", database, capsys, "--no-history")
    assert main(["audit", str(project), "--db", str(database), "--json"]) == 1
    assert "covers a subdirectory" in capsys.readouterr().err


def test_audit_warns_for_legacy_index_without_identity(project: Path, tmp_path: Path, capsys):
    database = tmp_path / "legacy.rl"
    graph = Graph()
    graph.add_node("File", "backend/main.py", path="backend/main.py", name="main.py")
    write_graph(graph, database)
    assert main(["audit", str(project), "--db", str(database), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert any("no Git repository identity" in warning for warning in result["warnings"])
