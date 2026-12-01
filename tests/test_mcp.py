from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import relate
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from blastradius.graph import Graph
from blastradius.mcp_server import create_server, main
from blastradius.store import write_graph


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def project(tmp_path: Path):
    repository = tmp_path / "repository"
    repository.mkdir()
    (repository / "main.py").write_text("VALUE = 1\n")
    (repository / "tests").mkdir()
    (repository / "tests/test_main.py").write_text("import main\n")
    for args in (
        ["init", "-q"],
        ["config", "user.name", "MCP Test"],
        ["config", "user.email", "test@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "fixture"],
    ):
        subprocess.run(["git", "-C", str(repository), *args], check=True, capture_output=True)
    sha = subprocess.run(
        ["git", "-C", str(repository), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    graph = Graph(
        metadata={
            "git": {
                "commit": sha,
                "root_commits": [sha],
                "indexed_subdirectory": "",
                "shallow": False,
                "clean": True,
            }
        }
    )
    source = graph.add_node("File", "main.py", path="main.py", name="main.py")
    test = graph.add_node("File", "tests/test_main.py", path="tests/test_main.py")
    endpoint = graph.add_node("Endpoint", "GET /test", path="/test", method="GET")
    package = graph.add_node(
        "Package", "PyPI:fixture@1", name="fixture", version="1", ecosystem="PyPI"
    )
    vulnerability = graph.add_node("Vulnerability", "TEST-ONLY-001", name="TEST-ONLY-001")
    graph.add_edge(test, "DEPENDS_ON", source, kind="import")
    graph.add_edge(source, "EXPOSES_ROUTE", endpoint)
    graph.add_edge(source, "IMPORTS_PKG", package)
    graph.add_edge(vulnerability, "AFFECTS", package)
    database = tmp_path / "project.rl"
    write_graph(graph, database)
    return repository, database, graph


def data(result) -> dict:
    assert not result.isError, result.content
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(next(block.text for block in result.content if block.type == "text"))


@pytest.mark.anyio
async def test_real_stdio_mcp_lists_and_calls_all_tools_read_only(project):
    repository, database, graph = project
    (repository / "main.py").write_text("VALUE = 2\n")
    original_source = (repository / "main.py").read_bytes()
    original_database = database.read_bytes()
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "blastradius.mcp_server",
            "--db",
            str(database),
            "--repo",
            str(repository),
        ],
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            await client.initialize()
            tools = (await client.list_tools()).tools
            assert {tool.name for tool in tools} == {
                "agent_brief",
                "blast_radius",
                "audit_git_diff",
                "triage_cves",
                "search_code_graph",
            }
            assert all(tool.annotations.readOnlyHint for tool in tools)
            impact = data(await client.call_tool("blast_radius", {"entity": "main.py", "hops": 2}))
            assert [item["path"] for item in impact["affected"]] == ["tests/test_main.py"]
            search = data(
                await client.call_tool("search_code_graph", {"query": "main.py", "limit": 5})
            )
            assert any(match["id"] == "File:main.py" for match in search["matches"])
            triage = data(await client.call_tool("triage_cves", {}))
            assert triage["reachable"][0]["package"] == "fixture"
            audit = data(await client.call_tool("audit_git_diff", {"repo_dir": "."}))
            assert audit["changed_files"] == ["main.py"]
            assert [item["path"] for item in audit["affected"]] == ["tests/test_main.py"]
            assert database.read_bytes() == original_database
            brief = data(
                await client.call_tool(
                    "agent_brief", {"diff_base": "HEAD", "hops": 2, "max_tokens": 600}
                )
            )
            assert brief["kind"] == "review"
            assert "tests/test_main.py" in brief["brief"]
            assert brief["stats"]["brief_tokens"] <= 600

            # Replacing the snapshot between calls must be visible: the server
            # holds no long-lived native connection or cached graph.
            extra = graph.add_node("File", "extra.py", path="extra.py")
            graph.add_edge(extra, "DEPENDS_ON", "File:main.py")
            write_graph(graph, database)
            refreshed = database.read_bytes()
            impact = data(await client.call_tool("blast_radius", {"entity": "main.py"}))
            assert {item["path"] for item in impact["affected"]} == {
                "extra.py",
                "tests/test_main.py",
            }
            assert database.read_bytes() == refreshed
    assert (repository / "main.py").read_bytes() == original_source


@pytest.mark.anyio
async def test_real_stdio_audit_rejects_paths_outside_configured_root(project, tmp_path):
    repository, database, _ = project
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.txt").write_text("private-value-not-to-read")
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "blastradius.mcp_server",
            "--db",
            str(database),
            "--repo",
            str(repository),
        ],
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            await client.initialize()
            for path in (str(outside), "../outside"):
                result = await client.call_tool("audit_git_diff", {"repo_dir": path})
                assert result.isError
                text = " ".join(block.text for block in result.content if block.type == "text")
                assert "restricted to the configured repository" in text
                assert "private-value" not in text


def test_server_startup_does_not_create_missing_store(tmp_path: Path, capsys):
    missing = tmp_path / "missing.rl"
    with pytest.raises(relate.Error):
        create_server(missing, tmp_path)
    assert not missing.exists()
    assert main(["--db", str(missing), "--repo", str(tmp_path)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "blast-radius-mcp:" in output.err


def test_server_rejects_nonexistent_allowed_repository(project, tmp_path: Path):
    _, database, _ = project
    with pytest.raises(ValueError, match="existing directory"):
        create_server(database, tmp_path / "missing")


@pytest.mark.anyio
async def test_coding_profile_stdio_mcp_exposes_lean_markdown_tools(project):
    repository, database, _ = project
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "blastradius.mcp_server",
            "--db",
            str(database),
            "--repo",
            str(repository),
            "--profile",
            "coding",
        ],
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            await client.initialize()
            tools = (await client.list_tools()).tools
            assert {t.name for t in tools} == {"agent_brief", "verify_diff"}
            res = await client.call_tool(
                "agent_brief", {"query": "main.py", "entities": ["main.py"], "max_tokens": 800}
            )
            assert not res.isError
            text = next(b.text for b in res.content if b.type == "text")
            assert text.startswith("# BlastRadius Brief:")
            assert "tests/test_main.py" in text

            (repository / "main.py").write_text("VALUE = 3\n")
            v_res = await client.call_tool("verify_diff", {"base": "HEAD"})
            assert not v_res.isError
            v_text = next(b.text for b in v_res.content if b.type == "text")
            assert v_text.startswith("# BlastRadius Review:")
            assert "main.py" in v_text


@pytest.mark.anyio
async def test_verify_diff_transactional_surfaces_findings_and_errors(project):
    repository, database, _ = project
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "blastradius.mcp_server",
            "--db",
            str(database),
            "--repo",
            str(repository),
            "--profile",
            "coding",
            "--transactional",
        ],
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            await client.initialize()
            # Corrupting/removing the store mid-session must surface an error, never pass silently
            backup = database.read_bytes()
            database.unlink()
            try:
                err_res = await client.call_tool(
                    "verify_diff", {"base": "HEAD", "transactional": True}
                )
                assert err_res.isError
            finally:
                database.write_bytes(backup)
