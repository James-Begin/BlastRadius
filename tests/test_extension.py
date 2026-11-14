from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import relate

from blastradius.graph import Graph
from blastradius.relate_git import add_first_party_git
from blastradius.store import read_graph

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension/blast-radius/blast-radius.py"


def load_extension():
    spec = importlib.util.spec_from_file_location("blast_radius_extension", EXTENSION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_manifest_uses_atomic_fresh_store_host_protocol():
    manifest = json.loads((EXTENSION.parent / "extension.json").read_text())
    assert manifest["name"] == "blast-radius"
    assert manifest["protocol"] == "2025-06-18"
    assert manifest["commit"] == "whole-import"
    assert manifest["requires-fresh-store"] is True
    assert manifest["positional"] == {"name": "DIR"}
    assert os.access(EXTENSION, os.X_OK)


def test_host_import_batches_native_graph_and_schema_without_database_path(tmp_path, monkeypatch):
    from blastradius import pipeline

    graph = Graph(metadata={"repository": "fixture"}, warnings=["coverage warning"])
    files = [
        graph.add_node("File", f"file-{index}.py", path=f"file-{index}.py") for index in range(7)
    ]
    symbol = graph.add_node("Symbol", "file-0.py:run:1", name="run", embedding=[0.1, 0.2, 0.3])
    graph.add_edge(files[0], "DECLARES", symbol)
    for source, target in zip(files, files[1:], strict=False):
        graph.add_edge(source, "DEPENDS_ON", target, line=1)
    monkeypatch.setattr(pipeline, "build_graph", lambda *args, **kwargs: graph)
    database = tmp_path / "host-owned.rl"
    calls = []

    class Host:
        caps = {"maxRowsPerStatement": 3}

        def call(self, tool, arguments):
            calls.append((tool, arguments))
            if tool == "report_output":
                return {}
            cursor = connection.execute(arguments["statement"], arguments.get("parameters", {}))
            return {"rows": [row.to_dict() for row in cursor.fetchall()]}

    with relate.connect(str(database)) as connection:
        load_extension().walk(Host(), {"DIR": str(tmp_path), "no-history": True})
    assert read_graph(database).to_dict() == graph.to_dict()
    assert calls[-1][0] == "report_output"
    assert "8 entities" in calls[-1][1]["text"]
    assert all(
        len(arguments["parameters"]["rows"]) <= 3
        for tool, arguments in calls
        if tool == "write_cypher" and "rows" in arguments.get("parameters", {})
    )
    assert all(str(database) not in json.dumps(arguments) for _, arguments in calls)
    assert any("VECTOR INDEX" in arguments.get("statement", "") for _, arguments in calls)


def test_mutated_graph_is_rejected_before_host_writes(tmp_path, monkeypatch):
    from blastradius import pipeline

    graph = Graph()
    node = graph.add_node("File", "main.py", path="main.py")
    graph.nodes[node].label = "File) CREATE (:Injected"
    monkeypatch.setattr(pipeline, "build_graph", lambda *args, **kwargs: graph)

    class Host:
        caps = {"maxRowsPerStatement": 10}

        def call(self, tool, arguments):
            pytest.fail("Invalid graph must fail before a host tool is called")

    with pytest.raises(ValueError):
        load_extension().walk(Host(), {"DIR": str(tmp_path)})


def test_generated_transport_handshake_and_tools_list(monkeypatch):
    module = load_extension()
    incoming = io.StringIO(
        "\n".join(
            json.dumps(message)
            for message in [
                {"DIR": "."},
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "caps": {"maxRowsPerStatement": 17},
                    },
                },
                {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}},
            ]
        )
        + "\n"
    )
    outgoing = io.StringIO()
    monkeypatch.setattr(sys, "stdin", incoming)
    monkeypatch.setattr(sys, "stdout", outgoing)
    client = module.Client()
    assert client.start() == {"DIR": "."}
    messages = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert [message["method"] for message in messages] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert client.caps["maxRowsPerStatement"] == 17


def test_transport_refuses_host_tool_errors(monkeypatch):
    client = load_extension().Client()
    monkeypatch.setattr(client, "request", lambda *args: {"isError": True, "content": []})
    with pytest.raises(RuntimeError, match="refused"):
        client.call("write_cypher", {"statement": "CREATE ()"})


def test_first_party_git_normalizes_only_current_files_and_hashes_emails(tmp_path, monkeypatch):
    repository = tmp_path / "repository"
    repository.mkdir()
    graph = Graph()
    graph.add_node("File", "current.py", path="current.py")
    commands = []

    def fake_run(command, **kwargs):
        commands.append((command, kwargs))
        database = Path(command[command.index("--database") + 1])
        assert database.parent != repository
        with relate.connect(str(database)) as connection:
            connection.execute(
                "CREATE (p:Person {email: 'private@example.invalid', name: $name}), "
                "(c:Commit {sha: 'abc', subject: $subject, "
                "authored_at: datetime('2026-11-13T00:00:00Z'), "
                "files_changed: 2}), (p)-[:AUTHORED]->(c), "
                "(a:File {path: $current}), (b:File {path: $deleted}), "
                "(c)-[:TOUCHED]->(a), (c)-[:TOUCHED]->(b), (a)-[:CO_CHANGED {count: 1}]->(b)",
                {
                    "current": str(repository / "current.py"),
                    "deleted": str(repository / "deleted.py"),
                    "name": "Fixture owner@private.invalid",
                    "subject": "fixture token=fixture-secret https://user:pass@example.invalid/path?key=query-secret",
                },
            )
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr("blastradius.relate_git.subprocess.run", fake_run)
    add_first_party_git(graph, repository, relate_binary="relate", config_home=tmp_path / "config")
    assert "File:deleted.py" not in graph.nodes
    assert "private@example.invalid" not in json.dumps(graph.to_dict())
    assert "owner@private.invalid" not in json.dumps(graph.to_dict())
    assert "fixture-secret" not in json.dumps(graph.to_dict())
    assert "query-secret" not in json.dumps(graph.to_dict())
    assert [edge.target for edge in graph.edges if edge.type == "TOUCHED"] == ["File:current.py"]
    assert graph.metadata["git_extension"]["commits"] == 1
    assert commands[0][0][1:3] == ["run", "git-to-graph"]
    assert commands[0][1]["env"]["XDG_CONFIG_HOME"] == str(tmp_path / "config")
    assert not Path(commands[0][0][-1]).exists()


def load_installer():
    spec = importlib.util.spec_from_file_location(
        "install_relate", ROOT / "extension/install-relate.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("failure", ["signature", "version", "digest"])
def test_signed_downloader_fails_closed_and_preserves_previous_binary(
    tmp_path, monkeypatch, failure
):
    installer = load_installer()
    binary = b"verified-platform-binary"
    digest = hashlib.sha256(binary).hexdigest()
    tag = "0.0.0" if failure == "version" else installer.VERSION
    digest = "0" * 64 if failure == "digest" else digest
    manifest = f"# relate-release-version: v{tag}\n{digest}  relate-linux-amd64\n".encode()
    downloads = []
    monkeypatch.setattr(installer.platform, "system", lambda: "Linux")
    monkeypatch.setattr(installer.platform, "machine", lambda: "x86_64")

    def fake_download(url, **kwargs):
        downloads.append(url)
        payload = manifest if url.endswith("/SHA256SUMS") else b"signature"
        if url.endswith("/relate-linux-amd64"):
            payload = binary
        return io.BytesIO(payload)

    def verify(command, **kwargs):
        assert command[:3] == ["ssh-keygen", "-Y", "verify"]
        if failure == "signature":
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(installer.urllib.request, "urlopen", fake_download)
    monkeypatch.setattr(installer.subprocess, "run", verify)
    old = tmp_path / "relate"
    old.write_bytes(b"previous-binary")
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        installer.install(tmp_path)
    assert old.read_bytes() == b"previous-binary"
    assert list(tmp_path.glob(".relate-download-*")) == []
    if failure in {"signature", "version"}:
        assert len(downloads) == 2  # Never fetch executable bytes before trust/version checks.


@pytest.mark.skipif(
    not os.environ.get("RELATE_BINARY"), reason="Set RELATE_BINARY for native CLI integration"
)
def test_real_native_cli_extension_check_and_import(tmp_path):
    binary = os.environ["RELATE_BINARY"]
    environment = {
        **os.environ,
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "DO_NOT_TRACK": "1",
    }
    for arguments in (
        ["extension", "check", str(EXTENSION.parent)],
        ["extension", "install", "blast-radius", "--from", str(EXTENSION.parent)],
    ):
        subprocess.run(
            [binary, *arguments], env=environment, check=True, capture_output=True, timeout=30
        )
    repository = tmp_path / "source"
    repository.mkdir()
    (repository / "main.py").write_text("def run():\n    return 1\n")
    database = tmp_path / "native.rl"
    result = subprocess.run(
        [
            binary,
            "run",
            "blast-radius",
            str(repository),
            "--no-history",
            "--database",
            str(database),
        ],
        env=environment,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "entities" in result.stdout
    graph = read_graph(database)
    assert "File:main.py" in graph.nodes
    assert any(node.label == "Symbol" for node in graph.nodes.values())
    refused = subprocess.run(
        [
            binary,
            "run",
            "blast-radius",
            str(repository),
            "--no-history",
            "--database",
            str(database),
        ],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert refused.returncode != 0
    assert "fresh" in refused.stderr.lower() or "empty" in refused.stderr.lower()


@pytest.mark.skipif(
    not (os.environ.get("RELATE_BINARY") and os.environ.get("RELATE_FIRST_PARTY_CONFIG")),
    reason="Set RELATE_BINARY and RELATE_FIRST_PARTY_CONFIG for signed Git composition",
)
def test_real_first_party_git_composes_through_outer_native_host(tmp_path):
    binary = os.environ["RELATE_BINARY"]
    environment = {
        **os.environ,
        "XDG_CONFIG_HOME": str(tmp_path / "outer-config"),
        "DO_NOT_TRACK": "1",
    }
    subprocess.run(
        [binary, "extension", "install", "blast-radius", "--from", str(EXTENSION.parent)],
        env=environment,
        check=True,
        capture_output=True,
        timeout=30,
    )
    repository = tmp_path / "source"
    repository.mkdir()
    (repository / "main.py").write_text("def run():\n    return 1\n")
    for arguments in (
        ["init", "-q"],
        ["config", "user.name", "Extension Test"],
        ["config", "user.email", "private@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "fixture"],
    ):
        subprocess.run(["git", "-C", str(repository), *arguments], check=True, capture_output=True)
    database = tmp_path / "composed.rl"
    subprocess.run(
        [
            binary,
            "run",
            "blast-radius",
            str(repository),
            "--no-history",
            "--first-party-git",
            "--relate-binary",
            binary,
            "--relate-config",
            os.environ["RELATE_FIRST_PARTY_CONFIG"],
            "--database",
            str(database),
        ],
        env=environment,
        check=True,
        capture_output=True,
        timeout=150,
    )
    graph = read_graph(database)
    assert graph.metadata["git_extension"]["commits"] == 1
    assert graph.metadata["git_extension"]["touches"] == 1
    assert any(edge.type == "AUTHORED" for edge in graph.edges)
    assert any(edge.type == "TOUCHED" and edge.target == "File:main.py" for edge in graph.edges)
    assert "private@example.invalid" not in json.dumps(graph.to_dict())


@pytest.mark.skipif(
    not os.environ.get("RELATE_BINARY"), reason="Set RELATE_BINARY for native rollback integration"
)
def test_real_native_host_rolls_back_when_import_fails_after_writes(tmp_path):
    binary = os.environ["RELATE_BINARY"]
    hooks = tmp_path / "test-hooks"
    hooks.mkdir()
    # A trusted test harness replaces only the pipeline result. The real
    # executable, transport, schema/data writes and outer transaction still run.
    (hooks / "sitecustomize.py").write_text(
        "from blastradius.graph import Graph\n"
        "from blastradius import pipeline\n"
        "def broken(*args, **kwargs):\n"
        "    graph = Graph()\n"
        "    owner = graph.add_node('File', 'main.py', path='main.py')\n"
        "    symbol = graph.add_node('Symbol', 'main.py:bad', name='bad', embedding=[])\n"
        "    graph.add_edge(owner, 'DECLARES', symbol)\n"
        "    return graph\n"
        "pipeline.build_graph = broken\n"
    )
    environment = {
        **os.environ,
        "XDG_CONFIG_HOME": str(tmp_path / "rollback-config"),
        "DO_NOT_TRACK": "1",
        "PYTHONPATH": str(hooks) + os.pathsep + os.environ.get("PYTHONPATH", ""),
    }
    subprocess.run(
        [binary, "extension", "install", "blast-radius", "--from", str(EXTENSION.parent)],
        env=environment,
        check=True,
        capture_output=True,
        timeout=30,
    )
    database = tmp_path / "rolled-back.rl"
    result = subprocess.run(
        [binary, "run", "blast-radius", str(tmp_path), "--no-history", "--database", str(database)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "Embedding dimensions" in result.stderr
    if database.exists():
        with relate.connect(str(database), read_only=True) as connection:
            assert connection.execute("MATCH (n) RETURN count(n) AS n").single()["n"] == 0
