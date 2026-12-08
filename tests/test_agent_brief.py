from __future__ import annotations

import json
import subprocess
from pathlib import Path

from blastradius.agent_brief import build_agent_brief, install_agent_skill, sync_repository
from blastradius.cli import main as cli_main
from blastradius.store import read_graph, write_graph


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-C", str(repo), *args],
        check=True,
        capture_output=True,
    )


def _make_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("DATABASE_URL=postgres://admin:super_secret_pw@db:5432/app\n")
    (repo / "config.py").write_text("import os\nDATABASE_URL = os.getenv('DATABASE_URL')\n")
    (repo / "api.py").write_text(
        "from fastapi import FastAPI\nimport config\napp = FastAPI()\n"
        "@app.get('/orders/{order_id}')\ndef get_order(order_id: str):\n"
        "    return {'dsn': bool(config.DATABASE_URL)}\n"
    )
    (repo / "client.ts").write_text(
        "export const fetchOrder = (id: string) => fetch(`/orders/${id}`);\n"
    )
    (repo / "runbook.md").write_text("# Runbook v1\n")
    (repo / "tests").mkdir()
    (repo / "tests/test_api.py").write_text("import api\ndef test_ok():\n    assert api.app\n")

    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Dev")
    _git(repo, "config", "user.email", "dev@example.invalid")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")

    # Create >=3 co-change commits between config.py and runbook.md so ghost coupling triggers
    for i in range(2, 5):
        (repo / "config.py").write_text(
            f"import os\n# rev {i}\nDATABASE_URL = os.getenv('DATABASE_URL')\n"
        )
        (repo / "runbook.md").write_text(f"# Runbook v{i}\n")
        _git(repo, "add", "config.py", "runbook.md")
        _git(repo, "commit", "-qm", f"sync config and runbook {i}")

    db = tmp_path / "project.rl"
    assert cli_main(["index", str(repo), "--db", str(db)]) == 0
    return repo, db


def test_agent_brief_redacts_dotenv_respects_budget_and_includes_slices(tmp_path: Path):
    repo, db = _make_repo(tmp_path)
    res = build_agent_brief(
        db,
        repository=repo,
        entities=["EnvVar:DATABASE_URL"],
        hops=3,
        max_tokens=900,
    )
    text = res["brief"]
    assert "super_secret_pw" not in text
    assert "super_secret_pw" not in json.dumps(res)
    assert "config.py" in text
    assert "api.py" in text
    assert "client.ts" in text
    assert "tests/test_api.py" in text
    assert "L2:" in text or "L1:" in text
    assert res["stats"]["brief_tokens"] <= 900

    tight = build_agent_brief(
        db,
        repository=repo,
        entities=["EnvVar:DATABASE_URL"],
        hops=3,
        max_tokens=220,
    )
    assert tight["stats"]["brief_tokens"] <= 220


def test_review_flags_missing_ghost_partner_and_cli_toon_harness_mode(
    tmp_path: Path, monkeypatch, capsys
):
    repo, db = _make_repo(tmp_path)
    (repo / "config.py").write_text(
        "import os\n# local edit\nDATABASE_URL = os.getenv('DATABASE_URL')\n"
    )
    review = build_agent_brief(db, repository=repo, diff_base="HEAD", hops=3, max_tokens=1000)
    assert "runbook.md" in review["missing_ghosts"]
    assert "runbook.md" in review["brief"]
    assert "tests/test_api.py" in review["suggested_tests"]

    (repo / "runbook.md").write_text("# Runbook updated\n")
    review_complete = build_agent_brief(
        db, repository=repo, diff_base="HEAD", hops=3, max_tokens=1000
    )
    assert "runbook.md" not in review_complete["missing_ghosts"]

    # the CLI switches to harness output when piped under CLAUDECODE=1
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    capsys.readouterr()
    assert cli_main(["brief", "EnvVar:DATABASE_URL", "--db", str(db), "--repo", str(repo)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("brief{kind,target,affected,")


def test_incremental_sync_preserves_vectors_osv_and_skips_clean_tree(tmp_path: Path):
    repo, db = _make_repo(tmp_path)
    # seed one embedding and one OSV record, then check sync keeps them
    graph = read_graph(db)
    sym_id = next(nid for nid, n in graph.nodes.items() if n.label == "Symbol")
    graph.nodes[sym_id].properties["embedding"] = [0.25, 0.5, 0.75, 0.0]
    graph.metadata["embedding"] = {"dimensions": 4, "symbols": 1}
    pkg = graph.add_node(
        "Package",
        "PyPI:fastapi@0.100.0|.",
        name="fastapi",
        version="0.100.0",
        ecosystem="PyPI",
        scope="",
    )
    vuln = graph.add_node("Vulnerability", "GHSA-test-0001", name="GHSA-test-0001", severity="HIGH")
    graph.add_edge(vuln, "AFFECTS", pkg)
    graph.metadata["osv"] = {"complete": True, "scanned_packages": 1}
    write_graph(graph, db)

    clean_res = sync_repository(db, repo)
    assert clean_res["status"] == "up_to_date"
    assert clean_res["changed_files"] == 0

    # one edited file; the embeddings and OSV data have to carry over
    (repo / "api.py").write_text(
        (repo / "api.py").read_text()
        + "\n@app.post('/refunds')\ndef create_refund():\n    return {}\n"
    )
    synced = sync_repository(db, repo)
    assert synced["status"] == "synced"
    assert synced["carried_vectors"] >= 1
    assert synced["reused_history"] is True
    assert synced["reused_osv"] is True

    updated = read_graph(db)
    assert "Endpoint:POST /refunds" in updated.nodes
    assert "Vulnerability:GHSA-test-0001" in updated.nodes
    assert any(n.label == "Symbol" and "embedding" in n.properties for n in updated.nodes.values())


def test_install_agent_skill_writes_valid_skill_files(tmp_path: Path):
    repo, _ = _make_repo(tmp_path)
    paths = install_agent_skill(repo, target="all")
    assert len(paths) == 3
    assert all(p.is_file() and "Before editing" in p.read_text() for p in paths)


def test_agent_brief_handles_new_paths_generic_words_and_parallel_tests(tmp_path: Path):
    repo = tmp_path / "poly"
    (repo / "plugins/worksearch/tests").mkdir(parents=True)
    (repo / "unrelated").mkdir(parents=True)
    (repo / "plugins/worksearch/code.py").write_text(
        "def process_facet(items):\n    return len(items)\n"
    )
    # Parallel test without static import edge (e.g. dynamic plugin loader)
    (repo / "plugins/worksearch/tests/test_worksearch.py").write_text(
        "def test_facet():\n    assert True\n"
    )
    # Unrelated file defining a generic `length` helper that must not pollute multi-entity brief
    (repo / "unrelated/calendar.py").write_text("def length(x):\n    return len(x)\n")
    import subprocess

    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    from blastradius.pipeline import build_graph

    db = tmp_path / "poly.rl"
    write_graph(build_graph(repo, history=False), db)

    res = build_agent_brief(
        db,
        repository=repo,
        entities=[
            "plugins/worksearch/code.py",
            "plugins/worksearch/new_helper.py",
            "length",
        ],
        max_tokens=1000,
    )
    assert (
        "New/unindexed target path(s) (not in HEAD): plugins/worksearch/new_helper.py"
        in res["brief"]
    )
    assert "unrelated/calendar.py" not in res["brief"]
    assert "plugins/worksearch/tests/test_worksearch.py" in res["suggested_tests"]


def test_agent_brief_new_path_conventions_and_symbol_priority(tmp_path: Path):
    import subprocess

    from blastradius.pipeline import build_graph

    repo = tmp_path / "conv"
    (repo / "modules/net").mkdir(parents=True)
    (repo / "module_utils").mkdir(parents=True)
    (repo / "callers").mkdir(parents=True)
    (repo / "module_utils/common.py").write_text("class BaseParam:\n    pass\n")
    (repo / "modules/net/static_route.py").write_text(
        "from module_utils.common import BaseParam\n\n"
        "def helper_a():\n    return 1\n\ndef target_fn():\n    return 2\n"
    )
    (repo / "callers/a_caller.py").write_text(
        "from modules.net.static_route import helper_a\n\ndef use_a():\n    return helper_a()\n"
    )
    (repo / "callers/z_caller.py").write_text(
        "from modules.net.static_route import target_fn\n\n"
        "def use_target():\n    return target_fn()\n"
    )
    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    db = tmp_path / "conv.rl"
    write_graph(build_graph(repo, history=False), db)

    new_res = build_agent_brief(db, repository=repo, entities=["modules/net/message_route.py"])
    assert "modules/net/static_route.py" in new_res["brief"]
    assert "module_utils/common.py" in new_res["brief"]

    prio_res = build_agent_brief(
        db, repository=repo, entities=["modules/net/static_route.py", "target_fn"]
    )
    assert prio_res["affected_paths"][0] == "callers/z_caller.py"

    # a bare symbol name should still get seeds and a slice
    sym_only = build_agent_brief(db, repository=repo, entities=["target_fn"])
    assert "Seeds: modules/net/static_route.py" in sym_only["brief"]
    assert "## Seed Outline" in sym_only["brief"]
    assert "decl(target_fn)" in sym_only["brief"]

    go_repo = tmp_path / "gorepo"
    (go_repo / "scanner").mkdir(parents=True)
    (go_repo / "go.mod").write_text("module example.com/gorepo\n\ngo 1.22\n")
    (go_repo / "scanner/utils.go").write_text(
        "package scanner\n\n"
        'func isRunningKernel(name string) bool {\n\treturn name == "kernel"\n}\n'
    )
    (go_repo / "scanner/redhat.go").write_text(
        "package scanner\n\nfunc checkHost(pkg string) bool {\n\treturn isRunningKernel(pkg)\n}\n"
    )
    (go_repo / "scanner/utils_test.go").write_text(
        'package scanner\n\nfunc TestKernel() {\n\t_ = isRunningKernel("kernel")\n}\n'
    )
    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        subprocess.run(["git", "-C", str(go_repo), *args], check=True, capture_output=True)
    go_db = tmp_path / "go.rl"
    write_graph(build_graph(go_repo, history=False), go_db)
    go_brief = build_agent_brief(go_db, repository=go_repo, entities=["isRunningKernel"])
    assert "Seeds: scanner/utils.go" in go_brief["brief"]
    assert "scanner/redhat.go" in go_brief["affected_paths"]
    assert "scanner/utils_test.go" in go_brief["suggested_tests"]


def test_bidirectional_deps_slice_reservation_and_diff_hazards(
    tmp_path: Path,
):
    from blastradius.pipeline import build_graph

    repo = tmp_path / "v8repo"
    (repo / "packages/shared/lib/api").mkdir(parents=True)
    (repo / "core/artwork").mkdir(parents=True)
    (repo / "cmd").mkdir(parents=True)
    (repo / "server").mkdir(parents=True)
    (repo / "lib/events").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "go.mod").write_text("module example.com/v8\n\ngo 1.22\n")
    (repo / "go.sum").write_text("example.com/dep v1.0.0 h1:abc=\n")
    (repo / "core/artwork/reader_resized.go").write_text(
        "package artwork\n\nfunc newResizedReader(id string) string {\n\treturn id\n}\n"
    )
    (repo / "core/artwork/artwork.go").write_text(
        "package artwork\n\nfunc GetArtwork(id string) string {\n\treturn newResizedReader(id)\n}\n"
    )
    (repo / "cmd/wire_gen.go").write_text(
        'package cmd\n\nimport "example.com/v8/core/artwork"\n\n'
        'func initWire() string { return artwork.GetArtwork("x") }\n'
    )
    (repo / "server/public_endpoints.go").write_text(
        'package server\n\nimport "example.com/v8/core/artwork"\n\n'
        'func ServeArtwork() string { return artwork.GetArtwork("x") }\n'
    )
    (repo / "lib/events/auditlog.go").write_text("package events\n\nfunc Emit() {}\n")
    (repo / "packages/shared/lib/api/payments.ts").write_text(
        "export function createBitcoinPayment(amount: number) {\n  return amount * 2;\n}\n"
    )
    (repo / "keyutils.py").write_text(
        "class KeyInfo:\n"
        "    def text(self) -> str:\n"
        "        return 'a'\n\n"
        "    def to_int(self) -> int:\n"
        "        return 65\n"
    )
    # Add 25 callers of keyutils so Affected Code Paths would starve slices without reservation
    for idx in range(25):
        (repo / f"caller_{idx:02d}.py").write_text(
            f"import keyutils\ndef c_{idx}():\n    return keyutils.KeyInfo().text()\n"
        )
    (repo / "tests/test_keyutils.py").write_text(
        "from keyutils import KeyInfo\ndef test_to_int():\n    assert KeyInfo().to_int() == 65\n"
    )

    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        _git(repo, *args)

    db = tmp_path / "v8.rl"
    write_graph(build_graph(repo, history=False), db)

    art_brief = build_agent_brief(
        db,
        repository=repo,
        entities=["core/artwork/artwork.go"],
        query="GetArtwork",
    )
    assert "core/artwork/reader_resized.go" in art_brief["outbound_paths"]
    assert "core/artwork/reader_resized.go" in art_brief["brief"]
    assert art_brief["affected_paths"].index("server/public_endpoints.go") < art_brief[
        "affected_paths"
    ].index("cmd/wire_gen.go")
    assert art_brief["stats"]["slices_included"] >= 1

    q_seeded = build_agent_brief(
        db, repository=repo, entities=["core/artwork/artwork.go"], query="GetArtwork resized"
    )
    assert "core/artwork/reader_resized.go" in q_seeded["changed_files"]

    dir_brief = build_agent_brief(db, repository=repo, entities=["core/artwork"])
    assert "New/unindexed target path" not in dir_brief["brief"]
    assert "core/artwork/artwork.go" in dir_brief["brief"]

    alias_brief = build_agent_brief(
        db, repository=repo, entities=["@proton/shared/lib/api/payments:createBitcoinPayment"]
    )
    assert "New/unindexed target path" not in alias_brief["brief"]
    assert "packages/shared/lib/api/payments.ts" in alias_brief["brief"]

    heavy = build_agent_brief(
        db,
        repository=repo,
        entities=["keyutils.py"],
        query="KeyInfo.to_int",
        max_tokens=1200,
    )
    assert heavy["stats"]["slices_included"] >= 1
    assert "def to_int" in heavy["brief"]

    subpkg = build_agent_brief(db, repository=repo, entities=["lib/auditd"])
    assert "New/unindexed target path(s) (not in HEAD): lib/auditd" in subpkg["brief"]
    assert "lib/events/auditlog.go" in subpkg["brief"]

    (repo / "keyutils.py").write_text(
        "class KeyInfo:\n    def text(self) -> str:\n        return 'a'\n"
    )
    (repo / "go.mod").write_text("module example.com/v8\n\ngo 1.22\n// edited\n")
    (repo / "core/artwork/linux_only.go").write_text(
        "//go:build linux\npackage artwork\n\nfunc linuxHelper() {}\n"
    )
    diff_check = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1400)
    assert "keyutils.py:to_int" in diff_check["broken_symbols"]
    assert "REMOVED symbol `to_int`" in diff_check["brief"]
    assert "tests/test_keyutils.py" in diff_check["brief"]
    assert "go.sum" in diff_check["brief"]
    assert "Build-tagged Go file `core/artwork/linux_only.go`" in diff_check["brief"]


def test_commonjs_monorepo_seed_isolation_and_scoped_hazards(
    tmp_path: Path,
):
    from blastradius.commits import add_commit_history
    from blastradius.history import add_cochange_edges
    from blastradius.indexer import index_repository
    from blastradius.pipeline import build_graph

    repo = tmp_path / "v9repo"
    (repo / "public/language/ar/admin/manage").mkdir(parents=True)
    (repo / "public/src/client/groups").mkdir(parents=True)
    (repo / "src/groups").mkdir(parents=True)
    (repo / "src/user").mkdir(parents=True)
    (repo / "src/socket.io/user").mkdir(parents=True)
    (repo / "packages/shared/src/lib").mkdir(parents=True)
    (repo / "applications/mail/src").mkdir(parents=True)
    (repo / "modules").mkdir(parents=True)
    (repo / "parsing").mkdir(parents=True)
    (repo / "config").mkdir(parents=True)
    (repo / "nxos").mkdir(parents=True)
    (repo / "ios").mkdir(parents=True)
    (repo / "internal/oci").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "public/language/ar/admin/manage/users.json").write_text('{"delete": "x"}\n')
    (repo / "public/src/client/groups/details.js").write_text(
        "function removeCover() { return false; }\n"
    )
    (repo / "src/groups/cover.js").write_text(
        "const Cover = module.exports;\n"
        "Cover.removeCover = async function (data) {\n  return Boolean(data);\n};\n"
    )
    (repo / "src/user/picture.js").write_text(
        "module.exports = function (User) {\n"
        "  User.removeProfileImage = async function (uid) {\n    return uid;\n  };\n"
        "};\n"
    )
    (repo / "src/user/delete.js").write_text(
        "module.exports = function (User) {\n"
        "  User.deleteAccount = async function (uid) {\n    return uid;\n  };\n"
        "};\n"
    )
    (repo / "src/user/index.js").write_text(
        "const User = module.exports;\nrequire('./picture')(User);\nrequire('./delete')(User);\n"
    )
    (repo / "src/socket.io/user/picture.js").write_text(
        "const user = require('../../user');\n"
        "const SocketPicture = module.exports;\n"
        "SocketPicture.removeUploadedPicture = async function (socket, data) {\n"
        "  return await user.removeProfileImage(data.uid);\n"
        "};\n"
    )
    (repo / "src/socket.io/user/profile.js").write_text(
        "const SocketProfile = module.exports;\n"
        "SocketProfile.changePicture = async function (socket, data) { return data; };\n"
    )

    (repo / "packages/shared/package.json").write_text(
        json.dumps(
            {
                "name": "@proton/shared",
                "exports": {"./lib/*": "./dist/lib/*"},
            }
        )
    )
    (repo / "packages/shared/src/lib/helpers.ts").write_text(
        "export const normalizeElement = (id: string) => id.trim();\n"
    )
    (repo / "applications/mail/src/app.ts").write_text(
        "import { normalizeElement } from '@proton/shared/lib/helpers';\n"
        "export function runMail(id: string) { return normalizeElement(id); }\n"
    )

    for filler in ("aix", "darwin", "freebsd", "linux", "netbsd", "openbsd"):
        (repo / f"modules/{filler}.py").write_text(f"def collect_{filler}():\n    return []\n")
    (repo / "modules/mount_facts.py").write_text("def parse_fstab():\n    return ['/']\n")

    (repo / "parsing/convert_bool.py").write_text(
        "def boolean(value):\n    return str(value).lower() in {'1', 'true', 'yes'}\n"
    )
    long_doc = "\n".join(
        [f"    Docstring line {i}: configuration type coercion details." for i in range(80)]
    )
    long_code_line = (
        "    coerced_flag = boolean(value) if value_type in ('bool', 'boolean') "
        "else str(value)  # verbatim_tail_marker_beyond_140_columns_must_remain_intact"
    )
    assert len(long_code_line) > 145
    (repo / "config/manager.py").write_text(
        "from parsing.convert_bool import boolean\n\n"
        "def zzz_unused():\n    return 0\n\n"
        f'def ensure_type(value, value_type):\n    """Coerce config value.\n{long_doc}\n    """\n'
        f"{long_code_line}\n    return coerced_flag\n"
    )
    (repo / "config/caller.py").write_text(
        "from config.manager import ensure_type\n\n"
        "def load_cfg(v):\n    return ensure_type(v, 'bool')\n"
    )
    (repo / "tests/test_manager.py").write_text(
        "from config.manager import ensure_type\n\n"
        "def test_ensure_type_bool():\n    assert ensure_type('yes', 'bool') is True\n"
    )

    (repo / "nxos/interfaces.py").write_text(
        "class Nxos:\n    def set_commands(self):\n        return 1\n"
    )
    (repo / "ios/interfaces.py").write_text(
        "class Ios:\n    def set_commands(self):\n        return 2\n"
        "    def apply(self):\n        return self.set_commands()\n"
    )
    (repo / "go.mod").write_text("module example.com/v9\n\ngo 1.22\n")
    (repo / "internal/oci/file.go").write_text("package oci\n\ntype StoreOptions struct{}\n")
    (repo / "config/flipt.schema.json").write_text('{"type": "object"}\n')
    (repo / "config/flipt.schema.cue").write_text("#Flipt: {}\n")
    # AppleDouble noise file that must be ignored
    (repo / "._02 Invisible.mp3").write_text("appledouble-junk\n")

    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        _git(repo, *args)

    g = build_graph(repo, history=True)
    assert "File:._02 Invisible.mp3" not in g.nodes
    g_standalone = index_repository(repo)
    add_cochange_edges(g_standalone, repo, max_commits=200)
    add_commit_history(g_standalone, repo, max_commits=200)
    assert g.metadata["commit_provenance"] == g_standalone.metadata["commit_provenance"]

    db = tmp_path / "v9.rl"
    write_graph(g, db)

    nbb = build_agent_brief(
        db,
        repository=repo,
        entities=[
            "src/groups/cover.js",
            "src/socket.io/user/picture.js",
            "src/socket.io/user/profile.js",
            "src/user/delete.js",
            "src/user/picture.js",
        ],
        query="removeCover removeUploadedPicture removeProfileImage user delete picture",
        max_tokens=2200,
    )
    assert "public/language/ar/admin/manage/users.json" not in nbb["changed_files"]
    assert "removeCover(" in nbb["brief"]
    assert "removeProfileImage(" in nbb["brief"]
    assert "removeUploadedPicture(" in nbb["brief"]

    mail = build_agent_brief(
        db,
        repository=repo,
        entities=["packages/shared/src/lib/helpers.ts"],
        query="normalizeElement",
    )
    assert "applications/mail/src/app.ts" in mail["affected_paths"]

    dir_b = build_agent_brief(
        db,
        repository=repo,
        entities=["modules"],
        query="mount_facts parse_fstab",
    )
    assert "modules/mount_facts.py" in dir_b["changed_files"]

    mgr = build_agent_brief(
        db,
        repository=repo,
        entities=["config/manager.py"],
        query="ensure_type",
        max_tokens=2000,
    )
    assert mgr["outbound_paths"][0] == "parsing/convert_bool.py"
    assert "docstring lines omitted" in mgr["brief"]
    assert "verbatim_tail_marker_beyond_140_columns_must_remain_intact" in mgr["brief"]

    empty_ok = build_agent_brief(db, repository=repo, allow_empty=True, max_tokens=800)
    assert empty_ok["stats"]["brief_tokens"] <= 800

    # verify_diff should ignore the unrelated set_commands and the Go package move,
    #    and still catch the signature drift, the schema pair, and the test symbol
    (repo / "nxos/interfaces.py").write_text(
        "class Nxos:\n    def apply(self):\n        return 1\n"
    )
    (repo / "internal/oci/file.go").write_text("package oci\n")
    (repo / "internal/oci/options.go").write_text("package oci\n\ntype StoreOptions struct{}\n")
    (repo / "config/manager.py").write_text(
        "from parsing.convert_bool import boolean\n\n"
        "def ensure_type(value, value_type, strict_mode):\n"
        "    return boolean(value) if strict_mode else value\n"
    )
    (repo / "config/flipt.schema.json").write_text(
        '{"type": "object", "additionalProperties": false}\n'
    )

    vd = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert "nxos/interfaces.py:set_commands" not in vd["broken_symbols"]
    assert "internal/oci/file.go:StoreOptions" not in vd["broken_symbols"]
    assert "Gate: ACTION REQUIRED" in vd["brief"]
    assert "SIGNATURE DRIFT: `ensure_type`" in vd["brief"]
    assert "Paired schema `config/flipt.schema.cue`" in vd["brief"]
    assert "tests/test_manager.py::test_ensure_type_bool" in vd["brief"]


def test_code_first_whole_file_extends_jsx_and_zero_harm_gate(
    tmp_path: Path,
):
    from blastradius.pipeline import build_graph

    repo = tmp_path / "v10repo"
    (repo / "logic").mkdir(parents=True)
    (repo / "hooks").mkdir()
    (repo / "containers/tests").mkdir(parents=True)
    (repo / "marc").mkdir()

    (repo / "logic/helpers.ts").write_text(
        "export function queryElements(id: string) {\n  return [id];\n}\n"
    )
    (repo / "logic/elementsActions.ts").write_text(
        "import { queryElements } from './helpers';\n\n"
        "export const load = createAsyncThunk('elements/load', async (id: string) => {\n"
        "  return queryElements(id);\n"
        "});\n"
        "export const retry = createAction('elements/retry');\n"
    )
    (repo / "hooks/useElements.tsx").write_text(
        "import { load } from '../logic/elementsActions';\n\n"
        "export function SearchResultTile() {\n  return null;\n}\n\n"
        "export function useElements(id: string) {\n  return load(id);\n}\n"
    )
    (repo / "containers/MailboxContainer.tsx").write_text(
        "import { useElements, SearchResultTile } from '../hooks/useElements';\n\n"
        "export function MailboxContainer() {\n"
        "  useElements('1');\n"
        "  return <SearchResultTile />;\n"
        "}\n"
    )
    # 3 hops away from elementsActions.ts (elementsActions <- useElements <- MailboxContainer)
    (repo / "containers/tests/Mailbox.retries.test.tsx").write_text(
        "import { MailboxContainer } from '../MailboxContainer';\n"
        "test('retries', () => { expect(MailboxContainer).toBeTruthy(); });\n"
    )

    # large file, so the skeleton path with gap markers gets exercised
    big_lines = ["import os", "import sys", ""]
    for idx in range(12):
        big_lines.append(f"def helper_{idx:02d}(x):")
        for k in range(14):
            big_lines.append(f"    v_{k} = x + {idx} + {k}")
        big_lines.append("    return v_0\n")
    big_lines.extend(
        [
            "def target_operation(payload):",
            "    return os.path.basename(str(payload))",
        ]
    )
    (repo / "marc/big_engine.py").write_text("\n".join(big_lines) + "\n")

    # class inheritance, plus go.mod and go.sum for the zero-harm gate
    (repo / "marc/marc_base.py").write_text(
        "class DataField:\n    def base_tag(self):\n        return '000'\n"
    )
    (repo / "marc/marc_binary.py").write_text(
        "from marc.marc_base import DataField\n\n"
        "class BinaryDataField(DataField):\n"
        "    def get_subfield_values(self):\n"
        "        return ['a']\n"
    )
    (repo / "marc/parse.py").write_text(
        "from marc.marc_binary import BinaryDataField\n\n"
        "def run_parse():\n"
        "    return BinaryDataField().get_subfield_values()\n"
    )
    (repo / "go.mod").write_text("module example.com/v10\n\ngo 1.22\n")
    (repo / "go.sum").write_text("example.com/dep v1.0.0 h1:xyz=\n")

    for args in (
        ["init", "-q"],
        ["config", "user.name", "T"],
        ["config", "user.email", "t@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "init"],
    ):
        _git(repo, *args)

    g = build_graph(repo, history=False)
    assert any(e.type == "EXTENDS" for e in g.edges)
    assert any(
        e.type == "CALLS" and "SearchResultTile" in str(e.properties.get("evidence", ""))
        for e in g.edges
    )

    db = tmp_path / "v10.rl"
    write_graph(g, db)

    session_cache: dict[str, tuple[str, list[tuple[int, int]]]] = {}
    for budget in (220, 600, 1400, 4200):
        b = build_agent_brief(
            db,
            repository=repo,
            entities=["logic/elementsActions.ts", "hooks/useElements.tsx"],
            query="load SearchResultTile get_uncreated_helper",
            max_tokens=budget,
        )
        assert b["stats"]["brief_tokens"] <= budget
        assert b["brief"].count("```") % 2 == 0, f"Unclosed code fence at budget={budget}"

    b1 = build_agent_brief(
        db,
        repository=repo,
        entities=["logic/elementsActions.ts", "hooks/useElements.tsx"],
        query="load SearchResultTile get_uncreated_helper",
        max_tokens=4200,
        session_cache=session_cache,
    )
    assert "COMPLETE FILE; do not re-read" in b1["brief"]
    assert "`get_uncreated_helper`" in b1["brief"]
    assert "containers/tests/Mailbox.retries.test.tsx" in b1["suggested_tests"]
    assert "logic/helpers.ts" in b1["outbound_paths"]
    assert "containers/MailboxContainer.tsx" in b1["affected_paths"]

    b2 = build_agent_brief(
        db,
        repository=repo,
        entities=["logic/elementsActions.ts", "marc/big_engine.py:target_operation"],
        max_tokens=4200,
        session_cache=session_cache,
    )
    assert "complete file already shown earlier in session" in b2["brief"]
    assert "import os" in b2["brief"]
    assert "[gap L" in b2["brief"]
    assert "def target_operation" in b2["brief"]
    assert b2["brief"].count("```") % 2 == 0

    # hoisting a method into the base class is a safe change,
    #    and the offline go.mod edit should not block either
    (repo / "marc/marc_base.py").write_text(
        "class DataField:\n"
        "    def base_tag(self):\n        return '000'\n"
        "    def get_subfield_values(self):\n        return ['a']\n"
    )
    (repo / "marc/marc_binary.py").write_text(
        "from marc.marc_base import DataField\n\n"
        "class BinaryDataField(DataField):\n"
        "    def binary_only(self):\n        return True\n"
    )
    (repo / "go.mod").write_text(
        "module example.com/v10\n\ngo 1.22\nreplace example.com/dep => ./third_party/dep\n"
    )
    vd_clean = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1400)
    assert vd_clean["broken_symbols"] == []
    assert "Gate: CLEAN (0 blocking hazards)" in vd_clean["brief"]
    assert "do not revert it" in vd_clean["brief"]


def test_diff_gate_ignores_deleted_callers_and_unrelated_sibling_methods(tmp_path: Path) -> None:
    from blastradius.pipeline import build_graph

    repo = tmp_path / "frontend_refactor"
    (repo / "ui").mkdir(parents=True)
    (repo / "sdk").mkdir(parents=True)
    (repo / "ui/Reviews.styled.ts").write_text("export const AskAIButton = () => 'btn';\n")
    (repo / "ui/Reviews.tsx").write_text(
        "import { AskAIButton } from './Reviews.styled';\n"
        "export function Reviews() { return AskAIButton(); }\n"
    )
    (repo / "sdk/CancelablePromise.ts").write_text(
        "export class CancelablePromise {\n"
        "  finally(cb: () => void) { cb(); }\n"
        "  cancel() { return true; }\n"
        "}\n"
    )
    (repo / "sdk/helper.ts").write_text("export function fetchWidget() { return 1; }\n")
    (repo / "sdk/consumer.ts").write_text(
        "import { fetchWidget } from './helper';\nexport const run = () => fetchWidget();\n"
    )
    for args in (
        ("init", "-q"),
        ("config", "user.email", "test@example.com"),
        ("config", "user.name", "Test"),
        ("add", "."),
        ("commit", "-q", "-m", "initial"),
    ):
        _git(repo, *args)
    g = build_graph(repo, history=False)
    db = tmp_path / "refactor.rl"
    write_graph(g, db)

    # Deleting both component and styled file, plus replacing CancelablePromise with an unrelated
    # sibling that uses reader.cancel() and try/finally, should not trigger REMOVED_SYMBOL.
    (repo / "ui/Reviews.styled.ts").unlink()
    (repo / "ui/Reviews.tsx").unlink()
    (repo / "sdk/CancelablePromise.ts").unlink()
    (repo / "sdk/serverSentEvents.gen.ts").write_text(
        "export async function stream(reader: { cancel: () => void }) {\n"
        "  try { reader.cancel(); } finally { /* done */ }\n"
        "}\n"
    )
    clean = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert clean["broken_symbols"] == []
    assert "Gate: CLEAN (0 blocking hazards)" in clean["brief"]

    # Removing a symbol that a surviving importer still calls must still trigger ACTION REQUIRED.
    (repo / "sdk/helper.ts").write_text("export function otherHelper() { return 2; }\n")
    broken = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert "sdk/helper.ts:fetchWidget" in broken["broken_symbols"]
    assert "Gate: ACTION REQUIRED" in broken["brief"]


def test_diff_gate_does_not_cross_match_rust_crate_test_stems(tmp_path: Path) -> None:
    from blastradius.pipeline import build_graph

    repo = tmp_path / "rust_workspace"
    (repo / "rust/frontend/src").mkdir(parents=True)
    (repo / "rust/sysdb/src").mkdir(parents=True)
    (repo / "rust/frontend/src/server.rs").write_text(
        "pub async fn get_collection_by_crn() {}\npub async fn get_collection() {}\n"
    )
    (repo / "rust/sysdb/src/test_sysdb.rs").write_text("pub async fn get_collection_by_crn() {}\n")
    for args in (
        ("init", "-q"),
        ("config", "user.email", "test@example.com"),
        ("config", "user.name", "Test"),
        ("add", "."),
        ("commit", "-q", "-m", "initial"),
    ):
        _git(repo, *args)
    g = build_graph(repo, history=False)
    db = tmp_path / "rust_ws.rl"
    write_graph(g, db)

    (repo / "rust/frontend/src/server.rs").write_text("pub async fn get_collection() {}\n")
    res = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert res["broken_symbols"] == []
    assert "Gate: CLEAN (0 blocking hazards)" in res["brief"]


def test_diff_gate_skips_go_cross_package_same_name_method_collision(tmp_path: Path) -> None:
    from blastradius.pipeline import build_graph

    repo = tmp_path / "go_workspace"
    (repo / "internal/service").mkdir(parents=True)
    (repo / "internal/admin").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    (repo / "internal/service/system.go").write_text(
        "package service\n"
        "type SystemService struct{}\n"
        "func (s *SystemService) ListVars() []string { return nil }\n"
        "func (s *SystemService) Keep() {}\n"
    )
    (repo / "internal/admin/service.go").write_text(
        "package admin\n"
        "type AdminService struct{}\n"
        "func (s *AdminService) ListVars() []string { return nil }\n"
    )
    (repo / "internal/admin/handler.go").write_text(
        "package admin\n"
        'import "example.com/app/internal/service"\n'
        "var _ = service.SystemService{}\n"
        "type Handler struct { service *AdminService }\n"
        "func (h *Handler) Handle() { _ = h.service.ListVars() }\n"
    )
    for args in (
        ("init", "-q"),
        ("config", "user.email", "test@example.com"),
        ("config", "user.name", "Test"),
        ("add", "."),
        ("commit", "-q", "-m", "initial"),
    ):
        _git(repo, *args)
    g = build_graph(repo, history=False)
    db = tmp_path / "go_ws.rl"
    write_graph(g, db)

    (repo / "internal/service/system.go").write_text(
        "package service\ntype SystemService struct{}\nfunc (s *SystemService) Keep() {}\n"
    )
    res = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert res["broken_symbols"] == []
    assert "Gate: CLEAN (0 blocking hazards)" in res["brief"]


def test_diff_gate_skips_python_sibling_file_defining_same_method_name(tmp_path: Path) -> None:
    from blastradius.pipeline import build_graph

    repo = tmp_path / "py_sibling"
    (repo / "auth").mkdir(parents=True)
    (repo / "auth/__init__.py").write_text(
        "AUTH_HEADER = 'Authorization'\ndef delete_gateway_permission():\n    return True\n"
    )
    (repo / "auth/sqlalchemy_store.py").write_text(
        "from auth import AUTH_HEADER\n"
        "class SqlAlchemyStore:\n"
        "    def delete_gateway_permission(self):\n"
        "        return AUTH_HEADER\n"
    )
    for args in (
        ("init", "-q"),
        ("config", "user.email", "test@example.com"),
        ("config", "user.name", "Test"),
        ("add", "."),
        ("commit", "-q", "-m", "initial"),
    ):
        _git(repo, *args)
    g = build_graph(repo, history=False)
    db = tmp_path / "py_sibling.rl"
    write_graph(g, db)

    (repo / "auth/__init__.py").write_text("AUTH_HEADER = 'Authorization'\n")
    res = build_agent_brief(db, repository=repo, diff_base="HEAD", max_tokens=1600)
    assert res["broken_symbols"] == []
    assert "Gate: CLEAN (0 blocking hazards)" in res["brief"]
