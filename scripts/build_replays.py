"""Build committed offline replay bundles (`demos/replays/{r1,r2,r3}`) and WASM R1 delta.

Every byte is read from pinned Git objects of `--lgb-clone` via `git ls-tree` and `git cat-file`.
The clone's worktree, index, and untracked files are never read or modified, so the script never
checks anything out and never walks the filesystem. The workspace archive is built from those
objects and the baseline is built from the extracted archive, so the shipped workspace and baseline
always describe the same tree.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

from blastradius.pipeline import build_graph
from blastradius.replay import run_replay
from blastradius.store import write_graph

ROOT = Path(__file__).resolve().parents[1]

REPLAY_CASES = [
    {
        "id": "r1",
        "title": "POST /backend_connection_configuation -> POST /backend_connection_configuration",
        "repository": "neo4j-labs/llm-graph-builder",
        "parent_commit": "4f743dd186d8c9d6145727207fcc01966e02ba87",
        "commit": "e5ca90aeb1d453459eddc7f516d92c8ecc6acf24",
        "commit_url": "https://github.com/neo4j-labs/llm-graph-builder/commit/"
        "e5ca90aeb1d453459eddc7f516d92c8ecc6acf24",
        "backend_files": ["backend/score.py"],
        "paired_files": ["backend/score.py", "frontend/src/services/ConnectAPI.ts"],
        "deleted_in_paired": [],
    },
    {
        "id": "r2",
        "title": "POST /update_similarity_graph -> POST /post_processing",
        "repository": "neo4j-labs/llm-graph-builder",
        "parent_commit": "28e6bd87be0a970214ef4b98a272aad071f42085",
        "commit": "c68de2f79c216d375358736d186187b07e19bcf7",
        "commit_url": "https://github.com/neo4j-labs/llm-graph-builder/commit/"
        "c68de2f79c216d375358736d186187b07e19bcf7",
        "backend_files": ["backend/score.py"],
        "paired_files": ["backend/score.py", "frontend/src/services/PostProcessing.ts"],
        "deleted_in_paired": ["frontend/src/services/UpdateGraph.ts"],
    },
    {
        "id": "r3",
        "title": "GET /sources_list -> POST /sources_list",
        "repository": "neo4j-labs/llm-graph-builder",
        "parent_commit": "39bb3ef552260093c78346a9478672c115afac53",
        "commit": "f056d993a2a3165d8b5e77f8533fe1c9d3dabc5b",
        "commit_url": "https://github.com/neo4j-labs/llm-graph-builder/commit/"
        "f056d993a2a3165d8b5e77f8533fe1c9d3dabc5b",
        "backend_files": ["backend/score.py"],
        "paired_files": ["backend/score.py", "frontend/src/services/GetFiles.ts"],
        "deleted_in_paired": [],
    },
]

# Directories never shipped in a workspace archive, at any depth.
WORKSPACE_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "docs",
        "notebooks",
        "experiments",
    }
)
# Curated source/config extensions a replay needs to reproduce route and caller analysis.
WORKSPACE_EXTS = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".txt",
        ".lock",
    }
)
# The only `.env` file a workspace may carry: a template. Every other `*.env` is machine-local
# configuration and is excluded, even when it is tracked upstream.
TEMPLATE_ENV_FILES = frozenset({"example.env"})
MAX_WORKSPACE_FILE_BYTES = 400_000


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=stdin,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def _require_commit(repo: Path, rev: str) -> None:
    try:
        _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"Pinned commit {rev} is not present in {repo}") from exc


def _pinned_blob(repo: Path, rev: str, rel_path: str) -> bytes | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "blob", f"{rev}:{rel_path}"],
        capture_output=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def _pinned_files(repo: Path, rev: str) -> list[tuple[str, str, int]]:
    """(path, blob oid, size) for each regular file at `rev`; symlinks and submodules excluded."""
    out = _git(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", rev)
    files: list[tuple[str, str, int]] = []
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, kind, oid, size = meta.split()
        if kind != b"blob" or mode == b"120000":
            continue
        files.append((path.decode("utf-8"), oid.decode("ascii"), int(size)))
    return files


def _read_blobs(repo: Path, oids: list[str]) -> list[bytes]:
    if not oids:
        return []
    out = _git(repo, "cat-file", "--batch", stdin=("\n".join(oids) + "\n").encode("ascii"))
    blobs: list[bytes] = []
    pos = 0
    for oid in oids:
        eol = out.index(b"\n", pos)
        header = out[pos:eol].split()
        if len(header) != 3 or header[1] != b"blob":
            raise RuntimeError(f"Object {oid} is not a readable blob: {header!r}")
        start = eol + 1
        size = int(header[2])
        blobs.append(out[start : start + size])
        pos = start + size + 1
    return blobs


def _in_workspace(path: str, size: int) -> bool:
    parts = path.split("/")
    if any(part in WORKSPACE_SKIP_DIRS for part in parts[:-1]):
        return False
    if size > MAX_WORKSPACE_FILE_BYTES:
        return False
    name = parts[-1]
    if name in TEMPLATE_ENV_FILES:
        return True
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return False
    return Path(name).suffix.lower() in WORKSPACE_EXTS


def _walk_order(path: str) -> tuple[tuple[int, str], ...]:
    """Order matching a sorted `os.walk`: a directory's files precede its subdirectories."""
    parts = path.split("/")
    return tuple((1, d) for d in parts[:-1]) + ((0, parts[-1]),)


def _pack_workspace_tar(repo: Path, rev: str, dest_tar: Path) -> None:
    members = sorted(
        ((path, oid) for path, oid, size in _pinned_files(repo, rev) if _in_workspace(path, size)),
        key=lambda member: _walk_order(member[0]),
    )
    blobs = _read_blobs(repo, [oid for _, oid in members])
    with (
        dest_tar.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=9) as gz,
        tarfile.open(fileobj=gz, mode="w") as tf,
    ):
        for (path, _), content in zip(members, blobs, strict=True):
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mtime = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(content))


def _write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lgb-clone", type=Path, required=True)
    args = ap.parse_args()

    lgb = args.lgb_clone.resolve()
    replays_root = ROOT / "demos" / "replays"
    replays_root.mkdir(parents=True, exist_ok=True)

    for spec in REPLAY_CASES:
        cid = spec["id"]
        parent, commit = spec["parent_commit"], spec["commit"]
        cdir = replays_root / cid
        cdir.mkdir(parents=True, exist_ok=True)
        _require_commit(lgb, parent)
        _require_commit(lgb, commit)

        ws_tar = cdir / "workspace.tar.gz"
        _pack_workspace_tar(lgb, parent, ws_tar)

        with tempfile.TemporaryDirectory(prefix=f"br-build-replay-{cid}-") as tmp:
            work = Path(tmp) / "ws"
            work.mkdir(parents=True, exist_ok=True)
            with tarfile.open(ws_tar, "r:gz") as tf:
                tf.extractall(work, filter="data")
            g = build_graph(work, max_commits=10, history=False, scan_cves=False, embeddings=False)
            baseline_rl = cdir / "baseline.rl"
            write_graph(g, baseline_rl)
            baseline_rl.chmod(0o644)

        # Parent-commit copies, so the before state can be read without a clone.
        for rel in sorted(set(spec["paired_files"]) | set(spec["deleted_in_paired"])):
            content = _pinned_blob(lgb, parent, rel)
            if content is not None:
                _write_bytes(cdir / "parent" / rel, content)

        backend_map: dict[str, str | None] = {}
        for rel in spec["backend_files"]:
            content = _pinned_blob(lgb, commit, rel)
            assert content is not None, f"Missing {rel} at {commit}"
            stored = f"overlays/backend_only/{rel}"
            _write_bytes(cdir / stored, content)
            backend_map[rel] = stored

        paired_map: dict[str, str | None] = {}
        for rel in spec["paired_files"]:
            content = _pinned_blob(lgb, commit, rel)
            assert content is not None, f"Missing {rel} at {commit}"
            stored = f"overlays/paired/{rel}"
            _write_bytes(cdir / stored, content)
            paired_map[rel] = stored
        for rel in spec["deleted_in_paired"]:
            paired_map[rel] = None

        manifest = {
            "id": cid,
            "title": spec["title"],
            "repository": spec["repository"],
            "license": "Apache-2.0 (see demos/licenses/llm-graph-builder-LICENSE)",
            "parent_commit": parent,
            "commit": commit,
            "commit_url": spec["commit_url"],
            "backend_only_overlay": backend_map,
            "paired_overlay": paired_map,
        }
        (cdir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(
            f"Built {cid}: baseline.rl={baseline_rl.stat().st_size}B, "
            f"workspace.tar.gz={ws_tar.stat().st_size}B"
        )

    r1_res = run_replay("r1", replays_dir=replays_root)
    brk = r1_res["backend_only"]["broken_boundaries"][0]
    r1_wasm_delta = {
        "case": "r1",
        "repository": r1_res["repository"],
        "parent_commit": r1_res["parent_commit"],
        "commit": r1_res["commit"],
        "commit_url": r1_res["commit_url"],
        "caller_file": brk["caller_file"],
        "caller_line": brk["caller_line"],
        "caller_symbol": brk["caller_symbol"],
        "handler_file": brk["handler_file"],
        "previous_handler_line": brk["previous_handler_line"],
        "replacement_handler_line": brk["replacement_handler_line"],
        "old_route": brk["old_route"],
        "new_route": brk["replacement_route"],
        "next_step": brk["next_step"],
    }
    out_delta = ROOT / "web" / "public" / "seeds" / "r1.delta.json"
    out_delta.parent.mkdir(parents=True, exist_ok=True)
    out_delta.write_text(
        json.dumps(r1_wasm_delta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Exported Studio WASM R1 delta: {out_delta}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
