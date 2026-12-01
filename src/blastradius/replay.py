"""Offline replay runner for upstream commits and the bundled checkout fixture.

Each replay builds or copies a baseline `.rl` store into a temporary directory,
applies the backend-only edit (expected ACTION_REQUIRED), then the paired backend
and caller edit (expected CLEAN), and verifies the baseline `.rl` file is
byte-for-byte unchanged.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from .pipeline import build_graph
from .store import write_graph
from .transactional_diff import format_transactional_diff_markdown, transactional_diff

CASE_ORDER = ("r1", "r2", "r3", "checkout")

# Residual findings a paired replay is expected to keep. R3's paired commit leaves the live,
# unfixed L1 caller `backend/locustperf.py` at the pinned upstream revision. Any other paired
# finding, a missing or different residual, or a paired run that is not ACTION_REQUIRED is a
# mismatch and fails the aggregate.
EXPECTED_PAIRED_RESIDUALS: dict[str, frozenset[str]] = {
    "r3": frozenset({"backend/locustperf.py"}),
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _run_checkout_replay(root: Path) -> dict[str, Any]:
    fixture = root / "examples" / "checkout"
    if not fixture.is_dir():
        raise ValueError(f"Bundled checkout fixture not found: {fixture}")

    orig_main = (fixture / "api" / "main.py").read_text(encoding="utf-8")
    orig_client = (fixture / "web" / "checkout.ts").read_text(encoding="utf-8")
    moved_main = orig_main.replace('"/checkout"', '"/orders/checkout"')
    moved_client = orig_client.replace("'/checkout'", "'/orders/checkout'")

    with tempfile.TemporaryDirectory(prefix="blastradius-replay-checkout-") as tmp:
        tmp_path = Path(tmp)
        baseline_db = tmp_path / "checkout-baseline.rl"
        graph = build_graph(
            fixture, max_commits=10, history=False, scan_cves=False, embeddings=False
        )
        write_graph(graph, baseline_db)
        sha_before = hashlib.sha256(baseline_db.read_bytes()).hexdigest()

        backend_only = transactional_diff(
            baseline_db,
            fixture,
            overlay_files={"api/main.py": moved_main},
        )
        sha_mid = hashlib.sha256(baseline_db.read_bytes()).hexdigest()

        paired = transactional_diff(
            baseline_db,
            fixture,
            overlay_files={
                "api/main.py": moved_main,
                "web/checkout.ts": moved_client,
            },
        )
        sha_after = hashlib.sha256(baseline_db.read_bytes()).hexdigest()

    return {
        "case": "checkout",
        "title": (
            "Bundled FastAPI + TypeScript checkout fixture "
            "(`POST /checkout` -> `POST /orders/checkout`)"
        ),
        "repository": "examples/checkout",
        "parent_commit": "local-fixture",
        "commit": "local-overlay",
        "backend_only": backend_only,
        "paired": paired,
        "baseline_sha256": sha_before,
        "baseline_unchanged": (sha_before == sha_mid == sha_after),
    }


def _load_overlay_dir(overlay_dir: Path, spec: dict[str, str | None]) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for rel_path, stored_rel in sorted(spec.items()):
        if stored_rel is None:
            out[rel_path] = None
        else:
            out[rel_path] = (overlay_dir / stored_rel).read_text(encoding="utf-8")
    return out


def _safe_extract_tar(archive: Path, dest: Path) -> None:
    dest_resolved = dest.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                continue
            target = (dest_resolved / member.name).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise ValueError(f"Unsafe path in replay archive: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    target.write_bytes(extracted.read())


def _run_committed_case(case_id: str, replays_dir: Path) -> dict[str, Any]:
    case_dir = replays_dir / case_id
    manifest_path = case_dir / "manifest.json"
    baseline_src = case_dir / "baseline.rl"
    workspace_tar = case_dir / "workspace.tar.gz"
    if not manifest_path.is_file() or not baseline_src.is_file() or not workspace_tar.is_file():
        raise ValueError(
            f"Replay bundle '{case_id}' not found under {replays_dir} "
            f"(expected manifest.json, baseline.rl, and workspace.tar.gz)"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    backend_ov = _load_overlay_dir(case_dir, manifest["backend_only_overlay"])
    paired_ov = _load_overlay_dir(case_dir, manifest["paired_overlay"])

    sha_source_before = hashlib.sha256(baseline_src.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix=f"blastradius-replay-{case_id}-") as tmp:
        tmp_path = Path(tmp)
        work_repo = tmp_path / "workspace"
        work_repo.mkdir(parents=True, exist_ok=True)
        _safe_extract_tar(workspace_tar, work_repo)

        baseline_copy = tmp_path / "baseline.rl"
        shutil.copyfile(baseline_src, baseline_copy)
        sha_before = hashlib.sha256(baseline_copy.read_bytes()).hexdigest()

        backend_only = transactional_diff(baseline_copy, work_repo, overlay_files=backend_ov)
        sha_mid = hashlib.sha256(baseline_copy.read_bytes()).hexdigest()

        paired = transactional_diff(baseline_copy, work_repo, overlay_files=paired_ov)
        sha_after = hashlib.sha256(baseline_copy.read_bytes()).hexdigest()

    sha_source_after = hashlib.sha256(baseline_src.read_bytes()).hexdigest()
    return {
        "case": case_id,
        "title": manifest["title"],
        "repository": manifest["repository"],
        "parent_commit": manifest["parent_commit"],
        "commit": manifest["commit"],
        "commit_url": manifest.get("commit_url"),
        "backend_only": backend_only,
        "paired": paired,
        "baseline_sha256": sha_before,
        "baseline_unchanged": (
            sha_before == sha_mid == sha_after == sha_source_before == sha_source_after
        ),
    }


def _paired_as_expected(case_id: str, paired: dict[str, Any]) -> bool:
    residuals = EXPECTED_PAIRED_RESIDUALS.get(case_id)
    if residuals is None:
        return paired["verdict"] == "CLEAN"
    boundaries = paired["broken_boundaries"]
    return (
        paired["verdict"] == "ACTION_REQUIRED"
        and not paired["new_cve_exposures"]
        and all(b.get("kind") == "ORPHANED_ROUTE" for b in boundaries)
        and {b.get("caller_file") for b in boundaries} == residuals
    )


def run_replay(case: str, *, replays_dir: Path | None = None) -> dict[str, Any]:
    root = _repo_root()
    rdir = (replays_dir or (root / "demos" / "replays")).resolve()
    norm = case.strip().lower()
    if norm == "all":
        cases = [_run_committed_case(cid, rdir) for cid in ("r1", "r2", "r3")]
        cases.append(_run_checkout_replay(root))
        return {
            "mode": "all",
            "cases": cases,
            "all_passed": all(
                c["backend_only"]["verdict"] == "ACTION_REQUIRED"
                and _paired_as_expected(c["case"], c["paired"])
                and c["baseline_unchanged"]
                for c in cases
            ),
        }
    if norm == "checkout":
        return _run_checkout_replay(root)
    if norm in {"r1", "r2", "r3"}:
        return _run_committed_case(norm, rdir)
    raise ValueError(f"Unknown replay case {case!r}; choose one of: r1, r2, r3, checkout, all")


def format_replay_markdown(result: dict[str, Any]) -> str:
    if result.get("mode") == "all":
        blocks = [format_replay_markdown(c).rstrip() for c in result["cases"]]
        return "\n\n" + ("\n" + "=" * 72 + "\n\n").join(blocks) + "\n"

    commit_info = (
        f"{result['repository']} ({result['parent_commit'][:7]} -> {result['commit'][:7]})"
        if result["commit"] != "local-overlay"
        else result["repository"]
    )
    lines = [
        f"=== Replay {result['case'].upper()}: {result['title']} ===",
        f"source: {commit_info}",
        "",
        "[1/2] Backend-only patch (handler edited, caller untouched):",
        format_transactional_diff_markdown(result["backend_only"]).rstrip(),
        "",
        "[2/2] Paired patch (handler + companion caller edited):",
        format_transactional_diff_markdown(result["paired"]).rstrip(),
        "",
        f"baseline unchanged: {result['baseline_unchanged']} (sha256:{result['baseline_sha256']})",
    ]
    return "\n".join(lines) + "\n"
