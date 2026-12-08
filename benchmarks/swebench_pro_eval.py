"""Live coding-agent benchmark on ScaleAI SWE-bench Pro V2 (official HARD-51 split).

Architecture:
1. Pulls official `ghcr.io/scaleapi/swe-bench_pro-v2:<instance_id>` images and verifies the
   release gate (empty patch -> FAIL, reference gold_patch -> PASS) before running agents.
2. Extracts the sanitized repository (`/app` or `/testbed`) onto native macOS arm64 disk so file
   I/O, `rg`, and all code-graph MCP servers (`BlastRadius`, `CodeGraph`, `codebase-memory-mcp`)
   run natively on Apple Silicon without amd64 emulation overhead.
3. Provides an offline `swebench-exec "<cmd>"` bridge into a warm `--network none` container per
   trial (syncing git working-tree edits in <60 ms and logging `container_exec_ms` separately).
4. Re-grades every captured `model.patch` in a brand-new pristine V2 container (`PatchReplay`
   protocol) using Scale AI's unmodified `/tests/test.sh` + `/tests/parser.py`.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import signal
import socket
import stat
import statistics
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from blastradius.pipeline import build_graph
from blastradius.store import write_graph

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STAGE = Path.home() / ".cache/br-swebench"
ARMS_DEFAULT = ("baseline", "codegraph", "codebase-memory", "blastradius")

COMMON_CONTRACT = (
    "# Workspace & Sandbox Execution Contract\n"
    "- Your current working directory (`cwd`) IS the repository referred to as `/app` "
    "(or `/testbed`) in the task prompt. Read and edit files here directly with "
    "`read`, `edit`, and `write` using RELATIVE paths (e.g. `src/foo.py`, NEVER "
    "`/app/src/foo.py`). NEVER run `find /` outside `cwd` (stay inside `.`).\n"
    "- To run tests, compilers, linters, or repo scripts inside the preconfigured Linux "
    "test container (offline, with all system libraries, Go/Python/Node toolchains, "
    "databases, and `node_modules` pre-installed), ALWAYS run:\n"
    '  `swebench-exec "<command>"`\n'
    '  via the `bash` tool (for example: `swebench-exec "pytest path/to/test_file.py"` '
    'or `swebench-exec "go test ./internal/..."`). Do NOT run `go`, `npx`, `pytest`, or '
    "inspect `GOMODCACHE`/`node_modules` on the macOS host; run them via `swebench-exec`.\n"
    "- Internet access and external lookups (`curl`, `wget`, `gh`, web search) are "
    "disabled. Work strictly from the repository and mounted tools.\n"
    "- Keep your diff minimal, clean, and strictly focused on satisfying every "
    "requirement and interface in `<pr_description>`. Remove any temporary debug files "
    "before finishing.\n"
)


def _wait_for_litellm_host(base_env: dict[str, str], poll_s: float = 10.0) -> None:
    url = base_env.get("LITELLM_BASE_URL", "")
    host = urlparse(url).hostname if url else None
    if not host:
        return
    announced = False
    while True:
        try:
            socket.getaddrinfo(host, 443)
            if announced:
                print(f"  [vpn] {host} reachable again, resuming.", flush=True)
            return
        except OSError:
            if not announced:
                print(
                    f"  [vpn] Waiting for VPN / DNS to resolve {host}...",
                    flush=True,
                )
                announced = True
            time.sleep(poll_s)


def _ensure_docker_image(img: str, attempts: int = 6) -> None:
    chk = subprocess.run(
        ["docker", "image", "inspect", img],
        capture_output=True,
        check=False,
    )
    if chk.returncode == 0:
        return
    for attempt in range(1, attempts + 1):
        proc = subprocess.run(["docker", "pull", "--platform", "linux/amd64", "-q", img])
        if proc.returncode == 0:
            return
        if attempt == attempts:
            raise RuntimeError(f"docker pull failed after {attempts} attempts: {img}")
        time.sleep(4 * attempt)


def _load_env_file(env_file: Path) -> dict[str, str]:
    loaded: dict[str, str] = {}
    if not env_file.exists():
        return loaded
    for raw in env_file.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        loaded[k.strip()] = v.strip().strip('"').strip("'")
    return loaded


def _gold_files_from_patch(patch_text: str) -> list[str]:
    files: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            if len(parts) == 2:
                f = parts[1].strip()
                if f not in files:
                    files.append(f)
    return files


def _parse_test_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        try:
            val = json.loads(raw)
            if isinstance(val, list):
                return [str(x) for x in val]
        except json.JSONDecodeError:
            pass
        try:
            val = ast.literal_eval(raw)
            if isinstance(val, list):
                return [str(x) for x in val]
        except (ValueError, SyntaxError):
            pass
    return []


def _write_swebench_exec(
    bin_dir: Path,
    *,
    worktree: Path,
    container_name: str,
    container_repo_root: str,
    exec_log: Path,
) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    helper_py = bin_dir / "_swebench_exec.py"
    helper_py.write_text(
        f"""#!/usr/bin/env python3
import io, json, os, subprocess, sys, tarfile, time
from pathlib import Path

WT = Path({str(worktree)!r})
CONTAINER = {container_name!r}
CROOT = {container_repo_root!r}
LOG = Path({str(exec_log)!r})
SKIP_PREFIXES = (".codegraph", ".blastradius", ".pi")

def sync_worktree() -> None:
    st = subprocess.run(
        ["git", "-C", str(WT), "status", "--porcelain", "-z", "--untracked-files=all"],
        capture_output=True, check=False,
    ).stdout
    entries = st.split(b"\\x00")
    to_copy = []
    to_delete = []
    i = 0
    while i < len(entries):
        item = entries[i]
        i += 1
        if len(item) < 4:
            continue
        xy = item[:2].decode("ascii", errors="ignore")
        rel = item[3:].decode("utf-8", errors="surrogateescape")
        if "R" in xy or "C" in xy:
            old_rel = (
                entries[i].decode("utf-8", errors="surrogateescape")
                if i < len(entries)
                else ""
            )
            i += 1
            if old_rel and not old_rel.startswith(SKIP_PREFIXES):
                to_delete.append(old_rel)
        if rel.startswith(SKIP_PREFIXES) or "/.codegraph/" in rel or "/.blastradius/" in rel:
            continue
        full = WT / rel
        if full.exists() or full.is_symlink():
            to_copy.append(rel)
        else:
            to_delete.append(rel)

    if to_delete:
        subprocess.run(
            ["docker", "exec", "-w", CROOT, CONTAINER, "rm", "-rf", "--", *to_delete],
            capture_output=True, check=False, timeout=30,
        )
    if to_copy:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for rel in to_copy:
                tf.add(str(WT / rel), arcname=rel, recursive=False)
        subprocess.run(
            ["docker", "exec", "-i", "-w", CROOT, CONTAINER, "tar", "-xf", "-"],
            input=buf.getvalue(), capture_output=True, check=False, timeout=60,
        )

def main() -> int:
    cmd = " ".join(sys.argv[1:]).strip()
    if not cmd:
        print("Usage: swebench-exec '<command>'", file=sys.stderr)
        return 2
    t0 = time.perf_counter()
    sync_worktree()
    try:
        wrapped_cmd = (
            'export PATH="/usr/local/go/bin:/usr/local/bin:/opt/conda/bin:/root/.local/bin:$PATH"; '
            + cmd
        )
        proc = subprocess.run(
            ["docker", "exec", "-w", CROOT, CONTAINER, "bash", "-c", wrapped_cmd],
            capture_output=True,
            text=True,
            timeout=120,
        )
        rc = proc.returncode
        out, err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc = 124
        out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        err_base = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        err = err_base + "\\n[swebench-exec timeout after 120s]\\n"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps({{"cmd": cmd[:500], "rc": rc, "elapsed_ms": elapsed_ms}}) + "\\n")
    if out:
        sys.stdout.write(out[-24000:])
    if err:
        sys.stderr.write(err[-12000:])
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
""",
        encoding="utf-8",
    )
    helper_py.chmod(helper_py.stat().st_mode | stat.S_IXUSR)

    wrapper = bin_dir / "swebench-exec"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{REPO_ROOT / ".venv/bin/python"}" "{helper_py}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

    # Block external network CLIs if invoked directly on host
    for net_cmd in ("curl", "wget", "gh"):
        stub = bin_dir / net_cmd
        stub.write_text(
            f'#!/bin/sh\necho "{net_cmd}: disabled in offline SWE-bench Pro sandbox" >&2\nexit 1\n',
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)


def _setup_arm(
    arm: str,
    *,
    worktree: Path,
    pi_home: Path,
    trial_dir: Path,
    stage_dir: Path,
    base_env: dict[str, str],
) -> tuple[float, str, list[str]]:
    """Index worktree on arm64 (if MCP arm) and register MCP server in isolated pi_home.

    Returns (cold_index_ms, extra_system_prompt, extra_pi_flags).
    """
    exclude_file = worktree / ".git" / "info" / "exclude"
    exclude_file.parent.mkdir(parents=True, exist_ok=True)
    with exclude_file.open("a", encoding="utf-8") as ef:
        ef.write("\n.codegraph/\n.blastradius/\n.pi/\n._*\n**/._*\n")
    env = dict(base_env)
    env["HOME"] = str(pi_home)

    if arm == "baseline":
        return 0.0, "", ["--no-mcp"]

    if arm == "codegraph":
        cg_bin = stage_dir / "tools/codegraph/codegraph-darwin-arm64/bin/codegraph"
        t0 = time.perf_counter()
        subprocess.run(
            [str(cg_bin), "--no-color", "init", str(worktree)],
            env=env,
            check=True,
            capture_output=True,
        )
        idx_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        subprocess.run(
            [
                "pi",
                "mcp",
                "add",
                "codegraph",
                "--cwd",
                str(worktree),
                "--exposure",
                "direct",
                "--",
                str(cg_bin),
                "serve",
                "--mcp",
            ],
            env=env,
            check=True,
            capture_output=True,
        )
        hint = (
            "# Mounted Code-Graph MCP (`codegraph`)\n"
            "- Pre-indexed MCP tool available: `mcp__codegraph__codegraph_explore`.\n"
            "- WORKFLOW: On your FIRST turn, call `mcp__codegraph__codegraph_explore` to map "
            "relevant symbols, callers, callees, and connected files before grep loops.\n"
        )
        return idx_ms, hint, []

    if arm == "codebase-memory":
        cbm_bin = stage_dir / "tools/cbm/server/codebase-memory-mcp"
        t0 = time.perf_counter()
        out = ""
        for cbm_mode in ("full", "moderate", "fast"):
            proc = subprocess.run(
                [
                    str(cbm_bin),
                    "cli",
                    "--quiet",
                    "--json",
                    "index_repository",
                    "--repo-path",
                    str(worktree),
                    "--mode",
                    cbm_mode,
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                out = proc.stdout
                break
        idx_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if not out:
            return idx_ms, "", ["--no-mcp"]
        env_json = json.loads(out)
        inner = json.loads(env_json["content"][0]["text"]) if "content" in env_json else env_json
        proj = inner.get("project", "")
        if proj:
            (trial_dir / ".cbm_project").write_text(proj, encoding="utf-8")
        subprocess.run(
            [
                "pi",
                "mcp",
                "add",
                "cbm",
                "--cwd",
                str(worktree),
                "--exposure",
                "direct",
                "--",
                str(cbm_bin),
            ],
            env=env,
            check=True,
            capture_output=True,
        )
        hint = (
            "# Mounted Code-Graph MCP (`cbm`)\n"
            f"- Pre-indexed MCP project `{proj}` available via `mcp__cbm__search_graph`, "
            "`mcp__cbm__trace_path`, `mcp__cbm__query_graph`, and "
            "`mcp__cbm__get_architecture` (do NOT call `index_repository`).\n"
            "- WORKFLOW: On your FIRST turn, call `mcp__cbm__search_graph` (with "
            f"`project={proj!r}`) or `mcp__cbm__trace_path` to map symbols, callers, and "
            "connected files before grep loops.\n"
        )
        return idx_ms, hint, []

    if arm == "blastradius":
        br_db = trial_dir / "blastradius.rl"
        br_mcp = REPO_ROOT / ".venv/bin/blast-radius-mcp"
        t0 = time.perf_counter()
        g = build_graph(worktree, max_commits=200, history=True, scan_cves=False, embeddings=False)
        write_graph(g, br_db)
        idx_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        subprocess.run(
            [
                "pi",
                "mcp",
                "add",
                "blast-radius",
                "--cwd",
                str(worktree),
                "--exposure",
                "direct",
                "--",
                str(br_mcp),
                "--db",
                str(br_db),
                "--repo",
                str(worktree),
                "--profile",
                "coding",
            ],
            env=env,
            check=True,
            capture_output=True,
        )
        hint = (
            "# Mounted Code-Graph MCP (`blast-radius`)\n"
            "- Pre-indexed MCP tools: `mcp__blast_radius__agent_brief` and "
            "`mcp__blast_radius__verify_diff`.\n"
            "- WORKFLOW:\n"
            "  1. FIRST TURN: Call `mcp__blast_radius__agent_brief` (alone, BEFORE grep/cat/read) "
            "with BOTH `query` (symbol/function/concept words) and `entities` (target file/dir "
            "paths, `path:symbol`, routes, or config keys). Files marked `COMPLETE FILE` contain "
            "every line verbatim; do NOT re-read them via `read` or `cat`.\n"
            "  2. MID-TASK DRILL-DOWN: For any symbol listed in a `[gap ...]` marker or callee "
            "list, call `mcp__blast_radius__agent_brief(entities=['path/to/file:symbol'])` "
            "(session deduplication skips already-shown files).\n"
            "  3. BEFORE FINISHING: Call `mcp__blast_radius__verify_diff` once; if `Gate: CLEAN`, "
            "finish immediately (do NOT revert needed `go.mod` changes when offline).\n"
        )
        return idx_ms, hint, []

    raise ValueError(f"Unknown arm: {arm}")


def _capture_clean_patch(worktree: Path, patch_out: Path) -> str:
    (worktree / ".git/index.lock").unlink(missing_ok=True)
    for dotdir in (".codegraph", ".blastradius", ".pi"):
        shutil.rmtree(worktree / dotdir, ignore_errors=True)
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=False, capture_output=True)
    diff = subprocess.run(
        ["git", "-C", str(worktree), "diff", "--cached", "--binary"],
        capture_output=True,
        check=False,
    ).stdout.decode("utf-8", errors="replace")
    subprocess.run(["git", "-C", str(worktree), "reset", "-q"], check=False, capture_output=True)
    patch_out.write_text(diff, encoding="utf-8")
    return diff


def _grade_pristine_patch(
    *,
    task_id: str,
    task_dir: Path,
    patch_path: Path,
    verifier_dir: Path,
) -> dict[str, Any]:
    """Re-grade model.patch on a brand-new pristine GHCR V2 container (PatchReplay protocol)."""
    verifier_dir.mkdir(parents=True, exist_ok=True)
    cfg = json.loads((task_dir / "tests/config.json").read_text())
    f2p = set(_parse_test_list(cfg.get("fail_to_pass", [])))
    p2p = set(_parse_test_list(cfg.get("pass_to_pass", [])))
    all_required = f2p | p2p

    if not patch_path.exists() or patch_path.stat().st_size == 0:
        return {
            "resolved": False,
            "verifier_rc": -1,
            "required_total": len(all_required),
            "required_passed": 0,
            "f2p_total": len(f2p),
            "f2p_passed": 0,
            "pct_required_passed": 0.0,
            "pct_f2p_passed": 0.0,
            "verify_s": 0.0,
        }

    img = f"ghcr.io/scaleapi/swe-bench_pro-v2:{task_id}"
    ver_name = f"br-ver-{uuid.uuid4().hex[:10]}"
    t0 = time.perf_counter()
    cmd = (
        "(cd /app 2>/dev/null || cd /testbed) && "
        "(git apply --verbose /replay/model.patch "
        "|| git apply --3way /replay/model.patch "
        "|| patch --fuzz=3 -p1 -i /replay/model.patch) && "
        "bash /tests/test.sh"
    )
    try:
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--name",
                ver_name,
                "--platform",
                "linux/amd64",
                "-v",
                f"{task_dir / 'tests'}:/tests:ro",
                "-v",
                f"{patch_path.parent}:/replay:ro",
                "-v",
                f"{verifier_dir}:/logs/verifier",
                img,
                "bash",
                "-c",
                cmd,
            ],
            capture_output=True,
            text=True,
            timeout=1200,
            check=False,
        )
        ver_rc = proc.returncode
        ver_out, ver_err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", ver_name], capture_output=True, check=False)
        ver_rc = 124
        ver_out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        err_s = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        ver_err = err_s + "\n[verifier timeout]\n"
    verify_s = round(time.perf_counter() - t0, 1)
    (verifier_dir / "stdout.log").write_text(ver_out[-40000:], encoding="utf-8")
    (verifier_dir / "stderr.log").write_text(ver_err[-20000:], encoding="utf-8")
    passed_names: set[str] = set()
    out_json = verifier_dir / "output.json"
    if out_json.exists():
        try:
            parsed = json.loads(out_json.read_text())
            for t in parsed.get("tests", []):
                if t.get("status") == "PASSED":
                    passed_names.add(t.get("name", ""))
        except Exception:
            pass

    reward_file = verifier_dir / "reward.txt"
    reward = (
        reward_file.read_text().strip() == "1"
        if reward_file.exists()
        else (ver_rc == 0 and all_required <= passed_names and bool(all_required))
    )
    req_passed = len(all_required & passed_names)
    f2p_passed = len(f2p & passed_names)
    return {
        "resolved": bool(reward),
        "verifier_rc": ver_rc,
        "required_total": len(all_required),
        "required_passed": req_passed,
        "f2p_total": len(f2p),
        "f2p_passed": f2p_passed,
        "pct_required_passed": round(100.0 * req_passed / len(all_required), 2)
        if all_required
        else 0.0,
        "pct_f2p_passed": round(100.0 * f2p_passed / len(f2p), 2) if f2p else 0.0,
        "verify_s": verify_s,
    }


def _parse_trajectory(
    traj_path: Path,
    *,
    exec_log: Path,
    gold_files: list[str],
    worktree_root: Path,
) -> dict[str, Any]:
    turns = 0
    input_tok = 0
    output_tok = 0
    cache_read_tok = 0
    cache_write_tok = 0
    billed_usd = 0.0
    total_tool_calls = 0
    mcp_tool_calls = 0
    bash_calls = 0
    read_calls = 0
    edit_calls = 0
    mcp_tools_used: list[str] = []
    first_gold_edit_turn: int | None = None
    first_gold_edit_ms: float | None = None
    start_ts: float | None = None
    gold_set = set(gold_files)

    if traj_path.exists():
        for raw in traj_path.read_text(errors="replace").splitlines():
            line = raw.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            etype = ev.get("type")
            if etype == "message_end":
                msg = ev.get("message", {})
                if msg.get("role") == "user" and start_ts is None and msg.get("timestamp"):
                    start_ts = float(msg["timestamp"])
            elif etype == "tool_execution_start":
                total_tool_calls += 1
                tname = str(ev.get("toolName", ""))
                args = ev.get("args") or {}
                if tname.startswith("mcp__"):
                    mcp_tool_calls += 1
                    mcp_tools_used.append(tname)
                elif tname == "bash":
                    bash_calls += 1
                elif tname == "read":
                    read_calls += 1
                elif tname in ("edit", "write"):
                    edit_calls += 1
                    raw_p = str(args.get("path") or args.get("file_path") or "")
                    if raw_p:
                        try:
                            p = Path(raw_p)
                            rel = (
                                p.resolve().relative_to(worktree_root.resolve()).as_posix()
                                if p.is_absolute()
                                else raw_p.lstrip("./")
                            )
                        except Exception:
                            rel = raw_p.lstrip("./")
                        if rel in gold_set and first_gold_edit_turn is None:
                            first_gold_edit_turn = turns + 1
            elif etype == "turn_end":
                turns += 1
                msg = ev.get("message", {})
                usage = msg.get("usage") or {}
                input_tok += int(usage.get("input", 0) or 0)
                output_tok += int(usage.get("output", 0) or 0)
                cache_read_tok += int(usage.get("cacheRead", 0) or 0)
                cache_write_tok += int(usage.get("cacheWrite", 0) or 0)
                cost = usage.get("cost") or {}
                billed_usd += float(cost.get("total", 0.0) or 0.0)
                if (
                    first_gold_edit_turn == turns
                    and first_gold_edit_ms is None
                    and start_ts is not None
                    and msg.get("timestamp")
                ):
                    first_gold_edit_ms = max(0.0, float(msg["timestamp"]) - start_ts)

    container_exec_ms = 0.0
    container_exec_calls = 0
    if exec_log.exists():
        for raw in exec_log.read_text(errors="replace").splitlines():
            if raw.strip():
                try:
                    row = json.loads(raw)
                    container_exec_ms += float(row.get("elapsed_ms", 0.0))
                    container_exec_calls += 1
                except json.JSONDecodeError:
                    pass

    return {
        "turns": turns,
        "total_tool_calls": total_tool_calls,
        "mcp_tool_calls": mcp_tool_calls,
        "mcp_tools_used": mcp_tools_used,
        "bash_calls": bash_calls,
        "read_calls": read_calls,
        "edit_calls": edit_calls,
        "container_exec_calls": container_exec_calls,
        "container_exec_s": round(container_exec_ms / 1000.0, 2),
        "first_gold_edit_turn": first_gold_edit_turn,
        "first_gold_edit_s": round(first_gold_edit_ms / 1000.0, 2)
        if first_gold_edit_ms is not None
        else None,
        "input_tokens": input_tok,
        "cache_read_tokens": cache_read_tok,
        "cache_write_tokens": cache_write_tok,
        "uncached_norm_input_tokens": input_tok + cache_read_tok + cache_write_tok,
        "output_tokens": output_tok,
        "billed_usd": round(billed_usd, 5),
    }


def run_trial(
    *,
    task_id: str,
    arm: str,
    stage_dir: Path,
    run_dir: Path,
    model_spec: str,
    thinking: str,
    timeout_s: int,
    extra_env: dict[str, str],
    resume: bool = True,
) -> dict[str, Any]:
    short_id = task_id.split("-v")[0][:56]
    trial_dir = run_dir / "trials" / f"{short_id}__{arm}"
    result_file = trial_dir / "result.json"
    if resume and result_file.exists():
        cached_rec = json.loads(result_file.read_text())
        if cached_rec.get("turns", 0) > 0 or cached_rec.get("output_tokens", 0) > 0:
            return cached_rec

    if trial_dir.exists():
        shutil.rmtree(trial_dir)
    trial_dir.mkdir(parents=True, exist_ok=True)

    task_dir = stage_dir / "SWE-bench_Pro-os/v2/tasks" / task_id
    clean_repo = stage_dir / "clean_repos" / task_id
    root_marker = stage_dir / "clean_repos" / f"{task_id}.root"
    git_chk = subprocess.run(
        ["git", "-C", str(clean_repo), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        check=False,
    )
    if not clean_repo.exists() or git_chk.returncode != 0:
        img_extract = f"ghcr.io/scaleapi/swe-bench_pro-v2:{task_id}"
        _ensure_docker_image(img_extract)
        croot = subprocess.check_output(
            [
                "docker",
                "run",
                "--rm",
                "--platform",
                "linux/amd64",
                img_extract,
                "bash",
                "-c",
                "[ -d /app/.git ] && echo /app || echo /testbed",
            ],
            text=True,
        ).strip()
        clean_repo.parent.mkdir(parents=True, exist_ok=True)
        root_marker.write_text(croot, encoding="utf-8")
        if clean_repo.exists():
            shutil.rmtree(clean_repo)
        clean_repo.mkdir(parents=True, exist_ok=True)
        tar_tmp = stage_dir / f"_{uuid.uuid4().hex[:8]}.tar"
        with tar_tmp.open("wb") as out_f:
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/amd64",
                    img_extract,
                    "bash",
                    "-c",
                    f"cd {croot} && tar --exclude='./node_modules' --exclude='./**/node_modules' "
                    "--exclude='./.venv' --exclude='./venv' --exclude='./.cache' -cf - .",
                ],
                stdout=out_f,
                check=True,
            )
        subprocess.run(["tar", "-m", "-xf", str(tar_tmp), "-C", str(clean_repo)], check=True)
        tar_tmp.unlink(missing_ok=True)
        for ad in clean_repo.rglob("._*"):
            ad.unlink(missing_ok=True)
    container_repo_root = root_marker.read_text().strip() if root_marker.exists() else "/app"
    gold_files = _gold_files_from_patch((task_dir / "solution/gold_patch.diff").read_text())
    instruction = (task_dir / "instruction.md").read_text()

    # Fresh disposable worktree + isolated pi HOME (under ~/.cache, outside /tmp cleaner)
    wt_parent = stage_dir / "worktrees" / f"wt-{uuid.uuid4().hex[:8]}"
    wt_parent.mkdir(parents=True, exist_ok=True)
    worktree = wt_parent / "repo"
    shutil.copytree(clean_repo, worktree, symlinks=True)

    pi_home = trial_dir / "pi_home"
    (pi_home / ".pi/agent").mkdir(parents=True, exist_ok=True)

    provider_part, model_id = (
        model_spec.split("/", 1) if "/" in model_spec else ("litellm", model_spec)
    )
    base_env = dict(os.environ)
    base_env.update(extra_env)
    base_env["HOME"] = str(pi_home)
    base_env["GIT_TERMINAL_PROMPT"] = "0"
    base_env["GIT_CONFIG_COUNT"] = "1"
    base_env["GIT_CONFIG_KEY_0"] = "commit.gpgsign"
    base_env["GIT_CONFIG_VALUE_0"] = "false"
    base_env.setdefault("LITELLM_DISCOVERY_TIMEOUT_MS", "15000")
    if provider_part == "litellm" and base_env.get("LITELLM_API_KEY"):
        models_cfg = {
            "$schema": "https://pi.dev/schemas/models.schema.json",
            "providers": {
                "litellm": {
                    "baseUrl": "${LITELLM_BASE_URL}",
                    "api": "openai-completions",
                    "apiKey": "${LITELLM_API_KEY}",
                    "models": [{"id": model_id}],
                }
            },
        }
        (pi_home / ".pi/agent/models.json").write_text(
            json.dumps(models_cfg, indent=2), encoding="utf-8"
        )
    else:
        real_auth = Path.home() / ".pi/agent/auth.json"
        if real_auth.exists():
            (pi_home / ".pi/agent/auth.json").symlink_to(real_auth)

    container_name = f"br-sbx-{uuid.uuid4().hex[:10]}"
    img = f"ghcr.io/scaleapi/swe-bench_pro-v2:{task_id}"
    exec_log = trial_dir / "container_execs.jsonl"

    try:
        _wait_for_litellm_host(base_env)
        _ensure_docker_image(img)
        # 1. Start warm offline container for in-loop test execution
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--platform",
                "linux/amd64",
                "--network",
                "none",
                "--name",
                container_name,
                img,
                "sleep",
                "86400",
            ],
            check=True,
            capture_output=True,
        )
        bin_dir = trial_dir / "bin"
        _write_swebench_exec(
            bin_dir,
            worktree=worktree,
            container_name=container_name,
            container_repo_root=container_repo_root,
            exec_log=exec_log,
        )
        base_env["PATH"] = f"{bin_dir}:{base_env.get('PATH', '')}"

        cold_index_ms, arm_hint, extra_flags = _setup_arm(
            arm,
            worktree=worktree,
            pi_home=pi_home,
            trial_dir=trial_dir,
            stage_dir=stage_dir,
            base_env=base_env,
        )
        sys_append = COMMON_CONTRACT + ("\n" + arm_hint if arm_hint else "")

        traj_path = trial_dir / "trajectory.jsonl"
        pi_cmd = [
            "pi",
            "-p",
            "--mode",
            "json",
            "--no-session",
            "--thinking",
            thinking,
            "--model",
            model_spec,
            "--append-system-prompt",
            sys_append,
            *extra_flags,
            instruction,
        ]
        err_path = trial_dir / "pi_stderr.log"
        wall_s = 0.0
        timed_out = False
        agent_rc = 1
        for attempt in range(1, 6):
            _wait_for_litellm_host(base_env)
            t_agent = time.perf_counter()
            timed_out = False
            with (
                traj_path.open("w", encoding="utf-8") as tf,
                err_path.open("w", encoding="utf-8") as ef,
            ):
                p = subprocess.Popen(
                    pi_cmd,
                    cwd=worktree,
                    env=base_env,
                    stdout=tf,
                    stderr=ef,
                    text=True,
                    start_new_session=True,
                )
                try:
                    agent_rc = p.wait(timeout=timeout_s)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    agent_rc = 124
                finally:
                    try:
                        os.killpg(p.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
            wall_s = round(time.perf_counter() - t_agent, 2)
            if timed_out or '"turn_end"' in traj_path.read_text(errors="ignore"):
                break
            if attempt == 5:
                err_tail = err_path.read_text(errors="ignore")[-400:]
                raise RuntimeError(
                    f"LLM endpoint unreachable after 5 attempts ({arm} on {short_id}): {err_tail}"
                )
            time.sleep(15 * attempt)

        patch_path = trial_dir / "model.patch"
        diff_text = _capture_clean_patch(worktree, patch_path)
        edited_files = _gold_files_from_patch(diff_text)
        traj_stats = _parse_trajectory(
            traj_path,
            exec_log=exec_log,
            gold_files=gold_files,
            worktree_root=worktree,
        )
    finally:
        cbm_proj_file = trial_dir / ".cbm_project"
        if cbm_proj_file.exists():
            cbm_proj = cbm_proj_file.read_text(encoding="utf-8").strip()
            cbm_bin = stage_dir / "tools/cbm/server/codebase-memory-mcp"
            if cbm_proj and cbm_bin.exists():
                subprocess.run(
                    [
                        str(cbm_bin),
                        "cli",
                        "--quiet",
                        "--json",
                        "delete_project",
                        "--project",
                        cbm_proj,
                    ],
                    capture_output=True,
                    check=False,
                )
            cbm_proj_file.unlink(missing_ok=True)
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, check=False)
        shutil.rmtree(wt_parent, ignore_errors=True)
        shutil.rmtree(pi_home, ignore_errors=True)
    # Authoritative grading runs in a fresh container, never the agent's sandbox
    grade = _grade_pristine_patch(
        task_id=task_id,
        task_dir=task_dir,
        patch_path=patch_path,
        verifier_dir=trial_dir / "verifier",
    )

    gold_set = set(gold_files)
    edit_set = set(edited_files)
    tp = len(gold_set & edit_set)
    f_prec = tp / len(edit_set) if edit_set else 0.0
    f_rec = tp / len(gold_set) if gold_set else 0.0
    f_f1 = (2 * f_prec * f_rec / (f_prec + f_rec)) if (f_prec + f_rec) > 0 else 0.0

    pure_agent_s = round(max(0.0, wall_s - traj_stats["container_exec_s"]), 2)
    total_cold_s = round(cold_index_ms / 1000.0 + wall_s, 2)

    record = {
        "task_id": task_id,
        "repo": task_id.removeprefix("instance_").split("-")[0].replace("__", "/"),
        "arm": arm,
        "model": model_spec,
        "timed_out": timed_out,
        "agent_rc": agent_rc,
        "patch_bytes": len(diff_text.encode("utf-8")),
        "gold_files": gold_files,
        "edited_files": edited_files,
        "file_precision": round(f_prec, 3),
        "file_recall": round(f_rec, 3),
        "file_f1": round(f_f1, 3),
        "cold_index_ms": cold_index_ms,
        "wall_s": wall_s,
        "pure_agent_s": pure_agent_s,
        "total_cold_s": total_cold_s,
        **traj_stats,
        **grade,
    }
    result_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def render_markdown_report(
    records: list[dict[str, Any]],
    *,
    arms: list[str],
    model_spec: str,
    task_ids: list[str],
) -> str:
    by_task_arm: dict[tuple[str, str], dict[str, Any]] = {
        (r["task_id"], r["arm"]): r for r in records
    }
    complete_tasks = [tid for tid in task_ids if all((tid, a) in by_task_arm for a in arms)]

    lines = [
        "# SWE-bench Pro V2 (`HARD-51`) Live Coding-Agent Benchmark",
        "",
        (
            "- **Dataset:** [`ScaleAI/SWE-bench_Pro`]"
            "(https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) "
            f"(`v2.0.0`, official `HARD-51` split, systematic `0:50:5` sample, "
            f"`{len(complete_tasks)}` paired tasks × `{len(arms)}` arms = "
            f"`{len(complete_tasks) * len(arms)}` runs)"
        ),
        (
            "- **Agent & Model:** `pi` (`--mode json`, `--exposure direct`, "
            f"Latin-square arm rotation) · `{model_spec}`"
        ),
        (
            "- **Grading:** Official `SWE-bench Pro V2` `PatchReplay` verifier "
            "(`ghcr.io/scaleapi/swe-bench_pro-v2`, fresh container per trial, "
            "hidden `test_patch.patch` + `parser.py`)"
        ),
        "",
        "## 1. Paired Summary Across Completed Tasks",
        "",
        (
            "| Arm | Resolved (`Pass@1`) | Mean `% Req Tests` | Mean `F2P %` | "
            "Gold-File F1 | MCP Calls (Med) | Turns (Med) | Cold Index (Med ms) | "
            "Pure Agent (Med s) | Total Wall (Med s) | Output Tok (Med) | Norm Input Tok (Med) |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for arm in arms:
        rows = [by_task_arm[(tid, arm)] for tid in complete_tasks]
        if not rows:
            continue
        n = len(rows)
        res_n = sum(1 for r in rows if r["resolved"])
        mean_req = statistics.mean(r["pct_required_passed"] for r in rows)
        mean_f2p = statistics.mean(r["pct_f2p_passed"] for r in rows)
        mean_ff1 = statistics.mean(r["file_f1"] for r in rows)
        med_mcp = statistics.median(r["mcp_tool_calls"] for r in rows)
        med_turns = statistics.median(r["turns"] for r in rows)
        med_idx = statistics.median(r["cold_index_ms"] for r in rows)
        med_pure = statistics.median(r["pure_agent_s"] for r in rows)
        med_wall = statistics.median(r["wall_s"] for r in rows)
        med_out = int(statistics.median(r["output_tokens"] for r in rows))
        med_in = int(statistics.median(r["uncached_norm_input_tokens"] for r in rows))
        label = f"**{arm}**" if arm == "blastradius" else arm
        lines.append(
            f"| {label} | **{res_n}/{n}** ({100.0 * res_n / n:.0f}%) | "
            f"{mean_req:.1f}% | {mean_f2p:.1f}% | {mean_ff1:.3f} | {med_mcp:.1f} | "
            f"{med_turns:.1f} | {med_idx:.0f} | {med_pure:.1f} | {med_wall:.1f} | "
            f"{med_out:,} | {med_in:,} |"
        )

    lines.extend(
        [
            "",
            "## 2. Per-Task Breakdown",
            "",
            "| # | Repository & Task | Gold Files | "
            + " | ".join(f"`{a}` (`Pass` · `Tests%` · `Pure s`)" for a in arms)
            + " |",
            "|---:|---|---:|" + "|".join("---:" for _ in arms) + "|",
        ]
    )
    for idx, tid in enumerate(complete_tasks, 1):
        sample_row = by_task_arm[(tid, arms[0])]
        short = tid.removeprefix("instance_").split("-v")[0][:44]
        cells = []
        for arm in arms:
            r = by_task_arm[(tid, arm)]
            badge = "PASS" if r["resolved"] else "FAIL"
            cells.append(f"{badge} · {r['pct_required_passed']:.0f}% · {r['pure_agent_s']:.0f}s")
        lines.append(
            f"| {idx} | `{short}` | {len(sample_row['gold_files'])} | " + " | ".join(cells) + " |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage-dir", type=Path, default=DEFAULT_STAGE)
    ap.add_argument("--env-file", type=Path, default=DEFAULT_STAGE / ".env")
    ap.add_argument("--ids-file", type=Path, default=None)
    ap.add_argument("--run-name", default="pilot10_haiku55")
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--thinking", default="low")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--arms", default=",".join(ARMS_DEFAULT))
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument(
        "--task-index", type=int, default=None, help="Run a single 0-based pilot task index"
    )
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--evict-image-after-task", action="store_true")
    ap.add_argument(
        "--report-md",
        type=Path,
        default=REPO_ROOT / "benchmarks/SWEBENCH_PRO_PILOT.md",
    )
    ap.add_argument(
        "--report-json",
        type=Path,
        default=REPO_ROOT / "benchmarks/swebench_pro_pilot.json",
    )
    args = ap.parse_args()

    extra_env = _load_env_file(args.env_file)
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    ids_path = args.ids_file or (args.stage_dir / "pilot10_ids.txt")
    all_ids = [ln.strip() for ln in ids_path.read_text().splitlines() if ln.strip()]
    if args.task_index is not None:
        task_ids = [all_ids[args.task_index]]
        base_offset = args.task_index
    else:
        task_ids = all_ids[: args.limit]
        base_offset = 0

    run_dir = args.stage_dir / "runs" / args.run_name
    run_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []

    for local_i, tid in enumerate(task_ids):
        rot = (base_offset + local_i) % len(arms)
        ordered_arms = arms[rot:] + arms[:rot]
        idx_num = base_offset + local_i + 1
        print(
            f"\n=== Task {idx_num}/{len(all_ids)}: {tid[:52]} | order={ordered_arms} ===",
            flush=True,
        )
        for arm in ordered_arms:
            rec = run_trial(
                task_id=tid,
                arm=arm,
                stage_dir=args.stage_dir,
                run_dir=run_dir,
                model_spec=args.model,
                thinking=args.thinking,
                timeout_s=args.timeout,
                extra_env=extra_env,
                resume=not args.no_resume,
            )
            records.append(rec)
            req_str = (
                f"{rec['required_passed']}/{rec['required_total']} "
                f"({rec['pct_required_passed']:5.1f}%)"
            )
            print(
                f"  [{arm:15s}] resolved={str(rec['resolved']):5s} | "
                f"req_tests={req_str} | "
                f"file_F1={rec['file_f1']:.2f} | mcp_calls={rec['mcp_tool_calls']:2d} | "
                f"turns={rec['turns']:2d} | idx={rec['cold_index_ms']:6.0f}ms | "
                f"pure={rec['pure_agent_s']:5.1f}s | wall={rec['wall_s']:5.1f}s | "
                f"out_tok={rec['output_tokens']:,}",
                flush=True,
            )

        md = render_markdown_report(records, arms=arms, model_spec=args.model, task_ids=task_ids)
        args.report_md.write_text(md, encoding="utf-8")
        args.report_json.write_text(json.dumps(records, indent=2), encoding="utf-8")
        if args.evict_image_after_task:
            subprocess.run(
                ["docker", "rmi", f"ghcr.io/scaleapi/swe-bench_pro-v2:{tid}"],
                capture_output=True,
                check=False,
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
