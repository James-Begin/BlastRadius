#!/usr/bin/env python3
"""Offline audit and verification of the 612-trial SWE-bench Pro V2 HARD-51 results.

Zero API keys, zero model calls, zero network required. Reads the committed
``benchmarks/swebench_pro_hard51_3rep.json`` trial ledger, recomputes every headline,
per-replicate, per-repository, and paired statistical metric, checks README/DEVPOST/RESULTS
consistency, and optionally verifies a downloaded ``swebench-hard51-artifacts.tar.gz``
patch + PatchReplay verifier archive against the ledger.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
import tarfile
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = ROOT / "benchmarks" / "swebench_pro_hard51_3rep.json"
ARMS = ("baseline", "codegraph", "codebase-memory", "blastradius")
FLAGSHIP_TASK = "instance_ansible__ansible-b748edea457a4576847a1027567812"


def _two_sided_sign_p(wins: int, losses: int) -> float:
    n = wins + losses
    if n == 0:
        return 1.0
    k = max(wins, losses)
    tail = sum(math.comb(n, i) for i in range(k, n + 1)) / (2**n)
    return min(1.0, 2.0 * tail)


def compute_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if len(rows) != 612:
        raise ValueError(f"Expected 612 trial rows, found {len(rows)}")
    by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_task_arm: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_arm[r["arm"]].append(r)
        by_task_arm[(r["task_id"], r["arm"])].append(r)

    tasks = sorted({r["task_id"] for r in rows})
    repos = sorted({r["repo"] for r in rows})
    assert len(tasks) == 51, f"Expected 51 tasks, found {len(tasks)}"

    arm_stats: dict[str, dict[str, Any]] = {}
    for arm in ARMS:
        sub = by_arm[arm]
        assert len(sub) == 153, f"Expected 153 trials for {arm}, found {len(sub)}"
        resolved = sum(1 for r in sub if r["resolved"])
        all3 = sum(1 for t in tasks if sum(1 for r in by_task_arm[(t, arm)] if r["resolved"]) == 3)
        maj3 = sum(1 for t in tasks if sum(1 for r in by_task_arm[(t, arm)] if r["resolved"]) >= 2)
        pass3 = sum(1 for t in tasks if sum(1 for r in by_task_arm[(t, arm)] if r["resolved"]) >= 1)
        timeouts = sum(1 for r in sub if r["timed_out"])
        mcp_used = sum(1 for r in sub if r.get("mcp_tool_calls", 0) > 0)
        reps = {}
        for rep in (1, 2, 3):
            rr = [r for r in sub if r["rep"] == rep]
            reps[rep] = (sum(1 for r in rr if r["resolved"]), len(rr))
        arm_stats[arm] = {
            "resolved": resolved,
            "total": len(sub),
            "pass_at_1_pct": round(100.0 * resolved / len(sub), 1),
            "all_at_3": all3,
            "all_at_3_pct": round(100.0 * all3 / len(tasks), 1),
            "maj_at_3": maj3,
            "pass_at_3": pass3,
            "timeouts": timeouts,
            "wall_med_s": round(statistics.median(r["wall_s"] for r in sub), 1),
            "pure_med_s": round(statistics.median(r["pure_agent_s"] for r in sub), 1),
            "mcp_trials": mcp_used,
            "reps": reps,
        }

    wins = ties = losses = 0
    only_br_all3 = only_base_all3 = 0
    for t in tasks:
        br = sum(1 for r in by_task_arm[(t, "blastradius")] if r["resolved"])
        ba = sum(1 for r in by_task_arm[(t, "baseline")] if r["resolved"])
        if br > ba:
            wins += 1
        elif br < ba:
            losses += 1
        else:
            ties += 1
        if br == 3 and ba < 3:
            only_br_all3 += 1
        elif ba == 3 and br < 3:
            only_base_all3 += 1

    per_repo = []
    for repo in repos:
        br_r = [r for r in by_arm["blastradius"] if r["repo"] == repo]
        ba_r = [r for r in by_arm["baseline"] if r["repo"] == repo]
        per_repo.append(
            {
                "repo": repo,
                "tasks": len(br_r) // 3,
                "br_resolved": sum(1 for r in br_r if r["resolved"]),
                "base_resolved": sum(1 for r in ba_r if r["resolved"]),
                "trials": len(br_r),
            }
        )

    flagship = {}
    for arm in ("blastradius", "baseline"):
        ft = [r for r in by_arm[arm] if r["task_id"].startswith(FLAGSHIP_TASK)]
        flagship[arm] = {
            "resolved": sum(1 for r in ft if r["resolved"]),
            "trials": len(ft),
            "f2p": [
                f"{r['f2p_passed']}/{r['f2p_total']}" for r in sorted(ft, key=lambda x: x["rep"])
            ],
            "req": [
                f"{r['required_passed']}/{r['required_total']}"
                for r in sorted(ft, key=lambda x: x["rep"])
            ],
            "mcp_tools": [r["mcp_tools_used"] for r in sorted(ft, key=lambda x: x["rep"])],
        }

    return {
        "trials": len(rows),
        "tasks": len(tasks),
        "repos": len(repos),
        "arms": arm_stats,
        "paired_vs_baseline": {
            "wins": wins,
            "ties": ties,
            "losses": losses,
            "sign_p": _two_sided_sign_p(wins, losses),
            "only_br_all3": only_br_all3,
            "only_base_all3": only_base_all3,
            "all3_mcnemar_p": _two_sided_sign_p(only_br_all3, only_base_all3),
            "delta_pp": round(
                arm_stats["blastradius"]["pass_at_1_pct"] - arm_stats["baseline"]["pass_at_1_pct"],
                1,
            ),
        },
        "per_repo": per_repo,
        "flagship_ansible": flagship,
    }


def verify_readme_consistency(summary: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    br = summary["arms"]["blastradius"]
    ba = summary["arms"]["baseline"]
    cg = summary["arms"]["codegraph"]
    cm = summary["arms"]["codebase-memory"]
    paired = summary["paired_vs_baseline"]

    expected_tokens = [
        f"{br['pass_at_1_pct']}%",
        f"{ba['pass_at_1_pct']}%",
        f"{cg['pass_at_1_pct']}%",
        f"{cm['pass_at_1_pct']}%",
        f"{br['resolved']}/153",
        f"{ba['resolved']}/153",
        f"{br['all_at_3_pct']}%",
        f"{ba['all_at_3_pct']}%",
        f"+{paired['delta_pp']}",
    ]
    for rel in ("README.md", "docs/DEVPOST.md", "benchmarks/RESULTS.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for tok in expected_tokens:
            if tok not in text:
                errors.append(f"{rel} missing verified token {tok!r}")
    return errors


def verify_archive(archive_path: Path, rows: list[dict[str, Any]]) -> dict[str, int]:
    """Verify every model.patch, PatchReplay reward.txt, and SHA256SUMS inside a release bundle."""
    row_by_key = {f"rep{r['rep']}/{r['task_id'].split('-v')[0][:56]}__{r['arm']}": r for r in rows}
    checked_sha = 0
    checked_patches = 0
    checked_rewards = 0
    with tarfile.open(archive_path, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers() if m.isfile()}
        if "SHA256SUMS" not in members:
            raise ValueError("Archive missing SHA256SUMS")
        sums_text = tf.extractfile(members["SHA256SUMS"]).read().decode("utf-8")
        for line in sums_text.splitlines():
            line = line.strip()
            if not line:
                continue
            expected_hex, rel = line.split(None, 1)
            if rel not in members:
                raise ValueError(f"SHA256SUMS entry missing from archive: {rel}")
            actual_hex = hashlib.sha256(tf.extractfile(members[rel]).read()).hexdigest()
            if actual_hex != expected_hex:
                raise ValueError(f"SHA-256 mismatch for {rel}")
            checked_sha += 1

        for key, rec in row_by_key.items():
            pm = members.get(f"{key}/model.patch")
            if pm is None:
                raise ValueError(f"Missing model.patch for {key}")
            pbytes = tf.extractfile(pm).read()
            if len(pbytes) != rec["patch_bytes"]:
                raise ValueError(
                    f"patch_bytes mismatch for {key}: "
                    f"archive={len(pbytes)} ledger={rec['patch_bytes']}"
                )
            checked_patches += 1
            rm = members.get(f"{key}/reward.txt")
            if rm is not None:
                reward = tf.extractfile(rm).read().decode("utf-8").strip()
                expected_reward = "1" if rec["resolved"] else "0"
                if reward != expected_reward:
                    raise ValueError(
                        f"reward.txt mismatch for {key}: "
                        f"archive={reward!r} ledger={expected_reward!r}"
                    )
                checked_rewards += 1
    return {
        "sha256_checked": checked_sha,
        "patches_matched": checked_patches,
        "rewards_matched": checked_rewards,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ledger", type=Path, default=LEDGER_PATH)
    ap.add_argument("--check-readme", action="store_true")
    ap.add_argument("--archive", type=Path, default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    rows = json.loads(args.ledger.read_text(encoding="utf-8"))
    summary = compute_summary(rows)

    if args.archive is not None:
        summary["archive_verification"] = verify_archive(args.archive, rows)

    if args.check_readme:
        errs = verify_readme_consistency(summary)
        if errs:
            for e in errs:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(
        f"SWE-bench Pro V2 HARD-51 offline audit ({summary['trials']} trials = "
        f"{summary['tasks']} tasks x 4 arms x 3 reps, {summary['repos']} repos)"
    )
    print(
        f"{'Arm':16s} {'Pass@1':>14s} {'All@3':>12s} {'Rep1':>6s} {'Rep2':>6s} {'Rep3':>6s} "
        f"{'Timeouts':>9s} {'Wall(s)':>8s} {'MCP':>8s}"
    )
    for arm in ARMS:
        a = summary["arms"][arm]
        print(
            f"{arm:16s} {a['pass_at_1_pct']:5.1f}% ({a['resolved']:3d}/153) "
            f"{a['all_at_3_pct']:5.1f}% ({a['all_at_3']:2d}) "
            f"{a['reps'][1][0]:2d}/51 {a['reps'][2][0]:2d}/51 {a['reps'][3][0]:2d}/51 "
            f"{a['timeouts']:4d}/153 {a['wall_med_s']:8.1f} {a['mcp_trials']:3d}/153"
        )
    p = summary["paired_vs_baseline"]
    print(
        f"\nPaired vs baseline (51 tasks): +{p['delta_pp']:.1f} pp | "
        f"{p['wins']}W / {p['ties']}T / {p['losses']}L (exact sign p={p['sign_p']:.4f}) | "
        f"All@3 {summary['arms']['blastradius']['all_at_3']}/51 vs "
        f"{summary['arms']['baseline']['all_at_3']}/51 "
        f"({p['only_br_all3']} vs {p['only_base_all3']}, McNemar p={p['all3_mcnemar_p']:.4f})"
    )
    print("\nPer-repository Pass@1 (BlastRadius vs Baseline):")
    for r in summary["per_repo"]:
        br_pct = 100 * r["br_resolved"] / r["trials"]
        ba_pct = 100 * r["base_resolved"] / r["trials"]
        print(
            f"  {r['repo']:30s} ({r['tasks']:2d} tasks): "
            f"BR {r['br_resolved']:2d}/{r['trials']:2d} ({br_pct:5.1f}%) vs "
            f"Base {r['base_resolved']:2d}/{r['trials']:2d} ({ba_pct:5.1f}%)"
        )
    fa = summary["flagship_ansible"]
    print(
        f"\nFlagship receipt ({FLAGSHIP_TASK}): "
        f"BlastRadius {fa['blastradius']['resolved']}/3 ({', '.join(fa['blastradius']['req'])}) vs "
        f"Baseline {fa['baseline']['resolved']}/3 ({', '.join(fa['baseline']['req'])})"
    )
    if "archive_verification" in summary:
        av = summary["archive_verification"]
        print(
            f"Archive verified: {av['patches_matched']}/612 patches byte-matched, "
            f"{av['rewards_matched']} PatchReplay rewards matched, "
            f"{av['sha256_checked']} SHA-256 hashes verified."
        )
    if args.check_readme:
        print("README / DEVPOST / RESULTS consistency: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
