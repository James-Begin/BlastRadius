#!/usr/bin/env python3
"""Variance-controlled 3-replicate evaluation across all 51 SWE-bench Pro V2 (HARD-51) tasks.

Streams 1 GHCR container image at a time:
- Reuses valid Rep 1 trials from Sets 1-5 (for baseline, codegraph, codebase-memory) and
  `final50_br_v8` (for frozen BlastRadius v8), running only missing trials (Task #51 Rep 1 +
  all 51 tasks x Reps 2 & 3 x 4 arms).
- Pulls each task's Docker image AT MOST ONCE across all missing reps/arms, rotates arm order
  by `(task_idx + rep) % 4`, checkpoints progressive JSON + Markdown reports after every task,
  and evicts the image immediately (`<6 GB` peak Docker disk).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from benchmarks.swebench_pro_eval import (
    ARMS_DEFAULT,
    DEFAULT_STAGE,
    REPO_ROOT,
    _ensure_docker_image,
    _load_env_file,
    run_trial,
)

REP1_COMPETITOR_RUNS = (
    "pilot10_v3",
    "set2_10_v4",
    "set3_10_v5",
    "set4_10_v6",
    "set5_10_v7",
    "hard51_rep1",
)
REP1_BR_V8_RUNS = (
    "final50_br_v8",
    "hard51_rep1",
)


def _valid_cached_trial(run_dir: Path, task_id: str, arm: str) -> dict[str, Any] | None:
    short_id = task_id.split("-v")[0][:56]
    rfile = run_dir / "trials" / f"{short_id}__{arm}" / "result.json"
    if not rfile.exists():
        return None
    try:
        rec = json.loads(rfile.read_text())
    except Exception:
        return None
    if rec.get("turns", 0) > 0 or rec.get("output_tokens", 0) > 0:
        return rec
    return None


def find_existing_rep_record(
    stage_dir: Path, rep: int, task_id: str, arm: str
) -> dict[str, Any] | None:
    runs_root = stage_dir / "runs"
    if rep == 1:
        candidates = REP1_BR_V8_RUNS if arm == "blastradius" else REP1_COMPETITOR_RUNS
        for rname in candidates:
            rec = _valid_cached_trial(runs_root / rname, task_id, arm)
            if rec is not None:
                out = dict(rec)
                out["rep"] = 1
                out["source_run"] = rname
                return out
        return None
    rname = f"hard51_rep{rep}"
    rec = _valid_cached_trial(runs_root / rname, task_id, arm)
    if rec is not None:
        out = dict(rec)
        out["rep"] = rep
        out["source_run"] = rname
        return out
    return None


def _cluster_se_pct(task_rates: list[float]) -> float:
    n = len(task_rates)
    if n <= 1:
        return 0.0
    sd = statistics.stdev(task_rates)
    return 100.0 * sd / math.sqrt(n)


def _paired_bootstrap_ci_pp(
    br_task_rates: list[float],
    other_task_rates: list[float],
    *,
    draws: int = 5000,
    seed: int = 42,
) -> tuple[float, float, float]:
    n = len(br_task_rates)
    if n == 0:
        return 0.0, 0.0, 0.0
    diffs = [100.0 * (b - o) for b, o in zip(br_task_rates, other_task_rates, strict=True)]
    mean_diff = statistics.mean(diffs)
    if n == 1:
        return mean_diff, mean_diff, mean_diff
    rng = random.Random(seed)
    boot: list[float] = []
    for _ in range(draws):
        sample = [diffs[rng.randrange(n)] for _ in range(n)]
        boot.append(statistics.mean(sample))
    boot.sort()
    lo = boot[int(0.025 * draws)]
    hi = boot[int(0.975 * draws)]
    return mean_diff, lo, hi


def render_3rep_markdown(
    records: list[dict[str, Any]],
    *,
    arms: list[str],
    reps: int,
    model_spec: str,
    task_ids: list[str],
) -> str:
    by_key: dict[tuple[str, str, int], dict[str, Any]] = {
        (r["task_id"], r["arm"], int(r["rep"])): r for r in records
    }
    complete_tasks = [
        tid
        for tid in task_ids
        if all((tid, arm, rep) in by_key for arm in arms for rep in range(1, reps + 1))
    ]
    n_tasks = len(complete_tasks)
    lines = [
        "# SWE-bench Pro V2 HARD-51, 3 replicates per arm",
        "",
        "- **Dataset:** [`ScaleAI/SWE-bench_Pro`]"
        "(https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) "
        f"(`v2.0.0`, official `HARD-51` split, `{n_tasks}/{len(task_ids)}` tasks × "
        f"`{len(arms)}` arms × `{reps}` reps = **`{n_tasks * len(arms) * reps}` trials**)",
        f"- **Agent & Model:** `pi` (`--mode json`, `--exposure direct`, Latin-square rotation "
        f"across both task and replicate) · `{model_spec}`",
        "- **Grading:** Official `SWE-bench Pro V2` `PatchReplay` verifier "
        "(`ghcr.io/scaleapi/swe-bench_pro-v2`, fresh pristine container per trial)",
        "",
        "## 1. Overall Summary Across All Replicates",
        "",
        "| Arm | Mean `Pass@1` (`± SE`) | `Majority@3` (`≥2/3`) | `Pass@3` (`≥1/3`) | "
        "`All@3` (`3/3`) | "
        "Mean `% Req Tests` | Gold-File F1 | Timeouts | MCP Used | Pure Agent (Med s) | "
        "Total Wall (Med s) | Output Tok (Med) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    if not complete_tasks:
        lines.append("\n*(No tasks have completed all replicates yet.)*\n")
        return "\n".join(lines)

    task_rates_by_arm: dict[str, list[float]] = {}
    for arm in arms:
        arm_rows = [by_key[(tid, arm, rep)] for tid in complete_tasks for rep in range(1, reps + 1)]
        per_task_passes = [
            sum(1 for rep in range(1, reps + 1) if by_key[(tid, arm, rep)]["resolved"])
            for tid in complete_tasks
        ]
        t_rates = [c / reps for c in per_task_passes]
        task_rates_by_arm[arm] = t_rates
        total_pass = sum(per_task_passes)
        total_trials = n_tasks * reps
        mean_p1 = 100.0 * total_pass / total_trials
        se_p1 = _cluster_se_pct(t_rates)
        maj3 = sum(1 for c in per_task_passes if c >= (reps // 2 + 1))
        pass3 = sum(1 for c in per_task_passes if c >= 1)
        all3 = sum(1 for c in per_task_passes if c == reps)
        mean_req = statistics.mean(r["pct_required_passed"] for r in arm_rows)
        mean_ff1 = statistics.mean(r["file_f1"] for r in arm_rows)
        timeouts = sum(1 for r in arm_rows if r["timed_out"])
        mcp_used = sum(1 for r in arm_rows if r["mcp_tool_calls"] > 0)
        med_pure = statistics.median(r["pure_agent_s"] for r in arm_rows)
        med_wall = statistics.median(r["wall_s"] for r in arm_rows)
        med_out = int(statistics.median(r["output_tokens"] for r in arm_rows))
        label = f"**{arm}**" if arm == "blastradius" else arm
        lines.append(
            f"| {label} | **{mean_p1:.1f}% ± {se_p1:.1f}%** (`{total_pass}/{total_trials}`) | "
            f"**{maj3}/{n_tasks}** ({100.0 * maj3 / n_tasks:.1f}%) | "
            f"{pass3}/{n_tasks} ({100.0 * pass3 / n_tasks:.1f}%) | "
            f"{all3}/{n_tasks} ({100.0 * all3 / n_tasks:.1f}%) | "
            f"{mean_req:.1f}% | {mean_ff1:.3f} | {timeouts}/{total_trials} | "
            f"{mcp_used}/{total_trials} | {med_pure:.1f} | {med_wall:.1f} | {med_out:,} |"
        )

    if "blastradius" in task_rates_by_arm:
        lines.extend(
            [
                "",
                "## 2. Paired Task-Clustered Bootstrap Deltas (`blastradius` − Competitor)",
                "",
                "| Comparison | Mean `Pass@1` Delta (pp) | 95% Paired Bootstrap CI (pp) | "
                "`Majority@3` Delta (tasks) |",
                "|---|---:|---:|---:|",
            ]
        )
        br_maj = sum(1 for r in task_rates_by_arm["blastradius"] if r >= 0.5)
        for other in arms:
            if other == "blastradius":
                continue
            mdiff, lo, hi = _paired_bootstrap_ci_pp(
                task_rates_by_arm["blastradius"], task_rates_by_arm[other]
            )
            o_maj = sum(1 for r in task_rates_by_arm[other] if r >= 0.5)
            dmaj = br_maj - o_maj
            lines.append(
                f"| `blastradius` vs `{other}` | `{mdiff:+.1f} pp` | "
                f"`[{lo:+.1f}, {hi:+.1f}] pp` | `{dmaj:+d}` ({br_maj} vs {o_maj}) |"
            )

    # Multi-file (>=4 gold files) stratum
    multi_tids = [
        tid for tid in complete_tasks if len(by_key[(tid, arms[0], 1)]["gold_files"]) >= 4
    ]
    if multi_tids:
        m_n = len(multi_tids)
        lines.extend(
            [
                "",
                f"## 3. Multi-File PR Stratum (`≥4` Gold Files, $N={m_n}$ Tasks × {reps} Reps "
                f"= {m_n * reps} Trials/Arm)",
                "",
                "| Arm | Mean `Pass@1` (`± SE`) | `Majority@3` | `Pass@3` | Mean `% Req Tests` | "
                "Gold-File F1 | Pure Agent (Med s) | Total Wall (Med s) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for arm in arms:
            m_rows = [by_key[(tid, arm, rep)] for tid in multi_tids for rep in range(1, reps + 1)]
            m_counts = [
                sum(1 for rep in range(1, reps + 1) if by_key[(tid, arm, rep)]["resolved"])
                for tid in multi_tids
            ]
            m_rates = [c / reps for c in m_counts]
            mp1 = 100.0 * sum(m_counts) / (m_n * reps)
            mse = _cluster_se_pct(m_rates)
            mmaj = sum(1 for c in m_counts if c >= (reps // 2 + 1))
            mp3 = sum(1 for c in m_counts if c >= 1)
            label = f"**{arm}**" if arm == "blastradius" else arm
            lines.append(
                f"| {label} | **{mp1:.1f}% ± {mse:.1f}%** (`{sum(m_counts)}/{m_n * reps}`) | "
                f"**{mmaj}/{m_n}** ({100.0 * mmaj / m_n:.1f}%) | "
                f"{mp3}/{m_n} ({100.0 * mp3 / m_n:.1f}%) | "
                f"{statistics.mean(r['pct_required_passed'] for r in m_rows):.1f}% | "
                f"{statistics.mean(r['file_f1'] for r in m_rows):.3f} | "
                f"{statistics.median(r['pure_agent_s'] for r in m_rows):.1f} | "
                f"{statistics.median(r['wall_s'] for r in m_rows):.1f} |"
            )

    lines.extend(
        [
            "",
            "## 4. Per-Task Replicate Breakdown (`Passes/3` · `Med Pure s`)",
            "",
            "| # | Repository & Task | Gold Files | " + " | ".join(f"`{a}`" for a in arms) + " |",
            "|---:|---|---:|" + "|".join("---:" for _ in arms) + "|",
        ]
    )
    for idx, tid in enumerate(complete_tasks, 1):
        g_len = len(by_key[(tid, arms[0], 1)]["gold_files"])
        short = tid.removeprefix("instance_").split("-v")[0][:44]
        cells = []
        for arm in arms:
            rs = [by_key[(tid, arm, rep)] for rep in range(1, reps + 1)]
            p_cnt = sum(1 for r in rs if r["resolved"])
            med_p = statistics.median(r["pure_agent_s"] for r in rs)
            cells.append(f"**{p_cnt}/{reps}** · {med_p:.0f}s")
        lines.append(f"| {idx} | `{short}` | {g_len} | " + " | ".join(cells) + " |")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage-dir", type=Path, default=DEFAULT_STAGE)
    ap.add_argument("--env-file", type=Path, default=DEFAULT_STAGE / ".env")
    ap.add_argument(
        "--ids-file",
        type=Path,
        default=DEFAULT_STAGE / "SWE-bench_Pro-os/v2/hard51_ids.txt",
    )
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--thinking", default="low")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--arms", default=",".join(ARMS_DEFAULT))
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--limit", type=int, default=51)
    ap.add_argument("--evict-image-after-task", action="store_true", default=True)
    ap.add_argument(
        "--report-md",
        type=Path,
        default=REPO_ROOT / "benchmarks/SWEBENCH_PRO_HARD51_3REP.md",
    )
    ap.add_argument(
        "--report-json",
        type=Path,
        default=REPO_ROOT / "benchmarks/swebench_pro_hard51_3rep.json",
    )
    args = ap.parse_args()

    extra_env = _load_env_file(args.env_file)
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    task_ids = [ln.strip() for ln in args.ids_file.read_text().splitlines() if ln.strip()][
        : args.limit
    ]

    all_records: list[dict[str, Any]] = []
    reused_counter: Counter[str] = Counter()
    executed_counter: Counter[str] = Counter()

    for t_idx, tid in enumerate(task_ids):
        missing_work: list[tuple[int, str]] = []
        cached_for_task: dict[tuple[int, str], dict[str, Any]] = {}
        for rep in range(1, args.reps + 1):
            rot = (t_idx + rep - 1) % len(arms)
            ordered_arms = arms[rot:] + arms[:rot]
            for arm in ordered_arms:
                existing = find_existing_rep_record(args.stage_dir, rep, tid, arm)
                if existing is not None:
                    cached_for_task[(rep, arm)] = existing
                else:
                    missing_work.append((rep, arm))

        if not missing_work:
            for rep in range(1, args.reps + 1):
                for arm in arms:
                    all_records.append(cached_for_task[(rep, arm)])
                    reused_counter[arm] += 1
            print(
                f"=== Task {t_idx + 1}/{len(task_ids)}: {tid[:48]} | "
                f"all {args.reps}x{len(arms)} cached ===",
                flush=True,
            )
            continue

        print(
            f"\n=== Task {t_idx + 1}/{len(task_ids)}: {tid[:48]} | "
            f"running {len(missing_work)} missing trial(s): {missing_work} ===",
            flush=True,
        )
        img = f"ghcr.io/scaleapi/swe-bench_pro-v2:{tid}"
        _ensure_docker_image(img)

        by_rep_missing: dict[int, list[str]] = defaultdict(list)
        for rep, arm in missing_work:
            by_rep_missing[rep].append(arm)

        for rep in range(1, args.reps + 1):
            run_dir = args.stage_dir / "runs" / f"hard51_rep{rep}"
            run_dir.mkdir(parents=True, exist_ok=True)
            for arm in by_rep_missing.get(rep, []):
                rec = run_trial(
                    task_id=tid,
                    arm=arm,
                    stage_dir=args.stage_dir,
                    run_dir=run_dir,
                    model_spec=args.model,
                    thinking=args.thinking,
                    timeout_s=args.timeout,
                    extra_env=extra_env,
                    resume=True,
                )
                rec_with_rep = dict(rec)
                rec_with_rep["rep"] = rep
                rec_with_rep["source_run"] = f"hard51_rep{rep}"
                cached_for_task[(rep, arm)] = rec_with_rep
                executed_counter[arm] += 1
                print(
                    f"  [rep={rep} {arm:15s}] resolved={str(rec['resolved']):5s} | "
                    f"req={rec['required_passed']}/{rec['required_total']} "
                    f"({rec['pct_required_passed']:5.1f}%) | F1={rec['file_f1']:.2f} | "
                    f"mcp={rec['mcp_tool_calls']:2d} | turns={rec['turns']:2d} | "
                    f"pure={rec['pure_agent_s']:5.1f}s | wall={rec['wall_s']:5.1f}s",
                    flush=True,
                )

            for arm in arms:
                if (rep, arm) in cached_for_task:
                    all_records.append(cached_for_task[(rep, arm)])

        md = render_3rep_markdown(
            all_records,
            arms=arms,
            reps=args.reps,
            model_spec=args.model,
            task_ids=task_ids,
        )
        args.report_md.write_text(md, encoding="utf-8")
        args.report_json.write_text(json.dumps(all_records, indent=2), encoding="utf-8")

        if args.evict_image_after_task:
            subprocess.run(["docker", "rmi", img], capture_output=True, check=False)

    md = render_3rep_markdown(
        all_records,
        arms=arms,
        reps=args.reps,
        model_spec=args.model,
        task_ids=task_ids,
    )
    args.report_md.write_text(md, encoding="utf-8")
    args.report_json.write_text(json.dumps(all_records, indent=2), encoding="utf-8")
    print(
        f"\nCompleted HARD-51 x {args.reps}-rep evaluation! "
        f"Reused={dict(reused_counter)}, NewlyExecuted={dict(executed_counter)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
