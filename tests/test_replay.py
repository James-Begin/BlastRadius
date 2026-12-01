"""Replay bundles R1-R3 and checkout run offline against the committed baselines."""

from __future__ import annotations

from pathlib import Path

from blastradius.cli import main as cli_main
from blastradius.replay import format_replay_markdown, run_replay

ROOT = Path(__file__).resolve().parents[1]


def test_checkout_and_r1_r2_r3_replays_preserve_baseline_and_print_both_spans():
    res_all = run_replay("all")
    by_case = {c["case"]: c for c in res_all["cases"]}
    assert set(by_case) == {"r1", "r2", "r3", "checkout"}
    assert res_all["all_passed"] is True

    for cid in ("r1", "r2", "checkout"):
        case = by_case[cid]
        assert case["backend_only"]["verdict"] == "ACTION_REQUIRED"
        assert case["paired"]["verdict"] == "CLEAN"
        assert case["baseline_unchanged"] is True

    r1_routes = [
        b
        for b in by_case["r1"]["backend_only"]["broken_boundaries"]
        if b["kind"] == "ORPHANED_ROUTE"
    ]
    assert len(r1_routes) == 1
    brk = r1_routes[0]
    assert brk["caller_file"] == "frontend/src/services/ConnectAPI.ts"
    assert brk["caller_line"] == 25
    assert brk["handler_file"] == "backend/score.py"
    assert brk["previous_handler_line"] == 971
    assert brk["replacement_route"] == "POST /backend_connection_configuration"
    assert brk["replacement_handler_line"] == 968

    md = format_replay_markdown(by_case["r1"])
    assert "frontend/src/services/ConnectAPI.ts:25" in md
    assert "backend/score.py:971" in md
    assert "backend/score.py:968" in md
    assert "baseline unchanged: True" in md

    r3_back_callers = {
        b["caller_file"]
        for b in by_case["r3"]["backend_only"]["broken_boundaries"]
        if b["kind"] == "ORPHANED_ROUTE"
    }
    assert r3_back_callers == {"frontend/src/services/GetFiles.ts", "backend/locustperf.py"}
    r3_pair_callers = {
        b["caller_file"]
        for b in by_case["r3"]["paired"]["broken_boundaries"]
        if b["kind"] == "ORPHANED_ROUTE"
    }
    assert r3_pair_callers == {"backend/locustperf.py"}
    assert by_case["r3"]["baseline_unchanged"] is True


def test_what_if_cli_fail_on_findings_returns_nonzero_exit_code(tmp_path: Path):
    fixture = ROOT / "examples" / "checkout"
    db = tmp_path / "checkout.rl"
    assert cli_main(["index", str(fixture), "--db", str(db), "--no-history"]) == 0

    broken_main = tmp_path / "broken_main.py"
    broken_main.write_text(
        (fixture / "api" / "main.py")
        .read_text(encoding="utf-8")
        .replace('"/checkout"', '"/orders/checkout"'),
        encoding="utf-8",
    )
    fixed_client = tmp_path / "fixed_checkout.ts"
    fixed_client.write_text(
        (fixture / "web" / "checkout.ts")
        .read_text(encoding="utf-8")
        .replace("'/checkout'", "'/orders/checkout'"),
        encoding="utf-8",
    )

    assert (
        cli_main(
            [
                "what-if",
                str(fixture),
                "--db",
                str(db),
                "--overlay",
                f"api/main.py={broken_main}",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "what-if",
                str(fixture),
                "--db",
                str(db),
                "--fail-on",
                "findings",
                "--overlay",
                f"api/main.py={broken_main}",
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "what-if",
                str(fixture),
                "--db",
                str(db),
                "--fail-on",
                "findings",
                "--overlay",
                f"api/main.py={broken_main}",
                "--overlay",
                f"web/checkout.ts={fixed_client}",
            ]
        )
        == 0
    )
