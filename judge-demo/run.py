"""Run the real CLI against a pinned two-file Git fixture."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from blastradius.transactional_diff import ORPHAN_ROUTE_CYPHER

DEMO = Path(__file__).resolve().parent
CLI = [sys.executable, "-m", "blastradius"]
ENV = {**os.environ, "DO_NOT_TRACK": "1"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(args, cwd, status=0):
    result = subprocess.run(args, cwd=cwd, env=ENV, text=True, capture_output=True)
    if result.returncode != status:
        raise RuntimeError(
            f"{' '.join(map(str, args))} returned {result.returncode}, expected {status}\n"
            f"{result.stdout}{result.stderr}"
        )
    return result.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, help="Write the raw reports to this directory")
    args = parser.parse_args()
    fixture = DEMO / "fixture"
    lock = json.loads((DEMO / "fixture.sha256.json").read_text())
    actual = {
        path.relative_to(fixture).as_posix(): sha256(path)
        for path in fixture.rglob("*")
        if path.is_file()
    }
    require(actual == lock, "Fixture contents differ from their SHA-256 pins")
    require(
        (DEMO / "invariant.cypher").read_text().split() == ORPHAN_ROUTE_CYPHER.split(),
        "Published invariant differs from the native check",
    )

    with tempfile.TemporaryDirectory(prefix="blastradius-judge-") as directory:
        scratch = Path(directory)
        repo = scratch / "source"
        shutil.copytree(fixture, repo)
        command(["git", "init", "-q"], repo)
        command(["git", "add", "--", *sorted(lock)], repo)
        command(
            [
                "git",
                "-c",
                "user.name=BlastRadius",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                "Pinned judge fixture",
            ],
            repo,
        )
        db = scratch / "baseline.rl"
        seed = scratch / "baseline.seed.json"
        command(
            [*CLI, "index", str(repo), "--db", str(db), "--seed", str(seed), "--no-history"], repo
        )
        graph = json.loads(seed.read_text())
        boundary_edges = [
            edge
            for edge in graph["edges"]
            if edge["type"] in {"CALLS_ROUTE", "EXPOSES_ROUTE"}
            and edge["source"].startswith("File:")
        ]
        original_route = "Endpoint:GET /document-status"
        require(
            {(e["source"], e["type"], e["target"], e["properties"]["line"]) for e in boundary_edges}
            == {
                ("File:api/main.py", "EXPOSES_ROUTE", original_route, 6),
                ("File:web/poll.ts", "CALLS_ROUTE", original_route, 2),
            },
            "The real index did not produce the expected route relationships",
        )
        baseline = sha256(db)
        for edge in boundary_edges:
            print(
                f"{edge['source'][5:]}:{edge['properties']['line']} "
                f"-[:{edge['type']}]-> {edge['target'][9:]}"
            )
        evidence = {"baseline_relationships": boundary_edges, "runs": []}
        for name, patch, status, verdict in [
            ("Backend only", "handler.patch", 2, "ACTION_REQUIRED"),
            ("Backend + caller", "caller.patch", 0, "CLEAN"),
        ]:
            command(["git", "apply", str(DEMO / patch)], repo)
            diff = command(["git", "diff", "--no-ext-diff", "--no-color", "HEAD"], repo)
            before = sha256(db)
            report = json.loads(
                command(
                    [
                        *CLI,
                        "what-if",
                        str(repo),
                        "--db",
                        str(db),
                        "--fail-on",
                        "findings",
                        "--json",
                    ],
                    repo,
                    status,
                )
            )
            after = sha256(db)
            tx = report["transaction"]
            require(report["verdict"] == verdict, f"Unexpected {name} verdict")
            require(
                before == after == baseline == tx["source_store_sha256"]
                and tx["source_store_unchanged"]
                and tx["rollback_verified"],
                f"{name} did not preserve the baseline",
            )
            print(f"\n{name}: {verdict} (exit {status})")
            if status == 2:
                findings = report["broken_boundaries"]
                require(len(findings) == 1, "Expected exactly one boundary finding")
                finding = findings[0]
                expected = {
                    "kind": "ORPHANED_ROUTE",
                    "caller_file": "web/poll.ts",
                    "caller_line": 2,
                    "handler_file": "api/main.py",
                    "previous_handler_line": 6,
                    "old_route": "GET /document-status",
                    "replacement_route": "GET /documents/status",
                    "replacement_handler_line": 6,
                }
                require(
                    all(finding.get(key) == value for key, value in expected.items()),
                    "Unexpected source location or route finding",
                )
                print(f"{finding['kind']}: {finding['detail']}")
            else:
                require(
                    not report["broken_boundaries"], "The companion edit left a boundary finding"
                )
                print("web/poll.ts:2 and api/main.py:6 now agree on GET /documents/status.")
            print(f"Baseline SHA-256 before: {before}")
            print(f"Baseline SHA-256 after:  {after}")
            print("Rollback verified.")
            evidence["runs"].append(
                {
                    "name": name,
                    "diff": diff,
                    "exit_code": status,
                    "sha256_before": before,
                    "sha256_after": after,
                    "report": report,
                }
            )
        if args.evidence is not None:
            args.evidence.mkdir(parents=True, exist_ok=True)
            (args.evidence / "native-demo.json").write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    main()
