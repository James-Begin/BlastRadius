"""Evaluate the coding MCP tool on a preregistered set of upstream diffs."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

CASES = Path(__file__).with_name("verify_diff_cases.json")
ENV = {**os.environ, "DO_NOT_TRACK": "1"}
FINDING = re.compile(
    r"(?:\*\*(ORPHANED_ROUTE|ORPHANED_CONTRACT|UNDECLARED_ENV|SERVICE_ENV_MISSING|"
    r"NEWLY REACHABLE CVE)\*\*:|"
    r"\b(SIGNATURE DRIFT|SYNTAX ERROR):|\b(REMOVED symbol|Paired schema) `)"
)


def run(args, cwd, **kwargs):
    return subprocess.run(
        args, cwd=cwd, env=ENV, check=True, stdout=subprocess.PIPE, timeout=240, **kwargs
    ).stdout


async def gate(worktree, store):
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "blastradius.mcp_server",
            "--profile",
            "coding",
            "--db",
            str(store),
            "--repo",
            str(worktree),
            "--transactional",
        ],
        env={"DO_NOT_TRACK": "1"},
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(
                "verify_diff", {"base": "HEAD", "transactional": True, "max_tokens": 16000}
            )
            response = "\n".join(item.text for item in result.content if item.type == "text")
            if result.isError:
                raise RuntimeError(response)
            return response


def parse_findings(response):
    findings = defaultdict(list)
    for line in response.splitlines():
        if match := FINDING.search(line):
            name = next(group for group in match.groups() if group)
            findings[name.upper().replace(" ", "_")].append(line.strip())
    return dict(findings)


async def evaluate(case, clones):
    clone = clones / case["clone"]
    parent, commit = case["parent"], case["commit"]
    actual_parent = run(["git", "rev-parse", f"{commit}^"], clone, text=True).strip()
    if actual_parent != parent:
        raise ValueError(f"{case['id']} has a different first parent: {actual_parent}")
    changes = run(
        [
            "git",
            "diff",
            "--no-ext-diff",
            "--binary",
            "--no-renames",
            parent,
            commit,
            "--",
            *case.get("paths", []),
        ],
        clone,
    )
    with tempfile.TemporaryDirectory(prefix="blastradius-verify-") as folder:
        scratch = Path(folder)
        worktree, store = scratch / "source", scratch / "baseline.rl"
        run(["git", "worktree", "add", "--quiet", "--detach", str(worktree), parent], clone)
        try:
            run(
                [
                    sys.executable,
                    "-m",
                    "blastradius",
                    "index",
                    str(worktree),
                    "--no-history",
                    "--db",
                    str(store),
                ],
                scratch,
            )
            before = hashlib.sha256(store.read_bytes()).hexdigest()
            run(["git", "apply", "--index", "--whitespace=nowarn"], worktree, input=changes)
            response = await asyncio.wait_for(gate(worktree, store), timeout=240)
            after = hashlib.sha256(store.read_bytes()).hexdigest()
            if before != after:
                raise RuntimeError("MCP changed the baseline store")
        finally:
            run(["git", "worktree", "remove", "--force", str(worktree)], clone)
    verdict = re.search(r"^Gate: (CLEAN|ACTION REQUIRED)\b", response, re.MULTILINE)
    if not verdict:
        raise RuntimeError(f"Gate verdict missing\n{response}")
    findings = parse_findings(response)
    if (verdict[1] == "ACTION REQUIRED") != bool(findings):
        raise RuntimeError(f"Gate and parsed findings disagree\n{response}")
    expected = case["expected"]
    matches = [
        name
        for name, terms in expected.items()
        if any(all(term in line for term in terms) for line in findings.get(name, []))
    ]
    return {
        "diff_sha256": hashlib.sha256(changes).hexdigest(),
        "verdict": verdict[1].replace(" ", "_"),
        "findings": findings,
        "hits": matches,
        "misses": sorted(set(expected) - set(matches)),
        "unexpected_invariants": sorted(set(findings) - set(expected)),
        "baseline_sha256": before,
        "baseline_unchanged": before == after,
        "mcp_response": response,
    }


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=CASES)
    parser.add_argument("--clones", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = args.manifest.read_bytes()
    cases = json.loads(manifest)["cases"]
    results = []
    totals = defaultdict(Counter)
    errors = 0
    for case in cases:
        print(f"Checking {case['id']}", flush=True)
        try:
            result = await evaluate(case, args.clones.resolve())
        except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as exc:
            result = {"error": str(exc)}
            errors += 1
        if "error" not in result:
            if case["cohort"] != "known positive control":
                for key, label in (
                    ("hits", "hits"),
                    ("misses", "misses"),
                    ("unexpected_invariants", "unexpected_invariants"),
                ):
                    for invariant in result[key]:
                        totals[invariant][label] += 1
            print(
                result["verdict"],
                result["hits"],
                result["misses"],
                result["unexpected_invariants"],
                flush=True,
            )
        else:
            print(result["error"], flush=True)
        results.append({"id": case["id"], **result})
    args.output.write_text(
        json.dumps(
            {
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                "python": sys.version.split()[0],
                "errors": errors,
                "held_out_by_invariant": totals,
                "cases": results,
            },
            indent=2,
        )
        + "\n"
    )
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
