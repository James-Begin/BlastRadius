"""The local BlastRadius command line interface."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

import relate

from . import __version__
from .paths import validate_seed_destination
from .queries import ImpactAnalyzer
from .store import export_seed, read_graph, read_snapshot_info, write_graph


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        prog="blast-radius",
        description="Explain repository changes across imports, HTTP and config.",
    )
    result.add_argument("--version", action="version", version=f"BlastRadius {__version__}")
    commands = result.add_subparsers(dest="command", required=True)
    index = commands.add_parser("index", help="Build a native Relate graph of a local repository")
    index.add_argument("repository", type=Path)
    index.add_argument("--db", type=Path, default=Path(".blastradius/project.rl"))
    index.add_argument("--seed", type=Path, help="Also write a portable JSON graph")
    index.add_argument("--no-history", action="store_true", help="Skip Git co-change analysis")
    index.add_argument("--max-commits", type=int, default=200)
    index.add_argument(
        "--scan-osv", action="store_true", help="Fetch live OSV advisories for pinned packages"
    )
    index.add_argument(
        "--embeddings",
        action="store_true",
        help="Create local CPU semantic vectors (semantic extra)",
    )
    index.add_argument("--max-symbols", type=int, default=2000)
    index.add_argument("--cache-dir", type=Path, default=Path(".blastradius"))
    index.add_argument(
        "--first-party-git",
        action="store_true",
        help="Compose Relate's preinstalled git-to-graph extension in a temporary store",
    )
    index.add_argument("--relate-binary", default="relate")
    index.add_argument("--relate-config", type=Path)
    _json_flag(index)

    impact = commands.add_parser("impact", help="Explain files potentially affected by an entity")
    impact.add_argument("entity", nargs="+", help="Exact id, relative file path, env key, or name")
    _database(impact)
    impact.add_argument("--hops", type=int, default=3, help="Dependency depth (1–8)")
    impact.add_argument(
        "--max-results", type=int, default=500, help="Maximum affected files (default: 500)"
    )
    _json_flag(impact)

    search = commands.add_parser("search", help="Find indexed entity ids by substring")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=25)
    search.add_argument("--no-semantic", action="store_true")
    _database(search)
    _json_flag(search)

    export = commands.add_parser("export", help="Export a native store as a versioned JSON seed")
    export.add_argument("destination", type=Path)
    _database(export)

    audit = commands.add_parser("audit", help="Analyze tracked Git changes against a commit")
    audit.add_argument("repository", type=Path)
    audit.add_argument("--base", default="HEAD")
    audit.add_argument("--hops", type=int, default=3)
    audit.add_argument(
        "--max-results", type=int, default=500, help="Maximum affected files (default: 500)"
    )
    _database(audit)
    _json_flag(audit)
    cves = commands.add_parser(
        "cves", help="Triage indexed advisories by observed endpoint reachability"
    )
    _database(cves)
    _json_flag(cves)
    return result


def _database(command: argparse.ArgumentParser) -> None:
    command.add_argument("--db", type=Path, default=Path(".blastradius/project.rl"))


def _json_flag(command: argparse.ArgumentParser) -> None:
    command.add_argument("--json", action="store_true", help="Print machine-readable JSON")


def _index(args) -> dict:
    root = args.repository.resolve()
    if not root.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")
    if not 1 <= args.max_commits <= 10000:
        raise ValueError("max-commits must be between 1 and 10000")
    if args.seed:
        validate_seed_destination(args.seed, args.db)
    from .pipeline import build_graph

    graph = build_graph(
        root,
        max_commits=args.max_commits,
        history=not args.no_history,
        scan_cves=args.scan_osv,
        embeddings=args.embeddings,
        cache_dir=args.cache_dir,
        max_symbols=args.max_symbols,
    )
    if args.first_party_git:
        from .relate_git import add_first_party_git

        add_first_party_git(
            graph,
            root,
            relate_binary=args.relate_binary,
            config_home=args.relate_config,
            max_commits=args.max_commits,
        )
    graph.metadata.update({"repository": root.name, "blastradius_version": __version__})
    identity = _git_identity(root)
    if identity:
        graph.metadata["git"] = identity
    write_graph(graph, args.db)
    if args.seed:
        export_seed(graph, args.seed)
    return {
        "database": str(args.db),
        "seed": str(args.seed) if args.seed else None,
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "labels": dict(sorted(Counter(node.label for node in graph.nodes.values()).items())),
        "warnings": sorted(set(graph.warnings)),
        "metadata": graph.metadata,
    }


def _git(repo: Path, *arguments: str) -> bytes:
    try:
        process = subprocess.run(
            ["git", "-C", str(repo), *arguments],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("Git command timed out after 30 seconds") from error
    if process.returncode:
        raise ValueError("Git command failed: " + process.stderr.decode(errors="replace").strip())
    return process.stdout


def _git_identity(repository: Path) -> dict | None:
    """Identify history and indexed scope without storing paths or private remote URLs."""
    try:
        top = Path(
            os.fsdecode(_git(repository, "rev-parse", "--show-toplevel")).removesuffix("\n")
        ).resolve()
        relative = repository.relative_to(top).as_posix()
        return {
            "root_commits": sorted(
                _git(repository, "rev-list", "--max-parents=0", "HEAD").decode().splitlines()
            ),
            "indexed_subdirectory": "" if relative == "." else relative,
            "commit": _git(repository, "rev-parse", "--verify", "HEAD").decode().strip(),
            "shallow": _git(repository, "rev-parse", "--is-shallow-repository").strip() == b"true",
        }
    except (OSError, ValueError):
        return None


def _audit(args) -> dict:
    return audit_repository(
        args.db, args.repository, base=args.base, hops=args.hops, max_results=args.max_results
    )


def audit_repository(
    database: Path,
    repository: Path,
    *,
    base: str = "HEAD",
    hops: int = 3,
    max_results: int = 500,
) -> dict:
    if type(hops) is not int or not isinstance(base, str):
        raise ValueError("Invalid audit depth or base revision")
    comparison_base = base
    if not 1 <= hops <= 8:
        raise ValueError("hops must be between 1 and 8")
    if type(max_results) is not int or max_results < 1:
        raise ValueError("max_results must be positive")
    root = repository.resolve()
    top = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel")).removesuffix("\n")).resolve()
    if top != root:
        raise ValueError("Audit repository must be the Git repository root")
    base = _git(root, "rev-parse", "--verify", "--end-of-options", f"{comparison_base}^{{commit}}")
    staged_names = _git(
        root,
        "diff",
        "--cached",
        "--no-renames",
        "--no-ext-diff",
        "--name-only",
        "-z",
        base.decode().strip(),
        "--",
    )
    working_names = _git(root, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", "--")
    # Inspect each state independently: staged and working-tree edits may cancel
    # in a base-to-working-tree diff even though the next commit changes a file.
    changed = sorted(
        {
            os.fsdecode(name)
            for name in staged_names.split(b"\0") + working_names.split(b"\0")
            if name
        }
    )
    info = read_snapshot_info(database)
    identity = _git_identity(root)
    indexed_identity = info["metadata"].get("git")
    identity_warnings = []
    if (
        not isinstance(indexed_identity, dict)
        or not indexed_identity.get("root_commits")
        or "indexed_subdirectory" not in indexed_identity
        or not identity
    ):
        identity_warnings.append(
            "The saved index has no Git repository identity; audit coverage cannot be verified."
        )
    else:
        if indexed_identity.get("indexed_subdirectory"):
            raise ValueError(
                "The saved index covers a subdirectory; re-index the Git repository root"
            )
        if indexed_identity.get("root_commits") != identity["root_commits"]:
            if indexed_identity.get("shallow") or identity["shallow"]:
                identity_warnings.append(
                    "Shallow Git history prevents verifying the saved index repository identity."
                )
            else:
                raise ValueError("The saved index belongs to a different Git repository")
        if indexed_identity.get("commit") != identity["commit"]:
            identity_warnings.append(
                "The saved index was built at a different Git commit; "
                "re-index for current coverage."
            )
    present = set()
    with relate.connect(str(database), read_only=True) as connection:
        for start in range(0, len(changed), 500):
            present.update(
                row["id"]
                for row in connection.execute(
                    "MATCH(f:File) WHERE f.id IN $ids RETURN f.id AS id",
                    {"ids": [f"File:{path}" for path in changed[start : start + 500]]},
                )
            )
    indexed = [f"File:{path}" for path in changed if f"File:{path}" in present]
    missing = [path for path in changed if f"File:{path}" not in present]
    analysis = (
        ImpactAnalyzer(database).impact(indexed, hops=hops, max_results=max_results)
        if indexed
        else {
            "roots": [],
            "affected": [],
            "co_change_warnings": [],
            "suggested_tests": [],
            "hops": hops,
            "truncated": False,
            "engine_elapsed_ms": 0.0,
        }
    )
    analysis.update(
        {"changed_files": changed, "unindexed_changes": missing, "base": comparison_base}
    )
    analysis["warnings"] = list(info["warnings"]) + identity_warnings
    if missing:
        analysis["warnings"].append(
            "Some changed files are unindexed; impact coverage is incomplete."
        )
    analysis["warnings"].append(
        "Tracked changes only; results use the saved index. Re-index after dependency changes."
    )
    return analysis


def _print_impact(result: dict) -> None:
    print(f"{len(result['affected'])} potentially affected file(s) · {result['hops']} hops")
    for item in result["affected"]:
        print(f"  {item['path']} ({item['hops']} hop(s))")
        for step in item["evidence"]:
            kind = step.get("kind", step["type"])
            location = step.get("file", step["source"].removeprefix("File:"))
            line = f":{step['line']}" if step.get("line") else ""
            print(f"    {kind}: {step['source']} → {step['target']} [{location}{line}]")
    for ghost in result["co_change_warnings"]:
        evidence = ghost["evidence"]
        print(
            f"  Historical warning: {ghost['source']} ↔ {ghost['partner']} "
            f"({evidence['shared_commits']} shared commits; "
            f"{evidence['confidence']:.0%} directional confidence)"
        )
    if result["suggested_tests"]:
        print("Suggested tests: " + ", ".join(result["suggested_tests"]))
    if result["truncated"]:
        print("Result limit reached; narrow the target or reduce depth.")
    for warning in result.get("warnings", []):
        print(f"Warning: {warning}", file=sys.stderr)
    print(f"Relate query time: {result['engine_elapsed_ms']:.3f} ms")


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "index":
            result = _index(args)
            if not args.json:
                print(f"Indexed {result['nodes']} entities and {result['edges']} relationships")
                print(f"Native Relate store: {result['database']}")
                if result["seed"]:
                    print(f"Portable seed: {result['seed']}")
                for warning in result["warnings"]:
                    print(f"Warning: {warning}", file=sys.stderr)
                return 0
        elif args.command == "impact":
            info = read_snapshot_info(args.db)
            result = ImpactAnalyzer(args.db).impact(
                args.entity, hops=args.hops, max_results=args.max_results
            )
            result["warnings"] = info["warnings"]
        elif args.command == "audit":
            result = _audit(args)
        elif args.command == "search":
            from .search import search_code_graph

            result = search_code_graph(
                args.db, args.query, limit=args.limit, semantic=not args.no_semantic
            )
            if not args.json:
                for match in result["matches"]:
                    print(match["id"])
                return 0
        elif args.command == "cves":
            from .supplychain import triage_database

            result = triage_database(args.db)
            if not args.json:
                for finding in result["findings"]:
                    print(
                        f"{finding['advisory_id']} {finding['package']}@{finding['version']}: "
                        f"{finding['state']}"
                    )
                print(json.dumps(result["counts"]))
                return 0
        else:
            validate_seed_destination(args.destination, args.db)
            export_seed(read_graph(args.db), args.destination)
            print(f"Exported {args.destination}")
            return 0
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            _print_impact(result)
        return 0
    except (OSError, ValueError, relate.Error) as error:
        print(f"blast-radius: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
