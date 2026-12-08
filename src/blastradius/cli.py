"""The local BlastRadius command line interface."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from contextlib import nullcontext
from pathlib import Path

import relate

from . import __version__
from .paths import validate_seed_destination
from .queries import ImpactAnalyzer
from .store import _parse_snapshot, export_seed, read_graph, read_snapshot_info, write_graph

AGENT_HARNESS_VARS = ("CLAUDECODE", "CURSOR_AGENT", "CODEX_SANDBOX", "BLAST_RADIUS_AGENT_MODE")


def _default_brief_mode() -> str:
    if os.environ.get("BLAST_RADIUS_AGENT_MODE") == "0":
        return "markdown"
    if any(os.environ.get(var) for var in AGENT_HARNESS_VARS) and not sys.stdout.isatty():
        return "toon"
    return "markdown"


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
    _database(audit)
    _json_flag(audit)
    cves = commands.add_parser(
        "cves", help="Triage indexed advisories by observed endpoint reachability"
    )
    _database(cves)
    _json_flag(cves)

    brief = commands.add_parser(
        "brief", help="Print a token-budgeted pre-edit impact brief with code slices"
    )
    brief.add_argument(
        "entity", nargs="*", help="Exact id, relative file path, path:symbol, env key, or name"
    )
    brief.add_argument("--query", help="Symbol or concept search query spanning the task")
    brief.add_argument("--repo", type=Path, help="Repository root for L<n>: code slices")
    brief.add_argument("--hops", type=int, default=3, help="Dependency depth (1–8)")
    brief.add_argument("--max-tokens", type=int, default=5200, help="Token budget (200–16000)")
    brief.add_argument("--no-slices", action="store_true", help="Omit source code slices")
    brief.add_argument("--mode", choices=("markdown", "toon"), default=None)
    _database(brief)
    _json_flag(brief)
    review = commands.add_parser(
        "review", help="Print a token-budgeted diff review gate (impact, ghost partners, tests)"
    )
    review.add_argument("repository", type=Path, nargs="?", default=Path("."))
    review.add_argument("--base", default="HEAD", help="Git revision to diff against")
    review.add_argument("--hops", type=int, default=3, help="Dependency depth (1–8)")
    review.add_argument("--max-tokens", type=int, default=1500, help="Token budget (200–16000)")
    review.add_argument("--sync", action="store_true", help="Incrementally sync dirty files first")
    review.add_argument("--no-slices", action="store_true", help="Omit source code slices")
    review.add_argument("--mode", choices=("markdown", "toon"), default=None)
    _database(review)
    _json_flag(review)

    sync = commands.add_parser(
        "sync", help="Incrementally refresh modified source files in an existing .rl store"
    )
    sync.add_argument("repository", type=Path, nargs="?", default=Path("."))
    _database(sync)
    _json_flag(sync)

    init_agent = commands.add_parser(
        "init-agent", help="Install the BlastRadius SKILL.md routing guide for coding agents"
    )
    init_agent.add_argument("repository", type=Path, nargs="?", default=Path("."))
    init_agent.add_argument(
        "--target", choices=("claude", "cursor", "agents", "all"), default="claude"
    )
    _json_flag(init_agent)

    what_if = commands.add_parser(
        "what-if",
        help="Run a Relate transactional rollback check on working-tree or counterfactual edits",
    )
    what_if.add_argument("repository", type=Path, nargs="?", default=Path("."))
    what_if.add_argument("--base", default="HEAD", help="Git revision to diff against")
    what_if.add_argument(
        "--overlay",
        action="append",
        default=[],
        metavar="REL_PATH=SOURCE_FILE",
        help="Counterfactual file replacement (use REL_PATH= to simulate deletion)",
    )
    what_if.add_argument(
        "--fail-on",
        choices=("findings", "none"),
        default="none",
        help="Return exit code 2 when verdict is ACTION_REQUIRED ('findings') or always 0 ('none')",
    )
    what_if.add_argument(
        "--strict",
        action="store_true",
        help="Alias for --fail-on findings (nonzero exit on ACTION_REQUIRED)",
    )
    _database(what_if)
    _json_flag(what_if)

    replay = commands.add_parser(
        "replay",
        help="Replay committed upstream route changes (r1, r2, r3, checkout, all) offline",
    )
    replay.add_argument(
        "case",
        nargs="?",
        default="r1",
        help="Replay identifier: r1, r2, r3, checkout, or all (default: r1)",
    )
    replay.add_argument(
        "--replays-dir",
        type=Path,
        default=None,
        help="Optional path to demos/replays directory",
    )
    _json_flag(replay)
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

    identity = _git_snapshot(root)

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
    from .agent_brief import _repo_file_fingerprints

    graph.metadata.update(
        {
            "repository": root.name,
            "blastradius_version": __version__,
            "file_fingerprints": _repo_file_fingerprints(root),
        }
    )
    if identity:
        _confirm_git_snapshot(root, identity)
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


def _git_snapshot(repository: Path) -> dict | None:
    """Record whether this snapshot was built before any tracked or untracked edits."""
    identity = _git_identity(repository)
    if identity is not None:
        identity["clean"] = _git_worktree_clean(repository)
    return identity


def _git_worktree_clean(repository: Path) -> bool:
    return not _git(repository, "status", "--porcelain=v1", "--untracked-files=all")


def _confirm_git_snapshot(repository: Path, identity: dict) -> None:
    if identity["clean"]:
        head = _git(repository, "rev-parse", "--verify", "HEAD").decode().strip()
        identity["clean"] = head == identity["commit"] and _git_worktree_clean(repository)


def _audit(args) -> dict:
    return audit_repository(args.db, args.repository, base=args.base, hops=args.hops)


def audit_repository(
    database: Path,
    repository: Path,
    *,
    base: str = "HEAD",
    hops: int = 3,
    connection: object = None,
) -> dict:
    if type(hops) is not int or not isinstance(base, str):
        raise ValueError("Invalid audit depth or base revision")
    comparison_base = base
    if not 1 <= hops <= 8:
        raise ValueError("hops must be between 1 and 8")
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
    cm = (
        nullcontext(connection)
        if connection is not None
        else relate.connect(str(database), read_only=True)
    )
    with cm as conn:
        metadata, snapshot_warnings, meta_ms = _parse_snapshot(conn)
        candidate_ids = [f"File:{path}" for path in changed]
        cursor = (
            conn.execute(
                "MATCH (f:File) WHERE f.id IN $ids RETURN f.id AS id", {"ids": candidate_ids}
            )
            if candidate_ids
            else None
        )
        present = {row["id"] for row in cursor.fetchall()} if cursor is not None else set()
        if cursor is not None:
            meta_ms += cursor.consume().elapsed_ms
        identity = _git_identity(root)
        indexed_identity = metadata.get("git")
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
                        "Shallow Git history prevents verifying "
                        "the saved index repository identity."
                    )
                else:
                    raise ValueError("The saved index belongs to a different Git repository")
            if indexed_identity.get("commit") != identity["commit"]:
                identity_warnings.append(
                    "The saved index was built at a different Git commit; "
                    "re-index for current coverage."
                )
        indexed = [f"File:{path}" for path in changed if f"File:{path}" in present]
        missing = [path for path in changed if f"File:{path}" not in present]
        analysis = (
            ImpactAnalyzer(database).impact(indexed, hops=hops, connection=conn)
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
    analysis["engine_elapsed_ms"] = round(analysis["engine_elapsed_ms"] + meta_ms, 4)
    analysis.update(
        {"changed_files": changed, "unindexed_changes": missing, "base": comparison_base}
    )
    analysis["warnings"] = list(snapshot_warnings) + identity_warnings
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
            _, warnings, meta_ms = read_snapshot_info(args.db)
            result = ImpactAnalyzer(args.db).impact(args.entity, hops=args.hops)
            result["warnings"] = warnings
            result["engine_elapsed_ms"] = round(result["engine_elapsed_ms"] + meta_ms, 4)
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
            from .supplychain import triage_cves_store

            result = triage_cves_store(args.db)
            if not args.json:
                for finding in result["findings"]:
                    print(
                        f"{finding['advisory_id']} {finding['package']}@{finding['version']}: "
                        f"{finding['state']}"
                    )
                print(json.dumps(result["counts"]))
                return 0
        elif args.command == "brief":
            from .agent_brief import build_agent_brief

            if not args.entity and not args.query:
                raise ValueError("brief requires at least one entity or --query")
            result = build_agent_brief(
                args.db,
                repository=args.repo,
                entities=args.entity or None,
                query=args.query,
                hops=args.hops,
                max_tokens=args.max_tokens,
                include_slices=not args.no_slices,
                mode=args.mode or _default_brief_mode(),
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                sys.stdout.write(result["brief"])
            return 0
        elif args.command == "review":
            from .agent_brief import build_agent_brief, sync_repository

            if args.sync:
                sync_repository(args.db, args.repository)
            result = build_agent_brief(
                args.db,
                repository=args.repository,
                diff_base=args.base,
                hops=args.hops,
                max_tokens=args.max_tokens,
                include_slices=not args.no_slices,
                mode=args.mode or _default_brief_mode(),
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                sys.stdout.write(result["brief"])
            return 0
        elif args.command == "sync":
            from .agent_brief import sync_repository

            result = sync_repository(args.db, args.repository)
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(
                    f"Sync {result['status']}: {result['changed_files']} file(s) "
                    f"in {result['elapsed_ms']:.1f} ms"
                )
            return 0
        elif args.command == "init-agent":
            from .agent_brief import install_agent_skill

            written = [str(p) for p in install_agent_skill(args.repository, target=args.target)]
            if args.json:
                print(json.dumps({"installed": written}, indent=2))
            else:
                for path in written:
                    print(f"Installed agent skill: {path}")
            return 0
        elif args.command == "what-if":
            from .transactional_diff import format_transactional_diff_markdown, transactional_diff

            overlay_map: dict[str, str | None] | None = None
            if args.overlay:
                overlay_map = {}
                for spec in args.overlay:
                    if "=" not in spec:
                        raise ValueError("--overlay must have the form REL_PATH=SOURCE_FILE")
                    rel_p, src_p = spec.split("=", 1)
                    overlay_map[rel_p] = (
                        Path(src_p).read_text(encoding="utf-8") if src_p != "" else None
                    )
            result = transactional_diff(
                args.db, args.repository, base=args.base, overlay_files=overlay_map
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            elif sys.stdout.isatty():
                from .render import render_transactional_diff

                sys.stdout.write(render_transactional_diff(result))
            else:
                sys.stdout.write(format_transactional_diff_markdown(result))
            enforce = args.strict or args.fail_on == "findings"
            if enforce and result.get("verdict") == "ACTION_REQUIRED":
                return 2
            return 0
        elif args.command == "replay":
            from .replay import format_replay_markdown, run_replay

            result = run_replay(args.case, replays_dir=args.replays_dir)
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            elif sys.stdout.isatty():
                from .render import render_replay

                sys.stdout.write(render_replay(result))
            else:
                sys.stdout.write(format_replay_markdown(result))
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
