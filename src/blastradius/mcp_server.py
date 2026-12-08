"""Read-only, repository-scoped MCP tools over a saved BlastRadius graph."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Annotated

import relate
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from .queries import ImpactAnalyzer
from .store import read_snapshot_info

_INSTRUCTIONS_COMMON = (
    "Read-only code graph and verbatim source server. It never mutates files or the index. "
    "1) On the first turn, call `agent_brief` before grep/cat/Read loops. "
    "Pass `query` (symbol or concept "
    "names) and `entities` (target files, dirs, `path:symbol`, `@scope/pkg/...`, routes, or env "
    "keys). One call returns COMPLETE verbatim files (or imports + full target symbol bodies with "
    "named gap markers), symbol-level callees/callers, `Not in index` notes, and 4-hop tests, "
    "and do not re-read files marked `COMPLETE FILE`. "
    "2) To inspect a gap marker or a callee, call `agent_brief(entities=['file:symbol'])`; "
    "already-shown spans are automatically deduplicated across the session. "
    "3) Before finishing, call `verify_diff` once. Edit further only if `Gate: ACTION REQUIRED` "
    "reports a genuine broken caller, signature drift, or missing paired schema."
)


def create_server(
    database: Path,
    repository: Path,
    *,
    profile: str = "full",
    default_transactional: bool = False,
) -> FastMCP:
    """Bind capabilities once; tool arguments cannot choose another store or repo.

    Connections are opened and closed within each call. Native Relate connections
    are thread-affine and must never be shared across MCP request handlers.
    """
    if profile not in {"full", "coding"}:
        raise ValueError("profile must be 'full' or 'coding'")
    database = Path(database).resolve()
    repository = Path(repository).resolve()
    if not repository.is_dir():
        raise ValueError("The configured repository must be an existing directory")
    read_snapshot_info(database)  # Validate a read-only open; never create an empty database.
    server = FastMCP("BlastRadius", instructions=_INSTRUCTIONS_COMMON)
    annotations = ToolAnnotations(
        readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
    )
    session_cache: dict[str, tuple[str, list[tuple[int, int]]]] = {}

    if profile == "coding":

        @server.tool(name="agent_brief", annotations=annotations)
        def agent_brief_coding(
            query: Annotated[
                str | None,
                Field(
                    description=(
                        "Symbol names, file paths, or short code terms spanning the task "
                        "(e.g. 'urls.py prepare_multipart multipart', "
                        "'artwork.go EncodeArtworkID resizedArtworkReader')."
                    )
                ),
            ] = None,
            entities: Annotated[
                list[str] | None,
                Field(
                    description=(
                        "Optional explicit targets: relative file/directory paths, "
                        "`path.py:symbol`, `@scope/pkg/subpath`, symbol names, HTTP routes, "
                        "or config keys."
                    )
                ),
            ] = None,
            hops: Annotated[
                int, Field(description="Inbound caller depth (1-4; default 2).", ge=1, le=8)
            ] = 2,
            max_tokens: Annotated[
                int,
                Field(description="Output token cap (200-16000; default 5200).", ge=200, le=16000),
            ] = 5200,
            include_slices: Annotated[
                bool, Field(description="Include verbatim L<n>: file/symbol source.")
            ] = True,
        ) -> str:
            """Main localization and source tool. Call it first, or when a target is `file:symbol`.

            Returns complete verbatim files (or top imports plus complete symbol bodies with
            named gap markers), `Not in index` flags, callees and callers, and 4-hop tests.
            Spans shown in earlier calls are automatically deduplicated.
            """
            from .agent_brief import build_agent_brief

            res = build_agent_brief(
                database,
                repository=repository,
                entities=entities,
                query=query,
                hops=hops,
                max_tokens=max_tokens,
                include_slices=include_slices,
                mode="markdown",
                allow_empty=True,
                session_cache=session_cache,
            )
            text = res["brief"]
            if res["stats"].get("slices_included", 0) > 0:
                text += (
                    "\n> Source blocks above are verbatim on-disk lines; do not re-read "
                    "`COMPLETE FILE` blocks; for gap symbols call "
                    "`agent_brief(entities=['file:symbol'])`.\n"
                )
            return text

        @server.tool(annotations=annotations)
        def verify_diff(
            base: Annotated[
                str, Field(description="Git revision to audit against (default 'HEAD').")
            ] = "HEAD",
            max_tokens: Annotated[
                int, Field(description="Output token cap (default 1400).", ge=200, le=16000)
            ] = 1400,
            transactional: Annotated[
                bool | None,
                Field(
                    description=(
                        "Run a rolled-back Relate transaction for orphaned cross-language "
                        "routes/contracts and 0-lockfile CVEs (defaults to server --transactional)."
                    )
                ),
            ] = None,
        ) -> str:
            """Pre-finish gate. Run once after editing, and act only if `Gate: ACTION REQUIRED`.

            Checks scoped broken callers (inheritance and move aware), Python signature-arity
            drift, syntax errors, paired schema drift, and exact test targets. Never revert
            needed `go.mod` edits when offline.
            """
            from .agent_brief import build_agent_brief
            from .transactional_diff import transactional_diff

            res = build_agent_brief(
                database,
                repository=repository,
                diff_base=base,
                hops=2,
                max_tokens=max_tokens,
                include_slices=False,
                mode="markdown",
            )
            brief_txt = res["brief"]
            run_tx = default_transactional if transactional is None else transactional
            if run_tx:
                tx = transactional_diff(database, repository, base=base)
                extra_hazards: list[str] = []
                for brk in tx["broken_boundaries"]:
                    extra_hazards.append(f"- **{brk['kind']}**: {brk['detail']}")
                    if brk.get("next_step"):
                        extra_hazards.append(f"  - Next: {brk['next_step']}")
                for exp in tx["new_cve_exposures"]:
                    sinks = (
                        f" (sinks: {', '.join(exp['matched_sinks'])})"
                        if exp["matched_sinks"]
                        else ""
                    )
                    extra_hazards.append(
                        f"- **NEWLY REACHABLE CVE**: `{exp['cve_id']}` ({exp['severity']} "
                        f"CVSS {exp['cvss']}) on `{exp['package']}` "
                        f"via `{exp['entrypoint']}`{sinks}"
                    )
                if extra_hazards:
                    brief_txt = brief_txt.replace(
                        "Gate: CLEAN (0 blocking hazards)",
                        "Gate: ACTION REQUIRED (transactional)",
                    )
                    brief_txt += (
                        "\n## Transactional Graph Delta (Rolled Back)\n"
                        + "\n".join(extra_hazards)
                        + "\n"
                    )
            else:
                brief_txt += "\nTransactional check not run (enable `--transactional`).\n"
            return brief_txt

        return server

    @server.tool(annotations=annotations)
    def blast_radius(
        entity: Annotated[
            str, Field(description="Exact entity id, relative file path, symbol name, or env key.")
        ],
        hops: Annotated[int, Field(description="Traversal depth (1-8).", ge=1, le=8)] = 3,
    ) -> dict:
        """Explain affected files and evidence paths for an exact entity id, path or name."""
        _, warnings, meta_ms = read_snapshot_info(database)
        result = ImpactAnalyzer(database).impact([entity], hops=hops)
        result["warnings"] = warnings
        result["engine_elapsed_ms"] = round(result["engine_elapsed_ms"] + meta_ms, 4)
        return result

    @server.tool(annotations=annotations)
    def audit_git_diff(
        repo_dir: Annotated[
            str, Field(description="Repository root path ('.' or configured absolute path).")
        ],
        base: Annotated[str, Field(description="Git base revision (default 'HEAD').")] = "HEAD",
        transactional: Annotated[
            bool,
            Field(
                description=(
                    "Also run a rolled-back Relate transaction to detect newly reachable CVEs "
                    "and orphaned cross-language routes/contracts."
                )
            ),
        ] = True,
    ) -> dict:
        """Audit tracked staged and unstaged changes in the configured repository only.

        repo_dir can be its absolute path or ".". New untracked files remain
        outside Git's tracked diff unless `transactional=True`; the response
        describes saved-index coverage.
        """
        candidate = Path(repo_dir)
        if not candidate.is_absolute():
            candidate = repository / candidate
        if candidate.resolve() != repository:
            raise ValueError("audit_git_diff is restricted to the configured repository root")
        from .cli import audit_repository

        out = audit_repository(database, repository, base=base)
        if transactional:
            from .transactional_diff import transactional_diff

            out["transactional_gate"] = transactional_diff(database, repository, base=base)
        return out

    @server.tool(annotations=annotations)
    def triage_cves() -> dict:
        """Separate indexed vulnerabilities by static endpoint/package reachability.

        Results use the saved advisory snapshot and describe static reachability;
        they do not prove exploitability or the absence of vulnerabilities.
        """
        from .supplychain import triage_cves_store

        return triage_cves_store(database)

    @server.tool(annotations=annotations)
    def search_code_graph(
        query: Annotated[
            str, Field(description="Symbol, path, route, contract, or concept search terms.")
        ],
        limit: Annotated[int, Field(description="Max matches (1-200).", ge=1, le=200)] = 25,
    ) -> dict:
        """Search indexed entities with native full-text and available local vector evidence."""
        from .search import search_code_graph as search

        return search(database, query, limit=limit)

    @server.tool(annotations=annotations)
    def agent_brief(
        entities: Annotated[
            list[str] | None,
            Field(
                description=(
                    "Target file/directory paths, `path:symbol`, `@scope/pkg/...`, symbol names, "
                    "HTTP routes, or config keys."
                )
            ),
        ] = None,
        query: Annotated[
            str | None,
            Field(
                description=(
                    "Free-text symbol/file/keyword query (e.g. 'urls.py prepare_multipart')."
                )
            ),
        ] = None,
        diff_base: Annotated[
            str | None,
            Field(description="Set to 'HEAD' to audit working-tree diff hazards & missing tests."),
        ] = None,
        hops: Annotated[int, Field(description="Caller traversal depth (1-8).", ge=1, le=8)] = 2,
        max_tokens: Annotated[
            int, Field(description="Token budget (200-16000; default 2200).", ge=200, le=16000)
        ] = 2200,
        include_slices: Annotated[
            bool, Field(description="Include verbatim L<n>: symbol source spans.")
        ] = True,
        mode: Annotated[str, Field(description="'markdown' or 'toon'.")] = "markdown",
    ) -> dict:
        """Return a token-budgeted impact brief or diff review with L<n>: slices."""
        from .agent_brief import build_agent_brief

        res = build_agent_brief(
            database,
            repository=repository,
            entities=entities,
            query=query,
            diff_base=diff_base,
            hops=hops,
            max_tokens=max_tokens,
            include_slices=include_slices,
            mode=mode,
        )
        return {
            "kind": res["kind"],
            "mode": res["mode"],
            "target": res["target"],
            "brief": res["brief"],
            "stats": res["stats"],
        }

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve read-only BlastRadius tools over MCP stdio")
    parser.add_argument(
        "--db", type=Path, required=True, help="Existing native BlastRadius .rl store"
    )
    parser.add_argument(
        "--repo", type=Path, required=True, help="Only repository audit may inspect"
    )
    parser.add_argument(
        "--profile",
        choices=("full", "coding"),
        default="full",
        help="Tool surface: 'full' (all 5 JSON tools) or 'coding' (lean 2-tool plain-Markdown)",
    )
    parser.add_argument(
        "--transactional",
        action="store_true",
        help="Enable rolled-back transactional route/contract/CVE checks by default in verify_diff",
    )
    args = parser.parse_args(argv)
    try:
        create_server(
            args.db,
            args.repo,
            profile=args.profile,
            default_transactional=args.transactional,
        ).run(transport="stdio")
        return 0
    except (OSError, ValueError, relate.Error) as error:
        print(f"blast-radius-mcp: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
