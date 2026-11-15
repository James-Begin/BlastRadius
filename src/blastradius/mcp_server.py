"""Read-only, repository-scoped MCP tools over a saved BlastRadius graph."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import relate
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .queries import ImpactAnalyzer
from .store import read_snapshot_info


def create_server(database: Path, repository: Path) -> FastMCP:
    """Bind capabilities once; tool arguments cannot choose another store or repo.

    Connections are opened and closed within each call. Native Relate connections
    are thread-affine and must never be shared across MCP request handlers.
    """
    database = Path(database).resolve()
    repository = Path(repository).resolve()
    if not repository.is_dir():
        raise ValueError("The configured repository must be an existing directory")
    read_snapshot_info(database)  # Validate a read-only open; never create an empty database.
    server = FastMCP(
        "BlastRadius",
        instructions=(
            "Read-only impact analysis for one configured repository and saved graph. "
            "Index coverage, heuristic links and historical associations are reported as evidence, "
            "not proof that a change is safe. No tool changes source files or the database."
        ),
    )
    annotations = ToolAnnotations(
        readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
    )

    @server.tool(annotations=annotations)
    def blast_radius(entity: str, hops: int = 3) -> dict:
        """Explain affected files and evidence paths for an exact entity id, path or name."""
        info = read_snapshot_info(database)
        result = ImpactAnalyzer(database).impact([entity], hops=hops)
        result["warnings"] = info["warnings"]
        return result

    @server.tool(annotations=annotations)
    def audit_git_diff(repo_dir: str, base: str = "HEAD") -> dict:
        """Audit tracked staged and unstaged changes in the configured repository only.

        repo_dir can be its absolute path or ".". New untracked files remain
        outside Git's tracked diff; the response describes saved-index coverage.
        """
        candidate = Path(repo_dir)
        if not candidate.is_absolute():
            candidate = repository / candidate
        if candidate.resolve() != repository:
            raise ValueError("audit_git_diff is restricted to the configured repository root")
        from .cli import audit_repository

        return audit_repository(database, repository, base=base)

    @server.tool(annotations=annotations)
    def triage_cves() -> dict:
        """Separate indexed vulnerabilities by static endpoint/package reachability.

        Results use the saved advisory snapshot and describe static reachability;
        they do not prove exploitability or the absence of vulnerabilities.
        """
        from .supplychain import triage_database

        return triage_database(database)

    @server.tool(annotations=annotations)
    def search_code_graph(query: str, limit: int = 25) -> dict:
        """Search indexed entities with native full-text and available local vector evidence."""
        from .search import search_code_graph as search

        return search(database, query, limit=limit)

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve read-only BlastRadius tools over MCP stdio")
    parser.add_argument(
        "--db", type=Path, required=True, help="Existing native BlastRadius .rl store"
    )
    parser.add_argument(
        "--repo", type=Path, required=True, help="Only repository audit may inspect"
    )
    args = parser.parse_args(argv)
    try:
        create_server(args.db, args.repo).run(transport="stdio")
        return 0
    except (OSError, ValueError, relate.Error) as error:
        print(f"blast-radius-mcp: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
