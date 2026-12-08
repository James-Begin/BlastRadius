"""One indexing pipeline for CLI, native extension and demo generation."""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .graph import Graph


def build_graph(
    repository: Path,
    *,
    max_commits: int = 200,
    history: bool = True,
    scan_cves: bool = False,
    embeddings: bool = False,
    cache_dir: Path = Path(".blastradius"),
    max_symbols: int = 2000,
) -> Graph:
    # Validate the public configuration before reading sources or walking Git,
    # including disabled passes, so invalid bounds have predictable behavior.
    if type(max_commits) is not int or not 1 <= max_commits <= 10000:
        raise ValueError("max_commits must be between 1 and 10000")
    if type(max_symbols) is not int or max_symbols < 1:
        raise ValueError("max_symbols must be a positive integer")
    from .advanced import enrich_source_graph
    from .commits import add_commit_history
    from .history import add_cochange_edges, scan_git_window
    from .indexer import clear_parse_caches_if_large, index_repository
    from .supplychain import enrich_packages, scan_osv

    root = Path(repository).resolve()
    preloaded_sources: dict[str, str] = {}
    try:
        graph = index_repository(root, _out_sources=preloaded_sources)
        graph.metadata.update({"blastradius_version": __version__, "pipeline_version": 2})
        from .cli import _git_identity

        identity = _git_identity(root)
        if identity:
            graph.metadata["git"] = identity
        enrich_source_graph(graph, root, _preloaded_sources=preloaded_sources)
        enrich_packages(graph, root, _preloaded_sources=preloaded_sources)
        if history:
            git_win = scan_git_window(root, max_commits=max_commits)
            add_cochange_edges(graph, root, max_commits=max_commits, _preloaded_window=git_win)
            add_commit_history(graph, root, max_commits=max_commits, _preloaded_window=git_win)
    finally:
        clear_parse_caches_if_large()
    if scan_cves:
        scan_osv(graph, cache_dir=cache_dir / "osv")
    if embeddings:
        from .search import embed_symbols

        embed_symbols(
            graph,
            cache_dir=cache_dir / "models",
            max_symbols=max_symbols,
            queries=[
                "token quota reset",
                "HTTP request handling",
                "database user table",
                "checkout payment",
                "environment configuration",
            ],
        )
    return graph
