# BlastRadius native extension

This extension imports a repository into the BlastRadius graph through Relate's host-owned MCP tools. It was scaffolded by Relate 1.0.1, uses protocol `2025-06-18`, requires a fresh store, and commits the whole import atomically.

Run from the BlastRadius checkout with its Python environment:

```sh
uv sync
uv run relate extension check extension/blast-radius
uv run relate extension install blast-radius --from extension/blast-radius
uv run relate run blast-radius /absolute/path/to/source --database /absolute/path/to/new.rl
```

The installed executable imports the `blastradius` package. Install and run through the same environment; no database path is passed to the extension itself. Reinstall the extension after changing its code.

Options include `--no-history`, `--max-commits`, `--scan-cves`, `--embeddings`, `--cache-dir`, and optional signed first-party Git composition via `--first-party-git`, `--relate-binary`, and `--relate-config`.

See [the integration guide](../../docs/EXTENSION.md) for verified local CLI downloads, isolated extension installation, the read-only agent server, and actual protocol tests.
