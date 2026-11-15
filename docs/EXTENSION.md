# Native extension and agent tools

BlastRadius has two separate MCP surfaces. The native extension is a **client** of the Relate CLI: Relate owns the writable database and executes its schema and import requests. The agent server exposes four **read-only tools** over an existing BlastRadius snapshot. Neither surface executes the indexed application's code.

## Native Relate extension

Install the project environment first:

```sh
uv sync
```

Use an existing trusted `relate` executable, or download the pinned CLI into this checkout:

```sh
uv run python extension/install-relate.py --destination .tools/relate-v1.0.1
```

The downloader verifies the release manifest's SSH signature against the same pinned key as the official installer, checks the signed release version, then verifies the platform binary's SHA-256. It requires `ssh-keygen`, supports macOS/Linux on arm64/amd64, and writes only to the requested directory. It never runs a downloaded shell script. Relate **1.0.1** is the verified CLI and Python binding release; the original plan's 1.0.2 was not published when this integration was tested. [Release security reference](https://relatedb.ai/docs/reference/security/)

Keep the extension installation local to this checkout:

```sh
export XDG_CONFIG_HOME="$PWD/.blastradius/relate-config"
export DO_NOT_TRACK=1
uv run .tools/relate-v1.0.1/relate extension check extension/blast-radius
uv run .tools/relate-v1.0.1/relate extension install blast-radius --from extension/blast-radius
uv run .tools/relate-v1.0.1/relate run blast-radius /absolute/path/to/source --database /absolute/path/to/new.rl
```

`uv run` supplies the Python environment used by the extension's `python3` shebang. The installed extension consists of its manifest and executable, so the `blastradius` package must remain installed in that environment. Reinstall the local extension after editing its executable. The generated transport was scaffolded with `relate extension init blast-radius --lang py`; it uses MCP revision `2025-06-18`. [Extension authoring reference](https://relatedb.ai/docs/guides/extensions/write-an-extension/)

The manifest requires a fresh store and uses one whole-import transaction. A failed import rolls back its writes; an existing populated store is refused. Use a new output path for another run. Source analysis, package extraction and portable Git history use the shared Python pipeline. `--max-commits 200` bounds history; `--no-history` skips it. `--scan-cves` explicitly enables OSV requests and `--embeddings` enables the optional local model (`uv sync --extra semantic`). `--cache-dir PATH` chooses advisory/model cache storage.

The importer validates all identifiers and properties, sizes parameterized batches against the host's row cap, creates the shared entity constraint plus search indexes, writes the snapshot metadata, and finishes with `report_output`. It receives no database path and never opens the host-owned store itself.

## Optional first-party Git composition

Install Relate's signed `git-to-graph` package explicitly into the same local configuration:

```sh
uv run .tools/relate-v1.0.1/relate extension install git-to-graph --version 0.13.0
uv run .tools/relate-v1.0.1/relate run blast-radius /absolute/path/to/source \
  --database /absolute/path/to/new-with-git.rl \
  --first-party-git \
  --relate-binary "$PWD/.tools/relate-v1.0.1/relate" \
  --relate-config "$XDG_CONFIG_HOME"
```

This actually invokes the first-party extension into a temporary, separate `.rl` store, then imports its normalized evidence through the outer host. Separate stores avoid competing for the host's writer lease. Current indexed files receive `TOUCHED` and raw `CO_CHANGED` relationships; commits and authors receive `AUTHORED` relationships. Author emails become SHA-256 identifiers and are not retained. Raw co-change counts remain distinct from the static-disconnection-filtered `CO_CHANGED_WITH` warnings. Temporary stores are removed after success or failure. The helper installs nothing implicitly. [First-party Git reference](https://relatedb.ai/docs/guides/extensions/git-to-graph/)

## Read-only agent server

Build a snapshot, then start the stdio server with a fixed database and allowed repository:

```sh
uv run blast-radius index /absolute/path/to/source --db /absolute/path/to/project.rl
uv run blast-radius-mcp --db /absolute/path/to/project.rl --repo /absolute/path/to/source
```

The server waits for MCP JSON-RPC on stdin; stdout is reserved for protocol messages. Copy and edit `.mcp.json.example` for a client that accepts an `mcpServers` configuration. The example is inactive by default and contains paths that must be replaced.

| Tool | Arguments | Result |
| --- | --- | --- |
| `blast_radius` | `entity`, `hops=3` | Affected files, evidence paths, historical warnings and suggested tests |
| `audit_git_diff` | `repo_dir`, `base="HEAD"` | Tracked staged/unstaged changes and saved-index impact; `repo_dir="."` means the configured root |
| `triage_cves` | None | Saved advisory findings grouped by observed static reachability |
| `search_code_graph` | `query`, `limit=25` | Native full-text/exact results plus available local semantic evidence |

The audit tool rejects any path resolving outside the configured repository root, including `..` traversal and symlink escapes. Clients cannot select another database, issue arbitrary Cypher, modify source or the saved database, or refresh advisories through these tools. Semantic search uses cached query vectors or a cached local model and never downloads one; explicit embedding indexing may download model files. Each call opens fresh read-only connections, so a newly replaced snapshot is visible on the next call. Static reachability and absent paths are evidence with coverage limits, not proof of exploitability or safety.

The project pins the official Python SDK's 1.x line because the requested `FastMCP` API moved in SDK 2.x. [Official SDK](https://github.com/modelcontextprotocol/python-sdk)

## Verification

```sh
uv run pytest tests/test_mcp.py tests/test_extension.py
RELATE_BINARY="$PWD/.tools/relate-v1.0.1/relate" uv run pytest tests/test_extension.py
RELATE_BINARY="$PWD/.tools/relate-v1.0.1/relate" \
  RELATE_FIRST_PARTY_CONFIG="$XDG_CONFIG_HOME" uv run pytest tests/test_extension.py
```

Normal tests exercise all four tools through a real MCP stdio subprocess and execute parameterized host imports against native Relate. The optional environment variables additionally run real CLI check/install/import, refusal of populated stores, and first-party Git composition. These tests install the local BlastRadius extension only into temporary configuration directories and download nothing. Provision the CLI and signed first-party extension before enabling them.
