# Native extension and MCP agent tools

BlastRadius exposes two read-only MCP profiles plus a native `relate` CLI extension. In every workflow the coding agent edits source files and Relate runs the checks; BlastRadius makes no LLM calls.

## 1. Read-only Python MCP server (`blast-radius-mcp`)

Configure `.mcp.json` (see [`.mcp.json.example`](../.mcp.json.example)):

```json
{
  "mcpServers": {
    "blastradius": {
      "command": "/absolute/path/to/BlastRadius/.venv/bin/python",
      "args": [
        "-m",
        "blastradius.mcp_server",
        "--profile",
        "coding",
        "--transactional",
        "--db",
        "/absolute/path/to/repository/.blastradius/project.rl",
        "--repo",
        "/absolute/path/to/repository"
      ]
    }
  }
}
```

Index the clean Git repository root before editing. Set `--db` to that baseline and keep it outside the worktree or in a Git-ignored directory. `verify_diff` rejects a baseline that does not match the requested Git revision.

### `--profile coding` (2 Markdown tools)
- `agent_brief(query, entities, max_tokens)`: turn-one localization that returns verbatim `L<n>:` source spans, cross-language callers and callees, and 4-hop test targets.
- `verify_diff(base="HEAD", max_tokens=1400, transactional=None)`: pre-finish check. When `--transactional` is set on the server or `transactional=True` is passed, it runs an uncommitted Relate transaction (`conn.autocommit = False` → `conn.rollback()`) and reports `ORPHANED_ROUTE`, `ORPHANED_CONTRACT`, `SERVICE_ENV_MISSING`, `UNDECLARED_ENV`, and `NEW_SINK_REACHABLE_CVE` findings with both `file:line` spans and the next edit to make. Transaction errors propagate to the MCP caller.

### `--profile full` (5 structured JSON tools)
- `blast_radius`, `audit_git_diff` (defaults `transactional=True`), `triage_cves`, `search_code_graph`, and `agent_brief`.

## 2. Native Relate CLI extension (`extension/blast-radius`)

Install the signed official `Relate CLI v1.2.0` and register the extension:

```sh
python3 extension/install-relate.py --destination .tools/relate-v1.2.0
export XDG_CONFIG_HOME="$PWD/.blastradius/relate-config"
.tools/relate-v1.2.0/relate extension install blast-radius --from extension/blast-radius
.tools/relate-v1.2.0/relate extension list
```

Run the extension to index a repository into a fresh `.rl` store through Relate's host-owned MCP tools (`update_schema`, `write_cypher`, `read_cypher`, and `report_output`):

```sh
.tools/relate-v1.2.0/relate run blast-radius /absolute/path/to/repository --database /absolute/path/to/new.rl
```

Supported flags include `--no-history`, `--max-commits`, `--scan-cves` (or `--scan-osv`), `--embeddings`, `--max-symbols`, `--cache-dir`, and `--first-party-git`.

## 3. Verification

```sh
uv run pytest tests/test_mcp.py tests/test_extension.py tests/test_transactional_diff.py tests/test_replay.py
RELATE_BINARY="$PWD/.tools/relate-v1.2.0/relate" uv run pytest tests/test_extension.py
```
