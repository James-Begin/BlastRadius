# Native extension and MCP agent tools

BlastRadius exposes two read-only MCP surfaces plus a native `relate` CLI extension. In every workflow the coding agent edits the source files and Relate checks the graph, so BlastRadius itself makes zero LLM calls.

## 1. Read-Only Python MCP Server (`blast-radius-mcp`)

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
- `agent_brief(entities, query, max_tokens)`: turn-one localization that returns verbatim `L<n>:` source spans, cross-language callers and callees, and 4-hop test targets.
- `verify_diff(base="HEAD", max_tokens=1400, transactional=True)`: the pre-finish check. With `--transactional` (or `transactional=True`), runs an uncommitted Relate transaction (`conn.autocommit = False` → `conn.rollback()`) to report `ORPHANED_ROUTE`, `ORPHANED_CONTRACT`, and `NEW_SINK_REACHABLE_CVE` findings with both `file:line` spans and the next edit to make. Transaction errors are raised directly to the MCP caller rather than swallowed.

### `--profile full` (5 structured JSON tools)
- `blast_radius`, `audit_git_diff` (defaults `transactional=True`), `triage_cves`, `search_code_graph`, and `agent_brief`.

## 2. Native Relate CLI Extension (`extension/blast-radius`)

Install the signed official `Relate CLI v1.2.0` and register the extension:

```sh
python3 extension/install-relate.py --destination .tools/relate-v1.2.0
export XDG_CONFIG_HOME="$PWD/.blastradius/relate-config"
.tools/relate-v1.2.0/relate extension install blast-radius --from extension/blast-radius
.tools/relate-v1.2.0/relate extension list
```

Invoke over MCP via `relate run blast-radius` (`blast_radius_index`, `blast_radius_impact`, `blast_radius_ghost_coupling`, `blast_radius_cves`, `blast_radius_search`).

## 3. Verification

```sh
uv run pytest tests/test_mcp.py tests/test_extension.py tests/test_transactional_diff.py tests/test_replay.py
RELATE_BINARY="$PWD/.tools/relate-v1.2.0/relate" uv run pytest tests/test_extension.py
```
