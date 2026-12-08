---
name: blast-radius
description: Cross-stack impact brief, verbatim source slicer, and Relate transactional rollback check (.rl). Use on Turn 1 before grep/read loops on multi-file changes, and after editing to check for stranded cross-language callers, broken contracts, or new OSV sink paths.
---

# BlastRadius agent workflow

The agent does the editing and Relate does the checking. Get a brief before a multi-file change and verify the diff after it:

## Before editing: get a brief (`agent_brief` / `blast-radius brief`)
- Before multi-file edits, or before touching HTTP routes, config keys, SQL/ORM/Protobuf contracts, or shared symbols, call `agent_brief(query="...", entities=[...])` (MCP) or `blast-radius brief <target> --repo .` first.
- Returns complete verbatim files (`COMPLETE FILE, do not re-read`) or top-of-file imports + priority leaf symbol spans with named `[gap L<a>-L<b>: sym(L<n>)]` markers, `Not in index` flags, cross-boundary callers/callees, and 4-hop tests inside a `5,200`-token budget.
- Mid-task, call `agent_brief(entities=['path/to/file.py:symbol'])` to inspect any gap symbol; spans already delivered are deduplicated across the session.

## After editing: verify the diff (`verify_diff` / `blast-radius what-if`)
- Use a graph indexed at the clean Git base before the edits. Do not refresh that baseline from the edited worktree.
- After editing and before committing, call `verify_diff(transactional=True)` (MCP) or `blast-radius what-if . --db .blastradius/project.rl --fail-on findings`.
- Copies `.rl` to a scratch path, applies edits in an uncommitted Relate transaction (`conn.autocommit = False`), compares pre- and post-edit invariants, and calls `conn.rollback()` so the baseline `.rl` file stays unchanged. It reports:
  1. Stranded HTTP routes (`ORPHANED_ROUTE`), SQL/Protobuf contracts (`ORPHANED_CONTRACT`), missing Compose service environment variables (`SERVICE_ENV_MISSING`), and undeclared environment reads (`UNDECLARED_ENV`). Route findings include source locations and a companion edit when known.
  2. New static reachability to an advisory already present in the baseline.
  3. Scoped broken symbol callers, signature drift, and `CO_CHANGED_WITH` historical suggestions.
- If `Gate: ACTION REQUIRED`, apply the companion caller/contract edit and re-run `verify_diff(transactional=True)` until `CLEAN` (`no new findings in the checked scope`).

## What the results mean
- `CLEAN` confirms zero new static findings across indexed routes, contracts, environment keys, and advisories.
- Advisory reachability (`sink_reachable` / `package_only` / `unknown` / `not_observed`) reflects observed static paths in the graph; treat `unknown` as unverified.
- `CO_CHANGED_WITH` indicates historical commit co-occurrence without a static import path; inspect the partner file to confirm whether a companion edit is needed.
