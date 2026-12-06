Your Python or Rust patch renamed a route. BlastRadius finds the TypeScript caller it broke before you merge.

- [Short demo video](https://www.youtube.com/watch?v=PEq7cq4-CAc)
- [Native demo (`judge-demo-v2`)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) runs the checker on source edits. One command returns `ACTION_REQUIRED` for the route rename and `CLEAN` after updating the caller.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) shows a real Locust caller left behind when a route switched from GET to POST.

Relate links handlers, callers, schemas, Compose services, and locked packages in one graph file. BlastRadius runs Cypher invariants against the proposed change inside an uncommitted transaction, reports both file-and-line locations, then rolls back. The demo prints the baseline SHA-256 before and after each check.

[Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) shows the historical route edit. Choose **Check a fresh source edit** in Diff gate to try a new route on the small fixture. [Read the patches, exact Cypher, and CI evidence](https://github.com/James-Begin/BlastRadius/tree/judge-demo-v2/judge-demo).

## Inspiration

The tests for a Python patch don't necessarily run the TypeScript that calls it. A React client can still call the old route while a Compose service still reads an env key that is no longer passed to its container. A diff only shows the lines that changed, and a coding agent usually doesn't look further.

## What it does

BlastRadius indexes a repository into one Relate graph:

- functions and imports
- HTTP routes and their callers across Python, TypeScript/JS, Rust, and Go
- SQL and Protobuf contracts with the code that reads or writes them
- environment keys, Compose service scopes, and their readers
- packages, OSV advisories, and Git co-change history

To check a patch, it copies the store, applies the edit inside an uncommitted transaction, runs the invariant queries, and rolls back.

## Why it needs a graph

Other impact tools start from a ticket, a column, or a list of changed files. BlastRadius starts from the patch itself and follows it across boundaries that no single-language tool can see: Python or Rust handler to HTTP route to TypeScript caller, Compose service to env key to template reader, `.proto` declaration to Go/TS binding, or endpoint to handler to import to package to advisory. Those are multi-hop paths across languages, so a Cypher query answers them directly.

## Results

### Upstream diff-gate evaluations

All checks run `verify_diff(transactional=true)` over stdio against detached worktrees at pinned upstream parents and check that the baseline SHA-256 is unchanged on every run:

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` still calls `GET /sources_list` (live upstream bug). | n/a |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) against `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose service env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `src/frontend/protos/demo.ts:100`. | Caught both merged Compose regressions |

Across [`VERIFY_DIFF.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/VERIFY_DIFF.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder) and [`ROUTE_HISTORY.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/ROUTE_HISTORY.md) (Gradio, Open WebUI), all 14 cases pass with zero false alarms. On five additional repositories in [`CROSS_REPO.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), the gate hits all 5 expected findings. In a separate three-repository run executed once after code freeze (Prefect, MLflow, Prometheus), static route extraction missed all 3 `ORPHANED_ROUTE` cases because of untyped pytest fixtures, indirect Flask route registration, and Prometheus's custom `r.Del()` router method.

### SWE-bench Pro V2 HARD-51

Official split, 51 tasks × 3 reps (612 trials), graded by the official PatchReplay verifier, with Claude Haiku 5.5 as the agent:

| | Without | With BlastRadius |
| --- | --- | --- |
| **Tasks solved** | 72.5% | **81.0%** |
| Median time | 175 s | **147 s** |
| Timeouts | 39 | **27** |
| Context per query | 7,235 tokens (raw JSON) | **926 tokens** |

Methods and raw results: [`benchmarks/RESULTS.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/RESULTS.md).

### A live bug in a Neo4j repo

The three route replays are real commits from [neo4j-labs/llm-graph-builder](https://github.com/neo4j-labs/llm-graph-builder), reproducible from a fresh clone in four commands. BlastRadius also found an issue still in that repo as of December 2026: the load test `backend/locustperf.py` sends `GET /sources_list` to a POST-only route. A February 2025 security fix broke it ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660)).

### Dormant CVEs that become reachable

A dependency scanner compares lockfiles, so an advisory in an unchanged lockfile is invisible no matter how dangerous it is. BlastRadius already holds every route, handler, and locked package, so when a patch adds one import that ties a reachable handler to a vulnerable package, it walks the path (endpoint -> handler -> import -> package -> advisory) and reports `NEW_SINK_REACHABLE_CVE` with the file and line.

Real example: [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper) had lodash 4.17.15 in its lockfile as a transitive dependency of `async`, unused. A 2019 commit added `require('lodash')` and a `_.template` call behind a new `GET /` route. Replaying exactly that commit flags CVE-2026-4800 at the sink (`package_only -> sink_reachable`). It's the same `_.template` code path as the well-known CVE-2021-23337, whose incomplete fix left this follow-up advisory open.

## How we built it

1. `index` walks the repo with tree-sitter and writes one `.rl` file: code, routes, contracts, env, packages, advisories, and history.
2. `what-if` copies the store to a private scratch path, opens an uncommitted transaction, replaces the nodes of the edited files (and transitive route edges within two import hops), and runs the invariant queries.
3. Findings carry `L<n>:` spans on both the caller and the handler side.
4. `rollback` runs in a `finally` block, followed by a node-count and hash check against the baseline.

**BlastRadius Studio** loads a JSON export of the same graph into Relate WASM in a Web Worker and replays the same checks, with a visual view of what the change touches.

### With a coding agent

`blast-radius init-agent` installs a skill and a read-only MCP server with two tools: `agent_brief` for turn-one localization (source spans, cross-language callers and callees, and tests to run within a token budget) and `verify_diff` for the pre-finish check.

The agent does the editing and Relate does the checking. BlastRadius itself never calls a model.

## How it uses Relate

Everything lives in one `.rl` file on purpose. It sits in Git next to the code, opens read-only for the invariant queries and the MCP server, and a plain file copy gives each what-if check its own scratch store.

- `relate-db` 1.1.0 explicit transactions with rollback for the what-if check
- Cypher 25 quantified path patterns for the multi-hop invariants
- `KEY` constraints on one shared `:Entity` label
- `FULLTEXT` plus 384-dimension `VECTOR` indexes fused in one hybrid search statement
- `@relate/relate-wasm` 1.1.0 for the in-browser Studio
- A native extension (`relate run blast-radius`) and `TOON` output for agents

## Tools and AI disclosure

- Third-party tools: tree-sitter (parsing), OSV (advisories), uv (packaging)
- AI in the product: none. BlastRadius makes no model calls, and judges need no API key.
- AI in the benchmark: Claude Haiku 5.5 as the coding agent being measured
- AI in development: built by James Begin with a lot of help from AI coding agents (OpenAI Codex, Claude Code, Gemini)
