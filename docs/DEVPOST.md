BlastRadius checks a code patch against a local Relate graph to catch broken API calls, contract mismatches, Compose env regressions, and newly reachable CVEs before you merge.

- [Short demo video (60 s)](https://www.youtube.com/watch?v=_Bm_x43n6rA)
- [Live Relate WASM Cypher in browser](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) runs the `ORPHANED_ROUTE` query directly in Relate WASM 1.6.0 (`backend/locustperf.py:41`), shows live `PROFILE` rows and db hits, runs explicit `begin()`/`rollback()` what-if transactions in Diff gate, and tests fresh FastAPI, Flask, Express, Rust Axum, or Go route edits with no install.
- [Native demo (`judge-demo-v2`, 350 KB)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) runs `blast-radius index` and `what-if` on pinned source edits without cloning the full repo. One command returns `ACTION_REQUIRED` for the route rename and `CLEAN` after updating the caller.
- [SWE-bench Pro V2 HARD-51 proof bundle (`swebench-hard51-v1`, 1.9 MB)](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) publishes all `612` raw `model.patch` diffs, `594` official `PatchReplay` verifier outputs, and `SHA256SUMS`, verified offline with zero API keys by `python3 benchmarks/verify_hard51.py`.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) and [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662) track an unfixed Locust caller in `llm-graph-builder` still sending `GET /sources_list` after the handler switched to `POST`.

Relate stores handlers, callers, schemas, Compose services, and locked packages in one `.rl` file. BlastRadius applies a proposed edit inside an uncommitted transaction, runs Cypher checks that report file and line numbers on both ends, and rolls back. Every run prints the baseline SHA-256 before and after, and `315` CI tests (`300` Python + `15` WASM) include a zero-shared-code plain-Python oracle ([`tests/test_oracle.py`](https://github.com/James-Begin/BlastRadius/blob/main/tests/test_oracle.py)) matching all 5 Relate Cypher invariants row-for-row across 3 open-source repos. [Read the patches, exact Cypher, and CI output](https://github.com/James-Begin/BlastRadius/tree/judge-demo-v2/judge-demo).

## Verify in 60 seconds (5-criterion map)

| Criterion | Zero-key verification |
| --- | --- |
| **Functionality & depth** | `315` CI tests (`300` Python + `15` WASM) + zero-shared-code plain-Python oracle (`pytest tests/test_oracle.py`, `15 passed` in `< 2 s` across all 5 invariants on 3 repos). |
| **Usefulness & value** | Live upstream bug in Neo4j's `llm-graph-builder` (#1660 / PR #1662), `14/14` + `5/5` real PR diff-gate replays (107k-node Onyx, Rust-to-TS Chroma), and `+8.5` pp SWE-bench Pro HARD-51 Pass@1 (`All@3` `52.9%` to `74.5%`). |
| **Use of Relate** | Relate 1.6.0 across Python `relate-db`, stock CLI (zero-clone HTTPS `--load`), `@relate/relate-wasm` Web Worker, and native extension (`relate run blast-radius`): `begin()`/`rollback()` transactions, `KEY` constraints, Cypher 25 quantified paths, fused `FULLTEXT` + 384-dim `VECTOR` search, `PROFILE` db hits, and `TOON` output. |
| **Docs & reproducibility** | Browser Cypher console, 350 KB native tarball (`judge-demo-v2`), CI-checked README Cypher parity, committed 612-trial JSON ledger, offline audit script (`benchmarks/verify_hard51.py`), and `1.9 MB` raw patch + verifier archive (`swebench-hard51-v1`). |
| **Originality & polish** | Treats an embedded `.rl` graph as a disposable transactional diff-gate sandbox unifying HTTP routes, Compose env keys, SQL/Protobuf contracts, and dormant-to-reachable CVEs with SHA-256 rollback proof. |

## What it does

BlastRadius indexes a repository into one Relate graph:

- functions and imports
- HTTP routes and callers across Python, TypeScript/JS, Rust, and Go
- SQL and Protobuf contracts with their readers and writers
- Compose service env declarations and code that reads env keys
- locked packages with OSV advisories, plus Git co-change history

To check a patch, it copies the `.rl` store, applies the edit inside an uncommitted transaction, runs Cypher invariant queries, and rolls back.

## Why it needs a graph

BlastRadius starts from the edited files and follows paths across languages and config files: Python or Rust handler to HTTP route to TypeScript caller, Compose service to env key to template reader, `.proto` declaration to Go or TypeScript binding, or HTTP route to source file to locked package to OSV advisory. Because those links span several hops across tools that do not parse each other, one Cypher query answers them directly:

```cypher
// Stranded HTTP callers (runnable in stock Relate CLI or Studio Cypher tab)
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line

// Newly reachable advisory path with an unchanged lockfile
MATCH (ep:Endpoint)<-[:EXPOSES_ROUTE]-(f:File)-[:IMPORTS_PKG]->(p:Package)<-[:AFFECTS]-(v:Vulnerability)
RETURN ep.name AS route, f.path AS file, p.name AS package, v.name AS advisory
```

Run the stranded-caller check directly against the committed `llm-graph-builder.rl` snapshot with stock Relate CLI 1.6.0 and no repository clone (no file left on disk):

```sh
relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line"
```

## Results

### Upstream diff-gate evaluations

All checks run `verify_diff(transactional=true)` over stdio against detached worktrees at pinned upstream parents and check that the baseline SHA-256 is unchanged on every run:

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` at `f056d99` (line 41 on upstream `main`) still calls `GET /sources_list`. | Still unfixed on `main` ([PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662) open) |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) against `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose service env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `src/frontend/protos/demo.ts:100`. | Caught both merged Compose regressions |

Across [`VERIFY_DIFF.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/VERIFY_DIFF.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder) and [`ROUTE_HISTORY.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/ROUTE_HISTORY.md) (Gradio, Open WebUI), the gate passes 14/14 cases with no false positives. Across five additional repositories in [`CROSS_REPO.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), it catches 5/5 expected cross-boundary regressions.

Static extraction covers HTTP routes and callers across FastAPI, Starlette, Flask, Express, Rust Axum, Go routers, Next.js, and Nginx, plus SQL and Protobuf contracts, Compose service env keys, locked packages with OSV advisories, and Git co-change history.

### SWE-bench Pro V2 HARD-51

Official split, 51 tasks x 4 arms x 3 trials (612 runs across 11 repositories), graded by the official Docker `PatchReplay` verifier with the same agent and model (`claude-haiku-5-5`) in every arm:

| Arm | Pass@1 | All@3 | Median run | Timeouts | MCP used |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline agent | 72.5% (111/153) | 52.9% (27/51) | 175 s | 39 | 0/153 |
| codegraph | 74.5% (114/153) | 58.8% (30/51) | 163 s | 41 | 134/153 |
| codebase-memory | 75.2% (115/153) | 56.9% (29/51) | 150 s | 39 | 82/153 |
| **with BlastRadius** | **81.0% (124/153)** | **74.5% (38/51)** | **147 s** | **27** | **153/153** |

BlastRadius (`agent_brief` + `verify_diff`, used on `153/153` trials) raises Pass@1 by `+8.5` points over baseline (`15W / 32T / 4L`, exact sign `p = 0.0192`), lifts `All@3` consistency from `27/51` to `38/51` (`13` vs `2`, McNemar `p = 0.0074`), and cuts median query context from `7,235` raw JSON tokens to `926`. Per-repo Pass@1 reaches `100%` on `element` (`12/12` vs `10/12`), `future` (`12/12` vs `11/12`), `gravitational/teleport` (`18/18` vs `16/18`), and `tutao/tutanota` (`3/3` vs `3/3`), `91.7%` vs `70.8%` on `ansible/ansible`, `93.3%` vs `86.7%` on `protonmail/webclients`, `83.3%` vs `75.0%` on `qutebrowser`, `76.2%` vs `76.2%` on `flipt`, `54.2%` vs `41.7%` on `openlibrary`, `44.4%` vs `66.7%` on `navidrome`, and `0/3` vs `0/3` on `NodeBB`.

Concrete winning-task receipt (`ansible/ansible`, `instance_ansible__ansible-b748edea457a4576847a1027567812`): baseline fails `test_prepare_multipart` (`45/46` passed, `0/3` replicates). BlastRadius invokes `agent_brief` on `lib/ansible/module_utils/urls.py` (`152` callers, `5` callees) and checks its diff with `verify_diff` (`11.2 ms`), passing `46/46` in all `3/3` replicates (`78.0 s` in rep 1 vs `85.1 s` baseline).

Audit every trial offline with zero API keys: [`benchmarks/swebench_pro_hard51_3rep.json`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/swebench_pro_hard51_3rep.json) (612-trial ledger), [`benchmarks/run_hard51_3rep.py`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/run_hard51_3rep.py) (runner), [`benchmarks/verify_hard51.py`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/verify_hard51.py) (CI-enforced offline stats & archive verifier), [`benchmarks/RESULTS.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/RESULTS.md), and release [`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) (`1.9 MB` archive of all `612` raw `model.patch` diffs, `594` `PatchReplay` `output.json` verifier logs, and `SHA256SUMS`).

### A live bug in a Neo4j repo

The three route replays come directly from [neo4j-labs/llm-graph-builder](https://github.com/neo4j-labs/llm-graph-builder) commits and run offline after installing dependencies. BlastRadius also found an unfixed bug still present in that repo as of December 2026: the load test `backend/locustperf.py:41` sends `GET /sources_list` to a POST-only route changed in a February 2025 security fix ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660), [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)).

### Dormant CVEs that become reachable

Lockfile scanners check whether a dependency version changed, so they miss an already-locked advisory when new code starts calling it. Because BlastRadius keeps routes, handlers, imports, and locked packages in the same graph, a patch that adds a vulnerable import into a route handler creates a path from `Endpoint` through `File` to `Package` and `Vulnerability`. The check reports `NEW_SINK_REACHABLE_CVE` with the file and line.

In [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper), `package-lock.json` pinned `lodash@4.17.15` as an unused transitive dependency of `async`. Commit `e62fd1c` left `package-lock.json` untouched and added `require('lodash')` with `_.template` behind `GET /` in `src/index.js`. Replaying `e62fd1c` flags static reachability for `CVE-2026-4800` (`package_only -> sink_reachable`, matched sink `template`, exit 2, baseline rolled back unchanged).

## How we built it

1. `index` parses the repository with tree-sitter and writes one `.rl` file holding code, routes, contracts, env keys, packages, advisories, and git history.
2. `what-if` copies the store to a scratch path, opens an uncommitted transaction, updates nodes for the edited files (and transitive route edges within two import hops), and runs the invariant queries.
3. Each finding carries `L<n>:` line numbers on both the caller and the handler side.
4. `rollback` runs in a `finally` block, followed by a node-count and SHA-256 check against the baseline.

BlastRadius Studio loads a JSON export of the same graph into `@relate/relate-wasm` 1.6.0 in a Web Worker, exposing an engine-enforced read-only `Cypher` query console (`{ readOnly: true }`) with one-click invariant presets, a live `PROFILE` operator plan tab (observed rows and db hits), explicit `begin()`/`rollback()` transactions for R1 and counterfactual Diff gate checks, and a fresh-edit route checker for FastAPI, Flask, Express, Rust Axum, and Go snippets. CI runs `315` automated tests (`300` Python + `15` WASM) verifying row-for-row parity across Python `relate-db` 1.6.0, stock Relate CLI 1.6.0, `@relate/relate-wasm` 1.6.0, an independent plain-Python standard-library oracle (`tests/test_oracle.py`), and offline HARD-51 doc consistency (`benchmarks/verify_hard51.py --check-readme`).

### With a coding agent

`blast-radius init-agent` installs a skill and a read-only MCP server with two tools: `agent_brief` returns source spans, cross-language callers, and verification tests within a token budget, and `verify_diff` runs the transactional check before finishing. BlastRadius makes no LLM calls; the coding agent edits files and Relate runs the checks.

## How it uses Relate

BlastRadius uses Relate in single-file mode: one `.rl` file per repository, opened with `relate-db` 1.6.0 and Relate CLI 1.6.0 (`ontology.yaml` defines 10 node labels and 19 relationship types). One file sits alongside the repo in Git and opens `--read-only` for CLI and MCP queries. Forking a scratch store for a `what-if` transaction is a plain file copy with no database server to manage.

- `relate-db` 1.6.0 explicit transactions with rollback for every `what-if` check
- Cypher 25 quantified path patterns for multi-hop route, contract, env, and advisory invariants
- `KEY` constraints on one shared `:Entity` label
- `FULLTEXT` plus 384-dimension `VECTOR` indexes fused in one hybrid search statement
- `@relate/relate-wasm` 1.6.0 in a Web Worker (explicit `begin()`/`rollback()` transactions, `{ readOnly: true }` console enforcement, live `PROFILE` db hits)
- Native extension (`relate run blast-radius`) and `TOON` output for agents

Both `search_entities` (`FULLTEXT`) and `symbol_vec` (1,084 384-dim `VECTOR` embeddings) are online in `llm-graph-builder.rl` and fuse in one Cypher 25 query via stock Relate CLI:

```cypher
MATCH (seed:Symbol) WHERE seed.name = 'get_source_list' AND seed.embedding IS NOT NULL
WITH seed.embedding AS qvec LIMIT 1
CALL (qvec) {
  MATCH (n:Entity) SEARCH n IN (FULLTEXT INDEX search_entities FOR 'sources_list' LIMIT 5) SCORE AS s
  RETURN n, 'fulltext' AS kind, s
  UNION ALL
  MATCH (n:Symbol) SEARCH n IN (VECTOR INDEX symbol_vec FOR qvec LIMIT 5) SCORE AS s
  RETURN n, 'vector' AS kind, s
}
RETURN n.id AS id, collect(kind) AS matched_by, round(max(s) * 1000) / 1000.0 AS top_score
ORDER BY size(matched_by) DESC, top_score DESC LIMIT 5
```

That returns `Endpoint:POST /sources_list` and `Endpoint:GET /sources_list` (`fulltext`, `10.269`) alongside `Symbol:backend/score.py:get_source_list:337` (`vector`, `1.0`) and `Symbol:backend/src/main.py:get_source_list_from_graph:740` (`vector`, `0.939`). Running the native extension (`relate extension install blast-radius --from extension/blast-radius && relate run blast-radius "$PWD/judge-demo/fixture" --database /tmp/demo.rl --no-history`, tested in CI job `native-extension`) prints `blast-radius: 5 entities, 7 relationships; 1 coverage warnings stored in the snapshot`.

## Tools and AI disclosure

BlastRadius uses tree-sitter for parsing, OSV for advisory lookups, and uv for packaging. The product makes no model calls and judges need no API key. The SWE-bench Pro V2 HARD-51 evaluation measures Claude Haiku 5.5 as the coding agent. The codebase, benchmarks, and docs were built by James Begin with help from AI coding agents (OpenAI Codex, Claude Code, and Gemini).
