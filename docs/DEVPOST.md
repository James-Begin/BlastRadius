When a backend handler renames an HTTP route, drops a Compose env variable, or alters a Protobuf message, each service's own unit tests often still pass while a caller in another language breaks in production. BlastRadius indexes a repository into one local Relate `.rl` file, copies it, applies a proposed edit inside an uncommitted transaction, queries for broken cross-boundary links, and rolls back with a SHA-256 baseline check.

[60 s demo video](https://www.youtube.com/watch?v=_Bm_x43n6rA) · [Live Studio (Relate WASM 1.6.0)](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) · [Native CLI demo (350 KB)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) · [HARD-51 raw archive (1.9 MB)](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) · [GitHub](https://github.com/James-Begin/BlastRadius)

On Neo4j's own llm-graph-builder, BlastRadius flagged a load test (`backend/locustperf.py:41`) still sending GET `/sources_list` months after a security fix switched the route to POST ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660), [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)). Across 612 trials of SWE-bench Pro V2 HARD-51, adding BlastRadius to a coding agent improved Pass@1 from 72.5% to 81.0% and All@3 consistency from 52.9% to 74.5%.

## What it does and why it needs a graph

BlastRadius parses a repository with tree-sitter and writes one Relate graph with 10 node labels and 19 relationship types (`ontology.yaml`):

- functions and imports
- HTTP routes and callers across Python (FastAPI, Starlette, Flask), TypeScript/JS (Next.js, Express), Rust Axum, Go routers, and Nginx
- SQL and Protobuf contracts with their readers and writers
- Compose service env declarations and code that reads env keys
- locked packages with OSV advisories, plus Git co-change history

Because these links span languages and config files that do not parse each other, one Cypher query answers questions that per-file tools miss:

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

Run the stranded-caller check directly against the committed `llm-graph-builder.rl` store with stock Relate CLI 1.6.0 and no clone:

```sh
relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line"
```

It returns one row: `backend/locustperf.py`, line 41, `GET /sources_list`.

## Results

### Upstream diff-gate evaluations

All checks run `verify_diff(transactional=true)` over detached worktrees at pinned upstream parents and verify that the baseline SHA-256 is unchanged:

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` (line 41 on `main`) calls `GET /sources_list`. | Still unfixed on `main` ([PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)) |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) vs `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `demo.ts:100`. | Caught both merged Compose regressions |

Across [`VERIFY_DIFF.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/VERIFY_DIFF.md) and [`ROUTE_HISTORY.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/ROUTE_HISTORY.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder, Gradio, Open WebUI), the gate passes 14/14 cases with no false positives. Across five additional repositories in [`CROSS_REPO.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), it catches 5/5 expected regressions. On 24 counterfactual overlays over pinned OSV records, it flags 14 of 16 expected cases and 0 of 8 benign controls (0.933 F1, 0% false positives).

Lockfile scanners also miss already-locked packages when new code starts calling them. In [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper), `package-lock.json` pinned `lodash@4.17.15` as an unused transitive dependency of `async`. Commit `e62fd1c` left the lockfile untouched and added `require('lodash')` with `_.template` behind `GET /` in `src/index.js`. Replaying `e62fd1c` flags `CVE-2026-4800` (`package_only -> sink_reachable`, matched sink `template`, exit 2).

### SWE-bench Pro V2 HARD-51

Official split: 51 tasks x 4 arms x 3 replicates (612 trials across 11 repositories), graded by the official Docker PatchReplay verifier with the same coding agent and model (Claude Haiku 5.5) in every arm:

| Arm | Pass@1 | All@3 | Median wall | Timeouts | MCP used |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline agent | 72.5% (111/153) | 52.9% (27/51) | 175 s | 39 | 0/153 |
| codegraph | 74.5% (114/153) | 58.8% (30/51) | 163 s | 41 | 134/153 |
| codebase-memory | 75.2% (115/153) | 56.9% (29/51) | 150 s | 39 | 82/153 |
| **with BlastRadius** | **81.0% (124/153)** | **74.5% (38/51)** | **147 s** | **27** | **153/153** |

BlastRadius (`agent_brief` + `verify_diff`) improves Pass@1 by +8.5 points over baseline (15 task wins, 32 ties, 4 losses; exact sign p = 0.0192), moves All@3 from 27/51 to 38/51 (13 vs 2, McNemar p = 0.0074), and cuts median query context from 7,235 raw JSON tokens to 926. Per-repo Pass@1 reaches 100% on element, future, gravitational/teleport, and tutao/tutanota, with the largest gain on ansible/ansible (91.7% vs 70.8%) and a regression on navidrome/navidrome (44.4% vs 66.7%). Full 11-repo tables are in [benchmarks/RESULTS.md](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/RESULTS.md).

Example task (ansible/ansible, `instance_ansible__ansible-b748edea457a4576847a1027567812`): baseline fails `test_prepare_multipart` in all three replicates (45/46 passed, 0/3 resolved). With BlastRadius, the agent calls `agent_brief` on `lib/ansible/module_utils/urls.py` (152 callers, 5 callees) and checks its diff with `verify_diff` (11.2 ms). It passes 46/46 in all 3 replicates (78.0 s in rep 1 vs 85.1 s baseline).

Audit every trial offline: [benchmarks/swebench_pro_hard51_3rep.json](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/swebench_pro_hard51_3rep.json), [benchmarks/run_hard51_3rep.py](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/run_hard51_3rep.py), [benchmarks/verify_hard51.py](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/verify_hard51.py), and release [swebench-hard51-v1](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) (all 612 raw `model.patch` diffs, 594 PatchReplay `output.json` logs, and `SHA256SUMS`).

## How we built it and how it uses Relate

BlastRadius runs Relate 1.6.0 in single-file mode: one `.rl` file per repository, opened `--read-only` by CLI and MCP readers simultaneously. To run `what-if`, [`transactional_diff()`](https://github.com/James-Begin/BlastRadius/blob/main/src/blastradius/transactional_diff.py) hashes the baseline `.rl`, copies it to a scratch path, opens an uncommitted transaction, updates nodes for the edited files (and transitive route edges within two import hops), runs the Cypher invariants, and calls `rollback()` in a `finally` block before re-checking the baseline SHA-256.

- Browser Studio loads JSON exports into `@relate/relate-wasm` 1.6.0 in a Web Worker, with a `{ readOnly: true }` Cypher console, live `PROFILE` rows and db hits, explicit `begin()`/`rollback()` transactions on R1, and a fresh-edit checker for FastAPI, Flask, Express, Rust Axum, and Go snippets.
- Coding agent MCP (`blast-radius init-agent`) installs a skill and a 2-tool read-only server (`agent_brief` and `verify_diff`) with `TOON` formatting and no model calls.
- Native extension (`relate run blast-radius`, tested in CI job `native-extension`) uses `KEY` constraints on `:Entity`, Cypher 25 quantified path patterns, and fuses `search_entities` (`FULLTEXT`) with `symbol_vec` (1,084 384-dim `VECTOR` embeddings) in one query:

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

That returns `Endpoint:POST /sources_list` and `Endpoint:GET /sources_list` (`fulltext`, 10.269) alongside `Symbol:backend/score.py:get_source_list:337` (`vector`, 1.0) and `Symbol:backend/src/main.py:get_source_list_from_graph:740` (`vector`, 0.939).

## Try and verify

All checks below need no API keys:

1. Browser (0 install): Open the [Studio Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) to run the orphaned-route query and inspect PROFILE db hits, or switch to Diff gate for the WASM `begin()`/`rollback()` R1 replay.
2. Native CLI bundle (350 KB): Download [judge-demo-v2](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) and run `uv run --frozen --python 3.12 python judge-demo/run.py` for ACTION_REQUIRED then CLEAN with identical baseline SHA-256 ([patches and CI output](https://github.com/James-Begin/BlastRadius/tree/judge-demo-v2/judge-demo)).
3. Standalone Python oracle and CI tests: CI runs 315 tests (300 Python + 15 WASM) across Python 3.10 to 3.13 and Node 24, including [tests/test_oracle.py](https://github.com/James-Begin/BlastRadius/blob/main/tests/test_oracle.py) (15 tests in under 2 s using only Python's standard library on exported JSON, with no shared query code; all 5 Relate Cypher invariants match row-for-row across 3 repos) and cross-runtime CLI/Python/WASM parity.
4. Offline HARD-51 audit: Run `python3 benchmarks/verify_hard51.py --check-readme --archive swebench-hard51-artifacts.tar.gz` to recompute every metric and verify all 612 patches, 594 PatchReplay rewards, and 1,801 SHA-256 hashes.

## Limits

- Static extraction covers FastAPI, Starlette, Flask, Express, Rust Axum, Go routers, Next.js, Nginx, SQL, Protobuf, and Compose. Routes built dynamically at runtime or through reflection are not resolved, so `CLEAN` is bounded to extracted edges rather than a general runtime proof.
- Transitive route updates inside `what-if` traverse up to two import hops from edited files.
- The SWE-bench Pro V2 HARD-51 evaluation tests one coding model (`claude-haiku-5-5`). Running `verify_hard51.py` audits the archived patches and `PatchReplay` logs offline; it does not rerun the model trials.

## Tools and AI disclosure

BlastRadius uses tree-sitter for parsing, OSV for advisory lookups, and uv for packaging. The product makes no model calls and judges need no API key. The SWE-bench Pro V2 HARD-51 evaluation measures Claude Haiku 5.5 as the coding agent. The codebase, benchmarks, and docs were built by James Begin with help from AI coding agents (OpenAI Codex, Claude Code, and Gemini).
