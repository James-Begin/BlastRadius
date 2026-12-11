<p align="center">
  <img src="web/public/favicon.svg" width="76" height="76" alt="">
</p>

<h1 align="center">BlastRadius</h1>

<p align="center">
  <strong>Catch broken API calls before you merge</strong><br>
  Check code patches against a local Relate graph for broken cross-language routes, contract mismatches, Compose env regressions, and newly reachable CVEs.
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=_Bm_x43n6rA"><strong>Short video (60 s)</strong></a> ·
  <a href="https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher"><strong>Live Relate WASM Cypher</strong></a> ·
  <a href="https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2"><strong>Native demo (350 KB)</strong></a> ·
  <a href="https://github.com/neo4j-labs/llm-graph-builder/issues/1660"><strong>Upstream issue #1660</strong></a> ·
  <a href="https://github.com/neo4j-labs/llm-graph-builder/pull/1662"><strong>Fix PR #1662</strong></a>
</p>

<p align="center">
  <a href="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml"><img alt="Tests 315 passing" src="https://img.shields.io/badge/tests-315%20passing%20(300%20Py%20%2B%2015%20WASM)-brightgreen"></a>
  <a href="https://relatedb.ai"><img alt="Relate 1.6.0" src="https://img.shields.io/badge/Relate-1.6.0%20(Py%20%7C%20CLI%20%7C%20WASM)-blue"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

https://github.com/user-attachments/assets/432d104d-fc0a-4fa8-9574-03a1fe838bae

## Verify in 60 seconds (for judges)

| Path | Install needed | What to run | Expected result |
| --- | --- | --- | --- |
| Browser Cypher & rollback what-if (Relate WASM 1.6.0) | None | Open [Studio Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) or click "Check a fresh source edit" in Diff gate | Returns `backend/locustperf.py:41` (`GET /sources_list`) with live `PROFILE` db hits; Diff gate runs explicit WASM `begin()`/`rollback()` transactions |
| Standalone native CLI (`judge-demo-v2`) | `uv` + Python 3.12 (350 KB standalone tarball) | `uv run --frozen --python 3.12 python judge-demo/run.py` | Runs `index` and `what-if` on pinned Git patches: `ACTION_REQUIRED` then `CLEAN`, identical baseline SHA-256 |
| Stock Relate CLI (zero clone) | Relate CLI 1.6.0 | `relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "..."` (one-liner below) | 1 row: `backend/locustperf.py:41` (`GET /sources_list`) |
| Independent plain-Python oracle | Clone + `uv` | `uv run --offline --no-sync pytest tests/test_oracle.py -v` | `15 passed` in `< 2 s`: standard-library Python recomputes all 5 invariants from raw exported JSON and matches `relate-db` 1.6.0 Cypher row-for-row across all 3 repos |
| Offline SWE-bench Pro HARD-51 audit | Python 3.12 (zero API keys) | `python3 benchmarks/verify_hard51.py --check-readme` (or `--archive swebench-hard51-artifacts.tar.gz`) | Recomputes all 612 trials, 11 repos, `p=0.0192` / `p=0.0074`, and checks `612/612` raw patches + `1,801` SHA-256 hashes |

### Rubric map

| Criterion | Direct proof |
| --- | --- |
| **Functionality & technical depth** | `315` passing tests in CI (`300` Python + `15` WASM across Python 3.10–3.13 + Node 24), including a zero-shared-code plain-Python oracle ([`tests/test_oracle.py`](tests/test_oracle.py)) matching all 5 Cypher invariants across 3 open-source repos, plus cross-boundary extraction across Python, TypeScript/JS, Rust Axum, Go, SQL, Protobuf, Compose, and OSV. |
| **Usefulness & real-world value** | Caught an unfixed upstream bug in Neo4j's own `llm-graph-builder` ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660), [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)), passed 14/14 + 5/5 real PR replays (including 107k-node Onyx and Rust-to-TS Chroma), and lifted SWE-bench Pro V2 HARD-51 Pass@1 from `72.5%` to `81.0%` (`All@3` `52.9%` to `74.5%`). |
| **Use of Relate** | Single-file `.rl` stores on Relate 1.6.0 across Python `relate-db`, stock CLI, `@relate/relate-wasm` Web Worker, and a native extension (`relate run blast-radius`); explicit `begin()`/`rollback()` counterfactual transactions, `KEY` constraints, Cypher 25 quantified paths, fused `FULLTEXT` + 384-dim `VECTOR` search, `PROFILE` db hits, and `TOON` agent output. |
| **Documentation & reproducibility** | Zero-API-key verification from browser, 350 KB native tarball ([`judge-demo-v2`](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2)), zero-clone HTTPS CLI load, CI-enforced README Cypher parity, committed 612-trial JSON ledger, and `1.9 MB` raw patch + `PatchReplay` verifier bundle ([`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1)). |
| **Originality & polish** | Treats the embedded graph as a disposable transactional sandbox for counterfactual diff gating, unifying cross-language API routes, Compose env keys, Protobuf contracts, and dormant-to-reachable CVE paths in one local file with byte-verified rollback. |

## What running it looks like

<p align="center">
  <img src="docs/screenshots/replay-r1-color.png" width="860" alt="Terminal output of blast-radius replay r1 with colors. The first check returns a red ACTION_REQUIRED badge with an ORPHANED ROUTE finding: the caller frontend/src/services/ConnectAPI.ts:25 still calls POST /backend_connection_configuation, and the handler line shows the route moved to backend/score.py:968. The second check, with the companion caller file, returns a green CLEAN badge. Both report the transaction rolled back and the baseline sha256 unchanged.">
</p>
<p align="center"><sub>Output of <code>replay r1</code>, a 2024 commit in Neo4j Labs' <a href="https://github.com/neo4j-labs/llm-graph-builder">llm-graph-builder</a> that fixed a typo in a FastAPI route. With only the Python file, the TypeScript caller is stranded. Add the frontend file from the same commit and the finding clears.</sub></p>

BlastRadius indexes a repository into one [Relate](https://relatedb.ai) graph file. It stores functions, imports, HTTP routes and callers (Python, TypeScript/JS, Rust, and Go), SQL and Protobuf contracts, Compose service env keys, locked packages with OSV advisories, and Git history. To check a patch, BlastRadius copies the `.rl` file, applies the edit inside an uncommitted transaction, queries for broken relationships, and rolls back. Each finding names both ends (the caller's file and line and the handler's file and line) and the edit that fixes it.

## It caught a bug that is still live upstream

R3 replays `f056d99`, a February 2025 security fix in [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder) that changed `/sources_list` from GET to POST. The backend-only replay flags two callers. One of them remained unfixed on upstream `main` as of December 2026: the load test [`backend/locustperf.py:41`](https://github.com/neo4j-labs/llm-graph-builder/blob/a728de68d8c75720081816d47b5900a84d93fdcf/backend/locustperf.py#L41) still sends `GET /sources_list`, which fails when reproduced against the repo's pinned dependencies ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660), [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)).

## Results

<p align="center">
  <img src="docs/screenshots/hard51-results.svg" width="860" alt="Bar chart of SWE-bench Pro HARD-51 pass@1: baseline agent 72.5%, codegraph 74.5%, codebase-memory 75.2%, with BlastRadius 81.0% in green, with a red marker showing +8.5 points over baseline. Three stat tiles: 147 s median run vs 175 s baseline, 27 timeouts vs 39 baseline, 926 tokens of context per query vs 7,235 raw JSON.">
</p>

On [SWE-bench Pro V2 HARD-51](https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) (51 tasks x 4 arms x 3 replicates, 612 trials across 11 repositories), the same agent (`claude-haiku-5-5`) graded by the official Docker `PatchReplay` verifier scores **81.0% (124/153)** with BlastRadius (`agent_brief` + `verify_diff`, invoked on `153/153` trials) vs. **72.5% (111/153)** for the baseline agent (+8.5 points; paired task wins/ties/losses `15W / 32T / 4L`, exact sign `p = 0.0192`). Task-level `All@3` consistency rises from **52.9% (27/51)** to **74.5% (38/51)** (`13` vs `2` discordant tasks, McNemar `p = 0.0074`), median wall time drops from `174.6 s` to `147.3 s` with `27` timeouts vs. `39` for baseline, and median query context shrinks from `7,235` raw JSON tokens to `926`.

| Arm | Pass@1 | All@3 (3/3) | Timeouts | Median wall | MCP used |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 72.5% (111/153) | 52.9% (27/51) | 39/153 | 174.6 s | 0/153 |
| codegraph | 74.5% (114/153) | 58.8% (30/51) | 41/153 | 163.3 s | 134/153 |
| codebase-memory | 75.2% (115/153) | 56.9% (29/51) | 39/153 | 149.9 s | 82/153 |
| **blastradius** | **81.0% (124/153)** | **74.5% (38/51)** | **27/153** | **147.3 s** | **153/153** |

- **Per-repo Pass@1 (11 repos, BlastRadius vs. baseline):** `100%` on `element` (`12/12` vs `10/12`), `future` (`12/12` vs `11/12`), `gravitational/teleport` (`18/18` vs `16/18`), and `tutao/tutanota` (`3/3` vs `3/3`); `ansible/ansible` `91.7%` vs `70.8%` (`22/24` vs `17/24`); `protonmail/webclients` `93.3%` vs `86.7%`; `qutebrowser` `83.3%` vs `75.0%`; `flipt` `76.2%` vs `76.2%`; `openlibrary` `54.2%` vs `41.7%`; `navidrome` `44.4%` vs `66.7%`; `NodeBB` `0/3` vs `0/3`.
- **Concrete winning-task receipt (`ansible/ansible`, `instance_ansible__ansible-b748edea457a4576847a1027567812`):** Baseline fails `test_prepare_multipart` (`45/46` passed, `0/3` replicates). BlastRadius calls `agent_brief` on `lib/ansible/module_utils/urls.py` (surfacing `152` caller files and `5` callee files) and checks its patch with `verify_diff` (`11.2 ms`), passing `46/46` across all `3/3` replicates (`78.0 s` in rep 1 vs `85.1 s` baseline).
- **Audit every trial offline (zero API keys):** trial ledger [`benchmarks/swebench_pro_hard51_3rep.json`](benchmarks/swebench_pro_hard51_3rep.json), runner [`benchmarks/run_hard51_3rep.py`](benchmarks/run_hard51_3rep.py), CI-enforced verifier [`benchmarks/verify_hard51.py`](benchmarks/verify_hard51.py), and [`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) (`1.9 MB` archive of all `612` raw `model.patch` diffs, `594` official `PatchReplay` `output.json` logs, and `SHA256SUMS`). On 24 counterfactual overlays over pinned OSV records, the diff gate flagged 14 of 16 expected cases and 0 of 8 benign controls (0.933 F1, 0% false positives), leaving every baseline store byte-for-byte unchanged. See [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) for full tables.

### Upstream diff-gate evaluations

All checks run `verify_diff(transactional=true)` over stdio against detached worktrees at pinned upstream parents and check that the baseline SHA-256 is unchanged on every run:

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` at `f056d99` (line 41 on upstream `main`) still calls `GET /sources_list`. | Still unfixed on `main` ([PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662) open) |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) against `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose service env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `src/frontend/protos/demo.ts:100`. | Caught both merged Compose regressions |

Across [`VERIFY_DIFF.md`](benchmarks/VERIFY_DIFF.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder) and [`ROUTE_HISTORY.md`](benchmarks/ROUTE_HISTORY.md) (Gradio, Open WebUI), the gate passes 14/14 cases with no false positives. Across five additional repositories in [`CROSS_REPO.md`](benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), it catches 5/5 expected cross-boundary regressions.

### Dormant CVEs that become reachable

In [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper), `package-lock.json` pinned `lodash@4.17.15` as an unused transitive dependency of `async`. Commit `e62fd1c` left `package-lock.json` untouched and added `require('lodash')` with `_.template` behind `GET /` in `src/index.js`. Replaying `e62fd1c` flags static reachability for `CVE-2026-4800` (`package_only -> sink_reachable`, matched sink `template`, exit 2, baseline rolled back unchanged).

## Try it

Download and extract the [standalone judge bundle](https://github.com/James-Begin/BlastRadius/releases/download/judge-demo-v2/blastradius-judge.tar.gz).
From its extracted directory, run:

```sh
uv run --frozen --python 3.12 python judge-demo/run.py
```

The [native demo guide](judge-demo/) includes the patches, invariant, and expected
output. The historical replay below uses the full repository.

You need [uv](https://docs.astral.sh/uv/) (`curl -LsSf https://astral.sh/uv/install.sh | sh`) and Python 3.12. Installing needs the network; everything after that runs offline. To query a committed store without cloning the repository, use the stock Relate CLI one-liner below.

```sh
git clone https://github.com/James-Begin/BlastRadius.git
cd BlastRadius
uv sync --frozen --python 3.12
uv run --offline --no-sync blast-radius replay r1
```

You get the output in the screenshot above: `ACTION_REQUIRED` for the handler file alone, `CLEAN` once the frontend file is added, and the baseline unchanged after both checks. `replay all` runs R1, R2, R3, and a small FastAPI + TypeScript fixture. The replay assets live in this repository, not in the wheel, so run these from the clone.

### Check your own repository

Index a clean checkout at the revision you want to compare against, write the `.rl` file outside the worktree or into an ignored directory, then edit and check:

```sh
uv run blast-radius index /path/to/repo --db /path/to/baseline.rl
# edit files
uv run blast-radius what-if /path/to/repo --db /path/to/baseline.rl --fail-on findings
```

With `--fail-on findings`, the exit code is `0` for no new findings, `2` for findings, and `1` for an error. The check rejects dirty, mismatched, and unverified baselines. Two `index` flags use the network: `--scan-osv` queries `api.osv.dev`, and `--embeddings` downloads `BAAI/bge-small-en-v1.5` once.

## In the browser

[BlastRadius Studio](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) runs `@relate/relate-wasm` 1.6.0 in a Web Worker over JSON exports of the committed stores. Open the [live Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) to run preset or custom read-only Cypher queries (`{ readOnly: true }`, engine-enforced) and inspect live `PROFILE` operator plans with observed rows and db hits (including the `ORPHANED_ROUTE` query returning `backend/locustperf.py:41`). In Diff gate, R1 replays the exported native delta ([`r1.delta.json`](web/public/seeds/r1.delta.json)) inside an explicit Relate WASM `begin()`/`rollback()` transaction directly on the loaded store, and "Check a fresh source edit" runs live FastAPI, Flask, Express, Rust Axum, or Go route snippets.

| Handler file alone (WASM rollback transaction) | With the frontend file (WASM rollback transaction) |
| --- | --- |
| <img src="docs/screenshots/studio-whatif.jpg" alt="Studio Diff gate on R1, backend half only: ACTION_REQUIRED, Transaction rolled back, main store unchanged: true, ConnectAPI.ts:25 still calls POST /backend_connection_configuation"> | <img src="docs/screenshots/studio-r1-paired.jpg" alt="Studio Diff gate on R1 with the caller delta applied: CLEAN, Transaction rolled back, main store unchanged: true, route finding cleared"> |
| **Live Cypher console (Relate WASM 1.6.0)** | **Live PROFILE plan (observed rows & db hits)** |
| <img src="docs/screenshots/studio-cypher-160.jpg" alt="Studio Cypher tab running Relate WASM 1.6.0 returning backend/locustperf.py line 41 GET /sources_list in 3.00 ms"> | <img src="docs/screenshots/studio-profile-160.jpg" alt="Studio PROFILE tab showing live Relate 1.6.0 operator tree with ProduceResults 1 rows 0 db hits and Expand 1 rows 72 db hits"> |

To run Studio locally: `cd web && npm ci && npm run build && npm run preview`.

## Use it with a coding agent

`uv run blast-radius init-agent /path/to/repo --target all` installs a skill for Claude Code, Cursor, and other agents that read `.agents/skills`. The read-only [MCP server](.mcp.json.example) exposes two tools in `--profile coding`: `agent_brief` returns source spans, cross-language callers and callees, and target tests within a token budget, and `verify_diff` runs the transactional check on the working tree with the same findings as the CLI. BlastRadius makes no model calls; the coding agent edits files and Relate runs the checks.

To attach the committed `llm-graph-builder` snapshot directly to Claude Code over read-only MCP with zero clone:

```sh
claude mcp add blastradius -- relate serve --database :memory: --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --read-only --mcp stdio
```

## How it works
```mermaid
flowchart LR
  caller["Caller<br/>ConnectAPI.ts:25"] -->|CALLS_ROUTE| ep(["Endpoint<br/>POST /backend_connection_configuation"])
  handler["Handler<br/>backend/score.py:971"] -->|EXPOSES_ROUTE| ep
  reader["Reader<br/>any source file"] -->|READS_ENV| env(["EnvVar"])
  decl["Declaration<br/>.env, compose.yaml"] -->|DECLARES_ENV| env
  rw["Query or client<br/>any source file"] -->|READS_CONTRACT<br/>WRITES_CONTRACT| con(["Contract<br/>SQL table, Protobuf message"])
  ddl["Schema<br/>migration, .proto"] -->|DECLARES_CONTRACT| con
  imp["Importer<br/>reachable from a route"] -->|IMPORTS_PKG| pkg(["Package<br/>locked version"])
  vuln["Vulnerability<br/>OSV advisory"] -->|AFFECTS| pkg
```

BlastRadius hashes the baseline `.rl` file, copies it to a private scratch path, and records the route, contract, env, and advisory invariants. It then opens an uncommitted transaction to apply the edited files' nodes, compares before and after, and rolls back in a `finally` block. [`transactional_diff()`](src/blastradius/transactional_diff.py) implements this flow, and [`ontology.yaml`](ontology.yaml) defines the 10 node labels and 19 relationship types.

### Run the invariant query directly with the stock Relate CLI (zero clone)

Stream the committed snapshot directly into stock Relate CLI 1.6.0 over HTTPS with no Git clone, no local file left behind, and no Python setup:

```sh
relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line"
```

Inside a clone without `relate` on your `PATH`, install the signed binary once via `python3 extension/install-relate.py --destination .tools/relate-v1.6.0` and run `.tools/relate-v1.6.0/relate --database demos/llm-graph-builder.rl --read-only`. Every Cypher block on this page is checked in CI against the committed `.rl` store for row-for-row parity across Python `relate-db`, stock Relate CLI, and `@relate/relate-wasm` (`tests/test_readme_and_parity.py`, `web/tests/engine.test.mjs`).

```text
+-------------------------+------+---------------------+
| caller                  | line | route               |
+-------------------------+------+---------------------+
| "backend/locustperf.py" | 41   | "GET /sources_list" |
+-------------------------+------+---------------------+
```

One row, and it is the live upstream bug. `e.origin IS NULL` restricts the query to relative application routes and excludes external origins. You can run the exact same query in your browser via the [Studio Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher).

## How it uses Relate

BlastRadius runs Relate in single-file mode: one `.rl` file per repository, opened with `relate-db` 1.6.0 and Relate CLI 1.6.0. The browser build loads JSON exports of those same stores into `@relate/relate-wasm` 1.6.0 in a Web Worker.

Single-file mode lets the store live alongside the code in Git, open `--read-only` for the CLI and MCP server at the same time, and fork a disposable scratch store for `what-if` with a plain file copy and no server process.

The graph models 10 node labels and 19 relationship types ([`ontology.yaml`](ontology.yaml)): files, symbols, imports, HTTP routes and callers, SQL and Protobuf contracts, environment keys, locked packages with OSV advisories, and Git co-change edges.

### Hybrid FULLTEXT + VECTOR search and native extension

`llm-graph-builder.rl` ships with `entity_id_key` (`KEY`), `search_entities` (`FULLTEXT`), and `symbol_vec` (1,084 384-dim `VECTOR` embeddings) online. One Cypher 25 statement fuses both indexes directly in stock Relate CLI:

```sh
relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "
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
ORDER BY size(matched_by) DESC, top_score DESC LIMIT 5"
```

```text
+-------------------------------------------------------------+--------------+-----------+
| id                                                          | matched_by   | top_score |
+-------------------------------------------------------------+--------------+-----------+
| "Endpoint:POST /sources_list"                               | ["fulltext"] | 10.269    |
| "Endpoint:GET /sources_list"                                | ["fulltext"] | 10.269    |
| "Endpoint:docker-compose.yml:backend:POST /sources_list"    | ["fulltext"] | 9.413     |
| "Symbol:backend/score.py:get_source_list:337"               | ["vector"]   | 1.0       |
| "Symbol:backend/src/main.py:get_source_list_from_graph:740" | ["vector"]   | 0.939     |
+-------------------------------------------------------------+--------------+-----------+
```

BlastRadius also runs as a native Relate extension (see [`docs/EXTENSION.md`](docs/EXTENSION.md) and the CI `native-extension` job):

```sh
relate extension install blast-radius --from extension/blast-radius
relate run blast-radius "$PWD/judge-demo/fixture" --database /tmp/demo.rl --no-history
# blast-radius: 5 entities, 7 relationships; 1 coverage warnings stored in the snapshot
```

## Where the data lives

| Path | Contents |
| --- | --- |
| [`demos/*.rl`](demos/) | Persistent single-file Relate stores for the three pinned repositories and the checkout fixture, inspectable with `relate --database <file> --read-only`. |
| [`demos/replays/r1/`](demos/replays/r1/) (`r1`, `r2`, `r3`) | Offline `.rl` baselines, compressed parent workspaces, and the selected source files at pinned upstream revisions. |
| [`web/public/seeds/`](web/public/seeds/) | Compact JSON seeds and the exported R1 delta that Studio hydrates into Relate WASM. |
| [`demos/licenses/`](demos/licenses/) | License texts for the pinned upstream repositories. |
| [`benchmarks/swebench_pro_hard51_3rep.json`](benchmarks/swebench_pro_hard51_3rep.json) & [`verify_hard51.py`](benchmarks/verify_hard51.py) | Committed 612-trial SWE-bench Pro V2 HARD-51 ledger and offline audit script (verified in CI and against release [`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1)). |
| [`tests/test_oracle.py`](tests/test_oracle.py) | Independent plain-Python standard-library oracle checking all 5 Relate Cypher invariants row-for-row across all 3 committed open-source repos. |
