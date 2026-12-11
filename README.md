<p align="center">
  <img src="web/public/favicon.svg" width="76" height="76" alt="">
</p>

<h1 align="center">BlastRadius</h1>

<p align="center">
  <strong>Catch broken API calls before you merge</strong><br>
  Check code patches against a local Relate graph for broken cross-language routes, contract mismatches, Compose env regressions, and newly reachable CVEs.
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=_Bm_x43n6rA"><strong>Video (60 s)</strong></a> ·
  <a href="https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher"><strong>Live Studio (WASM)</strong></a> ·
  <a href="https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2"><strong>Native demo (350 KB)</strong></a> ·
  <a href="https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1"><strong>HARD-51 archive (1.9 MB)</strong></a> ·
  <a href="https://github.com/neo4j-labs/llm-graph-builder/issues/1660"><strong>Upstream #1660 / PR #1662</strong></a>
</p>

<p align="center">
  <a href="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

https://github.com/user-attachments/assets/432d104d-fc0a-4fa8-9574-03a1fe838bae

<p align="center">
  <img src="docs/screenshots/replay-r1-color.png" width="860" alt="Terminal output of blast-radius replay r1 with colors. The first check returns a red ACTION_REQUIRED badge with an ORPHANED ROUTE finding: the caller frontend/src/services/ConnectAPI.ts:25 still calls POST /backend_connection_configuation, and the handler line shows the route moved to backend/score.py:968. The second check, with the companion caller file, returns a green CLEAN badge. Both report the transaction rolled back and the baseline sha256 unchanged.">
</p>
<p align="center"><sub>Output of <code>replay r1</code>, a 2024 commit in Neo4j Labs' <a href="https://github.com/neo4j-labs/llm-graph-builder">llm-graph-builder</a> that fixed a typo in a FastAPI route. With only the Python file, the TypeScript caller is stranded. Add the frontend file from the same commit and the finding clears.</sub></p>

BlastRadius indexes a repository into one [Relate](https://relatedb.ai) `.rl` file holding functions, imports, HTTP routes and callers across Python, TypeScript/JS, Rust, and Go, SQL and Protobuf contracts, Compose service env keys, locked packages with OSV advisories, and Git history. To check a patch, it copies the store, applies the edit inside an uncommitted transaction, queries for broken relationships, and rolls back. Each finding prints file and line numbers on both ends and verifies that the baseline SHA-256 did not change.

## Verify in 60 seconds

Every path below runs with no API keys and no model calls:

| Path | Setup | Command or link | Expected output |
| --- | --- | --- | --- |
| Browser Cypher & rollback | None | [Studio Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher) | `backend/locustperf.py:41` (GET `/sources_list`) with live PROFILE db hits; Diff gate runs WASM rollback |
| Native CLI bundle | uv + Python 3.12 | `uv run --frozen --python 3.12 python judge-demo/run.py` ([350 KB bundle](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2)) | ACTION_REQUIRED on handler rename, CLEAN with caller patch, identical baseline SHA-256 |
| Stock Relate CLI | Relate CLI 1.6.0 | Zero-clone `relate --load` query below | 1 row: `backend/locustperf.py:41` (GET `/sources_list`) |
| Standalone Python oracle | Repo clone + uv | `uv run --offline --no-sync pytest tests/test_oracle.py -v` | 15 passed in under 2 s (standard-library Python matches all 5 Cypher invariants across 3 repos) |
| Offline HARD-51 audit | Python 3.12 | `python3 benchmarks/verify_hard51.py --check-readme` (or `--archive swebench-hard51-artifacts.tar.gz`) | Recomputes 612 trials, 11 repos, p-values, and verifies 612 raw patches + 1,801 SHA-256 hashes |

CI runs 315 automated tests (300 Python + 15 WASM across Python 3.10 to 3.13 and Node 24), including [`tests/test_oracle.py`](tests/test_oracle.py), [`tests/test_readme_and_parity.py`](tests/test_readme_and_parity.py), [`benchmarks/verify_hard51.py`](benchmarks/verify_hard51.py), the native Relate extension, and the [standalone judge demo](judge-demo/).

## A live bug caught upstream

Replaying commit `f056d99`, a February 2025 security fix in [neo4j-labs/llm-graph-builder](https://github.com/neo4j-labs/llm-graph-builder) that switched `/sources_list` from GET to POST, flags a caller that was still broken on upstream `main` in December 2026: [`backend/locustperf.py:41`](https://github.com/neo4j-labs/llm-graph-builder/blob/a728de68d8c75720081816d47b5900a84d93fdcf/backend/locustperf.py#L41) still sends GET `/sources_list` ([issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660), [fix PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)).

Stream the committed store directly into stock Relate CLI 1.6.0 with no clone and no local file left behind:

```sh
relate --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --mode table -c "
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line"
```

```text
+-------------------------+------+---------------------+
| caller                  | line | route               |
+-------------------------+------+---------------------+
| "backend/locustperf.py" | 41   | "GET /sources_list" |
+-------------------------+------+---------------------+
```

`e.origin IS NULL` limits the check to relative application routes and ignores external URLs. The same query runs in the [Studio Cypher tab](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&tab=cypher), and CI checks row parity across Python `relate-db`, stock Relate CLI, and `@relate/relate-wasm`.

## Results

### SWE-bench Pro V2 HARD-51

<p align="center">
  <img src="docs/screenshots/hard51-results.svg" width="860" alt="Bar chart of SWE-bench Pro HARD-51 pass@1: baseline agent 72.5%, codegraph 74.5%, codebase-memory 75.2%, with BlastRadius 81.0% in green, with a red marker showing +8.5 points over baseline. Three stat tiles: 147 s median run vs 175 s baseline, 27 timeouts vs 39 baseline, 926 tokens of context per query vs 7,235 raw JSON.">
</p>

On [SWE-bench Pro V2 HARD-51](https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) (51 tasks x 4 arms x 3 replicates, 612 trials across 11 repositories), the same coding agent (Claude Haiku 5.5) graded by the official Docker PatchReplay verifier improves by +8.5 points with BlastRadius (`agent_brief` + `verify_diff`): 15 task wins, 32 ties, 4 losses (exact sign p = 0.0192). Task-level All@3 consistency rises from 27/51 to 38/51 (13 vs 2 discordant pairs, McNemar p = 0.0074), and median query context drops from 7,235 raw JSON tokens to 926.

| Arm | Pass@1 | All@3 (3/3) | Timeouts | Median wall | MCP used |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 72.5% (111/153) | 52.9% (27/51) | 39/153 | 174.6 s | 0/153 |
| codegraph | 74.5% (114/153) | 58.8% (30/51) | 41/153 | 163.3 s | 134/153 |
| codebase-memory | 75.2% (115/153) | 56.9% (29/51) | 39/153 | 149.9 s | 82/153 |
| **blastradius** | **81.0% (124/153)** | **74.5% (38/51)** | **27/153** | **147.3 s** | **153/153** |

Per-repository results reach 100% on element, future, gravitational/teleport, and tutao/tutanota, with the largest gain on ansible/ansible (91.7% vs 70.8%) and a regression on navidrome/navidrome (44.4% vs 66.7%). Full 11-repo breakdown and methodology are in [benchmarks/RESULTS.md](benchmarks/RESULTS.md).

Example task (ansible/ansible, `instance_ansible__ansible-b748edea457a4576847a1027567812`): baseline fails `test_prepare_multipart` across all three replicates (45/46 tests passed, 0/3 resolved). With BlastRadius, the agent calls `agent_brief` on `lib/ansible/module_utils/urls.py` (152 caller files, 5 callee files) and checks its diff with `verify_diff` (11.2 ms). It passes 46/46 tests in all 3 replicates (78.0 s in rep 1 vs 85.1 s baseline).

Audit every trial offline: committed ledger [benchmarks/swebench_pro_hard51_3rep.json](benchmarks/swebench_pro_hard51_3rep.json), runner [benchmarks/run_hard51_3rep.py](benchmarks/run_hard51_3rep.py), verifier [benchmarks/verify_hard51.py](benchmarks/verify_hard51.py), and release [swebench-hard51-v1](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) (1.9 MB tarball with all 612 raw `model.patch` diffs, 594 PatchReplay `output.json` logs, and `SHA256SUMS`).

### Upstream diff-gate evaluations

All checks run `verify_diff(transactional=true)` over detached worktrees at pinned upstream parents and verify that the baseline SHA-256 is unchanged:

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` (line 41 on `main`) calls `GET /sources_list`. | Still unfixed on `main` ([PR #1662](https://github.com/neo4j-labs/llm-graph-builder/pull/1662)) |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) vs `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `demo.ts:100`. | Caught both merged Compose regressions |

Across [`VERIFY_DIFF.md`](benchmarks/VERIFY_DIFF.md) and [`ROUTE_HISTORY.md`](benchmarks/ROUTE_HISTORY.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder, Gradio, Open WebUI), the gate passes 14/14 cases with no false positives. Across five additional repositories in [`CROSS_REPO.md`](benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), it catches 5/5 expected regressions. On 24 counterfactual overlays over pinned OSV records, it flags 14 of 16 expected cases and 0 of 8 benign controls (0.933 F1, 0% false positives).

### Dormant CVEs that become reachable

In [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper), `package-lock.json` pinned `lodash@4.17.15` as an unused transitive dependency of `async`. Commit `e62fd1c` left `package-lock.json` untouched and added `require('lodash')` with `_.template` behind `GET /` in `src/index.js`. Replaying `e62fd1c` flags static reachability for `CVE-2026-4800` (`package_only -> sink_reachable`, matched sink `template`, exit 2).

## Try it

Download and extract the [standalone judge bundle](https://github.com/James-Begin/BlastRadius/releases/download/judge-demo-v2/blastradius-judge.tar.gz) (350 KB, requires [uv](https://docs.astral.sh/uv/) and Python 3.12):

```sh
uv run --frozen --python 3.12 python judge-demo/run.py
```

Or clone the full repo to run the offline `llm-graph-builder` replays (`replay r1` or `replay all`):

```sh
git clone https://github.com/James-Begin/BlastRadius.git
cd BlastRadius
uv sync --frozen --python 3.12
uv run --offline --no-sync blast-radius replay r1
```

### Check your own repository

Index a clean checkout outside the worktree (or in an ignored path), edit files, and run `what-if`:

```sh
uv run blast-radius index /path/to/repo --db /path/to/baseline.rl
# edit files
uv run blast-radius what-if /path/to/repo --db /path/to/baseline.rl --fail-on findings
```

Exit codes with `--fail-on findings`: 0 for clean, 2 for new findings, 1 for an error. Dirty or mismatched baselines are rejected. Optional network flags on `index`: `--scan-osv` queries `api.osv.dev` and `--embeddings` downloads `BAAI/bge-small-en-v1.5` once.

## In the browser

[BlastRadius Studio](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) runs `@relate/relate-wasm` 1.6.0 in a Web Worker over JSON exports of the committed stores. The Cypher tab runs read-only queries (`{ readOnly: true }`) with live `PROFILE` rows and db hits. Diff gate replays [`r1.delta.json`](web/public/seeds/r1.delta.json) inside an explicit WASM `begin()`/`rollback()` transaction and lets you test fresh FastAPI, Flask, Express, Rust Axum, or Go edits.

| Handler file alone (WASM rollback) | With the frontend file (WASM rollback) |
| --- | --- |
| <img src="docs/screenshots/studio-whatif.jpg" alt="Studio Diff gate on R1, backend half only: ACTION_REQUIRED, Transaction rolled back, main store unchanged: true, ConnectAPI.ts:25 still calls POST /backend_connection_configuation"> | <img src="docs/screenshots/studio-r1-paired.jpg" alt="Studio Diff gate on R1 with the caller delta applied: CLEAN, Transaction rolled back, main store unchanged: true, route finding cleared"> |
| **Live Cypher console (Relate WASM 1.6.0)** | **Live PROFILE plan (rows and db hits)** |
| <img src="docs/screenshots/studio-cypher-160.jpg" alt="Studio Cypher tab running Relate WASM 1.6.0 returning backend/locustperf.py line 41 GET /sources_list in 3.00 ms"> | <img src="docs/screenshots/studio-profile-160.jpg" alt="Studio PROFILE tab showing live Relate 1.6.0 operator tree with ProduceResults 1 rows 0 db hits and Expand 1 rows 72 db hits"> |

Run locally: `cd web && npm ci && npm run build && npm run preview`.

## Use it with a coding agent

`uv run blast-radius init-agent /path/to/repo --target all` installs a skill and read-only [MCP server](.mcp.json.example). In `--profile coding`, it exposes `agent_brief` (source spans, callers/callees, and target tests within a token budget) and `verify_diff` (the transactional diff check). BlastRadius makes no model calls.

Attach the committed `llm-graph-builder` snapshot directly to Claude Code over read-only MCP with no clone:

```sh
claude mcp add blastradius -- relate serve --database :memory: --load https://raw.githubusercontent.com/James-Begin/BlastRadius/main/demos/llm-graph-builder.rl --read-only --mcp stdio
```

## How it uses Relate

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

BlastRadius runs Relate 1.6.0 in single-file mode: one `.rl` file per repository with 10 node labels and 19 relationship types ([`ontology.yaml`](ontology.yaml)). Single-file storage lets CLI and MCP readers open the store `--read-only` simultaneously and lets [`transactional_diff()`](src/blastradius/transactional_diff.py) fork a disposable copy for `what-if` with a plain file copy and no server process.

### Hybrid FULLTEXT + VECTOR search and native extension

`llm-graph-builder.rl` ships with `entity_id_key` (`KEY`), `search_entities` (`FULLTEXT`), and `symbol_vec` (1,084 384-dim `VECTOR` embeddings) online. One Cypher 25 query fuses both indexes in stock Relate CLI:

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

BlastRadius also ships as a native Relate extension ([`docs/EXTENSION.md`](docs/EXTENSION.md), tested in CI job `native-extension`) and supports `TOON` agent formatting:

```sh
relate extension install blast-radius --from extension/blast-radius
relate run blast-radius "$PWD/judge-demo/fixture" --database /tmp/demo.rl --no-history
# blast-radius: 5 entities, 7 relationships; 1 coverage warnings stored in the snapshot
```

Inside a clone without `relate` on `PATH`, run `python3 extension/install-relate.py --destination .tools/relate-v1.6.0`.

## Limits

- Static extraction covers FastAPI, Starlette, Flask, Express, Rust Axum, Go routers, Next.js, Nginx, SQL, Protobuf, and Compose. Routes registered dynamically at runtime or through reflection are not resolved, so `CLEAN` is bounded to extracted edges rather than a general runtime proof.
- Transitive route updates inside `what-if` traverse up to two import hops from edited files.
- The SWE-bench Pro V2 HARD-51 evaluation tests one coding model (`claude-haiku-5-5`). Running `verify_hard51.py` audits the archived patches and `PatchReplay` logs offline; it does not rerun the model trials.

## Where the data lives

| Path | Contents |
| --- | --- |
| [`demos/*.rl`](demos/) | Committed single-file Relate stores for the three pinned repositories and the checkout fixture. |
| [`demos/replays/r1/`](demos/replays/r1/) (`r1`, `r2`, `r3`) | Offline `.rl` baselines, compressed parent workspaces, and pinned source files. |
| [`web/public/seeds/`](web/public/seeds/) | Compact JSON seeds and the R1 delta that Studio loads into Relate WASM. |
| [`demos/licenses/`](demos/licenses/) | License texts for the pinned upstream repositories. |
| [`benchmarks/swebench_pro_hard51_3rep.json`](benchmarks/swebench_pro_hard51_3rep.json) & [`verify_hard51.py`](benchmarks/verify_hard51.py) | 612-trial HARD-51 ledger and offline audit script matched against release [`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1). |
| [`tests/test_oracle.py`](tests/test_oracle.py) | Standalone Python oracle checking all 5 Relate Cypher invariants against raw exported JSON on all 3 repos. |
