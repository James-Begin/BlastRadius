<p align="center">
  <img src="web/public/favicon.svg" width="76" height="76" alt="">
</p>

<h1 align="center">BlastRadius</h1>

<p align="center">
  <strong>Catch broken API calls before you merge</strong><br>
  Your Python patch renamed a route. BlastRadius finds the TypeScript caller it broke before you merge.
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=PEq7cq4-CAc"><strong>Short video</strong></a> ·
  <a href="https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v1"><strong>Native demo on source edits</strong></a> ·
  <a href="https://github.com/neo4j-labs/llm-graph-builder/issues/1660"><strong>Upstream bug report</strong></a> ·
  <a href="https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1"><strong>Studio interactive replay</strong></a>
</p>

<p align="center">
  <a href="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

https://github.com/user-attachments/assets/66bf640e-5e0c-45f3-8568-2b33b7a51b48

The [standalone native judge demo](judge-demo/) runs the real `index` and `what-if`
commands on two pinned files. One command returns `ACTION_REQUIRED` for the
backend-only route rename and `CLEAN` after updating the caller. Read the input
patches, exact Relate Cypher, both source locations, and the CI transcript alongside
the demo.

## What running it looks like

<p align="center">
  <img src="docs/screenshots/replay-r1-color.png" width="860" alt="Terminal output of blast-radius replay r1 with colors. The first check returns a red ACTION_REQUIRED badge with an ORPHANED ROUTE finding: the caller frontend/src/services/ConnectAPI.ts:25 still calls POST /backend_connection_configuation, and the handler line shows the route moved to backend/score.py:968. The second check, with the companion caller file, returns a green CLEAN badge. Both report the transaction rolled back and the baseline sha256 unchanged.">
</p>
<p align="center"><sub>This is the real output of <code>replay r1</code>, a 2024 commit in Neo4j Labs' <a href="https://github.com/neo4j-labs/llm-graph-builder">llm-graph-builder</a> that fixed a typo in a FastAPI route. With only the Python file, the TypeScript caller is stranded. Add the frontend file from the same commit and the finding clears.</sub></p>

BlastRadius indexes a repository into one [Relate](https://relatedb.ai) graph file. The graph holds functions and imports, and also the relationships a compiler never sees together: HTTP routes and the code that calls them, SQL and Protobuf contracts, environment keys, and Git history. To check a patch, BlastRadius copies the `.rl` file, applies the edit inside an uncommitted transaction, asks the graph which relationships the edit broke, and rolls back. Each finding names both ends (the caller's file and line, the handler's file and line) and the edit that fixes it.

## It caught a bug that is still live upstream

R3 replays `f056d99`, a February 2025 security fix in [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder) that flipped `/sources_list` from GET to POST. The backend-only replay still flags two callers, and one of them is real and unfixed today: their load test [`backend/locustperf.py:41`](https://github.com/neo4j-labs/llm-graph-builder/blob/a728de68d8c75720081816d47b5900a84d93fdcf/backend/locustperf.py#L41) still sends that route a GET, so the task fails on every run; we filed it as [issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660). We verified this at their current main and reproduced the failure against the repo's own pinned dependency versions.

## Results

<p align="center">
  <img src="docs/screenshots/hard51-results.svg" width="860" alt="Bar chart of SWE-bench Pro HARD-51 pass@1: baseline agent 72.5%, codegraph 74.5%, codebase-memory 75.2%, with BlastRadius 81.0% in green, with a red marker showing +8.5 points over baseline. Three stat tiles: 147 s median run vs 175 s baseline, 27 timeouts vs 39 baseline, 926 tokens of context per query vs 7,235 raw JSON.">
</p>

On [SWE-bench Pro V2 HARD-51](https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) (51 tasks × 3 replicates, 612 trials), the same agent with the same model and the official PatchReplay grader scores 81.0% with BlastRadius against 72.5% for the baseline agent. It also finishes sooner, times out less, and reads 926 tokens of context per query instead of 7,235. On 24 hand-written counterfactual patches the check flagged 14 of 16 that should be flagged, none of 8 benign ones, and the baseline store was byte-for-byte unchanged after every run. Methods and raw results: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

Direct `verify_diff` evaluations against pinned upstream commits cover
[OpenTelemetry Demo, FastAPI Full Stack, and LLM Graph Builder](benchmarks/VERIFY_DIFF.md),
[Gradio and Open WebUI route changes](benchmarks/ROUTE_HISTORY.md), and
[eight additional cross-stack and zero-touch repositories](benchmarks/CROSS_REPO.md).

## Try it

Download and extract the [standalone judge bundle](https://github.com/James-Begin/BlastRadius/releases/download/judge-demo-v1/blastradius-judge.tar.gz).
From its extracted directory, run:

```sh
uv run --frozen --python 3.12 python judge-demo/run.py
```

The [native demo guide](judge-demo/) includes the patches, invariant and expected
output. The historical replay below uses the full repository.

You need [uv](https://docs.astral.sh/uv/) (`curl -LsSf https://astral.sh/uv/install.sh | sh`) and Python 3.12. Installing needs the network; everything after that runs offline. The first clone is large (about 180 MB) because the graph stores for the demos are committed.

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

[BlastRadius Studio](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) runs Relate WASM in a Web Worker over a JSON export of the same graph. For R1 it applies the graph delta exported from the native run ([`r1.delta.json`](web/public/seeds/r1.delta.json)); this is an interactive replay. In Diff gate, **Check a fresh source edit** opens the two-file fixture and checks new literal route edits in Relate WASM. Other source shapes receive `UNSUPPORTED`.

| Handler file alone | With the frontend file |
| --- | --- |
| <img src="docs/screenshots/studio-whatif.jpg" alt="Studio Diff gate on R1, backend half only: ACTION_REQUIRED, ConnectAPI.ts:25 still calls POST /backend_connection_configuation"> | <img src="docs/screenshots/studio-r1-paired.jpg" alt="Studio Diff gate on R1 with the caller delta applied: CLEAN, route finding cleared"> |

To run Studio locally: `cd web && npm ci && npm run build && npm run preview`.

## Use it with a coding agent

`uv run blast-radius init-agent /path/to/repo --target all` installs a skill for Claude Code, Cursor, or any agent that reads `.agents/skills`, and a read-only [MCP server](.mcp.json.example) exposes two tools: `agent_brief` returns source spans, cross-language callers and callees, and the tests to run, sized to a token budget; `verify_diff` runs the transactional check on the working tree and returns the same findings as the CLI. The agent does the editing and Relate does the checking, so BlastRadius itself never makes a model call.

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

BlastRadius hashes the baseline `.rl` file, copies it to a private scratch path, records the route, contract, env, and advisory invariants, opens an uncommitted transaction to apply the edited files' nodes, compares before and after, and rolls back in a `finally` block. [`transactional_diff()`](src/blastradius/transactional_diff.py) is the whole mechanism, and [`ontology.yaml`](ontology.yaml) defines the ten node labels and 19 relationship types.

<details>
<summary>The invariant query, on the committed graph, with the stock Relate CLI</summary>

This downloads the signed Relate CLI 1.2.0 into `.tools/` (one network step), then asks the committed snapshot for every stranded caller:

```sh
python3 extension/install-relate.py --destination .tools/relate-v1.2.0

.tools/relate-v1.2.0/relate --database demos/llm-graph-builder.rl --read-only --mode table '
MATCH (f:File)-[c:CALLS_ROUTE]->(e:Endpoint)
WHERE e.origin IS NULL AND NOT ()-[:EXPOSES_ROUTE]->(e)
RETURN f.path AS caller, c.line AS line, e.name AS route
ORDER BY caller, line'
```

```text
+-------------------------+------+---------------------+
| caller                  | line | route               |
+-------------------------+------+---------------------+
| "backend/locustperf.py" | 41   | "GET /sources_list" |
+-------------------------+------+---------------------+
```

One row, and it's the live upstream bug. `e.origin IS NULL` limits the query to relative routes, so calls to absolute URLs and to base URLs the indexer couldn't resolve stay out.
</details>

## How it uses Relate

- **Mode: single file.** One `.rl` file per repository, opened with `relate-db` 1.1.0 and the Relate CLI 1.2.0. The browser build runs `@relate/relate-wasm` 1.1.0 in a Web Worker over JSON exports of the same stores, because the wasm build cannot open `.rl` files directly.
- **Why this mode:** the store commits next to the code, opens `--read-only` for the CLI and the MCP server at the same time, and forking a disposable scratch store for a `what-if` check is a plain file copy, with no server process to run.
- **What the graph models:** ten node labels and 19 relationship types ([`ontology.yaml`](ontology.yaml)): files, symbols, imports, HTTP routes and their callers, SQL and Protobuf contracts, environment keys, locked packages with their OSV advisories, and Git co-change edges.

## Where the data lives

| Path | Contents |
| --- | --- |
| [`demos/*.rl`](demos/) | Persistent single-file Relate stores for the three pinned repositories and the checkout fixture, inspectable with `relate --database <file> --read-only`. |
| [`demos/replays/r1/`](demos/replays/r1/) (`r1`, `r2`, `r3`) | Offline `.rl` baselines, compressed parent workspaces, and the selected source files at pinned upstream revisions. |
| [`web/public/seeds/`](web/public/seeds/) | Compact JSON seeds and the exported R1 delta that Studio hydrates into Relate WASM. |
| [`demos/licenses/`](demos/licenses/) | License texts for the pinned upstream repositories. |
