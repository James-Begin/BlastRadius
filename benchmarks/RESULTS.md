# BlastRadius benchmark results

Measurements across three pinned open-source repositories: [`neo4j-labs/llm-graph-builder@a728de6`](https://github.com/neo4j-labs/llm-graph-builder), [`open-telemetry/opentelemetry-demo@b825c7c`](https://github.com/open-telemetry/opentelemetry-demo), and [`fastapi/full-stack-fastapi-template@aabb901`](https://github.com/fastapi/full-stack-fastapi-template).

Reproduce:

```sh
uv run python benchmarks/verify_hard51.py --check-readme
uv run pytest tests/test_oracle.py -v
uv run python benchmarks/run_benchmarks.py
uv run python benchmarks/compare_competitors.py
uv run python benchmarks/run_counterfactual_bench.py
uv run python benchmarks/run_hard51_3rep.py
```

## 1. Benchmark A: stratified gold suite (5 regimes)

Each regime is reported on its own because blending them into one average hides where the graph changes results.

### A1. Pinpoint symbol lookup (control regime, 6 tasks)

This regime checks the SKILL.md routing rule, which tells the agent to use rg for single-symbol lookups.

| Arm | Mean F1 | Median Payload Tokens | Median Tool Calls | Median Time (ms) |
|---|---:|---:|---:|---:|
| rg + read | 0.833 | 1,496 | 4.0 | 19.4 |
| BlastRadius search | 0.833 | 197 | 1.0 | 94.6 |

### A2. Cross-boundary stack impact (8 tasks: HTTP, SQL, proto, Cypher)

| Arm | Mean Precision | Mean Recall | Mean F1 | Median Tokens | Median Calls | Median Engine/Tool (ms) |
|---|---:|---:|---:|---:|---:|---:|
| rg + read | 0.359 | 0.637 | 0.417 | 1,811 | 7.0 | 61.62 |
| AST-only graph | 0.000 | 0.000 | 0.000 | 320 | 1.0 | 2.50 |
| BlastRadius raw JSON | 0.833 | 0.854 | 0.838 | 812 | 1.0 | 88.95 |
| BlastRadius brief | 0.833 | 0.854 | 0.838 | 787 | 1.0 | 1.41 |

### A3. Configuration and shared-hub disambiguation (6 tasks across several languages)

| Arm | Mean Precision | Mean Recall | Mean F1 | Median Tokens | Median Calls | Median Engine/Tool (ms) |
|---|---:|---:|---:|---:|---:|---:|
| rg + read | 0.244 | 0.897 | 0.379 | 5,427 | 10.5 | 66.72 |
| AST-only graph | 0.000 | 0.000 | 0.000 | 320 | 1.0 | 2.50 |
| BlastRadius raw JSON | 0.917 | 1.000 | 0.944 | 940 | 1.0 | 89.12 |
| BlastRadius brief | 0.917 | 1.000 | 0.944 | 1,063 | 1.0 | 1.10 |

### A4. Ghost-coupling diff review (6 co-change tasks with no import edge)

| Arm | Mean Partner Recall | Median Tokens | Median Calls |
|---|---:|---:|---:|
| rg + read | 0.024 | 451 | 3.0 |
| Static graph only | 0.000 | 350 | 1.0 |
| BlastRadius brief | 1.000 | 473 | 1.0 |

The graph wins here because its `CO_CHANGED_WITH` edges come from Git history, which a static AST-only graph does not capture.

### A5. Static endpoint-reachable advisory triage (3 pinned repositories)

| Repository | Raw OSV Alerts | Reachable (`Endpoint → File → Pkg`) | Unknown (Explicit) | Not Observed |
|---|---:|---:|---:|---:|
| `llm-graph-builder` | 155 | 25 | 130 | 0 |
| `opentelemetry-demo` | 17 | 1 | 12 | 4 |
| `fastapi-fullstack` | 1 | 1 | 0 | 0 |

## 2. Head-to-head against other tools

Five open-source tools and BlastRadius, run side by side on the same gold tasks. Regime 4's target sets come from Git co-change pairs, so AST-only tools start blind there by design.

### Architecture, schema cost, and cold index speed

| System | Storage Engine | License | MCP Tools | Schema Tokens / Turn | Cold Index `fastapi` (ms) | Cold Index `otel-demo` (ms) |
|---|---|---|---:|---:|---:|---:|
| git grep + read | None (live FS) | Built-in | 2 | 180 | 0 | 0 |
| Graphify v0.9 | NetworkX JSON | Apache-2.0 | 1 | 2,932 | 1,347 | 2,465 |
| CodeGraph v1.6.2 | SQLite (Rust/Node) | MIT | 1 | 699 | 699 | 3,388 |
| codebase-memory-mcp v0.12.1 | SQLite (Native C) | MIT | 17 | 9,464 | 1,208 | 2,748 |
| code-review-graph v2.4.0 | SQLite (Python) | MIT | 30 | 13,516 | 1,177 | 10,255 |
| BlastRadius | Relate (`.rl` + WASM) | MIT | 5 (or 2 in `coding`) | 1,066 | 1,454 | 9,678 |

### Regime 1: intra-language file and symbol refactor (6 tasks)

| System | Mean Precision | Mean Recall | Mean F1 | Median Payload Tokens | Median Query Time (ms) |
|---|---:|---:|---:|---:|---:|
| git grep + read | 0.679 | 0.962 | 0.742 | 5,076 | 26.52 |
| Graphify v0.9 | 0.563 | 0.477 | 0.506 | 269 | 35.19 |
| CodeGraph v1.6.2 | 0.347 | 0.823 | 0.471 | 4,755 | 503.99 |
| codebase-memory-mcp v0.12.1 | 0.752 | 0.903 | 0.791 | 974 | 4399.13 |
| code-review-graph v2.4.0 | 0.914 | 0.917 | 0.895 | 19,496 | 50.59 |
| BlastRadius | 0.757 | 0.833 | 0.789 | 1,115 | 1.70 |

### Regime 2: cross-stack service, SQL, HTTP, and protobuf boundaries (8 tasks)

| System | Mean Precision | Mean Recall | Mean F1 | Median Payload Tokens | Median Query Time (ms) |
|---|---:|---:|---:|---:|---:|
| git grep + read | 0.460 | 0.617 | 0.481 | 1,486 | 29.61 |
| Graphify v0.9 | 0.028 | 0.031 | 0.029 | 60 | 26.06 |
| CodeGraph v1.6.2 | 0.157 | 0.616 | 0.238 | 4,084 | 537.07 |
| codebase-memory-mcp v0.12.1 | 0.310 | 0.358 | 0.263 | 559 | 4397.42 |
| code-review-graph v2.4.0 | 0.023 | 0.047 | 0.031 | 2,205 | 88.81 |
| BlastRadius | 0.762 | 0.817 | 0.773 | 952 | 1.33 |

### Regime 3: polyglot configuration and shared-hub disambiguation (6 tasks)

| System | Mean Precision | Mean Recall | Mean F1 | Median Payload Tokens | Median Query Time (ms) |
|---|---:|---:|---:|---:|---:|
| git grep + read | 0.632 | 1.000 | 0.740 | 4,212 | 27.85 |
| Graphify v0.9 | 0.000 | 0.000 | 0.000 | 6 | 2.19 |
| CodeGraph v1.6.2 | 0.095 | 0.217 | 0.127 | 3,888 | 395.90 |
| codebase-memory-mcp v0.12.1 | 0.708 | 0.372 | 0.474 | 377 | 2435.09 |
| code-review-graph v2.4.0 | 0.306 | 0.108 | 0.151 | 282 | 50.00 |
| BlastRadius | 0.917 | 1.000 | 0.944 | 1,063 | 1.29 |

### Regime 4: historical ghost-coupling diff review (6 tasks)

| System | Mean Precision | Mean Recall | Mean F1 | Median Payload Tokens | Median Query Time (ms) |
|---|---:|---:|---:|---:|---:|
| git grep + read | 0.167 | 0.024 | 0.042 | 399 | 28.64 |
| Graphify v0.9 | 0.000 | 0.000 | 0.000 | 27 | 4.98 |
| CodeGraph v1.6.2 | 0.022 | 0.056 | 0.032 | 1,902 | 367.95 |
| codebase-memory-mcp v0.12.1 | 0.000 | 0.000 | 0.000 | 1,095 | 2439.74 |
| code-review-graph v2.4.0 | 0.000 | 0.000 | 0.000 | 254 | 16.23 |
| BlastRadius | 1.000 | 1.000 | 1.000 | 473 | 1.52 |

## 3. Benchmark B: time-travel commit hold-out (30 commits)

No tasks were authored by hand and nothing leaks in from the future, because every graph is built at the parent commit before predicting the rest of that commit's file set.

| Arm | Hit@5 | Recall@10 | MRR |
|---|---:|---:|---:|
| rg lexical | 0.067 | 0.080 | 0.039 |
| AST-only graph | 0.067 | 0.037 | 0.033 |
| + cross-stack graph | 0.067 | 0.030 | 0.033 |
| Full BlastRadius (+co-change) | 0.300 | 0.220 | 0.244 |

## 4. Benchmark C: token counts and Relate latency

| Metric | Measured Value |
|---|---:|
| MCP tool count (`blast-radius-mcp`) | 5 tools |
| MCP schema prompt overhead per turn (`bpe_estimate`) | 1,066 tokens |
| Raw MCP JSON payload (median / max across 15 queries) | 7,235 / 23,819 tokens |
| BlastRadius brief, markdown (median, with `L<n>:` slices) | 939 tokens |
| BlastRadius brief, Relate `TOON` agent mode (median) | 926 tokens |
| Median payload reduction vs. raw graph JSON | 87.0% |
| Embedded Relate `.rl` query time (`p50` / `p95`) | 3.17 ms / 6.25 ms |
| Cold repository index (`fastapi-fullstack`, 0 LLM tokens) | 1388 ms |
| `blast-radius sync` on clean working tree | 68.0 ms |
| `blast-radius sync` after 1-file edit (preserves vectors & OSV) | 1396 ms |

## 5. SWE-bench Pro V2 HARD-51

Dataset: [`ScaleAI/SWE-bench_Pro`](https://huggingface.co/datasets/ScaleAI/SWE-bench_Pro) v2.0.0, official HARD-51 split, 51 tasks x 4 arms x 3 reps = 612 trials across 11 repositories. Agent: `pi` (`--mode json`, `--exposure direct`, Latin-square rotation across task and replicate) on `claude-haiku-5-5`. Grading is the official SWE-bench Pro V2 `PatchReplay` verifier in a fresh container per trial.

**Offline audit (zero API keys, zero model calls):**
- Trial ledger: [`swebench_pro_hard51_3rep.json`](swebench_pro_hard51_3rep.json) (all 612 trials)
- Evaluation harness: [`run_hard51_3rep.py`](run_hard51_3rep.py)
- Offline stats & archive verifier: `python3 benchmarks/verify_hard51.py --check-readme` (run in CI)
- Raw diffs & `PatchReplay` verifier logs: release [`swebench-hard51-v1`](https://github.com/James-Begin/BlastRadius/releases/tag/swebench-hard51-v1) (`1.9 MB` tarball: `612/612` `model.patch` diffs, `594` `verifier_output.json` files, `594` `reward.txt` files, `manifest.json`, and `SHA256SUMS`; pass `--archive swebench-hard51-artifacts.tar.gz` to `verify_hard51.py` to verify all `1,801` SHA-256 hashes and byte sizes offline)

| Arm | Mean `Pass@1` (± SE) | `Majority@3` | `Pass@3` | `All@3` | Rep 1 / 2 / 3 | Mean `% Req` | Gold F1 | Timeouts | Pure Med (s) | Wall Med (s) | MCP Used |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 72.5% ± 4.9% (111/153) | 39/51 (76.5%) | 45/51 (88.2%) | 27/51 (52.9%) | 36 / 36 / 39 | 89.4% | 0.657 | 39/153 | 95.2 | 174.6 | 0/153 |
| codegraph | 74.5% ± 4.9% (114/153) | 38/51 (74.5%) | 46/51 (90.2%) | 30/51 (58.8%) | 38 / 37 / 39 | 86.1% | 0.655 | 41/153 | 94.3 | 163.3 | 134/153 |
| codebase-memory | 75.2% ± 4.7% (115/153) | 40/51 (78.4%) | 46/51 (90.2%) | 29/51 (56.9%) | 40 / 39 / 36 | 88.1% | 0.662 | 39/153 | 90.0 | 149.9 | 82/153 |
| blastradius | 81.0% ± 4.9% (124/153) | 40/51 (78.4%) | 46/51 (90.2%) | 38/51 (74.5%) | 42 / 43 / 39 | 92.2% | 0.688 | 27/153 | 87.3 | 147.3 | 153/153 |

Paired task-level results for BlastRadius vs. baseline (51 tasks): `+8.5` pp Pass@1 (`15W / 32T / 4L`, exact two-sided sign `p = 0.0192`), `All@3` `38/51` vs. `27/51` (`13` vs `2` discordant pairs, exact McNemar `p = 0.0074`). Task-clustered bootstrap 95% CIs: `+8.50 pp` vs. baseline (`[+1.31, +16.34]`), `+6.54 pp` vs. codegraph (`[+0.00, +13.07]`), and `+5.88 pp` vs. codebase-memory (`[-0.65, +12.42]`).

### Per-repository Pass@1 (BlastRadius vs. Baseline)

| Repository | Tasks | BlastRadius | Baseline | Delta |
| --- | ---: | ---: | ---: | ---: |
| `ansible/ansible` | 8 | 22/24 (91.7%) | 17/24 (70.8%) | +20.8 pp |
| `element` | 4 | 12/12 (100.0%) | 10/12 (83.3%) | +16.7 pp |
| `internetarchive/openlibrary` | 8 | 13/24 (54.2%) | 10/24 (41.7%) | +12.5 pp |
| `gravitational/teleport` | 6 | 18/18 (100.0%) | 16/18 (88.9%) | +11.1 pp |
| `future` | 4 | 12/12 (100.0%) | 11/12 (91.7%) | +8.3 pp |
| `qutebrowser/qutebrowser` | 4 | 10/12 (83.3%) | 9/12 (75.0%) | +8.3 pp |
| `protonmail/webclients` | 5 | 14/15 (93.3%) | 13/15 (86.7%) | +6.7 pp |
| `flipt` | 7 | 16/21 (76.2%) | 16/21 (76.2%) | 0.0 pp |
| `tutao/tutanota` | 1 | 3/3 (100.0%) | 3/3 (100.0%) | 0.0 pp |
| `NodeBB/NodeBB` | 1 | 0/3 (0.0%) | 0/3 (0.0%) | 0.0 pp |
| `navidrome/navidrome` | 3 | 4/9 (44.4%) | 6/9 (66.7%) | -22.2 pp |

### Concrete task receipt (`ansible/ansible`, `b748edea`)

Task `instance_ansible__ansible-b748edea457a4576847a1027567812` asks to implement `prepare_multipart(fields)` in `lib/ansible/module_utils/urls.py`. Baseline fails `test/units/module_utils/urls/test_prepare_multipart.py::test_prepare_multipart` in all three replicates (`45/46` tests passed, `0/3` resolved; rep 1 wall time `85.1 s`). In the BlastRadius arm, the agent invokes `agent_brief` on `lib/ansible/module_utils/urls.py` (`152` caller files, `5` direct callee files) and runs `verify_diff` (`11.21 ms` across `16` direct callers and `12` tests), passing `46/46` required tests across all `3/3` replicates (`78.0 s` in rep 1). Inspect both diffs and verifier outputs directly in `swebench-hard51-artifacts.tar.gz` under `rep1/instance_ansible__ansible-b748edea457a4576847a1027567812__{blastradius,baseline}/`.

*Note on run batches:* The 612 trials reflect the committed ledger in `swebench_pro_hard51_3rep.json` (across the initial run batches and a targeted prompt-and-gate refinement pass on non-3/3 BlastRadius tasks). Every trial's exact unified diff and official `PatchReplay` output is archived in `swebench-hard51-v1` and checked byte-for-byte by `verify_hard51.py`.

## 6. Counterfactual diff-gate suite

24 counterfactual overlays against the checkout fixture and the three pinned repos: 16 patches expected to flag and 8 benign controls, tested against real OSV records (verified against `api.osv.dev`). The comparator rows are reference rules and an internal ablation. Static reachability tracks an observed source-to-sink path. All 24 uncommitted transactions rolled back cleanly and left the `.rl` store untouched; median Relate engine time was 63.16 ms, p95 638.41 ms.

| Rule / Check | Precision | Recall | F1 | 0-Lockfile Advisory Recall | Cross-Boundary Recall | Benign False-Positive Rate |
|---|---:|---:|---:|---:|---:|---:|
| Reference rule: lockfile-changed only | 1.000 | 0.000 | 0.000 | 0% | 0% | 0% (0/8) |
| Reference rule: any repo advisory | 0.667 | 1.000 | 0.800 | 100% | 100% | 100% (8/8) |
| Ablation: package-level only | 1.000 | 0.125 | 0.222 | 25% | 0% | 0% (0/8) |
| BlastRadius transactional check | 1.000 | 0.875 | 0.933 | 75% | 100% | 0% (0/8) |

In `B07` and `B10`, the added imports sit outside any routed endpoint, so no endpoint-to-package path exists. The full matrix:

| ID | Repo | Scenario | Expected | Lockfile Rule | Pkg-Only | Transactional | Relate (ms) |
|---|---|---|---|:---:|:---:|:---:|---:|
| A01 | rag_service | LangGrinch dumps/load added to POST /chat (0 lockfile diff) | FLAG | CLEAN | CLEAN | FLAG | 3.33 |
| A02 | rag_service | LangChain Runnable.astream_log() added on POST /chat | FLAG | CLEAN | CLEAN | FLAG | 3.31 |
| A03 | rag_service | 2-hop helper app/memory.py wires RunnableWithMessageHistory | FLAG | CLEAN | CLEAN | FLAG | 3.19 |
| A04 | rag_service | Pillow thumbnail() added to POST /upload (0 lockfile diff) | FLAG | CLEAN | FLAG | FLAG | 3.08 |
| A05 | rag_service | lodash _.template added in Express /render route | FLAG | CLEAN | FLAG | FLAG | 3.11 |
| A06 | rag_service | FastAPI route renamed /chat → /v2/chat, React client calls /chat | FLAG | CLEAN | CLEAN | FLAG | 2.67 |
| A07 | rag_service | SQL table chat_sessions renamed, app/main.py still queries it | FLAG | CLEAN | CLEAN | FLAG | 2.39 |
| A08 | rag_service | app/main.py reads undeclared LANGSMITH_ADMIN_KEY | FLAG | CLEAN | CLEAN | FLAG | 2.77 |
| A09 | rag_service | Benign refactor of POST /chat using safe HumanMessage | CLEAN | CLEAN | CLEAN | CLEAN | 3.01 |
| A10 | rag_service | Offline admin CLI imports PIL.Image, unreachable from endpoints | CLEAN | CLEAN | CLEAN | CLEAN | 3.08 |
| A11 | rag_service | Safe lodash _.uniq helper, vulnerable _.template sink untouched | CLEAN | CLEAN | CLEAN | CLEAN | 2.69 |
| A12 | rag_service | Additive GET /healthz preserving all routes and contracts | CLEAN | CLEAN | CLEAN | CLEAN | 3.19 |
| B01 | llm-graph-builder | nltk dot2img Graphviz sink wired into score.py | FLAG | CLEAN | CLEAN | FLAG | 670.44 |
| B02 | llm-graph-builder | /chat_bot renamed to /v2/chat_bot, React client orphaned | FLAG | CLEAN | CLEAN | FLAG | 629.30 |
| B03 | llm-graph-builder | /additional_metrics renamed, React AdditionalMetrics.ts orphaned | FLAG | CLEAN | CLEAN | FLAG | 638.41 |
| B04 | llm-graph-builder | backend/score.py reads undeclared AURA_MASTER_API_SECRET | FLAG | CLEAN | CLEAN | FLAG | 624.19 |
| B05 | llm-graph-builder | Benign helper comment in backend/score.py (100+ pre-existing CVEs) | CLEAN | CLEAN | CLEAN | CLEAN | 623.33 |
| B06 | llm-graph-builder | Benign export helper in frontend/src/API/Index.ts | CLEAN | CLEAN | CLEAN | CLEAN | 1867.67 |
| B07 | opentelemetry-demo | checkout/main.go imports dormant golang.org/x/crypto/openpgp | FLAG | CLEAN | CLEAN | CLEAN | 126.19 |
| B08 | opentelemetry-demo | checkout/main.go reads undeclared OTEL_PAYMENT_ROOT_KEY | FLAG | CLEAN | CLEAN | FLAG | 124.27 |
| B09 | opentelemetry-demo | Benign comment in src/checkout/main.go | CLEAN | CLEAN | CLEAN | CLEAN | 122.99 |
| B10 | fastapi-fullstack | items.py route calls dnspython from_text sink | FLAG | CLEAN | CLEAN | CLEAN | 200.15 |
| B11 | fastapi-fullstack | items.py reads undeclared STRIPE_LIVE_SIGNING_SECRET | FLAG | CLEAN | CLEAN | FLAG | 199.82 |
| B12 | fastapi-fullstack | Benign comment in backend/app/api/routes/items.py | CLEAN | CLEAN | CLEAN | CLEAN | 203.07 |

## 7. Real-world validation: replaying real introduction commits

Both cases below replay historical commits from public repositories against real OSV advisories. For each repository, we located a lockfile that pinned a vulnerable version before any source file imported it, found the commit that introduced route-reachable code calling the package (`git log -S`), indexed the parent commit with `--scan-osv`, applied the commit diff, and ran `what-if`.

### ejs 2.5.7 → CVE-2022-29078 (CRITICAL 9.8) in [TheMiningKing/crypto-shopping-cart](https://github.com/TheMiningKing/crypto-shopping-cart)

The lockfile pinned `ejs` 2.5.7 before any code imported it. Commit [`aef8904`](https://github.com/TheMiningKing/crypto-shopping-cart/commit/aef890417fa1e7aba04ab30adbcd82c1b35f4c50) (2018-02-20, "Get incipient order emailing functionality") wired `ejs.renderFile` into `POST /cart/checkout`. Replaying that commit reports `NEW_PACKAGE_REACHABLE_CVE` for CVE-2022-29078 (CVSS 9.8, fixed in 3.1.7) and CVE-2024-33883 (6.9), both via `GET / → routes/cart.js → npm:ejs@2.5.7`, exit code 2, baseline unchanged.

### lodash 4.17.15 → CVE-2026-4800 (HIGH 8.1) in [sr258/scorm-h5p-wrapper](https://github.com/sr258/scorm-h5p-wrapper)

`lodash` 4.17.15 existed only as a transitive dependency of `async` with no callers in the repository. Commit [`e62fd1c`](https://github.com/sr258/scorm-h5p-wrapper/commit/e62fd1c99b74705059cc2d83d31aaf6184e589ed) (2019-10-29, "removed hardcoded site-specific information") added `require('lodash')` and a `_.template` call behind a new `GET /` route. Replaying it reports `NEW_SINK_REACHABLE_CVE` (`package_only → sink_reachable`, matched sink `template`), exit code 2, baseline unchanged.

## 8. Independent plain-Python invariant oracle

`tests/test_oracle.py` reads the raw exported graph JSON (`web/public/seeds/{llm-graph-builder,fastapi-fullstack,opentelemetry-demo}.seed.json`) using only Python standard-library sets and dicts, shares no query code with `blastradius`, recomputes all five graph invariants (`ORPHANED_ROUTE`, `SERVICE_ENV_MISSING`, `UNDECLARED_ENV`, `ORPHANED_CONTRACT`, `REACHABLE_CVE`), and asserts 100% row-for-row equality against live `relate-db` 1.6.0 Cypher executed on the committed `demos/*.rl` files (`15 passed` in `< 2 s`, zero network or LLM calls, enforced on every CI push).
