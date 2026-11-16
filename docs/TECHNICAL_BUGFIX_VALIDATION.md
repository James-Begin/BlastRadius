# Technical bugfix plan validation

Implemented the uploaded [technical audit](../blastradius-technical-bugfix-plan.md)
after fetching `main` at `b6d48b8`. The earlier stress-QA changes remain included.
The results below are local observations from November 15, 2026, using Relate 1.0.1.
The studio remains available on localhost without sign-in.

## Audit acceptance

| Bug | Change and verification |
| --- | --- |
| 1.1 — declaration hubs | Specific EnvVar, Endpoint and Contract roots block unrelated boundary fan-out through shared declaration files. File roots retain broad impact. Native/WASM positive and negative cases agree. Function-scoped environment evidence prevents a shared getter from pulling unrelated auth callers into `TRACK_USER_USAGE`. |
| 1.2 — Compose ownership | Root build contexts use indexed subdirectory Dockerfiles as ownership evidence. Checked-in `.env` Dockerfile substitutions are resolved without reading runtime environment values. Alternative Compose manifests can share source directories without becoming ambiguous within one manifest. OpenTelemetry has 493 real ownership edges and no shared-context ambiguity warning. |
| 2.1 — HTTP clients | Axios instances and imported clients, immutable lexical URL aliases, parameterized templates, canonical route parameters, legacy OpenAPI request helpers and current generated SDK calls link supported consumers. Literal external origins stay separate. Dynamic origins and overridable generated options are explicitly heuristic. Settings-backed route prefixes retain their overridable-default warning. |
| 2.2 — environment readers | Import-proven Python environment getter wrappers and Pydantic BaseSettings fields/aliases add source-backed readers. The actual FastAPI key is `DATABASE_URL`. Negative tests exclude unrelated local helper names. |
| 3.1 — parser version | Demo rebuilding validates the selected repositories' parser minimum before writing outputs. All three native datasets were rebuilt under Python 3.14. FastAPI has no Python syntax warnings, and `backend/app/api/deps.py` participates in impact paths. |
| 3.2 — Git history | Source revisions remain pinned. The builder requires enough available history and scans 300/1,000/300 non-merge commits. Browser compaction restores real history/ownership witnesses when inventory curation frees space, preserving nonempty ghost scenarios. |
| 4.1 — read-only setup | Impact and search read validated snapshot metadata on their existing connection and include that query's engine time. Regression checks verify one connection per operation and timing inclusion. CLI/MCP avoid duplicate metadata loads. CVE triage uses typed evidence/frontier queries instead of full graph deserialization. |
| 4.2 — Cypher/EXPLAIN | Impact displays its executed `$roots` query and keeps all expansion statements in the trace. CVEs display the executed endpoint frontier and query typed package/import evidence. Browser EXPLAIN shows the corresponding operator plan. The Python dependency accepts `>=1.0.1,<2`; 1.0.1 is the version actually tested. |
| 5.1 — rail clipping | At 1440×900, both bottom controls fit: their bottom is y=855, above the footer at y=873. At 320×844, drawers have no page overflow and the evidence panel is 304 pixels wide. |
| 5.2 — canvas | File labels preserve full basenames while compacting directories. Pointer regions use the rendered pill/circle geometry. Actual browser clicks selected a pill near its right edge and an individual zoomed-out dot. Hover uses a steady glow. Label regressions and the production build pass. |

Browser QA also found that endpoint URL paths were offered as GitHub file links.
Source links now require an actual indexed file, avoiding invalid route-as-file links.

## Source-driven corrections to the plan

The plan's expected fifth `TRACK_USER_USAGE` reader in `QA_integration.py` is commented
out at the pinned revision. Four active literal readers are indexed: `score.py`,
`src/main.py`, `src/communities.py` and `src/shared/common_fn.py`. The native and
browser result exclude `auth_middleware.py`.

The actual document-status consumer is `frontend/src/services/PollingAPI.ts`, using
an imported Axios instance and a local template URL constant. The route scenario
now reaches that client and its consumers: five affected files at three hops.

FastAPI's pinned source uses Python 3.14 unparenthesized multi-exception syntax in
`deps.py`; Python 3.12 still failed to parse it. It also uses `DATABASE_URL` rather
than `POSTGRES_SERVER`, and its current SDK uses generated client method calls.
The settings scenario now has 27 affected files in the browser, including `deps.py`
and the generated SDK. The saved advisory finding has one observed route/import
path instead of remaining unknown because the entrypoint dependency file was absent.

OpenTelemetry's 300-commit window yielded no qualifying ghost pairs. A 1,000-commit
window yields 305 edges under the existing confidence rules. No historical edges
were fabricated and no confidence thresholds were relaxed.

## Rebuilt snapshots

All browser nodes/edges remain actual native evidence. Tests verify provenance,
all indexed file preservation, seed/native advisory-state parity, native frontier
triage parity, sizes and existing scenario targets.

| Repository | Native nodes / edges | Browser nodes / edges | Browser bytes | Native bytes | Ghost edges in native and browser |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM Graph Builder | 1,830 / 8,484 | 792 / 4,081 | 1,844,266 | 25,137,152 | 34 |
| OpenTelemetry | 5,861 / 19,093 | 1,151 / 3,047 | 1,673,842 | 36,081,664 | 305 |
| FastAPI full stack | 1,556 / 4,573 | 1,250 / 3,616 | 1,797,588 | 18,776,064 | 103 |

Browser `CALLS_ROUTE` counts are 82, 44 and 138 respectively. Saved advisory states
are 22 reachable / 3 unknown, 14 unknown, and 1 reachable respectively. These are
saved static-analysis findings, not current exploitability assessments. Browser
compaction still omits symbols/vectors and some inventory; coverage metadata records
these limits. OpenTelemetry retains all 493 ownership edges but has a curated
package/environment inventory.

## Tests and installed interfaces

- Python 3.12: **279 passed**, including the actual signed Relate host, rollback
  integration and first-party Git composition.
- Python 3.10 and 3.13: **276 passed, 3 opt-in native-host tests skipped** each.
- **15 actual WASM/worker tests passed**, including native/browser parity for all
  three rebuilt datasets, specific boundary isolation, compacted helper scope,
  generated protocol/database integration and label preservation.
- Ruff lint/format, Prettier, strict TypeScript and the production Vite build pass.
- A freshly built wheel was installed and run outside the checkout. Index, both
  file/environment impact, audit with a real tracked edit, search, CVEs and exact
  export round-trip passed. All four real stdio MCP tools passed; read-only calls
  left the native store unchanged. The installed wheel also found the real saved
  FastAPI advisory path. See [wheel evidence](qa/bugfix-wheel-smoke.json).

Native-host invocations require the virtual environment's Python on PATH for
extension children. Installed-wheel checks independently verify package discovery.

## Repeat large-repository test

The same full pinned VS Code checkout (`d03edc4b18d687c45af067195bad9544b5b07475`)
was re-indexed with history, advisory requests and embeddings disabled. Its
applications were not executed.

| Measurement | Observed result |
| --- | --- |
| Indexed files | 20,488 |
| Graph | 236,581 nodes; 897,554 relationships |
| Source indexing | 307.063 seconds |
| Native write | 49.923 seconds; 133,476,352 bytes |
| Peak process RSS for this complete run | 4,860,444,672 bytes (about 4.53 GiB) |
| Five-hop native impact, cap 1,000 | 1,000 affected; explicitly truncated; 4.013 seconds wall; 1,498.1897 ms engine |
| Native full-text search | 25 matches; 2.644 seconds wall |
| Explicit browser subset | 15,000 nodes; 10,038 edges; 7,989,991 bytes |

The browser imported that fresh subset, returned 500 affected files and 121 tests
with explicit partial-result/canvas notices, and then successfully counted all
15,000 entities through editable Cypher. This does not claim that the entire native
graph fits in the browser. Exact repeat measurements are in
[the metrics file](qa/bugfix-vscode-metrics.json); earlier broader abuse cases remain
in [the historical stress report](QA_STRESS_REPORT.md).

![Rebuilt cross-language route scenario](screenshots/bugfix-desktop.jpg)

![Narrow-screen evidence panel](screenshots/bugfix-mobile.jpg)

Browser observations are recorded in [the QA evidence](qa/bugfix-browser.json).
The [large-subset screenshot](screenshots/bugfix-large.jpg) shows its explicit result limits.

## Reproduce

Prepare clones at the revisions in `scripts/build_demos.py`, with at least the
configured number of non-merge commits available (fetch beyond that depth as needed).
Then run:

```sh
uv run --python 3.14 --extra semantic python scripts/build_demos.py
uv run --python 3.12 pytest -q
cd web
npm test
npm run format:check
npm run build
```

The 3.14 requirement applies to rebuilding the pinned source demos. Python 3.10+
remains supported for the CLI and querying committed snapshots. Localhost stays
available; no sign-in or deployment is needed for this validation. The model and
OSV data are only fetched by explicitly requested rebuild options. Static analysis
still has the documented limits for dynamic code, unsupported ecosystems and
uncertain service/database identity; unknown evidence remains visible.
