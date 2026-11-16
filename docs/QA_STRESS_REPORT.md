# Large-repository and integration QA

This report records the earlier stress-QA baseline. The subsequent uploaded audit
was implemented and the datasets rebuilt; see [technical bugfix validation](TECHNICAL_BUGFIX_VALIDATION.md)
for current counts, regression totals and the repeat VS Code measurements.

Observed on macOS ARM64, November 15, 2026. This follows
[the November 14 platform milestone](PLATFORM_VALIDATION.md). The studio was tested
on localhost through an actual browser against the production Relate WASM worker.
Changes remain local to the repository and localhost; the private hosted preview
was not republished.

## Cross-boundary acceptance

The public [polyglot fixture](../examples/polyglot-shop/README.md) is indexed by the
real pipeline, persisted in native Relate, queried natively and compared with WASM.
The same scenarios were imported and exercised through the browser. These are
static analysis inputs, not applications deployed against live database servers.

| Boundary | Verified behavior |
| --- | --- |
| Python → TypeScript over HTTP | Mounted `/api/v1/users` route resolves to the orders service; an identically named support route stays separate |
| Alembic → SQLModel → API → web | A migration reaches the model, schema, API, reporting reader and TypeScript application; the isolated support database is excluded |
| PostgreSQL database identity | Different hosts/databases/ports separate `users` contracts; matching databases share evidence despite different credentials, drivers or default-port spelling |
| MySQL and MariaDB identity | Matching driver variants share a contract; different databases with the same table name remain separate |
| Protobuf → five languages | `shop.OrderRequest` reaches Python, TypeScript, Go, Java and C# consumers; a local namesake and another message's consumer stay separate |
| Multiple contracts per schema | Selecting a table/message avoids unrelated contracts in the same `.sql`/`.proto` file; selecting the whole file follows all consumers |
| Compose and environment | Orders' feature flag reaches orders/web and its declaration; the support service is excluded. Selecting the whole Compose file includes its consumers |
| Python monorepos | Enclosing project/package roots resolve imports such as `app.models` under `backend/`; other services and ambiguous runtime roots stay separate |
| Evidence and persistence | Every reported witness exists in the extracted graph; native round trips retain properties/endpoints; fake credentials are absent from export |

The rebuilt, pinned FastAPI demo now reports 25 affected files and eight test files
for the `item` table at three hops, including `backend/app/api/routes/items.py`.
The import-root fix also adds real package paths in LLM Graph Builder: its saved
advisory analysis now has 22 observed paths and three unknown findings. These states
describe static reachability in the saved scan and do not establish exploitability.

## Largest real checkout

[microsoft/vscode](https://github.com/microsoft/vscode/tree/d03edc4b18d687c45af067195bad9544b5b07475)
was cloned at `d03edc4b18d687c45af067195bad9544b5b07475`. All 21,445 tracked paths were
available to the reader; 20,488 supported text files were indexed. No application
code was executed. History, advisory requests and embeddings were disabled for
this benchmark.

| Measurement | Observed result |
| --- | --- |
| Full native graph | 236,548 nodes / 897,066 relationships |
| Source symbols | 215,050 |
| First completed source index | 260.924 seconds |
| First completed native write | 44.438 seconds; 135,221,248-byte `.rl` file |
| Peak indexing/write RSS | 4,186,112,000 bytes, approximately 3.9 GiB |
| Full portable JSON | 423,685,371 bytes |
| Full paginated native read | 173.249 seconds; all node/relationship counts retained |
| Native five-hop impact | 1,000 affected files, explicitly truncated; 3.843 seconds wall time |
| Native full-text search | 25 matches for `Emitter`; 4.67 seconds wall time |
| Real MCP stdio startup | 2.21 seconds |
| MCP search / impact / audit / advisory triage | 4.63 / 4.84 / 4.06 / 3.67 seconds |

The final reproducible harness repeated the full index in 281.984 seconds and the
native write in 53.902 seconds, with identical graph counts. Its broader run,
including browser subset construction and native queries, peaked at 6,381,043,712
RSS bytes (about 5.9 GiB). Full materialization and compaction need substantial RAM;
the first indexing/write measurement above has a narrower scope. The
[repeat metrics](qa/vscode-metrics.json) and
[installed-wheel interface checks](qa/native-interfaces.json) retain measured values.

The MCP probe called all four tools against the full store. Its zero-advisory result
explicitly reported `not_run`, not a clean security scan. Native timings include
opening the store; engine timings remain separately reported.

The first browser slice retained 15,000 real entities and 9,254 original
relationship witnesses in 7,700,434 bytes. Hydration took 943.2 ms. A five-hop,
both-direction query returned 500 affected files, 121 test files and a bounded
100-entity canvas. Download and reimport preserved the JSON graph exactly.
This slice omits native evidence and is **not** the complete VS Code graph.
The final scripted slice contains 15,000 entities / 10,038 relationships in
7,989,991 bytes. It also loaded through the browser (921.0 ms hydration), returned
an explicit 500-file partial result and remained queryable after all rejected
imports and a 100,000-row custom query.

Large artifacts stay in ignored `.blastradius/browser-qa/`, not in Git. The native
VS Code store exceeds GitHub's single-file limit. The shipped three demos remain
below 100 MB each, with browser seeds below 2 MB.

## Browser stress and recovery

| Exercise | Observed behavior after fixes |
| --- | --- |
| Synthetic ceiling: 15,000 nodes / 75,000 edges | 2,000.6 ms hydration; analysis returns an explicit 500-file partial result and a subsequent count query succeeds |
| 15,001 nodes, 100,001 edges, over-8-MB seed, malformed JSON | Each rejected with an error; the previously loaded graph remains queryable |
| Invalid scenario metadata | Rejected while retaining the previous FastAPI graph |
| 100,000 custom query rows | 500-row preview, explicit total/truncation notice; browser stays responsive |
| One row containing a 100,000-item collection | Nested preview bounded; shortening is explicit |
| Invalid Cypher | Visible syntax error; a subsequent valid query succeeds |
| CPU-bound billion-iteration reduce query | Actual 20-second watchdog terminates the worker, restores the snapshot and permits another query |
| Temporary mutation followed by watchdog restart | Restored snapshot contains its original 48 entities and zero temporary entities |
| Catalog network failure | Unblock request and press Retry: catalog and dataset load successfully |
| Repeated repository swaps | Nine consecutive swaps across the three real demos produce the correct selected graph; no stale dataset observed |
| Four modes and engine inspector | Impact, ghost coupling, advisories, multi-file diff audit, custom Cypher and real EXPLAIN exercised |
| Keyboard and responsive layouts | Search selection/focus recovery verified; 320px and 390px layouts have no horizontal page overflow; viewport reset afterwards |

Browser limits are deliberate: 8,000,000 input bytes, 15,000 nodes and 100,000 edges.
Default impact results stop at 500 files; the canvas stops at 100 entities and
800 relationships. Query previews stop at 500 rows, with additional bounds on
nested values and trace payloads. The worker watchdog limits execution time;
these preview bounds do not promise unlimited engine memory for arbitrary Cypher.

## Defects fixed

- SQL contracts previously conflated same-named tables across explicit databases.
- Migration writers did not propagate schema impact into consumers.
- Shared Compose declaration files leaked service-scoped environment impact.
- Nested Python project imports omitted real models, routes and package paths.
- Shared schema declarations could expand unrelated table/message consumers.
- Symbol resolution scanned the entire repository repeatedly during enrichment.
- Large native writes stalled on portable-id joins and exceeded Relate's 64 MB
  WAL-record bound; native reads exceeded its single-result bound.
- Search, MCP startup and CLI queries materialized whole graphs for metadata.
- Native CLI impact/audit had no way to raise their default result cap. Both now
  accept `--max-results`; installed-wheel checks on full VS Code return 1,000
  affected files with an explicit partial-result flag at that bound.
- Unbounded query output froze the browser; startup Retry did not refetch the catalog.
- Import notices intercepted graph controls, 320px controls overflowed, and Enter
  could reopen search after selecting its result.

Native writes now use bounded commits inside an unpublished temporary store and
publish the complete snapshot by atomic replacement. Failure injection after
multiple committed batches verifies that the prior public store is byte-for-byte
unchanged. Native reads page bounded ID ranges. Vendor safety limits remain intact.

## Regression and reproduction

- Python 3.12 with actual signed Relate/first-party extension: **264 passed**.
- Python 3.10 and 3.13: **261 passed, three opt-in native-host tests skipped** each.
- Actual WASM/worker suite: **12 passed**, including native/browser parity for all
  three pinned repos and independent positive/negative integration assertions.
- Strict TypeScript, production build, Ruff and Prettier pass.
- An installed wheel outside the source checkout passes all six CLI commands,
  five-language/migration acceptance, positive tracked-change audit, identical
  JSON export and MCP startup. The full VS Code store also passes installed-wheel
  CLI and real stdio MCP queries, including positive diff impact, while preserving
  the database bytes and restoring the source change.

The [Linux engineering workflow](https://github.com/James-Begin/BlastRadius/actions/runs/43736209660)
passed all six jobs for `c1f3f263`: Python 3.10/3.12/3.13, installed-wheel packaging,
the signed native extension and the studio. The later CLI cap checks are also in
the PR's automated regression suite; [current checks](https://github.com/James-Begin/BlastRadius/pull/3/checks)
track its latest revision.

Run the small integration acceptance checks:

```sh
uv run pytest tests/test_cross_boundary.py tests/test_advanced.py tests/test_indexer.py -q
cd web
npm test
npm run dev -- --port 4173 --strictPort
```

Reproduce the full native benchmark and a bounded, provenance-backed browser slice:

```sh
git clone --depth 1 https://github.com/microsoft/vscode.git /tmp/blastradius-vscode
git -C /tmp/blastradius-vscode fetch --depth 1 origin d03edc4b18d687c45af067195bad9544b5b07475
git -C /tmp/blastradius-vscode checkout --detach FETCH_HEAD
uv run python scripts/qa_stress.py /tmp/blastradius-vscode \
  --target src/vs/base/common/event.ts --output .blastradius/qa-stress
```

Add `--full-seed` for the large JSON export and `--verify-full-read` to measure
materialization. Import `browser.seed.json` through the studio's file picker.
The script writes native counts, timings, subset coverage and resource measurements
to `metrics.json`. Graph selection can differ from the first manually constructed
browser slice; omissions are always explicit.

## Practical coverage limits

Python and JS/TS have source import/call parsing. Go, Java and C# coverage here is
generated Protobuf reference recognition, not general call, HTTP or SQL analysis
for those languages. Database identity uses supported literal Compose URLs;
runtime credentials, dynamic URLs/SQL, session search paths, indirect configuration,
custom import loaders and ambiguous service ownership can remain unresolved.
Unknown database identities retain explicit repository-scope warnings.
Shared Axios instances and wrapper clients with computed base URLs, as used by
LLM Graph Builder, are outside the verified HTTP extraction cases; this report
does not claim a complete backend-to-frontend HTTP chain for that repository.
Analysis is conservative and file based; a model declaration can affect other
consumers of the same source file. Missing paths never establish safety.

The native Relate extension still imports through a host-owned transaction; its
behavior at the vendor's WAL bound is separate from the tested large-store Python
writer. This QA does not claim that the extension can import the million-edge
VS Code graph. Full native export also remains a memory-intensive operation.
