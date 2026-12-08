# Native judge demo

Run the checker on actual Python and TypeScript source edits. You need Git, uv,
and Python 3.12. uv installs the locked dependencies on the first run.

```sh
uv run --frozen --python 3.12 python judge-demo/run.py
```

The standalone bundle contains the checker, the lockfile, and the two source
files. The runner verifies [their SHA-256 pins](fixture.sha256.json), makes a
temporary Git repository, runs `blast-radius index`, and applies the
[handler patch](handler.patch). It runs `blast-radius what-if --fail-on findings`,
applies the [caller patch](caller.patch), and runs the same command again.

| Working-tree edit | Backend relationship | Frontend relationship | Expected gate |
| --- | --- | --- | --- |
| Baseline | `api/main.py:6` → `EXPOSES_ROUTE` → `GET /document-status` | `web/poll.ts:2` → `CALLS_ROUTE` → `GET /document-status` | Both edges meet at one Endpoint |
| Handler patch | `EXPOSES_ROUTE` moves to `GET /documents/status` | `CALLS_ROUTE` still points at `GET /document-status` | `ACTION_REQUIRED` (2), one `ORPHANED_ROUTE` |
| Both patches | `EXPOSES_ROUTE` points at `GET /documents/status` | `CALLS_ROUTE` moves to `GET /documents/status` | `CLEAN` (0) |

Read the [exact Cypher invariant](invariant.cypher). It returns caller edges whose
endpoint has no exposing entity. The native checker compares these rows before
and after the edit and uses the original exposing edge to locate the handler.
The transaction runs against a scratch copy of the Relate baseline. The demo
measures the baseline SHA-256 independently before and after each verdict and
checks that the native report verified rollback.

See [expected output](expected-output.txt). Hashes vary with each freshly built
store. All four hashes must match within one run. Append
`--evidence ./judge-evidence` to write the baseline relationships, actual Git
diffs, exit codes, hashes, and complete native JSON reports.

The [Core checks workflow](https://github.com/James-Begin/BlastRadius/actions/workflows/ci.yml)
runs the same command in the standalone bundle. Look for **Native judge demo**
and the `native-judge-evidence` artifact in its run.

[Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1)
shows the historical change. [Upstream issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660)
documents a separate real caller that was left behind by a route method change.
