# Held-out `verify_diff` evaluation

Eight cases use three independent upstream repositories. Six are complete,
previously unused historical changes, one applies the schema file from an unused
upstream change, and one is the already-known Locust route regression. The known
case is a positive control and is excluded from held-out counts. The schema-only
case is labeled separately because upstream landed the coordinated change.

[Case labels and exact parent/child commits](verify_diff_cases.json) were committed
as `0c53571` before running the gate. For each case the runner makes a detached
worktree at the parent, runs the real index, stages the exact Git diff, and calls
the coding MCP server's `verify_diff(transactional=true)` over stdio. It records the
actual response verbatim and checks the baseline SHA-256 before and after. No
upstream application is run. The run uses Python 3.14. Advisory lookup and history
are disabled, so this evaluation has no CVE or co-change cases.

| Case | Expected | Gate result | Observed evidence |
| --- | --- | --- | --- |
| OpenTelemetry Envoy bootstrap regression | Missing `CHATBOT_HOST` for `frontend-proxy` | Action required | Missed the service regression. Flagged three other keys that have defaults. [Follow-up fix](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) |
| OpenTelemetry collector regression | Missing `KAFKA_ADDR` for `otel-collector` | Clean | Missed the service regression. [Follow-up fix](https://github.com/open-telemetry/opentelemetry-demo/commit/84b82b264a2356dce17dc6ade142f37f92364480) |
| OpenTelemetry coordinated frontend removal | Clean | Action required | Reported removed symbols in simultaneously deleted files. Also found surviving service code that still refers to the removed Protobuf declarations. |
| OpenTelemetry schema-only slice | Orphaned `GetProductReviewsResponse` in `src/frontend/protos/demo.ts` | Action required | Missed the pinned TypeScript location. Flagged 47 other contract references, including real gateway and server references. |
| FastAPI timestamp fields and migration | Clean | Clean | No findings. |
| FastAPI generated SDK migration | Clean | Action required | Matched generic `cancel` and `finally` names as references to removed methods. |
| LLM Graph Builder unused route removal | Clean | Clean | No findings. |
| LLM Graph Builder Locust regression, known control | Orphaned `GET /sources_list` | Action required | Found the pinned caller and handler. Also emitted a separate contract finding and a parser warning. [Upstream issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) |

| Invariant | Held-out exact hits | Held-out misses | False alarms by case | Other unexpected evidence |
| --- | ---: | ---: | ---: | --- |
| Missing service environment | 0 | 2 | 0 | The checker currently tests repository-wide declarations, leaving service-level runtime substitution outside its gate. |
| Undeclared environment key | 0 | 0 | 1 | Three defaulted reads in the Envoy case. |
| Orphaned contract | 0 | 1 | 0 confirmed | One case was labeled clean up front, but still contained service-side source references to the removed schema. The schema-only case returned real references at different locations. |
| Removed symbol | 0 | 0 | 2 | Deleted-file references and same-name methods that belong to a different implementation. |
| Orphaned route | — | — | 0 | The known positive control is the only route regression. The held-out unused route removal stayed clean. |

Counts are per case and invariant. The [raw results](verify_diff_results.json) keep
all unexpected invariants against the original labels, including those that post-run
review found plausible. A match requires the invariant and all pinned evidence
terms on the same finding. This is a small targeted check of the gate, separate from
the combined agent benchmark. It does not estimate repository-wide accuracy.

Reproduce with Git clones named `llm-graph-builder`, `fastapi-fullstack` and
`opentelemetry-demo` in the directory given to `--clones`. Fetch the pinned parent
and child objects from each repository first.

```sh
uv run --frozen --python 3.14 python benchmarks/run_verify_diff.py \
  --clones /path/to/clones --output /tmp/verify-diff-results.json
```

The [external route history evaluation](ROUTE_HISTORY.md) focuses on three route
changes in Gradio and Open WebUI.
