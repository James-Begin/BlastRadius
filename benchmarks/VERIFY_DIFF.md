# `verify_diff` evaluation

Eight cases use three independent upstream repositories. Six are complete
historical changes, one applies only the schema file from a coordinated upstream
change, and one is the known Locust route regression. The known case is a
positive control and is excluded from the non-control counts. The schema-only
case is labeled separately because upstream landed the coordinated change.

[Case labels and exact parent/child commits](verify_diff_cases.json) were committed
as `0c53571` before the initial `judge-demo-v1` baseline run. For each case the
runner makes a detached worktree at the parent, runs the real index, stages the
exact Git diff, and calls the coding MCP server's `verify_diff(transactional=true)`
over stdio. It records the response verbatim and verifies the baseline SHA-256
before and after. No upstream application is run. Advisory lookup and history
are disabled, so this evaluation has no CVE or co-change cases.

In the initial `judge-demo-v1` run, the gate missed the two Compose service-env
regressions and the TypeScript proto binding location, and reported false alarms
on defaulted env reads, deleted files, and generic method names (`cancel`,
`finally`). The results below reflect the updated gate after fixing those four
general extractor and diff-scoping gaps (Compose service-scoped env checks,
defaulted env tracking, generated TypeScript proto bindings, and live-caller
symbol scoping). Because these cases informed those fixes, a separate
[cross-repo and zero-touch evaluation](CROSS_REPO.md) tests additional
repositories, including three held out strictly untouched after code freeze.

| Case | Expected | Gate result | Observed evidence |
| --- | --- | --- | --- |
| OpenTelemetry Envoy bootstrap regression | Missing `CHATBOT_HOST` for `frontend-proxy` | Action required | Flagged `CHATBOT_HOST` (`envoy.tmpl.yaml:319`) and `CHATBOT_PORT` (`envoy.tmpl.yaml:320`) missing on `frontend-proxy` in `compose.yaml`. No false alarms on defaulted keys. [Follow-up fix](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) |
| OpenTelemetry collector regression | Missing `KAFKA_ADDR` for `otel-collector` | Action required | Flagged `KAFKA_ADDR` (`otelcol-config.yml:31`) missing on `otel-collector` in `docker-compose.yml`. [Follow-up fix](https://github.com/open-telemetry/opentelemetry-demo/commit/84b82b264a2356dce17dc6ade142f37f92364480) |
| OpenTelemetry coordinated frontend removal | Clean | Action required | No false removed-symbol alarms. Flagged 4 real surviving references in `src/product-reviews/product_reviews_server.py` (`90`, `123`, `147`, `159`) to removed `pb/demo.proto` declarations. |
| OpenTelemetry schema-only slice | Orphaned `GetProductReviewsResponse` in `src/frontend/protos/demo.ts` | Action required | Hit `src/frontend/protos/demo.ts:100` (`GetProductReviewsResponse`) along with 54 other surviving gateway, API route, and server contract references. |
| FastAPI timestamp fields and migration | Clean | Clean | No findings. |
| FastAPI generated SDK migration | Clean | Clean | No findings. |
| LLM Graph Builder unused route removal | Clean | Clean | No findings. |
| LLM Graph Builder Locust regression, known control | Orphaned `GET /sources_list` | Action required | Hit `backend/locustperf.py:44` (`get_request`) → `backend/score.py:302` (now exposes `POST /sources_list` at `:305`). No extra contract or parser findings. [Upstream issue #1660](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) |

| Invariant | Exact hits | Misses | False alarms by case | Notes |
| --- | ---: | ---: | ---: | --- |
| Missing service environment | 2 / 2 | 0 | 0 | Previously 0 / 2 in `judge-demo-v1`. |
| Undeclared environment key | 0 | 0 | 0 | Previously 1 false-alarm case (3 defaulted keys in Envoy). |
| Orphaned contract | 1 / 1 | 0 | 0 confirmed | `otel-review-removal` was labeled clean up front, but `product_reviews_server.py` still references the removed proto declarations in the landed commit. |
| Removed symbol | 0 | 0 | 0 | Previously 2 false-alarm cases (`otel-review-removal`, `fastapi-sdk-migration`). |
| Orphaned route | 1 / 1 (known control) | 0 | 0 | Unused route removal stayed clean. |

Counts are per case and invariant. The [raw results](verify_diff_results.json)
preserve every verbatim tool response and baseline SHA-256 check. A match
requires the invariant and all pinned evidence terms on the same finding.

Reproduce with Git clones named `llm-graph-builder`, `fastapi-fullstack` and
`opentelemetry-demo` in the directory given to `--clones`. Fetch the pinned
parent and child objects from each repository first.

```sh
uv run --frozen python benchmarks/run_verify_diff.py \
  --clones /path/to/clones --output /tmp/verify-diff-results.json
```

See also the [Gradio and Open WebUI route evaluation](ROUTE_HISTORY.md) and the
[cross-repo and zero-touch evaluation](CROSS_REPO.md).
