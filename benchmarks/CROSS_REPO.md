# Cross-repo and zero-touch gate evaluation

This evaluation checks `verify_diff(transactional=true)` across eight additional
upstream repositories beyond the original `verify_diff` and Gradio / Open WebUI
suites. Every case uses a detached worktree at the upstream parent, runs the
real index, stages the Git diff, runs the MCP gate over stdio, and verifies the
baseline `.rl` SHA-256 before and after.

The cases are split into two cohorts:

1. **Cross-stack expansion** ([`cross_repo_cases.json`](cross_repo_cases.json),
   [`cross_repo_results.json`](cross_repo_results.json)): five repositories that
   informed general extractor and scaling fixes (Rust Axum routes, `openapi-fetch`
   clients, exported TypeScript URL objects and fetch wrappers, Nginx proxy
   prefix rewrites, TypeScript literal-union URL expansion, dotted
   `fastapi.testclient` imports, Go `go_package`-scoped Protobuf references, and
   removing unconditional `OWNS_FILE` / `IMPORTS_PKG` re-merges on large graphs).
2. **Zero-touch blind run** ([`held_out_cases.json`](held_out_cases.json),
   [`held_out_results.json`](held_out_results.json)): three repositories pinned
   from upstream diffs and run once after code freeze with no subsequent tuning.

## Cross-stack expansion (5 repositories, 10 cases)

| Repository & PR | Stack / invariant | Server or schema slice | Full upstream commit |
| --- | --- | --- | --- |
| [Chroma #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum ↔ TS OpenAPI SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `clients/new-js/packages/chromadb/src/api/sdk.gen.ts:47` (`getCollectionByCrn`) → `rust/frontend/src/server.rs:303` (`GET /api/v2/collections/{crn}`). | `CLEAN`. 0 findings. |
| [Marimo #11833](https://github.com/marimo-team/marimo/pull/11833) | Starlette ↔ TS `openapi-fetch` (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `frontend/src/core/network/requests-network.ts:162` (`sendStdin`) → `marimo/_server/api/endpoints/editing.py:140` (`POST /api/kernel/stdin`), plus genuine `REMOVED_SYMBOL` on `stdin`. | `CLEAN`. 0 findings. |
| [Onyx #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI ↔ Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts` (including `SWR_KEYS`, `send()` wrapper, Nginx `/api` strip, and `"approve" \| "deny"` union branches). | `CLEAN`. 0 findings. |
| [AutoGPT #15686](https://github.com/Significant-Gravitas/AutoGPT/pull/15686) | FastAPI ↔ TS class client + PyTest (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `client.ts:130` (`updateUserEmail`) and `routes_test.py:148,483` → `routes.py:85` (`POST /auth/user/email`). | `CLEAN`. 0 findings. |
| [Memos #6447](https://github.com/usememos/memos/pull/6447) | Protobuf ↔ Go generated code (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. Hit 17 `memos.api.v1` references across `.pb.gw.go`, `.connect.go`, and `server/api/v1/ai_service.go`. | `ACTION_REQUIRED`. 0 `ORPHANED_CONTRACT` findings; 1 `ORPHANED_ROUTE` on `server/test/startup_test.go:285`, an intentional `POST` fallback test against a `GET`-only proto route. |

All ten runs returned `errors: 0` and preserved the baseline SHA-256.

## Zero-touch blind run after code freeze (3 repositories, 6 cases)

| Repository & PR | Stack | Server-only slice | Full upstream commit | Why `ORPHANED_ROUTE` missed |
| --- | --- | --- | --- | --- |
| [Prefect #20515](https://github.com/PrefectHQ/prefect/pull/20515) | FastAPI ↔ PyTest | `CLEAN` (missed `ORPHANED_ROUTE`). | `CLEAN`. 0 findings. | `tests/server/api/test_admin.py` passes an untyped pytest fixture parameter `client` at the parent commit. |
| [MLflow #23337](https://github.com/mlflow/mlflow/pull/23337) | Flask ↔ Python + TS | `ACTION_REQUIRED` via `REMOVED_SYMBOL` (missed `ORPHANED_ROUTE`). | `ACTION_REQUIRED`. 6 false `REMOVED_SYMBOL` findings on same-named methods in sibling `sqlalchemy_store.py`. | Routes are registered through helper `_get_rest_path(...)` constants passed to `add_url_rule`, and frontend uses relative `relativeUrl` without a leading `/`. |
| [Prometheus #18083](https://github.com/prometheus/prometheus/pull/18083) | Go HTTP ↔ Go tests | `ACTION_REQUIRED` via `REMOVED_SYMBOL` (`dropSeries` referenced by `web/api/v1/api_test.go`; missed `ORPHANED_ROUTE`). | `CLEAN`. 0 findings. | Uses custom `r.Del("/series", ...)` method name and table-driven `map[string][]string` tests. |

All six zero-touch runs returned `errors: 0` and preserved the baseline SHA-256.

## Reproduce

Prepare bare or shallow Git clones (`--depth=2` of each commit) matching each
manifest's `clone` directory name, then run:

```sh
uv run --frozen python benchmarks/run_verify_diff.py \
  --manifest benchmarks/cross_repo_cases.json \
  --clones /path/to/clones --output /tmp/cross-repo-results.json

uv run --frozen python benchmarks/run_verify_diff.py \
  --manifest benchmarks/held_out_cases.json \
  --clones /path/to/clones --output /tmp/held-out-results.json
```
