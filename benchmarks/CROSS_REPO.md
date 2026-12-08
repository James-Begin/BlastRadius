# Additional repository evaluations

These runs check `verify_diff(transactional=true)` on five upstream repositories
outside `VERIFY_DIFF.md` and `ROUTE_HISTORY.md`. Every case uses a detached
worktree at the parent commit, builds a fresh index, stages the Git diff, calls
the MCP gate over stdio, and verifies the baseline `.rl` SHA-256 before and
after.

The suite ([`cross_repo_cases.json`](cross_repo_cases.json),
[`cross_repo_results.json`](cross_repo_results.json)) exercises Rust Axum,
`openapi-fetch`, exported TypeScript URL objects and fetch wrappers, Nginx proxy
rewrites, TypeScript literal-union URLs, dotted `fastapi.testclient` imports, Go
`go_package` Protobuf scoping, and 107k-node graph transaction merges.

## Five cross-stack repositories (10 cases)

| Repository & PR | Stack / invariant | Server or schema slice | Full upstream commit |
| --- | --- | --- | --- |
| [Chroma #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum ↔ TS OpenAPI SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `clients/new-js/packages/chromadb/src/api/sdk.gen.ts:47` (`getCollectionByCrn`) → `rust/frontend/src/server.rs:303` (`GET /api/v2/collections/{crn}`). | `CLEAN`. 0 findings. |
| [Marimo #11833](https://github.com/marimo-team/marimo/pull/11833) | Starlette ↔ TS `openapi-fetch` (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `frontend/src/core/network/requests-network.ts:162` (`sendStdin`) → `marimo/_server/api/endpoints/editing.py:140` (`POST /api/kernel/stdin`), plus genuine `REMOVED_SYMBOL` on `stdin`. | `CLEAN`. 0 findings. |
| [Onyx #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI ↔ Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts` (including `SWR_KEYS`, `send()` wrapper, Nginx `/api` strip, and `"approve" \| "deny"` union branches). | `CLEAN`. 0 findings. |
| [AutoGPT #15686](https://github.com/Significant-Gravitas/AutoGPT/pull/15686) | FastAPI ↔ TS class client + PyTest (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. Hit `client.ts:130` (`updateUserEmail`) and `routes_test.py:148,483` → `routes.py:85` (`POST /auth/user/email`). | `CLEAN`. 0 findings. |
| [Memos #6447](https://github.com/usememos/memos/pull/6447) | Protobuf ↔ Go generated code (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. Hit 17 `memos.api.v1` references across `.pb.gw.go`, `.connect.go`, and `server/api/v1/ai_service.go`. | `ACTION_REQUIRED`. 0 `ORPHANED_CONTRACT` findings; 1 `ORPHANED_ROUTE` on `server/test/startup_test.go:285`, an intentional `POST` fallback test against a `GET`-only proto route. |

All ten runs returned `errors: 0` and preserved the baseline SHA-256.

## Reproduce

Prepare bare or shallow Git clones (`--depth=2` of each commit) matching each
manifest's `clone` directory name, then run:

```sh
uv run --frozen python benchmarks/run_verify_diff.py \
  --manifest benchmarks/cross_repo_cases.json \
  --clones /path/to/clones --output /tmp/cross-repo-results.json
```
