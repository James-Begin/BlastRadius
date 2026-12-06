Your Python or Rust patch renamed a route. BlastRadius finds the TypeScript caller it broke before you merge.

- [Short demo video](https://www.youtube.com/watch?v=PEq7cq4-CAc)
- [Native demo (`judge-demo-v2`)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) runs `blast-radius index` and `what-if` on real Git patches. One command returns `ACTION_REQUIRED` for the backend-only route rename and `CLEAN` after updating the caller, with identical baseline SHA-256 hashes before and after each check.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) tracks a live Locust caller in Neo4j Labs' `llm-graph-builder` (`backend/locustperf.py:44`) still sending `GET /sources_list` after the handler moved to `POST`.
- [Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) runs Relate WASM in a browser worker. Open **Diff gate** and pick **Check a fresh source edit** to test new literal route edits in WASM.

## How it uses Relate

BlastRadius stores one persistent `.rl` file per repository using `relate-db` 1.1.0, Relate CLI 1.2.0, and `@relate/relate-wasm` 1.1.0 in Studio. A single file commits next to the repo, opens `--read-only` for concurrent CLI and MCP queries, and copies cleanly for isolated checks with no server process.

To check a patch, BlastRadius copies the baseline `.rl` file, opens an uncommitted Relate transaction, updates nodes for changed files (plus transitive route edges within two import hops), runs Cypher queries for broken routes, contracts, Compose env keys, and OSV advisories, then rolls back in `finally` and checks the baseline SHA-256. The schema in [`ontology.yaml`](https://github.com/James-Begin/BlastRadius/blob/main/ontology.yaml) has 10 node labels and 19 relationship types.

## Upstream examples

| Repository | Boundary | Server or schema slice | Complete commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI to Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `backend/locustperf.py:44` still calls `GET /sources_list` (live upstream bug). | n/a |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node FastAPI to Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts`. | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum to TypeScript SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED`. `sdk.gen.ts:47` (`getCollectionByCrn`) against `rust/frontend/src/server.rs:303`. | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose service env (`SERVICE_ENV_MISSING`) and Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED`. `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, and `GetProductReviewsResponse` in `src/frontend/protos/demo.ts:100`. | Caught both merged Compose regressions |

## Benchmarks

On SWE-bench Pro V2 HARD-51 (612 trials), the same agent solves 81.0% with BlastRadius vs 72.5% without, with fewer timeouts (27 vs 39) and 926 context tokens per query vs 7,235 for raw JSON ([`benchmarks/RESULTS.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/RESULTS.md)).

Against pinned upstream commits, the gate passes all 14 cases with zero false alarms across [`VERIFY_DIFF.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/VERIFY_DIFF.md) (OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder) and [`ROUTE_HISTORY.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/ROUTE_HISTORY.md) (Gradio, Open WebUI). Across five additional stacks in [`CROSS_REPO.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/CROSS_REPO.md) (Chroma, Marimo, Onyx, AutoGPT, Memos), it hits all 5 expected findings. In a separate 3-repo run executed once after code freeze (Prefect, MLflow, Prometheus), static route extraction missed all 3 `ORPHANED_ROUTE` cases because of untyped pytest fixtures, indirect Flask route registration, and Prometheus's custom `r.Del()` router method.

[Read the standalone patches, exact Cypher, and CI evidence](https://github.com/James-Begin/BlastRadius/tree/main/judge-demo).
