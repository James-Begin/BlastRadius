Your backend patch renamed a route, dropped a Protobuf message, or missed a Compose env key. BlastRadius finds the caller it broke across languages before you merge.

- [Short demo video](https://www.youtube.com/watch?v=PEq7cq4-CAc)
- [Native demo (`judge-demo-v2`)](https://github.com/James-Begin/BlastRadius/releases/tag/judge-demo-v2) runs `blast-radius index` and `what-if` on real Git patches: `ACTION_REQUIRED` for the backend-only route rename, `CLEAN` after updating the caller, with matching baseline SHA-256 hashes before and after each check.
- [Upstream bug report](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) documents a live Locust caller in Neo4j Labs' `llm-graph-builder` (`backend/locustperf.py:44`) still calling `GET /sources_list` after the handler switched to `POST`.
- [Studio interactive replay](https://james-begin.github.io/BlastRadius/#repo=llm-graph-builder&mode=diff&case=r1) runs Relate WASM in a browser worker. Open **Diff gate → Check a fresh source edit** to test new literal route edits in WASM.

## How it uses Relate

- **Mode: single file (`.rl`).** One persistent Relate database per repository (`relate-db` 1.1.0, Relate CLI 1.2.0, `@relate/relate-wasm` 1.1.0 in Studio).
- **Why this mode:** commits next to the repo, opens `--read-only` concurrently for CLI and MCP, and forks via a plain file copy for `what-if` checks with no server process to run.
- **Transactional diff gate:** copies the baseline `.rl`, opens an uncommitted Relate transaction, applies changed files (plus transitive route edges across 2 import hops), runs Cypher invariants for routes, Protobuf/SQL contracts, service-scoped Compose env keys, and OSV advisories, then rolls back in `finally` and verifies the baseline SHA-256 is byte-for-byte unchanged.
- **Graph model ([`ontology.yaml`](https://github.com/James-Begin/BlastRadius/blob/main/ontology.yaml)):** 10 node labels and 19 relationship types linking files, symbols, imports, HTTP endpoints, SQL/Protobuf contracts, environment keys, Compose services, locked packages with OSV advisories, and Git co-change history.

## Real upstream evidence

| Repository & PR / commit | Boundary & invariant | Server / schema slice | Complete upstream commit |
| --- | --- | --- | --- |
| [`neo4j-labs/llm-graph-builder`](https://github.com/neo4j-labs/llm-graph-builder/issues/1660) (`f056d99`) | FastAPI ↔ Locust (`ORPHANED_ROUTE`) | `ACTION_REQUIRED` — `backend/locustperf.py:44` still calls `GET /sources_list` (live upstream bug) | — |
| [`onyx-dot-app/onyx` #18710](https://github.com/onyx-dot-app/onyx/pull/18710) | 107k-node / 744k-edge FastAPI ↔ Next.js + Nginx (`ORPHANED_ROUTE`) | `ACTION_REQUIRED` — 34 stranded callers across `useUserSkills.ts`, `plugins/hooks.ts`, and `web/src/lib/skills/api.ts` | `CLEAN` |
| [`chroma-core/chroma` #8032](https://github.com/chroma-core/chroma/pull/8032) | Rust Axum ↔ TypeScript OpenAPI SDK (`ORPHANED_ROUTE`) | `ACTION_REQUIRED` — `sdk.gen.ts:47` (`getCollectionByCrn`) → `rust/frontend/src/server.rs:303` | `CLEAN` |
| [`open-telemetry/opentelemetry-demo`](https://github.com/open-telemetry/opentelemetry-demo/commit/b58dc426e7407cda0aa6160a1d24a33f67080a85) | Compose service env (`SERVICE_ENV_MISSING`) & Protobuf (`ORPHANED_CONTRACT`) | `ACTION_REQUIRED` — `CHATBOT_HOST`/`PORT` on `frontend-proxy`, `KAFKA_ADDR` on `otel-collector`, `GetProductReviewsResponse` in `src/frontend/protos/demo.ts:100` | Caught both real upstream regressions |

## Benchmarks & honest limits

- **SWE-bench Pro V2 HARD-51 (612 trials):** `81.0%` pass@1 with BlastRadius vs `72.5%` baseline (`+8.5 pp`), fewer timeouts (`27` vs `39`), `926` tokens/query vs `7,235` raw JSON ([`benchmarks/RESULTS.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/RESULTS.md)).
- **`verify_diff` & route history (`14/14` cases, 0 false alarms):** OpenTelemetry Demo, FastAPI Full Stack, LLM Graph Builder ([`VERIFY_DIFF.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/VERIFY_DIFF.md)), Gradio, and Open WebUI ([`ROUTE_HISTORY.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/ROUTE_HISTORY.md)).
- **Cross-stack & zero-touch evaluation ([`CROSS_REPO.md`](https://github.com/James-Begin/BlastRadius/blob/main/benchmarks/CROSS_REPO.md)):** 5/5 expected hits across Chroma, Marimo, Onyx, AutoGPT, and Memos; plus a strictly zero-touch 3-repo blind run after code freeze (Prefect, MLflow, Prometheus) documenting where static route extraction still misses (untyped pytest fixtures, indirect Flask route registries, custom `.Del()` router methods).
- [Read the standalone patches, exact Cypher, and CI evidence](https://github.com/James-Begin/BlastRadius/tree/main/judge-demo).
