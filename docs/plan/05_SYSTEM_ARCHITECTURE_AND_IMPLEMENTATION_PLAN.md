# System Architecture, Graph Schema & Implementation Plan

---

## 1. End-to-End Architecture

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                         TARGET REPOSITORY ON DISK                            │
│  Code (.py/.ts/.go)  │  Configs (compose/.env/.sql/.proto)  │  Lockfiles+Git │
└──────────┬───────────┴──────────────────┬───────────────────┴────────┬───────┘
           │                              │                            │
           ▼                              ▼                            ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  1. INGESTION LAYER: Native `relate` Python Extension (`blast-radius`)       │
│     • Scaffolded via `relate extension init blast-radius` (T3 MCP-stdio)     │
│     • Chains built-in `relate run git-to-graph` + custom boundary extractors │
│       ├─ Tree-sitter AST (Functions, Classes, Imports, Route decorators)     │
│       ├─ Cross-Boundary Linker (HTTP fetch↔route, EnvVars, SQL, Protobuf)    │
│       ├─ Supply-Chain Scanner (`package-lock`/`requirements` → OSV.dev API)  │
│       ├─ Ghost Co-Churn Materializer (Jaccard/Confidence over git commits)   │
│       └─ Local Embeddings (`fastembed` 384-dim `bge-small-en-v1.5`, 0 keys)  │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │
                    ┌────────────────┴────────────────┐
                    ▼                                 ▼
     ┌─────────────────────────────┐   ┌─────────────────────────────────────┐
     │ `demos/<repo>.rl`           │   │ `web/public/seeds/<repo>.seed.json` │
     │ Native Single-File Store    │   │ Compact JSON Seed (<2 MB)           │
     │ (Committed for CLI / MCP)   │   │ (`UNWIND` into WASM in <50 ms)      │
     └──────────────┬──────────────┘   └──────────────────┬──────────────────┘
                    │                                     │
                    ▼                                     ▼
     ┌─────────────────────────────┐   ┌─────────────────────────────────────┐
     │ 2A. AGENT & CLI SURFACE     │   │ 2B. BROWSER WASM STUDIO (Vercel)    │
     │ • `blast_mcp.py` (FastMCP): │   │ • `@relate/relate-wasm` in Worker   │
     │   - `blast_radius()`        │   │ • 100% real Cypher 25 execution     │
     │   - `audit_git_diff()`      │   │ • Live wire `elapsed_ms` + `EXPLAIN`│
     │   - `reachable_cves()`      │   │ • Interactive 2D Force-Graph HUD    │
     │ • `relate serve --mcp 7475` │   └─────────────────────────────────────┘
     └─────────────────────────────┘
```

---

## 2. Property Graph Schema (`schema.cypher`)

### Node Labels
- `:Service` `{id, name, runtime, compose_file}` — Docker Compose / K8s / microservice unit
- `:File` `{path, lang, loc, churn_90d, author_count, hotspot_score}` — Source, config, test, or doc file
- `:Symbol` `{id, name, kind, file, start_line, end_line, signature, docstring, complexity, embedding}` — Function, Class, Method, Type, FFI export
- `:Endpoint` `{id, method, path}` — HTTP/REST route or gRPC method
- `:EnvVar` `{name, default_value, is_secret_like}` — Environment config key
- `:Contract` `{id, kind, name}` — SQL `:Table`, Protobuf message, or Kafka/queue topic
- `:Package` `{id, name, version, ecosystem, is_direct}` — npm, PyPI, Cargo, or Go dependency
- `:Vulnerability` `{cve_id, severity, cvss, summary, fixed_version}` — OSV.dev advisory
- `:Commit` `{sha, message, timestamp}` & `:Author` `{name, email}` — Populated via `git-to-graph`

### Relationship Types
- **Code Layer:**
  - `(:Service)-[:OWNS_FILE]->(:File)`
  - `(:File)-[:DECLARES]->(:Symbol)`
  - `(:File)-[:IMPORTS]->(:File)`
  - `(:Symbol)-[:CALLS]->(:Symbol)`
- **Cross-Boundary Glue Layer:**
  - `(:Symbol)-[:EXPOSES_ROUTE]->(:Endpoint)<-[:CALLS_ROUTE]-(:Symbol)`
  - `(:Service)-[:DECLARES_ENV]->(:EnvVar)<-[:READS_ENV]-(:File)`
  - `(:Symbol)-[:READS_CONTRACT|WRITES_CONTRACT]->(:Contract)`
- **Supply-Chain Layer:**
  - `(:File)-[:IMPORTS_PKG]->(:Package)`
  - `(:Package)-[:DEPENDS_ON]->(:Package)`
  - `(:Vulnerability)-[:AFFECTS]->(:Package)`
- **Temporal & Hidden Coupling Layer:**
  - `(:Author)-[:AUTHORED]->(:Commit)-[:TOUCHED]->(:File)`
  - `(:File)-[:CO_CHANGED_WITH {shared_commits, confidence, jaccard, last_sha}]->(:File)` *(materialized ONLY when static path distance is null/infinite and `shared_commits >= 3` & `confidence >= 0.5`)*

### DDL Constraints & Indexes
```cypher
CREATE CONSTRAINT file_path_key FOR (f:File) REQUIRE f.path IS KEY;
CREATE CONSTRAINT symbol_id_key FOR (s:Symbol) REQUIRE s.id IS KEY;
CREATE CONSTRAINT env_name_key FOR (e:EnvVar) REQUIRE e.name IS KEY;
CREATE CONSTRAINT endpoint_id_key FOR (ep:Endpoint) REQUIRE ep.id IS KEY;
CREATE CONSTRAINT pkg_id_key FOR (p:Package) REQUIRE p.id IS KEY;
CREATE CONSTRAINT vuln_id_key FOR (v:Vulnerability) REQUIRE v.cve_id IS KEY;

CREATE FULLTEXT INDEX search_entities FOR (n:Symbol|File|Endpoint|EnvVar|Contract|Vulnerability)
ON [n.name, n.path, n.signature, n.cve_id, n.summary];

CREATE VECTOR INDEX symbol_vec FOR (s:Symbol) ON s.embedding WITH [s.kind, s.file];
```

---

## 3. Core Cypher Queries Showcasing Relate v1.0.2

### Q1. Multi-Hop Cross-Boundary Blast Radius
```cypher
MATCH (root {id: $targetId})
MATCH path = (root)<-[:CALLS|IMPORTS|CALLS_ROUTE|EXPOSES_ROUTE|READS_ENV|DECLARES_ENV|READS_CONTRACT|WRITES_CONTRACT|DECLARES*1..4]-(affected)
RETURN path, length(path) AS hop_depth
LIMIT 150;
```

### Q2. "Ghost Coupling" Detector (High Co-Churn, Zero Static Connection)
```cypher
MATCH (f1:File)-[g:CO_CHANGED_WITH]->(f2:File)
WHERE g.confidence >= $minConfidence
  AND NOT EXISTS { MATCH (f1)-[:IMPORTS*1..3]-(f2) }
RETURN f1.path AS source_file,
       f2.path AS hidden_partner,
       g.shared_commits AS together_count,
       round(g.confidence * 100) AS confidence_pct,
       g.last_sha AS sample_commit
ORDER BY g.confidence DESC, g.shared_commits DESC
LIMIT 25;
```

### Q3. Reachable vs. Dead CVE Triage
```cypher
MATCH (v:Vulnerability)-[:AFFECTS]->(targetPkg:Package)
OPTIONAL MATCH reachPath = (ep:Endpoint)<-[:EXPOSES_ROUTE]-(:Symbol)<-[:DECLARES]-(f:File)
                           -[:IMPORTS_PKG]->(:Package)-[:DEPENDS_ON*0..5]->(targetPkg)
RETURN v.cve_id AS cve,
       v.severity AS severity,
       targetPkg.name AS package,
       reachPath IS NOT NULL AS is_reachable,
       collect(DISTINCT ep.path)[0..5] AS exposed_endpoints
ORDER BY is_reachable DESC, v.cvss DESC;
```

### Q4. Hybrid Semantic Vector + Graph Expansion
```cypher
MATCH (s:Symbol)
SEARCH s IN (VECTOR INDEX symbol_vec FOR $queryVector LIMIT 10)
WITH s, score AS semantic_score
OPTIONAL MATCH (s)<-[:CALLS|CALLS_ROUTE*1..2]-(caller)
RETURN s.name, s.file, semantic_score, count(DISTINCT caller) AS downstream_impact
ORDER BY semantic_score DESC;
```

---

## 4. 4-Phase Vibecoding Build Schedule (~14–18 Hours Total)

### Phase 1: Relate CLI, Extension Scaffold & Schema (3–4 hrs)
1. Install `relate` CLI (`v1.0.2`), run `relate skill install`, verify `relate --version`.
2. Scaffold `relate extension init blast-radius` (Python).
3. Implement `schema.cypher` loader + `git-to-graph` runner wrapper.
4. Validate wiring early with `relate extension check ./blast-radius`.

### Phase 2: Pragmatic Cross-Boundary Indexer & Pre-Seeded Stores (4–5 hrs)
1. **AST Extractor (`tree-sitter-language-pack`):** Extract Python & TypeScript functions/classes, imports, FastAPI `@app.get/post/...` decorators, `fetch`/`axios` URL paths, and `os.getenv` / `process.env` / `import.meta.env` lookups. (Add lightweight regex/line extractors for `.proto` and `docker-compose.yml`).
2. **Supply-Chain + OSV Batch Query:** Parse `requirements.txt`, `uv.lock`, and `package-lock.json` / `package.json`, batch-POST package/version tuples to `https://api.osv.dev/v1/querybatch` (free, unauthenticated), and insert `:Package` + `:Vulnerability` nodes.
3. **Ghost Co-Churn Pass:** Query commit-file pairs ingested by `git-to-graph`, compute pairwise support & confidence, and write `[:CO_CHANGED_WITH]` edges where no static import path exists.
4. **Local Vector Embeddings:** Embed `:Symbol` signature + docstring with `fastembed` (`BAAI/bge-small-en-v1.5`, 384-d float32—runs locally on CPU in seconds, zero API keys).
5. **Dual Export:** Generate `demos/llm-graph-builder.rl`, `demos/opentelemetry-demo.rl`, and `demos/fastapi-fullstack.rl` **plus** `web/public/seeds/*.seed.json` (note: strip raw 384-d float arrays or quantize/keep top symbols in `.seed.json` if needed so each browser seed stays `<2 MB`!).

### Phase 3: Agent MCP Guardrail Server (2–3 hrs)
1. Build `mcp_server/server.py` using `mcp` (`FastMCP`) + `relate.connect(db_path, read_only=True)`:
   - `blast_radius(entity: str, hops: int = 3)`
   - `audit_git_diff(repo_dir: str)` — parses `git diff --name-only`, returns explicit cross-boundary dependents + Ghost Co-Churn warnings + suggested test files to run.
   - `triage_cves()` — separates reachable endpoint CVEs from dead lockfile noise.
   - `search_code_graph(query: str)` — hybrid `VECTOR` + `FULLTEXT` search.
2. Add 1-command `.mcp.json` config for Claude Code / Cursor / Pi.

### Phase 4: `@relate/relate-wasm` Studio, Deployment & Video (4–5 hrs)
1. Build Vite + React + TypeScript + Tailwind frontend (`web/`) following `06_FRONTEND_UX_AND_DESIGN_SPEC.md`.
2. Wire `@relate/relate-wasm` inside a dedicated Web Worker (`worker.ts`), hydrating `.seed.json` on repo switch and returning wire envelopes + `elapsed_ms` + `EXPLAIN` plans.
3. Deploy static frontend to **Vercel** (zero backend cost, instant load).
4. Finalize `README.md` (with architecture diagram, storage rationale, 1-command CLI/MCP quickstart, and **mandatory AI-tools disclosure**), tag repo topics (`neo4j`, `relate`, `relatedb`, `mcp`), and record the **2-minute walkthrough video**:
   - **0:00–0:30:** Live Vercel WASM Studio on `neo4j-labs/llm-graph-builder` — click `TRACK_USER_USAGE`, show cross-stack blast radius across Compose, FastAPI, React, and Cronjobs in `<1 ms`, point out live Cypher & `EXPLAIN` plan drawer.
   - **0:30–1:05:** Show **Ghost Coupling** (hidden git co-churn) and **Reachable CVE Triage** (eliminating ~85%+ of false-positive lockfile noise on `opentelemetry-demo`).
   - **1:05–1:40:** Live terminal clip of Claude Code / Pi calling `audit_git_diff` over MCP and catching an untouched co-churn file before `git commit`.
   - **1:40–2:00:** Show `relate extension check ./blast-radius` + `relate -d demos/llm-graph-builder.rl` CLI query to prove native `.rl` reproducibility.
