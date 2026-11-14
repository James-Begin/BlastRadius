# Prior Art Audit & Novelty Strategy for **BlastRadius**

*Audited against public GitHub repositories, MCP registries, `relatedb/relate` built-in extensions, and lead judge Michael Hunger's research notes (`jexp/relate-ideas/Research/agent-native.md`).*

---

## 1. Existing Prior Art (What Already Exists & What Judges Already Know)

### Outside Relate: Plain "AST Function Call-Graph + MCP" is Crowded
Building *only* a Tree-sitter function/import call graph exposed over MCP has low novelty because several tools already do this on SQLite, KuzuDB, or server Neo4j:
- **`Graphicle` (`graphicle-ai/graphicle`):** Rust CLI + MCP server mapping repos into a local code graph + agent session memory backed by **SQLite / PostgreSQL** (entered in Meta's Oct 2026 hackathon).
- **`GitNexus`:** Local code-graph indexer + MCP server + web viewer built on **KuzuDB / LadybugDB** with symbol caller & impact tools.
- **`CodeGraphContext`:** Tree-sitter AST $\rightarrow$ local graph MCP server for coding agents.
- **`code-review-graph` (`tirth8205/code-review-graph`):** Tree-sitter $\rightarrow$ SQLite blast-radius MCP tracing callers and tests.
- **`code-graph-mcp` (`danweinerdev/code-graph-mcp`, `sdsrss/code-graph-mcp`) & `code-impact-mcp` (`vk0dev/code-impact-mcp`):** AST call-graph & dependency MCP servers.
- **`GraphRepo` (`the-muses-ltd/GraphRepo`) & `jQAssistant`:** Codebase $\rightarrow$ full **Neo4j Server** + D3/Cypher.

### Inside Relate (`relatedb/relate`): Plumbing Exists, Impact Intelligence Does Not
Relate v1.0.2 currently ships **only 4 first-party extensions** in `distribution/extension-packages.json`:
1. `fs-to-graph` — loads file/directory trees (`:File`, `:CONTAINS`) + full-text index.
2. `git-to-graph` — loads commits, parent commits, authors, and changed file paths.
3. `dungeon` — text-adventure game demo.
4. `ideas` — markdown-vault helper.

**Important Warning:** Because `Project/code-graph.md` appears in `jexp/relate-ideas`, **3–5 other hackathon participants will likely submit a basic single-language Tree-sitter call-graph MCP.** To win 1st place, we must go visibly beyond AST function calls.

---

## 2. The 4 Blind Spots Every Existing Code-Graph Tool Misses (Our Wedge)

Every AST-only tool (`GitNexus`, `Graphicle`, `code-review-graph`, `code-graph-mcp`) goes completely blind the moment execution crosses a non-import boundary:

1. **Blind Spot A — Cross-Stack & Config Boundaries:**
   - AST parsers don't link a React `fetch('/chat_bot')` in TypeScript to `@app.post('/chat_bot')` in Python FastAPI, nor do they link `TRACK_USER_USAGE` in `docker-compose.yml` $\rightarrow$ `backend/example.env` $\rightarrow$ `os.getenv('TRACK_USER_USAGE')` in FastAPI $\rightarrow$ `cronjob/reset_monthly_tokens/main.py`, or `.proto` / SQL tables across polyglot services.
2. **Blind Spot B — Implicit / Hidden Historical Coupling ("Ghost Edges"):**
   - Two files frequently have **zero static path** between them (e.g., an API response serializer and a frontend TypeScript interface, or a Rust FFI header and an ADR markdown doc), yet changing one without the other breaks production.
   - Joining `git-to-graph` commit history with the static graph reveals pairs of files with **0 static imports** that **co-changed in $\ge 60\%$ of historical commits**.
3. **Blind Spot C — Supply-Chain CVE Reachability vs. Lockfile Noise:**
   - `npm audit` / Dependabot screams about 25 transitive CVEs in `package-lock.json` or `requirements.txt`, when 23 of them are never imported along any path connected to a live route/entrypoint.
4. **Blind Spot D — Zero-Install Browser Inspection (`@relate/relate-wasm`):**
   - Existing MCP code graphs are invisible black boxes unless you install a local server. Running the exact same Cypher queries live in the browser via `@relate/relate-wasm` lets judges experience the graph in 2 seconds with zero setup.

---

## 3. Summary Positioning Matrix

| Capability | Plain AST MCPs (`code-review-graph`, `GitNexus`) | `Graphicle` (SQLite/PG) | **BlastRadius (Relate v1.0.2)** |
| :--- | :---: | :---: | :---: |
| AST Symbols & Calls | ✅ | ✅ | ✅ |
| Cross-Boundary Glue (HTTP Routes, `.env`, Compose, SQL, `.proto`) | ❌ | ❌ | ✅ |
| "Ghost Edges" (`git-to-graph` Co-Churn vs. Static Graph Diff) | ❌ | ❌ | ✅ |
| OSV Lockfile CVE $\rightarrow$ Endpoint Reachability Triage | ❌ | ❌ | ✅ |
| Native Cypher 25 Hybrid `VECTOR` + `FULLTEXT` `SEARCH` | ❌ | ❌ | ✅ |
| Ships as Official `relate` CLI Extension + Zero-Install WASM Studio | ❌ | ❌ | ✅ |
