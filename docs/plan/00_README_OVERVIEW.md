# BlastRadius — Relate by Neo4j Hackathon Master Plan

**Compiled:** November 13, 2026
**Target Event:** Relate by Neo4j Hackathon (`https://relate.devpost.com/`)
**Submission Deadline:** Friday, December 11, 2026 @ 6:00 PM PST
**Winners Announced:** Thursday, December 17, 2026
**Prizes (1 unit per winning team — enter solo for 100% EV):**
- **1st Place:** Apple Mac Studio (M5 Max, 64GB RAM / 1TB SSD — ~$3,799 retail)
- **2nd Place:** Apple Mac mini (M6, 32GB RAM / 512GB SSD — ~$1,499 retail)
- **3rd Place:** Apple Mac mini (M6, 16GB RAM / 256GB SSD — ~$899 retail)

---

## One-Line Pitch
**BlastRadius** is a full-stack, cross-boundary & hidden-co-churn impact analysis engine for humans and coding agents—shipped as a **native `relate` CLI extension**, an **MCP guardrail server**, and a **zero-install `@relate/relate-wasm` browser studio**.

---

## Bundle Contents

1. **[`01_HACKATHON_LANDSCAPE_SHORTLIST.md`](./01_HACKATHON_LANDSCAPE_SHORTLIST.md)**
   Research across active/upcoming small-pool, vibecode-friendly hackathons (Nov 2026 – Jan 2027), confirmed participant counts, submission estimates, and traps to avoid.

2. **[`02_NEO4J_RELATE_DEEP_DIVE_AND_RULES.md`](./02_NEO4J_RELATE_DEEP_DIVE_AND_RULES.md)**
   Deep dive into Relate v1.0.2 (`relatedb.ai`), the 100-point judging rubric, jury roster, mandatory deliverables, full Official Rules audit (Sections 1–13, single-submission rule, AI disclosure requirement), and verified technical constraints from `relatedb/relate/docs/`.

3. **[`03_PRIOR_ART_AND_NOVELTY_STRATEGY.md`](./03_PRIOR_ART_AND_NOVELTY_STRATEGY.md)**
   Prior works audit (`Graphicle`, `GitNexus`, `CodeGraphContext`, `code-review-graph`, `jQAssistant`, plus Relate's built-in `fs-to-graph` and `git-to-graph`) and how **BlastRadius** differentiates across 4 cross-stack boundaries + temporal co-churn + CVE reachability.

4. **[`04_TARGET_DEMO_REPOS.md`](./04_TARGET_DEMO_REPOS.md)**
   Verified target open-source repositories to pre-bundle as `.rl` + `.seed.json` demo datasets—headlined by Neo4j Labs' own `neo4j-labs/llm-graph-builder`, `open-telemetry/opentelemetry-demo`, and `relatedb/relate` / `fastapi/full-stack-fastapi-template`.

5. **[`05_SYSTEM_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md`](./05_SYSTEM_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md)**
   End-to-end architecture schematic, 4-layer property graph schema, Cypher 25 `VECTOR` + `FULLTEXT` `SEARCH` queries, `.rl` + WASM `.seed.json` dual-export design, MCP tool contracts, 4-sprint build plan, and 2-minute demo video script.

6. **[`06_FRONTEND_UX_AND_DESIGN_SPEC.md`](./06_FRONTEND_UX_AND_DESIGN_SPEC.md)**
   Complete frontend visual & UX blueprint ("Linear × Chrome DevTools" dark carbon HUD, 5-color semantic system, 1-click Judge Scenarios, `Cmd+K` hybrid search, 4 interactive modes, Dual Human + Engine Telemetry drawer with `EXPLAIN` & `elapsed_ms`, and Web Worker WASM architecture).

---

## Instant Bootstrap Commands (When Ready to Build)

```bash
# 1. Install Relate v1.0.2 CLI + Agent Skills (Claude Code, Cursor, Codex, Pi, etc.)
curl -sSfL https://relatedb.ai/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
relate --version
relate skill install

# 2. Scaffold the native Relate T3 command extension
relate extension init blast-radius

# 3. Install Python bindings & local zero-API-key indexing stack
pip install relate-db tree-sitter-language-pack pyyaml requests fastembed mcp
```
