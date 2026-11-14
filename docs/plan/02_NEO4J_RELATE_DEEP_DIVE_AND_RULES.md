# Relate by Neo4j Hackathon — Deep Dive, Rubric, Official Rules & Engine Specs

*Sources verified directly from `https://relate.devpost.com/`, `https://relate.devpost.com/rules`, `https://relatedb.ai`, `github.com/relatedb/relate` (`v1.0.2`), and `github.com/jexp/relate-ideas`.*

---

## 1. Event Snapshot
- **Theme:** *"Context, Connected"*
- **Contest Window:** Wednesday, Nov 11, 2026 (6:00 PM PST) – Friday, Dec 11, 2026 (6:00 PM PST)
- **Judging Window:** Dec 12 – Dec 16, 2026
- **Winners Announced:** Thursday, Dec 17, 2026
- **Prizes (Hardware, 1 item per winning team):**
  1. **1st Prize:** Mac Studio (M5 Max, 64GB RAM / 1TB SSD) — **$3,799** approx. retail
  2. **2nd Prize:** Mac mini (M6, 32GB RAM / 512GB SSD) — **$1,499** approx. retail
  3. **3rd Prize:** Mac mini (M6, 16GB RAM / 256GB SSD) — **$899** approx. retail

---

## 2. Judges Panel (Who We Are Building For)
Almost the entire panel consists of hands-on Neo4j Developer Advocates, AI Product Leads, and Core Engineers:
- **Michael Hunger (`jexp`)** — VP, Product Innovation at Neo4j *(author of `github.com/jexp/relate-ideas`)*
- **William Lyon** — Senior Product Manager, AI Innovation at Neo4j
- **Oskar Hane** — Senior Software Engineer at Neo4j
- **Stephen Chin** — VP, Developer Relations at Neo4j
- **Andreas ("ABK") Kollegger** — Director, Developer Advocacy at Neo4j
- **Yaru Lin** — Lead Product Manager at Neo4j
- **Kate Smith** — Developer Marketing Manager, AI Capabilities at Neo4j
- **Jennifer Reif** — Senior Developer Advocate at Neo4j

**Takeaway:** These judges *will* inspect your Cypher queries, clone your repo, check your `.rl` store, and notice native Relate v1.0.2 features (`SEARCH` vector/fulltext clauses, `relate extension`, `@relate/relate-wasm`, wire-envelope telemetry).

---

## 3. Judging Criteria
The Devpost overview breaks 100 points across 5 buckets (Section 5 of the legal rules lists the exact same 5 pillars weighted equally):

| Criterion | Overview Weight | Legal Rules Pillar | What Judges Look For |
| :--- | :---: | :--- | :--- |
| **Relate & Connected Context** | **30 pts** | Effective use of connected context | Multi-hop graph relationships (not flat KV/table storage), hybrid vector+graph retrieval, and an inspectable persistent graph. |
| **Functionality & Completeness** | **25 pts** | Completeness | End-to-end working software that installs and runs cleanly from instructions without missing keys or broken steps. |
| **Usefulness** | **20 pts** | Usefulness | Solves a concrete, recognizable developer/user pain point with practical value. |
| **Documentation & Reproducibility** | **15 pts** | Clarity | Clear README, graph data-model explanation, storage mode rationale, 1-command run steps, crisp demo video & UI. |
| **Creativity** | **10 pts** | Creativity | Inventive use of Relate's embedded/portable surfaces (`.rl` single-file, WASM in-browser, CLI extension, MCP). |

---

## 4. Complete Official Rules Audit (Sections 1–13 Verbatim Takeaways)

### Single Submission Limit (No Multiple Entries)
- **Section 2 (Eligibility):** *"One person may not enter under more than one identity, and may not join more than [one] team."*
- **Section 3 (Team size):** *"Teams must have 1 to 4 participants."*
- **Section 4 (How to Enter):** *"A team submits one entry, through one team member who lists the other members."*
- **Editing Allowed:** *"You may edit your submission until the deadline."* (You can replace/upgrade your project before Dec 11, but cannot hold multiple entries in judging.)

### Eligibility & Prize Terms
- **Age & Location:** Must be 18+ (or age of majority in residence) and not in a US-embargoed jurisdiction.
- **Excluded Individuals:** Neo4j employees/affiliates, contest administrators/judges, **and employees/officers/representatives of government agencies** (and their immediate family/household members) are ineligible to win.
- **Solo Advantage:** Each prize is a single piece of Apple hardware awarded per team (*"Each prize is a single item awarded to a team"*). Entering solo captures 100% of the prize.
- **Taxes & Claim Window:** Winners pay any applicable local taxes/import duties and must respond to the winner notification email within **7 days** (notified within 5 business days after judging). No cash substitution.

### Originality, Open Source IP & Mandatory AI Disclosure
- **New Work Only (Section 3):** Project must be started on or after **November 11, 2026**. Earlier boilerplate or OSS libraries may be reused if explicitly disclosed; only Contest-Period work is judged.
- **You Keep Ownership (Section 8):** *"You and your team keep ownership of your project and its code. Entries do not become the property of Neo4j... The code itself is licensed by the open-source license you choose."* (Include an `MIT` or `Apache-2.0` `LICENSE` file.)
- **Mandatory AI Disclosure (Sections 3 & 4):** AI coding tools are explicitly allowed (*"You may use AI coding tools and models"*), **provided** your submission and README include *"A statement of which Product capabilities, third-party tools, and AI tools the project uses"* and *"describe any significant AI use in your submission."*

### Mandatory Submission Deliverables Checklist
1. **Devpost Form:** Title, description of use case, and what connects to what.
2. **Public GitHub Repo:** Must stay public through Dec 17+. Add GitHub repo topics: `neo4j`, `relate`, `relatedb`, `mcp` *(Section 3 notes a repo topic tag e.g. `neo4j`)*.
3. **Committed Persistent Relate Store:** Include pre-built `.rl` single-file (or directory) stores in the repo so judges can inspect the populated graph immediately without running scrapers or needing paid API keys.
4. **README:** Explain *how* and *why* Relate was used, storage mode chosen (`.rl` + WASM `:memory:`/`opfs://`), graph schema diagram, 1-command reproduction steps, and the **AI & third-party tools disclosure**.
5. **Demo Video (1–3 minutes):** Publicly viewable without login/paywall (YouTube/Loom), original recording/editing, no unlicensed music/assets, plus live hosted WASM URL.

---

## 5. Verified Relate `v1.0.2` Technical Contracts & Gotchas
*(Verified directly against `/docs/` in `github.com/relatedb/relate`)*

1. **Storage Formats:**
   - `:memory:` — ephemeral RAM.
   - Directory (`./store`) — fsync'd WAL + Parquet shards (default) or JSON (`--snapshot-format json`).
   - Single-file (`./store.rl`) — WAL, snapshot, and catalog packed into a single portable host file.
   - Markdown Vault (`--snapshot-format markdown --markdown-body-properties text`) — `.md` files with YAML frontmatter wikilinks act as live nodes/edges.

2. **CRITICAL WASM Constraint (`docs/api/wasm/spec.md`):**
   - `@relate/relate-wasm` (`new RelateDb()` or `await RelateDb.open("opfs://name")` in a dedicated Web Worker) uses **`SnapshotCodecKind::Json` only**—the `wasm32` build does **not** include the Parquet `.rl` file reader!
   - **Architectural Solution:** Our offline indexer writes **both**:
     1. `demos/<repo>.rl` (native single-file store for CLI/MCP/Python judges), **and**
     2. `web/public/seeds/<repo>.seed.json` (compact JSON nodes/edges loaded into `@relate/relate-wasm` via batched `UNWIND` in `<50ms` on tab load).
   - `@relate/relate-wasm`'s `db.execute(cypher, paramsJson)` returns the full native wire JSON envelope including `rows`, `columns`, `columnTypes`, `stats`, `plan` (on `EXPLAIN`/`PROFILE`), `elapsed_ms`, `parse_ms`, `plan_ms`, `execute_ms`, and `plan_cache`!
   - Always guard WASM calls in a Web Worker with `isWasmTrap(err)` so any malformed user-edited query recovers cleanly without freezing the UI.

3. **Native Vector & Full-Text Search Syntax (`docs/guides/vector-similarity.md`):**
   ```cypher
   CREATE VECTOR INDEX symbol_embed FOR (s:Symbol) ON s.embedding WITH [s.kind];
   CREATE FULLTEXT INDEX symbol_text FOR (s:Symbol) ON [s.name, s.signature, s.docstring];

   -- Index-backed top-K vector search with pre-filter:
   MATCH (s:Symbol)
   SEARCH s IN (VECTOR INDEX symbol_embed FOR $queryVector WHERE s.kind = 'function' LIMIT 15)
   RETURN s.name, s.file, score AS similarity;

   -- Hybrid Vector + Fulltext intersection (chain via WITH — never 2 SEARCH clauses in 1 MATCH):
   MATCH (s:Symbol)
   SEARCH s IN (VECTOR INDEX symbol_embed FOR $queryVector LIMIT 50)
   WITH s
   MATCH (s) SEARCH s IN (FULLTEXT INDEX symbol_text FOR $queryText LIMIT 20)
   RETURN s.name, score;
   ```

4. **Native CLI Extensions (`docs/api/extensions/authoring.md`):**
   - Scaffolded with `relate extension init blast-radius` (Python default).
   - Runs as a T3 out-of-process MCP-stdio child driven by `relate run blast-radius <DIR>`.
   - Uses 5 host tools: `update_schema`, `write_cypher`, `batch_cypher`, `read_cypher`, `report_output`.
   - Validated via `relate extension check ./blast-radius`.

5. **Single-Process Concurrency Rule (`docs/limitations.md`):**
   - A directory/`.rl` store allows 1 writer process; side-by-side readers (like our MCP server or Python inspector) should open with `relate.connect(path, read_only=True)` or `--read-only`.
