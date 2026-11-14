# Frontend UX, Visual Design & Interaction Specification

**Product Name:** BlastRadius Studio
**Runtime:** 100% Client-Side Serverless Web App (`Vite + React 19 + TypeScript + @relate/relate-wasm`)
**Target Hosting:** Vercel / GitHub Pages (zero backend servers, zero cold starts, zero API keys)

---

## 1. Visual Identity ("Linear × Chrome DevTools")

### Aesthetic Principles
- **No Marketing Landing Page:** Judges land directly inside the interactive studio with `neo4j-labs/llm-graph-builder` already hydrated in `@relate/relate-wasm` and Scenario #1 highlighted on screen.
- **Zero-Scroll `100dvh` Desktop App Shell:** Fixed top bar, collapsible left scenario/filter rail, fluid center HTML5 2D canvas, and dual-pane right inspector drawer.
- **Surface & Border Tokens:**
  - App Canvas Background: `#0B0D10` (subtle radial dot grid `#161A22`)
  - Panel Background: `#12151B` / Elevated Card: `#181C24`
  - Hairline Borders: `1px solid #232936`
  - Typography: `Inter` / `Geist Sans` for UI labels; `JetBrains Mono` for symbols, file paths, Cypher queries, and engine sub-millisecond badges.

### Strict 5-Color Semantic Palette
| Layer / Concept | Hex | Visual Treatment on Canvas |
| :--- | :---: | :--- |
| **Code (`:Symbol`, `:File`)** | `#38BDF8` (Cyan) | Rounded pill `[ƒ score.py]` with subtle cyan border |
| **Config & Env (`:EnvVar`, `:Service`)** | `#F59E0B` (Amber) | Key badge `[🔑 TRACK_USER_USAGE]` |
| **Boundaries (`:Endpoint`, `:Contract`)** | `#10B981` (Emerald) | Route/Table pill `[🌐 POST /chat_bot]` / `[🗄️ users]` |
| **Vulnerabilities (`:Vulnerability`)** | `#EF4444` (Crimson) | Pulsing crimson halo if **reachable**; muted `#52525B` if **dead transitive** |
| **Ghost Co-Churn (`:CO_CHANGED_WITH`)** | `#E879F9` (Magenta) | Animated dashed curve (`setLineDash([5, 5])`) with `%` confidence pill |

---

## 2. Full-Viewport HUD Wireframe

```
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ ⚡ BlastRadius   [Repo: neo4j-labs/llm-graph-builder ▾]   [🔍 Search symbol/intent ⌘K ] │
│                  [🟢 Relate WASM v1.0.2 · 1,412 nodes · Seed: 34ms]   [+ Drop .seed.json]│
├────────────────────┬───────────────────────────────────────────────┬─────────────────────┤
│ LEFT RAIL (280px)  │           CENTER STAGE (2D Force Canvas)      │ RIGHT DRAWER (390px)│
│                    │                                               │                     │
│ 🎯 JUDGE SCENARIOS │  ┌─────────────────────────────────────────┐  │ 📌 SELECTED ENTITY  │
│ (1-Click Presets)  │  │ (● Impact) (👻 Ghost) (🛡️ CVEs) (🔀 PR) │  │ `TRACK_USER_USAGE`  │
│                    │  └─────────────────────────────────────────┘  │ EnvVar · 4 Services │
│ ● Env Landmine:    │                                               │                     │
│   TRACK_USER_USAGE │               [🔑 TRACK_USER_USAGE]           │ 💥 BLAST SCORECARD  │
│ ○ Ghost Coupling:  │                 ╱        │        ╲           │  9 Explicit Hits    │
│   score.py ↔ API   │    [compose.yml]    [score.py]   [cronjob]    │  2 Ghost Warnings   │
│ ○ Cross-Language   │                       ╱     ╲                 │  1 Test Suite       │
│   HTTP Contract    │            [POST /chat]    [Index.ts]         │                     │
│ ○ Reachable CVEs   │                   ╰ ─ ─ ─ ─ ─ ╯               │ 🧭 GROUPED PATHS    │
│                    │                  👻 83% co-churn              │ ▾ Hop 1: Config/Py  │
│ ─────────────────  │                                               │ ▾ Hop 2: Endpoints  │
│ LAYER TOGGLES      │                                               │ ▾ 👻 Hidden Risks   │
│ [✓] Code Symbols   │                                               │                     │
│ [✓] Env & Compose  │  ┌─────────────────────────────────────────┐  │ ─────────────────── │
│ [✓] Routes & SQL   │  │ Hops: [1] [2] [3●] [4]  Dir: [Both ▾]   │  │ ⚡ RELATE TELEMETRY │
│ [✓] Ghost Edges    │  │ [Center Subgraph] [Show Full Overview]  │  │ [Cypher] [EXPLAIN]  │
│ [✓] OSV CVEs       │  └─────────────────────────────────────────┘  │ ⏱ 0.41 ms · hit     │
└────────────────────┴───────────────────────────────────────────────┴─────────────────────┘
```

---

## 3. Detailed User Flows & Interactive Modes

### 3.1 Top Bar Controls
1. **Repo Switcher Dropdown:** Switches seamlessly between:
   - `neo4j-labs/llm-graph-builder` *(Default — Python FastAPI + React/TS + Cronjobs + Docker Compose)*
   - `open-telemetry/opentelemetry-demo` *(Polyglot Go/Python/C#/TS + Protobuf + Kafka)*
   - `fastapi/full-stack-fastapi-template` *(Alembic SQL Migrations $\rightarrow$ SQLModel $\rightarrow$ OpenAPI $\rightarrow$ React)*
   - `+ Load Custom .seed.json` *(Drag-and-drop zone for local CLI exports)*
2. **Engine Status Pill:** Shows live proof that `@relate/relate-wasm` is running inside the browser (`🟢 Relate WASM · 1,412 nodes · Hydrated in 34ms`).
3. **`Cmd+K` Hybrid Omnibar:**
   - Supports both exact symbol/CVE lookup (`FULLTEXT INDEX`) and natural-language concept queries (*"token quota reset"* via pre-bundled query vectors or client-side `@huggingface/transformers` `bge-small-en-v1.5` quantized embeddings + Relate's `SEARCH ... IN (VECTOR INDEX ...)`).
   - Displays match reason badges (`Fulltext` vs. `Vector 0.87`) and jumps the camera straight to the selected node on `Enter`.

---

### 3.2 Left Rail: "1-Click Judge Scenarios"
Every preloaded repo defines 4 curated scenario cards in JSON metadata. Clicking a card:
1. Switches to the appropriate mode (`Impact`, `Ghost`, `CVEs`, or `PR`),
2. Executes the parameterized Cypher query in `@relate/relate-wasm`,
3. Smoothly pans/zooms the canvas (`centerAt` + `zoom(1.8, 600)`) onto the affected neighborhood while fading non-participating nodes to `10%` alpha (**eliminating hairballs**).

---

### 3.3 Center Canvas: The 4 Analytical Modes

#### Mode 1: `● Impact Explorer` (Default)
- Clicking any node makes it the focal root (`ring-2` white halo) and renders directional animated particles flowing outward along impact edges.
- Bottom floating toolbar controls:
  - **Hop Depth (`1` | `2` | `3` | `4` | `5`)** — re-runs Cypher variable-length path query live.
  - **Direction (`Downstream Impact` | `Upstream Dependencies` | `Both`)**.
  - **Focus Toggle (`Active Blast Subgraph` vs. `Full Repo Clustered Map`)**.

#### Mode 2: `👻 Ghost Coupling` (Hidden Git Co-Churn)
- Isolates pairs of `:File` nodes linked by `[:CO_CHANGED_WITH]` where **no static import path exists**.
- Renders animated dashed magenta arcs weighted by co-change confidence (`60%`–`100%`).
- Clicking any Ghost arc opens a **"Why Are These Coupled?"** evidence card listing shared commit count, Jaccard score, primary author overlap, and sample historical commit messages from `git-to-graph`.

#### Mode 3: `🛡️ CVE Reachability Triage`
- Top banner displays instant signal-to-noise compression:
  > *"19 Lockfile Advisories Detected $\rightarrow$ **2 Reachable from Public Endpoints** · 17 Unreachable Transitive Noise (89% filtered)"*
- Clicking a **Reachable CVE** highlights the exact exploit chain on canvas:
  `[🔴 CVE-2026-XXXX] ──▶ [📦 pkg] ◀── [📄 handler.py] ◀── [🌐 POST /upload]`

#### Mode 4: `🔀 Simulate PR Diff Gate`
- Interactive checklist where the user checks 1–3 files to simulate an uncommitted PR diff (with a `"Load Example Risky PR"` button).
- Clicking **"Audit Diff"** runs the exact same query logic as the `audit_git_diff` MCP tool and renders a PR-review scorecard:
  - **Cross-Boundary Breakage:** Endpoints, env vars, or frontend callers impacted.
  - **🚨 Forgotten Co-Churn File Warning:** *"You modified `backend/score.py`, which co-changes 83% of the time with `frontend/src/API/Index.ts` (currently untouched)."*
  - **Targeted Test Runner List:** Exact test files within 3 hops.
  - **"Copy MCP Tool Call"** button showing the JSON payload Claude Code / Cursor receives.

---

### 3.4 Right Drawer: Dual Human + Relate Engine Inspector

#### Top Pane — Human Impact Breakdown
- **Entity Header:** Badge, name, file path with external deep-link to the exact line on GitHub, LOC, 90-day git churn badge, and author count (bus-factor warning if `author_count == 1` and `churn_90d >= 10`).
- **Grouped Impact Accordion:** Groups affected nodes by layer (*Services*, *Endpoints/Tables*, *Source Files*, *Ghost Co-Churn Warnings*, *Tests*). Hovering a row highlights and pulses that node on the canvas.

#### Bottom Pane — Live Relate Engine Telemetry Dock *(Judge Favorite)*
Three compact tabs proving Relate is doing real database work in-browser:
1. **`Cypher` Tab (Editable!):**
   - Syntax-highlighted Cypher statement that just ran, plus bound `$params`.
   - Includes a **`▶ Run Custom Cypher`** button so Neo4j judges can edit the query right in the drawer and see both the table/graph result and execution time update live!
2. **`EXPLAIN Plan` Tab:**
   - Runs `EXPLAIN <current_query>` against `@relate/relate-wasm` and renders `envelope.plan` as a clean collapsible operator tree (showing index scans like `VectorIndexSeek` / `NodeKeySeek` + `notifications`).
3. **`Telemetry` Strip (Always Visible Footer):**
   - Reads straight from Relate's native WASM wire envelope:
     `elapsed: 0.41 ms` | `parse: 0.01 ms` | `plan: 0.01 ms` | `exec: 0.39 ms` | `cache: hit`

---

## 4. Frontend Engineering Guardrails

1. **Dedicated Web Worker (`src/worker/relate.worker.ts`):**
   - Initialize `@relate/relate-wasm` inside a Web Worker so seed loading (`UNWIND`) and user-edited Cypher queries never block 60fps canvas pan/zoom.
   - Wrap `db.execute()` with `isWasmTrap(err)` from `@relate/relate-wasm/trap.js`; if a user writes a query that traps wasm32, automatically re-instantiate `new RelateDb()` and re-hydrate the current seed in `<50ms` with a graceful toast instead of a dead page.
2. **Custom Canvas LOD Rendering (`react-force-graph-2d`):**
   - At `globalScale >= 1.1`, draw crisp rounded pill badges with icon + monospace label (`ctx.roundRect`) so every node is readable *without* hovering.
   - At `globalScale < 1.1`, smoothly cross-fade to glowing semantic circles (`r = 4..9px` scaled by blast degree) so zoomed-out overviews stay uncluttered.
3. **Fast Seed Format (`*.seed.json`):**
   - Structure each seed as `{ meta, scenarios, nodes_by_label, edges_by_type }`.
   - Hydrate via batched parameterized `UNWIND $rows AS row CREATE ...` statements (~5–8 statements total per repo) + `CREATE FULLTEXT INDEX` / `CREATE VECTOR INDEX` so switching repos takes `<50ms`.
