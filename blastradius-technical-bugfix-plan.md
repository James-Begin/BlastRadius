# BlastRadius — Technical Bug Audit & Implementation Fix Plan

**Audited Repository:** `https://github.com/James-Begin/BlastRadius` (`v0.2.0`)  
**Scope:** Strictly technical bugs, graph-modeling accuracy, cross-boundary extractors, Relate engine performance/Cypher showcase, demo dataset rebuilds, and frontend canvas/layout fixes.

---

## Phase 1: Graph Modeling & Traversal Bugs (Highest Impact on Correctness)

### Bug 1.1 — Multi-Key / Multi-Route "Super-Spreader Hub" False Positives
- **Files:** `src/blastradius/queries.py:216–275` and `web/src/engine.ts:407–462`
- **Symptom (visible in `docs/screenshots/studio-desktop.jpg`):**
  Selecting `EnvVar:TRACK_USER_USAGE` reports `backend/src/auth_middleware.py` as affected at 2 hops (`TRACK_USER_USAGE` ← `backend/example.env` ← `auth_middleware.py`), even though `auth_middleware.py` never touches `TRACK_USER_USAGE` (it only reads `AUTH0_DOMAIN` and `TOKEN_CACHE_TTL_SECONDS`).
  The same false fan-out occurs on `Endpoint` and `Contract` roots: selecting `GET /document_status/{file_name}` seeds `File:backend/score.py` at Hop 1, and Hop 2 pulls in every caller of *any other* endpoint in `score.py` via `DEPENDS_ON {kind: "http"}`.
- **Root Cause:**
  `indexer.py` and `advanced.py` collapse all env keys and HTTP routes between two files into file-level `(consumer:File)-[:DEPENDS_ON {kind: "env" | "http" | "contract"}]->(provider:File)` edges. When `impact()` starts from a **specific** `EnvVar`, `Endpoint`, or `Contract` node, Hop 1 seeds multi-declaration files (`backend/example.env`, `compose.yml`, `backend/score.py`), and Hop 2 traverses incoming `DEPENDS_ON` edges of *all* kinds indiscriminately—turning `.env` manifests and monolithic router files into false-contagion hubs.
- **Fix (Preserves `impact("api/runtime.env")` in `test_advanced.py` & `test_indexer.py`):**
  1. Keep `DEPENDS_ON` generation unchanged so **file-rooted** queries (`impact("backend/example.env")`) still return all readers of that file.
  2. In **both** `ImpactAnalyzer.impact()` (`src/blastradius/queries.py`) and `Engine.impact()` (`web/src/engine.ts`), track which `seeds` came from **provider declarations** (`DECLARES_ENV`, `EXPOSES_ROUTE`, `DECLARES_CONTRACT`) when the root is a specific `EnvVar` / `Endpoint` / `Contract`:
     - **For `EnvVar` roots:** `DECLARES_ENV` files (`example.env`, `compose.yml`) are recorded in `affected` at `hops = 1` (so users see where the variable is configured), **but marked terminal for `kind = "env"` edges**—do not traverse incoming `DEPENDS_ON {kind: "env"}` edges *out* of that `.env` file into readers of unrelated keys. Only `READS_ENV` files expand further via `import`/`http`/`contract` `DEPENDS_ON`.
     - **For `Endpoint` roots:** `CALLS_ROUTE` files expand downstream normally; `EXPOSES_ROUTE` provider files are recorded at `hops = 1` and only expand via `kind != "http"` (or matching `evidence == route_key`), never fanning out to callers of *other* routes in the same controller file.
     - **For `Contract` roots:** `DECLARES_CONTRACT` schema/migration files do not bounce back out via `kind == "contract"` into users of unrelated tables declared in the same migration/schema file.
  3. Add a parity regression test in `tests/test_store_queries.py` and `web/tests/engine.test.mjs`: `example.env` declares `KEY_A` and `KEY_B`; `a.py` reads `KEY_A`; `b.py` reads `KEY_B` → `impact("EnvVar:KEY_A")` includes `a.py` and `example.env`, and **must not** include `b.py`.

---

### Bug 1.2 — Root `context: .` + Subdirectory `dockerfile:` Marks All 589 OTel Files "Ambiguous"
- **File:** `src/blastradius/advanced.py:528–605` (`_services`)
- **Symptom:**
  In `opentelemetry-demo.seed.json`, `warnings` reports:
  `"Shared Compose build context leaves service ownership ambiguous for 589 files"` across 24 services. Because `len(services) > 1` on every file, `_scope_environment` (`line 698`) and `_scope_http` (`line 750`) immediately `continue` and skip per-service scoping for the entire repository.
- **Root Cause:**
  Monorepos like `opentelemetry-demo` set `build.context: .` (so Docker can copy root `pb/demo.proto`) while placing each service's code next to `build.dockerfile: ./src/ad/Dockerfile` or `./src/checkout/Dockerfile`. `_services()` only inspects `build.context`, so every service claims `"."` (all 589 files).
- **Fix:**
  1. In `_services()` (`advanced.py:540–585`), when `build` is a `MappingNode`, also read `_scalar(_yaml_value(build, "dockerfile"))`.
  2. When `context` resolves to `"."` (repo root) **and** `dockerfile` resolves to a subdirectory (e.g., `src/ad/Dockerfile` → `posixpath.dirname(dockerfile) == "src/ad"`, excluding generic infra folders like `"docker"` / `"deploy"`), use `posixpath.dirname(dockerfile)` as that service's ownership prefix.
  3. All ~15 microservices in `opentelemetry-demo` (`src/ad`, `src/cart`, `src/checkout`, `src/frontend`, `src/agent`, etc.) then get clean 1-to-1 `OWNS_FILE` edges and working service-scoped `EnvVar` / `Endpoint` resolution.

---

## Phase 2: Cross-Boundary Extractor Gaps (Fixing Near-Zero `CALLS_ROUTE` & Missing Env Readers)

### Bug 2.1 — Frontend HTTP Extractor Misses `axios.create()`, Template URLs, and OpenAPI Clients
- **Files:** `src/blastradius/indexer.py:258–267` (`_http_path`) and `550–645` (`_typescript`), plus `src/blastradius/advanced.py:733–845` (`_scope_http`)
- **Symptom:**
  - `llm-graph-builder.seed.json`: `EXPOSES_ROUTE = 132`, **`CALLS_ROUTE = 2`**. Scenario #3 (*"Cross-language contract"*: `Endpoint:GET /document_status/{file_name}`) has **0 frontend callers**—clicking it only shows Python (`backend/score.py`).
  - `fastapi-fullstack.seed.json`: `EXPOSES_ROUTE = 46`, **`CALLS_ROUTE = 0`**.
- **Root Causes:**
  1. **`axios.create()` instances ignored (`indexer.py:550–575`):** `frontend/src/API/Index.ts` defines `const api = axios.create({ baseURL: url() })` and calls `api.post('/chat_bot', ...)`. `_typescript()` only tracks direct `axios` import identifiers, ignoring `axios.create` instances (`api`), and `line 637` aborts if `baseURL` is non-empty.
  2. **Parameterized URL templates rejected (`indexer.py:259`):** `_http_path()` returns `None` whenever `"${"` or `"{"` appears in a URL, dropping ``api.get(`/document_status/${fileName}`)`` instead of matching it to FastAPI's `/document_status/{file_name}`.
  3. **OpenAPI generated TS clients (`fastapi-fullstack`):** Generated `sdk.gen.ts` calls `__request(OpenAPI, { method: 'GET', url: '/api/v1/items/{id}' })`, which `_typescript()` does not recognize.
- **Fix:**
  1. **Track `axios.create(...)` instances:** In `_typescript()`, when a `variable_declarator` initializes `const api = <axios>.create(cfg)`, record `api` in `axios_instances` (storing literal path prefix if `baseURL` starts with `"/"`, or marking origin as dynamic/unverified if `baseURL` is an expression like `url()`). Emit `CALLS_ROUTE` + heuristic `DEPENDS_ON` on `api.get/post/put/delete/patch(...)` calls.
  2. **Canonicalize route path parameters:** Add `_normalize_route_path(path: str) -> str` that strips query strings (`?...`) and normalizes FastAPI/OpenAPI `{param}`, Express `:param`, and JS template `${expr}` path segments (when the template starts with `/` or `${base}/`) to a canonical `/{param}` matcher key so `/document_status/${fileName}` links cleanly to `/document_status/{file_name}`.
  3. **Support OpenAPI `__request(OpenAPI, { method, url })`:** In `_typescript()`, recognize `call_expression` where `function_name` ends with `request` / `__request` and an options object literal specifies static `method` and `url` strings (including `${...}` path params).

---

### Bug 2.2 — Env Helper Wrappers (`get_value_from_env`) & Pydantic `BaseSettings` Missed
- **File:** `src/blastradius/advanced.py` (add `_env_wrappers_and_settings`)
- **Symptom:**
  - In `llm-graph-builder`, `TRACK_USER_USAGE` is read in **5 backend files** (`score.py`, `src/main.py`, `src/communities.py`, `src/QA_integration.py`, `src/shared/common_fn.py`), **but only `score.py` is linked** because the other 4 call `get_value_from_env("TRACK_USER_USAGE", ...)` (`common_fn.py:717`).
  - In `fastapi-fullstack`, `build_demos.py:36` configures `"env": "POSTGRES_SERVER"`, which is missed because `backend/app/core/config.py` reads it via `class Settings(BaseSettings): POSTGRES_SERVER: str`—causing `scenarios()` to fall back alphabetically to `EnvVar:ADMINER_DESIGN` (0 readers).
- **Fix:**
  1. **1-hop Python env-getter wrapper propagation:** In `advanced.py`, identify any Python function `def f(first_arg, ...)` whose body passes `first_arg` directly to `os.getenv(first_arg)` or `os.environ.get(first_arg)` / `os.environ[first_arg]`. Using `_resolve_symbol`, treat static calls `f("LITERAL_KEY", ...)` across the repo as `READS_ENV` on `"LITERAL_KEY"` (`resolution="env-helper"`).
  2. **Pydantic `BaseSettings` fields:** If a Python `ClassDef` inherits from `BaseSettings` (`pydantic_settings` / `pydantic`), emit `READS_ENV` (`resolution="pydantic-settings"`) for upper-snake-case `ast.AnnAssign` class fields (`POSTGRES_SERVER: str`) or `Field(validation_alias=...)`.

---

## Phase 3: Demo Dataset Build Pipeline Bugs (`scripts/build_demos.py`)

### Bug 3.1 — Python <3.12 Runtime Caused `SyntaxError` on `fastapi-fullstack/backend/app/api/deps.py`
- **File:** `scripts/build_demos.py`
- **Symptom:**
  `fastapi-fullstack.seed.json` has warnings `'Python syntax error: backend/app/api/deps.py:36'` and `'Advanced Python parsing unavailable: backend/app/api/deps.py'`. `deps.py` uses Python 3.12 PEP 695 syntax, so running `build_demos.py` under Python 3.10/3.11 dropped `deps.py` (breaking route dependency chains) **and** forced `incomplete = True` in `supplychain.py:triage_cves` (`line 991`).
- **Fix:**
  Assert `sys.version_info >= (3, 12)` at the top of `scripts/build_demos.py` and run `uv run --python 3.12 --extra semantic python scripts/build_demos.py`.

### Bug 3.2 — 50-Commit Shallow Clones Starved `CO_CHANGED_WITH` ("Ghost Coupling")
- **File:** `scripts/build_demos.py:217`
- **Symptom:**
  `build_demos.py` runs `build_graph(..., max_commits=50)` against `--depth 50` shallow clones (`shallow: True` in all 3 seeds). As a result, **`opentelemetry-demo` has `0` `CO_CHANGED_WITH` edges** (Ghost Coupling tab is empty and the Ghost scenario is missing!), and `fastapi-fullstack` has only 4 Ghost edges (`pyproject.toml ↔ uv.lock`).
- **Fix:**
  Fetch `--depth 400` (or full unshallowed history) on the 3 local demo clones and raise `max_commits=50` → `max_commits=300` in `scripts/build_demos.py:217`. Because `compact()` already omits `Commit` and `Author` nodes from `.seed.json`, browser seed size stays `<2 MB` while Ghost Coupling populates cleanly across all 3 repos.

---

## Phase 4: Relate Engine Performance & Cypher Showcase Bugs

### Bug 4.1 — Full-Database Deserialization (`read_graph`) Inside Read-Only Search & MCP Calls
- **Files:** `src/blastradius/store.py:16–60`, `src/blastradius/search.py:121`, `src/blastradius/mcp_server.py:40, 66`
- **Symptom:**
  Every call to `search_code_graph()`, MCP `blast_radius()`, and MCP `triage_cves()` calls `read_graph(database)`, which runs `MATCH (n:Entity) RETURN ...` and `MATCH (s:Entity)-[r]->(t:Entity) RETURN ...`—loading **all 8,324 nodes (including 1,106 × 384-float embeddings) and 33,479 edges** into Python dicts and re-validating `Graph.from_dict()` just to read `metadata["embedding"]` or `warnings`. Worse, `search_code_graph()` starts measuring `engine_elapsed_ms` *after* `read_graph()`.
- **Fix:**
  1. Add `read_snapshot_info(connection_or_path) -> dict` in `store.py` that queries **only** `MATCH (s:BlastRadiusSnapshot {id: 'snapshot'}) RETURN s.schema_version AS version, s.metadata AS metadata, s.warnings AS warnings` (`<0.2 ms`).
  2. Use that single-connection metadata query inside `search_code_graph()` and `ImpactAnalyzer.impact()` (including its elapsed time in `engine_elapsed_ms`).

### Bug 4.2 — `Cypher` & `EXPLAIN` Tabs Show Dead-End Final BFS Iteration Instead of Root Query
- **Files:** `web/src/engine.ts:440–462` (`impact`), `516–520` (`cves`), and `pyproject.toml:11`
- **Symptom:**
  In `Engine.impact()`, `primary` is overwritten on every BFS iteration (`primary = this.run(...)`). When a 3-hop traversal finishes expanding at Hop 2, Iteration 3 runs against leaf nodes and returns `0 rows`—so clicking the **`Cypher`** or **`EXPLAIN`** tab displays a leaf-frontier query (`$frontier: ["File:backend/src/auth_middleware.py"]`) that doesn't even reference the selected entity! And `Engine.cves()` displays a generic edge-dump query instead of a reachability traversal.
- **Fix:**
  1. In `Engine.impact()`, keep `primary` anchored to a single idiomatic multi-hop Cypher path/reachability statement from `$roots` (or the initial root resolution/hop-1 query when later hops yield 0 new paths), while still preserving every executed hop query inside `Executed statements (trace)`.
  2. In `Engine.cves()` and `supplychain.py`, run Cypher endpoint/import frontier queries on Relate rather than dumping the entire graph's edges into JS/Python arrays.
  3. Relax `pyproject.toml:11` from `relate-db==1.0.1` to `relate-db>=1.0.1,<2` so Relate `1.0.2+` installs without conflict.

---

## Phase 5: Frontend Layout & Canvas Bugs (`web/src/`)

### Bug 5.1 — Left Rail Bottom Controls Clipped Behind Statusbar
- **File:** `web/src/styles.css:278–286` (`.rail`), `354–358` (`.rail-section`), `442–449` (`.rail-bottom`)
- **Symptom (visible in `docs/screenshots/studio-desktop.jpg`):**
  `"↑ Load your own graph"` is sliced in half at the bottom of `.rail`, and `"CLI & agent tools ↗"` is pushed below the fold on standard ~900px desktop viewports.
- **Fix:**
  Tighten vertical spacing in `.rail`:
  - `.rail`: `padding: 18px 15px 14px;`
  - `.rail-intro`: `margin: 8px 4px 14px;`
  - `.rail-section`: `margin-top: 16px; padding: 14px 4px 0;`
  - `.layer`: `min-height: 28px;`
  - `.rail-bottom`: `padding-top: 14px; padding-bottom: 4px; gap: 10px;`

### Bug 5.2 — Canvas Node Middle-Truncation, Pointer Hitbox Desync & Frozen Hover Glow
- **File:** `web/src/App.tsx:608–656` (`drawNode` & `pointerNode`)
- **Symptoms:**
  1. `name.length > 29` slices right through filenames (`backend/src/auth_middleware.py` → `backend/src/a…_middleware.py`).
  2. `pointerNode()` paints a fixed `Math.min(29, ...) * 7 + 35` × `32` hitbox regardless of zoom `scale`, whereas `drawNode()` scales font size dynamically and renders a `5px` dot when `scale < 0.65`—causing misaligned click/hover hitboxes when zoomed out or zoomed in.
  3. `Math.sin(Date.now() / 180)` in `drawNode()` freezes mid-pulse once `cooldownTicks={70}` halts `ForceGraph2D`'s render loop.
- **Fix:**
  1. Format file labels so the **basename is never truncated** (`auth_middleware.py`), compacting intermediate directories first (`backend/…/auth_middleware.py`) only when total length exceeds `36` chars.
  2. Store `node.__hitbox = [width, height]` inside `drawNode()` (for both pill mode and `scale < 0.65` dot mode) and use `node.__hitbox` inside `pointerNode()` for exact 1:1 hit testing.
  3. Use a steady `shadowBlur = 10` when `node.id === hovered` instead of `Date.now()`.

---

## Step-by-Step Verification Sequence

1. **Traversal & Parity (`queries.py`, `web/src/engine.ts`):** Fix Bug 1.1 → run `uv run pytest tests/test_store_queries.py` and `cd web && npm test`.
2. **Extractors (`indexer.py`, `advanced.py`):** Fix Bugs 1.2, 2.1, 2.2 → add unit tests in `tests/test_indexer.py` & `tests/test_advanced.py` → run `uv run pytest -q`.
3. **Engine Hot-Path & Cypher View (`store.py`, `search.py`, `mcp_server.py`, `web/src/engine.ts`, `pyproject.toml`):** Fix Bugs 4.1 & 4.2 → run `uv run pytest` and `cd web && npm test`.
4. **Rebuild Demo Snapshots (`scripts/build_demos.py` on Python 3.12 with `--depth 400`, `max_commits=300`):**
   Verify in `web/public/seeds/catalog.json` & `.seed.json`:
   - `llm-graph-builder`: `TRACK_USER_USAGE` hits all 5 backend readers and **excludes** `auth_middleware.py`; `Cross-language contract` links FastAPI ↔ React `frontend/src/API/Index.ts`.
   - `opentelemetry-demo`: `OWNS_FILE > 0` (no 589-file ambiguity warning) and `CO_CHANGED_WITH > 0`.
   - `fastapi-fullstack`: `0` Python syntax errors on `deps.py`, `EnvVar:POSTGRES_SERVER` active, and `CALLS_ROUTE > 0` across the OpenAPI client.
5. **Frontend Polish (`web/src/styles.css`, `web/src/App.tsx`):** Fix Bugs 5.1 & 5.2 → run `cd web && npm run format:check && npm test && npm run build`.
