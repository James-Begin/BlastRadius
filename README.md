# BlastRadius

Explain how a repository change can cross imports, HTTP calls, configuration, SQL
and Protobuf boundaries. BlastRadius stores the evidence in an embedded **Relate**
graph and exposes it through a CLI, four read-only MCP tools and a native Relate
command extension.

The v0.2.0 platform includes package/advisory analysis, local semantic search, three
pinned real-world datasets and a working React/WASM studio in `web/`. Local backend
and browser checks are recorded in [platform validation](docs/PLATFORM_VALIDATION.md)
and the [large-repository and integration QA report](docs/QA_STRESS_REPORT.md).
The latest [technical bugfix validation](docs/TECHNICAL_BUGFIX_VALIDATION.md) covers
the uploaded audit plan and rebuilt snapshots.
Run the [studio locally](#browser-studio-and-development) without a sign-in.

## First result

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/). No API key, database server
or Relate CLI is needed for the Python CLI.

```sh
git clone https://github.com/James-Begin/BlastRadius.git
cd BlastRadius
uv sync --frozen

uv run blast-radius impact api/pricing.py --db demos/checkout.rl --hops 3
uv run blast-radius impact EnvVar:CHECKOUT_ENABLED --db demos/checkout.rl
uv run blast-radius search checkout --db demos/checkout.rl --no-semantic
```

The included synthetic fixture produces four pricing dependents: `api/main.py`,
`tests/test_checkout.py`, `web/checkout.ts` and `web/app.ts`. Results include the
shortest discovered evidence path, source locations, affected tests, coverage
warnings and measured database query time. Query timing excludes process startup,
indexing and model loading.

Try a saved real-world graph immediately:

```sh
uv run blast-radius impact TRACK_USER_USAGE --db demos/llm-graph-builder.rl
uv run blast-radius search 'token quota reset' --db demos/llm-graph-builder.rl --json
uv run blast-radius cves --db demos/llm-graph-builder.rl --json
```

The supplied semantic preset already has a query vector. Arbitrary semantic queries
use a cached local model only and never download one. If that model is unavailable,
search retains exact/full-text results and reports the missing semantic coverage.
Use `--no-semantic` for exact/full-text-only search.

## Index your repository

```sh
# Local extraction, package inventory and bounded Git history; no advisory requests.
uv run blast-radius index /absolute/path/to/repo \
  --db .blastradius/project.rl --seed .blastradius/project.seed.json

uv run blast-radius impact src/api.py --hops 3
uv run blast-radius impact 'Endpoint:POST /checkout' --json
uv run blast-radius impact src/api.py --hops 5 --max-results 2000 --json
uv run blast-radius audit /absolute/path/to/repo --base HEAD --json
uv run blast-radius export .blastradius/export.seed.json
```

`--db` defaults to `.blastradius/project.rl` in the current working directory.
Indexing replaces an existing BlastRadius snapshot atomically. It preserves
unrelated databases and source files. Existing seed destinations must be valid
BlastRadius seeds; Git metadata and symbolic-link outputs are refused.

Enable live advisory lookup and CPU embeddings explicitly:

```sh
uv sync --frozen --extra semantic
uv run blast-radius index /absolute/path/to/repo \
  --db .blastradius/project.rl --seed .blastradius/project.seed.json \
  --scan-osv --embeddings --max-commits 200
uv run blast-radius search 'HTTP request handling' --json
uv run blast-radius cves --json
```

`--scan-osv` sends pinned package names, ecosystems and versions to OSV.dev. It
fetches full advisory records after batch lookup, handles pagination and caches
responses for one hour. Failures, unresolved versions and bounds remain visible.
`--embeddings` uses `BAAI/bge-small-en-v1.5`, a 384-dimensional local model; its first
indexing use can download model files. Index caches default to `.blastradius/` and
can be relocated with `--cache-dir`. Read-only search does not download model files;
it uses cached presets or a locally cached model. No hosted embedding API is used.

The audit unions staged and unstaged tracked changes, including changes that cancel
in a base-to-working-tree diff and both paths of a rename. It uses the saved graph;
re-index after changing dependencies. Untracked files are outside the audit. Missing
indexed files, stale commits, shallow history and repository identity limits are
reported; known repository mismatches are rejected.

## Connected evidence

| Area | Implemented support |
| --- | --- |
| Code | Python AST and JS/TS Tree-sitter symbols/imports; conservative statically resolved call relationships |
| HTTP and configuration | Axios instances/imports, parameterized URLs and generated SDK defaults; mounted FastAPI/Flask routes; Compose ownership; dotenv, Python env helpers and Pydantic settings |
| Contracts | SQL/SQLModel/Alembic table evidence; literal Compose PostgreSQL/MySQL/MariaDB URL scoping; Protobuf generated references in Python, JS/TS, Go, Java and C# |
| Packages | npm manifests and package-lock v1/v2/v3, pinned requirements, registry packages and dependency edges from `uv.lock` |
| Advisories | OSV batch lookup plus full records, CVSS 2/3/4, fixed versions and actual endpoint/import/package proof paths |
| History | Commit/file provenance, hashed author identities and directional co-change warnings separate from dependencies |
| Retrieval | Native exact-id, full-text and available vector rankings, combined with reciprocal rank fusion |
| Interfaces | CLI `index`, `impact`, `search`, `audit`, `cves`, `export`; MCP; native Relate command extension |

The source reader respects nested `.gitignore` rules and skips symlinks, nonregular
files, binaries, common vendor/build trees and files larger than 1 MB. It does not
execute the indexed application. Source bodies, environment values and author
emails are omitted; the graph still exposes source paths, symbols, endpoints,
environment **key names**, package inventory and repository history.

Impact follows consumer-to-provider `File → DEPENDS_ON → File` edges in reverse.
It has cycle detection, deterministic shortest evidence, 1–8 dependency hops and a
500-file default result cap. The CLI's `impact` and `audit` commands accept
`--max-results` to raise this bound for native analysis. Services, contracts, packages and advisories can also seed an
impact query. Symbol roots begin with their declaring file; available call edges do
not make this whole-program runtime analysis.

Co-change requires at least three shared commits and directional confidence
`shared / source_changes >= 0.5` in the sampled history. The default is 200 non-merge
commits. Changesets over 50 files are excluded from both numerator and denominator;
static connectivity excludes explainable pairs. Warnings include bounded author
overlap and up to three sanitized commit subjects when available. Missing detail
remains explicit. History warnings never expand the proven dependency graph.

An advisory is `reachable` when a supported static endpoint/import/package path is
observed. `unknown` retains incomplete coverage; `not_observed` means no supported
path was found. **Reachable does not prove exploitability, and an absent path does
not establish safety.** Dynamic dispatch/imports/URLs, custom import resolution,
ambiguous service ownership and SQL identity, unsupported package formats and
unsupported language behavior can leave gaps. Ambiguous matches are reported
instead of choosing a provider silently.

## How Relate is used

Native analysis supports `relate-db>=1.0.1,<2` **in-process** (validated with 1.0.1),
with one persistent `.rl` file per snapshot. This mode gives the CLI and agents a reproducible graph without a
server. Python creates parameterized Cypher imports, constraints, full-text indexes
and a vector index when vectors exist; analysis opens read-only connections. See the
[official Python API](https://relatedb.ai/docs/reference/api/python/).

The graph models `Service`, `File`, `Symbol`, `Endpoint`, `EnvVar`, `Contract`,
`Package`, `Vulnerability`, `Commit` and `Author`. Every node also has `:Entity` and
a canonical id. Source paths are repository-relative, and relationships retain
provenance. [schema.cypher](schema.cypher) documents the shared indexes. Versioned
JSON seeds contain `schema_version`, `metadata`, `nodes`, `edges` and `warnings`.
They hydrate an in-memory WASM graph; native `.rl` files are not opened by WASM.

Three pinned real-world snapshots are committed:

| Repository | Revision | Native store | Browser seed | Saved advisory findings |
| --- | --- | ---: | ---: | --- |
| [LLM Graph Builder](https://github.com/neo4j-labs/llm-graph-builder/tree/a728de68d8c75720081816d47b5900a84d93fdcf) | `a728de6` | 25.14 MB | 1.84 MB | 22 reachable, 3 unknown |
| [OpenTelemetry demo](https://github.com/open-telemetry/opentelemetry-demo/tree/b825c7c257268081dcfeff52d0f053fce1ef2561) | `b825c7c` | 36.08 MB | 1.67 MB | 14 unknown |
| [FastAPI full stack](https://github.com/fastapi/full-stack-fastapi-template/tree/aabb90126964a164e02aff39e7c385bb0598236d) | `aabb901` | 18.78 MB | 1.80 MB | 1 reachable |

Sizes are decimal, rounded; exact bytes and provenance are in
[the catalog](web/public/seeds/catalog.json). Native stores are in `demos/`, browser
seeds in `web/public/seeds/`, and upstream licenses in `demos/licenses/`. Advisory
counts describe the saved scan, not a current security assessment.

Browser seeds preserve all indexed files and advisory findings while compacting
symbols, vectors and history. OpenTelemetry also uses an explicitly curated package
and environment scope; its native store retains the full inventory.
`metadata.browser_coverage` and warnings state every omission. Tests verify browser
nodes/edges come from the native graph and that advisory findings retain their states.
Rebuild with `uv run --python 3.14 --extra semantic python scripts/build_demos.py`.
The pinned FastAPI source requires Python 3.14 parsing; the CLI still supports Python
3.10+. Fetch enough history in the pinned local clones: 300 non-merge commits for
LLM Graph Builder and FastAPI, 1,000 for OpenTelemetry. The builder checks availability.
`--reuse-native` only recompacts matching native snapshots. The compact seeds retain
34, 305 and 103 real ghost-coupling edges respectively, along with service ownership.

## MCP and native extension

Start the agent server against one existing snapshot and one allowed repository:

```sh
uv run blast-radius-mcp \
  --db /absolute/path/to/project.rl --repo /absolute/path/to/source
```

It serves `blast_radius(entity, hops=3)`, `audit_git_diff(repo_dir, base="HEAD")`,
`triage_cves()` and `search_code_graph(query, limit=25)` over stdio. Tools do not
modify source or the saved database. Connections are scoped to individual calls;
the audit rejects paths outside its configured root. Search uses cached vectors or a
locally cached model without downloading files.
[.mcp.json.example](.mcp.json.example) is inactive until its absolute paths
are replaced and it is added to your client's configuration.

The native `relate run blast-radius` extension imports through Relate's host-owned
MCP tools in one transaction and requires a fresh store. See
[the integration guide](docs/EXTENSION.md) for the signed CLI downloader, isolated
extension installation and real protocol checks.

After provisioning the signed first-party Git extension as described there, the
Python CLI can compose it explicitly:

```sh
uv run blast-radius index /absolute/path/to/repo --db .blastradius/with-git.rl \
  --first-party-git --relate-binary "$PWD/.tools/relate-v1.0.1/relate" \
  --relate-config "$PWD/.blastradius/relate-config"
```

This runs `git-to-graph` in a separate temporary store, normalizes only indexed file
paths and imports raw Git evidence. It installs nothing implicitly. Raw `CO_CHANGED`
counts remain distinct from confidence-filtered `CO_CHANGED_WITH` warnings.

## Browser studio and development

The studio source uses React, TypeScript, a dedicated Relate WASM worker and compact
seeds. It provides repository/scenario selection, impact/ghost/advisory/diff modes,
an evidence inspector, seed import and a Cypher/EXPLAIN drawer. Local checks cover
all modes, imports, keyboard focus recovery and responsive layouts. Deployment and
remote CI status remain separate in [platform validation](docs/PLATFORM_VALIDATION.md).

Use Node 22.18+ for the Vite build and the test runner's TypeScript stripping:

```sh
cd web
npm ci
npm test
npm run build
npm run dev
```

The development server binds to `127.0.0.1`; use the URL Vite prints. For Python:

```sh
uv sync --frozen
uv run pytest -q
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
```

Browser imports are bounded to 8 MB, 15,000 nodes and 100,000 relationships.
Impact previews show at most 500 affected files by default; the canvas and custom
query output have separate visible limits. Use native stores for a full large
repository. QA indexed all 20,488 supported files in a pinned VS Code checkout
into 236,581 nodes and 897,554 relationships, then exercised an explicitly reduced
browser slice. See [the latest validation](docs/TECHNICAL_BUGFIX_VALIDATION.md) for measurements,
cross-language acceptance cases and remaining coverage limits.

Default tests are offline after dependency installation. Opt-in tests using a real
Relate CLI or first-party extension require their pre-provisioned tools. CI defines
Python 3.10/3.12/3.13 and clean-wheel checks; current observed results are in
[platform validation](docs/PLATFORM_VALIDATION.md). The earlier
[backend report](docs/BACKEND_VALIDATION.md) is a historical v0.1 baseline.
See the [roadmap](docs/ROADMAP.md), [two-minute walkthrough script](docs/DEMO_WALKTHROUGH.md)
and [submission draft](docs/SUBMISSION_DRAFT.md).

## AI tools disclosure

OpenAI Codex, including parallel implementation and review agents, assisted with
code, tests, documentation and interface development. Relate APIs were checked
against official documentation and exercised locally. The optional embedding model,
OSV advisory data, upstream demo repositories and dependency packages are third-party
components; their provenance is retained in metadata and linked documentation.
The original research bundle in `docs/plan/` and the root ZIP remains planning
material where it differs from implemented behavior or current official sources.
