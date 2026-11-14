# BlastRadius

Explain how a repository change can reach code across imports, HTTP calls and
environment configuration. BlastRadius builds a local property graph, runs impact
queries through **Relate**, and returns dependency paths with file-and-line evidence.

**Status:** working CLI foundation. The browser studio, MCP server and native Relate
command extension are upcoming milestones. This is static analysis: results identify
potential impact, with coverage limits described below.

## Try the bundled demo

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/). The project pins Python 3.12
for development. No API keys, hosted database, or Relate CLI installation are needed.

```sh
git clone https://github.com/James-Begin/BlastRadius.git
cd BlastRadius
uv sync --frozen

# Use the committed native graph immediately.
uv run blast-radius impact api/pricing.py --db demos/checkout.rl --hops 3
uv run blast-radius impact CHECKOUT_ENABLED --db demos/checkout.rl
uv run blast-radius search checkout --db demos/checkout.rl

# Rebuild both formats from the included source fixture.
uv run blast-radius index examples/checkout \
  --db demos/checkout.rl --seed demos/checkout.seed.json --no-history
```

Changing `api/pricing.py` identifies four potentially affected files:

```text
api/pricing.py
  ← api/main.py                 Python import
      ← web/checkout.ts         POST /checkout
          ← web/app.ts          TypeScript import
      ← tests/test_checkout.py  Python import
```

Each result includes its shortest discovered evidence path and the originating
line numbers. The CLI also suggests affected test files and reports measured Relate
query time. That timing covers the database statements, excluding startup and indexing.

The fixture is synthetic, small and checked in. It is source material for the
indexer, rather than a deployable checkout application. No findings or performance
claims from real-world repositories are implied.

## Analyze a local repository

```sh
uv run blast-radius index /path/to/repo \
  --db .blastradius/project.rl --seed .blastradius/project.seed.json

uv run blast-radius search checkout
uv run blast-radius impact src/api.py --hops 3
uv run blast-radius impact 'Endpoint:POST /checkout' --json

# After editing tracked files, analyze staged and unstaged changes against HEAD.
uv run blast-radius audit /path/to/repo --base HEAD --json

uv run blast-radius export .blastradius/export.seed.json
```

`--db` defaults to `.blastradius/project.rl` under the current working directory.
Indexing rebuilds a BlastRadius store atomically. It refuses to replace an unrelated
Relate store. Seed/export destinations may replace existing valid BlastRadius seeds;
other existing files are preserved. Generated artifacts cannot target Git metadata
or symbolic links. Use exact entity ids when a short name matches multiple entities.

The audit uses the saved index and tracked Git changes. Re-index when imports,
routes or other dependency declarations change. Deleted, unsupported or ignored files
can be absent from the index; the audit reports those changes as incomplete coverage.
Untracked files are outside the diff audit. Known repository identity mismatches are
rejected; missing identity or shallow-history limitations produce warnings.

## What is implemented

| Surface | Current support |
| --- | --- |
| Python | AST functions/classes, local imports, common FastAPI/Flask route decorators, literal `requests`/`httpx` calls and `os` environment reads |
| TypeScript / JavaScript | Tree-sitter symbols, relative imports/re-exports, literal `fetch`/`axios` calls and `process.env` / `import.meta.env` reads |
| Configuration | dotenv key declarations and Docker Compose environment mappings/lists; values are omitted |
| HTTP links | Exact static method/path matches to a single local provider; ambiguous providers are reported |
| Temporal evidence | Git co-change associations between files with no static dependency connection |
| Storage | Native `.rl` store, versioned JSON seed, stable ids and relationship evidence |
| CLI | `index`, `impact`, `search`, `audit`, `export`, and machine-readable `--json` results |

The indexer reads files without importing or executing repository code. It respects
nested `.gitignore` rules, skips symlinks, common generated/vendor directories,
binaries and files larger than 1 MB. Syntax and read failures produce warnings.
Unreadable or invalid ignore rules skip their subtree. Nonregular files are skipped.
No source bodies or environment values are exported. The graph still contains
repository structure, symbol names, endpoint paths and environment **key names**;
review those before sharing a seed.

### Impact and co-change semantics

`File → DEPENDS_ON → File` points from a consumer to its provider. Imports, resolved
HTTP requests and environment declaration matches contribute distinct evidence.
Impact traversal follows these edges in reverse, with a depth bound of 1–8 hops,
cycle detection, and a 500-file result cap. Environment and endpoint targets start
with their directly associated files. Symbol targets analyze their declaring file;
this milestone does not claim function-level call precision.

Environment keys are matched across the repository and HTTP routes currently lack
service/host resolution. These edges carry heuristic confidence and emit coverage
warnings. Dynamic URLs, templated routes, router mounting, TypeScript aliases,
Python custom import paths, reflection and runtime dispatch can leave gaps. Absolute
HTTP destinations are not inferred to be local providers. Missing paths never
establish that a change is safe.
Axios `baseURL` and unknown request configurations remain unresolved and produce
coverage warnings rather than guessed local dependencies.

Git analysis scans at most 200 non-merge commits by default (`--max-commits` to change
the bound). Commits touching more than 50 files are excluded from the numerator and
denominator. A directional warning `A → B` requires at least three shared commits
and `shared / commits_touching_A >= 0.5`. It includes Jaccard similarity and a sample
commit SHA. Pairs connected by any undirected static dependency path are excluded.
These associations appear as **historical warnings**, and do not expand the impact
graph. Use `--no-history` to skip this pass.
History metadata reports the scanned window, large-commit exclusions and shallow
repository coverage. Confidence describes that available window. Re-running history
analysis replaces its previous associations.

## Graph contract

All indexed nodes have `:Entity`, a typed label and a canonical `id`:

```text
File:api/main.py
Symbol:api/main.py:checkout:13
EnvVar:CHECKOUT_ENABLED
Endpoint:POST /checkout
```

The portable seed has `schema_version`, `metadata`, `nodes`, `edges` and `warnings`.
Every edge refers to stable source/target ids and carries its own evidence. Source
paths are repository-relative. The store also includes snapshot metadata; consumers
should filter on `:Entity` when querying the code graph.
Node/edge properties support finite scalar values and homogeneous scalar lists.
Null, nested and out-of-range properties are rejected before persistence so native
storage and JSON export agree. Metadata supports finite JSON values.

```cypher
MATCH (consumer:File)-[r:DEPENDS_ON]->(provider:File)
WHERE provider.path = $path
RETURN consumer.path, r.kind, r.file, r.line, r.evidence
```

The native integration uses the published `relate-db==1.0.1` package. Python opens
the graph in-process with `relate.connect`, using named parameters and read-only
connections for analysis. See the [official Python API](https://relatedb.ai/docs/reference/api/python/).
The JSON seed is intended for future WASM hydration; it is an application format,
not a browser-readable `.rl` file.

## Development

```sh
uv sync --frozen
uv run pytest -q
uv run ruff check src tests
uv run ruff format --check src tests
```

Tests exercise extractors, secret-value omission, import/HTTP/config linking,
determinism, Git histories, real native Relate persistence and impact queries, and
CLI workflows. No network or hosted services are needed after dependency installation.
CI runs the suite on Linux with Python 3.10, 3.12 and 3.13, plus an installed-wheel
smoke test outside the source checkout. See [backend validation](docs/BACKEND_VALIDATION.md)
for the tested behavior and remaining scope.

See [the roadmap](docs/ROADMAP.md) for the next milestones and
[the original project plan](docs/plan/00_README_OVERVIEW.md) for the research brief.
The root ZIP is retained unchanged. Event details, prior-art comparisons and performance
estimates in that research are unverified planning material.

## AI tools disclosure

The initial implementation, documentation and tests were developed with OpenAI
Codex, including parallel coding and review agents. Dependency APIs were checked
against official Relate documentation and exercised locally. This disclosure should
be updated as additional tools or contributions are used.
