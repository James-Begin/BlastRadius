# Backend validation

Validated November 13, 2026 (America/Toronto) for the v0.1.0 analysis core and CLI.
Frontend work remains deferred. This report covers implemented behavior; remaining
backend features are listed at the end.

## Local release checks

| Check | Result |
| --- | --- |
| Python 3.10.21, macOS ARM64 | 128 tests passed |
| Python 3.12.14, macOS ARM64 | 128 tests passed |
| Python 3.13.15, macOS ARM64 | 128 tests passed |
| Ruff lint and format checks | Passed |
| Source distribution and wheel build | Passed |
| Wheel installed in a clean environment, outside the source checkout | Passed |
| Committed native demo, JSON seed and current source fixture agree | Passed |

CI enforces the same test matrix on Linux. A separate packaging job installs the
wheel into a fresh environment and runs the documented CLI workflow outside the
checkout. The committed `.rl` demo is read by the test suite, exercising native
artifact portability as well as creation of new stores.

## Verified functionality

- **Extraction:** Python and JavaScript/TypeScript symbols, supported local imports,
  route declarations, static HTTP requests and environment key reads/declarations.
  Regression cases include package initializers, source layouts, ambiguous imports,
  keyword arguments, dynamic methods/prefixes, request option ordering and spreads,
  external origins, environment assignments/deletes, and credentials/value omission.
- **File handling:** nested ignore rules, malformed ignore rules, generated trees,
  symlinks, nonregular files, oversized files and parser failures.
- **Graph integrity:** canonical identifiers, duplicate suppression, seed version/type
  validation, storage-compatible properties and revalidation after public model mutation.
- **Persistence:** actual Relate transactions, native/JSON round trips, deterministic
  exports, atomic failure recovery, preservation of unrelated/source files, and refusal
  of Git metadata or symbolic-link output destinations.
- **Impact logic:** reverse dependency direction, transitive paths, mixed entity roots,
  shortest deterministic evidence, alias deduplication, depth/cycle/result bounds,
  test suggestions, unsupported roots and separate historical warnings.
- **Git logic:** staged and unstaged changes, canceling edits, renames, older comparison
  bases, repository identity, stale indexes, NUL-delimited unusual filenames, merge/noisy
  commit exclusion, directional confidence, Jaccard evidence, bounded/shallow coverage
  and replacement of stale associations on history recomputation.
- **CLI:** `index`, `impact`, `search`, `audit` and `export`, JSON/text output, actionable
  errors, and a subprocess lifecycle that combines extraction, real history, native
  persistence, impact, audit, historical warnings and export.

The clean-wheel check confirmed that imports came from `site-packages`. The checkout
fixture produced 16 entities and 24 relationships, four pricing dependents, six
environment-associated files, an identical native-to-JSON export, and refusal of a
source-file overwrite attempt.

## Real repository check

Analyzed [neo4j-labs/llm-graph-builder at a728de6](https://github.com/neo4j-labs/llm-graph-builder/tree/a728de68d8c75720081816d47b5900a84d93fdcf)
using its available 50-commit shallow history:

| Result | Count |
| --- | --- |
| Indexed files | 279 |
| Symbols | 893 |
| Environment keys | 81 |
| Endpoint entities | 34 |
| Total entities | 1,287 |
| Static relationships | 2,325 |
| Relationships including historical associations | 2,523 |
| History commits examined / retained after noise filtering | 50 / 41 |

Indexing, search, impact and native-to-JSON export completed successfully. Exported
JSON matched the initial seed. `TRACK_USER_USAGE` reached `backend/example.env`,
`backend/score.py`, `backend/src/auth_middleware.py`, and the daily/monthly token-reset
jobs.

Coverage warnings reported three partially parsed upstream TSX files, one oversized
CSV, an unresolved external HTTP origin, unscoped environment matches, shallow Git
history and nine commits exceeding the 50-file noise bound. These remain visible
coverage limits in the output.

## Remaining backend scope

The implemented core uses file-level impact. HTTP method/path and environment-key
matches carry heuristic confidence without service ownership resolution. Mounted
routers, custom import paths, lexical rebinding, computed URLs and configured axios
base URLs can leave gaps. Audit uses the saved graph and tracked files. Git history
uses current paths and the sampled available window.

MCP adapters, the native Relate extension, service-aware resolution, SQL/protobuf
contracts, package/OSV analysis and embedding/hybrid search remain roadmap features.
They are outside this validation claim. See [the roadmap](ROADMAP.md).
