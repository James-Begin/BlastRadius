# Platform validation

For the November 15 follow-up, current datasets, 264-test backend suite and
large-repository/browser integration findings, see [QA_STRESS_REPORT.md](QA_STRESS_REPORT.md).
The measurements below remain the historical November 14 milestone.

Observed November 14, 2026, on macOS ARM64. This report covers the v0.2 platform
milestone. [BACKEND_VALIDATION.md](BACKEND_VALIDATION.md) remains the historical
November 13 v0.1 baseline; its remaining-feature list is superseded by current code.

## Completed observations

| Area | Observed result |
| --- | --- |
| Supply-chain regression suite | 24 offline tests passed |
| Pinned demo regression suite | 16 tests passed, including compaction fallback coverage |
| Ruff lint and formatting | Passed for 33 Python files |
| Python 3.10 local full suite | 236 passed; three opt-in native-host tests skipped |
| Python 3.12 local full suite with signed Relate/first-party tools | 239 passed |
| Python 3.13 local full suite | 236 passed; three opt-in native-host tests skipped |
| Installed v0.2.0 wheel | Smoke passed outside the checkout; wheel rebuilt after final history sanitization |
| WASM engine regression suite | 10 passed, including all three native/browser parity checks and optional-metadata seed import |
| Studio build and formatting | Strict TypeScript, Vite production build and Prettier passed |
| Actual browser checks | All four modes, search, repository switches, query/EXPLAIN, operator tree, positive/negative imports, focus recovery and responsive layouts passed |
| Live OSV smoke | `lodash@4.17.20`: one package query, four full advisory records, five HTTP requests; valid severity data and no warnings |
| Full real indexing | LLM Graph Builder completed with history, packages, OSV and 384-dimensional local embeddings; native and seed export succeeded |
| Real retrieval smoke | `token quota reset` returned both native full-text and vector reasons from the saved LLM Graph Builder store |
| Synthetic CLI smoke | Saved pricing graph returned four affected files with evidence and a suggested test |
| Native artifact bounds | All three real `.rl` stores are below 100 MB |
| Browser artifact bounds | All three real JSON seeds are strictly below 2,000,000 bytes |

Local observations are listed above. The [Linux release workflow](https://github.com/James-Begin/BlastRadius/actions/runs/43652971981)
passed all six jobs for engineering commit `97847be86316240fb0bb699392f4edf7216cdd2b`: Python 3.10/3.12/3.13,
installed-wheel packaging, the real signed native extension and the studio. The installed-wheel
smoke exercised index, both impact roots, search, advisory triage, identical JSON
export and MCP help outside the source checkout. Browser review covered widths
1440px, 390px and 858px; no horizontal page overflow was observed.
The successful workflow includes actual npm/WASM tests and a production build;
it does not substitute for the manual browser observations.

## Saved real datasets

| Dataset / pinned revision | Native bytes | Browser bytes | Files retained | Advisory findings |
| --- | ---: | ---: | ---: | --- |
| LLM Graph Builder / `a728de68d8c75720081816d47b5900a84d93fdcf` | 23,814,144 | 1,926,350 | 279 | 10 reachable, 15 unknown |
| OpenTelemetry / `b825c7c257268081dcfeff52d0f053fce1ef2561` | 45,195,264 | 1,190,057 | 589 | 14 unknown |
| FastAPI full stack / `aabb90126964a164e02aff39e7c385bb0598236d` | 17,420,288 | 1,356,420 | 238 | 1 unknown |

Full native graphs contain 1,595 nodes / 5,748 relationships (LLM Graph Builder),
8,324 / 33,479 (OpenTelemetry), and 1,225 / 2,930 (FastAPI full stack). All three
use a 50-commit shallow history window. Python/JS/TS have the strongest source
parsing coverage; polyglot protocol references do not imply full-language analysis.

Exact metadata is in [the catalog](../web/public/seeds/catalog.json). Every browser
node and relationship is backed by the matching native snapshot. All indexed files,
vulnerability entities and `AFFECTS` evidence are retained. Tests confirm the same
advisory findings and states in native and browser graphs. A single advisory may
affect several package installations, so finding counts can exceed advisory-node counts.

Browser coverage is explicit. All seeds omit historical author/commit nodes and
sample semantic vectors; symbol pruning varies by dataset. OpenTelemetry's browser
inventory retains direct imports and every dependency path to an advisory target,
global environment keys and service variants of the featured key. Broad service
ownership and duplicate relationship witnesses remain in its native store. None of
these reductions changes the tested advisory findings. See each seed's
`metadata.browser_coverage` and warnings for exact omissions.

## What the regressions exercise

Supply-chain tests cover npm lockfile versions and nested/workspace resolution,
Python pins and `uv.lock`, per-directory package scope, local module shadowing,
type-only imports, deterministic re-enrichment, credential omission, OSV id hydration,
per-query pagination, cache corruption, invalid severity, withdrawn records, malformed
responses, request bounds, failed rescans, CVSS and triage proof paths. Native schema
round trips and shared CLI/MCP/extension integration are covered by the broader suite.

Demo tests verify pinned revisions, repository/source metadata, upstream licenses,
size bounds, portable graph validity, native-subset exports, all source files,
scenario targets, actual semantic-vector coverage and advisory-state parity. Ghost
warning evidence also carries actual bounded author overlap and up to three
sanitized commit subjects. Browser review verified a real 40% overlap example and
three commit examples; missing history detail stays explicitly unavailable.

Default tests inject OSV transports and embedding models rather than using the
network. Read-only semantic search accepts cached query vectors or a local cached
model only; it never downloads a model. Model downloads are confined to explicit
embedding indexing. The live smoke observations above were separate opt-in runs. Model download,
cache hits, startup and file loading are not database query benchmarks. No claim of
sub-millisecond end-to-end analysis, a fixed CVE-noise reduction, or complete runtime
coverage follows from these observations.

## Publication and remaining presentation work

[BlastRadius Studio](https://blastradius-studio-jbegin.lovely-vine-4439.chatgpt.site) was published successfully as Site version 1
from source commit `4329c4a09517e360328a97fb7dec1888914fc9a9`. Access remains owner-only,
with no invited viewers or groups. The browser reached the ChatGPT sign-in gate;
production app interactions could not be tested in that signed-out session. The
same production assets passed the local browser review.

[Desktop capture](screenshots/studio-desktop.jpg), [mobile capture](screenshots/studio-mobile.jpg)
and [858px capture](screenshots/studio-858.jpg) record the reviewed local build.
The independent finish review cleared its identified layout fixes; the reviewer
authored QueryView, which was integrated and browser-verified by the primary agent.

A walkthrough script and submission draft are prepared. A recorded video,
judge-accessible sharing and the final hackathon submission remain unfinished.

## Hackathon source recheck

Read-only check on November 14, 2026: the official event page lists a deadline of
**December 11, 2026, 6:00 PM PST**, equivalent to **9:00 PM in Toronto**. It requests a
public GitHub repository with the `relate` topic, setup instructions, a persistent
store and a short demonstration. [Official event page](https://relate.devpost.com/)

The rules, updated November 13, require new work begun within the contest period,
significant AI-use disclosure and a public repository; they permit a video up to two
minutes or a working-demo link. The page's weighted rubric differs from the rules'
equally weighted criteria, so the planning bundle's score assumptions should not be
presented as settled. No registration, eligibility assertion, repository visibility
change or submission was performed by this check. [Official rules](https://relate.devpost.com/rules)
