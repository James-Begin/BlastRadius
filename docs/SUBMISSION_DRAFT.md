# BlastRadius — submission draft

**Draft only.** This document has not been submitted. Local release checks and Linux CI passed. The current QA build runs on localhost; an earlier studio build has an owner-only deployment.
Judge-accessible sharing and the final submission remain pending. Dataset measurements below describe the committed pinned snapshots.

## Title and tagline

**Title:** BlastRadius

**Tagline:** Follow a repository change across code, configuration and contracts,
then give developers and coding agents the evidence.

## Inspiration and problem

A change can travel through an environment key, an HTTP route, a database table or
a generated protocol client. Files can also change together repeatedly without an
obvious static connection. A reviewer or coding agent needs to understand those
relationships before choosing companion changes and tests.

BlastRadius turns the question “what could this change affect?” into inspectable
paths through a local graph. It keeps observed dependencies, historical associations
and incomplete coverage distinct so a useful warning does not become a false claim
of certainty.

## What we built

BlastRadius indexes source repositories without executing their applications. It
connects supported Python and JavaScript/TypeScript imports and calls with HTTP,
Compose/configuration, SQL and Protobuf evidence. Package manifests and lockfiles
supply dependency relationships; an explicit OSV scan adds full advisory records,
severity and fixed-version evidence.

The project provides:

- A CLI for indexing, impact analysis, hybrid search, tracked-diff auditing, advisory
  triage and portable export.
- Four read-only MCP tools that expose the saved graph to a coding agent, with audit
  access restricted to one configured repository.
- A native Relate command extension that imports through the host's MCP tools in one
  transaction, plus optional composition with Relate's first-party Git extension.
- A React studio with Relate WASM in a dedicated worker, a graph workspace, evidence
  inspector, search, four analysis modes and editable Cypher/EXPLAIN details.
- Persistent native graphs and compact browser seeds derived from three real
  repositories at pinned revisions, with provenance and upstream licenses.

## How Relate powers it

Relate is the embedded graph engine, rather than a hosted service behind the UI.
The Python pipeline writes a persistent `.rl` snapshot containing files, symbols,
services, endpoints, environment keys, contracts, packages, advisories and history.
Named-parameter Cypher imports create canonical identities and relationships with
source evidence. Native full-text and optional vector indexes support retrieval;
impact queries follow explicit dependency direction and return bounded evidence
paths.

The browser hydrates a versioned JSON seed into an in-memory Relate WASM instance.
Native `.rl` files and browser seeds are separate formats. The studio exposes the
actual query, engine-reported timing and EXPLAIN information so users can inspect
what produced an answer. Compact browser coverage is disclosed; native snapshots
retain the full indexed graph.

Git co-change remains a historical signal, separate from static dependencies, with
bounded author-overlap evidence and sanitized example commit subjects.
Advisory triage follows observed endpoint, file-import and package-dependency paths.
A reachable path is evidence of potential exposure, not proof of exploitability.
Missing paths do not prove safety.

## Challenges and decisions

The hardest modeling work was avoiding plausible but incorrect connections.
Matching an HTTP path alone can merge unrelated services; a table name can refer to
different databases; generated protocol names can collide. The implementation
preserves scope and provenance, suppresses ambiguous resolution and surfaces gaps.

A second challenge was keeping the native, agent and browser surfaces consistent.
They share canonical graph identities and evidence semantics, while respecting
Relate's native persistence, WASM hydration and host-owned extension transactions.
Browser compaction retains real evidence and records its omissions instead of
presenting a reduced graph as complete.

Local CPU embeddings keep semantic retrieval independent of a hosted inference
API. Model downloads occur only during explicit embedding indexing. Read-only
search uses cached query vectors or a locally cached model and retains full-text
results when semantic coverage is unavailable. Advisory requests are also opt-in.

## Validation and limits

The repository contains offline extractor, persistence, CLI, MCP, extension,
supply-chain, search and demo-parity regressions. Separate live checks exercise OSV,
local embeddings and the real Relate host. Local release totals and browser results are recorded in
[TECHNICAL_BUGFIX_VALIDATION.md](TECHNICAL_BUGFIX_VALIDATION.md), with earlier stress results in
[QA_STRESS_REPORT.md](QA_STRESS_REPORT.md). The earlier Linux engineering workflow passed
all six jobs. The current QA changes have not been republished to the hosted preview.

This is conservative static analysis, not whole-program runtime verification.
Dynamic dispatch, reflection, computed URLs/SQL, unsupported languages or package
formats, uncertain service ownership and ambiguous identities can leave gaps.
History is sampled, audits use a saved graph and tracked files, and advisories
reflect their saved scan. Source bodies and environment values are omitted, but
paths, symbols and key names still describe the indexed repository.

The pinned browser seeds are approximately 1.84 MB, 1.67 MB and 1.80 MB for LLM Graph
Builder, OpenTelemetry and FastAPI full stack respectively. Their native stores
retain the full indexed graphs. The saved LLM Graph Builder advisory snapshot has
twenty-two observed endpoint/package findings and three unknown findings; these are
static evidence states, not a current exploitability assessment. Exact bytes,
revisions and coverage are in the catalog.

## Two-minute demonstration outline

| Time | Show |
| --- | --- |
| 0:00–0:15 | Choose a pinned repository and explain the connected-change question. |
| 0:15–0:35 | Select a real environment or route scenario and inspect its source-backed impact path. |
| 0:35–0:50 | Expand an actual ghost-coupling warning and distinguish association from dependency. |
| 0:50–1:10 | Run a semantic preset and reveal native full-text/vector reasons, Cypher and engine timing. |
| 1:10–1:30 | Inspect a saved advisory finding and explain reachable versus unknown coverage. |
| 1:30–1:45 | Switch repositories to show a real SQL/Protobuf contract and the declared browser scope. |
| 1:45–2:00 | Show a real MCP audit response, the persistent native stores and the setup instructions. |

This is an outline, not a recorded video. The fuller recording script is in
[DEMO_WALKTHROUGH.md](DEMO_WALKTHROUGH.md). The final recording should use actual
results from the selected snapshots and stay within two minutes.

## Draft links and access status

- Source repository: [James-Begin/BlastRadius](https://github.com/James-Begin/BlastRadius).
  This draft makes no assertion that its current visibility meets submission requirements.
- Deployed owner-only Sites studio:
  [BlastRadius Studio](https://blastradius-studio-jbegin.lovely-vine-4439.chatgpt.site).
  Deployment succeeded; ChatGPT sign-in is required. This is not a verified judge-accessible demo link.
- Setup and implementation details: [README](../README.md) and
  [native extension/MCP guide](EXTENSION.md).
- Local validation: [PLATFORM_VALIDATION.md](PLATFORM_VALIDATION.md).
  A deployed-load check and an accessible recorded or live demonstration remain pending.

## Significant AI use and third-party components

OpenAI Codex, including parallel implementation and review agents, assisted with
code, tests, documentation and interface development. The project uses Relate,
Tree-sitter, the MCP Python SDK, FastEmbed with BAAI's local embedding model, OSV
advisory data and other declared dependencies. Demo data comes from pinned upstream
repositories; source provenance, advisory links and upstream licenses are retained.

Before using this draft for a final entry, replace pending status with verified
release evidence and confirm the intended access to the repository and demonstration.
No registration, submission, repository metadata change or publication action is
performed by this document.
