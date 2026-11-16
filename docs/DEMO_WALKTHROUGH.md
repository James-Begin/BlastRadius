# Two-minute walkthrough script

This is a recording script, not a recorded or submitted video. Use the locally verified
studio build and the CLI commands below for working evidence. Deployment and a
recorded video remain separate release actions. Use the committed snapshots rather than live OSV/model downloads
during the recording. Counts are saved-snapshot observations and may change on rebuild.

## Before recording

```sh
uv sync --frozen
uv run blast-radius impact TRACK_USER_USAGE --db demos/llm-graph-builder.rl --json
uv run blast-radius search 'token quota reset' --db demos/llm-graph-builder.rl --json
uv run blast-radius cves --db demos/llm-graph-builder.rl --json
```

For the studio, run `npm ci`, `npm run build` and `npm run preview` from `web/`.
Verify its printed local URL, all repository choices and the scenario buttons before
recording. A private preview may require authentication; the final judge-facing
video or demo needs the access described by the official event requirements.

For a real agent segment, index a small clean checkout first and bind
`blast-radius-mcp` to it using the paths in [EXTENSION.md](EXTENSION.md). Prepare one
tracked edit. Do not present the browser's selected-file simulation as a live Git
diff or invent an agent transcript.

## Recording beats

| Time | Show | Narration / point |
| --- | --- | --- |
| 0:00–0:12 | LLM Graph Builder dataset and pinned revision | “BlastRadius follows changes across code, HTTP, configuration and contracts, with a Relate graph that people and coding agents can inspect.” |
| 0:12–0:32 | `TRACK_USER_USAGE` scenario; open an evidence path | “This key connects configuration, backend code and scheduled token-reset jobs. Every result includes the observed relationship and its source location. Coverage warnings stay visible.” |
| 0:32–0:48 | Ghost-coupling mode; expand one actual historical warning, author overlap and commit subjects | “These files co-changed in the scanned history without a static dependency connection. Confidence is directional and bounded by the available commits. Author overlap and sanitized commit examples help explain the association.” |
| 0:48–1:05 | Search preset `token quota reset`; expose result reasons and engine details | “Search combines native full-text and a local 384-dimensional vector index. The drawer shows the executed query and its measured engine timing; that is not startup or indexing time.” |
| 1:05–1:25 | Advisory view in LLM Graph Builder; expand a real reachable finding | “This saved snapshot has twenty-two observed endpoint/package paths and three unknown findings. An observed path does not prove exploitability. Missing paths never prove a dependency safe.” |
| 1:25–1:40 | Switch to OpenTelemetry, then FastAPI; choose their real contract scenarios | “The same graph contract indexes three pinned repositories. OpenTelemetry's browser view has an explicit compact scope; full native graphs remain downloadable. SQL and Protobuf identities retain uncertainty.” |
| 1:40–1:52 | Real MCP `audit_git_diff` result for the prepared tracked edit | “An agent gets the same saved-graph evidence and suggested tests through four read-only tools. Git audit reports staged and unstaged tracked changes and any index gaps.” |
| 1:52–2:00 | Native `.rl` files, extension check and source link | “Relate runs in-process, in the browser and through its native extension. Persistent stores, setup instructions, provenance and tests are included.” |

If a segment does not produce useful evidence in the selected pinned revision,
choose another actual result and update the script. Do not manufacture a ghost edge,
route, advisory or response for a stronger visual.

## Optional terminal substitutes

A short CLI sequence can replace a browser segment when recording:

```sh
uv run blast-radius impact TRACK_USER_USAGE --db demos/llm-graph-builder.rl
uv run blast-radius search 'token quota reset' --db demos/llm-graph-builder.rl --json
uv run blast-radius cves --db demos/llm-graph-builder.rl
uv run blast-radius impact api/pricing.py --db demos/checkout.rl --hops 3
```

For the actual MCP call, use the configured client's tool UI:

```json
{"name":"audit_git_diff","arguments":{"repo_dir":".","base":"HEAD"}}
```

After following the isolated installation instructions in `EXTENSION.md`, the native
extension check is:

```sh
uv run .tools/relate-v1.0.1/relate extension check extension/blast-radius
```

Do not spend recording time installing dependencies, downloading a model or scanning
live advisories. The saved datasets were measured at 1.84 MB, 1.67 MB and 1.80 MB for
the browser; native stores retain the full indexed graph. Show current catalog values
if the datasets are regenerated.

## Claim boundaries

Present the dataset revision, coverage and engine-reported measurements. Avoid the
original plan's unmeasured hydration targets, global performance promises, fixed
false-positive reduction, exploitability claims or assertions that all languages
and dynamic behavior are covered. Mention Codex-assisted implementation and the
third-party model/datasets in the submission disclosure. The script ends at exactly
two minutes; the recorded artifact still needs review for length, access and accuracy.
