# Route gate on unseen upstream history

The pinned cases come from three upstream pull requests across Gradio and Open
WebUI. Each pair starts at the same upstream parent. The server-only
counterfactual applies the actual Git diff for the server paths and leaves the
client at the parent revision. The paired control applies the full landed
commit. In Open WebUI, the removed API wrappers had no application callers.
Those cases test whether the gate sees the stranded wrapper itself.

The [manifest](route_history_cases.json) pins the parent, commit, path scope and
expected finding before the run. The initial Gradio slice updated only the route
file. The final slice also includes the rest of the server library changes, so
the new prefix is defined in the candidate source. Both runs used the
`judge-demo-v1` checker and the pinned `POST /reset` expectation.

| Upstream change | Expected caller and provider at the parent |
| --- | --- |
| [Gradio #9200](https://github.com/gradio-app/gradio/pull/9200) moves `POST /reset` under `/gradio_api`. | [Client](https://github.com/gradio-app/gradio/blob/38cf71234bf57fe9da6eea2d32b1d6e7ef35c700/client/js/src/utils/submit.ts#L143) → [handler](https://github.com/gradio-app/gradio/blob/38cf71234bf57fe9da6eea2d32b1d6e7ef35c700/gradio/routes.py#L699) |
| [Open WebUI #24778](https://github.com/open-webui/open-webui/pull/24778) removes `GET /api/v1/evaluations/feedbacks/all` and its wrapper. | [Client](https://github.com/open-webui/open-webui/blob/557df60c3b1672c896e4ed4b59823c39f3179b0f/src/lib/apis/evaluations/index.ts#L68) → [handler](https://github.com/open-webui/open-webui/blob/557df60c3b1672c896e4ed4b59823c39f3179b0f/backend/open_webui/routers/evaluations.py#L298) |
| [Open WebUI #24782](https://github.com/open-webui/open-webui/pull/24782) removes `GET /api/v1/prompts/command/{command}` and its wrapper. | [Client](https://github.com/open-webui/open-webui/blob/c8f851bd2de3d127f1e818fc116c27174f96d3f1/src/lib/apis/prompts/index.ts#L234) → [handler](https://github.com/open-webui/open-webui/blob/c8f851bd2de3d127f1e818fc116c27174f96d3f1/backend/open_webui/routers/prompts.py#L196) |

| Upstream change | Server-only edit | Complete upstream commit |
| --- | --- | --- |
| Gradio API prefix migration | `CLEAN`. Missed the pinned `POST /reset` caller. | `ACTION_REQUIRED`. 10 unexpected route findings in tests. |
| Open WebUI feedback endpoint removal | `CLEAN`. Missed the pinned feedback caller. | `ACTION_REQUIRED`. 9 unexpected route findings for surviving wrappers. |
| Open WebUI prompt endpoint removal | `CLEAN`. Missed the pinned prompt caller. | `ACTION_REQUIRED`. 11 unexpected route findings for surviving wrappers. |

The gate missed all three pinned `ORPHANED_ROUTE` findings and flagged all
three paired controls. It reported 30 unexpected route findings across the
controls. All six runs preserved the baseline store hash.

In Open WebUI, the frontend constructs the path from an imported
`WEBUI_API_BASE_URL` that contributes `/api/v1`. The indexer drops the
interpolated base, so the caller and mounted handler have different paths.
Removing a wrapper also shifts other calls to new lines. The gate compares
unmatched calls by file, line and route, which makes those surviving calls look
new in the complete changes. For example, `getLeaderboard` moves from line 96
to 65 and its fetch still requests the same path. Gradio constructs a FastAPI
subclass inside a factory, outside the indexer's app-factory recognition. The
paired run reports calls to `/config/`, `/favicon.ico`, and `/login` even
though those handlers remain on the original app.

The [raw responses and hashes](route_history_results.json) preserve the full
tool output. All six runs use the real index and the transactional
`verify_diff` MCP tool. The gate uses a scratch copy and checks the baseline
SHA-256 independently. Only BlastRadius runs during evaluation.

To reproduce, prepare Git repositories named `gradio` and `open-webui` under the
same directory. Fetch the pinned commits and their parents, then run:

```sh
uv run --frozen --python 3.14 python benchmarks/run_verify_diff.py \
  --manifest benchmarks/route_history_cases.json \
  --clones /path/to/clones --output /tmp/route-history-results.json
```
