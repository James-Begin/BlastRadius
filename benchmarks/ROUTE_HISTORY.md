# Route gate on Gradio and Open WebUI history

The pinned cases come from three upstream pull requests across Gradio and Open
WebUI. Each pair starts at the same upstream parent. The server-only
counterfactual applies the Git diff for the server paths and leaves the client
at the parent revision. The paired control applies the full landed commit. In
Open WebUI, the removed API wrappers had no application callers, so those cases
test whether the gate catches the stranded wrapper itself.

The [manifest](route_history_cases.json) pins each parent, commit, path scope,
and expected finding. The initial `judge-demo-v1` run missed all three server-only
regressions and reported 30 false route findings across the three paired controls
(due to unpropagated TypeScript URL constants, FastAPI subclass factories, and
line-shifted unmatched calls). After fixing those three general gaps—cross-file
TypeScript URL constant propagation, FastAPI/Starlette subclass factory
resolution, and line-shift-tolerant orphan pairing—all six cases pass with zero
false alarms. Because these cases informed those fixes, see
[`CROSS_REPO.md`](CROSS_REPO.md) for additional external repositories, including
three held out untouched after code freeze.

| Upstream change | Expected caller and provider at the parent |
| --- | --- |
| [Gradio #9200](https://github.com/gradio-app/gradio/pull/9200) moves `POST /reset` under `/gradio_api`. | [Client](https://github.com/gradio-app/gradio/blob/38cf71234bf57fe9da6eea2d32b1d6e7ef35c700/client/js/src/utils/submit.ts#L143) → [handler](https://github.com/gradio-app/gradio/blob/38cf71234bf57fe9da6eea2d32b1d6e7ef35c700/gradio/routes.py#L699) |
| [Open WebUI #24778](https://github.com/open-webui/open-webui/pull/24778) removes `GET /api/v1/evaluations/feedbacks/all` and its wrapper. | [Client](https://github.com/open-webui/open-webui/blob/557df60c3b1672c896e4ed4b59823c39f3179b0f/src/lib/apis/evaluations/index.ts#L68) → [handler](https://github.com/open-webui/open-webui/blob/557df60c3b1672c896e4ed4b59823c39f3179b0f/backend/open_webui/routers/evaluations.py#L298) |
| [Open WebUI #24782](https://github.com/open-webui/open-webui/pull/24782) removes `GET /api/v1/prompts/command/{command}` and its wrapper. | [Client](https://github.com/open-webui/open-webui/blob/c8f851bd2de3d127f1e818fc116c27174f96d3f1/src/lib/apis/prompts/index.ts#L234) → [handler](https://github.com/open-webui/open-webui/blob/c8f851bd2de3d127f1e818fc116c27174f96d3f1/backend/open_webui/routers/prompts.py#L196) |

| Upstream change | Server-only edit | Complete upstream commit |
| --- | --- | --- |
| Gradio API prefix migration | `ACTION_REQUIRED`. Hit `client/js/src/utils/submit.ts:143` → `gradio/routes.py:699` (plus 13 other moved routes). | `CLEAN`. 0 findings. |
| Open WebUI feedback endpoint removal | `ACTION_REQUIRED`. Hit `src/lib/apis/evaluations/index.ts:68` → `evaluations.py:298`. | `CLEAN`. 0 findings. |
| Open WebUI prompt endpoint removal | `ACTION_REQUIRED`. Hit `src/lib/apis/prompts/index.ts:234` → `prompts.py:196`. | `CLEAN`. 0 findings. |

All six runs preserved the baseline store SHA-256. The
[raw responses and hashes](route_history_results.json) preserve the full tool
output from `verify_diff(transactional=true)` over stdio.

To reproduce, prepare Git repositories named `gradio` and `open-webui` under the
same directory. Fetch the pinned commits and their parents, then run:

```sh
uv run --frozen python benchmarks/run_verify_diff.py \
  --manifest benchmarks/route_history_cases.json \
  --clones /path/to/clones --output /tmp/route-history-results.json
```
