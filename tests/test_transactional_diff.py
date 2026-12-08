from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from blastradius.advanced import enrich_source_graph
from blastradius.cli import main as cli_main
from blastradius.graph import Graph
from blastradius.indexer import index_repository
from blastradius.store import write_graph
from blastradius.supplychain import enrich_packages, scan_osv, triage_cves
from blastradius.transactional_diff import transactional_diff


def _git_init(repo: Path) -> None:
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Test"],
        ["config", "user.email", "test@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "initial"],
    ):
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(repo), *args],
            check=True,
            capture_output=True,
        )


def _langgrinch_osv_payload() -> dict:
    return {
        "id": "GHSA-c67j-w6g6-q2cm",
        "modified": "2026-10-27T00:00:00Z",
        "aliases": ["CVE-2025-68664", "PYSEC-2026-373"],
        "summary": (
            "LangChain serialization injection vulnerability enables secret extraction "
            "in dumps/loads APIs"
        ),
        "details": (
            "## Summary\nA serialization injection exists in `dumps()` and `dumpd()` when "
            "deserialized via `load()` or `loads()`.\n## Who is affected?\n"
            '1. Use `astream_events(version="v1")`\n2. Use `Runnable.astream_log()`\n'
            "3. Use `RunnableWithMessageHistory`\n## Impact\n"
            "Attackers extract `OPENAI_API_KEY`.\n## Migration guide\n"
            "`ChatOpenAI` and `HumanMessage` work without changes.\n"
        ),
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "langchain-core"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]}
                ],
            }
        ],
    }


def test_langgrinch_sink_reachability_and_transactional_rollback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "rag_app"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi==0.115.6\nlangchain-core==1.2.4\n")
    (repo / ".env.example").write_text("OPENAI_API_KEY=placeholder\nNEO4J_PASSWORD=placeholder\n")
    (repo / "app").mkdir()
    (repo / "app/main.py").write_text(
        "from fastapi import FastAPI\n"
        "from langchain_core.messages import HumanMessage\n"
        "import os\n\n"
        "app = FastAPI()\n"
        "DB_PASS = os.getenv('NEO4J_PASSWORD')\n\n"
        "@app.post('/chat')\n"
        "def chat(prompt: str):\n"
        "    return {'reply': HumanMessage(content=prompt).content}\n"
    )
    (repo / "frontend").mkdir()
    (repo / "frontend/api.ts").write_text(
        "export async function sendChat(prompt: string) {\n"
        "  return fetch('/chat', { method: 'POST', body: prompt });\n"
        "}\n"
    )
    _git_init(repo)

    graph: Graph = index_repository(repo)
    enrich_source_graph(graph, repo)
    enrich_packages(graph, repo)

    def fake_transport(method: str, url: str, payload):
        if method == "POST":
            results = []
            for q in payload["queries"]:
                if q["package"]["name"] == "langchain-core":
                    results.append(
                        {"vulns": [{"id": "GHSA-c67j-w6g6-q2cm"}, {"id": "PYSEC-2026-373"}]}
                    )
                else:
                    results.append({})
            return {"results": results}
        if url.endswith("PYSEC-2026-373"):
            p = _langgrinch_osv_payload()
            p["id"] = "PYSEC-2026-373"
            p["aliases"] = ["CVE-2025-68664", "GHSA-c67j-w6g6-q2cm"]
            return p
        return _langgrinch_osv_payload()

    scan_osv(graph, transport=fake_transport)
    baseline = triage_cves(graph)
    assert len(baseline["findings"]) == 1
    assert baseline["findings"][0]["cve_id"] == "CVE-2025-68664"
    assert baseline["findings"][0]["sink_status"] == "package_only"
    assert baseline["findings"][0]["matched_sinks"] == []

    db = tmp_path / "rag_app.rl"
    write_graph(graph, db)
    sha_before = hashlib.sha256(db.read_bytes()).hexdigest()

    # an edit that stays on the safe API should come back CLEAN
    benign = transactional_diff(
        db,
        repo,
        overlay_files={
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from langchain_core.messages import HumanMessage\n\n"
                "app = FastAPI()\n\n"
                "@app.post('/chat')\n"
                "def chat(prompt: str):\n"
                "    return {'reply': HumanMessage(content=prompt.strip()).content}\n"
            )
        },
    )
    assert benign["verdict"] == "CLEAN"
    assert benign["new_cve_exposures"] == []
    assert benign["broken_boundaries"] == []
    assert benign["transaction"]["rollback_verified"] is True
    assert benign["transaction"]["source_store_unchanged"] is True

    # the sink arrives through source changes only, no dependency diff
    sabotage = transactional_diff(
        db,
        repo,
        overlay_files={
            "app/main.py": (
                "from fastapi import FastAPI\n"
                "from langchain_core.load import dumps, load\n"
                "import os\n\n"
                "app = FastAPI()\n"
                "OPENAI = os.getenv('OPENAI_API_KEY')\n\n"
                "@app.post('/v2/chat')\n"
                "def chat(payload: dict):\n"
                "    return load(dumps(payload), secrets_from_env=True)\n"
            )
        },
    )
    assert sabotage["verdict"] == "ACTION_REQUIRED"
    assert sabotage["transaction"]["rollback_verified"] is True
    assert sabotage["transaction"]["source_store_unchanged"] is True
    assert hashlib.sha256(db.read_bytes()).hexdigest() == sha_before

    assert len(sabotage["new_cve_exposures"]) == 1
    exp = sabotage["new_cve_exposures"][0]
    assert exp["cve_id"] == "CVE-2025-68664"
    assert exp["previous_status"] == "package_only"
    assert exp["current_status"] == "sink_reachable"
    assert set(exp["matched_sinks"]) >= {"dumps", "load"}
    assert "OPENAI_API_KEY" in exp["exposed_secret_envs"]
    assert "NEO4J_PASSWORD" in exp["exposed_secret_envs"]

    assert any(
        b["kind"] == "ORPHANED_ROUTE" and b["boundary"] == "Endpoint:POST /chat"
        for b in sabotage["broken_boundaries"]
    )

    overlay_file = tmp_path / "proposed_main.py"
    overlay_file.write_text(
        "from fastapi import FastAPI\n"
        "from langchain_core.runnables.history import RunnableWithMessageHistory\n"
        "app = FastAPI()\n"
        "@app.post('/chat')\n"
        "def chat(chain):\n"
        "    return RunnableWithMessageHistory(chain)\n"
    )
    rc = cli_main(
        [
            "what-if",
            str(repo),
            "--db",
            str(db),
            "--overlay",
            f"app/main.py={overlay_file}",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "ACTION_REQUIRED" in out
    assert "CVE-2025-68664" in out
    assert "RunnableWithMessageHistory" in out
    assert hashlib.sha256(db.read_bytes()).hexdigest() == sha_before


def test_transactional_diff_ignores_line_shifts_and_resolves_sveltekit_and_subclass_routes(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "polyglot_app"
    repo.mkdir()
    (repo / "svelte.config.js").write_text("export default { kit: {} };\n")
    (repo / "tsconfig.json").write_text('{"extends": "./.svelte-kit/tsconfig.json"}\n')
    (repo / "backend/routers").mkdir(parents=True)
    (repo / "src/lib/apis/prompts").mkdir(parents=True)
    (repo / "backend/main.py").write_text(
        "from fastapi import FastAPI\n"
        "from backend.routers import prompts\n"
        "class App(FastAPI):\n"
        "    pass\n"
        "app = App()\n"
        'app.include_router(prompts.router, prefix="/api/v1/prompts")\n'
        '@app.get("/config/")\n'
        "def cfg():\n"
        "    return {}\n"
    )
    (repo / "backend/routers/prompts.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        '@router.get("/command/{command}")\n'
        "def get_by_command(command: str):\n"
        "    return {}\n"
        '@router.get("/id/{prompt_id}")\n'
        "def get_by_id(prompt_id: str):\n"
        "    return {}\n"
    )
    (repo / "src/lib/constants.ts").write_text(
        "export const WEBUI_BASE_URL = browser ? 'http://localhost:8080' : '';\n"
        "export const WEBUI_API_BASE_URL = `${WEBUI_BASE_URL}/api/v1`;\n"
    )
    (repo / "src/lib/apis/prompts/index.ts").write_text(
        "import { WEBUI_API_BASE_URL } from '$lib/constants';\n"
        "export const getPromptByCommand = (command: string) =>\n"
        "  fetch(`${WEBUI_API_BASE_URL}/prompts/command/${command}`, { method: 'GET' });\n"
        "export const getPromptById = (promptId: string) =>\n"
        "  fetch(`${WEBUI_API_BASE_URL}/prompts/id/${promptId}`, { method: 'GET' });\n"
        "export const legacyUnmatched = () =>\n"
        "  fetch('/legacy/unmatched', { method: 'GET' });\n"
    )
    _git_init(repo)

    graph = index_repository(repo)
    enrich_source_graph(graph, repo)
    db = tmp_path / "polyglot.rl"
    write_graph(graph, db)

    server_only_prompts = (
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        '@router.get("/id/{prompt_id}")\n'
        "def get_by_id(prompt_id: str):\n"
        "    return {}\n"
    )
    server_only = transactional_diff(
        db, repo, overlay_files={"backend/routers/prompts.py": server_only_prompts}
    )
    assert server_only["verdict"] == "ACTION_REQUIRED"
    assert len(server_only["broken_boundaries"]) == 1
    brk = server_only["broken_boundaries"][0]
    assert brk["kind"] == "ORPHANED_ROUTE"
    assert brk["caller_file"] == "src/lib/apis/prompts/index.ts"
    assert brk["old_route"] == "GET /api/v1/prompts/command/{command}"
    assert brk["handler_file"] == "backend/routers/prompts.py"

    # Paired removal deletes getPromptByCommand, shifting both getPromptById and
    # the pre-existing unmatched /legacy/unmatched call up by 2 lines.
    paired_ts = (
        "import { WEBUI_API_BASE_URL } from '$lib/constants';\n"
        "export const getPromptById = (promptId: string) =>\n"
        "  fetch(`${WEBUI_API_BASE_URL}/prompts/id/${promptId}`, { method: 'GET' });\n"
        "export const legacyUnmatched = () =>\n"
        "  fetch('/legacy/unmatched', { method: 'GET' });\n"
    )
    paired = transactional_diff(
        db,
        repo,
        overlay_files={
            "backend/routers/prompts.py": server_only_prompts,
            "src/lib/apis/prompts/index.ts": paired_ts,
        },
    )
    assert paired["verdict"] == "CLEAN"
    assert paired["broken_boundaries"] == []

    # Adding a second call to the same pre-existing unmatched route flags only the new line.
    extra_orphan_ts = (
        paired_ts
        + "export const extraUnmatched = () =>\n"
        + "  fetch('/legacy/unmatched', { method: 'GET' });\n"
    )
    extra = transactional_diff(
        db,
        repo,
        overlay_files={
            "backend/routers/prompts.py": server_only_prompts,
            "src/lib/apis/prompts/index.ts": extra_orphan_ts,
        },
    )
    assert extra["verdict"] == "ACTION_REQUIRED"
    assert len(extra["broken_boundaries"]) == 1
    assert extra["broken_boundaries"][0]["caller_line"] == 7
    assert "which has no indexed handler." in extra["broken_boundaries"][0]["detail"]


def test_transactional_diff_multi_route_prefix_migration_picks_matching_replacement(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "prefix_app"
    repo.mkdir()
    (repo / "api").mkdir()
    (repo / "web").mkdir()
    (repo / "api/route_utils.py").write_text('API_PREFIX = "/gradio_api"\n')
    (repo / "api/routes.py").write_text(
        "from fastapi import FastAPI\n"
        "class App(FastAPI):\n"
        "    @staticmethod\n"
        "    def create_app():\n"
        "        app = App()\n"
        '        @app.get("/app_id")\n'
        "        def app_id(): return {}\n"
        '        @app.post("/cancel")\n'
        "        def cancel(): return {}\n"
        '        @app.post("/reset")\n'
        "        def reset(): return {}\n"
        "        return app\n"
    )
    (repo / "web/submit.ts").write_text(
        "export async function stop(root: string) {\n"
        "  await fetch(`${root}/cancel`, { method: 'POST' });\n"
        "  await fetch(`${root}/reset`, { method: 'POST' });\n"
        "}\n"
    )
    _git_init(repo)

    graph = index_repository(repo)
    enrich_source_graph(graph, repo)
    db = tmp_path / "prefix.rl"
    write_graph(graph, db)

    migrated = (
        "from fastapi import APIRouter, FastAPI\n"
        "from api.route_utils import API_PREFIX\n"
        "class App(FastAPI):\n"
        "    @staticmethod\n"
        "    def create_app():\n"
        "        app = App()\n"
        "        router = APIRouter(prefix=API_PREFIX)\n"
        '        @router.get("/app_id")\n'
        "        def app_id(): return {}\n"
        '        @router.post("/cancel")\n'
        "        def cancel(): return {}\n"
        '        @router.post("/reset")\n'
        "        def reset(): return {}\n"
        "        app.include_router(router)\n"
        "        return app\n"
    )
    report = transactional_diff(db, repo, overlay_files={"api/routes.py": migrated})
    assert report["verdict"] == "ACTION_REQUIRED"
    by_old = {b["old_route"]: b for b in report["broken_boundaries"]}
    assert by_old["POST /cancel"]["replacement_route"] == "POST /gradio_api/cancel"
    assert by_old["POST /reset"]["replacement_route"] == "POST /gradio_api/reset"


def test_transactional_diff_service_env_missing_defaulted_env_and_generated_ts_proto(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "otel_like"
    repo.mkdir()
    (repo / "src/otel-collector").mkdir(parents=True)
    (repo / "src/app").mkdir(parents=True)
    (repo / "pb").mkdir(parents=True)
    (repo / "src/frontend/protos").mkdir(parents=True)

    (repo / ".env").write_text(
        "OTEL_COLLECTOR_CONFIG=./src/otel-collector/otelcol-config.yml\n"
        "POSTGRES_HOST=postgres\n"
        "KAFKA_ADDR=kafka:9092\n"
    )
    compose_base = (
        "services:\n"
        "  otel-collector:\n"
        "    image: otel/collector\n"
        "    volumes:\n"
        "      - ${OTEL_COLLECTOR_CONFIG}:/etc/otelcol-config.yml\n"
        "    environment:\n"
        "      - POSTGRES_HOST\n"
    )
    (repo / "compose.yaml").write_text(compose_base)
    (repo / "src/otel-collector/otelcol-config.yml").write_text(
        "receivers:\n  postgresql:\n    endpoint: ${POSTGRES_HOST}\n"
    )
    (repo / "src/app/llm.py").write_text("import os\n")
    (repo / "pb/demo.proto").write_text(
        'syntax = "proto3";\n'
        "package oteldemo;\n"
        "message KeepMe { string id = 1; }\n"
        "message GetProductReviewsResponse { string text = 1; }\n"
    )
    (repo / "src/frontend/protos/demo.ts").write_text(
        "// Code generated by protoc-gen-ts_proto. DO NOT EDIT.\n"
        "// source: demo.proto\n"
        'export const protobufPackage = "oteldemo";\n'
        "export interface KeepMe { id: string; }\n"
        "export interface GetProductReviewsResponse { text: string; }\n"
    )
    _git_init(repo)

    graph = index_repository(repo)
    enrich_source_graph(graph, repo)
    db = tmp_path / "otel.rl"
    write_graph(graph, db)

    # 1. Template reads KAFKA_ADDR (declared in .env, missing on otel-collector)
    #    -> SERVICE_ENV_MISSING
    broken_cfg = (
        "receivers:\n"
        "  postgresql:\n"
        "    endpoint: ${POSTGRES_HOST}\n"
        "  kafkametrics:\n"
        "    brokers:\n"
        "      - ${KAFKA_ADDR}\n"
    )
    svc_miss = transactional_diff(
        db, repo, overlay_files={"src/otel-collector/otelcol-config.yml": broken_cfg}
    )
    assert svc_miss["verdict"] == "ACTION_REQUIRED"
    assert any(
        b["kind"] == "SERVICE_ENV_MISSING"
        and b["service"] == "otel-collector"
        and b["boundary"] == "EnvVar:KAFKA_ADDR"
        and "compose.yaml" in b["detail"]
        for b in svc_miss["broken_boundaries"]
    )

    # Passing KAFKA_ADDR to otel-collector in compose.yaml resolves SERVICE_ENV_MISSING.
    svc_fixed = transactional_diff(
        db,
        repo,
        overlay_files={
            "src/otel-collector/otelcol-config.yml": broken_cfg,
            "compose.yaml": compose_base + "      - KAFKA_ADDR\n",
        },
    )
    assert svc_fixed["verdict"] == "CLEAN"
    assert svc_fixed["broken_boundaries"] == []

    # 2. Defaulted Python env reads stay CLEAN; required undeclared env read flags UNDECLARED_ENV.
    defaulted_py = (
        "import os\n"
        'tls = os.getenv("LLM_TLS_VERIFY", "True")\n'
        'host = os.environ.get("CHATBOT_ENDPOINT", "0.0.0.0")\n'
        'fallback = os.getenv("OPT_TIMEOUT") or "300"\n'
    )
    def_rep = transactional_diff(db, repo, overlay_files={"src/app/llm.py": defaulted_py})
    assert def_rep["verdict"] == "CLEAN"
    assert def_rep["broken_boundaries"] == []

    req_rep = transactional_diff(
        db, repo, overlay_files={"src/app/llm.py": defaulted_py + 'sec = os.getenv("REQ_SECRET")\n'}
    )
    assert req_rep["verdict"] == "ACTION_REQUIRED"
    assert [b["boundary"] for b in req_rep["broken_boundaries"]] == ["EnvVar:REQ_SECRET"]
    assert req_rep["broken_boundaries"][0]["kind"] == "UNDECLARED_ENV"

    # 3. Schema-only proto removal catches stale generated TS binding; coordinated update is CLEAN.
    trimmed_proto = 'syntax = "proto3";\npackage oteldemo;\nmessage KeepMe { string id = 1; }\n'
    proto_only = transactional_diff(db, repo, overlay_files={"pb/demo.proto": trimmed_proto})
    assert proto_only["verdict"] == "ACTION_REQUIRED"
    assert any(
        b["kind"] == "ORPHANED_CONTRACT"
        and b["caller_file"] == "src/frontend/protos/demo.ts"
        and "GetProductReviewsResponse" in b["boundary"]
        for b in proto_only["broken_boundaries"]
    )
    proto_paired = transactional_diff(
        db,
        repo,
        overlay_files={
            "pb/demo.proto": trimmed_proto,
            "src/frontend/protos/demo.ts": (
                "// Code generated by protoc-gen-ts_proto. DO NOT EDIT.\n"
                "// source: demo.proto\n"
                'export const protobufPackage = "oteldemo";\n'
                "export interface KeepMe { id: string; }\n"
            ),
        },
    )
    assert proto_paired["verdict"] == "CLEAN"
    assert proto_paired["broken_boundaries"] == []


def test_transactional_diff_refreshes_unmodified_importers_of_url_const_file(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "const_refresh"
    (repo / "api").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "nginx.conf").write_text("location /api/ { rewrite ^/api(/.*)$ $1 break; }\n")
    (repo / "api/skills.py").write_text(
        "from fastapi import APIRouter\n"
        'router = APIRouter(prefix="/skills")\n'
        '@router.post("/batch")\n'
        "def batch(): return {}\n"
    )
    (repo / "web/keys.ts").write_text('export const KEYS = { skills: "/api/skills" } as const;\n')
    (repo / "web/caller.ts").write_text(
        'import { KEYS } from "./keys";\n'
        'export const sendBatch = () => fetch(`${KEYS.skills}/batch`, { method: "POST" });\n'
    )
    _git_init(repo)
    g = index_repository(repo)
    enrich_source_graph(g, repo)
    db = tmp_path / "const_refresh.rl"
    write_graph(g, db)

    new_api = (
        "from fastapi import APIRouter\n"
        'router = APIRouter(prefix="/plugins")\n'
        '@router.post("/batch")\n'
        "def batch(): return {}\n"
    )
    # Server-only rename -> ORPHANED_ROUTE on untouched web/caller.ts
    broken = transactional_diff(db, repo, overlay_files={"api/skills.py": new_api})
    assert broken["verdict"] == "ACTION_REQUIRED"
    assert any(
        b["kind"] == "ORPHANED_ROUTE" and b["caller_file"] == "web/caller.ts"
        for b in broken["broken_boundaries"]
    )

    # Paired fix editing ONLY web/keys.ts (web/caller.ts untouched!) -> CLEAN
    fixed = transactional_diff(
        db,
        repo,
        overlay_files={
            "api/skills.py": new_api,
            "web/keys.ts": 'export const KEYS = { skills: "/api/plugins" } as const;\n',
        },
    )
    assert fixed["verdict"] == "CLEAN", fixed["broken_boundaries"]
