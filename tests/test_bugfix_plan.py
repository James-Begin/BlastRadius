"""Independent acceptance cases from the technical bugfix plan."""

import pytest

from blastradius.graph import Graph
from blastradius.pipeline import build_graph
from blastradius.queries import ImpactAnalyzer
from blastradius.store import write_graph


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.mark.parametrize(
    "label,relation,read,kind",
    [
        ("EnvVar", "DECLARES_ENV", "READS_ENV", "env"),
        ("Endpoint", "EXPOSES_ROUTE", "CALLS_ROUTE", "http"),
        ("Contract", "DECLARES_CONTRACT", "READS_CONTRACT", "contract"),
    ],
)
def test_specific_boundary_does_not_spread_through_other_declarations(
    tmp_path, label, relation, read, kind
):
    graph = Graph()
    for path in ("provider.py", "a.py", "b.py", "imports.py"):
        graph.add_node("File", path, path=path)
    for name in ("A", "B"):
        node = graph.add_node(label, name, name=name)
        graph.add_edge("File:provider.py", relation, node)
        graph.add_edge(f"File:{name.lower()}.py", read, node)
        graph.add_edge(f"File:{name.lower()}.py", "DEPENDS_ON", "File:provider.py", kind=kind)
    graph.add_edge("File:imports.py", "DEPENDS_ON", "File:provider.py", kind="import")
    db = tmp_path / "graph.rl"
    write_graph(graph, db)
    analyzer = ImpactAnalyzer(db)

    def paths(entity):
        return {row["path"] for row in analyzer.impact([entity])["affected"]}

    assert paths(f"{label}:A") == {"provider.py", "a.py", "imports.py"}
    assert paths("File:provider.py") == {"a.py", "b.py", "imports.py"}


@pytest.mark.parametrize("interpolated", [False, True])
def test_compose_dockerfile_ownership_preserves_shared_files_without_ambiguity(
    tmp_path, interpolated
):
    write(
        tmp_path,
        {
            "compose.yaml": (
                "services:\n"
                "  one:\n"
                "    build:\n"
                "      context: .\n"
                "      dockerfile: src/one/Dockerfile\n"
                "    environment:\n"
                "      KEY: x\n"
                "  two:\n"
                "    build:\n"
                "      context: .\n"
                "      dockerfile: src/two/Dockerfile\n"
                "    environment:\n"
                "      KEY: y\n"
            ),
            "src/one/Dockerfile": "FROM scratch\n",
            "src/two/Dockerfile": "FROM scratch\n",
            "src/one/main.py": "import os\nos.getenv('KEY')\n",
            "src/two/main.py": "import os\nos.getenv('KEY')\n",
            "pb/shared.proto": 'syntax="proto3";\n',
        },
    )
    if interpolated:
        compose = tmp_path / "compose.yaml"
        compose.write_text(
            compose.read_text()
            .replace("src/one/Dockerfile", "${ONE_DOCKERFILE}")
            .replace("src/two/Dockerfile", "${TWO_DOCKERFILE}")
        )
        (tmp_path / ".env").write_text(
            "ONE_DOCKERFILE=src/one/Dockerfile\nTWO_DOCKERFILE=src/two/Dockerfile\n"
        )
    graph = build_graph(tmp_path, history=False)
    for service in ("one", "two"):
        assert graph.nodes[f"File:src/{service}/main.py"].properties["services"] == [
            f"Service:compose.yaml:{service}"
        ]
        assert any(
            edge.source == f"File:src/{service}/main.py"
            and edge.target == f"EnvVar:compose.yaml:{service}:KEY"
            for edge in graph.edges
        )
    assert not graph.nodes["File:pb/shared.proto"].properties.get("services")
    assert not any("Shared Compose build context" in warning for warning in graph.warnings)


def test_alternative_compose_manifests_can_share_a_source_directory(tmp_path):
    for name in ("compose.yaml", "compose.tests.yaml"):
        (tmp_path / name).write_text(
            "services:\n  app:\n    build: ./src\n    environment:\n      KEY: x\n"
        )
    write(tmp_path, {"src/main.py": "import os\nos.getenv('KEY')\n"})
    graph = build_graph(tmp_path, history=False)
    properties = graph.nodes["File:src/main.py"].properties
    assert len(properties["services"]) == 2 and not properties["service_scope_ambiguous"]


def test_environment_helpers_settings_aliases_and_unrelated_names(tmp_path):
    write(
        tmp_path,
        {
            "helpers.py": (
                "import os\ndef setting(key, default=None):\n    return os.getenv(key, default)\n"
            ),
            "reader.py": "from helpers import setting as env\nvalue=env('KEY_A')\n",
            "settings.py": (
                "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
                "from pydantic import Field\n"
                "class Settings(BaseSettings):\n"
                "    model_config=SettingsConfigDict(env_prefix='APP_')\n"
                "    DATABASE_URL: str\n"
                "    TOKEN: str=Field(validation_alias='CUSTOM_TOKEN')\n"
            ),
            "other.py": "def setting(key): return key\nvalue=setting('UNRELATED')\n",
            "example.env": "KEY_A=x\nAPP_DATABASE_URL=x\nCUSTOM_TOKEN=x\nUNRELATED=x\n",
        },
    )
    graph = build_graph(tmp_path, history=False)
    readers = {
        (edge.source, edge.target, edge.properties.get("resolution"))
        for edge in graph.edges
        if edge.type == "READS_ENV"
    }
    assert ("File:reader.py", "EnvVar:KEY_A", "env-helper") in readers
    assert ("File:settings.py", "EnvVar:APP_DATABASE_URL", "pydantic-settings") in readers
    assert ("File:settings.py", "EnvVar:CUSTOM_TOKEN", "pydantic-settings") in readers
    assert not any(source == "File:other.py" for source, _, _ in readers)


def test_imported_axios_template_routes_openapi_and_external_origins(tmp_path):
    write(
        tmp_path,
        {
            "server.py": (
                "@app.get('/api/documents/{file_name}')\n"
                "def document(): return []\n"
                "@app.post('/api/items/{id}')\n"
                "def update(): return []\n"
            ),
            "client.ts": (
                "import axios from 'axios';\n"
                "const api=axios.create({baseURL: base()});\n"
                "export default api;\n"
            ),
            "consumer.ts": (
                "import api from './client';\napi.get(`/api/documents/${name}?mode=full`);\n"
            ),
            "sdk.ts": (
                "import {request as __request} from './core/request';\n"
                "__request(OpenAPI,{method:'POST',url:'/api/items/{item_id}'});\n"
            ),
            "sdk.gen.ts": (
                "import {client} from './client.gen';\n"
                "(options.client ?? client).get({url:'/api/documents/{id}',...opti"
                "ons});\n"
            ),
            "external.ts": (
                "import axios from 'axios';\n"
                "const api=axios.create({baseURL:'https://external.invalid'});\n"
                "api.get('/api/documents/{id}');\n"
            ),
            "local.ts": (
                "import * as axios from 'axios';\n"
                "const api=axios.create({baseURL:'/api'});\n"
                "api.post(`/items/${id}`);\n"
            ),
        },
    )
    graph = build_graph(tmp_path, history=False)
    deps = {
        (edge.source, edge.target)
        for edge in graph.edges
        if edge.type == "DEPENDS_ON" and edge.properties.get("kind") == "http"
    }
    for file in ("consumer.ts", "sdk.ts", "sdk.gen.ts", "local.ts"):
        assert (f"File:{file}", "File:server.py") in deps
    assert ("File:external.ts", "File:server.py") not in deps
    assert any(
        edge.source == "File:consumer.ts" and edge.properties.get("origin_unverified")
        for edge in graph.edges
        if edge.type == "CALLS_ROUTE"
    )


def test_shared_env_getter_only_propagates_the_selected_keys_callers(tmp_path):
    write(
        tmp_path,
        {
            "helpers.py": (
                "import os\n"
                "def env(key): return os.getenv(key)\n"
                "def tracked(): return env('TRACK')\n"
            ),
            "caller.py": "from helpers import tracked\ndef run(): return tracked()\n",
            "auth.py": "from helpers import env\ndef run(): return env('AUTH')\n",
        },
    )
    graph = build_graph(tmp_path, history=False)
    db = tmp_path / "graph.rl"
    write_graph(graph, db)
    analyzer = ImpactAnalyzer(db)
    assert {row["path"] for row in analyzer.impact(["EnvVar:TRACK"])["affected"]} == {
        "helpers.py",
        "caller.py",
    }
    assert "auth.py" in {row["path"] for row in analyzer.impact(["File:helpers.py"])["affected"]}


def test_http_url_constants_respect_lexical_shadowing_and_mutability(tmp_path):
    write(
        tmp_path,
        {
            "client.ts": (
                "import axios from 'axios';\n"
                "const api = axios.create({baseURL: base()});\n"
                "const endpoint = `/document_status/${fileName}`;\n"
                "function poll() { return api.get(endpoint); }\n"
                "function shadow(endpoint: string) { return api.get(endpoint); }\n"
                "const arrow = (endpoint: string) => api.get(endpoint);\n"
                "{ let endpoint='/mutable'; api.get(endpoint); }\n"
                "{ const endpoint='/local'; api.get(endpoint); }\n"
            ),
            "client.js": (
                "const endpoint='/outer';\n"
                "function shadow(endpoint) { return fetch(endpoint); }\n"
                "const arrow=endpoint=>fetch(endpoint);\n"
            ),
        },
    )
    graph = build_graph(tmp_path, history=False)
    calls = [
        edge
        for edge in graph.edges
        if edge.type == "CALLS_ROUTE" and edge.source.startswith("File:")
    ]
    assert {(edge.source, edge.target) for edge in calls} == {
        ("File:client.ts", "Endpoint:GET /document_status/{param}"),
        ("File:client.ts", "Endpoint:GET /local"),
    }


def test_settings_default_router_mount_matches_generated_client(tmp_path):
    write(
        tmp_path,
        {
            "config.py": "class Settings:\n    API: str='/api/v1'\nsettings=Settings()\n",
            "routes.py": (
                "from fastapi import APIRouter\n"
                "router=APIRouter()\n"
                "@router.get('/items/{id}')\n"
                "def get(): return []\n"
            ),
            "main.py": (
                "from fastapi import FastAPI\n"
                "from config import settings\n"
                "from routes import router\n"
                "app=FastAPI()\n"
                "app.include_router(router,prefix=settings.API)\n"
            ),
            "web.ts": "fetch(`/api/v1/items/${name}?q=${query}`);\n",
        },
    )
    graph = build_graph(tmp_path, history=False)
    assert any(
        edge.source == "File:web.ts"
        and edge.target == "File:routes.py"
        and edge.properties.get("kind") == "http"
        for edge in graph.edges
    )
    assert any(
        edge.source == "File:web.ts"
        and edge.target == "Endpoint:GET /api/v1/items/{id}"
        and edge.type == "CALLS_ROUTE"
        for edge in graph.edges
    )
    assert any("overridable settings default" in warning for warning in graph.warnings)


def test_read_only_queries_share_the_connection_and_include_metadata_timing(tmp_path, monkeypatch):
    from contextlib import contextmanager

    import relate

    from blastradius import store
    from blastradius.search import search_code_graph

    graph = Graph(warnings=["saved coverage warning"])
    graph.add_node("File", "target.py", name="target.py", path="target.py")
    database = tmp_path / "read-only.rl"
    write_graph(graph, database)
    original_connect, original_info = relate.connect, store.read_snapshot_info
    opened, inspected = [], []

    @contextmanager
    def connect(*args, **kwargs):
        with original_connect(*args, **kwargs) as connection:
            opened.append(connection)
            yield connection

    def info(connection):
        assert connection is opened[-1]
        inspected.append(connection)
        return {**original_info(connection), "engine_elapsed_ms": 1234.0}

    monkeypatch.setattr(relate, "connect", connect)
    monkeypatch.setattr(store, "read_snapshot_info", info)
    monkeypatch.setattr("blastradius.queries.read_snapshot_info", info)
    impact = ImpactAnalyzer(database).impact(["File:target.py"])
    search = search_code_graph(database, "target.py", semantic=False)
    assert len(opened) == len(inspected) == 2
    assert impact["engine_elapsed_ms"] >= 1234
    assert search["engine_elapsed_ms"] >= 1234
    assert impact["warnings"] == ["saved coverage warning"]
