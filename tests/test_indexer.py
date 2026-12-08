import json
import os
from pathlib import Path

import pytest

from blastradius.indexer import MAX_FILE_BYTES, index_repository


def write(root: Path, relative: str, content: str) -> None:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def dependencies(graph, kind: str):
    return {
        (edge.source, edge.target)
        for edge in graph.edges
        if edge.type == "DEPENDS_ON" and edge.properties["kind"] == kind
    }


def test_python_and_typescript_imports_resolve_locally(tmp_path):
    write(tmp_path, "backend/__init__.py", "")
    write(tmp_path, "backend/main.py", "from .helpers import run\nimport requests\n")
    write(tmp_path, "backend/helpers.py", "def run():\n    return 1\n")
    write(tmp_path, "frontend/api.ts", "export const call = () => 1;")
    write(tmp_path, "frontend/index.tsx", "import {call} from './api.js';\ncall();")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "import") == {
        ("File:backend/main.py", "File:backend/__init__.py"),
        ("File:backend/main.py", "File:backend/helpers.py"),
        ("File:frontend/index.tsx", "File:frontend/api.ts"),
    }
    assert graph.nodes["Symbol:backend/helpers.py:run:1"].properties["kind"] == "function"
    assert graph.nodes["Symbol:frontend/api.ts:call:1"].properties["kind"] == "function"


def test_from_import_suppresses_ambiguous_base_modules(tmp_path):
    write(tmp_path, "pkg.py", "VALUE = 1\n")
    write(tmp_path, "src/pkg.py", "VALUE = 2\n")
    write(tmp_path, "src/main.py", "from pkg import VALUE\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "import") == set()
    assert graph.warnings == ["Ambiguous local import: src/main.py:1 (pkg)"]


def test_from_import_keeps_base_package_and_distinct_named_children(tmp_path):
    write(tmp_path, "pkg/__init__.py", "VALUE = 1\n")
    write(tmp_path, "pkg/helper.py", "def help():\n    return 1\n")
    write(tmp_path, "pkg/other.py", "OTHER = 2\n")
    write(tmp_path, "main.py", "from pkg import helper, VALUE, other\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "import") == {
        ("File:main.py", "File:pkg/__init__.py"),
        ("File:main.py", "File:pkg/helper.py"),
        ("File:main.py", "File:pkg/other.py"),
    }
    assert not graph.warnings


def test_python_import_retains_initializer_chain(tmp_path):
    write(tmp_path, "src/pkg/__init__.py", "")
    write(tmp_path, "src/pkg/nested/__init__.py", "")
    write(tmp_path, "src/pkg/nested/helper.py", "VALUE = 1\n")
    write(tmp_path, "src/main.py", "import pkg.nested.helper\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "import") == {
        ("File:src/main.py", "File:src/pkg/__init__.py"),
        ("File:src/main.py", "File:src/pkg/nested/__init__.py"),
        ("File:src/main.py", "File:src/pkg/nested/helper.py"),
    }


def test_tests_outside_src_resolve_conventional_source_root(tmp_path):
    write(tmp_path, "src/pkg/__init__.py", "")
    write(tmp_path, "src/pkg/core.py", "VALUE = 1\n")
    write(tmp_path, "tests/test_feature.py", "from pkg.core import VALUE\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "import") == {
        ("File:tests/test_feature.py", "File:src/pkg/__init__.py"),
        ("File:tests/test_feature.py", "File:src/pkg/core.py"),
    }


def test_env_keys_cross_configuration_boundary_without_values(tmp_path):
    secret = "secret-never-export-this-123"
    write(
        tmp_path,
        "backend/main.py",
        "import os\nvalue = os.getenv('SHARED_KEY', 'private-default')\n",
    )
    write(tmp_path, "frontend/index.ts", "const value = import.meta.env.SHARED_KEY;\n")
    write(tmp_path, "frontend/other.js", "const key = process.env['SHARED_KEY'];\n")
    write(tmp_path, "example.env", f"export SHARED_KEY={secret}\n")
    write(
        tmp_path,
        "compose.yaml",
        f"services:\n  app:\n    environment:\n      SHARED_KEY: {secret}\n",
    )
    graph = index_repository(tmp_path)
    assert "EnvVar:SHARED_KEY" in graph.nodes
    assert dependencies(graph, "env") == {
        (f"File:{reader}", f"File:{provider}")
        for reader in ("backend/main.py", "frontend/index.ts", "frontend/other.js")
        for provider in ("example.env", "compose.yaml")
    }
    serialized = json.dumps(graph.to_dict())
    assert secret not in serialized
    assert "private-default" not in serialized


def test_env_aliases_and_compose_list_declarations(tmp_path):
    write(
        tmp_path,
        "main.py",
        "from os import getenv as env, environ as values\n"
        "a = env('ONE')\nb = values.get('TWO')\nc = values['THREE']\n",
    )
    write(
        tmp_path,
        "compose.yml",
        "services:\n  app:\n    environment:\n"
        "      - ONE=secret\n      - TWO\n      - THREE=${PRIVATE_VALUE}\n",
    )
    graph = index_repository(tmp_path)
    assert {node.properties["name"] for node in graph.nodes.values() if node.label == "EnvVar"} == {
        "ONE",
        "TWO",
        "THREE",
    }
    assert dependencies(graph, "env") == {("File:main.py", "File:compose.yml")}
    assert "PRIVATE_VALUE" not in json.dumps(graph.to_dict())


def test_cross_stack_http_links_only_matching_method_and_static_path(tmp_path):
    write(
        tmp_path,
        "backend/main.py",
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.post('/chat')\ndef chat():\n    return {}\n"
        "@app.get('/items')\ndef items():\n    return []\n",
    )
    write(
        tmp_path,
        "frontend/api.ts",
        "import http from 'axios';\n"
        "export function send() { return fetch('/chat?debug=yes', { method: 'POST' }); }\n"
        "const load = () => http.get('/items');\n"
        "// fetch('/ignored')\nconst text = \"fetch('/also-ignored')\";\n",
    )
    write(tmp_path, "frontend/wrong.ts", "fetch('/chat');\nfetch(`/items/${item}`);\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {("File:frontend/api.ts", "File:backend/main.py")}
    assert "Endpoint:POST /chat" in graph.nodes
    assert "Endpoint:GET /items" in graph.nodes
    assert "Endpoint:GET /ignored" not in graph.nodes
    assert "Endpoint:GET /also-ignored" not in graph.nodes
    assert not any(
        edge.source == "File:frontend/wrong.ts" and edge.type == "DEPENDS_ON"
        for edge in graph.edges
    )


def test_ambiguous_http_providers_are_reported_without_inferred_dependency(tmp_path):
    for service in ("one", "two"):
        write(tmp_path, f"{service}/main.py", "@app.get('/health')\ndef health():\n    return {}\n")
    write(tmp_path, "web/api.js", "fetch('/health');")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == set()
    assert any("Ambiguous HTTP provider: GET /health" in warning for warning in graph.warnings)
    assert graph.nodes["Endpoint:GET /health"].properties["ambiguous"] is True
    assert len([edge for edge in graph.edges if edge.type == "EXPOSES_ROUTE"]) == 2


def test_python_http_client_and_router_prefix(tmp_path):
    write(
        tmp_path,
        "server.py",
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/api')\n@router.get('/items')\n"
        "def items():\n    return []\n",
    )
    write(
        tmp_path,
        "client.py",
        "import httpx as http\n"
        "async def run():\n    async with http.AsyncClient() as client:\n"
        "        return await client.get('/api/items')\n",
    )
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {("File:client.py", "File:server.py")}


def test_ignores_nested_rules_symlinks_binary_and_oversized_files(tmp_path):
    write(tmp_path, ".gitignore", "ignored/\n.env\n*.secret\n")
    write(tmp_path, ".env", "PRIVATE_KEY=not-for-indexing")
    write(tmp_path, ".env.example", "PUBLIC_KEY=example")
    write(tmp_path, "ignored/main.py", "import os\nos.getenv('IGNORED')")
    write(tmp_path, "node_modules/dependency/index.js", "process.env.NODE_MODULE_KEY")
    write(tmp_path, ".blastradius/graph.seed.json", '{"generated": true}')
    write(tmp_path, "app/.gitignore", "*.py\n!allowed.py\n")
    write(tmp_path, "app/hidden.py", "import os\nos.getenv('HIDDEN')")
    write(tmp_path, "app/allowed.py", "import os\nos.getenv('PUBLIC_KEY')")
    write(tmp_path, "data.bin", "\x00not text")
    write(tmp_path, "huge.py", "x" * (MAX_FILE_BYTES + 1))
    (tmp_path / "linked.py").symlink_to(tmp_path / "app/allowed.py")
    (tmp_path / "linked_dir").symlink_to(tmp_path / "app", target_is_directory=True)
    graph = index_repository(tmp_path)
    paths = {node.properties["path"] for node in graph.nodes.values() if node.label == "File"}
    assert paths == {".gitignore", ".env.example", "app/.gitignore", "app/allowed.py"}
    assert "EnvVar:PUBLIC_KEY" in graph.nodes
    assert "EnvVar:PRIVATE_KEY" not in graph.nodes
    assert "Skipped oversized file: huge.py" in graph.warnings


def test_external_http_origins_are_separate_without_leaking_credentials(tmp_path):
    write(tmp_path, "server.py", "@app.get('/items')\ndef items():\n    return []\n")
    write(
        tmp_path,
        "client.ts",
        "fetch('https://user:private-password@thirdparty.test/items?token=secret');",
    )
    write(tmp_path, "client.py", "import requests\nrequests.get('https://other.test/items')\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == set()
    assert "Endpoint:GET https://thirdparty.test/items" in graph.nodes
    assert "Endpoint:GET https://other.test/items" in graph.nodes
    serialized = json.dumps(graph.to_dict())
    assert "private-password" not in serialized
    assert "token=secret" not in serialized
    assert len([warning for warning in graph.warnings if "Unresolved HTTP origin:" in warning]) == 2


def test_dynamic_http_options_and_non_http_clients_are_not_guessed(tmp_path):
    write(tmp_path, "server.py", "@app.get('/items')\ndef items():\n    return []\n")
    write(
        tmp_path,
        "client.ts",
        "fetch('/items', dynamicOptions);\n"
        "axios({url: '/items', method: dynamicMethod});\n"
        "axios.request({url: '/items', method: dynamicMethod});\n",
    )
    write(tmp_path, "client.py", "database = db.Client()\ndatabase.get('/items')\n")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == set()


def test_syntax_errors_are_actionable_and_output_is_deterministic(tmp_path):
    write(tmp_path, "bad.py", "def nope(:\n    pass\n")
    write(tmp_path, "good.py", "def run():\n    return 1\n")
    first = index_repository(tmp_path).to_dict()
    second = index_repository(tmp_path).to_dict()
    assert first == second
    assert first["warnings"] == ["Python syntax error: bad.py:1"]
    assert any(node["id"] == "Symbol:good.py:run:1" for node in first["nodes"])


def test_environment_assignments_and_deletes_are_not_reads(tmp_path):
    write(
        tmp_path,
        "main.py",
        "import os\nos.environ['WRITE_ONLY'] = 'private'\n"
        "del os.environ['DELETE_ONLY']\nvalue = os.environ['READ']\n"
        "os.environ['BOTH'] += 'suffix'\n",
    )
    write(
        tmp_path,
        "web.js",
        "process.env.WRITE_ONLY = 'private';\n"
        "delete\nprocess.env.DELETE_ONLY;\nconst value = process.env.READ;\n"
        "process.env.BOTH += 'suffix';\n",
    )
    graph = index_repository(tmp_path)
    assert {node.properties["name"] for node in graph.nodes.values() if node.label == "EnvVar"} == {
        "READ",
        "BOTH",
    }
    assert len([edge for edge in graph.edges if edge.type == "READS_ENV"]) == 4


def test_keyword_route_and_requests_arguments_link_supported_calls(tmp_path):
    write(
        tmp_path,
        "server.py",
        "from fastapi import FastAPI as API\nserver = API()\n"
        "@server.post(path='/items')\ndef items():\n    return []\n"
        "@server.api_route('/status')\ndef status():\n    return {}\n",
    )
    write(
        tmp_path,
        "client.py",
        "import requests\nimport httpx\n"
        "requests.request(method='POST', url='/items')\nhttpx.get(url='/status')\n",
    )
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {("File:client.py", "File:server.py")}
    assert "Endpoint:POST /items" in graph.nodes
    assert "Endpoint:GET /status" in graph.nodes


def test_unknown_route_prefixes_methods_and_nonrouters_are_not_guessed(tmp_path):
    write(
        tmp_path,
        "prefix.py",
        "from fastapi import APIRouter\nrouter = APIRouter(prefix=prefix)\n"
        "@router.get('/items')\ndef items():\n    return []\n",
    )
    write(
        tmp_path,
        "methods.py",
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.route(rule='/items', methods=dynamic_methods)\ndef items():\n    return []\n",
    )
    write(tmp_path, "cache.py", "app = Cache()\n@app.get('/items')\ndef items():\n    return []\n")
    write(tmp_path, "client.js", "fetch('/items');")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == set()
    assert not [edge for edge in graph.edges if edge.type == "EXPOSES_ROUTE"]
    assert any("Unresolved route prefix:" in warning for warning in graph.warnings)
    assert any("Unresolved route methods:" in warning for warning in graph.warnings)


def test_fetch_object_options_follow_last_write_and_unknown_spread_semantics(tmp_path):
    write(tmp_path, "get.py", "@app.get('/items')\ndef items():\n    return []\n")
    write(tmp_path, "post.py", "@app.post('/items')\ndef items():\n    return []\n")
    write(tmp_path, "duplicate.js", "fetch('/items', {method:'GET', method:'POST'});")
    write(tmp_path, "known.js", "fetch('/items', {...options, method:'POST'});")
    write(tmp_path, "unknown.js", "fetch('/items', {method:'POST', ...options});")
    write(tmp_path, "shorthand.js", "fetch('/items', {method});")
    write(tmp_path, "computed.js", "fetch('/items', {method:'GET', [dynamic]:1});")
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {
        ("File:duplicate.js", "File:post.py"),
        ("File:known.js", "File:post.py"),
    }


def test_javascript_jsx_uses_javascript_grammar_without_false_syntax_warning(tmp_path):
    write(tmp_path, "server.py", "@app.get('/items')\ndef items():\n    return []\n")
    write(
        tmp_path,
        "view.js",
        "export function View() { return <button "
        "onClick={() => fetch('/items')}>{process.env.PUBLIC_NAME}</button>; }\n",
    )
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {("File:view.js", "File:server.py")}
    assert "EnvVar:PUBLIC_NAME" in graph.nodes
    assert not any("syntax" in warning.lower() for warning in graph.warnings)


def test_axios_bindings_and_unknown_base_urls_do_not_false_link(tmp_path):
    write(tmp_path, "server.py", "@app.get('/items')\ndef items():\n    return []\n")
    write(tmp_path, "bound.js", "import axios from 'axios';\naxios.get('/items');")
    write(tmp_path, "commonjs.js", "const http = require('axios');\nhttp.get('/items');")
    write(tmp_path, "custom.js", "const axios = new Cache();\naxios.get('/items');")
    write(
        tmp_path,
        "external.js",
        "import axios from 'axios';\naxios.get('/items', {baseURL:'https://external.test'});\n",
    )
    write(
        tmp_path, "dynamic.js", "import axios from 'axios';\naxios({url:'/items', ...options});\n"
    )
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {
        ("File:bound.js", "File:server.py"),
        ("File:commonjs.js", "File:server.py"),
    }
    assert any(
        "Unresolved axios baseURL/options: external.js:" in warning for warning in graph.warnings
    )


def test_invalid_ignore_rules_skip_subtree_without_exporting_its_keys(tmp_path):
    write(tmp_path, "main.py", "VALUE = 1\n")
    write(tmp_path, "private/.gitignore", "\\\n")
    write(tmp_path, "private/example.env", "PRIVATE_KEY=private-value\n")
    graph = index_repository(tmp_path)
    assert "File:main.py" in graph.nodes
    assert "File:private/example.env" not in graph.nodes
    assert "PRIVATE_KEY" not in json.dumps(graph.to_dict())
    assert graph.warnings == [
        "Skipped directory with unreadable or invalid ignore rules: private",
    ]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Named pipes are unavailable")
def test_nonregular_files_are_skipped_without_opening(tmp_path, monkeypatch):
    pipe = tmp_path / "named-pipe"
    os.mkfifo(pipe)
    original_open = Path.open

    def guarded_open(path, *args, **kwargs):
        assert path != pipe, "Indexer attempted to open a named pipe"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    write(tmp_path, "main.py", "VALUE = 1\n")
    graph = index_repository(tmp_path)
    assert set(graph.nodes) == {"File:main.py"}


def test_parser_resource_limits_warn_without_stopping_other_files(tmp_path):
    write(tmp_path, "unary.py", "value=" + "-" * 10000 + "1\n")
    write(tmp_path, "compose.yaml", "services: " + "[" * 1200 + "]" * 1200 + "\n")
    write(tmp_path, "good.py", "def good():\n    return 1\n")
    graph = index_repository(tmp_path)
    assert "Symbol:good.py:good:1" in graph.nodes
    assert "Could not parse Compose YAML: compose.yaml" in graph.warnings
    # Different supported Python versions can reject deep unary syntax at either
    # the syntax or resource limit before producing an AST.
    assert any("unary.py" in warning for warning in graph.warnings)


def test_monorepo_python_roots_tsconfig_aliases_and_file_vs_index_precedence(tmp_path):
    write(tmp_path, "backend/pyproject.toml", "[project]\nname = 'app'\n")
    write(tmp_path, "backend/app/__init__.py", "")
    write(tmp_path, "backend/app/models.py", "class Item:\n    pass\n")
    write(tmp_path, "backend/app/main.py", "from app.models import Item\n")
    write(
        tmp_path,
        "frontend/tsconfig.json",
        '{\n  // JSONC comment\n  "compilerOptions": {\n'
        '    "paths": { "@/*": ["./src/*"], }\n  }\n}\n',
    )
    write(tmp_path, "frontend/src/client/index.ts", "export const ok = 1;\n")
    write(tmp_path, "frontend/src/routes/_layout.tsx", "export const Layout = () => null;\n")
    write(tmp_path, "frontend/src/routes/_layout/index.tsx", "export const Home = () => null;\n")
    write(
        tmp_path,
        "frontend/src/routeTree.ts",
        "import { ok } from '@/client';\nimport { Layout } from './routes/_layout';\n",
    )
    graph = index_repository(tmp_path)
    assert ("File:backend/app/main.py", "File:backend/app/models.py") in dependencies(
        graph, "import"
    )
    assert ("File:frontend/src/routeTree.ts", "File:frontend/src/client/index.ts") in dependencies(
        graph, "import"
    )
    assert (
        "File:frontend/src/routeTree.ts",
        "File:frontend/src/routes/_layout.tsx",
    ) in dependencies(graph, "import")
    assert not any("Ambiguous local import" in warning for warning in graph.warnings)


def test_axios_create_instances_template_routes_and_openapi_clients_link(tmp_path):
    write(
        tmp_path,
        "backend/score.py",
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "@app.get('/document_status/{file_name}')\ndef status(file_name: str):\n    return {}\n"
        "@app.post('/api/v1/items/{id}')\ndef update_item(id: str):\n    return {}\n",
    )
    write(
        tmp_path,
        "frontend/src/API/Index.ts",
        "import axios from 'axios';\n"
        "const api = axios.create({ baseURL: getUrl() });\n"
        "export default api;\n",
    )
    write(
        tmp_path,
        "frontend/src/services/PollingAPI.ts",
        "import api from '../API/Index';\n"
        "export async function poll(fileName: string) {\n"
        "  const endpoint = `/document_status/${fileName}`;\n"
        "  return await api.get(endpoint);\n"
        "}\n",
    )
    write(
        tmp_path,
        "frontend/src/client/client.gen.ts",
        "import { createClient } from './client';\nexport const client = createClient({});\n",
    )
    write(
        tmp_path,
        "frontend/src/client/sdk.gen.ts",
        "import { client } from './client.gen';\n"
        "export function updateItem(options: any) {\n"
        "  return (options?.client ?? client).post({ url: '/api/v1/items/{id}', ...options });\n"
        "}\n",
    )
    graph = index_repository(tmp_path)
    assert dependencies(graph, "http") == {
        ("File:frontend/src/services/PollingAPI.ts", "File:backend/score.py"),
        ("File:frontend/src/client/sdk.gen.ts", "File:backend/score.py"),
    }
    assert any(
        edge.source == "File:frontend/src/services/PollingAPI.ts"
        and edge.target == "Endpoint:GET /document_status/{file_name}"
        and edge.type == "CALLS_ROUTE"
        for edge in graph.edges
    )


def test_polyglot_env_reads_dockerfile_declarations_and_cross_language_http(tmp_path):
    write(tmp_path, "Dockerfile", "ARG BUILD_ENV\nENV QUOTE_PORT=8090 EMAIL_PORT=8080\n")
    write(
        tmp_path,
        "checkout/main.go",
        'package main\nimport ("net/http"; "os")\nconst kafkaKey = "KAFKA_ADDR"\n'
        "func mustMapEnv(dst *string, k string) { *dst = os.Getenv(k) }\n"
        'func run() {\n  var email string\n  mustMapEnv(&email, "EMAIL_ADDR")\n'
        "  _ = os.Getenv(kafkaKey)\n"
        "  req, _ := http.NewRequestWithContext(\n"
        '    ctx, http.MethodPost, email+"/send_order_confirmation", nil)\n'
        "  _ = req\n}\n",
    )
    write(
        tmp_path,
        "email/email_server.rb",
        'require "sinatra"\nset :port, ENV["EMAIL_PORT"]\n'
        'post "/send_order_confirmation" do\n  "ok"\nend\n',
    )
    write(
        tmp_path,
        "quote/routes.php",
        "<?php\n$port = getenv('QUOTE_PORT');\n"
        "$app->post('/getquote', function ($req, $res) {});\n",
    )
    write(
        tmp_path,
        "shipping/quote.rs",
        "use std::env;\nasync fn call_quote() {\n"
        '  let addr = format!("{}{}", env::var("QUOTE_ADDR").unwrap(), "/getquote");\n'
        "  client.post(addr);\n}\n",
    )
    write(
        tmp_path,
        "fraud/main.kt",
        'fun main() { val b = System.getenv("KAFKA_ADDR") }\n',
    )
    write(
        tmp_path,
        "accounting/Consumer.cs",
        "class Consumer {\n"
        '  string dsn = Environment.GetEnvironmentVariable("DB_CONNECTION_STRING");\n}\n',
    )
    write(
        tmp_path,
        "flagd/runtime.exs",
        '# System.get_env("COMMENTED_OUT_KEY")\nport = System.get_env("FLAGD_UI_PORT")\n',
    )
    graph = index_repository(tmp_path)
    reads = {(e.source, e.target) for e in graph.edges if e.type == "READS_ENV"}
    declares = {(e.source, e.target) for e in graph.edges if e.type == "DECLARES_ENV"}
    assert ("File:Dockerfile", "EnvVar:BUILD_ENV") in declares
    assert ("File:Dockerfile", "EnvVar:QUOTE_PORT") in declares
    assert ("File:checkout/main.go", "EnvVar:KAFKA_ADDR") in reads
    assert ("File:checkout/main.go", "EnvVar:EMAIL_ADDR") in reads
    assert ("File:email/email_server.rb", "EnvVar:EMAIL_PORT") in reads
    assert ("File:quote/routes.php", "EnvVar:QUOTE_PORT") in reads
    assert ("File:shipping/quote.rs", "EnvVar:QUOTE_ADDR") in reads
    assert ("File:fraud/main.kt", "EnvVar:KAFKA_ADDR") in reads
    assert ("File:accounting/Consumer.cs", "EnvVar:DB_CONNECTION_STRING") in reads
    assert ("File:flagd/runtime.exs", "EnvVar:FLAGD_UI_PORT") in reads
    assert "EnvVar:COMMENTED_OUT_KEY" not in graph.nodes
    assert dependencies(graph, "http") == {
        ("File:checkout/main.go", "File:email/email_server.rb"),
        ("File:shipping/quote.rs", "File:quote/routes.php"),
    }


def test_fastapi_add_api_route_locust_client_and_leading_ts_base_url(tmp_path):
    write(
        tmp_path,
        "backend/score.py",
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        'app.add_api_route("/health", lambda: {"ok": True})\n'
        '@app.post("/post_processing")\n'
        "def post_proc(): return {}\n",
    )
    write(
        tmp_path,
        "backend/locustperf.py",
        "from locust import TaskSet\n"
        "class UserBehavior(TaskSet):\n"
        "    def check(self):\n"
        '        self.client.get("/health")\n'
        '        self.client.get("/sources_list")\n',
    )
    write(
        tmp_path,
        "frontend/PostProcessing.ts",
        "import axios from 'axios';\n"
        "const url = () => 'http://localhost:8000';\n"
        "export const run = () => axios.post(`${url()}/post_processing`, {});\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:backend/score.py", "Endpoint:GET /health") in exposes
    assert ("File:backend/locustperf.py", "Endpoint:GET /health") in calls
    assert ("File:backend/locustperf.py", "Endpoint:GET /sources_list") in calls
    assert ("File:frontend/PostProcessing.ts", "Endpoint:POST /post_processing") in calls


def test_fastapi_subclass_and_sveltekit_exported_url_const_routes(tmp_path):
    write(
        tmp_path,
        "backend/routes.py",
        "from fastapi import FastAPI\n"
        "class App(FastAPI):\n"
        "    @staticmethod\n"
        "    def create_app():\n"
        "        app = App()\n"
        '        @app.post("/reset")\n'
        "        def reset(): return {}\n"
        '        @app.get("/config/")\n'
        "        def cfg(): return {}\n"
        "        return app\n",
    )
    write(tmp_path, "svelte.config.js", "export default { kit: {} };\n")
    write(tmp_path, "tsconfig.json", '{"extends": "./.svelte-kit/tsconfig.json"}\n')
    write(
        tmp_path,
        "src/lib/constants.ts",
        "export const WEBUI_BASE_URL = browser ? 'http://localhost:8080' : '';\n"
        "export const WEBUI_API_BASE_URL = `${WEBUI_BASE_URL}/api/v1`;\n",
    )
    write(
        tmp_path,
        "src/lib/index.ts",
        "export { WEBUI_API_BASE_URL } from './constants';\n",
    )
    write(
        tmp_path,
        "src/lib/apis/evaluations/index.ts",
        "import { WEBUI_API_BASE_URL } from '$lib/constants';\n"
        "import * as lib from '$lib';\n"
        "export const getAll = () => fetch(`${WEBUI_API_BASE_URL}/evaluations/feedbacks/all`);\n"
        "export const getBoard = () =>\n"
        "  fetch(lib.WEBUI_API_BASE_URL + '/evaluations/leaderboard');\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    imports = {(e.source, e.target) for e in graph.edges if e.type == "IMPORTS"}
    assert ("File:backend/routes.py", "Endpoint:POST /reset") in exposes
    assert ("File:backend/routes.py", "Endpoint:GET /config/") in exposes
    assert ("File:src/lib/apis/evaluations/index.ts", "File:src/lib/constants.ts") in imports
    assert (
        "File:src/lib/apis/evaluations/index.ts",
        "Endpoint:GET /api/v1/evaluations/feedbacks/all",
    ) in calls
    assert (
        "File:src/lib/apis/evaluations/index.ts",
        "Endpoint:GET /api/v1/evaluations/leaderboard",
    ) in calls


def test_rust_axum_routes_and_openapi_fetch_uppercase_client_calls(tmp_path):
    write(
        tmp_path,
        "rust/frontend/src/server.rs",
        "fn app() -> Router {\n"
        "    Router::new()\n"
        '        .route("/api/v2/collections/{crn}", get(get_collection_by_crn))\n'
        "        .route(\n"
        '            "/api/v2/items",\n'
        "            axum::routing::get(list_items).post(create_item),\n"
        "        )\n"
        "}\n",
    )
    write(
        tmp_path,
        "web/requests.ts",
        "export function send(req: unknown) {\n"
        '  return getClient().POST("/api/v2/items", { body: req });\n'
        "}\n"
        "export function readCache(cache: Map<string, string>) {\n"
        '  return cache.get("/not/an/http/call");\n'
        "}\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:rust/frontend/src/server.rs", "Endpoint:GET /api/v2/collections/{crn}") in exposes
    assert ("File:rust/frontend/src/server.rs", "Endpoint:GET /api/v2/items") in exposes
    assert ("File:rust/frontend/src/server.rs", "Endpoint:POST /api/v2/items") in exposes
    assert ("File:web/requests.ts", "Endpoint:POST /api/v2/items") in calls
    assert ("File:web/requests.ts", "Endpoint:GET /not/an/http/call") not in calls


def test_ts_object_urls_fetch_wrappers_nginx_proxy_and_py_fstring_client(tmp_path):
    write(
        tmp_path,
        "deployment/nginx/app.conf.template",
        "location /api/ {\n    rewrite ^/api(/.*)$ $1 break;\n    proxy_pass http://api:8080;\n}\n",
    )
    write(
        tmp_path,
        "backend/api.py",
        "from fastapi import APIRouter\n"
        'user_router = APIRouter(prefix="/skills")\n'
        '@user_router.get("")\n'
        "def list_skills(): return []\n"
        '@user_router.post("/custom/batch")\n'
        "def batch(): return {}\n"
        '@user_router.get("/custom/{skill_id}/versions")\n'
        "def versions(skill_id: str): return []\n",
    )
    write(
        tmp_path,
        "backend/http_client.py",
        "import httpx\n"
        "class _Proxy:\n"
        "    def __getattr__(self, name):\n"
        "        return getattr(httpx.Client(), name)\n"
        "client = _Proxy()\n",
    )
    write(
        tmp_path,
        "backend/test_skills.py",
        "import os\n"
        "from backend.http_client import client\n"
        'API_URL = os.environ["API_URL"]\n'
        "def check(skill_id: str):\n"
        '    return client.get(f"{API_URL}/skills/custom/{skill_id}/versions")\n',
    )
    write(
        tmp_path,
        "web/src/lib/fetcher.ts",
        "export const errorHandlingFetcher = async <T>(url: string): Promise<T> =>\n"
        "  (await fetch(url)).json();\n"
        "export async function errorHandlingFetchWith<T>(\n"
        "  url: string, init: RequestInit\n"
        "): Promise<T> {\n"
        "  return (await fetch(url, init)).json();\n"
        "}\n",
    )
    write(
        tmp_path,
        "web/src/lib/swr-keys.ts",
        "export const SWR_KEYS = {\n"
        '  userSkills: "/api/skills",\n'
        "  userSkill: (id: string) => `/api/skills/${id}`,\n"
        "} as const;\n",
    )
    write(
        tmp_path,
        "web/src/lib/skills/api.ts",
        'import { errorHandlingFetcher, errorHandlingFetchWith } from "../fetcher";\n'
        'import { SWR_KEYS } from "../swr-keys";\n'
        "function send<T>(url: string, method: string, body?: unknown): Promise<T> {\n"
        "  if (body === undefined) return errorHandlingFetchWith<T>(url, { method });\n"
        "  return errorHandlingFetchWith<T>(url, { method, body: JSON.stringify(body) });\n"
        "}\n"
        "export function uploadBatch(body: unknown) {\n"
        '  return send(`${SWR_KEYS.userSkills}/custom/batch`, "POST", body);\n'
        "}\n"
        "export function useSkills() {\n"
        "  return useSWR(SWR_KEYS.userSkills, errorHandlingFetcher);\n"
        "}\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:backend/api.py", "Endpoint:GET /skills") in exposes
    assert ("File:backend/api.py", "Endpoint:POST /skills/custom/batch") in exposes
    assert ("File:web/src/lib/skills/api.ts", "Endpoint:POST /skills/custom/batch") in calls
    assert ("File:web/src/lib/skills/api.ts", "Endpoint:GET /skills") in calls
    assert (
        "File:backend/test_skills.py",
        "Endpoint:GET /skills/custom/{skill_id}/versions",
    ) in calls


def test_ts_string_literal_union_and_ternary_template_url_expansion(tmp_path):
    write(
        tmp_path,
        "api/routes.py",
        "from fastapi import APIRouter\n"
        'router = APIRouter(prefix="/plugins")\n'
        '@router.post("/{plugin_id}/versions/{version_id}/approve")\n'
        "def approve(plugin_id: str, version_id: str): return {}\n"
        '@router.post("/{plugin_id}/versions/{version_id}/deny")\n'
        "def deny(plugin_id: str, version_id: str): return {}\n"
        '@router.post("/{plugin_id}/enable")\n'
        "def enable(plugin_id: str): return {}\n"
        '@router.post("/{plugin_id}/disable")\n'
        "def disable(plugin_id: str): return {}\n",
    )
    write(
        tmp_path,
        "web/api.ts",
        'type Decision = "approve" | "deny";\n'
        "export function review(pluginId: string, versionId: string, decision: Decision) {\n"
        "  return fetch(\n"
        "    `/plugins/${pluginId}/versions/${versionId}/${decision}`,\n"
        '    { method: "POST" },\n'
        "  );\n"
        "}\n"
        "export function toggle(pluginId: string, on: boolean) {\n"
        "  return fetch(\n"
        '    `/plugins/${pluginId}/${on ? "enable" : "disable"}`,\n'
        '    { method: "POST" },\n'
        "  );\n"
        "}\n",
    )
    graph = index_repository(tmp_path)
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert (
        "File:web/api.ts",
        "Endpoint:POST /plugins/{plugin_id}/versions/{version_id}/approve",
    ) in calls
    assert (
        "File:web/api.ts",
        "Endpoint:POST /plugins/{plugin_id}/versions/{version_id}/deny",
    ) in calls
    assert ("File:web/api.ts", "Endpoint:POST /plugins/{plugin_id}/enable") in calls
    assert ("File:web/api.ts", "Endpoint:POST /plugins/{plugin_id}/disable") in calls


def test_python_imported_url_prefix_const_and_unknown_prefix_guard(tmp_path):
    write(tmp_path, "pkg/route_utils.py", 'API_PREFIX = "/gradio_api"\n')
    write(
        tmp_path,
        "pkg/routes.py",
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        '@app.post("/gradio_api/upload")\n'
        "def upload(): return {}\n",
    )
    write(
        tmp_path,
        "pkg/test_routes.py",
        "from fastapi.testclient import TestClient\n"
        "from pkg.route_utils import API_PREFIX\n"
        "client = TestClient(None)\n"
        "def test_ok():\n"
        '    client.post(f"{API_PREFIX}/upload")\n'
        "def test_unknown_prefix(unknown_prefix: str):\n"
        '    client.post(f"{unknown_prefix}/upload")\n',
    )
    graph = index_repository(tmp_path)
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:pkg/test_routes.py", "Endpoint:POST /gradio_api/upload") in calls
    assert ("File:pkg/test_routes.py", "Endpoint:POST /upload") not in calls


def test_go_gin_nested_group_routes_and_request_client_calls(tmp_path):
    write(
        tmp_path,
        "internal/router/router.go",
        "package router\n"
        "func Setup(engine *gin.Engine) {\n"
        '    v1 := engine.Group("/api/v1")\n'
        '    system := v1.Group("/system")\n'
        '    system.GET("/variables", listVars)\n'
        '    system.PUT("/variables", setVar)\n'
        '    tokens := system.Group("/tokens")\n'
        '    tokens.GET("", listTokens)\n'
        "}\n",
    )
    write(
        tmp_path,
        "internal/cli/cmd.go",
        "package cli\n"
        "func run(httpClient *HTTPClient) {\n"
        '    httpClient.Request(1, "PUT", "/api/v1/system/variables", "api", nil, nil)\n'
        "}\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:internal/router/router.go", "Endpoint:GET /api/v1/system/variables") in exposes
    assert ("File:internal/router/router.go", "Endpoint:PUT /api/v1/system/variables") in exposes
    assert ("File:internal/router/router.go", "Endpoint:GET /api/v1/system/tokens") in exposes
    assert ("File:internal/cli/cmd.go", "Endpoint:PUT /api/v1/system/variables") in calls


def test_dotted_testclient_ts_class_fetch_wrapper_and_generic_request_object(tmp_path):
    write(
        tmp_path,
        "api/routes.py",
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        '@router.post("/auth/user/email")\n'
        "def update_email(): return {}\n",
    )
    write(
        tmp_path,
        "api/routes_test.py",
        "import fastapi\n"
        "import fastapi.testclient\n"
        "app = fastapi.FastAPI()\n"
        "client = fastapi.testclient.TestClient(app)\n"
        "def test_email():\n"
        '    client.post("/auth/user/email", json="a@b.com")\n',
    )
    write(
        tmp_path,
        "web/client.ts",
        "export default class BackendAPI {\n"
        "  updateUserEmail(email: string) {\n"
        '    return this._request("POST", "/auth/user/email", { email });\n'
        "  }\n"
        "  private _request(method: string, path: string, payload?: unknown) {\n"
        "    return this._makeClientRequest(method, path, payload);\n"
        "  }\n"
        "  private async _makeClientRequest(method: string, path: string, payload?: unknown) {\n"
        "    let url = buildClientUrl(path);\n"
        "    return fetch(url, { method, body: JSON.stringify(payload) });\n"
        "  }\n"
        "}\n"
        "export function resolveWorkflow(http: any) {\n"
        '  return http.request({ url: "/internal/workflows/resolve", method: "POST" });\n'
        "}\n",
    )
    graph = index_repository(tmp_path)
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:api/routes_test.py", "Endpoint:POST /auth/user/email") in calls
    assert ("File:web/client.ts", "Endpoint:POST /auth/user/email") in calls
    assert ("File:web/client.ts", "Endpoint:POST /internal/workflows/resolve") in calls


def test_go_del_alias_pytest_client_fixture_and_const_url_rule(tmp_path):
    write(
        tmp_path,
        "web/api/v1/api.go",
        "package v1\n"
        "func Register(r *Router) {\n"
        '    r.Del("/admin/tsdb/delete_series", dropSeries)\n'
        "}\n",
    )
    write(
        tmp_path,
        "server/routes.py",
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        'PERM_ROUTE = "/api/2.0/mlflow/permissions"\n'
        'app.add_url_rule(PERM_ROUTE, view_func=create_perm, methods=["POST"])\n',
    )
    write(
        tmp_path,
        "tests/server/api/test_admin.py",
        "async def test_settings(client):\n"
        '    resp = await client.get("/admin/settings")\n'
        "    assert resp.status_code == 200\n",
    )
    graph = index_repository(tmp_path)
    exposes = {(e.source, e.target) for e in graph.edges if e.type == "EXPOSES_ROUTE"}
    calls = {(e.source, e.target) for e in graph.edges if e.type == "CALLS_ROUTE"}
    assert ("File:web/api/v1/api.go", "Endpoint:DELETE /admin/tsdb/delete_series") in exposes
    assert ("File:server/routes.py", "Endpoint:POST /api/2.0/mlflow/permissions") in exposes
    assert ("File:tests/server/api/test_admin.py", "Endpoint:GET /admin/settings") in calls
