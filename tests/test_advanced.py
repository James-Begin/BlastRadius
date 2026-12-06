"""Cross-stack enrichment, plus the cases where linking would be a guess
so we stay quiet instead."""

import json
from pathlib import Path

from blastradius.advanced import enrich_source_graph
from blastradius.graph import Graph
from blastradius.indexer import index_repository


def write(root: Path, files: dict[str, str]) -> None:
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)


def enriched(root: Path, files: dict[str, str]) -> Graph:
    write(root, files)
    graph = index_repository(root)
    enrich_source_graph(graph, root)
    return graph


def deps(graph: Graph, kind: str) -> set[tuple[str, str]]:
    return {
        (e.source.removeprefix("File:"), e.target.removeprefix("File:"))
        for e in graph.edges
        if e.type == "DEPENDS_ON" and e.properties.get("kind") == kind
    }


def relations(graph: Graph, kind: str) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in graph.edges if e.type == kind}


def test_python_alias_nested_method_calls_and_parameter_dispatch(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/math.py": "def total(value):\n    return value\n",
            "pkg/main.py": "from .math import total as calculate\n"
            "def run(value):\n    return calculate(value)\n"
            "def total(value):\n    return value\n"
            "def dynamic(total):\n    return total(1)\n"
            "class Worker:\n    def work(self):\n        return self.finish()\n"
            "    def finish(self):\n        return run(1)\n"
            "def outer():\n    def local():\n        return 1\n    return local()\n",
        },
    )
    calls = relations(graph, "CALLS")
    assert ("Symbol:pkg/main.py:run:2", "Symbol:pkg/math.py:total:1") in calls
    assert ("Symbol:pkg/main.py:work:9", "Symbol:pkg/main.py:finish:11") in calls
    assert ("Symbol:pkg/main.py:finish:11", "Symbol:pkg/main.py:run:2") in calls
    assert ("Symbol:pkg/main.py:outer:13", "Symbol:pkg/main.py:local:14") in calls
    assert not any(source == "Symbol:pkg/main.py:dynamic:6" for source, _ in calls)
    assert ("pkg/main.py", "pkg/math.py") in deps(graph, "call")


def test_typescript_call_resolution_covers_aliases_namespaces_and_arrows(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "math.ts": "export function total(value: number) { return value; }\n"
            "export default function multiply(value: number) { return value; }\n",
            "main.ts": "import multiply, {total as sum} from './math';\n"
            "import * as math from './math';\n"
            "export function run(value: number) { return sum(value) + "
            "math.total(value) + multiply(value); }\n"
            "const outer = () => { const inner = () => 1; return inner(); };\n"
            "function dynamic(sum: (value:number)=>number) { return sum(1); }\n",
        },
    )
    calls = relations(graph, "CALLS")
    assert ("Symbol:main.ts:run:3", "Symbol:math.ts:total:1") in calls
    assert ("Symbol:main.ts:run:3", "Symbol:math.ts:multiply:2") in calls
    assert ("Symbol:main.ts:outer:4", "Symbol:main.ts:inner:4") in calls
    assert not any(source == "Symbol:main.ts:dynamic:5" for source, _ in calls)


def test_signatures_never_export_literal_defaults_annotations_or_docstrings(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "main.py": "def run(key='private-default', *, url='private-url'):\n"
            "    '''private-docstring'''\n    return key\n",
            "main.ts": "export function run(key = 'private-ts-default') { return key; }\n",
        },
    )
    serialized = json.dumps(graph.to_dict())
    assert "private-" not in serialized
    assert graph.nodes["Symbol:main.py:run:1"].properties["signature"] == "run(key, url)"
    assert graph.nodes["Symbol:main.ts:run:1"].properties["signature"] == "run(key)"


def test_compose_contexts_scope_environment_keys_without_cross_service_links(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "compose.yaml": "services:\n  api:\n    build: ./api\n    env_file: ./api/runtime.env\n"
            "    environment:\n      ENABLED: private-api-value\n"
            "  worker:\n    build: ./worker\n    env_file: ./worker/runtime.env\n"
            "    environment:\n      ENABLED: private-worker-value\n",
            "api/main.py": "import os\nENABLED = os.getenv('ENABLED')\n",
            "api/runtime.env": "ENABLED=private-api-file\n",
            "worker/main.py": "import os\nENABLED = os.getenv('ENABLED')\n",
            "worker/runtime.env": "ENABLED=private-worker-file\n",
        },
    )
    assert ("api/main.py", "api/runtime.env") in deps(graph, "env")
    assert ("worker/main.py", "worker/runtime.env") in deps(graph, "env")
    assert ("api/main.py", "worker/runtime.env") not in deps(graph, "env")
    assert ("worker/main.py", "api/runtime.env") not in deps(graph, "env")
    assert ("Service:compose.yaml:api", "File:api/main.py") in relations(graph, "OWNS_FILE")
    assert ("File:api/main.py", "EnvVar:compose.yaml:api:ENABLED") in relations(graph, "READS_ENV")
    assert "private-" not in json.dumps(graph.to_dict())


def test_longest_build_context_and_exact_compose_keys(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "compose.yaml": "services:\n  web:\n    build: .\n    environment:\n"
            "      WEB_ONLY: private\n"
            "  api:\n    build: ./api\n    environment:\n      API_ONLY: private\n",
            "api/main.py": "import os\na=os.getenv('API_ONLY')\nb=os.getenv('WEB_ONLY')\n",
            "web/main.js": "console.log(process.env.API_ONLY);\n",
        },
    )
    assert graph.nodes["File:api/main.py"].properties["services"] == ["Service:compose.yaml:api"]
    assert ("web/main.js", "compose.yaml") not in deps(graph, "env")


def test_unscoped_environment_stays_explicitly_heuristic(tmp_path):
    graph = enriched(
        tmp_path, {"main.py": "import os\nos.getenv('KEY')\n", "example.env": "KEY=private\n"}
    )
    edges = [e for e in graph.edges if e.type == "DEPENDS_ON" and e.properties.get("kind") == "env"]
    assert len(edges) == 1
    assert edges[0].properties["confidence"] == "heuristic"


def test_shared_compose_context_does_not_claim_runtime_service_identity(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "compose.yaml": "services:\n  one:\n    build: .\n    environment:\n"
            "      KEY: private\n"
            "  two:\n    build: .\n    environment:\n      KEY: private\n",
            "main.py": "import os\nKEY=os.getenv('KEY')\n"
            "@app.get('/items')\ndef items():\n    return []\n",
            "client.ts": "fetch('http://one/items');\n",
        },
    )
    assert graph.nodes["File:main.py"].properties["service_scope_ambiguous"] is True
    assert not deps(graph, "env")
    assert not deps(graph, "http")
    assert any("Shared Compose build context" in warning for warning in graph.warnings)


def test_absolute_compose_service_hosts_disambiguate_identical_http_paths(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "compose.yaml": "services:\n  api:\n    build: ./api\n"
            "  other:\n    build: ./other\n  web:\n    build: ./web\n",
            "api/main.py": "@app.get('/items')\ndef items():\n    return []\n",
            "other/main.py": "@app.get('/items')\ndef items():\n    return []\n",
            "web/api.ts": "export function load() { return fetch('http://api:8000/items'); }\n",
            "web/external.ts": "fetch('https://unknown.test/items');\n",
        },
    )
    assert deps(graph, "http") == {("web/api.ts", "api/main.py")}
    assert not any("http://api:8000" in warning for warning in graph.warnings)
    assert ("Symbol:web/api.ts:load:1", "Endpoint:compose.yaml:api:GET /items") in relations(
        graph, "CALLS_ROUTE"
    )
    assert ("Symbol:api/main.py:items:2", "Endpoint:compose.yaml:api:GET /items") in relations(
        graph, "EXPOSES_ROUTE"
    )


def test_cross_file_nested_router_prefixes_replace_stale_unprefixed_providers(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "api/__init__.py": "",
            "api/routes.py": "from fastapi import APIRouter\nrouter=APIRouter(prefix='/v2')\n"
            "@router.get('/items')\ndef items():\n    return []\n",
            "api/main.py": "from fastapi import FastAPI, APIRouter\n"
            "from .routes import router as child\n"
            "app=FastAPI()\nparent=APIRouter(prefix='/admin')\n"
            "parent.include_router(child, prefix='/nested')\n"
            "app.include_router(parent, prefix='/api')\n",
            "web.ts": "export function load() { return fetch('/api/admin/nested/v2/items'); }\n",
        },
    )
    assert deps(graph, "http") == {("web.ts", "api/routes.py")}
    exposed = relations(graph, "EXPOSES_ROUTE")
    assert ("File:api/routes.py", "Endpoint:GET /api/admin/nested/v2/items") in exposed
    assert ("File:api/routes.py", "Endpoint:GET /v2/items") not in exposed
    assert ("Symbol:api/routes.py:items:4", "Endpoint:GET /api/admin/nested/v2/items") in exposed


def test_unknown_router_mount_prefix_does_not_keep_false_unmounted_route(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "routes.py": "from fastapi import APIRouter\nrouter=APIRouter()\n"
            "@router.get('/items')\ndef items():\n    return []\n",
            "main.py": "from fastapi import FastAPI\nfrom routes import router\napp=FastAPI()\n"
            "app.include_router(router, prefix=unknown)\n",
            "web.js": "fetch('/items');\n",
        },
    )
    assert not deps(graph, "http")
    assert not any(source == "File:routes.py" for source, _ in relations(graph, "EXPOSES_ROUTE"))
    assert any("Unresolved mounted router prefix" in warning for warning in graph.warnings)


def test_sql_ddl_queries_models_and_alembic_project_file_dependencies(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "schema.sql": "CREATE TABLE users (id integer);\nCREATE TABLE orders (id integer);\n",
            "models.py": "from sqlmodel import SQLModel\nclass User(SQLModel, table=True):\n"
            "    __tablename__='users'\n    id: int\n",
            "api.py": "from sqlmodel import select\nfrom models import User\n"
            "def load(session):\n    return session.exec(select(User))\n"
            'def raw(connection):\n    return connection.execute("SELECT id FROM users '
            "WHERE secret='private-value'\")\n",
            "migration.py": "from alembic import op\ndef upgrade():\n"
            "    op.add_column('users', column)\n",
            "web.ts": "export function load(db) { return db.query('SELECT id FROM orders'); }\n",
        },
    )
    assert ("File:api.py", "Contract:sql:users") in relations(graph, "READS_CONTRACT")
    assert ("Symbol:api.py:load:3", "Contract:sql:users") in relations(graph, "READS_CONTRACT")
    assert ("File:migration.py", "Contract:sql:users") in relations(graph, "WRITES_CONTRACT")
    assert ("File:models.py", "Contract:sql:users") in relations(graph, "DECLARES_CONTRACT")
    assert ("api.py", "models.py") in deps(graph, "contract")
    assert ("api.py", "schema.sql") in deps(graph, "contract")
    assert ("web.ts", "schema.sql") in deps(graph, "contract")
    assert "private-value" not in json.dumps(graph.to_dict())


def test_sql_comments_values_and_nonexecuted_docs_do_not_create_contracts(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "main.py": "documentation='SELECT * FROM invented'\n"
            "def load(db):\n    return db.execute(\"SELECT 'FROM private_table' "
            'FROM real_table -- JOIN comment_table")\n',
            "query.sql": "WITH temp AS (SELECT id FROM actual) SELECT id FROM temp;\n",
        },
    )
    names = {node.properties["name"] for node in graph.nodes.values() if node.label == "Contract"}
    assert names == {"real_table", "actual"}


def test_proto_packages_messages_services_imports_and_generated_python_ts_references(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "proto/common.proto": 'syntax="proto3"; package shop; message Item { string id=1; }\n',
            "proto/shop.proto": 'syntax="proto3"; package shop; import "common.proto";\n'
            "message Cart { Item item=1; } service Orders { rpc Checkout(Cart) returns (Item); }\n",
            "api.py": "from generated.shop_pb2 import Cart as Basket\n"
            "def load():\n    return Basket()\n",
            "web.ts": "import {Cart as Basket} from './generated/shop';\n"
            "export function load(value: Basket) { return value; }\n",
        },
    )
    assert "Contract:proto:shop.Cart" in graph.nodes
    assert "Contract:proto:shop.Orders" in graph.nodes
    assert ("Contract:proto:shop.Cart", "Contract:proto:shop.Item") in relations(
        graph, "USES_CONTRACT"
    )
    assert ("File:proto/shop.proto", "File:proto/common.proto") in relations(graph, "IMPORTS")
    assert ("File:api.py", "Contract:proto:shop.Cart") in relations(graph, "READS_CONTRACT")
    assert ("File:web.ts", "Contract:proto:shop.Cart") in relations(graph, "READS_CONTRACT")
    assert ("File:proto/shop.proto", "Endpoint:GRPC /shop.Orders/Checkout") in relations(
        graph, "EXPOSES_ROUTE"
    )
    assert ("api.py", "proto/shop.proto") in deps(graph, "contract")


def test_proto_generated_type_names_must_be_unambiguous_and_import_provenance_required(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "a.proto": 'syntax="proto3"; package one; message User { string id=1; }\n',
            "b.proto": 'syntax="proto3"; package two; message User { string id=1; }\n',
            "generated.py": "from generated.shared_pb2 import User\nvalue=User()\n",
            "unrelated.py": "class User: pass\nvalue=User()\n",
        },
    )
    assert not any(
        source in {"File:generated.py", "File:unrelated.py"}
        for source, _ in relations(graph, "READS_CONTRACT")
    )


def test_enrichment_is_deterministic_idempotent_and_respects_existing_file_admission(tmp_path):
    files = {
        ".gitignore": "excluded/\n",
        "main.py": "def run():\n    return 1\n",
        "excluded/secret.py": "def private():\n    return 'private'\n",
    }
    graph = enriched(tmp_path, files)
    before = graph.to_dict()
    enrich_source_graph(graph, tmp_path)
    assert graph.to_dict() == before
    assert enriched(tmp_path, files).to_dict() == before
    assert "excluded/secret.py" not in json.dumps(before)


def test_mounted_subapplication_excludes_standalone_path_and_flask_prefix_override(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "sub.py": "from fastapi import FastAPI\nchild=FastAPI()\n"
            "@child.get('/items')\ndef items():\n    return []\n",
            "main.py": "from fastapi import FastAPI\nfrom sub import child\napp=FastAPI()\n"
            "app.mount('/sub', child)\n",
            "flask_app.py": "from flask import Blueprint, Flask\napp=Flask(__name__)\n"
            "bp=Blueprint('name', __name__, url_prefix='/old')\n"
            "@bp.get('/items')\ndef items():\n    return []\n"
            "app.register_blueprint(bp, url_prefix='/new')\n",
        },
    )
    exposed = relations(graph, "EXPOSES_ROUTE")
    assert ("File:sub.py", "Endpoint:GET /sub/items") in exposed
    assert ("File:sub.py", "Endpoint:GET /items") not in exposed
    assert ("File:flask_app.py", "Endpoint:GET /new/items") in exposed
    assert ("File:flask_app.py", "Endpoint:GET /new/old/items") not in exposed


def test_call_resolution_excludes_outer_parameter_dispatch(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "main.py": "def target():\n    return 1\n"
            "def outer(target):\n    def inner():\n        return target()\n    return inner()\n",
            "main.ts": "function target(){ return 1; }\n"
            "function outer(target){ function inner(){ return target(); } return inner(); }\n",
        },
    )
    assert not any(
        target.startswith("Symbol:main.py:target:") or target.startswith("Symbol:main.ts:target:")
        for _, target in relations(graph, "CALLS")
    )


def test_cyclic_router_mounts_warn_without_unbounded_recursion(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "main.py": "from fastapi import APIRouter\na=APIRouter()\nb=APIRouter()\n"
            "@a.get('/items')\ndef items():\n    return []\n"
            "a.include_router(b)\nb.include_router(a)\n",
        },
    )
    assert not relations(graph, "EXPOSES_ROUTE")
    assert any("router mount" in warning for warning in graph.warnings)


def test_alembic_index_names_and_sql_prefixes_do_not_fabricate_tables(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "migration.py": "from alembic import op\ndef upgrade():\n"
            "    op.drop_index('not_a_table')\n",
            "main.py": "db.execute('UPDATEusers')\ndb.execute('TRUNCATE TABLE actual')\n",
        },
    )
    assert {
        node.properties["name"] for node in graph.nodes.values() if node.label == "Contract"
    } == {"actual"}


def test_proto_generated_go_java_csharp_and_namespace_references(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "shop.proto": 'syntax="proto3"; package shop; message Cart { string id=1; }\n',
            "main.go": 'package main\nimport (\n pb "project/generated/shop"\n)\n'
            "func load() *pb.Cart { return &pb.Cart{} }\n",
            "Main.java": "import shop.Cart;\nclass Main { Cart load(){ return new Cart(); } }\n",
            "Main.cs": "using Shop;\nclass Main { Cart Load(){ return new Cart(); } }\n",
            "main.ts": "import * as pb from './generated/shop';\nconst cart = new pb.Cart();\n",
            "main.py": "from generated import shop_pb2 as pb\ncart=pb.Cart()\n",
        },
    )
    readers = {
        source
        for source, target in relations(graph, "READS_CONTRACT")
        if target == "Contract:proto:shop.Cart" and source.startswith("File:")
    }
    assert readers >= {
        "File:main.go",
        "File:Main.java",
        "File:Main.cs",
        "File:main.ts",
        "File:main.py",
    }


def test_proto_duplicate_definitions_warn_and_dont_choose_arbitrary_provider(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "a.proto": 'syntax="proto3"; package shop; message Cart { string id=1; }\n',
            "b.proto": 'syntax="proto3"; package shop; message Cart { string name=1; }\n',
            "main.py": "from generated.shop_pb2 import Cart\ncart=Cart()\n",
        },
    )
    assert graph.nodes["Contract:proto:shop.Cart"].properties["ambiguous"] is True
    assert not any(source == "File:main.py" for source, _ in relations(graph, "READS_CONTRACT"))
    assert "Ambiguous protobuf declaration: shop.Cart" in graph.warnings


def test_generated_proto_import_provenance_ignores_comments_and_strings(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "shop.proto": 'syntax="proto3"; package shop; message Cart { string id=1; }\n',
            "Main.java": "// import generated.shop.Cart;\nclass Main {\n"
            '  String doc = "import generated.shop.Cart";\n  Cart unrelated;\n}\n',
            "main.go": 'package main\n// import "project/generated/shop"\n'
            'var doc = `import "project/generated/shop"`\nvar unrelated Cart\n',
        },
    )
    assert not any(
        source in {"File:Main.java", "File:main.go"}
        for source, _ in relations(graph, "READS_CONTRACT")
    )


def test_pipeline_native_persistence_and_contract_impact_are_integrated(tmp_path):
    from blastradius.pipeline import build_graph
    from blastradius.queries import ImpactAnalyzer
    from blastradius.store import write_graph

    write(
        tmp_path,
        {
            "schema.sql": "CREATE TABLE users (id integer);\n",
            "api.py": "def load(db):\n    return db.execute('SELECT id FROM users')\n",
        },
    )
    graph = build_graph(tmp_path, history=False)
    assert "Contract:sql:users" in graph.nodes
    database = tmp_path / "graph.rl"
    write_graph(graph, database)
    report = ImpactAnalyzer(database).impact(["Contract:sql:users"], hops=2)
    assert "api.py" in json.dumps(report)


def test_compose_dockerfile_subdirs_and_override_manifests_avoid_false_ambiguity(tmp_path):
    graph = enriched(
        tmp_path,
        {
            ".env": "AD_DOCKERFILE=./src/ad/Dockerfile\n",
            "compose.yml": "services:\n  ad:\n    build:\n      context: .\n"
            "      dockerfile: ${AD_DOCKERFILE}\n    environment:\n      AD_KEY: v\n"
            "  backend:\n    build:\n      context: .\n      dockerfile: backend/Dockerfile\n"
            "    environment:\n      DB_URL: v\n",
            "compose.override.yml": "services:\n  backend:\n    build:\n      context: .\n"
            "      dockerfile: backend/Dockerfile\n  playwright:\n    build:\n      context: .\n"
            "      dockerfile: frontend/Dockerfile.playwright\n",
            "src/ad/Dockerfile": "FROM scratch\n",
            "src/ad/main.py": "import os\nx = os.getenv('AD_KEY')\n",
            "backend/Dockerfile": "FROM python:3.12\n",
            "backend/main.py": "import os\ny = os.getenv('DB_URL')\n",
            "frontend/Dockerfile.playwright": "FROM mcr.microsoft.com/playwright\n",
            "frontend/app.ts": "export const x = 1;\n",
        },
    )
    assert not any("Shared Compose build context" in w for w in graph.warnings)
    assert graph.nodes["File:src/ad/main.py"].properties["service_scope_ambiguous"] is False
    assert graph.nodes["File:backend/main.py"].properties["service_scope_ambiguous"] is False
    assert ("src/ad/main.py", "compose.yml") in deps(graph, "env")
    assert ("backend/main.py", "compose.yml") in deps(graph, "env")


def test_env_helper_wrappers_pydantic_settings_and_constant_router_prefixes(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "backend/pyproject.toml": "[project]\nname = 'svc'\n",
            "backend/app/__init__.py": "",
            "backend/app/config.py": "from pydantic_settings import BaseSettings\n"
            "class Settings(BaseSettings):\n    API_V1_STR: str = '/api/v1'\n"
            "    DATABASE_URL: str\n"
            "settings = Settings()\n"
            "import os\ndef get_env(key_name: str, default=None):\n"
            "    return os.getenv(key_name, default)\n",
            "backend/app/routes.py": "from fastapi import APIRouter\n"
            "from app.config import get_env\nrouter = APIRouter()\n"
            "@router.get('/items/{item_id}')\ndef read_item(item_id: str):\n"
            "    return get_env('TRACK_USER_USAGE')\n",
            "backend/app/main.py": "from fastapi import FastAPI\n"
            "from app.config import settings\nfrom app.routes import router\n"
            "app = FastAPI()\napp.include_router(router, prefix=settings.API_V1_STR)\n",
            "frontend/api.ts": (
                "export const getItem = (id: string) => fetch(`/api/v1/items/${id}`);\n"
            ),
        },
    )
    assert ("File:backend/app/config.py", "EnvVar:DATABASE_URL") in relations(graph, "READS_ENV")
    assert ("File:backend/app/routes.py", "EnvVar:TRACK_USER_USAGE") in relations(
        graph, "READS_ENV"
    )
    assert ("File:backend/app/routes.py", "Endpoint:GET /api/v1/items/{item_id}") in relations(
        graph, "EXPOSES_ROUTE"
    )
    assert ("frontend/api.ts", "backend/app/routes.py") in deps(graph, "http")
    assert "Endpoint:GET /items/{item_id}" not in graph.nodes


def test_sql_orm_prisma_cypher_contracts_with_compose_topology(tmp_path):
    graph = enriched(
        tmp_path,
        {
            ".env": "POSTGRES_HOST=postgresql\nPOSTGRES_PASSWORD=super-secret-pw\n",
            "compose.yaml": (
                "services:\n"
                "  postgresql:\n"
                "    image: postgres:16\n"
                "    volumes:\n"
                "      - ./db/init.sql:/docker-entrypoint-initdb.d/init.sql:ro\n"
                "  catalog:\n"
                "    build: ./catalog\n"
                "    depends_on:\n"
                "      postgresql:\n"
                "        condition: service_healthy\n"
                "    environment:\n"
                "      - DB_DSN=postgres://u:${POSTGRES_PASSWORD}@${POSTGRES_HOST}/shop\n"
                "  accounting:\n"
                "    build: ./accounting\n"
                "    environment:\n"
                "      - DB_DSN=Host=${POSTGRES_HOST};Password=${POSTGRES_PASSWORD}\n"
            ),
            "db/init.sql": (
                "GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA accounting TO app;\n"
                'CREATE TABLE accounting."order" (order_id TEXT PRIMARY KEY);\n'
                "CREATE TABLE catalog.products (id TEXT PRIMARY KEY);\n"
            ),
            "catalog/main.go": (
                "package main\nfunc list(db *DB) {\n"
                "  db.QueryContext(ctx, `SELECT id FROM products`)\n"
                '  db.ExecContext(ctx, "LOCK TABLE catalog.products IN ACCESS EXCLUSIVE MODE")\n'
                "}\n"
            ),
            "accounting/Entities.cs": (
                "using System.ComponentModel.DataAnnotations.Schema;\n"
                '[Table("order", Schema = "accounting")]\n'
                "internal class OrderEntity { public string Id { get; set; } }\n"
            ),
            "accounting/Consumer.cs": (
                "class Ctx { public DbSet<OrderEntity> Orders { get; set; } }\n"
                "class Consumer { void Save(Ctx db) { var o = new OrderEntity(); db.Add(o); } }\n"
            ),
            "prisma/schema.prisma": 'model Invoice {\n  id Int @id\n  @@map("invoices")\n}\n',
            "web/billing.ts": (
                "export const run = (prisma: any, sql: any) => {\n"
                "  prisma.invoice.findMany();\n"
                "  return sql`UPDATE invoices SET paid = true WHERE id = ${1}`;\n"
                "};\n"
            ),
            "graph_app/config.py": (
                "from pydantic_settings import BaseSettings\n"
                "class Settings(BaseSettings):\n"
                "    NEO4J_URI: str\n"
                "settings = Settings()\n"
            ),
            "graph_app/store.py": (
                "import neo4j\nfrom graph_app.config import settings\n"
                "driver = neo4j.GraphDatabase.driver(settings.NEO4J_URI)\n"
                "def save(session):\n"
                '    session.run("MERGE (d:Document {id: $id})")\n'
            ),
            "graph_app/reader.py": (
                "from graph_app import store\n"
                "def fetch(session):\n"
                '    return session.query("MATCH (d:Document) RETURN d")\n'
            ),
        },
    )
    serialized = json.dumps(graph.to_dict())
    assert "super-secret-pw" not in serialized
    assert "Contract:sql:on" not in graph.nodes
    assert "Contract:sql:products" not in graph.nodes
    assert ("File:catalog/main.go", "Contract:sql:catalog.products") in relations(
        graph, "READS_CONTRACT"
    )
    assert ("File:catalog/main.go", "Contract:sql:catalog.products") in relations(
        graph, "WRITES_CONTRACT"
    )
    assert ("File:accounting/Entities.cs", "Contract:sql:accounting.order") in relations(
        graph, "DECLARES_CONTRACT"
    )
    assert ("File:accounting/Consumer.cs", "Contract:sql:accounting.order") in relations(
        graph, "WRITES_CONTRACT"
    )
    assert ("Service:compose.yaml:postgresql", "File:db/init.sql") in relations(graph, "OWNS_FILE")
    assert ("Service:compose.yaml:catalog", "Service:compose.yaml:postgresql") in relations(
        graph, "DEPENDS_ON"
    )
    assert ("Service:compose.yaml:accounting", "Service:compose.yaml:postgresql") in relations(
        graph, "DEPENDS_ON"
    )
    assert ("File:web/billing.ts", "Contract:sql:invoices") in relations(graph, "READS_CONTRACT")
    assert ("File:web/billing.ts", "Contract:sql:invoices") in relations(graph, "WRITES_CONTRACT")
    assert ("File:graph_app/store.py", "EnvVar:NEO4J_URI") in relations(graph, "READS_ENV")
    assert ("File:graph_app/store.py", "Contract:cypher:Document") in relations(
        graph, "WRITES_CONTRACT"
    )
    assert ("File:graph_app/reader.py", "Contract:cypher:Document") in relations(
        graph, "READS_CONTRACT"
    )
    assert ("graph_app/reader.py", "graph_app/store.py") in deps(graph, "contract")


def test_fastapi_subclass_mounted_router_and_imported_prefix(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "app/route_utils.py": 'API_PREFIX = "/gradio_api"\n',
            "app/base.py": "from fastapi import FastAPI\nclass BaseApp(FastAPI):\n    pass\n",
            "app/routes.py": (
                "from fastapi import APIRouter\n"
                "from app.base import BaseApp\n"
                "from app.route_utils import API_PREFIX\n"
                "class App(BaseApp):\n"
                "    @staticmethod\n"
                "    def create_app():\n"
                "        app = App()\n"
                "        router = APIRouter(prefix=API_PREFIX)\n"
                '        @app.get("/config/")\n'
                "        def config(): return {}\n"
                '        @router.post("/reset")\n'
                "        def reset(): return {}\n"
                "        app.include_router(router)\n"
                "        return app\n"
            ),
        },
    )
    exposes = relations(graph, "EXPOSES_ROUTE")
    assert ("File:app/routes.py", "Endpoint:GET /config/") in exposes
    assert ("File:app/routes.py", "Endpoint:POST /gradio_api/reset") in exposes
    assert not any("Unresolved route prefix:" in w for w in graph.warnings)
    assert not any("Unresolved router mount:" in w for w in graph.warnings)


def test_mounted_router_resolves_defaulted_function_param_prefix(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "srv/endpoints/editing.py": (
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                '@router.post("/stdin")\n'
                "async def stdin(): return {}\n"
            ),
            "srv/router.py": (
                "from fastapi import APIRouter\n"
                "from srv.endpoints.editing import router as editing_router\n"
                'def build_routes(base_url: str = ""):\n'
                "    app_router = APIRouter(prefix=base_url)\n"
                '    app_router.include_router(editing_router, prefix="/api/kernel")\n'
                "    return app_router\n"
            ),
        },
    )
    assert ("File:srv/endpoints/editing.py", "Endpoint:POST /api/kernel/stdin") in relations(
        graph, "EXPOSES_ROUTE"
    )


def test_python_mount_wrapper_empty_path_and_proxy_strip_prefix(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "nginx.conf": "location /api/ { rewrite ^/api(/.*)$ $1 break; }\n",
            "srv/skill_api.py": (
                "from fastapi import APIRouter\n"
                'user_router = APIRouter(prefix="/skills")\n'
                '@user_router.get("")\n'
                "def list_skills(): return []\n"
            ),
            "srv/main.py": (
                "from fastapi import FastAPI\n"
                "from srv.skill_api import user_router as skill_router\n"
                "def include_with_prefix(application, router, **kwargs):\n"
                "    application.include_router(router, **kwargs)\n"
                "app = FastAPI()\n"
                "include_with_prefix(app, skill_router)\n"
            ),
            "web/client.ts": ('export const load = () => fetch("/api/skills");\n'),
        },
    )
    assert ("File:srv/skill_api.py", "Endpoint:GET /skills") in relations(graph, "EXPOSES_ROUTE")
    assert ("File:web/client.ts", "Endpoint:GET /skills") in relations(graph, "CALLS_ROUTE")
    assert ("File:web/client.ts", "File:srv/skill_api.py") in relations(graph, "DEPENDS_ON")


def test_go_protobuf_references_require_matching_imported_go_package(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "proto/api/v1/user.proto": (
                'syntax = "proto3";\n'
                "package app.api.v1;\n"
                'option go_package = "gen/api/v1";\n'
                "message User { string id = 1; }\n"
            ),
            "proto/store/inbox.proto": (
                'syntax = "proto3";\n'
                "package app.store;\n"
                'option go_package = "gen/store";\n'
                "message Inbox { string id = 1; }\n"
            ),
            "core/email.go": (
                "package core\n"
                'import (\n    storepb "example.com/app/proto/gen/store"\n'
                '    "example.com/app/store"\n)\n'
                "func send(i *storepb.Inbox, u *store.User) {}\n"
            ),
            "server/api.go": (
                "package server\n"
                'import v1pb "example.com/app/proto/gen/api/v1"\n'
                "func handle(u *v1pb.User) {}\n"
            ),
        },
    )
    reads = relations(graph, "READS_CONTRACT")
    assert ("File:server/api.go", "Contract:proto:app.api.v1.User") in reads
    assert ("File:core/email.go", "Contract:proto:app.store.Inbox") in reads
    assert ("File:core/email.go", "Contract:proto:app.api.v1.User") not in reads


def test_express_wrapped_handler_and_app_use_mounted_prefix(tmp_path):
    graph = enriched(
        tmp_path,
        {
            "api/controllers/utils.ts": (
                'import { Router } from "express";\n'
                "const router = Router();\n"
                "router.post(\n"
                '  "/hash/generate",\n'
                "  asyncHandler(async (req, res) => res.json({ ok: true })),\n"
                ");\n"
                "export default router;\n"
            ),
            "api/app.ts": (
                'import express from "express";\n'
                'import utilsRouter from "./controllers/utils.js";\n'
                "const app = express();\n"
                'app.use("/utils", utilsRouter);\n'
            ),
            "web/sdk.ts": (
                'export const gen = () => fetch("/utils/hash/generate", { method: "POST" });\n'
            ),
        },
    )
    assert ("File:api/controllers/utils.ts", "Endpoint:POST /utils/hash/generate") in relations(
        graph, "EXPOSES_ROUTE"
    )
    assert ("File:web/sdk.ts", "File:api/controllers/utils.ts") in relations(graph, "DEPENDS_ON")
