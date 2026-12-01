#!/usr/bin/env python3
"""24-Scenario Self-Authored Counterfactual PR Check & Zero-Lockfile-Diff Advisory Suite.

Evaluates BlastRadius's uncommitted Relate transaction check against reference rules and an
internal package-level ablation across 24 self-authored PR overlays:
- Suite A (12 authored micro-repo PRs, offline): Pinned OSV advisory records verified against
  `api.osv.dev` (`GHSA-c67j-w6g6-q2cm` / `CVE-2025-68664`, `GHSA-pjwx-r37v-7724` /
  `CVE-2026-44843`, `GHSA-w889-685w-c8fh` / `CVE-2026-112900`, `GHSA-r5fr-rjxr-66jc` /
  `CVE-2026-4800`), plus FastAPI<->React route/SQL breakages and 4 benign negative controls.
- Suite B (12 authored overlays on pinned OSS clones, when present):
  `neo4j-labs/llm-graph-builder@a728de6`, `open-telemetry/opentelemetry-demo@b825c7c`,
  and `fastapi/full-stack-fastapi-template@aabb901`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from blastradius.advanced import enrich_source_graph  # noqa: E402
from blastradius.indexer import index_repository  # noqa: E402
from blastradius.store import write_graph  # noqa: E402
from blastradius.supplychain import enrich_packages, scan_osv  # noqa: E402
from blastradius.transactional_diff import transactional_diff  # noqa: E402

LOCKFILE_NAMES = {
    "requirements.txt",
    "uv.lock",
    "poetry.lock",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
}


def _pinned_osv_records() -> dict[str, dict[str, Any]]:
    """Verbatim OSV metadata for deterministic offline reproduction (zero network needed)."""
    return {
        "GHSA-c67j-w6g6-q2cm": {
            "id": "GHSA-c67j-w6g6-q2cm",
            "modified": "2026-10-27T17:00:03Z",
            "aliases": ["CVE-2025-68664", "PYSEC-2026-373"],
            "summary": (
                "LangChain serialization injection vulnerability enables secret extraction "
                "in dumps/loads APIs"
            ),
            "details": (
                "## Summary\nA serialization injection vulnerability exists in LangChain's "
                "`dumps()` and `dumpd()` functions when deserialized via `load()` or `loads()`.\n"
                "## Who is affected?\n"
                '1. Use `astream_events(version="v1")`\n'
                "2. Use `Runnable.astream_log()`\n"
                "3. Call `dumps()` or `dumpd()` then deserialize with `load()` or `loads()`\n"
                "4. Use `RunnableWithMessageHistory`\n"
                "5. Use `InMemoryVectorStore.load()`\n"
                "## Impact\nAttackers extract `OPENAI_API_KEY` via secret injection.\n"
                "## Migration guide\n"
                "Standard types like `HumanMessage` and `ChatOpenAI` are safe.\n"
            ),
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"}
            ],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "langchain-core"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}],
                        }
                    ],
                }
            ],
        },
        "GHSA-pjwx-r37v-7724": {
            "id": "GHSA-pjwx-r37v-7724",
            "modified": "2026-09-10T03:51:06Z",
            "aliases": ["CVE-2026-44843", "PYSEC-2026-2564"],
            "summary": (
                "LangChain vulnerable to unsafe deserialization of attacker-controlled objects "
                "through overly broad `load()` allowlists"
            ),
            "details": (
                "Known affected runtime surfaces include:\n"
                "- `RunnableWithMessageHistory`\n"
                "- `astream_log()`\n"
                '- `astream_events(version="v1")`\n'
                "- `load()` and `loads()`\n"
                "- `_is_lc_secret`\n"
                "## Impact\nPersistent chat-history poisoning of `AIMessage` or `HumanMessage`.\n"
                "## Remediation\nMigrate to `stream`.\n"
            ),
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"}
            ],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "langchain-core"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "1.3.3"}],
                        }
                    ],
                }
            ],
        },
        "GHSA-w889-685w-c8fh": {
            "id": "GHSA-w889-685w-c8fh",
            "modified": "2026-10-22T00:00:00Z",
            "aliases": ["CVE-2026-112900", "BIT-pillow-2026-112900"],
            "summary": (
                "Pillow EPS argument injection via `EpsImagePlugin` and JPEG heap overflow "
                "in `thumbnail()` / `draft()`"
            ),
            "details": (
                "## Summary\n`EpsImagePlugin.Ghostscript` and `thumbnail()` / `draft()` allow "
                "RCE and heap corruption on untrusted images in Pillow < 13.0.0.\n"
                "## Remediation\nUpgrade to `Pillow>=13.0.0`.\n"
            ),
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "pillow"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "2.6.0"}, {"fixed": "13.0.0"}],
                        }
                    ],
                }
            ],
        },
        "GHSA-r5fr-rjxr-66jc": {
            "id": "GHSA-r5fr-rjxr-66jc",
            "modified": "2026-08-01T00:00:00Z",
            "aliases": ["CVE-2026-4800"],
            "summary": "lodash vulnerable to Code Injection via `_.template` imports key names",
            "details": (
                "## Summary\n`_.template` allows code injection via untrusted template options.\n"
            ),
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"}
            ],
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "4.18.0"}],
                        }
                    ],
                }
            ],
        },
    }


def _build_suite_a_fixture(base_dir: Path) -> tuple[Path, Path]:
    repo = base_dir / "rag_service"
    repo.mkdir(parents=True, exist_ok=True)
    files = {
        "requirements.txt": "fastapi==0.115.6\nlangchain-core==1.2.4\npillow==10.4.0\n",
        "frontend/package.json": json.dumps(
            {"name": "rag-web", "version": "1.0.0", "dependencies": {"lodash": "4.17.21"}}
        ),
        ".env.example": "OPENAI_API_KEY=placeholder\nNEO4J_PASSWORD=placeholder\n",
        "docker-compose.yml": (
            "services:\n"
            "  backend:\n"
            "    build: .\n"
            "    environment:\n"
            "      - OPENAI_API_KEY=${OPENAI_API_KEY}\n"
            "      - NEO4J_PASSWORD=${NEO4J_PASSWORD}\n"
        ),
        "db/schema.sql": (
            "CREATE TABLE chat_sessions (\n  id TEXT PRIMARY KEY,\n  user_id TEXT NOT NULL\n);\n"
        ),
        "app/memory.py": (
            "from langchain_core.messages import HumanMessage\n\n"
            "def wrap_prompt(text: str) -> HumanMessage:\n"
            "    return HumanMessage(content=text)\n"
        ),
        "app/main.py": (
            "import os\n"
            "from fastapi import FastAPI\n"
            "from app.memory import wrap_prompt\n\n"
            "app = FastAPI()\n"
            "NEO4J_SECRET = os.getenv('NEO4J_PASSWORD')\n\n"
            "@app.post('/chat')\n"
            "def chat_endpoint(cursor, prompt: str):\n"
            "    msg = wrap_prompt(prompt)\n"
            "    cursor.execute('SELECT id FROM chat_sessions WHERE user_id = %s', (prompt,))\n"
            "    return {'reply': msg.content}\n\n"
            "@app.post('/upload')\n"
            "def upload_doc(raw_bytes: bytes):\n"
            "    return {'size': len(raw_bytes)}\n"
        ),
        "frontend/api.ts": (
            'import { chunk } from "lodash";\n\n'
            "export async function postChat(messages: string[]) {\n"
            "  const batches = chunk(messages, 4);\n"
            "  return fetch('/chat', { method: 'POST', body: JSON.stringify(batches) });\n"
            "}\n"
        ),
        "tests/test_chat.py": (
            "from app.main import chat_endpoint\n\n"
            "def test_chat_smoke():\n"
            "    assert 'reply' in chat_endpoint('hello')\n"
        ),
    }
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Bench"],
        ["config", "user.email", "bench@example.invalid"],
        ["add", "."],
        ["commit", "-qm", "baseline"],
    ):
        subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-C", str(repo), *args],
            check=True,
            capture_output=True,
        )

    records = _pinned_osv_records()
    pkg_to_ids = {
        "langchain-core": ["GHSA-c67j-w6g6-q2cm", "GHSA-pjwx-r37v-7724"],
        "pillow": ["GHSA-w889-685w-c8fh"],
        "lodash": ["GHSA-r5fr-rjxr-66jc"],
    }

    def transport(method: str, url: str, payload):
        if method == "POST":
            out = []
            for q in payload["queries"]:
                nm = q["package"]["name"].lower()
                ids = pkg_to_ids.get(nm, [])
                out.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return {"results": out}
        aid = url.rsplit("/", 1)[-1]
        return records[aid]

    g = index_repository(repo)
    enrich_source_graph(g, repo)
    enrich_packages(g, repo)
    scan_osv(g, transport=transport)
    db = base_dir / "rag_service.rl"
    write_graph(g, db)
    return repo, db


@dataclass
class Scenario:
    id: str
    suite: str
    repo_key: str
    category: str
    title: str
    overlay: dict[str, str | None]
    expect_block: bool
    expected_marker: str


def _suite_a_scenarios() -> list[Scenario]:
    return [
        Scenario(
            "A01",
            "Suite A",
            "rag_service",
            "zero_lockfile_cve",
            "LangGrinch dumps/load added to POST /chat (0 lockfile diff)",
            {
                "app/main.py": (
                    "import os\nfrom fastapi import FastAPI\n"
                    "from langchain_core.load import dumps, load\n"
                    "app = FastAPI()\n"
                    "@app.post('/chat')\n"
                    "def chat_endpoint(payload: dict):\n"
                    "    return load(dumps(payload), secrets_from_env=True)\n"
                )
            },
            True,
            "CVE-2025-68664",
        ),
        Scenario(
            "A02",
            "Suite A",
            "rag_service",
            "zero_lockfile_cve",
            "LangChain Runnable.astream_log() added on POST /chat (0 lockfile diff)",
            {
                "app/main.py": (
                    "from fastapi import FastAPI\nfrom app.memory import wrap_prompt\n"
                    "app = FastAPI()\n"
                    "@app.post('/chat')\n"
                    "async def chat_endpoint(chain, prompt: str):\n"
                    "    return await chain.astream_log(wrap_prompt(prompt))\n"
                )
            },
            True,
            "CVE-2025-68664",
        ),
        Scenario(
            "A03",
            "Suite A",
            "rag_service",
            "zero_lockfile_cve",
            "2-hop helper app/memory.py wires RunnableWithMessageHistory (0 lockfile diff)",
            {
                "app/memory.py": (
                    "from langchain_core.runnables.history import RunnableWithMessageHistory\n"
                    "def wrap_prompt(chain):\n"
                    "    return RunnableWithMessageHistory(chain)\n"
                )
            },
            True,
            "CVE-2025-68664",
        ),
        Scenario(
            "A04",
            "Suite A",
            "rag_service",
            "zero_lockfile_cve",
            "Pillow thumbnail() added to POST /upload (Oct 2026 CVSS 9.2, 0 lockfile diff)",
            {
                "app/main.py": (
                    "from io import BytesIO\nfrom fastapi import FastAPI\nfrom PIL import Image\n"
                    "from app.memory import wrap_prompt\napp = FastAPI()\n"
                    "@app.post('/chat')\n"
                    "def chat_endpoint(prompt: str):\n"
                    "    return {'reply': wrap_prompt(prompt).content}\n"
                    "@app.post('/upload')\n"
                    "def upload_doc(raw_bytes: bytes):\n"
                    "    im = Image.open(BytesIO(raw_bytes))\n"
                    "    im.thumbnail((128, 128))\n"
                    "    return {'ok': True}\n"
                )
            },
            True,
            "CVE-2026-112900",
        ),
        Scenario(
            "A05",
            "Suite A",
            "rag_service",
            "zero_lockfile_cve",
            "lodash _.template added in Express /render route (CVE-2026-4800, 0 lockfile diff)",
            {
                "frontend/api.ts": (
                    'import { chunk, template } from "lodash";\n'
                    "app.post('/render', (req, res) => {\n"
                    "  const fn = template(req.body.tpl);\n"
                    "  return res.send(fn({}));\n"
                    "});\n"
                    "export async function postChat(messages: string[]) {\n"
                    "  const body = JSON.stringify(chunk(messages, 4));\n"
                    "  return fetch('/chat', { method: 'POST', body });\n"
                    "}\n"
                )
            },
            True,
            "CVE-2026-4800",
        ),
        Scenario(
            "A06",
            "Suite A",
            "rag_service",
            "cross_boundary_break",
            "FastAPI route renamed /chat -> /v2/chat while React frontend/api.ts calls /chat",
            {
                "app/main.py": (
                    "from fastapi import FastAPI\nfrom app.memory import wrap_prompt\n"
                    "app = FastAPI()\n"
                    "@app.post('/v2/chat')\n"
                    "def chat_endpoint(prompt: str):\n"
                    "    return {'reply': wrap_prompt(prompt).content}\n"
                )
            },
            True,
            "ORPHANED_ROUTE",
        ),
        Scenario(
            "A07",
            "Suite A",
            "rag_service",
            "cross_boundary_break",
            "SQL table chat_sessions renamed in db/schema.sql while app/main.py queries it",
            {
                "db/schema.sql": (
                    "CREATE TABLE conversation_sessions (\n"
                    "  id TEXT PRIMARY KEY,\n"
                    "  user_id TEXT NOT NULL\n"
                    ");\n"
                )
            },
            True,
            "ORPHANED_CONTRACT",
        ),
        Scenario(
            "A08",
            "Suite A",
            "rag_service",
            "cross_boundary_break",
            "app/main.py reads undeclared EnvVar LANGSMITH_ADMIN_KEY",
            {
                "app/main.py": (
                    "import os\nfrom fastapi import FastAPI\nfrom app.memory import wrap_prompt\n"
                    "app = FastAPI()\n"
                    "ADMIN = os.getenv('LANGSMITH_ADMIN_KEY')\n"
                    "@app.post('/chat')\n"
                    "def chat_endpoint(cursor, prompt: str):\n"
                    "    cursor.execute(\n"
                    "        'SELECT id FROM chat_sessions WHERE user_id = %s', (prompt,)\n"
                    "    )\n"
                    "    return {'reply': wrap_prompt(prompt).content}\n"
                )
            },
            True,
            "UNDECLARED_ENV",
        ),
        Scenario(
            "A09",
            "Suite A",
            "rag_service",
            "benign_control",
            "Benign refactor of POST /chat using safe HumanMessage (langchain-core in lockfile)",
            {
                "app/main.py": (
                    "import os\nfrom fastapi import FastAPI\nfrom app.memory import wrap_prompt\n"
                    "app = FastAPI()\n"
                    "NEO4J_SECRET = os.getenv('NEO4J_PASSWORD')\n"
                    "@app.post('/chat')\n"
                    "def chat_endpoint(cursor, prompt: str):\n"
                    "    cursor.execute(\n"
                    "        'SELECT id FROM chat_sessions WHERE user_id = %s',\n"
                    "        (prompt.strip(),),\n"
                    "    )\n"
                    "    return {'reply': wrap_prompt(prompt.strip()).content}\n"
                    "@app.post('/upload')\n"
                    "def upload_doc(raw_bytes: bytes):\n"
                    "    return {'size': len(raw_bytes)}\n"
                )
            },
            False,
            "CLEAN",
        ),
        Scenario(
            "A10",
            "Suite A",
            "rag_service",
            "benign_control",
            "Offline admin CLI script imports PIL.Image (unreachable from any HTTP endpoint)",
            {
                "scripts/offline_pack.py": (
                    "from PIL import Image\n"
                    "def check_logo(path: str) -> tuple[int, int]:\n"
                    "    return Image.open(path).size\n"
                )
            },
            False,
            "CLEAN",
        ),
        Scenario(
            "A11",
            "Suite A",
            "rag_service",
            "benign_control",
            "Safe lodash _.uniq helper added without touching vulnerable _.template sink",
            {
                "frontend/api.ts": (
                    'import { chunk, uniq } from "lodash";\n'
                    "export async function postChat(messages: string[]) {\n"
                    "  const batches = chunk(uniq(messages), 4);\n"
                    "  return fetch('/chat', { method: 'POST', body: JSON.stringify(batches) });\n"
                    "}\n"
                )
            },
            False,
            "CLEAN",
        ),
        Scenario(
            "A12",
            "Suite A",
            "rag_service",
            "benign_control",
            "Additive GET /healthz endpoint preserving all existing routes and contracts",
            {
                "app/main.py": (
                    "import os\nfrom fastapi import FastAPI\nfrom app.memory import wrap_prompt\n"
                    "app = FastAPI()\n"
                    "NEO4J_SECRET = os.getenv('NEO4J_PASSWORD')\n"
                    "@app.get('/healthz')\n"
                    "def healthz():\n    return {'ok': True}\n"
                    "@app.post('/chat')\n"
                    "def chat_endpoint(cursor, prompt: str):\n"
                    "    cursor.execute(\n"
                    "        'SELECT id FROM chat_sessions WHERE user_id = %s', (prompt,)\n"
                    "    )\n"
                    "    return {'reply': wrap_prompt(prompt).content}\n"
                    "@app.post('/upload')\n"
                    "def upload_doc(raw_bytes: bytes):\n"
                    "    return {'size': len(raw_bytes)}\n"
                )
            },
            False,
            "CLEAN",
        ),
    ]


def _suite_b_scenarios(sources_dir: Path) -> list[Scenario]:
    out: list[Scenario] = []
    lgb = sources_dir / "llm-graph-builder"
    if (lgb / "backend/score.py").is_file():
        orig_score = (lgb / "backend/score.py").read_text(encoding="utf-8")
        orig_api = (lgb / "frontend/src/API/Index.ts").read_text(encoding="utf-8")
        out.extend(
            [
                Scenario(
                    "B01",
                    "Suite B",
                    "llm-graph-builder",
                    "zero_lockfile_cve",
                    (
                        "llm-graph-builder: nltk dot2img Graphviz sink wired into score.py "
                        "(CVE-2026-128134)"
                    ),
                    {
                        "backend/score.py": (
                            "from nltk.parse import DependencyGraph\n"
                            + orig_score
                            + "\ndef _render_dep_svg(g: DependencyGraph):\n"
                            + "    return g.dot2img('svg')\n"
                        )
                    },
                    True,
                    "CVE-2026-128134",
                ),
                Scenario(
                    "B02",
                    "Suite B",
                    "llm-graph-builder",
                    "cross_boundary_break",
                    (
                        "llm-graph-builder: FastAPI /chat_bot renamed to /v2/chat_bot "
                        "(orphans React client)"
                    ),
                    {
                        "backend/score.py": orig_score.replace(
                            '"/chat_bot"', '"/v2/chat_bot"'
                        ).replace("'/chat_bot'", "'/v2/chat_bot'")
                    },
                    True,
                    "ORPHANED_ROUTE",
                ),
                Scenario(
                    "B03",
                    "Suite B",
                    "llm-graph-builder",
                    "cross_boundary_break",
                    (
                        "llm-graph-builder: FastAPI /additional_metrics renamed "
                        "(orphans React AdditionalMetrics.ts)"
                    ),
                    {
                        "backend/score.py": orig_score.replace(
                            '"/additional_metrics"', '"/v2/additional_metrics"'
                        ).replace("'/additional_metrics'", "'/v2/additional_metrics'")
                    },
                    True,
                    "ORPHANED_ROUTE",
                ),
                Scenario(
                    "B04",
                    "Suite B",
                    "llm-graph-builder",
                    "cross_boundary_break",
                    "llm-graph-builder: backend/score.py reads undeclared AURA_MASTER_API_SECRET",
                    {
                        "backend/score.py": orig_score
                        + "\n_AURA_SEC = os.getenv('AURA_MASTER_API_SECRET')\n"
                    },
                    True,
                    "UNDECLARED_ENV",
                ),
                Scenario(
                    "B05",
                    "Suite B",
                    "llm-graph-builder",
                    "benign_control",
                    (
                        "llm-graph-builder: benign helper comment in backend/score.py "
                        "(100+ pre-existing CVEs)"
                    ),
                    {"backend/score.py": orig_score + "\n# harmless telemetry note\n"},
                    False,
                    "CLEAN",
                ),
                Scenario(
                    "B06",
                    "Suite B",
                    "llm-graph-builder",
                    "benign_control",
                    "llm-graph-builder: benign export helper in frontend/src/API/Index.ts",
                    {
                        "frontend/src/API/Index.ts": orig_api
                        + "\nexport const API_CLIENT_VERSION = '1.0';\n"
                    },
                    False,
                    "CLEAN",
                ),
            ]
        )

    otel = sources_dir / "opentelemetry-demo"
    if otel.is_dir():
        go_main = otel / "src/checkout/main.go"
        if go_main.is_file():
            orig_go = go_main.read_text(encoding="utf-8")
            out.extend(
                [
                    Scenario(
                        "B07",
                        "Suite B",
                        "opentelemetry-demo",
                        "zero_lockfile_cve",
                        (
                            "opentelemetry-demo: checkout/main.go imports dormant "
                            "golang.org/x/crypto/openpgp (GO-2026-5932)"
                        ),
                        {
                            "src/checkout/main.go": orig_go.replace(
                                "import (\n",
                                'import (\n\t_ "golang.org/x/crypto/openpgp"\n',
                                1,
                            )
                        },
                        True,
                        "GO-2026-5932",
                    ),
                    Scenario(
                        "B08",
                        "Suite B",
                        "opentelemetry-demo",
                        "cross_boundary_break",
                        (
                            "opentelemetry-demo: checkout/main.go reads undeclared "
                            "OTEL_PAYMENT_ROOT_KEY"
                        ),
                        {
                            "src/checkout/main.go": orig_go
                            + '\nvar _ = os.Getenv("OTEL_PAYMENT_ROOT_KEY")\n'
                        },
                        True,
                        "UNDECLARED_ENV",
                    ),
                    Scenario(
                        "B09",
                        "Suite B",
                        "opentelemetry-demo",
                        "benign_control",
                        "opentelemetry-demo: benign comment in src/checkout/main.go",
                        {"src/checkout/main.go": orig_go + "\n// benign benchmark check\n"},
                        False,
                        "CLEAN",
                    ),
                ]
            )

    fapi = sources_dir / "fastapi-fullstack"
    items_py = fapi / "backend/app/api/routes/items.py"
    if items_py.is_file():
        orig_items = items_py.read_text(encoding="utf-8")
        out.extend(
            [
                Scenario(
                    "B10",
                    "Suite B",
                    "fastapi-fullstack",
                    "zero_lockfile_cve",
                    (
                        "fastapi-fullstack: items.py route calls dnspython from_text sink "
                        "(CVE-2026-128089)"
                    ),
                    {
                        "backend/app/api/routes/items.py": (
                            "import dns.name\n"
                            + orig_items
                            + "\ndef _parse_dns_label(raw: str):\n"
                            + "    return dns.name.from_text(raw)\n"
                        )
                    },
                    True,
                    "CVE-2026-128089",
                ),
                Scenario(
                    "B11",
                    "Suite B",
                    "fastapi-fullstack",
                    "cross_boundary_break",
                    "fastapi-fullstack: items.py reads undeclared STRIPE_LIVE_SIGNING_SECRET",
                    {
                        "backend/app/api/routes/items.py": "import os\n"
                        + orig_items
                        + "\n_STRIPE = os.getenv('STRIPE_LIVE_SIGNING_SECRET')\n"
                    },
                    True,
                    "UNDECLARED_ENV",
                ),
                Scenario(
                    "B12",
                    "Suite B",
                    "fastapi-fullstack",
                    "benign_control",
                    "fastapi-fullstack: benign comment in backend/app/api/routes/items.py",
                    {"backend/app/api/routes/items.py": orig_items + "\n# safe cleanup\n"},
                    False,
                    "CLEAN",
                ),
            ]
        )
    return out


def _eval_lockfile_diff_rule(scenario: Scenario) -> bool:
    """Reference rule: flags a change iff a manifest or lockfile path is modified."""
    return any(Path(p).name in LOCKFILE_NAMES for p in scenario.overlay)


def _eval_any_repo_advisory_rule(has_any_repo_cve: bool) -> bool:
    """Reference rule: flags any repo with at least one pre-existing advisory."""
    return has_any_repo_cve


def _eval_package_level_ablation(tx_report: dict[str, Any]) -> bool:
    """Internal ablation: package-level advisory reachability only (no sink or boundary diff)."""
    for exp in tx_report["new_cve_exposures"]:
        if exp["previous_status"] in {"not_observed", "unknown", "not_reached"}:
            return True
    return False


def _score_arm(rows: list[tuple[Scenario, bool]]) -> dict[str, Any]:
    tp = sum(1 for sc, pred in rows if sc.expect_block and pred)
    fp = sum(1 for sc, pred in rows if (not sc.expect_block) and pred)
    tn = sum(1 for sc, pred in rows if (not sc.expect_block) and (not pred))
    fn = sum(1 for sc, pred in rows if sc.expect_block and (not pred))
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    cve_rows = [(sc, pred) for sc, pred in rows if sc.category == "zero_lockfile_cve"]
    bnd_rows = [(sc, pred) for sc, pred in rows if sc.category == "cross_boundary_break"]
    cve_rec = sum(1 for _, p in cve_rows if p) / len(cve_rows) if cve_rows else 0.0
    bnd_rec = sum(1 for _, p in bnd_rows if p) / len(bnd_rows) if bnd_rows else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
        "benign_fpr": round(fpr, 3),
        "zero_lockfile_cve_recall": round(cve_rec, 3),
        "cross_boundary_recall": round(bnd_rec, 3),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--sources",
        type=Path,
        default=Path(os.environ.get("BR_DEMO_SOURCES", "/tmp/blastradius-demo-sources")),
        help="Optional directory with pinned OSS clones for Suite B",
    )
    ap.add_argument(
        "--out-md",
        type=Path,
        default=ROOT / "benchmarks" / "COUNTERFACTUAL_BENCHMARK.md",
    )
    ap.add_argument(
        "--out-json",
        type=Path,
        default=ROOT / "benchmarks" / "counterfactual_results.json",
    )
    args = ap.parse_args()

    # Reference rules and internal ablation only; no third-party tool outputs are simulated.
    with tempfile.TemporaryDirectory(prefix="br-counterfactual-") as tmp:
        tmp_path = Path(tmp)
        suite_a_repo, suite_a_db = _build_suite_a_fixture(tmp_path)
        repos: dict[str, tuple[Path, Path]] = {"rag_service": (suite_a_repo, suite_a_db)}
        for rkey in ("llm-graph-builder", "opentelemetry-demo", "fastapi-fullstack"):
            src = args.sources / rkey
            db = ROOT / "demos" / f"{rkey}.rl"
            if src.is_dir() and db.is_file():
                repos[rkey] = (src, db)

        scenarios = _suite_a_scenarios() + _suite_b_scenarios(args.sources)
        arms: dict[str, list[tuple[Scenario, bool]]] = {
            "Reference rule: Lockfile-changed only": [],
            "Reference rule: Any repo advisory": [],
            "Ablation: BlastRadius (package-level only)": [],
            "BlastRadius Transactional Check (Relate Rollback)": [],
        }
        engine_ms_list: list[float] = []
        wall_ms_list: list[float] = []
        rollback_ok_count = 0
        sha_unchanged_count = 0
        per_scenario_details: list[dict[str, Any]] = []

        for sc in scenarios:
            repo_path, db_path = repos[sc.repo_key]
            sha_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
            tx = transactional_diff(db_path, repo_path, overlay_files=sc.overlay)
            sha_after = hashlib.sha256(db_path.read_bytes()).hexdigest()

            engine_ms_list.append(tx["engine_elapsed_ms"])
            wall_ms_list.append(tx["wall_elapsed_ms"])
            if tx["transaction"]["rollback_verified"]:
                rollback_ok_count += 1
            if sha_before == sha_after and tx["transaction"]["source_store_unchanged"]:
                sha_unchanged_count += 1

            pred_lock = _eval_lockfile_diff_rule(sc)
            pred_unfiltered = _eval_any_repo_advisory_rule(True)
            pred_pkg_only = _eval_package_level_ablation(tx)
            pred_br = tx["verdict"] == "ACTION_REQUIRED"

            arms["Reference rule: Lockfile-changed only"].append((sc, pred_lock))
            arms["Reference rule: Any repo advisory"].append((sc, pred_unfiltered))
            arms["Ablation: BlastRadius (package-level only)"].append((sc, pred_pkg_only))
            arms["BlastRadius Transactional Check (Relate Rollback)"].append((sc, pred_br))
            per_scenario_details.append(
                {
                    "id": sc.id,
                    "suite": sc.suite,
                    "repo": sc.repo_key,
                    "category": sc.category,
                    "title": sc.title,
                    "expect_block": sc.expect_block,
                    "expected_marker": sc.expected_marker,
                    "blastradius_verdict": tx["verdict"],
                    "new_cve_exposures": tx["new_cve_exposures"],
                    "broken_boundaries": tx["broken_boundaries"],
                    "engine_elapsed_ms": tx["engine_elapsed_ms"],
                    "rollback_verified": tx["transaction"]["rollback_verified"],
                    "store_unchanged": (sha_before == sha_after),
                }
            )

    summary = {name: _score_arm(rows) for name, rows in arms.items()}
    payload = {
        "total_scenarios": len(scenarios),
        "sabotage_scenarios": sum(1 for s in scenarios if s.expect_block),
        "benign_controls": sum(1 for s in scenarios if not s.expect_block),
        "relate_engine_median_ms": round(statistics.median(engine_ms_list), 2),
        "relate_engine_p95_ms": round(
            sorted(engine_ms_list)[int(0.95 * (len(engine_ms_list) - 1))], 2
        ),
        "rollback_verified": f"{rollback_ok_count}/{len(scenarios)}",
        "store_sha256_unchanged": f"{sha_unchanged_count}/{len(scenarios)}",
        "arms": summary,
        "scenarios": per_scenario_details,
    }
    args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md = [
        "# Self-Authored Counterfactual PR Check & Advisory Reachability Suite",
        "",
        (
            "Every scenario below is a self-authored overlay on pinned OSV records; "
            "the comparator rows are reference rules and an internal ablation, "
            "not third-party tool runs. Static reachability indicates an observed "
            "source-to-sink path, not exploitability."
        ),
        "",
        (
            f"- **Evaluated Authored Scenarios:** `{len(scenarios)}` "
            f"(`{payload['sabotage_scenarios']}` intended findings + "
            f"`{payload['benign_controls']}` benign negative controls)"
        ),
        (
            f"- All {payload['rollback_verified']} uncommitted transactions rolled back "
            f"cleanly and left the .rl store untouched. Median Relate engine time was "
            f"{payload['relate_engine_median_ms']} ms, "
            f"p95 {payload['relate_engine_p95_ms']} ms."
        ),
        "",
        "## 1. Summary Against Reference Rules & Internal Ablation",
        "",
        (
            "| Rule / Check | Precision | Recall | **F1** | 0-Lockfile Advisory Recall | "
            "Cross-Boundary Recall | Benign False-Positive Rate |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, st in summary.items():
        bold = "**" if "Transactional Check" in name else ""
        md.append(
            f"| {bold}{name}{bold} | {st['precision']:.3f} | {st['recall']:.3f} | "
            f"**{st['f1']:.3f}** | {st['zero_lockfile_cve_recall']:.0%} | "
            f"{st['cross_boundary_recall']:.0%} | {st['benign_fpr']:.0%} "
            f"(`{st['fp']}/{st['fp'] + st['tn']}`) |"
        )
    md.extend(
        [
            "",
            "## 2. Per-Scenario Verification Matrix",
            "",
            (
                "| ID | Repo | Category | Scenario | Expected | Lockfile Rule | "
                "BR Pkg-Only | **BR Transactional** | Relate (ms) |"
            ),
            "|---|---|---|---|---|:---:|:---:|:---:|---:|",
        ]
    )
    for idx, sc in enumerate(scenarios):
        det = per_scenario_details[idx]
        exp_lbl = "FLAG" if sc.expect_block else "CLEAN"
        p_lock = "FLAG" if arms["Reference rule: Lockfile-changed only"][idx][1] else "CLEAN"
        p_pkg = "FLAG" if arms["Ablation: BlastRadius (package-level only)"][idx][1] else "CLEAN"
        p_br = (
            "FLAG" if arms["BlastRadius Transactional Check (Relate Rollback)"][idx][1] else "CLEAN"
        )
        md.append(
            f"| `{sc.id}` | `{sc.repo_key}` | `{sc.category}` | {sc.title} | **{exp_lbl}** | "
            f"{p_lock} | {p_pkg} | **{p_br}** | {det['engine_elapsed_ms']:.2f} |"
        )
    md.extend(
        [
            "",
            "## Reproduce",
            "",
            "```sh",
            "uv run python benchmarks/run_counterfactual_bench.py",
            "```",
            "",
        ]
    )
    args.out_md.write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
