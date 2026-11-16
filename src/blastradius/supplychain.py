"""Lockfile provenance, opt-in OSV lookup, and conservative static CVE triage.

No repository code is executed. Registry URLs, credentials and environment values
are never copied into the graph. An absent static path never proves a package safe.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version
from tree_sitter_language_pack import get_parser

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from .graph import Graph, Node
from .paths import validate_output_path

MAX_MANIFEST_BYTES = 5_000_000
MAX_PACKAGES = 3000
MAX_ADVISORIES = 1000
MAX_PAGES = 8
BATCH_SIZE = 128
API = "https://api.osv.dev/v1"
JS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"}
NPM_NAME = re.compile(r"^(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+$")
NPM_VERSION = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")
PYPI_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
OSV_ID = re.compile(r"^[a-zA-Z0-9:_.-]{1,200}$")
PYTHON_MODULES = {
    "pyyaml": "yaml",
    "pillow": "PIL",
    "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn",
    "python-dateutil": "dateutil",
    "opencv-python": "cv2",
    "opencv-python-headless": "cv2",
    "python-dotenv": "dotenv",
    "django-rest-framework": "rest_framework",
}
Transport = Callable[[str, str, dict | None], dict]


def _canonical(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _python_identity(name: Any, version: Any) -> bool:
    if not isinstance(name, str) or not PYPI_NAME.fullmatch(name) or not isinstance(version, str):
        return False
    try:
        Version(version)
    except InvalidVersion:
        return False
    return True


def _warn(graph: Graph, message: str) -> None:
    text = f"Supply chain: {message}"
    if text not in graph.warnings:
        graph.warnings.append(text)
    graph.metadata.setdefault("supplychain", {})["incomplete"] = True


def _drop_generated(graph: Graph, labels: set[str]) -> None:
    removed = {
        node.id
        for node in graph.nodes.values()
        if node.label in labels and node.properties.get("generated_by") in {"supplychain", "osv"}
    }
    relations = {
        edge.type for edge in graph.edges if edge.source in removed or edge.target in removed
    }
    for relation in relations:
        retained = [
            edge
            for edge in graph.edges
            if edge.type == relation and edge.source not in removed and edge.target not in removed
        ]
        graph.remove_edges(relation)
        for edge in retained:
            graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
    for node_id in removed:
        graph.nodes.pop(node_id)


def _read(root: Path, relative: str) -> str:
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise ValueError("Manifest path leaves repository")
    path = root / relative_path
    for index in range(1, len(relative_path.parts) + 1):
        if root.joinpath(*relative_path.parts[:index]).is_symlink():
            raise ValueError("Symbolic links are not indexed")
    if not path.resolve().is_relative_to(root.resolve()) or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Not a repository file")
    with path.open("rb") as stream:
        data = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest exceeds size limit")
    return data.decode("utf-8")


def _package(
    graph: Graph,
    ecosystem: str,
    name: str,
    version: str,
    manifest: str,
    *,
    direct: bool = False,
    install_path: str = "",
    known: bool = True,
) -> str:
    name = _canonical(name, ecosystem)
    scope = posixpath.dirname(manifest)
    identity = (
        f"{ecosystem}:{name}@{version}|{manifest}#{install_path}"
        if ecosystem == "npm"
        else (f"{ecosystem}:{name}@{version}|{scope or '.'}")
    )
    node_id = f"Package:{identity}"
    existing = graph.nodes.get(node_id)
    direct = direct or bool(existing and existing.properties.get("is_direct"))
    node_id = graph.add_node(
        "Package",
        identity,
        name=name,
        version=version,
        ecosystem=ecosystem,
        is_direct=direct,
        version_known=known,
        manifest=manifest,
        scope=scope,
        install_path=install_path,
        generated_by="supplychain",
        osv_status="unscanned",
    )
    graph.add_edge(f"File:{manifest}", "DECLARES_PACKAGE", node_id, file=manifest, kind="manifest")
    return node_id


def _sections(data: dict) -> dict[str, str]:
    result = {}
    for section in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
        values = data.get(section, {})
        if isinstance(values, dict):
            result.update({name: section for name in values if isinstance(name, str)})
    return result


def _resolve_npm(installs: dict[str, str], start: str, name: str) -> str | None:
    current = start
    while True:
        if posixpath.basename(current) != "node_modules":
            candidate = posixpath.join(current, "node_modules", name)
            if candidate in installs:
                return installs[candidate]
        if not current:
            return None
        current = posixpath.dirname(current)


def _npm_lock(graph: Graph, manifest: str, data: dict, package_json: dict) -> dict:
    scope = posixpath.dirname(manifest)
    records: dict[str, dict] = {}
    workspaces: dict[str, dict] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not isinstance(path, str) or not isinstance(info, dict) or not path:
                continue
            if path.startswith("/") or ".." in path.split("/"):
                _warn(graph, f"invalid npm installation path in {manifest}")
                continue
            if "node_modules" not in path.split("/"):
                workspaces[path] = info
                continue
            if info.get("link"):
                _warn(
                    graph, f"local npm workspace link needs source-level resolution in {manifest}"
                )
                continue
            records[path] = info
        root = packages.get("", {})
        direct = _sections(package_json or (root if isinstance(root, dict) else {}))
    else:
        if data.get("lockfileVersion", 1) not in {1, 2}:
            _warn(graph, f"unsupported npm lockfile structure: {manifest}")
            return {"scope": scope, "manifest": manifest, "installs": {}}

        def visit(dependencies: Any, parent: str = "") -> None:
            if not isinstance(dependencies, dict):
                return
            for name, info in dependencies.items():
                if (
                    not isinstance(name, str)
                    or not NPM_NAME.fullmatch(name)
                    or not isinstance(info, dict)
                ):
                    continue
                path = posixpath.join(parent, "node_modules", name)
                records[path] = {**info, "name": name}
                visit(info.get("dependencies"), path)

        visit(data.get("dependencies"))
        direct = _sections(package_json)
    installs = {}
    for path, info in sorted(records.items()):
        inferred = path.rsplit("node_modules/", 1)[-1]
        name = info.get("name", inferred)
        version = info.get("version")
        if not isinstance(name, str) or not NPM_NAME.fullmatch(name):
            _warn(graph, f"unrecognized npm package identity in {manifest}")
            continue
        match = NPM_VERSION.fullmatch(version) if isinstance(version, str) else None
        if not match:
            _warn(graph, f"unresolved npm version for {name} in {manifest}")
            continue
        installs[path] = _package(
            graph,
            "npm",
            name,
            match.group(1),
            manifest,
            direct=(path == f"node_modules/{inferred}" and inferred in direct),
            install_path=path,
        )
    for path, info in sorted(records.items()):
        if path not in installs:
            continue
        declared = _sections(info)
        requires = info.get("requires")
        if isinstance(requires, dict):
            declared.update({name: "requires" for name in requires if isinstance(name, str)})
        for name, kind in sorted(declared.items()):
            target = _resolve_npm(installs, path, name)
            if target:
                graph.add_edge(installs[path], "DEPENDS_ON", target, kind=kind, file=manifest)
            elif kind not in {"optionalDependencies", "peerDependencies"}:
                _warn(graph, f"unresolved npm dependency {name} in {manifest}")
    for workspace, info in workspaces.items():
        for name in _sections(info):
            target = _resolve_npm(installs, workspace, name)
            if target:
                graph.nodes[target].properties["is_direct"] = True
    return {
        "scope": scope,
        "manifest": manifest,
        "installs": installs,
        "workspaces": [posixpath.join(scope, path) for path in sorted(workspaces)],
    }


def _npm_manifest(graph: Graph, manifest: str, data: dict) -> dict:
    installs = {}
    for name in sorted(_sections(data)):
        if not NPM_NAME.fullmatch(name):
            continue
        declared = next(
            (
                data[section][name]
                for section in (
                    "dependencies",
                    "optionalDependencies",
                    "devDependencies",
                    "peerDependencies",
                )
                if isinstance(data.get(section), dict) and name in data[section]
            ),
            None,
        )
        match = NPM_VERSION.fullmatch(declared) if isinstance(declared, str) else None
        known = bool(match)
        version = match.group(1) if match else "unresolved"
        installs[f"node_modules/{name}"] = _package(
            graph,
            "npm",
            name,
            version,
            manifest,
            direct=True,
            install_path=f"node_modules/{name}",
            known=known,
        )
        if not known:
            _warn(graph, f"unpinned npm dependency {name} in {manifest}; OSV scan skipped")
    return {"scope": posixpath.dirname(manifest), "manifest": manifest, "installs": installs}


def _requirements(graph: Graph, manifest: str, source: str) -> None:
    source = source.replace("\\\n", " ")
    for line_number, line in enumerate(source.splitlines(), 1):
        line = re.sub(r"\s+--hash=\S+", "", line).split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            _warn(graph, f"unsupported requirements entry at {manifest}:{line_number}")
            continue
        pins = list(requirement.specifier)
        if (
            requirement.url
            or len(pins) != 1
            or pins[0].operator not in {"==", "==="}
            or "*" in pins[0].version
        ):
            _warn(
                graph,
                f"unpinned Python dependency {requirement.name} in {manifest}; OSV scan skipped",
            )
            continue
        if not _python_identity(requirement.name, pins[0].version):
            _warn(graph, f"unsupported Python version for {requirement.name} in {manifest}")
            continue
        _package(graph, "PyPI", requirement.name, pins[0].version, manifest, direct=True)


def _uv_lock(graph: Graph, manifest: str, data: dict) -> None:
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("uv package records must be a list")
    registry = []
    local = []
    for package in packages:
        if not isinstance(package, dict):
            continue
        source = package.get("source", {})
        if isinstance(source, dict) and "registry" in source:
            registry.append(package)
        elif isinstance(source, dict) and any(key in source for key in ("editable", "virtual")):
            local.append(package)
        else:
            _warn(graph, f"unsupported non-registry Python dependency in {manifest}")
    direct = {
        _canonical(dependency["name"], "PyPI")
        for package in local
        for dependency in _list(package.get("dependencies"))
        if isinstance(dependency, dict) and isinstance(dependency.get("name"), str)
    }
    by_name: dict[str, list[str]] = defaultdict(list)
    ids = {}
    for index, package in enumerate(registry):
        name, version = package.get("name"), package.get("version")
        if not _python_identity(name, version):
            _warn(graph, f"invalid Python package record in {manifest}")
            continue
        node_id = _package(
            graph, "PyPI", name, version, manifest, direct=_canonical(name, "PyPI") in direct
        )
        ids[index] = node_id
        by_name[_canonical(name, "PyPI")].append(node_id)
    for index, package in enumerate(registry):
        if index not in ids:
            continue
        for dependency in _list(package.get("dependencies")):
            if not isinstance(dependency, dict) or not isinstance(dependency.get("name"), str):
                continue
            matches = list(dict.fromkeys(by_name.get(_canonical(dependency["name"], "PyPI"), [])))
            if isinstance(dependency.get("version"), str):
                matches = [
                    node
                    for node in matches
                    if graph.nodes[node].properties["version"] == dependency["version"]
                ]
            if len(matches) == 1:
                graph.add_edge(ids[index], "DEPENDS_ON", matches[0], kind="locked", file=manifest)
            else:
                _warn(
                    graph,
                    f"ambiguous or unresolved Python dependency {dependency['name']} in {manifest}",
                )


def _external_imports(file: str, source: str) -> list[tuple[str, int]]:
    if file.endswith(".py"):
        try:
            tree = ast.parse(source)
        except (SyntaxError, RecursionError):
            return []
        result = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                result.extend((alias.name, node.lineno) for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                result.append((node.module, node.lineno))
        return result
    if Path(file).suffix not in JS:
        return []
    content = source.encode()
    language = (
        "tsx"
        if file.endswith((".tsx", ".jsx"))
        else "javascript"
        if file.endswith((".js", ".mjs", ".cjs"))
        else "typescript"
    )
    tree = get_parser(language).parse(content)
    result = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        value = None
        if node.type in {"import_statement", "export_statement"}:
            statement = content[node.start_byte : node.end_byte].decode().lstrip()
            if statement.startswith(("import type ", "export type ")):
                stack.extend(reversed(node.named_children))
                continue
            value = node.child_by_field_name("source")
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            name = content[function.start_byte : function.end_byte].decode() if function else ""
            if name in {"require", "import"} and arguments and arguments.named_children:
                value = arguments.named_children[0]
        if value is not None and value.type == "string":
            text = content[value.start_byte : value.end_byte].decode()[1:-1]
            if "\\" not in text:
                result.append((text, node.start_point.row + 1))
        stack.extend(reversed(node.named_children))
    return result


def enrich_packages(graph: Graph, root: Path) -> None:
    """Parse supported indexed manifests and attach only resolvable package imports."""
    root = Path(root).resolve()
    _drop_generated(graph, {"Package", "Vulnerability"})
    graph.warnings[:] = [
        warning for warning in graph.warnings if not warning.startswith("Supply chain:")
    ]
    graph.metadata["supplychain"] = {"incomplete": False, "formats": [], "imports": 0}
    graph.metadata.pop("osv", None)
    files = sorted(
        node.properties["path"]
        for node in graph.nodes.values()
        if node.label == "File" and isinstance(node.properties.get("path"), str)
    )
    sources = {}
    for file in files:
        name = Path(file).name
        if (
            name in {"package.json", "package-lock.json", "uv.lock"}
            or (name.startswith("requirements") and name.endswith(".txt"))
            or Path(file).suffix in JS | {".py"}
        ):
            try:
                sources[file] = _read(root, file)
            except (OSError, ValueError, UnicodeError):
                _warn(graph, f"unreadable or oversized manifest/source: {file}")
    json_data = {}
    for file, source in sources.items():
        if Path(file).name in {"package.json", "package-lock.json"}:
            try:
                data = json.loads(source)
                if not isinstance(data, dict):
                    raise ValueError("Manifest must be an object")
                json_data[file] = data
            except (ValueError, RecursionError):
                _warn(graph, f"invalid JSON manifest: {file}")
    npm = []
    locked_scopes = set()
    for file, data in sorted(json_data.items()):
        if Path(file).name == "package-lock.json":
            scope = posixpath.dirname(file)
            package_json = json_data.get(posixpath.join(scope, "package.json"), {})
            try:
                npm.append(_npm_lock(graph, file, data, package_json))
                locked_scopes.add(scope)
                graph.metadata["supplychain"]["formats"].append("package-lock")
            except (ValueError, TypeError, RecursionError):
                _warn(graph, f"invalid npm lockfile: {file}")
    for file, source in sources.items():
        name = Path(file).name
        try:
            if (
                name == "package.json"
                and posixpath.dirname(file) not in locked_scopes
                and file in json_data
                and not any(
                    posixpath.dirname(file) in context.get("workspaces", []) for context in npm
                )
            ):
                npm.append(_npm_manifest(graph, file, json_data[file]))
            elif name.startswith("requirements") and name.endswith(".txt"):
                _requirements(graph, file, source)
                graph.metadata["supplychain"]["formats"].append("requirements")
            elif name == "uv.lock":
                _uv_lock(graph, file, tomllib.loads(source))
                graph.metadata["supplychain"]["formats"].append("uv.lock")
        except (ValueError, RecursionError, TypeError):
            _warn(graph, f"invalid package manifest: {file}")
    python: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for node in graph.nodes.values():
        if node.label == "Package" and node.properties.get("ecosystem") == "PyPI":
            name = node.properties["name"]
            module = PYTHON_MODULES.get(name, name.replace("-", "_"))
            python[node.properties["scope"]][module].append(node.id)
    local = {
        (edge.source, edge.properties.get("line"), edge.properties.get("evidence"))
        for edge in graph.edges
        if edge.type == "IMPORTS"
    }
    for file, source in sources.items():
        for module, line in _external_imports(file, source):
            if (f"File:{file}", line, f"imports {module}") in local:
                continue
            scope_candidates = []
            if file.endswith(".py"):
                module = module.split(".", 1)[0]
                if module in sys.stdlib_module_names:
                    continue
                scope_candidates = [
                    scope for scope in python if not scope or file.startswith(scope + "/")
                ]
                scope = max(scope_candidates, key=len) if scope_candidates else None
                matches = (
                    list(dict.fromkeys(python[scope].get(module, []))) if scope is not None else []
                )
                confidence = 0.85
            else:
                if module.startswith((".", "/", "node:")):
                    continue
                parts = module.split("/")
                module = "/".join(parts[:2]) if module.startswith("@") else parts[0]
                if not NPM_NAME.fullmatch(module):
                    continue
                scope_candidates = [
                    context
                    for context in npm
                    if not context["scope"] or file.startswith(context["scope"] + "/")
                ]
                if scope_candidates:
                    context = max(scope_candidates, key=lambda item: len(item["scope"]))
                    start = posixpath.dirname(
                        file[len(context["scope"]) + 1 :] if context["scope"] else file
                    )
                    target = _resolve_npm(context["installs"], start, module)
                    matches = [target] if target else []
                else:
                    matches = []
                confidence = 1.0
            if len(matches) == 1:
                graph.add_edge(
                    f"File:{file}",
                    "IMPORTS_PKG",
                    matches[0],
                    file=file,
                    line=line,
                    import_name=module,
                    confidence=confidence,
                    extractor="static-package-import",
                )
            elif matches:
                _warn(graph, f"ambiguous package import {module} at {file}:{line}")
    metadata = graph.metadata["supplychain"]
    metadata["formats"] = sorted(set(metadata["formats"]))
    metadata["packages"] = sum(node.label == "Package" for node in graph.nodes.values())
    metadata["imports"] = sum(edge.type == "IMPORTS_PKG" for edge in graph.edges)


class _StrictRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != "api.osv.dev":
            raise ValueError("OSV redirect left its HTTPS API origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http(method: str, url: str, payload: dict | None) -> dict:
    if not url.startswith(API + "/"):
        raise ValueError("Only the OSV HTTPS API is supported")
    body = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={"Content-Type": "application/json", "User-Agent": "BlastRadius/0.1"},
    )
    opener = urllib.request.build_opener(_StrictRedirect())
    for attempt in range(3):
        try:
            with opener.open(request, timeout=12) as response:
                raw = response.read(5_000_001)
            if len(raw) > 5_000_000:
                raise ValueError("OSV response exceeded the size limit")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError("Invalid OSV response")
            return result
        except urllib.error.HTTPError as error:
            if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
            time.sleep(0.25 * (2**attempt))
    raise RuntimeError("OSV retries exhausted")


class _Client:
    def __init__(self, cache: Path | None, transport: Transport):
        self.cache = Path(cache) if cache is not None else None
        self.transport = transport
        self.cached = 0
        self.requests = 0
        self.lock = threading.Lock()
        if self.cache is not None:
            validate_output_path(self.cache / ".osv-preflight")
            self.cache.mkdir(parents=True, exist_ok=True)

    def request(self, method: str, url: str, payload: dict | None = None, tag: str = "") -> dict:
        key = hashlib.sha256(
            json.dumps([method, url, payload, tag], sort_keys=True).encode()
        ).hexdigest()
        path = self.cache / f"{key}.json" if self.cache is not None else None
        if path is not None and path.is_file() and not path.is_symlink():
            try:
                if path.stat().st_size > 5_000_000:
                    raise ValueError("OSV cache entry too large")
                cached = json.loads(path.read_text())
                if (
                    isinstance(cached, dict)
                    and cached.get("key") == key
                    and 0 <= time.time() - cached["time"] < 3600
                    and isinstance(cached.get("response"), dict)
                ):
                    with self.lock:
                        self.cached += 1
                    return cached["response"]
            except (OSError, ValueError, TypeError, KeyError):
                pass
        result = self.transport(method, url, payload)
        with self.lock:
            self.requests += 1
        if not isinstance(result, dict):
            raise ValueError("OSV transport must return an object")
        if path is not None:
            if path.is_symlink():
                raise ValueError("OSV cache entries cannot be symbolic links")
            descriptor, temporary = tempfile.mkstemp(prefix=".osv-", dir=path.parent)
            try:
                with os.fdopen(descriptor, "w") as stream:
                    json.dump({"key": key, "time": time.time(), "response": result}, stream)
                Path(temporary).replace(path)
            finally:
                Path(temporary).unlink(missing_ok=True)
        return result


def _severity(advisory: dict, affected: list[dict]) -> tuple[str, float]:
    scores = []
    package_severities = [severity for item in affected for severity in _list(item.get("severity"))]
    severities = package_severities or _list(advisory.get("severity"))
    for severity in severities:
        if not isinstance(severity, dict) or not isinstance(severity.get("score"), str):
            continue
        vector = severity["score"]
        try:
            parser = (
                CVSS4
                if vector.startswith("CVSS:4.")
                else CVSS3
                if vector.startswith("CVSS:3.")
                else CVSS2
            )
            scores.append(float(parser(vector).scores()[0]))
        except (CVSSError, ValueError, TypeError, KeyError):
            try:
                number = float(vector)
                if 0 <= number <= 10:
                    scores.append(number)
            except ValueError:
                pass
    if scores:
        score = max(scores)
        severity = (
            "CRITICAL"
            if score >= 9
            else "HIGH"
            if score >= 7
            else "MEDIUM"
            if score >= 4
            else "LOW"
            if score > 0
            else "NONE"
        )
        return severity, score
    for item in [advisory, *affected]:
        for field in ("database_specific", "ecosystem_specific"):
            specific = item.get(field, {})
            value = specific.get("severity") if isinstance(specific, dict) else None
            if isinstance(value, str) and value.upper() in {
                "LOW",
                "MODERATE",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
            }:
                return "MEDIUM" if value.upper() == "MODERATE" else value.upper(), -1.0
    return "UNKNOWN", -1.0


def scan_osv(
    graph: Graph, *, cache_dir: Path | None = None, transport: Transport | None = None
) -> None:
    """Opt-in OSV lookup; batch ids are hydrated before creating AFFECTS edges.

    The injectable transport receives (method, HTTPS URL, JSON body or None).
    Network failures mark coverage incomplete and never produce a clean bill of health.
    """
    _drop_generated(graph, {"Vulnerability"})
    graph.warnings[:] = [warning for warning in graph.warnings if not warning.startswith("OSV:")]
    groups: dict[tuple[str, str, str], list[Node]] = defaultdict(list)
    unscannable = 0
    for node in graph.nodes.values():
        if node.label != "Package":
            continue
        props = node.properties
        props["osv_status"] = "unscanned"
        ecosystem, name, version = (props.get(key) for key in ("ecosystem", "name", "version"))
        valid = (
            isinstance(name, str)
            and isinstance(version, str)
            and (
                (
                    ecosystem == "npm"
                    and bool(NPM_NAME.fullmatch(name))
                    and bool(NPM_VERSION.fullmatch(version))
                )
                or (ecosystem == "PyPI" and _python_identity(name, version))
            )
        )
        if valid and props.get("version_known", True):
            groups[ecosystem, name, version].append(node)
        else:
            props["osv_status"] = "not_scannable"
            unscannable += 1
    metadata = {
        "source": "OSV.dev",
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "complete": unscannable == 0,
        "unique_packages": len(groups),
        "scanned_packages": 0,
        "failed_packages": 0,
        "not_scannable_packages": unscannable,
        "max_packages": MAX_PACKAGES,
        "max_advisories": MAX_ADVISORIES,
    }
    graph.metadata["osv"] = metadata
    try:
        client = _Client(cache_dir, transport or _http)
    except (OSError, ValueError) as error:
        graph.warnings.append(
            f"OSV: cache unavailable ({type(error).__name__}); using uncached requests"
        )
        client = _Client(None, transport or _http)
    keys = sorted(groups)
    if len(keys) > MAX_PACKAGES:
        graph.warnings.append(f"OSV: package scan limited to {MAX_PACKAGES} unique versions")
        metadata["complete"] = False
    keys = keys[:MAX_PACKAGES]
    associations: dict[str, list[tuple[tuple[str, str, str], str]]] = defaultdict(list)
    succeeded = set()
    for start in range(0, min(len(keys), MAX_PACKAGES), BATCH_SIZE):
        pending = [(key, "") for key in keys[start : start + BATCH_SIZE]]
        seen_tokens = set()
        for _page in range(MAX_PAGES):
            if not pending:
                break
            queries = [
                {
                    "package": {"ecosystem": key[0], "name": key[1]},
                    "version": key[2],
                    **({"page_token": token} if token else {}),
                }
                for key, token in pending
            ]
            try:
                response = client.request("POST", API + "/querybatch", {"queries": queries})
                results = response.get("results")
                if not isinstance(results, list) or len(results) != len(pending):
                    raise ValueError("OSV batch result count mismatch")
                following = []
                for (key, _), result in zip(pending, results, strict=True):
                    if not isinstance(result, dict) or "error" in result:
                        raise ValueError("OSV batch result error")
                    vulns = result.get("vulns", [])
                    if not isinstance(vulns, list):
                        raise ValueError("Invalid OSV vulnerability list")
                    for vuln in vulns:
                        advisory_id = vuln.get("id") if isinstance(vuln, dict) else None
                        if not isinstance(advisory_id, str) or not OSV_ID.fullmatch(advisory_id):
                            raise ValueError("Invalid OSV advisory id")
                        if len(associations) >= MAX_ADVISORIES and advisory_id not in associations:
                            metadata["complete"] = False
                            continue
                        associations[advisory_id].append((key, str(vuln.get("modified", ""))))
                    token = result.get("next_page_token")
                    if token:
                        if not isinstance(token, str) or (key, token) in seen_tokens:
                            raise ValueError("Invalid or repeated OSV pagination token")
                        seen_tokens.add((key, token))
                        following.append((key, token))
                    else:
                        succeeded.add(key)
                pending = following
            except (OSError, ValueError, urllib.error.URLError, TimeoutError) as error:
                metadata["complete"] = False
                graph.warnings.append(
                    f"OSV: package batch failed ({type(error).__name__}); coverage is incomplete"
                )
                break
        else:
            if pending:
                metadata["complete"] = False
                graph.warnings.append("OSV: pagination limit reached; coverage is incomplete")
    for key, nodes in groups.items():
        status = "scanned" if key in succeeded else "failed"
        for node in nodes:
            node.properties["osv_status"] = status
    metadata["scanned_packages"] = len(succeeded)
    metadata["failed_packages"] = len(groups) - len(succeeded)

    def fetch(advisory_id: str) -> tuple[str, dict | None]:
        modified = max((value for _, value in associations[advisory_id]), default="")
        try:
            response = client.request(
                "GET", API + "/vulns/" + urllib.parse.quote(advisory_id, safe=""), tag=modified
            )
            if response.get("id") != advisory_id or not isinstance(response.get("affected"), list):
                raise ValueError("Invalid full OSV advisory")
            return advisory_id, response
        except (OSError, ValueError, urllib.error.URLError, TimeoutError):
            return advisory_id, None

    with ThreadPoolExecutor(max_workers=6) as pool:
        advisories = list(pool.map(fetch, sorted(associations)))
    for advisory_id, advisory in advisories:
        if advisory is None:
            metadata["complete"] = False
            graph.warnings.append(
                f"OSV: details unavailable for {advisory_id}; coverage is incomplete"
            )
            for key, _ in associations[advisory_id]:
                for node in groups[key]:
                    node.properties["osv_status"] = "details_incomplete"
            continue
        if advisory.get("withdrawn"):
            continue
        for key, _ in sorted(set(associations[advisory_id])):
            matching = [
                affected
                for affected in advisory["affected"]
                if isinstance(affected, dict)
                and isinstance(affected.get("package"), dict)
                and affected["package"].get("ecosystem") == key[0]
                and isinstance(affected["package"].get("name"), str)
                and _canonical(affected["package"]["name"], key[0]) == _canonical(key[1], key[0])
            ]
            if not matching:
                metadata["complete"] = False
                graph.warnings.append(f"OSV: advisory/package mismatch for {advisory_id}")
                continue
            fixed = sorted(
                {
                    event["fixed"]
                    for affected in matching
                    for interval in _list(affected.get("ranges"))
                    if isinstance(interval, dict)
                    and interval.get("type") in {"SEMVER", "ECOSYSTEM"}
                    for event in _list(interval.get("events"))
                    if isinstance(event, dict) and isinstance(event.get("fixed"), str)
                }
            )
            severity, cvss = _severity(advisory, matching)
            aliases = [value for value in _list(advisory.get("aliases")) if isinstance(value, str)]
            cves = [value for value in [advisory_id, *aliases] if value.startswith("CVE-")]
            previous = graph.nodes.get(f"Vulnerability:{advisory_id}")
            aggregate_fixed = fixed
            aggregate_severity, aggregate_cvss = severity, cvss
            if previous is not None:
                aggregate_fixed = sorted(set(fixed) | set(previous.properties["fixed_versions"]))
                aggregate_cvss = max(cvss, previous.properties["cvss"])
                severity_order = {
                    value: rank
                    for rank, value in enumerate(
                        ["UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
                    )
                }
                aggregate_severity = max(
                    [severity, previous.properties["severity"]], key=severity_order.__getitem__
                )
            vuln = graph.add_node(
                "Vulnerability",
                advisory_id,
                name=advisory_id,
                cve_id=cves[0] if cves else advisory_id,
                aliases=aliases,
                severity=aggregate_severity,
                cvss=aggregate_cvss,
                summary=str(advisory.get("summary") or "OSV advisory")[:1000],
                fixed_versions=aggregate_fixed,
                url="https://osv.dev/vulnerability/" + urllib.parse.quote(advisory_id, safe=""),
                generated_by="osv",
            )
            for node in groups[key]:
                graph.add_edge(
                    vuln,
                    "AFFECTS",
                    node.id,
                    fixed_versions=fixed,
                    advisory_source="OSV.dev",
                    severity=severity,
                    cvss=cvss,
                )
    metadata["advisories"] = len(advisories)
    metadata["cached_responses"] = client.cached
    metadata["network_requests"] = client.requests
    if not metadata["complete"] and not any(
        warning.startswith("OSV:") for warning in graph.warnings
    ):
        graph.warnings.append(
            "OSV: scan coverage is incomplete; no absence-of-risk conclusion is supported"
        )


def triage_database(database: Path) -> dict:
    """Read advisory evidence with typed Cypher and file-import frontiers."""
    import relate

    from .store import _pages, read_snapshot_info

    with relate.connect(str(database), read_only=True) as connection:
        info = read_snapshot_info(connection)
        graph = Graph(metadata=info["metadata"], warnings=info["warnings"])
        columns = (
            " RETURN s.id AS source,labels(s) AS source_labels,properties(s) AS source_properties,"
            "type(r) AS type,properties(r) AS properties,t.id AS target,"
            "labels(t) AS target_labels,properties(t) AS target_properties"
        )

        def retain(rows):
            result = []
            for row in rows:
                for side in ("source", "target"):
                    properties = dict(row[f"{side}_properties"])
                    properties.pop("id", None)
                    label = next(label for label in row[f"{side}_labels"] if label != "Entity")
                    graph.add_node(label, row[side].split(":", 1)[1], **properties)
                graph.add_edge(row["source"], row["type"], row["target"], **row["properties"])
                result.append(row)
            return result

        def typed(pattern):
            return retain(
                _pages(
                    connection,
                    f"MATCH {pattern} WHERE id(r)>$after AND id(r)<=$end" + columns,
                    f"MATCH {pattern} WHERE id(r)>$after "
                    "RETURN min(id(r)) AS first,max(id(r)) AS last",
                )
            )

        if not typed("(s:Vulnerability)-[r:AFFECTS]->(t:Package)"):
            return triage_cves(graph)
        typed("(s:File)-[r:IMPORTS_PKG]->(t:Package)")
        typed("(s:Package)-[r:DEPENDS_ON]->(t:Package)")
        exposed = typed("(s:Entity)-[r:EXPOSES_ROUTE]->(t:Endpoint)")
        symbols = sorted({row["source"] for row in exposed if "Symbol" in row["source_labels"]})
        frontier = {row["source"] for row in exposed if "File" in row["source_labels"]}
        for start in range(0, len(symbols), 500):
            declared = retain(
                connection.execute(
                    "MATCH(s:File)-[r:DECLARES]->(t:Symbol) WHERE t.id IN $ids" + columns,
                    {"ids": symbols[start : start + 500]},
                )
            )
            frontier.update(row["source"] for row in declared)
        visited = set()
        while frontier:
            following = set()
            ids = sorted(frontier - visited)
            visited.update(ids)
            for start in range(0, len(ids), 500):
                rows = retain(
                    connection.execute(
                        "MATCH(s:File)-[r:IMPORTS]->(t:File) WHERE s.id IN $ids" + columns,
                        {"ids": ids[start : start + 500]},
                    )
                )
                following.update(row["target"] for row in rows)
            frontier = following - visited
    return triage_cves(graph)


def triage_cves(graph: Graph) -> dict:
    """Return observed static exposure paths, without claiming exploitability or safety."""
    adjacency: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    entrypoints = set()
    imports = set()
    for edge in graph.edges:
        source, target = graph.nodes[edge.source], graph.nodes[edge.target]
        direction = "forward"
        start, end = edge.source, edge.target
        allowed = (
            (edge.type == "DEPENDS_ON" and source.label == target.label == "Package")
            or (edge.type == "IMPORTS" and source.label == target.label == "File")
            or (edge.type == "IMPORTS_PKG" and source.label == "File" and target.label == "Package")
        )
        if (
            edge.type == "EXPOSES_ROUTE"
            and source.label in {"File", "Symbol"}
            and target.label == "Endpoint"
        ):
            allowed, start, end, direction = True, edge.target, edge.source, "reverse"
            entrypoints.add(edge.target)
        elif edge.type == "DECLARES" and source.label == "File" and target.label == "Symbol":
            allowed, start, end, direction = True, edge.target, edge.source, "reverse"
        if allowed:
            adjacency[start].append(
                (
                    end,
                    {
                        **edge.properties,
                        "source": edge.source,
                        "target": edge.target,
                        "type": edge.type,
                        "direction": direction,
                    },
                )
            )
        if edge.type == "IMPORTS_PKG":
            imports.add(edge.target)
    for edges in adjacency.values():
        edges.sort(key=lambda item: (item[0], json.dumps(item[1], sort_keys=True)))
    paths = {node: {"nodes": [node], "relationships": []} for node in sorted(entrypoints)}
    queue = deque(sorted(entrypoints))
    while queue:
        node = queue.popleft()
        for target, evidence in adjacency[node]:
            if target not in paths:
                paths[target] = {
                    "nodes": [*paths[node]["nodes"], target],
                    "relationships": [*paths[node]["relationships"], evidence],
                }
                queue.append(target)
    imported = set(imports)
    queue = deque(imports)
    while queue:
        node = queue.popleft()
        for target, _ in adjacency[node]:
            if graph.nodes[target].label == "Package" and target not in imported:
                imported.add(target)
                queue.append(target)
    grouped: dict[str, list[dict]] = {"reachable": [], "unknown": [], "not_observed": []}
    incomplete = graph.metadata.get("supplychain", {}).get("incomplete", False)
    incomplete |= graph.metadata.get("osv", {}).get("complete") is False
    incomplete |= any(
        warning.startswith(
            (
                "Python syntax error",
                "TypeScript syntax error",
                "Source syntax errors",
                "Skipped oversized",
                "Ambiguous local import",
            )
        )
        for warning in graph.warnings
    )
    for edge in sorted(graph.edges, key=lambda item: (item.source, item.target)):
        if edge.type != "AFFECTS":
            continue
        vulnerability, package = graph.nodes[edge.source], graph.nodes[edge.target]
        if vulnerability.label != "Vulnerability" or package.label != "Package":
            continue
        if package.id in paths:
            state = "reachable"
        elif (
            not entrypoints
            or package.id in imported
            or incomplete
            or package.properties.get("osv_status")
            in {"failed", "details_incomplete", "not_scannable"}
        ):
            state = "unknown"
        else:
            state = "not_observed"
        evidence = paths.get(package.id, {"nodes": [], "relationships": []})
        finding = {
            "advisory_id": vulnerability.properties.get("name", vulnerability.id),
            "vulnerability_id": vulnerability.id,
            "package_id": package.id,
            "package": package.properties.get("name", ""),
            "version": package.properties.get("version", ""),
            "ecosystem": package.properties.get("ecosystem", ""),
            "state": state,
            "severity": edge.properties.get(
                "severity", vulnerability.properties.get("severity", "UNKNOWN")
            ),
            "cvss": edge.properties.get("cvss", vulnerability.properties.get("cvss", -1.0)),
            "summary": vulnerability.properties.get("summary", ""),
            "cve_id": vulnerability.properties.get("cve_id", ""),
            "url": vulnerability.properties.get("url", ""),
            "fixed_versions": edge.properties.get(
                "fixed_versions", vulnerability.properties.get("fixed_versions", [])
            ),
            "entrypoint": evidence["nodes"][0] if evidence["nodes"] else None,
            "evidence": evidence,
            "interpretation": (
                "A supported static endpoint/import path was observed; "
                "exploitability is not established."
                if state == "reachable"
                else "No supported endpoint path was observed; this does not establish safety."
            ),
        }
        grouped[state].append(finding)
    findings = [finding for state in grouped for finding in grouped[state]]
    return {
        **grouped,
        "findings": findings,
        "counts": {state: len(values) for state, values in grouped.items()},
        "scan": graph.metadata.get("osv", {"complete": False, "status": "not_run"}),
        "limitations": [
            "Reachability is file/package-level static evidence, not proof of exploitability.",
            "Dynamic imports, reflection, unsupported languages and deployment configuration "
            "may hide paths.",
            "Not observed never means safe or dead; scan failures and unresolved versions "
            "remain unknown.",
        ],
    }
