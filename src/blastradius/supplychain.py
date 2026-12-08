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

import yaml
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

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
GO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~/-]*$")
GO_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
CRATE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
GEM_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
GEM_VERSION = re.compile(r"^\d+(?:\.\d+)*(?:\.[A-Za-z0-9_]+)*$")
PACKAGIST_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
OSV_ID = re.compile(r"^[a-zA-Z0-9:_.-]{1,200}$")
SUPPORTED_ECOSYSTEMS = ("npm", "PyPI", "Go", "crates.io", "RubyGems", "Packagist")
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
    "pyjwt": "jwt",
    "python-jose": "jose",
    "python-multipart": "multipart",
    "psycopg-binary": "psycopg",
    "google-cloud-storage": "google.cloud.storage",
    "google-auth": "google.auth",
    "grpcio": "grpc",
    "protobuf": "google.protobuf",
    "opentelemetry-api": "opentelemetry",
    "opentelemetry-sdk": "opentelemetry.sdk",
}
PIP_INDEX_FLAGS = (
    "--index-url",
    "--extra-index-url",
    "-i ",
    "--find-links",
    "-f ",
    "--trusted-host",
    "--prefer-binary",
    "--no-binary",
    "--only-binary",
)
Transport = Callable[[str, str, dict | None], dict]


def _canonical(name: str, ecosystem: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "Packagist":
        return name.lower()
    return name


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


def _warn(graph: Graph, message: str, ecosystem: str | None = None) -> None:
    text = f"Supply chain: {message}"
    if text not in graph.warnings:
        graph.warnings.append(text)
    meta = graph.metadata.setdefault("supplychain", {})
    meta["incomplete"] = True
    ecosystems = set(meta.get("incomplete_ecosystems", []))
    if ecosystem:
        ecosystems.add(ecosystem)
    else:
        ecosystems.update(SUPPORTED_ECOSYSTEMS)
    meta["incomplete_ecosystems"] = sorted(ecosystems)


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
                _warn(graph, f"invalid npm installation path in {manifest}", "npm")
                continue
            if "node_modules" not in path.split("/"):
                workspaces[path] = info
                continue
            if info.get("link"):
                _warn(
                    graph,
                    f"local npm workspace link needs source-level resolution in {manifest}",
                    "npm",
                )
                continue
            records[path] = info
        root = packages.get("", {})
        direct = _sections(package_json or (root if isinstance(root, dict) else {}))
    else:
        if data.get("lockfileVersion", 1) not in {1, 2}:
            _warn(graph, f"unsupported npm lockfile structure: {manifest}", "npm")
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
            _warn(graph, f"unrecognized npm package identity in {manifest}", "npm")
            continue
        match = NPM_VERSION.fullmatch(version) if isinstance(version, str) else None
        if not match:
            _warn(graph, f"unresolved npm version for {name} in {manifest}", "npm")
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
                _warn(graph, f"unresolved npm dependency {name} in {manifest}", "npm")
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
            _warn(graph, f"unpinned npm dependency {name} in {manifest}; OSV scan skipped", "npm")
    return {"scope": posixpath.dirname(manifest), "manifest": manifest, "installs": installs}


def _requirements(graph: Graph, manifest: str, source: str) -> None:
    source = source.replace("\\\n", " ")
    for line_number, line in enumerate(source.splitlines(), 1):
        line = re.sub(r"\s+--hash=\S+", "", line).split(" #", 1)[0].strip()
        if not line or line.startswith("#") or line.startswith(PIP_INDEX_FLAGS):
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            _warn(graph, f"unsupported requirements entry at {manifest}:{line_number}", "PyPI")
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
                "PyPI",
            )
            continue
        if not _python_identity(requirement.name, pins[0].version):
            _warn(graph, f"unsupported Python version for {requirement.name} in {manifest}", "PyPI")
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
            _warn(graph, f"unsupported non-registry Python dependency in {manifest}", "PyPI")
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
            _warn(graph, f"invalid Python package record in {manifest}", "PyPI")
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
                    "PyPI",
                )


def _yarn_spec_name(spec: str) -> str | None:
    spec = spec.strip().strip('"').strip("'")
    if (
        not spec
        or "@workspace:" in spec
        or "@link:" in spec
        or "@file:" in spec
        or "@portal:" in spec
    ):
        return None
    at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
    name = spec[:at] if at > 0 else spec
    return name if NPM_NAME.fullmatch(name) else None


def _yarn_lock(graph: Graph, manifest: str, source: str, package_json: dict) -> dict:
    scope = posixpath.dirname(manifest)
    direct = _sections(package_json)
    entries: list[tuple[list[str], str, dict[str, str]]] = []
    lines = source.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("__metadata"):
            if stripped.startswith("__metadata"):
                idx += 1
                while idx < len(lines) and (lines[idx].startswith(" ") or not lines[idx].strip()):
                    idx += 1
                continue
            idx += 1
            continue
        if not line.startswith(" ") and stripped.endswith(":"):
            raw_header = stripped[:-1]
            specs = [part.strip() for part in raw_header.split(",")]
            version = None
            deps: dict[str, str] = {}
            in_deps = False
            idx += 1
            while idx < len(lines):
                sub = lines[idx]
                if sub and not sub.startswith(" ") and not sub.startswith("#"):
                    break
                s = sub.strip()
                if not s or s.startswith("#"):
                    idx += 1
                    continue
                indent = len(sub) - len(sub.lstrip(" "))
                if indent == 2:
                    in_deps = s in {"dependencies:", "optionalDependencies:"}
                    if m := re.match(r'^version(?:\s+|:\s*)"?([^"\s]+)"?$', s):
                        version = m.group(1)
                elif indent >= 4 and in_deps:
                    if m := re.match(r'^"?([^"\s:]+)"?(?:\s+|:\s*)"?([^"\s]+)"?$', s):
                        deps[m.group(1)] = m.group(2)
                idx += 1
            if version:
                entries.append((specs, version, deps))
            continue
        idx += 1
    spec_to_node: dict[tuple[str, str], str] = {}
    by_name: dict[str, list[str]] = defaultdict(list)
    pending_deps: list[tuple[str, dict[str, str]]] = []
    for specs, version, deps in entries:
        ver_match = NPM_VERSION.fullmatch(version)
        names = [n for s in specs if (n := _yarn_spec_name(s))]
        if not names or not ver_match:
            continue
        name = names[0]
        clean_ver = ver_match.group(1)
        install_path = (
            f"node_modules/{name}" if name not in by_name else f"node_modules/{name}@{clean_ver}"
        )
        node_id = _package(
            graph,
            "npm",
            name,
            clean_ver,
            manifest,
            direct=(name in direct),
            install_path=install_path,
        )
        by_name[name].append(node_id)
        for s in specs:
            s_clean = s.strip().strip('"').strip("'")
            at = s_clean.find("@", 1) if s_clean.startswith("@") else s_clean.find("@")
            if at > 0:
                rng = s_clean[at + 1 :].removeprefix("npm:")
                spec_to_node[name, rng] = node_id
        pending_deps.append((node_id, deps))
    for src_id, deps in pending_deps:
        for dep_name, dep_rng in sorted(deps.items()):
            target = spec_to_node.get((dep_name, dep_rng.removeprefix("npm:")))
            if target is None and len(by_name.get(dep_name, ())) == 1:
                target = by_name[dep_name][0]
            if target and target != src_id:
                graph.add_edge(src_id, "DEPENDS_ON", target, kind="dependencies", file=manifest)
    installs = {f"node_modules/{name}": nodes[0] for name, nodes in by_name.items()}
    return {"scope": scope, "manifest": manifest, "installs": installs, "workspaces": []}


def _pnpm_lock(graph: Graph, manifest: str, source: str, package_json: dict) -> dict:
    scope = posixpath.dirname(manifest)
    data = yaml.safe_load(source)
    if not isinstance(data, dict):
        raise ValueError("Invalid pnpm-lock.yaml")
    direct = _sections(package_json)
    packages = data.get("packages")
    installs: dict[str, str] = {}
    if isinstance(packages, dict):
        for raw_key in sorted(packages):
            if not isinstance(raw_key, str):
                continue
            cleaned = raw_key.lstrip("/").split("(", 1)[0]
            at = cleaned.find("@", 1) if cleaned.startswith("@") else cleaned.find("@")
            if at <= 0:
                continue
            name, version = cleaned[:at], cleaned[at + 1 :]
            ver_match = NPM_VERSION.fullmatch(version)
            if not NPM_NAME.fullmatch(name) or not ver_match:
                continue
            clean_ver = ver_match.group(1)
            install_path = (
                f"node_modules/{name}"
                if f"node_modules/{name}" not in installs
                else f"node_modules/{name}@{clean_ver}"
            )
            node_id = _package(
                graph,
                "npm",
                name,
                clean_ver,
                manifest,
                direct=(name in direct),
                install_path=install_path,
            )
            installs.setdefault(f"node_modules/{name}", node_id)
    return {"scope": scope, "manifest": manifest, "installs": installs, "workspaces": []}


def _poetry_lock(graph: Graph, manifest: str, data: dict) -> None:
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("poetry package records must be a list")
    by_name: dict[str, list[str]] = defaultdict(list)
    records: list[tuple[str, dict]] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        src = pkg.get("source")
        if isinstance(src, dict) and src.get("type") in {"directory", "file", "git", "url"}:
            _warn(graph, f"non-registry Poetry dependency {pkg.get('name')} in {manifest}", "PyPI")
            continue
        name, version = pkg.get("name"), pkg.get("version")
        if not _python_identity(name, version):
            _warn(graph, f"invalid Poetry package record in {manifest}", "PyPI")
            continue
        node_id = _package(graph, "PyPI", name, version, manifest, direct=True)
        by_name[_canonical(name, "PyPI")].append(node_id)
        records.append((node_id, pkg))
    for node_id, pkg in records:
        deps = pkg.get("dependencies")
        if isinstance(deps, dict):
            for dep_name in sorted(deps):
                matches = by_name.get(_canonical(dep_name, "PyPI"), [])
                if len(matches) == 1 and matches[0] != node_id:
                    graph.add_edge(node_id, "DEPENDS_ON", matches[0], kind="locked", file=manifest)


def _pyproject_manifest(graph: Graph, manifest: str, data: dict) -> bool:
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("dependencies"), list):
        return False
    recorded = False
    for entry in project["dependencies"]:
        if not isinstance(entry, str):
            continue
        try:
            req = Requirement(entry)
        except InvalidRequirement:
            _warn(graph, f"unsupported pyproject dependency {entry!r} in {manifest}", "PyPI")
            continue
        pins = list(req.specifier)
        exact = (
            not req.url
            and len(pins) == 1
            and pins[0].operator in {"==", "==="}
            and "*" not in pins[0].version
            and _python_identity(req.name, pins[0].version)
        )
        version = pins[0].version if exact else "unresolved"
        _package(graph, "PyPI", req.name, version, manifest, direct=True, known=exact)
        recorded = True
        if not exact:
            _warn(
                graph,
                f"unpinned Python dependency {req.name} in {manifest}; OSV scan skipped",
                "PyPI",
            )
    return recorded


def _go_mod(graph: Graph, manifest: str, source: str) -> None:
    in_require = False
    for raw_line in source.splitlines():
        comment = "// indirect" in raw_line
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("replace ") and ("=>" in line and ("./" in line or "../" in line)):
            _warn(graph, f"local Go module replace directive in {manifest}", "Go")
            continue
        if line == "require (":
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        target = None
        if line.startswith("require ") and "(" not in line:
            target = line[len("require ") :].strip()
        elif in_require:
            target = line
        if target:
            parts = target.split()
            if len(parts) >= 2 and GO_NAME.fullmatch(parts[0]) and GO_VERSION.fullmatch(parts[1]):
                _package(
                    graph,
                    "Go",
                    parts[0],
                    parts[1].removeprefix("v"),
                    manifest,
                    direct=not comment,
                )


def _cargo_lock(graph: Graph, manifest: str, data: dict) -> None:
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("Cargo.lock package records must be a list")
    by_name: dict[str, list[tuple[str, str]]] = defaultdict(list)
    direct_names: set[str] = set()
    registry_pkgs: list[tuple[str, dict]] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name, version, src = pkg.get("name"), pkg.get("version"), pkg.get("source")
        if (
            not isinstance(name, str)
            or not CRATE_NAME.fullmatch(name)
            or not isinstance(version, str)
        ):
            continue
        if src is None:
            for dep in _list(pkg.get("dependencies")):
                if isinstance(dep, str):
                    direct_names.add(dep.split()[0])
            continue
        if not isinstance(src, str) or not src.startswith("registry+"):
            _warn(graph, f"non-registry Cargo crate {name} in {manifest}", "crates.io")
            continue
        node_id = _package(graph, "crates.io", name, version, manifest)
        by_name[name].append((version, node_id))
        registry_pkgs.append((node_id, pkg))
    for name in direct_names:
        for _, node_id in by_name.get(name, ()):
            graph.nodes[node_id].properties["is_direct"] = True
    for node_id, pkg in registry_pkgs:
        for dep in _list(pkg.get("dependencies")):
            if not isinstance(dep, str):
                continue
            parts = dep.split()
            dep_name = parts[0]
            dep_ver = parts[1] if len(parts) >= 2 and not parts[1].startswith("(") else None
            candidates = [
                nid for ver, nid in by_name.get(dep_name, ()) if dep_ver is None or ver == dep_ver
            ]
            if len(candidates) == 1 and candidates[0] != node_id:
                graph.add_edge(node_id, "DEPENDS_ON", candidates[0], kind="locked", file=manifest)


def _gemfile_lock(graph: Graph, manifest: str, source: str) -> None:
    section = ""
    in_specs = False
    specs: dict[str, tuple[str, list[str]]] = {}
    direct_names: set[str] = set()
    current_gem: str | None = None
    for raw in source.splitlines():
        stripped = raw.strip()
        if not stripped:
            current_gem = None
            in_specs = False
            continue
        if not raw.startswith(" "):
            section = stripped
            in_specs = False
            current_gem = None
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if section == "GEM":
            if indent == 2 and stripped == "specs:":
                in_specs = True
            elif in_specs and indent == 4:
                if m := re.match(r"^([A-Za-z0-9._-]+)\s+\(([^)]+)\)$", stripped):
                    gname, raw_ver = m.group(1), m.group(2)
                    base_ver = raw_ver.split("-", 1)[0]
                    if GEM_NAME.fullmatch(gname) and GEM_VERSION.fullmatch(base_ver):
                        specs.setdefault(gname, (base_ver, []))
                        current_gem = gname
                    else:
                        current_gem = None
            elif in_specs and indent == 6 and current_gem in specs:
                dep_name = stripped.split("(", 1)[0].strip()
                if GEM_NAME.fullmatch(dep_name):
                    specs[current_gem][1].append(dep_name)
        elif section == "DEPENDENCIES" and indent == 2:
            dep_name = stripped.split("(", 1)[0].rstrip("!").strip()
            if GEM_NAME.fullmatch(dep_name):
                direct_names.add(dep_name)
    nodes: dict[str, str] = {}
    for gname, (ver, _) in sorted(specs.items()):
        nodes[gname] = _package(
            graph, "RubyGems", gname, ver, manifest, direct=(gname in direct_names)
        )
    for gname, (_, deps) in sorted(specs.items()):
        for dep in sorted(set(deps)):
            if dep in nodes and nodes[dep] != nodes[gname]:
                graph.add_edge(nodes[gname], "DEPENDS_ON", nodes[dep], kind="locked", file=manifest)


def _composer_lock(graph: Graph, manifest: str, data: dict) -> None:
    nodes: dict[str, str] = {}
    records: list[tuple[str, dict]] = []
    for section in ("packages", "packages-dev"):
        for pkg in _list(data.get(section)):
            if not isinstance(pkg, dict):
                continue
            name, version = pkg.get("name"), pkg.get("version")
            if (
                not isinstance(name, str)
                or not PACKAGIST_NAME.fullmatch(name)
                or not isinstance(version, str)
            ):
                continue
            clean_ver = version.removeprefix("v")
            if not NPM_VERSION.fullmatch(clean_ver):
                continue
            nid = _package(
                graph, "Packagist", name, clean_ver, manifest, direct=(section == "packages")
            )
            nodes[name.lower()] = nid
            records.append((nid, pkg))
    for nid, pkg in records:
        req = pkg.get("require")
        if isinstance(req, dict):
            for dep_name in sorted(req):
                target = nodes.get(dep_name.lower())
                if target and target != nid:
                    graph.add_edge(nid, "DEPENDS_ON", target, kind="locked", file=manifest)


_GENERIC_PY_ATTRS = {
    "append",
    "clear",
    "close",
    "copy",
    "count",
    "decode",
    "dict",
    "dump",
    "encode",
    "endswith",
    "exists",
    "extend",
    "filter",
    "find",
    "format",
    "get",
    "index",
    "info",
    "insert",
    "items",
    "join",
    "json",
    "keys",
    "lower",
    "lstrip",
    "match",
    "model_dump",
    "model_validate",
    "open",
    "pop",
    "read",
    "remove",
    "replace",
    "resolve",
    "rstrip",
    "search",
    "send",
    "set",
    "setdefault",
    "sort",
    "split",
    "splitlines",
    "startswith",
    "strip",
    "to_dict",
    "update",
    "upper",
    "values",
    "warning",
    "write",
}
_SINK_STOPWORDS = {
    "all",
    "and",
    "any",
    "api",
    "app",
    "args",
    "array",
    "async",
    "await",
    "bool",
    "boolean",
    "bytes",
    "class",
    "cli",
    "client",
    "code",
    "config",
    "const",
    "content",
    "context",
    "core",
    "data",
    "default",
    "def",
    "delete",
    "dict",
    "env",
    "err",
    "error",
    "false",
    "file",
    "files",
    "float",
    "for",
    "from",
    "func",
    "function",
    "get",
    "head",
    "host",
    "html",
    "http",
    "https",
    "import",
    "index",
    "info",
    "init",
    "input",
    "int",
    "integer",
    "json",
    "key",
    "keys",
    "kwargs",
    "let",
    "list",
    "main",
    "map",
    "message",
    "messages",
    "metadata",
    "method",
    "model",
    "module",
    "name",
    "new",
    "nil",
    "node",
    "none",
    "null",
    "number",
    "obj",
    "object",
    "option",
    "options",
    "output",
    "package",
    "param",
    "params",
    "patch",
    "path",
    "payload",
    "pip",
    "post",
    "put",
    "query",
    "raw",
    "req",
    "request",
    "res",
    "response",
    "result",
    "return",
    "root",
    "route",
    "run",
    "schema",
    "secret",
    "self",
    "server",
    "set",
    "settings",
    "source",
    "state",
    "status",
    "str",
    "stream",
    "string",
    "system",
    "target",
    "test",
    "tests",
    "text",
    "this",
    "token",
    "true",
    "type",
    "types",
    "undefined",
    "url",
    "user",
    "util",
    "utils",
    "val",
    "value",
    "values",
    "var",
    "version",
    "void",
    "web",
    "xml",
    "yaml",
}
_SINK_IDENT_RE = re.compile(r"^(?:_\.)?[A-Za-z_][A-Za-z0-9_]*(?:[./][A-Za-z_][A-Za-z0-9_]*)*$")
_REMEDIATION_HEADING_RE = re.compile(
    r"(?im)^#{1,4}\s*(?:migration|remediation|workaround|how\s+to\s+fix|patched|upgrade|credits|references|security\s+hardening)\b"
)
_IMPACT_HEADING_RE = re.compile(r"(?im)^#{1,4}\s*impact\b")


def _clean_sink_candidates(raw_token: str) -> list[str]:
    tok = raw_token.strip().strip("`'\"")
    if not tok or len(tok) > 96 or " " in tok or tok.startswith("-"):
        return []
    if "(" in tok:
        tok = tok.split("(", 1)[0].strip()
    tok = tok.removeprefix("_.").removeprefix("./")
    if not _SINK_IDENT_RE.fullmatch(tok):
        return []
    doc_exts = (
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".rb",
        ".json",
        ".yaml",
        ".yml",
        ".md",
        ".lock",
        ".toml",
    )
    if tok.endswith(doc_exts):
        return []
    out: list[str] = []
    dot_tail = tok.rsplit(".", 1)[-1] if "." in tok else ""
    slash_tail = tok.rsplit("/", 1)[-1] if "/" in tok else ""
    for cand in (tok, dot_tail, slash_tail):
        if not cand or len(cand) < 3:
            continue
        if cand.isupper() or cand.isdigit() or cand.lower() in _SINK_STOPWORDS:
            continue
        if cand.startswith("__") and cand.endswith("__"):
            continue
        out.append(cand)
    return out


def _extract_vulnerable_sinks(advisory: dict, matching: list[dict]) -> list[str]:
    sinks: set[str] = set()
    for affected in matching:
        eco_spec = affected.get("ecosystem_specific")
        if isinstance(eco_spec, dict):
            for imp in _list(eco_spec.get("imports")):
                if isinstance(imp, dict):
                    if isinstance(imp.get("path"), str):
                        sinks.update(_clean_sink_candidates(imp["path"]))
                    for sym in _list(imp.get("symbols")):
                        if isinstance(sym, str):
                            sinks.update(_clean_sink_candidates(sym))
            for fn in _list(eco_spec.get("functions")):
                if isinstance(fn, str):
                    sinks.update(_clean_sink_candidates(fn))
    summary = str(advisory.get("summary") or "")
    details = str(advisory.get("details") or "")
    split_m = _REMEDIATION_HEADING_RE.search(details)
    pre_fix_details = details[: split_m.start()] if split_m else details
    pre_fix_details = re.sub(r"```[\s\S]*?```", " ", pre_fix_details)
    imp_m = _IMPACT_HEADING_RE.search(pre_fix_details)
    surface_details = pre_fix_details[: imp_m.start()] if imp_m else pre_fix_details
    surface_sinks = {
        cand
        for span in re.findall(r"`([^`\n]{2,96})`", summary + "\n" + surface_details)
        for cand in _clean_sink_candidates(span)
    }
    if surface_sinks:
        sinks.update(surface_sinks)
    else:
        for span in re.findall(r"`([^`\n]{2,96})`", pre_fix_details):
            sinks.update(_clean_sink_candidates(span))
    return sorted(sinks)[:32]


def _external_imports_detailed(file: str, source: str) -> list[tuple[str, int, list[str]]]:
    if file.endswith(".py"):
        from .indexer import _parse_python_ast

        try:
            tree = _parse_python_ast(source, filename=file)
        except (SyntaxError, RecursionError):
            return []
        alias_to_orig: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_nm = alias.asname or alias.name.split(".", 1)[0]
                    alias_to_orig[local_nm] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for alias in node.names:
                    if alias.name != "*":
                        alias_to_orig[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        alias_attrs: dict[str, set[str]] = defaultdict(set)
        called_methods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id in alias_to_orig:
                    orig = alias_to_orig[node.value.id]
                    alias_attrs[node.value.id].add(node.attr)
                    alias_attrs[node.value.id].add(f"{orig.rsplit('.', 1)[-1]}.{node.attr}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr not in _GENERIC_PY_ATTRS and len(attr) >= 3:
                    called_methods.add(attr)
        result: list[tuple[str, int, list[str]]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_nm = alias.asname or alias.name.split(".", 1)[0]
                    syms = set(alias_attrs.get(local_nm, ())) | called_methods
                    if "." in alias.name:
                        syms.add(alias.name.rsplit(".", 1)[-1])
                    result.append((alias.name, node.lineno, sorted(syms)))
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                syms = set(called_methods)
                if "." in node.module:
                    syms.add(node.module)
                    syms.add(node.module.rsplit(".", 1)[-1])
                for alias in node.names:
                    if alias.name != "*":
                        syms.add(alias.name)
                        local_nm = alias.asname or alias.name
                        syms.update(alias_attrs.get(local_nm, ()))
                result.append((node.module, node.lineno, sorted(syms)))
        return result
    suffix = Path(file).suffix.lower()
    if suffix == ".go":
        from .indexer import _strip_comments_keep_strings

        cleaned = _strip_comments_keep_strings(source, c_style=True)
        result = []
        for block in re.finditer(r"\bimport\s*\(([\s\S]*?)\)", cleaned):
            base_line = cleaned.count("\n", 0, block.start()) + 1
            for idx, line in enumerate(block.group(1).splitlines()):
                if m := re.search(r'"([^"]+)"', line):
                    raw_m = m.group(1)
                    result.append((raw_m, base_line + idx, [raw_m.rsplit("/", 1)[-1]]))
        for single in re.finditer(r'\bimport\s+(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', cleaned):
            raw_m = single.group(1)
            ln = cleaned.count("\n", 0, single.start()) + 1
            result.append((raw_m, ln, [raw_m.rsplit("/", 1)[-1]]))
        return result
    if suffix == ".rs":
        from .indexer import _strip_comments_keep_strings

        cleaned = _strip_comments_keep_strings(source, c_style=True)
        result = []
        rs_pat = r"\b(?:use\s+(?:::)?|extern\s+crate\s+)([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)"
        for m in re.finditer(rs_pat, cleaned):
            parts = m.group(1).split("::")
            if parts[0] not in {"std", "core", "alloc", "crate", "self", "super"}:
                syms = parts[1:] if len(parts) > 1 else []
                result.append((parts[0], cleaned.count("\n", 0, m.start()) + 1, syms))
        return result
    if suffix == ".rb":
        from .indexer import _strip_comments_keep_strings

        cleaned = _strip_comments_keep_strings(source, c_style=False, hash_style=True)
        rb_calls = sorted(
            {m.group(1) for m in re.finditer(r"\.([a-z_][a-z0-9_?!]{2,})\b", cleaned)}
        )[:24]
        return [
            (m.group(1), cleaned.count("\n", 0, m.start()) + 1, rb_calls)
            for m in re.finditer(r"""\brequire\s+['"]([^'"]+)['"]""", cleaned)
        ]
    if suffix not in JS:
        return []
    from .indexer import _parse_ts_content

    content = source.encode("utf-8")
    language = (
        "tsx"
        if file.endswith(".tsx")
        else "javascript"
        if file.endswith((".js", ".jsx", ".mjs", ".cjs"))
        else "typescript"
    )
    tree = _parse_ts_content(language, content)
    member_calls = set(re.findall(r"\b[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]{2,})\s*\(", source))
    result = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        value = None
        stmt_syms: set[str] = set()
        if node.type in {"import_statement", "export_statement"}:
            statement = content[node.start_byte : node.end_byte].decode().lstrip()
            if statement.startswith(("import type ", "export type ")):
                stack.extend(reversed(node.named_children))
                continue
            value = node.child_by_field_name("source")
            for spec_m in re.finditer(r"\{([^}]+)\}", statement):
                for part in spec_m.group(1).split(","):
                    tok = part.strip().split(" as ", 1)[0].strip()
                    if tok and not tok.startswith("type "):
                        stmt_syms.add(tok)
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            name = content[function.start_byte : function.end_byte].decode() if function else ""
            if name in {"require", "import"} and arguments and arguments.named_children:
                value = arguments.named_children[0]
        if value is not None and value.type == "string":
            text = content[value.start_byte : value.end_byte].decode()[1:-1]
            if "\\" not in text:
                syms = set(stmt_syms) | (member_calls - _GENERIC_PY_ATTRS)
                if "/" in text and not text.startswith("@"):
                    syms.add(text.rsplit("/", 1)[-1])
                elif text.startswith("@") and text.count("/") >= 2:
                    syms.add(text.rsplit("/", 1)[-1])
                result.append((text, node.start_point.row + 1, sorted(syms)[:28]))
        stack.extend(reversed(node.named_children))
    return result


def _external_imports(file: str, source: str) -> list[tuple[str, int]]:
    return [(module, line) for module, line, _ in _external_imports_detailed(file, source)]


def enrich_packages(
    graph: Graph, root: Path, *, _preloaded_sources: dict[str, str] | None = None
) -> None:
    """Parse supported indexed manifests and attach only resolvable package imports."""
    root = Path(root).resolve()
    _drop_generated(graph, {"Package", "Vulnerability"})
    graph.warnings[:] = [
        warning for warning in graph.warnings if not warning.startswith("Supply chain:")
    ]
    graph.metadata["supplychain"] = {
        "incomplete": False,
        "incomplete_ecosystems": [],
        "formats": [],
        "imports": 0,
    }
    graph.metadata.pop("osv", None)
    files = sorted(
        node.properties["path"]
        for node in graph.nodes.values()
        if node.label == "File" and isinstance(node.properties.get("path"), str)
    )
    sources = {}
    manifest_names = {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "uv.lock",
        "poetry.lock",
        "pyproject.toml",
        "go.mod",
        "Cargo.lock",
        "Gemfile.lock",
        "composer.lock",
    }
    for file in files:
        name = Path(file).name
        suffix = Path(file).suffix.lower()
        if (
            name in manifest_names
            or (name.startswith("requirements") and name.endswith(".txt"))
            or suffix in JS | {".py", ".go", ".rs", ".rb"}
        ):
            if _preloaded_sources is not None and file in _preloaded_sources:
                sources[file] = _preloaded_sources[file]
                continue
            try:
                sources[file] = _read(root, file)
            except (OSError, ValueError, UnicodeError):
                eco = (
                    "PyPI"
                    if file.endswith((".py", "uv.lock", "poetry.lock", "pyproject.toml", ".txt"))
                    else "npm"
                    if suffix in JS
                    or name in {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
                    else "Go"
                    if suffix == ".go" or name == "go.mod"
                    else "crates.io"
                    if suffix == ".rs" or name == "Cargo.lock"
                    else "RubyGems"
                    if suffix == ".rb" or name == "Gemfile.lock"
                    else "Packagist"
                    if name == "composer.lock"
                    else None
                )
                _warn(graph, f"unreadable or oversized manifest/source: {file}", eco)
    json_data = {}
    for file, source in sources.items():
        name = Path(file).name
        if name in {"package.json", "package-lock.json", "composer.lock"}:
            try:
                data = json.loads(source)
                if not isinstance(data, dict):
                    raise ValueError("Manifest must be an object")
                json_data[file] = data
            except (ValueError, RecursionError):
                _warn(
                    graph,
                    f"invalid JSON manifest: {file}",
                    "Packagist" if name == "composer.lock" else "npm",
                )
    npm = []
    locked_scopes = set()
    py_locked_scopes = {
        posixpath.dirname(f)
        for f in sources
        if Path(f).name in {"uv.lock", "poetry.lock"}
        or (Path(f).name.startswith("requirements") and Path(f).name.endswith(".txt"))
    }
    for file, data in sorted(json_data.items()):
        if Path(file).name == "package-lock.json":
            scope = posixpath.dirname(file)
            package_json = json_data.get(posixpath.join(scope, "package.json"), {})
            try:
                npm.append(_npm_lock(graph, file, data, package_json))
                locked_scopes.add(scope)
                graph.metadata["supplychain"]["formats"].append("package-lock")
            except (ValueError, TypeError, RecursionError):
                _warn(graph, f"invalid npm lockfile: {file}", "npm")
    for file, source in sorted(sources.items()):
        name = Path(file).name
        scope = posixpath.dirname(file)
        if name == "yarn.lock" and scope not in locked_scopes:
            package_json = json_data.get(posixpath.join(scope, "package.json"), {})
            try:
                npm.append(_yarn_lock(graph, file, source, package_json))
                locked_scopes.add(scope)
                graph.metadata["supplychain"]["formats"].append("yarn.lock")
            except (ValueError, TypeError, RecursionError):
                _warn(graph, f"invalid yarn lockfile: {file}", "npm")
        elif name == "pnpm-lock.yaml" and scope not in locked_scopes:
            package_json = json_data.get(posixpath.join(scope, "package.json"), {})
            try:
                npm.append(_pnpm_lock(graph, file, source, package_json))
                locked_scopes.add(scope)
                graph.metadata["supplychain"]["formats"].append("pnpm-lock")
            except (yaml.YAMLError, ValueError, TypeError, RecursionError):
                _warn(graph, f"invalid pnpm lockfile: {file}", "npm")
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
            elif name == "poetry.lock":
                _poetry_lock(graph, file, tomllib.loads(source))
                graph.metadata["supplychain"]["formats"].append("poetry.lock")
            elif name == "pyproject.toml" and not any(
                posixpath.dirname(file) == locked
                or not locked
                or posixpath.dirname(file).startswith(locked + "/")
                for locked in py_locked_scopes
            ):
                if _pyproject_manifest(graph, file, tomllib.loads(source)):
                    graph.metadata["supplychain"]["formats"].append("pyproject")
            elif name == "go.mod":
                _go_mod(graph, file, source)
                graph.metadata["supplychain"]["formats"].append("go.mod")
            elif name == "Cargo.lock":
                _cargo_lock(graph, file, tomllib.loads(source))
                graph.metadata["supplychain"]["formats"].append("Cargo.lock")
            elif name == "Gemfile.lock":
                _gemfile_lock(graph, file, source)
                graph.metadata["supplychain"]["formats"].append("Gemfile.lock")
            elif name == "composer.lock" and file in json_data:
                _composer_lock(graph, file, json_data[file])
                graph.metadata["supplychain"]["formats"].append("composer.lock")
        except (ValueError, RecursionError, TypeError):
            eco_map = {
                "package.json": "npm",
                "go.mod": "Go",
                "Cargo.lock": "crates.io",
                "Gemfile.lock": "RubyGems",
                "composer.lock": "Packagist",
            }
            _warn(graph, f"invalid package manifest: {file}", eco_map.get(name, "PyPI"))
    python: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    go_mods: dict[str, dict[str, str]] = defaultdict(dict)
    rust_crates: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    ruby_gems: dict[str, dict[str, str]] = defaultdict(dict)
    for node in graph.nodes.values():
        if node.label != "Package":
            continue
        eco = node.properties.get("ecosystem")
        name = node.properties["name"]
        pkg_scope = node.properties["scope"]
        if eco == "PyPI":
            module = PYTHON_MODULES.get(name, name.replace("-", "_"))
            python[pkg_scope][module].append(node.id)
        elif eco == "Go":
            go_mods[pkg_scope][name] = node.id
        elif eco == "crates.io":
            rust_crates[pkg_scope][name.replace("-", "_")].append(node.id)
        elif eco == "RubyGems":
            ruby_gems[pkg_scope][name] = node.id
            ruby_gems[pkg_scope][name.replace("-", "/")] = node.id
    local = {
        (edge.source, edge.properties.get("line"), edge.properties.get("evidence"))
        for edge in graph.edges
        if edge.type == "IMPORTS"
    }
    file_own_calls: dict[str, set[str]] = defaultdict(set)
    for file, source in sources.items():
        if file.endswith(".py"):
            from .indexer import _parse_python_ast

            try:
                py_tree = _parse_python_ast(source, filename=file)
                for n_ast in ast.walk(py_tree):
                    if isinstance(n_ast, ast.Call) and isinstance(n_ast.func, ast.Attribute):
                        attr_nm = n_ast.func.attr
                        if attr_nm not in _GENERIC_PY_ATTRS and len(attr_nm) >= 3:
                            file_own_calls[file].add(attr_nm)
            except (SyntaxError, RecursionError):
                pass
        elif Path(file).suffix.lower() in JS:
            for m_js in re.findall(r"\b[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]{2,})\s*\(", source):
                if m_js not in _GENERIC_PY_ATTRS:
                    file_own_calls[file].add(m_js)
    rev_local_imports: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if (
            edge.type == "IMPORTS"
            and edge.source.startswith("File:")
            and edge.target.startswith("File:")
        ):
            rev_local_imports[edge.target.removeprefix("File:")].add(
                edge.source.removeprefix("File:")
            )
    caller_propagated_calls: dict[str, set[str]] = defaultdict(set)
    for fpath in sources:
        hop1 = rev_local_imports.get(fpath, set())
        hop2 = {c2 for c1 in hop1 for c2 in rev_local_imports.get(c1, ())}
        for caller_f in hop1 | hop2:
            caller_propagated_calls[fpath].update(file_own_calls.get(caller_f, ()))

    for file, source in sources.items():
        for raw_module, line, imp_syms in _external_imports_detailed(file, source):
            module = raw_module
            if (f"File:{file}", line, f"imports {module}") in local:
                continue
            scope_candidates = []
            if file.endswith(".py"):
                top_module = module.split(".", 1)[0]
                if top_module in sys.stdlib_module_names:
                    continue
                scope_candidates = [
                    scope for scope in python if not scope or file.startswith(scope + "/")
                ]
                scope = max(scope_candidates, key=len) if scope_candidates else None
                matches = []
                if scope is not None:
                    parts = module.split(".")
                    for length in range(len(parts), 0, -1):
                        prefix = ".".join(parts[:length])
                        if prefix in python[scope]:
                            matches = list(dict.fromkeys(python[scope][prefix]))
                            module = prefix
                            break
                confidence = 0.85
            elif file.endswith(".go"):
                scope_candidates = [s for s in go_mods if not s or file.startswith(s + "/")]
                scope = max(scope_candidates, key=len) if scope_candidates else None
                matches = []
                if scope is not None:
                    candidates = [
                        mod_name
                        for mod_name in go_mods[scope]
                        if module == mod_name or module.startswith(mod_name + "/")
                    ]
                    if candidates:
                        best = max(candidates, key=len)
                        matches = [go_mods[scope][best]]
                        module = best
                confidence = 0.95
            elif file.endswith(".rs"):
                scope_candidates = [s for s in rust_crates if not s or file.startswith(s + "/")]
                scope = max(scope_candidates, key=len) if scope_candidates else None
                matches = (
                    list(dict.fromkeys(rust_crates[scope].get(module, [])))
                    if scope is not None
                    else []
                )
                confidence = 0.9
            elif file.endswith(".rb"):
                scope_candidates = [s for s in ruby_gems if not s or file.startswith(s + "/")]
                scope = max(scope_candidates, key=len) if scope_candidates else None
                target_gem = ruby_gems[scope].get(module) if scope is not None else None
                matches = [target_gem] if target_gem else []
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
                edge_props: dict[str, Any] = {
                    "file": file,
                    "line": line,
                    "import_name": module,
                    "confidence": confidence,
                    "extractor": "static-package-import",
                }
                if raw_module != module:
                    edge_props["submodule"] = raw_module
                combined_syms = set(imp_syms) | caller_propagated_calls.get(file, set())
                if combined_syms:
                    edge_props["imported_symbols"] = sorted(combined_syms)[:32]
                graph.add_edge(
                    f"File:{file}",
                    "IMPORTS_PKG",
                    matches[0],
                    **edge_props,
                )
            elif matches:
                eco_for_file = (
                    "PyPI"
                    if file.endswith(".py")
                    else "crates.io"
                    if file.endswith(".rs")
                    else "npm"
                )
                _warn(graph, f"ambiguous package import {module} at {file}:{line}", eco_for_file)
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
    ecosystem_complete: dict[str, bool] = {"npm": True, "PyPI": True}
    for node in graph.nodes.values():
        if node.label == "Package":
            eco = node.properties.get("ecosystem")
            if isinstance(eco, str) and eco in SUPPORTED_ECOSYSTEMS:
                ecosystem_complete.setdefault(eco, True)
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
                or (
                    ecosystem == "Go"
                    and bool(GO_NAME.fullmatch(name))
                    and bool(GO_VERSION.fullmatch(version))
                )
                or (
                    ecosystem == "crates.io"
                    and bool(CRATE_NAME.fullmatch(name))
                    and bool(NPM_VERSION.fullmatch(version))
                )
                or (
                    ecosystem == "RubyGems"
                    and bool(GEM_NAME.fullmatch(name))
                    and bool(GEM_VERSION.fullmatch(version))
                )
                or (
                    ecosystem == "Packagist"
                    and bool(PACKAGIST_NAME.fullmatch(name))
                    and bool(NPM_VERSION.fullmatch(version))
                )
            )
        )
        if valid and props.get("version_known", True):
            groups[ecosystem, name, version].append(node)
        else:
            props["osv_status"] = "not_scannable"
            unscannable += 1
            if ecosystem in ecosystem_complete:
                ecosystem_complete[ecosystem] = False
            else:
                for k in list(ecosystem_complete):
                    ecosystem_complete[k] = False
    metadata = {
        "source": "OSV.dev",
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "complete": unscannable == 0,
        "ecosystem_complete": ecosystem_complete,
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
        for omitted in keys[MAX_PACKAGES:]:
            if omitted[0] in ecosystem_complete:
                ecosystem_complete[omitted[0]] = False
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
                            if key[0] in ecosystem_complete:
                                ecosystem_complete[key[0]] = False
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
                for failed_key, _ in pending:
                    if failed_key[0] in ecosystem_complete:
                        ecosystem_complete[failed_key[0]] = False
                graph.warnings.append(
                    f"OSV: package batch failed ({type(error).__name__}); coverage is incomplete"
                )
                break
        else:
            if pending:
                metadata["complete"] = False
                for failed_key, _ in pending:
                    if failed_key[0] in ecosystem_complete:
                        ecosystem_complete[failed_key[0]] = False
                graph.warnings.append("OSV: pagination limit reached; coverage is incomplete")
    for key, nodes in groups.items():
        status = "scanned" if key in succeeded else "failed"
        if status != "scanned" and key[0] in ecosystem_complete:
            ecosystem_complete[key[0]] = False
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
    valid_by_id: dict[str, dict] = {}
    for advisory_id, advisory in advisories:
        if advisory is None:
            metadata["complete"] = False
            graph.warnings.append(
                f"OSV: details unavailable for {advisory_id}; coverage is incomplete"
            )
            for key, _ in associations[advisory_id]:
                if key[0] in ecosystem_complete:
                    ecosystem_complete[key[0]] = False
                for node in groups[key]:
                    node.properties["osv_status"] = "details_incomplete"
            continue
        if advisory.get("withdrawn"):
            continue
        valid_by_id[advisory_id] = advisory

    # Deduplicate cross-referenced alias records (e.g. GHSA-* + PYSEC-* for the same CVE)
    parent = {aid: aid for aid in valid_by_id}

    def _find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for aid, adv in valid_by_id.items():
        for alias in _list(adv.get("aliases")):
            if isinstance(alias, str) and alias in valid_by_id:
                ra, rb = _find(aid), _find(alias)
                if ra != rb:
                    parent[rb] = ra

    def _id_rank(aid: str) -> tuple[int, str]:
        for idx, pref in enumerate(("GHSA-", "CVE-", "RUSTSEC-", "GO-", "PYSEC-")):
            if aid.startswith(pref):
                return (idx, aid)
        return (9, aid)

    clusters: dict[str, list[str]] = defaultdict(list)
    for aid in sorted(valid_by_id):
        clusters[_find(aid)].append(aid)

    merged_advisories: list[tuple[str, dict, set[tuple[tuple[str, str], str]]]] = []
    for members in clusters.values():
        primary_id = min(members, key=_id_rank)
        primary_adv = dict(valid_by_id[primary_id])
        merged_aliases: set[str] = set()
        merged_affected: list[dict] = []
        merged_severity: list[dict] = []
        merged_assocs: set[tuple[tuple[str, str], str]] = set()
        best_details = str(primary_adv.get("details") or "")
        for mid in members:
            madv = valid_by_id[mid]
            if mid != primary_id:
                merged_aliases.add(mid)
            for al in _list(madv.get("aliases")):
                if isinstance(al, str) and al != primary_id:
                    merged_aliases.add(al)
            merged_affected.extend(a for a in _list(madv.get("affected")) if isinstance(a, dict))
            merged_severity.extend(s for s in _list(madv.get("severity")) if isinstance(s, dict))
            merged_assocs.update(associations[mid])
            det = str(madv.get("details") or "")
            if len(det) > len(best_details):
                best_details = det
        primary_adv["aliases"] = sorted(merged_aliases)
        primary_adv["affected"] = merged_affected
        if merged_severity:
            primary_adv["severity"] = merged_severity
        if best_details:
            primary_adv["details"] = best_details
        merged_advisories.append((primary_id, primary_adv, merged_assocs))

    for advisory_id, advisory, adv_assocs in sorted(merged_advisories, key=lambda item: item[0]):
        for key, _ in sorted(adv_assocs):
            matching = [
                affected
                for affected in advisory["affected"]
                if isinstance(affected, dict)
                and isinstance(affected.get("package"), dict)
                and affected["package"].get("ecosystem") == key[0]
                and isinstance(affected["package"].get("name"), str)
                and (
                    _canonical(affected["package"]["name"], key[0]) == _canonical(key[1], key[0])
                    or (key[0] == "Go" and affected["package"]["name"].startswith(key[1] + "/"))
                )
            ]
            if not matching:
                metadata["complete"] = False
                if key[0] in ecosystem_complete:
                    ecosystem_complete[key[0]] = False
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
            sinks = _extract_vulnerable_sinks(advisory, matching)
            previous = graph.nodes.get(f"Vulnerability:{advisory_id}")
            aggregate_fixed = fixed
            aggregate_severity, aggregate_cvss = severity, cvss
            aggregate_sinks = sinks
            if previous is not None:
                aggregate_fixed = sorted(set(fixed) | set(previous.properties["fixed_versions"]))
                aggregate_cvss = max(cvss, previous.properties["cvss"])
                aggregate_sinks = sorted(
                    set(sinks) | set(previous.properties.get("vulnerable_sinks", []))
                )[:32]
                severity_order = {
                    value: rank
                    for rank, value in enumerate(
                        ["UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
                    )
                }
                aggregate_severity = max(
                    [severity, previous.properties["severity"]], key=severity_order.__getitem__
                )
            vuln_props: dict[str, Any] = {
                "name": advisory_id,
                "cve_id": cves[0] if cves else advisory_id,
                "aliases": aliases,
                "severity": aggregate_severity,
                "cvss": aggregate_cvss,
                "summary": str(advisory.get("summary") or "OSV advisory")[:1000],
                "fixed_versions": aggregate_fixed,
                "url": "https://osv.dev/vulnerability/" + urllib.parse.quote(advisory_id, safe=""),
                "generated_by": "osv",
            }
            if aggregate_sinks:
                vuln_props["vulnerable_sinks"] = aggregate_sinks
            vuln = graph.add_node("Vulnerability", advisory_id, **vuln_props)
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
    endpoint_files = {
        nid for nid in paths if nid in graph.nodes and graph.nodes[nid].label == "File"
    }
    pkg_tokens: dict[str, set[str]] = defaultdict(set)
    pkg_queue: deque[str] = deque()
    for edge in graph.edges:
        if edge.type == "IMPORTS_PKG" and edge.source in endpoint_files:
            toks = pkg_tokens[edge.target]
            for sym in _list(edge.properties.get("imported_symbols")):
                if isinstance(sym, str):
                    toks.add(sym)
            sub = edge.properties.get("submodule")
            if isinstance(sub, str) and sub:
                toks.add(sub)
                toks.add(sub.rsplit(".", 1)[-1].rsplit("/", 1)[-1])
            if toks:
                pkg_queue.append(edge.target)
    while pkg_queue:
        pnode = pkg_queue.popleft()
        cur_toks = pkg_tokens[pnode]
        for target, _ in adjacency[pnode]:
            if graph.nodes[target].label == "Package":
                before_len = len(pkg_tokens[target])
                pkg_tokens[target].update(cur_toks)
                if len(pkg_tokens[target]) > before_len:
                    pkg_queue.append(target)
    grouped: dict[str, list[dict]] = {"reachable": [], "unknown": [], "not_observed": []}

    def _warning_affects(warning: str, ecosystem: str) -> bool:
        if warning.startswith("Python syntax error"):
            return ecosystem == "PyPI"
        if warning.startswith(("TypeScript syntax error", "Source syntax errors")):
            return ecosystem == "npm"
        if warning.startswith("Skipped oversized"):
            if ": " not in warning:
                return True
            skipped = warning.split(": ", 1)[1]
            name = Path(skipped).name
            suffix = Path(skipped).suffix.lower()
            if (
                suffix == ".py"
                or name in {"uv.lock", "poetry.lock", "Pipfile", "pyproject.toml"}
                or (name.startswith("requirements") and name.endswith(".txt"))
            ):
                return ecosystem == "PyPI"
            if suffix in JS or name in {
                "package.json",
                "package-lock.json",
                "yarn.lock",
                "pnpm-lock.yaml",
            }:
                return ecosystem == "npm"
            if suffix == ".go" or name == "go.mod":
                return ecosystem == "Go"
            if suffix == ".rs" or name == "Cargo.lock":
                return ecosystem == "crates.io"
            if suffix == ".rb" or name == "Gemfile.lock":
                return ecosystem == "RubyGems"
            if suffix == ".php" or name == "composer.lock":
                return ecosystem == "Packagist"
            return False
        if warning.startswith("Ambiguous local import"):
            return (ecosystem == "PyPI") if ".py:" in warning else (ecosystem == "npm")
        return False

    def _ecosystem_incomplete(ecosystem: str) -> bool:
        sc = graph.metadata.get("supplychain", {})
        sc_inc = (
            ecosystem in sc["incomplete_ecosystems"]
            if isinstance(sc.get("incomplete_ecosystems"), list)
            else bool(sc.get("incomplete", False))
        )
        osv = graph.metadata.get("osv", {})
        osv_inc = (
            osv["ecosystem_complete"].get(ecosystem, False) is False
            if isinstance(osv.get("ecosystem_complete"), dict)
            else (osv.get("complete") is False)
        )
        return sc_inc or osv_inc or any(_warning_affects(w, ecosystem) for w in graph.warnings)

    for edge in sorted(graph.edges, key=lambda item: (item.source, item.target)):
        if edge.type != "AFFECTS":
            continue
        vulnerability, package = graph.nodes[edge.source], graph.nodes[edge.target]
        if vulnerability.label != "Vulnerability" or package.label != "Package":
            continue
        ecosystem = str(package.properties.get("ecosystem", ""))
        if package.id in paths:
            state = "reachable"
        elif (
            not entrypoints
            or package.id in imported
            or _ecosystem_incomplete(ecosystem)
            or package.properties.get("osv_status")
            in {"failed", "details_incomplete", "not_scannable"}
        ):
            state = "unknown"
        else:
            state = "not_observed"
        evidence = paths.get(package.id, {"nodes": [], "relationships": []})
        vuln_sinks = [
            s for s in _list(vulnerability.properties.get("vulnerable_sinks")) if isinstance(s, str)
        ]
        if state == "reachable":
            if vuln_sinks:
                obs = pkg_tokens.get(package.id, set())
                matched_sinks = sorted(s for s in vuln_sinks if s in obs)
                sink_status = "sink_reachable" if matched_sinks else "package_only"
            else:
                matched_sinks = []
                sink_status = "unscoped"
        else:
            matched_sinks = []
            sink_status = "not_reached"
        finding = {
            "advisory_id": vulnerability.properties.get("name", vulnerability.id),
            "vulnerability_id": vulnerability.id,
            "package_id": package.id,
            "package": package.properties.get("name", ""),
            "version": package.properties.get("version", ""),
            "ecosystem": package.properties.get("ecosystem", ""),
            "state": state,
            "sink_status": sink_status,
            "vulnerable_sinks": vuln_sinks,
            "matched_sinks": matched_sinks,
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
                "Observed static endpoint -> sink symbol path; "
                "exploitability still depends on untrusted input."
                if sink_status == "sink_reachable"
                else "Package is imported along an endpoint path, "
                "but none of the advisory's vulnerable sinks were observed."
                if sink_status == "package_only"
                else "A supported static endpoint/import path was observed; "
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


def triage_cves_store(database: Path) -> dict:
    """Triage advisories directly from a native Relate store without hydrating embeddings."""
    import relate

    from .store import _parse_snapshot

    elapsed = 0.0
    with relate.connect(str(database), read_only=True) as connection:
        metadata, warnings, meta_ms = _parse_snapshot(connection)
        elapsed += meta_ms
        graph = Graph(metadata=metadata, warnings=warnings)

        def fetch(statement: str) -> list[dict]:
            nonlocal elapsed
            cursor = connection.execute(statement)
            rows = [row.to_dict() for row in cursor.fetchall()]
            elapsed += cursor.consume().elapsed_ms
            return rows

        advisory_rows = fetch(
            "MATCH (v:Vulnerability)-[a:AFFECTS]->(pkg:Package) "
            "RETURN v.id AS vid, properties(v) AS vprops, pkg.id AS pid, "
            "properties(pkg) AS pprops, properties(a) AS aprops ORDER BY v.id, pkg.id"
        )
        if advisory_rows:
            edge_rows = fetch(
                "MATCH (s:Entity)"
                "-[r:DEPENDS_ON|IMPORTS|IMPORTS_PKG|EXPOSES_ROUTE|DECLARES]->(t:Entity) "
                "RETURN s.id AS source, labels(s) AS slabels, type(r) AS type, "
                "properties(r) AS props, t.id AS target, labels(t) AS tlabels"
            )
            for row in advisory_rows:
                vprops = dict(row["vprops"])
                vprops.pop("id", None)
                pprops = dict(row["pprops"])
                pprops.pop("id", None)
                graph.nodes[row["vid"]] = Node(row["vid"], "Vulnerability", vprops)
                graph.nodes[row["pid"]] = Node(row["pid"], "Package", pprops)
                graph.add_edge(row["vid"], "AFFECTS", row["pid"], **dict(row["aprops"]))
            for row in edge_rows:
                slabel = next((lbl for lbl in row["slabels"] if lbl != "Entity"), None)
                tlabel = next((lbl for lbl in row["tlabels"] if lbl != "Entity"), None)
                if not slabel or not tlabel:
                    continue
                if row["source"] not in graph.nodes:
                    sprops = (
                        {"path": row["source"].removeprefix("File:")} if slabel == "File" else {}
                    )
                    graph.nodes[row["source"]] = Node(row["source"], slabel, sprops)
                if row["target"] not in graph.nodes:
                    tprops = (
                        {"path": row["target"].removeprefix("File:")} if tlabel == "File" else {}
                    )
                    graph.nodes[row["target"]] = Node(row["target"], tlabel, tprops)
                graph.add_edge(row["source"], row["type"], row["target"], **dict(row["props"]))
    result = triage_cves(graph)
    result["engine_elapsed_ms"] = round(elapsed, 4)
    return result
