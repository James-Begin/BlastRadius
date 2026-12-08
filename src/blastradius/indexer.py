"""Deterministic, conservative source indexing without executing repository code.

Only static HTTP URLs are linked. Environment values and source bodies are never
copied into the graph. Derived DEPENDS_ON edges point from consumer to provider.
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import stat
import warnings
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import pathspec
import yaml
from tree_sitter_language_pack import get_parser as _raw_get_parser
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from . import __version__
from .graph import Graph

_PARSER_CACHE: dict[str, object] = {}
_PY_AST_CACHE: dict[tuple[str, str], ast.Module] = {}
_TS_TREE_CACHE: dict[tuple[str, bytes], object] = {}
_PY_ROOTS_CACHE: tuple[int, list[str], set[str]] | None = None


def get_parser(language: str):
    parser = _PARSER_CACHE.get(language)
    if parser is None:
        parser = _raw_get_parser(language)
        _PARSER_CACHE[language] = parser
    return parser


def _parse_ts_content(language: str, content: bytes):
    key = (language, content)
    cached = _TS_TREE_CACHE.get(key)
    if cached is not None:
        return cached
    if len(_TS_TREE_CACHE) >= 65536:
        _TS_TREE_CACHE.clear()
    tree = get_parser(language).parse(content)
    _TS_TREE_CACHE[key] = tree
    return tree


def clear_parse_caches_if_large(limit: int = 2048) -> None:
    if len(_TS_TREE_CACHE) > limit:
        _TS_TREE_CACHE.clear()
    if len(_PY_AST_CACHE) > limit:
        _PY_AST_CACHE.clear()


MAX_FILE_BYTES = 1_000_000
EXCLUDED_DIRS = {
    ".git",
    ".blastradius",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".next",
    ".nuxt",
    ".cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "coverage",
    ".turbo",
    "target",
}
BINARY_SUFFIXES = {
    ".zip",
    ".gz",
    ".bz2",
    ".xz",
    ".tar",
    ".7z",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".mov",
    ".wasm",
    ".rl",
    ".pyc",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".sqlite",
    ".db",
}
JS_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
POLYGLOT_SUFFIXES = {
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".rb",
    ".php",
    ".ex",
    ".exs",
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hpp",
}
ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DOTENV_KEY = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


@dataclass(frozen=True)
class _Import:
    file: str
    module: str
    line: int
    level: int = 0
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Route:
    file: str
    method: str
    path: str
    line: int
    provider: bool
    origin: str | None = None


@dataclass(frozen=True)
class _TsFetchWrapper:
    url_param: int
    method_param: int | None
    options_param: int | None
    fixed_method: str | None


_NGINX_STRIP_RE = re.compile(r"\brewrite\s+\^(/[A-Za-z0-9_/-]+)\(/\.\*\)\$?\s+\$1\b")
_VITE_STRIP_RE = re.compile(
    r"""\brewrite\s*:\s*\([^)]*\)\s*=>\s*[A-Za-z_]\w*\.replace\(\s*/\^\\?(/[A-Za-z0-9_/-]+)/\s*,\s*['"]['"]\s*\)"""
)
_NEXT_REWRITE_RE = re.compile(
    r"""source\s*:\s*['"](/[A-Za-z0-9_/-]+)/:path\*['"]\s*,\s*destination\s*:\s*([^\n,}]+/:path\*)"""
)


def _proxy_strip_prefixes(sources: dict[str, str]) -> tuple[str, ...]:
    """Discover reverse-proxy path prefixes stripped before reaching the backend."""
    found: set[str] = set()
    for file, source in sources.items():
        low = Path(file).name.lower()
        if not (
            "nginx" in low
            or low.endswith((".conf", ".template"))
            or low.startswith(("vite.config.", "next.config."))
        ):
            continue
        if "rewrite" not in source and "rewrites" not in source:
            continue
        for pat in (_NGINX_STRIP_RE, _VITE_STRIP_RE):
            for m in pat.finditer(source):
                pref = m.group(1).rstrip("/")
                if pref.startswith("/") and len(pref) > 1:
                    found.add(pref)
        for m in _NEXT_REWRITE_RE.finditer(source):
            pref = m.group(1).rstrip("/")
            dest = m.group(2)
            if pref.startswith("/") and len(pref) > 1 and not dest.endswith(f"{pref}/:path*"):
                found.add(pref)
    return tuple(sorted(found, key=lambda p: (-len(p), p)))


def _py_url(node: ast.AST | None, const_urls: dict[str, str] | None = None) -> str | None:
    """Resolve a Python URL literal, string constant, `+` concat, or f-string."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and const_urls is not None:
        return const_urls.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _py_url(node.left, const_urls)
        right = _py_url(node.right, const_urls)
        if left is None or right is None or "?" in left or "#" in left:
            return None
        return (left.rstrip("/") + right) if right.startswith("/") else (left + right)
    if isinstance(node, ast.JoinedStr):
        pieces: list[str] = []
        vals = node.values
        for idx, part in enumerate(vals):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                pieces.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                if (
                    idx == 0
                    and len(vals) >= 2
                    and isinstance(vals[1], ast.Constant)
                    and isinstance(vals[1].value, str)
                    and vals[1].value.startswith("/")
                ):
                    resolved = (
                        const_urls.get(part.value.id)
                        if const_urls and isinstance(part.value, ast.Name)
                        else None
                    )
                    if resolved and "?" not in resolved and "#" not in resolved:
                        pieces.append(resolved.rstrip("/"))
                        continue
                    expr_name = _dotted(part.value).lower()
                    if isinstance(part.value, ast.Call) or any(
                        tok in expr_name
                        for tok in (
                            "url",
                            "host",
                            "origin",
                            "server",
                            "base",
                            "addr",
                            "domain",
                            "endpoint",
                        )
                    ):
                        continue
                    return None
                pieces.append("{param}")
            else:
                return None
        return "".join(pieces)
    return None


def _exported_py_symbols(
    sources: dict[str, str],
) -> tuple[set[tuple[str, str]], dict[tuple[str, str], str]]:
    """Discover exported Python HTTP clients/proxies and module-level URL prefix constants."""
    exported_clients: set[tuple[str, str]] = set()
    exported_url_consts: dict[tuple[str, str], str] = {}
    for file, source in sources.items():
        if not file.endswith(".py"):
            continue
        has_http = any(tok in source for tok in ("httpx", "requests", "TestClient"))
        has_path = '"/' in source or "'/" in source
        if not (has_http or has_path):
            continue
        try:
            tree = _parse_python_ast(source, filename=file)
        except (SyntaxError, RecursionError, MemoryError):
            continue
        http_mods: set[str] = set()
        client_ctors: set[str] = set()
        proxy_classes: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in {"httpx", "requests"}:
                        http_mods.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module in {
                    "httpx",
                    "requests",
                    "fastapi.testclient",
                    "starlette.testclient",
                }:
                    for alias in node.names:
                        if alias.name in {"Client", "AsyncClient", "Session", "TestClient"}:
                            client_ctors.add(alias.asname or alias.name)
            elif isinstance(node, ast.ClassDef) and has_http:
                if any(
                    isinstance(item, ast.FunctionDef) and item.name == "__getattr__"
                    for item in node.body
                ):
                    proxy_classes.add(node.name)
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            lit = _literal(node.value)
            if lit is not None and lit.startswith("/") and "?" not in lit and "#" not in lit:
                for tgt in targets:
                    if isinstance(tgt, ast.Name):
                        exported_url_consts[file, tgt.id] = lit
                continue
            if not (http_mods or client_ctors) or not isinstance(node.value, ast.Call):
                continue
            fn = _dotted(node.value.func)
            is_client = (
                (
                    fn.endswith((".Client", ".AsyncClient", ".Session", ".TestClient"))
                    and fn.split(".")[0] in http_mods
                )
                or fn in client_ctors
                or fn in proxy_classes
            )
            if not is_client:
                continue
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    exported_clients.add((file, tgt.id))
    return exported_clients, exported_url_consts


def _ignored(relative: str, is_dir: bool, rules: list) -> bool:
    result = False
    for base, spec in rules:
        if base and not relative.startswith(base + "/"):
            continue
        local = relative[len(base) + 1 :] if base else relative
        match = spec.check_file(local + ("/" if is_dir else ""))
        if match.include is not None:
            result = match.include
    return result


def _source_files(root: Path, graph: Graph) -> dict[str, str]:
    """Respect nested gitignore files and skip symlinks, binary and oversized files."""
    sources: dict[str, str] = {}
    scoped_rules: dict[Path, list] = {root: []}

    def walk_error(error: OSError) -> None:
        try:
            relative = Path(error.filename).relative_to(root).as_posix()
        except (TypeError, ValueError):
            relative = "."
        graph.warnings.append(f"Could not read directory: {relative}")

    for current_string, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        current = Path(current_string)
        rules = list(scoped_rules.pop(current, []))
        ignore = current / ".gitignore"
        if ignore.exists() or ignore.is_symlink():
            try:
                if ignore.is_symlink() or not stat.S_ISREG(ignore.stat().st_mode):
                    raise ValueError("Ignore rules are not a regular file")
                with ignore.open("rb") as stream:
                    raw = stream.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    raise ValueError("Ignore rules exceed the size limit")
                content = raw.decode("utf-8")
                base = current.relative_to(root).as_posix()
                rules.append(
                    (
                        "" if base == "." else base,
                        pathspec.GitIgnoreSpec.from_lines(content.splitlines()),
                    )
                )
            except (OSError, UnicodeError, ValueError):
                graph.warnings.append(
                    f"Skipped directory with unreadable or invalid ignore rules: "
                    f"{current.relative_to(root).as_posix()}"
                )
                dirs[:] = []
                continue
        kept = []
        for name in sorted(dirs):
            directory = current / name
            relative = directory.relative_to(root).as_posix()
            if name not in EXCLUDED_DIRS and not directory.is_symlink():
                if not _ignored(relative, True, rules):
                    kept.append(name)
                    scoped_rules[directory] = rules
        dirs[:] = kept
        for name in sorted(files):
            path = current / name
            relative = path.relative_to(root).as_posix()
            if name.startswith("._") or path.is_symlink() or path.suffix.lower() in BINARY_SUFFIXES:
                continue
            if _ignored(relative, False, rules):
                continue
            try:
                details = path.stat()
                if not stat.S_ISREG(details.st_mode):
                    continue
                if details.st_size > MAX_FILE_BYTES:
                    graph.warnings.append(f"Skipped oversized file: {relative}")
                    continue
                with path.open("rb") as stream:
                    raw = stream.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    graph.warnings.append(f"Skipped oversized file: {relative}")
                    continue
                content = raw.decode("utf-8")
                if "\x00" in content:
                    continue
            except UnicodeError:
                continue
            except OSError:
                graph.warnings.append(f"Could not read file: {relative}")
                continue
            sources[relative] = content
    return dict(sorted(sources.items()))


def _is_dotenv(path: str) -> bool:
    name = Path(path).name
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _is_dockerfile(path: str) -> bool:
    name = Path(path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _dockerfile_env(graph: Graph, file: str, source: str) -> None:
    lines = source.splitlines()
    index = 0
    while index < len(lines):
        start_line = index + 1
        raw = lines[index].strip()
        if not raw or raw.startswith("#"):
            index += 1
            continue
        merged = raw
        while merged.endswith("\\") and index + 1 < len(lines):
            index += 1
            nxt = lines[index].strip()
            if nxt.startswith("#"):
                continue
            merged = merged[:-1].rstrip() + " " + nxt
        if match := re.match(r"^(?:ARG|ENV)\s+(.+)$", merged, re.I):
            rest = match.group(1).strip()
            instruction = merged.split(None, 1)[0].upper()
            if instruction == "ARG":
                key = rest.split("=", 1)[0].strip()
                if key and not key.startswith("--"):
                    _add_env(graph, file, key, start_line, True)
            elif "=" in rest:
                for pair in re.finditer(
                    r'(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S*)',
                    rest,
                ):
                    _add_env(graph, file, pair.group(1), start_line, True)
            else:
                key = rest.split(None, 1)[0].strip()
                _add_env(graph, file, key, start_line, True)
        index += 1


def _strip_comments_keep_strings(
    source: str, *, c_style: bool = True, hash_style: bool = False
) -> str:
    parts = [r'"(?:\\.|[^"\\])*"', r"'(?:\\.|[^'\\])*'", r"`[^`]*`"]
    if c_style:
        parts.extend([r"//[^\n]*", r"/\*[\s\S]*?\*/"])
    if hash_style:
        parts.append(r"#[^\n]*")
    pattern = re.compile("|".join(parts))
    return pattern.sub(
        lambda m: (
            m.group() if m.group()[0] in {'"', "'", "`"} else ("\n" * m.group().count("\n") or " ")
        ),
        source,
    )


_POLYGLOT_ENV_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    ".rs": [
        re.compile(r'\b(?:std::)?env::var(?:_os)?\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)'),
        re.compile(r'\b(?:option_)?env!\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"'),
    ],
    ".java": [
        re.compile(r'\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)'),
    ],
    ".kt": [
        re.compile(r'\bSystem\.getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)'),
    ],
    ".cs": [
        re.compile(r'\bEnvironment\.GetEnvironmentVariable\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"'),
        re.compile(r'\b[Cc]onfiguration\s*\[\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\]'),
    ],
    ".rb": [
        re.compile(r"""\bENV\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
        re.compile(r"""\bENV\.fetch\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
    ],
    ".php": [
        re.compile(r"""\b(?:getenv|env)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
        re.compile(r"""\$_(?:ENV|SERVER)\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    ],
    ".ex": [
        re.compile(r'\bSystem\.(?:get_env|fetch_env!?)\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"'),
    ],
    ".exs": [
        re.compile(r'\bSystem\.(?:get_env|fetch_env!?)\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"'),
    ],
    ".c": [re.compile(r'\bgetenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
    ".cc": [re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
    ".cpp": [re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
    ".cxx": [re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
    ".h": [re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
    ".hpp": [re.compile(r'\b(?:std::)?getenv\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)')],
}


def _polyglot(graph: Graph, file: str, source: str, routes: list[_Route]) -> None:
    suffix = Path(file).suffix.lower()
    c_style = suffix not in {".rb", ".ex", ".exs"}
    hash_style = suffix in {".rb", ".php", ".ex", ".exs"}
    cleaned = _strip_comments_keep_strings(source, c_style=c_style, hash_style=hash_style)

    def line_at(offset: int) -> int:
        return cleaned.count("\n", 0, offset) + 1

    def add_route(method: str, raw_url: str, line: int, provider: bool) -> None:
        verb = method.upper()
        if verb not in METHODS:
            return
        path = _http_path(raw_url)
        if path:
            routes.append(
                _Route(
                    file,
                    verb,
                    path,
                    line,
                    provider,
                    None if provider else _http_origin(raw_url),
                )
            )

    if suffix == ".go":
        consts: dict[str, str] = {}
        for m in re.finditer(
            r'\b(?!const\b|var\b)([A-Za-z_]\w*)\s*(?:string\s*)?:?=\s*"([A-Za-z_][A-Za-z0-9_]*)"',
            cleaned,
        ):
            consts[m.group(1)] = m.group(2)
        helpers: dict[str, int] = {}
        for fn_match in re.finditer(
            r"\bfunc\s+([A-Za-z_]\w*)\s*\(([^)]*)\)[^{]*\{([\s\S]*?)\n\}", cleaned
        ):
            fn_name, raw_params, body = fn_match.group(1), fn_match.group(2), fn_match.group(3)
            param_names: list[str] = []
            for part in raw_params.split(","):
                tokens = part.strip().split()
                if tokens:
                    param_names.append(tokens[0])
            for env_call in re.finditer(
                r"\b(?:os|syscall)\.(?:Getenv|LookupEnv)\s*\(\s*([A-Za-z_]\w*)\s*\)", body
            ):
                if env_call.group(1) in param_names:
                    helpers[fn_name] = param_names.index(env_call.group(1))
                    break
        for m in re.finditer(
            r'\b(?:os|syscall|viper)\.(?:Getenv|LookupEnv|GetString)\s*\(\s*(?:"([A-Za-z_][A-Za-z0-9_]*)"|([A-Za-z_]\w*))\s*\)',
            cleaned,
        ):
            key = m.group(1) or consts.get(m.group(2) or "")
            if key:
                _add_env(graph, file, key, line_at(m.start()), False)
        for fn_name, param_idx in helpers.items():
            for call in re.finditer(rf"\b{re.escape(fn_name)}\s*\(([^)\n]*)\)", cleaned):
                args = [a.strip() for a in call.group(1).split(",")]
                if len(args) > param_idx:
                    arg = args[param_idx]
                    lit = (
                        arg[1:-1]
                        if len(arg) >= 2 and arg[0] == '"' and arg[-1] == '"'
                        else consts.get(arg)
                    )
                    if lit:
                        _add_env(graph, file, lit, line_at(call.start()), False)
        group_defs: dict[str, tuple[str, str]] = {}
        for gm in re.finditer(
            r'\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_]\w*)\.Group\s*\(\s*"(/[^"\s]*|)"',
            cleaned,
        ):
            group_defs[gm.group(1)] = (gm.group(2), gm.group(3).rstrip("/"))
        group_prefixes: dict[str, str] = {}
        for gvar in group_defs:
            parts: list[str] = []
            cur = gvar
            seen_g: set[str] = set()
            while cur in group_defs and cur not in seen_g and len(seen_g) < 12:
                seen_g.add(cur)
                parent_g, seg = group_defs[cur]
                if seg:
                    parts.append(seg)
                cur = parent_g
            if parts:
                group_prefixes[gvar] = "".join(reversed(parts))
        for m in re.finditer(
            r'\b([A-Za-z_]\w*)\.(GET|POST|PUT|PATCH|DELETE|DEL|Get|Post|Put|Patch|Delete|Del)\s*\(\s*"(/[^"\s]*|)"',
            cleaned,
        ):
            pref = group_prefixes.get(m.group(1), "")
            raw_p = m.group(3)
            full_p = (pref + raw_p) if raw_p else pref
            if full_p.startswith("/"):
                verb = "DELETE" if m.group(2).upper() == "DEL" else m.group(2)
                add_route(verb, full_p, line_at(m.start()), True)
        for m in re.finditer(
            r'\bHandleFunc\s*\(\s*"(?:(GET|POST|PUT|PATCH|DELETE)\s+)?(/[^"\s]*)"', cleaned
        ):
            add_route(m.group(1) or "GET", m.group(2), line_at(m.start()), True)
        for m in re.finditer(
            r'\bhttp\.NewRequest(?:WithContext)?\s*\([^)]*?(?:http\.Method(Get|Post|Put|Patch|Delete|Head|Options)|"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)")\s*,\s*(?:[^,")\n]+\+\s*)?"((?:https?://[^"\s]+|/[^"\s]*))"',
            cleaned,
        ):
            add_route(m.group(1) or m.group(2), m.group(3), line_at(m.start()), False)
        for m in re.finditer(
            r'\bhttp\.(Get|Post|Head)\s*\(\s*(?:[^,")\n]+\+\s*)?"((?:https?://[^"\s]+|/[^"\s]*))"',
            cleaned,
        ):
            add_route(m.group(1), m.group(2), line_at(m.start()), False)
        for m in re.finditer(
            r'\.(?:Request|DoRequest)\s*\([^)\n]*?"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"\s*,\s*"((?:https?://[^"\s]+|/[^"\s]*))"',
            cleaned,
        ):
            add_route(m.group(1), m.group(2), line_at(m.start()), False)
    else:
        for pattern in _POLYGLOT_ENV_PATTERNS.get(suffix, ()):
            for m in pattern.finditer(cleaned):
                _add_env(graph, file, m.group(1), line_at(m.start()), False)
        if suffix == ".rb":
            for m in re.finditer(
                r"""^\s*(get|post|put|patch|delete)\s+['"](/[^'"\s]*)['"]\s+do\b""",
                cleaned,
                re.M,
            ):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
        elif suffix == ".php":
            for m in re.finditer(
                r"""(?:\$\w+->|Route::)(get|post|put|patch|delete)\s*\(\s*['"](/[^'"\s]*)['"]""",
                cleaned,
                re.I,
            ):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
        elif suffix in {".java", ".kt"}:
            for m in re.finditer(
                r'@(Get|Post|Put|Patch|Delete)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"(/[^"\s]*)"',
                cleaned,
            ):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
        elif suffix == ".cs":
            for m in re.finditer(r'\.Map(Get|Post|Put|Patch|Delete)\s*\(\s*"(/[^"\s]*)"', cleaned):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
            for m in re.finditer(
                r'\[Http(Get|Post|Put|Patch|Delete)\s*\(\s*"(/[^"\s]*)"\s*\)\]', cleaned
            ):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
        elif suffix == ".rs":
            for m in re.finditer(
                r'#\[(get|post|put|patch|delete)\s*\(\s*"(/[^"\s]*)"\s*\)\]', cleaned
            ):
                add_route(m.group(1), m.group(2), line_at(m.start()), True)
            for m in re.finditer(r'\.route\s*\(\s*"(/[^"\s]*)"\s*,', cleaned):
                rpath = m.group(1)
                pos = m.end()
                depth = 1
                end = pos
                while end < len(cleaned) and depth > 0:
                    ch = cleaned[end]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                    end += 1
                arg_slice = cleaned[pos : max(pos, end - 1)]
                ln = line_at(m.start())
                for vm in re.finditer(
                    r"(?:^|[\s.(,:])(?:axum::routing::|routing::)?"
                    r"(get|post|put|patch|delete|head|options)\s*\(",
                    arg_slice,
                ):
                    add_route(vm.group(1), rpath, ln, True)
            url_vars: dict[str, str] = {}
            for m in re.finditer(
                r'\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:[^=]+)?\s*=\s*(?:format!\s*\([\s\S]*?,\s*"(/[^"\s]*)"\s*\)|"((?:https?://[^"\s]+|/[^"\s]*))")',
                cleaned,
            ):
                url_vars[m.group(1)] = m.group(2) or m.group(3)
            for m in re.finditer(
                r'\b\w+\.(get|post|put|patch|delete)\s*\(\s*(?:&?\s*([A-Za-z_]\w*)|"((?:https?://[^"\s]+|/[^"\s]*))")\s*\)',
                cleaned,
            ):
                target = m.group(3) or url_vars.get(m.group(2) or "")
                if target:
                    add_route(m.group(1), target, line_at(m.start()), False)
    if not file.endswith((".pb.go", ".pb.h", ".pb.cc", ".g.cs")):
        total_lines = max(1, len(source.splitlines()))
        symbol_patterns: list[tuple[str, re.Pattern[str]]] = []
        if suffix == ".go":
            symbol_patterns = [
                ("function", re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(", re.M)),
                ("class", re.compile(r"^type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b", re.M)),
            ]
        elif suffix == ".rs":
            symbol_patterns = [
                (
                    "function",
                    re.compile(
                        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)", re.M
                    ),
                ),
                (
                    "class",
                    re.compile(
                        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)", re.M
                    ),
                ),
            ]
        elif suffix in {".java", ".kt", ".cs"}:
            symbol_patterns = [
                ("class", re.compile(r"\b(?:class|interface|record)\s+([A-Za-z_]\w*)", re.M)),
            ]
        elif suffix == ".rb":
            symbol_patterns = [
                ("function", re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)", re.M)),
                ("class", re.compile(r"^\s*(?:class|module)\s+([A-Za-z_]\w*)", re.M)),
            ]
        elif suffix == ".php":
            symbol_patterns = [
                ("function", re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", re.M)),
                ("class", re.compile(r"\bclass\s+([A-Za-z_]\w*)", re.M)),
            ]
        close_brace = re.compile(r"^\}", re.M) if suffix == ".go" else None
        for kind, pat in symbol_patterns:
            for m in pat.finditer(cleaned):
                ln = line_at(m.start())
                end_ln = min(total_lines, ln)
                if close_brace is not None:
                    cm = close_brace.search(cleaned, m.end())
                    if cm is not None:
                        end_ln = max(ln, min(total_lines, line_at(cm.start())))
                _symbol(graph, file, m.group(1), kind, ln, end_ln)


def _add_env(
    graph: Graph,
    file: str,
    key: str,
    line: int,
    declaration: bool = False,
    *,
    has_default: bool = False,
) -> None:
    if not ENV_KEY.fullmatch(key):
        return
    target = graph.add_node("EnvVar", key, name=key)
    relation = "DECLARES_ENV" if declaration else "READS_ENV"
    props: dict[str, object] = {
        "file": file,
        "line": line,
        "evidence": f"{'declares' if declaration else 'reads'} environment key {key}",
    }
    if not declaration and has_default:
        props["has_default"] = True
    graph.add_edge(f"File:{file}", relation, target, **props)


_CONFIG_ENV_SKIP_DIRS = {
    ".github",
    "vcr_cassettes",
    "fixtures",
    "testdata",
    "helm",
    "charts",
    "k8s",
    "kubernetes",
    "manifests",
}
_CONFIG_ENV_RE = re.compile(r"(?<!\$)\$\{(?:env:)?([A-Z][A-Z0-9_]{2,})(:?[-=+?][^}]*)?\}")


def _config_env(graph: Graph, file: str, source: str) -> None:
    parts = {part.lower() for part in Path(file).parts[:-1]}
    if parts & _CONFIG_ENV_SKIP_DIRS:
        return
    for line_no, raw_line in enumerate(source.splitlines(), 1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        for match in _CONFIG_ENV_RE.finditer(raw_line):
            key = match.group(1)
            mod = match.group(2) or ""
            has_default = bool(mod) and not mod.startswith(("?", ":?"))
            _add_env(graph, file, key, line_no, declaration=False, has_default=has_default)


def _yaml_value(node, key: str):
    if isinstance(node, MappingNode):
        for name, value in node.value:
            if isinstance(name, ScalarNode) and name.value == key:
                return value
    return None


def _compose_env(graph: Graph, file: str, source: str) -> None:
    try:
        document = yaml.compose(source, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError, MemoryError):
        graph.warnings.append(f"Could not parse Compose YAML: {file}")
        return
    services = _yaml_value(document, "services")
    if not isinstance(services, MappingNode):
        return
    for _, service in services.value:
        environment = _yaml_value(service, "environment")
        if isinstance(environment, MappingNode):
            for key, _ in environment.value:
                if isinstance(key, ScalarNode):
                    _add_env(graph, file, key.value, key.start_mark.line + 1, True)
        elif isinstance(environment, SequenceNode):
            for entry in environment.value:
                if isinstance(entry, ScalarNode):
                    key = entry.value.split("=", 1)[0].strip()
                    _add_env(graph, file, key, entry.start_mark.line + 1, True)


def _literal(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


ROUTE_PLACEHOLDER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}")


def _canonical_route_path(path: str) -> str:
    segments = []
    for segment in path.split("/"):
        if (segment.startswith("{") and segment.endswith("}") and len(segment) > 2) or (
            segment.startswith(":") and len(segment) > 1
        ):
            segments.append("{}")
        else:
            segments.append(segment)
    return "/".join(segments) or "/"


def _http_path(url: str | None) -> str | None:
    if not url or "${" in url:
        return None
    if not url.startswith(("/", "http://", "https://")):
        return None
    raw = url.split("?", 1)[0].split("#", 1)[0]
    if raw.startswith(("http://", "https://")):
        _, _, remainder = raw.partition("://")
        host, sep, tail = remainder.partition("/")
        if "{" in host or "}" in host:
            return None
        path = "/" + tail if sep else "/"
    else:
        try:
            path = urlsplit(raw).path
        except ValueError:
            return None
    scrubbed = ROUTE_PLACEHOLDER.sub("param", path)
    if "{" in scrubbed or "}" in scrubbed:
        return None
    return path or "/"


def _http_origin(url: str) -> str | None:
    """Keep absolute origins separate, stripping credentials and query strings."""
    try:
        parsed = urlsplit(url)
        if not parsed.netloc:
            return None
        host = parsed.hostname or "unresolved-host"
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{host}{port}" if parsed.scheme else f"//{host}{port}"
    except ValueError:
        return "unresolved-origin"


def _symbol(graph: Graph, file: str, name: str, kind: str, line: int, end: int) -> None:
    target = graph.add_node(
        "Symbol",
        f"{file}:{name}:{line}",
        name=name,
        kind=kind,
        file=file,
        start_line=line,
        end_line=end,
    )
    graph.add_edge(
        f"File:{file}", "DECLARES", target, file=file, line=line, evidence=f"declares {kind} {name}"
    )


_PEP758_EXCEPT = re.compile(
    r"^([ \t]*except\s+)([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)+)(\s*:)", re.M
)


def _parse_python_ast(source: str, filename: str = "<unknown>") -> ast.Module:
    key = (filename, source)
    cached = _PY_AST_CACHE.get(key)
    if cached is not None:
        return cached
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        try:
            tree = ast.parse(source, filename=filename)
        except SyntaxError:
            if _PEP758_EXCEPT.search(source):
                rewritten = _PEP758_EXCEPT.sub(r"\1(\2)\3", source)
                if rewritten != source:
                    tree = ast.parse(rewritten, filename=filename)
                else:
                    raise
            else:
                raise
    if len(_PY_AST_CACHE) >= 16384:
        _PY_AST_CACHE.clear()
    _PY_AST_CACHE[key] = tree
    return tree


def _python(
    graph: Graph,
    file: str,
    source: str,
    imports: list,
    routes: list,
    *,
    sources: dict[str, str] | None = None,
    exported_py_clients: set[tuple[str, str]] | None = None,
    exported_py_url_consts: dict[tuple[str, str], str] | None = None,
) -> None:
    try:
        tree = _parse_python_ast(source, filename=file)
    except SyntaxError as error:
        graph.warnings.append(f"Python syntax error: {file}:{error.lineno}")
        return
    except (RecursionError, MemoryError):
        graph.warnings.append(f"Python parser resource limit: {file}")
        return
    os_names, environ_names, getenv_names = set(), set(), set()
    http_names, client_names = set(), set()
    const_urls: dict[str, str] = {}
    has_self_client = False
    is_py_test = (
        Path(file).name.startswith("test_")
        or Path(file).name.endswith("_test.py")
        or "/tests/" in f"/{file}"
    )
    router_prefixes: dict[str, str | None] = {}
    assigned_names: set[str] = set()
    router_factories = {"APIRouter", "FastAPI", "Flask"}
    class_defs: list[ast.ClassDef] = []
    assign_nodes: list[ast.Assign | ast.AnnAssign] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(_Import(file, alias.name, node.lineno))
                if alias.name == "os":
                    os_names.add(alias.asname or "os")
                if alias.name in {
                    "requests",
                    "httpx",
                    "fastapi",
                    "fastapi.testclient",
                    "starlette.testclient",
                }:
                    http_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            imports.append(
                _Import(
                    file,
                    node.module or "",
                    node.lineno,
                    node.level,
                    tuple(alias.name for alias in node.names),
                )
            )
            if node.module == "os":
                for alias in node.names:
                    if alias.name == "environ":
                        environ_names.add(alias.asname or alias.name)
                    if alias.name == "getenv":
                        getenv_names.add(alias.asname or alias.name)
            if node.module in {"fastapi", "flask"}:
                for alias in node.names:
                    if alias.name in {"APIRouter", "FastAPI", "Flask"}:
                        router_factories.add(alias.asname or alias.name)
            if node.module in {
                "locust",
                "fastapi.testclient",
                "starlette.testclient",
                "httpx",
                "requests",
            }:
                for alias in node.names:
                    if alias.name in {"HttpUser", "FastHttpUser", "TaskSet", "SequentialTaskSet"}:
                        has_self_client = True
                    if alias.name in {"TestClient", "Client", "AsyncClient", "Session"}:
                        http_names.add(alias.asname or alias.name)
            elif (exported_py_clients or exported_py_url_consts) and sources is not None:
                matches, ambiguous = _resolve_python(
                    _Import(
                        file,
                        node.module or "",
                        node.lineno,
                        node.level,
                        tuple(alias.name for alias in node.names),
                    ),
                    sources,
                )
                if len(matches) == 1 and not ambiguous:
                    tfile = matches[0]
                    for alias in node.names:
                        bound = alias.asname or alias.name
                        if exported_py_clients and (tfile, alias.name) in exported_py_clients:
                            client_names.add(bound)
                        if exported_py_url_consts and (tfile, alias.name) in exported_py_url_consts:
                            const_urls[bound] = exported_py_url_consts[tfile, alias.name]
        elif isinstance(node, ast.ClassDef):
            class_defs.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            assign_nodes.append(node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call) and isinstance(
                    item.optional_vars, ast.Name
                ):
                    function = _dotted(item.context_expr.func)
                    if (
                        function.endswith((".Client", ".AsyncClient"))
                        and function.split(".")[0] in http_names
                    ):
                        client_names.add(item.optional_vars.id)
        elif is_py_test and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                if arg.arg in {"client", "test_client", "api_client", "async_client"}:
                    client_names.add(arg.arg)
    while True:
        added_factory = False
        for cls in class_defs:
            if cls.name in router_factories:
                continue
            if any(_dotted(base).split(".")[-1] in router_factories for base in cls.bases):
                router_factories.add(cls.name)
                added_factory = True
        if not added_factory:
            break
    for node in assign_nodes:
        value = node.value
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        assigned_names.update(target.id for target in targets if isinstance(target, ast.Name))
        lit_val = _literal(value)
        if lit_val and lit_val.startswith(("/", "http://", "https://")):
            for target in targets:
                if isinstance(target, ast.Name):
                    const_urls[target.id] = lit_val
        if isinstance(value, ast.Call):
            function = _dotted(value.func)
            for target in targets:
                if isinstance(target, ast.Name):
                    if (
                        function.endswith((".Client", ".AsyncClient", ".Session", ".TestClient"))
                        and any(
                            function == f"{h}.{cls}" or function.startswith(f"{h}.")
                            for h in http_names
                            for cls in ("Client", "AsyncClient", "Session", "TestClient")
                        )
                    ) or function in {
                        "TestClient",
                        "Client",
                        "AsyncClient",
                        "Session",
                    } & http_names:
                        client_names.add(target.id)
                    if function.split(".")[-1] in router_factories:
                        prefix_node = next(
                            (k.value for k in value.keywords if k.arg == "prefix"), None
                        )
                        router_prefixes[target.id] = (
                            _literal(prefix_node) if prefix_node is not None else ""
                        )
    if has_self_client:
        client_names.add("self.client")
    env_objects = {f"{name}.environ" for name in os_names} | environ_names
    env_getters = {f"{name}.getenv" for name in os_names} | getenv_names
    py_parents = {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            kind = "class" if isinstance(node, ast.ClassDef) else "function"
            _symbol(graph, file, node.name, kind, node.lineno, node.end_lineno or node.lineno)
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(
                    decorator.func, ast.Attribute
                ):
                    continue
                receiver = _dotted(decorator.func.value)
                method = decorator.func.attr.upper()
                if receiver not in router_prefixes and (
                    receiver not in {"app", "router", "api"} or receiver in assigned_names
                ):
                    continue
                path_node = (
                    decorator.args[0]
                    if decorator.args
                    else next(
                        (k.value for k in decorator.keywords if k.arg in {"path", "rule"}), None
                    )
                )
                path = _py_url(path_node, const_urls)
                if path is None or (path != "" and not path.startswith("/")):
                    continue
                prefix = router_prefixes.get(receiver, "")
                if prefix is None:
                    graph.warnings.append(f"Unresolved route prefix: {file}:{decorator.lineno}")
                    continue
                path = prefix + path
                if not path.startswith("/"):
                    continue
                methods = [method] if method in METHODS else []
                if method in {"ROUTE", "API_ROUTE"}:
                    declared = next(
                        (k.value for k in decorator.keywords if k.arg == "methods"), None
                    )
                    if isinstance(declared, (ast.List, ast.Tuple, ast.Set)):
                        methods = [(_literal(item) or "").upper() for item in declared.elts]
                        if not all(verb in METHODS for verb in methods):
                            graph.warnings.append(
                                f"Unresolved route methods: {file}:{decorator.lineno}"
                            )
                            methods = []
                    elif declared is None or (
                        isinstance(declared, ast.Constant) and declared.value is None
                    ):
                        methods = ["GET"]
                    else:
                        graph.warnings.append(
                            f"Unresolved route methods: {file}:{decorator.lineno}"
                        )
                for verb in methods:
                    if verb in METHODS:
                        routes.append(_Route(file, verb, path, decorator.lineno, True))
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.ctx, ast.Load)
            and _dotted(node.value) in env_objects
        ):
            key = _literal(node.slice)
            if key:
                _add_env(graph, file, key, node.lineno)
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Subscript):
            if _dotted(node.target.value) in env_objects and (key := _literal(node.target.slice)):
                _add_env(graph, file, key, node.lineno)
        if not isinstance(node, ast.Call):
            continue
        function = _dotted(node.func)
        if function in env_getters or function in {f"{name}.get" for name in env_objects}:
            if node.args and (key := _literal(node.args[0])):
                has_default = False
                if len(node.args) >= 2 and not (
                    isinstance(node.args[1], ast.Constant) and node.args[1].value is None
                ):
                    has_default = True
                elif any(
                    kw.arg == "default"
                    and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    for kw in node.keywords
                ):
                    has_default = True
                else:
                    parent = py_parents.get(id(node))
                    if (
                        isinstance(parent, ast.BoolOp)
                        and isinstance(parent.op, ast.Or)
                        and parent.values
                        and parent.values[-1] is not node
                    ):
                        has_default = True
                _add_env(graph, file, key, node.lineno, has_default=has_default)
        if not isinstance(node.func, ast.Attribute):
            continue
        receiver = _dotted(node.func.value)
        attr_name = node.func.attr
        if attr_name in {"add_api_route", "add_url_rule"} and (
            receiver in router_prefixes
            or (receiver in {"app", "router", "api"} and receiver not in assigned_names)
        ):
            path_node = (
                node.args[0]
                if node.args
                else next((k.value for k in node.keywords if k.arg in {"path", "rule"}), None)
            )
            rpath = _py_url(path_node, const_urls)
            rprefix = router_prefixes.get(receiver, "")
            if rpath and rpath.startswith("/") and rprefix is not None:
                declared = next((k.value for k in node.keywords if k.arg == "methods"), None)
                rmethods: list[str] = ["GET"]
                if isinstance(declared, (ast.List, ast.Tuple, ast.Set)):
                    cand = [(_literal(item) or "").upper() for item in declared.elts]
                    rmethods = cand if all(v in METHODS for v in cand) else []
                elif declared is not None and not (
                    isinstance(declared, ast.Constant) and declared.value is None
                ):
                    rmethods = []
                for verb in rmethods:
                    if verb in METHODS:
                        routes.append(_Route(file, verb, rprefix + rpath, node.lineno, True))
            continue
        if receiver not in http_names | client_names:
            continue
        method = attr_name.upper()
        keyword_url = next((k.value for k in node.keywords if k.arg == "url"), None)
        url = _py_url(node.args[0] if node.args else keyword_url, const_urls)
        if method == "REQUEST":
            keyword_method = next((k.value for k in node.keywords if k.arg == "method"), None)
            method = (_literal(node.args[0] if node.args else keyword_method) or "").upper()
            url = _py_url(node.args[1] if len(node.args) >= 2 else keyword_url, const_urls)
        path = _http_path(url)
        if method in METHODS and path:
            routes.append(_Route(file, method, path, node.lineno, False, _http_origin(url)))


def _ts_text(node, content: bytes) -> str:
    return content[node.start_byte : node.end_byte].decode("utf-8") if node else ""


def _ts_string(node, content: bytes) -> str | None:
    if node is None or node.type not in {"string", "template_string"}:
        return None
    if any(child.type == "template_substitution" for child in node.named_children):
        return None
    text = _ts_text(node, content)
    if node.type == "template_string":
        return text[1:-1] if "\\" not in text else None
    try:
        value = ast.literal_eval(text)
        return value if isinstance(value, str) else None
    except (ValueError, SyntaxError):
        return None


def _ts_unwrap_expr(node):
    while node is not None and node.type in {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }:
        if not node.named_children:
            break
        node = node.named_children[0]
    return node


def _ts_fn_return_expr(node):
    """Return the single returned expression of a simple URL-builder arrow/function."""
    if node is None or node.type not in {
        "arrow_function",
        "function_expression",
        "function_declaration",
    }:
        return None
    body = node.child_by_field_name("body")
    if body is None:
        return None
    if body.type != "statement_block":
        return _ts_unwrap_expr(body)
    returns = [
        ch for ch in body.named_children if ch.type == "return_statement" and ch.named_children
    ]
    if len(returns) == 1 and len(body.named_children) <= 2:
        return _ts_unwrap_expr(returns[0].named_children[0])
    return None


def _ts_param_names(fn_node, content: bytes) -> list[str]:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is not None:
        out: list[str] = []
        for p in params_node.named_children:
            if p.type == "identifier":
                out.append(_ts_text(p, content))
            elif p.type in {"required_parameter", "optional_parameter"}:
                pat = p.child_by_field_name("pattern")
                out.append(_ts_text(pat, content) if pat and pat.type == "identifier" else "")
            elif p.type == "assignment_pattern":
                left = p.child_by_field_name("left")
                out.append(_ts_text(left, content) if left and left.type == "identifier" else "")
            else:
                out.append("")
        return out
    single = fn_node.child_by_field_name("parameter")
    if single is not None and single.type == "identifier":
        return [_ts_text(single, content)]
    return []


def _ts_looks_like_route_handler(arg) -> bool:
    """Return True for a bare function/arrow or middleware-wrapped handler call."""
    if arg is None:
        return False
    if arg.type in {"arrow_function", "function_expression"}:
        return True
    if arg.type == "call_expression":
        args_node = arg.child_by_field_name("arguments")
        if args_node is not None:
            return any(
                ch.type in {"arrow_function", "function_expression"}
                for ch in args_node.named_children
            )
    return False


def _ts_detect_wrapper(
    fn_node,
    content: bytes,
    known_wrappers: dict[str, _TsFetchWrapper],
) -> _TsFetchWrapper | None:
    """Detect thin TS/JS fetch wrapper functions or methods forwarding URL/method."""
    params = _ts_param_names(fn_node, content)
    if not params:
        return None
    param_idx = {p: i for i, p in enumerate(params) if p}
    if not param_idx:
        return None
    body = fn_node.child_by_field_name("body")
    if body is None:
        return None
    url_aliases: dict[str, int] = dict(param_idx)

    def _resolve_url_param(expr) -> int | None:
        expr = _ts_unwrap_expr(expr)
        if expr is None:
            return None
        if expr.type == "identifier":
            return url_aliases.get(_ts_text(expr, content))
        if expr.type == "template_string":
            subs = [ch for ch in expr.named_children if ch.type == "template_substitution"]
            if subs:
                last_sub = subs[-1].named_children[0] if subs[-1].named_children else None
                return _resolve_url_param(last_sub)
            return None
        if expr.type == "binary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and _ts_text(op, content) == "+":
                r = _resolve_url_param(expr.child_by_field_name("right"))
                return r if r is not None else _resolve_url_param(expr.child_by_field_name("left"))
            return None
        if expr.type == "call_expression":
            a_node = expr.child_by_field_name("arguments")
            if a_node is not None:
                found = {
                    pi for ch in a_node.named_children if (pi := _resolve_url_param(ch)) is not None
                }
                if len(found) == 1:
                    return next(iter(found))
        return None

    sigs: set[_TsFetchWrapper] = set()
    stack = [body]
    while stack:
        cur = stack.pop()
        if cur is not body and cur.type in {
            "arrow_function",
            "function_expression",
            "function_declaration",
            "method_definition",
        }:
            continue
        if cur.type == "variable_declarator":
            nm = cur.child_by_field_name("name")
            val = cur.child_by_field_name("value")
            if nm is not None and nm.type == "identifier" and val is not None:
                pi = _resolve_url_param(val)
                if pi is not None:
                    url_aliases[_ts_text(nm, content)] = pi
        elif cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            right = cur.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                pi = _resolve_url_param(right)
                if pi is not None:
                    url_aliases[_ts_text(left, content)] = pi
        if cur.type == "call_expression":
            callee = cur.child_by_field_name("function")
            cname = _ts_text(callee, content) if callee is not None else ""
            w = known_wrappers.get(cname)
            if w is not None:
                args_node = cur.child_by_field_name("arguments")
                args = args_node.named_children if args_node else []
                if len(args) > w.url_param:
                    u_i = _resolve_url_param(args[w.url_param])
                    if u_i is not None:
                        sig: _TsFetchWrapper | None = None
                        if w.fixed_method is not None:
                            sig = _TsFetchWrapper(u_i, None, None, w.fixed_method)
                        elif w.method_param is not None and len(args) > w.method_param:
                            m_arg = _ts_unwrap_expr(args[w.method_param])
                            if m_arg is not None and m_arg.type == "identifier":
                                m_name = _ts_text(m_arg, content)
                                if m_name in param_idx:
                                    sig = _TsFetchWrapper(u_i, param_idx[m_name], None, None)
                            elif (lit := _ts_string(m_arg, content)) and lit.upper() in METHODS:
                                sig = _TsFetchWrapper(u_i, None, None, lit.upper())
                        elif w.options_param is not None:
                            if len(args) <= w.options_param:
                                sig = _TsFetchWrapper(u_i, None, None, "GET")
                            else:
                                o_arg = _ts_unwrap_expr(args[w.options_param])
                                if o_arg is not None and o_arg.type == "identifier":
                                    o_name = _ts_text(o_arg, content)
                                    if o_name in param_idx:
                                        sig = _TsFetchWrapper(u_i, None, param_idx[o_name], None)
                                elif o_arg is not None and o_arg.type == "object":
                                    has_spread = False
                                    found_method = False
                                    m_sig: _TsFetchWrapper | None = None
                                    for ch in o_arg.named_children:
                                        if ch.type == "spread_element":
                                            has_spread = True
                                        elif (
                                            ch.type == "shorthand_property_identifier"
                                            and _ts_text(ch, content) == "method"
                                        ):
                                            found_method = True
                                            if "method" in param_idx:
                                                m_sig = _TsFetchWrapper(
                                                    u_i, param_idx["method"], None, None
                                                )
                                        elif ch.type == "pair":
                                            kn = ch.child_by_field_name("key")
                                            kt = (
                                                _ts_text(kn, content)
                                                if kn
                                                and kn.type in {"property_identifier", "identifier"}
                                                else _ts_string(kn, content)
                                            )
                                            if kt == "method":
                                                found_method = True
                                                vn = _ts_unwrap_expr(
                                                    ch.child_by_field_name("value")
                                                )
                                                if vn is not None and vn.type == "identifier":
                                                    vname = _ts_text(vn, content)
                                                    if vname in param_idx:
                                                        m_sig = _TsFetchWrapper(
                                                            u_i, param_idx[vname], None, None
                                                        )
                                                elif (
                                                    lit := _ts_string(vn, content)
                                                ) and lit.upper() in METHODS:
                                                    m_sig = _TsFetchWrapper(
                                                        u_i, None, None, lit.upper()
                                                    )
                                    if found_method:
                                        sig = m_sig
                                    elif not has_spread:
                                        sig = _TsFetchWrapper(u_i, None, None, "GET")
                        if sig is not None:
                            sigs.add(sig)
        stack.extend(reversed(cur.named_children))
    return next(iter(sigs)) if len(sigs) == 1 else None


def _ts_extract_url_object(
    node,
    content: bytes,
    const_urls: dict[str, str] | None = None,
    ns_url_consts: dict[str, dict[str, str]] | None = None,
    url_fns: dict[str, str] | None = None,
    ns_url_fns: dict[str, dict[str, str]] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    obj = _ts_unwrap_expr(node)
    if obj is None or obj.type != "object":
        return {}, {}
    vals: dict[str, str] = {}
    fns: dict[str, str] = {}
    for ch in obj.named_children:
        if ch.type != "pair":
            continue
        kn = ch.child_by_field_name("key")
        prop = (
            _ts_text(kn, content)
            if kn is not None and kn.type in {"property_identifier", "identifier"}
            else _ts_string(kn, content)
        )
        if not prop:
            continue
        val = _ts_unwrap_expr(ch.child_by_field_name("value"))
        if val is None:
            continue
        if val.type in {"arrow_function", "function_expression"}:
            ret = _ts_fn_return_expr(val)
            if ret is not None:
                u = _ts_url(ret, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
                if u and _http_path(u):
                    fns[prop] = u
        else:
            u = _ts_url(val, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
            if u and _http_path(u):
                vals[prop] = u
    return vals, fns


def _ts_lookup_const(
    node,
    content: bytes,
    const_urls: dict[str, str] | None = None,
    ns_url_consts: dict[str, dict[str, str]] | None = None,
    url_fns: dict[str, str] | None = None,
    ns_url_fns: dict[str, dict[str, str]] | None = None,
) -> str | None:
    node = _ts_unwrap_expr(node)
    if node is None:
        return None
    if node.type == "identifier" and const_urls is not None:
        return const_urls.get(_ts_text(node, content))
    if node.type == "member_expression" and ns_url_consts is not None:
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        if obj is not None and obj.type == "identifier" and prop is not None:
            ns_map = ns_url_consts.get(_ts_text(obj, content))
            if ns_map:
                return ns_map.get(_ts_text(prop, content))
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and url_fns is not None:
            return url_fns.get(_ts_text(fn, content))
        if fn is not None and fn.type == "member_expression" and ns_url_fns is not None:
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            if obj is not None and obj.type == "identifier" and prop is not None:
                fn_map = ns_url_fns.get(_ts_text(obj, content))
                if fn_map:
                    return fn_map.get(_ts_text(prop, content))
    return None


def _ts_url(
    node,
    content: bytes,
    const_urls: dict[str, str] | None = None,
    ns_url_consts: dict[str, dict[str, str]] | None = None,
    url_fns: dict[str, str] | None = None,
    ns_url_fns: dict[str, dict[str, str]] | None = None,
) -> str | None:
    node = _ts_unwrap_expr(node)
    if node is None:
        return None
    if (
        resolved := _ts_lookup_const(node, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
    ) is not None:
        return resolved
    if node.type == "ternary_expression":
        cons = _ts_unwrap_expr(node.child_by_field_name("consequence"))
        alt = _ts_unwrap_expr(node.child_by_field_name("alternative"))
        cons_null = cons is not None and (
            cons.type in {"null", "undefined"} or _ts_text(cons, content) in {"null", "undefined"}
        )
        alt_null = alt is not None and (
            alt.type in {"null", "undefined"} or _ts_text(alt, content) in {"null", "undefined"}
        )
        if cons_null and not alt_null:
            return _ts_url(alt, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
        if alt_null and not cons_null:
            return _ts_url(cons, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
        return None
    if node.type == "string":
        return _ts_string(node, content)
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is None or _ts_text(op, content) != "+":
            return None
        left = _ts_url(
            node.child_by_field_name("left"),
            content,
            const_urls,
            ns_url_consts,
            url_fns,
            ns_url_fns,
        )
        right = _ts_url(
            node.child_by_field_name("right"),
            content,
            const_urls,
            ns_url_consts,
            url_fns,
            ns_url_fns,
        )
        if left is None or right is None or "?" in left or "#" in left:
            return None
        if right.startswith("/"):
            return left.rstrip("/") + right
        return left + right
    if node.type != "template_string":
        return None
    substitutions = [
        child for child in node.named_children if child.type == "template_substitution"
    ]
    if not substitutions:
        return _ts_string(node, content)
    cursor = node.start_byte + 1
    pieces: list[str] = []
    for sub_idx, child in enumerate(substitutions):
        fragment = content[cursor : child.start_byte].decode("utf-8")
        if "\\" in fragment:
            return None
        pieces.append(fragment)
        next_start = (
            substitutions[sub_idx + 1].start_byte
            if sub_idx + 1 < len(substitutions)
            else node.end_byte - 1
        )
        after_sub = content[child.end_byte : next_start].decode("utf-8")
        sub_expr = child.named_children[0] if len(child.named_children) == 1 else None
        resolved_const = _ts_lookup_const(
            sub_expr, content, const_urls, ns_url_consts, url_fns, ns_url_fns
        )
        if sub_idx == 0 and fragment == "" and after_sub.startswith("/"):
            if resolved_const and "?" not in resolved_const and "#" not in resolved_const:
                pieces.append(resolved_const.rstrip("/"))
            cursor = child.end_byte
            continue
        pieces.append("{param}")
        cursor = child.end_byte
    tail = content[cursor : node.end_byte - 1].decode("utf-8")
    if "\\" in tail:
        return None
    pieces.append(tail)
    return "".join(pieces)


def _ts_literal_union_strings(
    type_node,
    content: bytes,
    type_aliases: dict[str, list[str]] | None = None,
) -> list[str] | None:
    """Extract all concrete string values from a pure TS string-literal union type."""
    if type_node is None:
        return None
    t = type_node.type
    if t in {"type_annotation", "parenthesized_type"}:
        if len(type_node.named_children) == 1:
            return _ts_literal_union_strings(type_node.named_children[0], content, type_aliases)
        return None
    if t == "literal_type":
        if len(type_node.named_children) == 1:
            s = _ts_string(type_node.named_children[0], content)
            return [s] if s is not None else None
        return None
    if t == "string":
        s = _ts_string(type_node, content)
        return [s] if s is not None else None
    if t == "type_identifier" and type_aliases is not None:
        vals = type_aliases.get(_ts_text(type_node, content))
        return list(vals) if vals else None
    if t == "union_type":
        out: list[str] = []
        for ch in type_node.named_children:
            sub = _ts_literal_union_strings(ch, content, type_aliases)
            if not sub:
                return None
            for item in sub:
                if item not in out:
                    out.append(item)
                if len(out) > 8:
                    return None
        return out if out else None
    return None


def _ts_enclosing_param_unions(
    node,
    content: bytes,
    type_aliases: dict[str, list[str]] | None = None,
) -> dict[str, list[str]]:
    """Collect string-literal union parameter types from enclosing TS functions."""
    unions: dict[str, list[str]] = {}
    cur = node.parent if node is not None else None
    depth = 0
    while cur is not None and depth < 3:
        if cur.type in {
            "function_declaration",
            "arrow_function",
            "function_expression",
            "method_definition",
        }:
            depth += 1
            params_node = cur.child_by_field_name("parameters")
            if params_node is not None:
                for p in params_node.named_children:
                    if p.type not in {"required_parameter", "optional_parameter"}:
                        continue
                    pat = p.child_by_field_name("pattern")
                    typ = p.child_by_field_name("type")
                    if pat is None or pat.type != "identifier" or typ is None:
                        continue
                    pname = _ts_text(pat, content)
                    if pname in unions:
                        continue
                    vals = _ts_literal_union_strings(typ, content, type_aliases)
                    if vals and 1 <= len(vals) <= 8 and all(v and "/" not in v for v in vals):
                        unions[pname] = vals
        cur = cur.parent
    return unions


def _ts_expand_urls(
    node,
    content: bytes,
    const_urls: dict[str, str] | None = None,
    ns_url_consts: dict[str, dict[str, str]] | None = None,
    url_fns: dict[str, str] | None = None,
    ns_url_fns: dict[str, dict[str, str]] | None = None,
    param_unions: dict[str, list[str]] | None = None,
) -> list[str]:
    """Expand TS template URLs with literal-union params or literal ternaries into concrete URLs."""
    node = _ts_unwrap_expr(node)
    if node is None:
        return []
    if node.type == "template_string":
        substitutions = [
            child for child in node.named_children if child.type == "template_substitution"
        ]
        if substitutions:
            cursor = node.start_byte + 1
            segments: list[list[str]] = []
            has_branch = False
            for sub_idx, child in enumerate(substitutions):
                fragment = content[cursor : child.start_byte].decode("utf-8")
                if "\\" in fragment:
                    return []
                segments.append([fragment])
                next_start = (
                    substitutions[sub_idx + 1].start_byte
                    if sub_idx + 1 < len(substitutions)
                    else node.end_byte - 1
                )
                after_sub = content[child.end_byte : next_start].decode("utf-8")
                sub_expr = _ts_unwrap_expr(
                    child.named_children[0] if len(child.named_children) == 1 else None
                )
                resolved_const = _ts_lookup_const(
                    sub_expr, content, const_urls, ns_url_consts, url_fns, ns_url_fns
                )
                if sub_idx == 0 and fragment == "" and after_sub.startswith("/"):
                    if resolved_const and "?" not in resolved_const and "#" not in resolved_const:
                        segments.append([resolved_const.rstrip("/")])
                    cursor = child.end_byte
                    continue
                choices: list[str] | None = None
                if (
                    sub_expr is not None
                    and sub_expr.type == "identifier"
                    and param_unions
                    and _ts_text(sub_expr, content) in param_unions
                ):
                    choices = param_unions[_ts_text(sub_expr, content)]
                elif sub_expr is not None and sub_expr.type == "ternary_expression":
                    c_str = _ts_string(
                        _ts_unwrap_expr(sub_expr.child_by_field_name("consequence")), content
                    )
                    a_str = _ts_string(
                        _ts_unwrap_expr(sub_expr.child_by_field_name("alternative")), content
                    )
                    if c_str is not None and a_str is not None:
                        choices = [c_str] if c_str == a_str else [c_str, a_str]
                if choices:
                    has_branch = True
                    segments.append(choices)
                else:
                    segments.append(["{param}"])
                cursor = child.end_byte
            tail = content[cursor : node.end_byte - 1].decode("utf-8")
            if "\\" in tail:
                return []
            segments.append([tail])
            if has_branch:
                results = [""]
                for opts in segments:
                    results = [prefix + opt for prefix in results for opt in opts]
                    if len(results) > 8:
                        break
                if len(results) <= 8:
                    return results
    single = _ts_url(node, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
    return [single] if single else []


def _ts_literal_pair(
    node,
    key: str,
    content: bytes,
    const_urls: dict[str, str] | None = None,
    ns_url_consts: dict[str, dict[str, str]] | None = None,
) -> str | None:
    """Read an explicit literal string pair even when an options spread follows."""
    if node is None or node.type != "object":
        return None
    found = None
    for child in node.named_children:
        if child.type != "pair":
            continue
        name = child.child_by_field_name("key")
        prop = (
            _ts_text(name, content)
            if name is not None and name.type in {"property_identifier", "identifier"}
            else _ts_string(name, content)
        )
        if prop == key:
            found = _ts_url(child.child_by_field_name("value"), content, const_urls, ns_url_consts)
    return found


def _ts_option(node, key: str, content: bytes):
    """Return (value, known), respecting last-write order and unknown spreads."""
    if node is None:
        return None, True
    if node.type != "object":
        return None, False
    result, known = None, True
    for child in node.named_children:
        if child.type == "pair":
            name = child.child_by_field_name("key")
            if name.type == "computed_property_name":
                parts = name.named_children
                property_name = _ts_string(parts[0], content) if len(parts) == 1 else None
            elif name.type in {"property_identifier", "identifier"}:
                property_name = _ts_text(name, content)
            else:
                property_name = _ts_string(name, content)
            if property_name is None:
                result, known = None, False
            elif property_name == key:
                result, known = child.child_by_field_name("value"), True
        elif child.type == "shorthand_property_identifier":
            if _ts_text(child, content) == key:
                result, known = None, False
        elif child.type != "comment":
            # Spreads and computed members may overwrite this option. An explicit
            # literal pair later in the object can establish it again.
            result, known = None, False
    return result, known


def _ts_env_read(node, content: bytes) -> bool:
    target = node
    parent = target.parent
    while parent is not None and parent.type == "parenthesized_expression":
        target, parent = parent, parent.parent
    if parent is not None:
        if parent.type in {"assignment_expression", "for_in_statement"}:
            left = parent.child_by_field_name("left")
            if left is not None and left.id == target.id:
                return False
        if (
            parent.type == "unary_expression"
            and parent.children
            and parent.children[0].type == "delete"
        ):
            return False
    return True


def _strip_jsonc(source: str) -> str:
    cleaned = re.sub(
        r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
        lambda m: m.group() if m.group().startswith('"') else " ",
        source,
    )
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


_SVELTE_LIB_RE = re.compile(r"\bfiles\s*:\s*\{[^}]*\blib\s*:\s*['\"]([^'\"]+)['\"]", re.S)
_SVELTE_ALIAS_BLOCK_RE = re.compile(r"\balias\s*:\s*\{([^}]*)\}", re.S)
_SVELTE_ALIAS_ENTRY_RE = re.compile(
    r"(?:['\"]([^'\"]+)['\"]|([A-Za-z_$][A-Za-z0-9_$-]*))\s*:\s*['\"]([^'\"]+)['\"]"
)


def _sveltekit_aliases(sources: dict[str, str]) -> dict[str, dict[str, list[str]]]:
    """Infer SvelteKit `$lib` (and literal `kit.alias`) mappings per project scope."""
    scopes: dict[str, str] = {}
    for file, source in sorted(sources.items()):
        name = Path(file).name
        if name in {
            "svelte.config.js",
            "svelte.config.ts",
            "svelte.config.mjs",
            "svelte.config.cjs",
        }:
            scopes[posixpath.dirname(file)] = source
        elif name in {"tsconfig.json", "tsconfig.app.json", "jsconfig.json"}:
            if ".svelte-kit/tsconfig.json" in source:
                scopes.setdefault(posixpath.dirname(file), "")
    if not scopes:
        return {}
    result: dict[str, dict[str, list[str]]] = {}
    for scope, cfg_src in scopes.items():
        lib_dir = "src/lib"
        if m := _SVELTE_LIB_RE.search(cfg_src):
            cand = m.group(1).strip().lstrip("./").rstrip("/")
            if cand and not cand.startswith(".."):
                lib_dir = cand
        aliases: dict[str, list[str]] = {}
        lib_prefix = f"{scope}/{lib_dir}/" if scope else f"{lib_dir}/"
        if any(path.startswith(lib_prefix) for path in sources):
            aliases["$lib/*"] = [f"{lib_dir}/*"]
            aliases["$lib"] = [lib_dir]
        if block := _SVELTE_ALIAS_BLOCK_RE.search(cfg_src):
            for entry in _SVELTE_ALIAS_ENTRY_RE.finditer(block.group(1)):
                key = (entry.group(1) or entry.group(2) or "").strip()
                target = entry.group(3).strip().lstrip("./").rstrip("/")
                if not key or not target or target.startswith(".."):
                    continue
                if key.endswith("/*"):
                    aliases[key] = [target if target.endswith("/*") else f"{target}/*"]
                else:
                    aliases[key] = [target]
                    aliases[f"{key}/*"] = [f"{target}/*"]
        if aliases:
            result[scope] = aliases
    return result


def _tsconfig_paths(sources: dict[str, str]) -> list[tuple[str, str, dict[str, list[str]]]]:
    parsed_configs: dict[str, dict] = {}
    for file, source in sources.items():
        name = Path(file).name
        if name in {"tsconfig.json", "tsconfig.app.json", "tsconfig.base.json", "jsconfig.json"}:
            try:
                data = json.loads(_strip_jsonc(source))
                if isinstance(data, dict):
                    parsed_configs[file] = data
            except (ValueError, RecursionError):
                continue
    by_scope: dict[str, tuple[str, dict[str, list[str]]]] = {}
    for file, data in sorted(parsed_configs.items()):
        scope = posixpath.dirname(file)
        candidates = [(file, data)]
        extends = data.get("extends")
        if isinstance(extends, str) and extends.startswith("."):
            ext_path = posixpath.normpath(posixpath.join(scope, extends))
            for candidate in (ext_path, ext_path + ".json"):
                if candidate in parsed_configs:
                    candidates.insert(0, (candidate, parsed_configs[candidate]))
        for ref in data.get("references", []) if isinstance(data.get("references"), list) else []:
            if isinstance(ref, dict) and isinstance(ref.get("path"), str):
                ref_base = posixpath.normpath(posixpath.join(scope, ref["path"]))
                for candidate in (
                    ref_base,
                    posixpath.join(ref_base, "tsconfig.json"),
                    ref_base + ".json",
                ):
                    if candidate in parsed_configs:
                        candidates.append((candidate, parsed_configs[candidate]))
        merged_paths: dict[str, list[str]] = {}
        base_dir = scope
        for cfg_file, cfg in candidates:
            compiler = cfg.get("compilerOptions")
            if not isinstance(compiler, dict):
                continue
            cfg_dir = posixpath.dirname(cfg_file)
            base_url = compiler.get("baseUrl")
            if isinstance(base_url, str) and not base_url.startswith("/"):
                resolved_base = posixpath.normpath(posixpath.join(cfg_dir, base_url))
                if resolved_base != ".." and not resolved_base.startswith("../"):
                    base_dir = "" if resolved_base == "." else resolved_base
            paths = compiler.get("paths")
            if isinstance(paths, dict):
                for alias, targets in paths.items():
                    if isinstance(alias, str) and isinstance(targets, list):
                        valid = [t for t in targets if isinstance(t, str)]
                        if valid:
                            merged_paths[alias] = valid
        if merged_paths:
            if scope in by_scope:
                existing_base, existing_paths = by_scope[scope]
                existing_paths.update(merged_paths)
                by_scope[scope] = (existing_base, existing_paths)
            else:
                by_scope[scope] = (base_dir, merged_paths)
    for scope, sk_aliases in _sveltekit_aliases(sources).items():
        if scope in by_scope:
            base_dir, existing_paths = by_scope[scope]
            for alias, targets in sk_aliases.items():
                if alias in existing_paths:
                    continue
                adjusted = []
                for target in targets:
                    full = posixpath.join(scope, target) if scope else target
                    rel = posixpath.relpath(full, base_dir) if base_dir else full
                    adjusted.append(rel)
                existing_paths[alias] = adjusted
        else:
            by_scope[scope] = (scope, dict(sk_aliases))
    entries = [(scope, base_dir, paths) for scope, (base_dir, paths) in by_scope.items() if paths]
    entries.sort(key=lambda item: (-len(item[0]), item[0]))
    return entries


def _extract_export_targets(val: object) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, dict):
        out: list[str] = []
        for k in ("source", "import", "types", "default", "require", "module"):
            if k in val:
                out.extend(_extract_export_targets(val[k]))
        return out
    if isinstance(val, list):
        out = []
        for item in val:
            out.extend(_extract_export_targets(item))
        return out
    return []


def _workspace_js_packages(
    sources: dict[str, str],
) -> dict[str, tuple[str, dict[str, list[str]], list[str]]]:
    """Map monorepo package.json `name` -> (pkg_dir, exports_map, entry_candidates)."""
    pkgs: dict[str, tuple[str, dict[str, list[str]], list[str]]] = {}
    for file, source in sorted(sources.items()):
        if file != "package.json" and not file.endswith("/package.json"):
            continue
        try:
            data = json.loads(source)
        except (ValueError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        name = data.get("name")
        if not isinstance(name, str) or not name.strip() or name.startswith("."):
            continue
        pkg_dir = posixpath.dirname(file)
        exports_map: dict[str, list[str]] = {}
        raw_exports = data.get("exports")
        if isinstance(raw_exports, str):
            exports_map["."] = [raw_exports]
        elif isinstance(raw_exports, dict):
            if any(isinstance(k, str) and k.startswith(".") for k in raw_exports):
                for k, v in raw_exports.items():
                    if isinstance(k, str):
                        targs = _extract_export_targets(v)
                        if targs:
                            exports_map[k] = targs
            else:
                targs = _extract_export_targets(raw_exports)
                if targs:
                    exports_map["."] = targs
        entries: list[str] = []
        for field_name in ("source", "module", "types", "typings", "main"):
            val = data.get(field_name)
            if isinstance(val, str) and val.strip():
                entries.append(val.strip())
        pkgs[name.strip()] = (pkg_dir, exports_map, entries)
    return pkgs


def _ts_language(file: str) -> str:
    suffix = Path(file).suffix.lower()
    if suffix == ".tsx":
        return "tsx"
    if suffix in {".ts", ".mts", ".cts"}:
        return "typescript"
    return "javascript"


def _axios_instance_base(config_node, content: bytes) -> tuple[str, str | None]:
    if config_node is None:
        return "", None
    base_node, known = _ts_option(config_node, "baseURL", content)
    if not known or base_node is None:
        return "", None
    literal = _ts_string(base_node, content)
    if literal is None:
        return "", None
    if literal.startswith(("http://", "https://")):
        path = _http_path(literal) or ""
        return ("" if path == "/" else path.rstrip("/")), _http_origin(literal)
    if literal.startswith("/"):
        return ("" if literal == "/" else literal.rstrip("/")), None
    return "", None


def _exported_ts_symbols(
    sources: dict[str, str],
    tsconfigs: list[tuple[str, str, dict[str, list[str]]]] | None = None,
    workspace_pkgs: dict[str, tuple[str, dict[str, list[str]], list[str]]] | None = None,
) -> tuple[
    dict[tuple[str, str], tuple[str, str, str | None]],
    dict[tuple[str, str], str],
    dict[tuple[str, str], dict[str, str]],
    dict[tuple[str, str], dict[str, str]],
    dict[tuple[str, str], _TsFetchWrapper],
]:
    """Discover exported axios/OpenAPI clients, URL constants/objects, and fetch wrappers."""
    exported_clients: dict[tuple[str, str], tuple[str, str, str | None]] = {}
    exported_url_consts: dict[tuple[str, str], str] = {}
    exported_url_objects: dict[tuple[str, str], dict[str, str]] = {}
    exported_url_obj_fns: dict[tuple[str, str], dict[str, str]] = {}
    exported_fetch_wrappers: dict[tuple[str, str], _TsFetchWrapper] = {}
    const_files: list[
        tuple[
            str,
            bytes,
            list[tuple[str, str, str]],
            list[tuple[str, object]],
            list[tuple[str, str]],
            list[tuple[str, str, str]],
            list[tuple[str, object]],
        ]
    ] = []
    for file, source in sources.items():
        if Path(file).suffix.lower() not in JS_SUFFIXES or "export" not in source:
            continue
        content = source.encode("utf-8")
        tree = _parse_ts_content(_ts_language(file), content)
        stack = [tree.root_node]
        nodes = []
        while stack:
            node = stack.pop()
            nodes.append(node)
            stack.extend(reversed(node.named_children))
        axios_names: set[str] = set()
        client_factories: set[str] = set()
        local_clients: dict[str, tuple[str, str, str | None]] = {}
        reassigned: set[str] = set()
        for node in nodes:
            if node.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    reassigned.add(_ts_text(left, content))
            elif node.type == "update_expression":
                arg = node.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier":
                    reassigned.add(_ts_text(arg, content))
            elif node.type == "import_statement":
                module = _ts_string(node.child_by_field_name("source"), content)
                for child in node.named_children:
                    if child.type != "import_clause":
                        continue
                    for item in child.named_children:
                        if module == "axios" and item.type == "identifier":
                            axios_names.add(_ts_text(item, content))
                        elif module == "axios" and item.type == "namespace_import":
                            for sub in item.named_children:
                                if sub.type == "identifier":
                                    axios_names.add(_ts_text(sub, content))
                        elif item.type == "named_imports":
                            for spec in item.named_children:
                                orig = spec.child_by_field_name("name")
                                alias = spec.child_by_field_name("alias") or orig
                                if orig and alias and _ts_text(orig, content) == "createClient":
                                    client_factories.add(_ts_text(alias, content))
            elif node.type == "variable_declarator":
                value = node.child_by_field_name("value")
                name_node = node.child_by_field_name("name")
                if (
                    value is None
                    or value.type != "call_expression"
                    or name_node is None
                    or name_node.type != "identifier"
                ):
                    continue
                ident = _ts_text(name_node, content)
                fn = value.child_by_field_name("function")
                args_node = value.child_by_field_name("arguments")
                args = args_node.named_children if args_node else []
                fn_text = _ts_text(fn, content)
                if fn_text == "require" and args and _ts_string(args[0], content) == "axios":
                    axios_names.add(ident)
                elif fn is not None and fn.type == "member_expression":
                    obj = _ts_text(fn.child_by_field_name("object"), content)
                    prop = _ts_text(fn.child_by_field_name("property"), content)
                    if obj in axios_names and prop == "create":
                        prefix, origin = _axios_instance_base(args[0] if args else None, content)
                        local_clients[ident] = ("axios", prefix, origin)
                elif fn_text in client_factories or fn_text == "createClient":
                    local_clients[ident] = ("openapi", "", None)
        for node in nodes:
            if node.type != "export_statement":
                continue
            text = _ts_text(node, content).lstrip()
            is_default = text.startswith("export default ")
            for child in node.named_children:
                if is_default and child.type == "identifier":
                    ident = _ts_text(child, content)
                    if ident in local_clients:
                        exported_clients[file, "default"] = local_clients[ident]
                elif child.type == "lexical_declaration":
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            nm = decl.child_by_field_name("name")
                            ident = _ts_text(nm, content) if nm else ""
                            if ident in local_clients:
                                exported_clients[file, ident] = local_clients[ident]
                elif child.type == "export_clause":
                    for spec in child.named_children:
                        orig = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or orig
                        if orig and alias and _ts_text(orig, content) in local_clients:
                            exported_clients[file, _ts_text(alias, content)] = local_clients[
                                _ts_text(orig, content)
                            ]
        # Top-level URL constants/objects, fetch wrappers, and exports for cross-file propagation.
        file_imports: list[tuple[str, str, str]] = []
        const_decls: list[tuple[str, object]] = []
        fn_decls: list[tuple[str, object]] = []
        export_bindings: list[tuple[str, str]] = []
        reexports: list[tuple[str, str, str]] = []
        for stmt in tree.root_node.named_children:
            if stmt.type == "import_statement":
                module = _ts_string(stmt.child_by_field_name("source"), content)
                if not module:
                    continue
                targets = _resolve_js(
                    _Import(file, module, stmt.start_point.row + 1),
                    sources,
                    tsconfigs,
                    workspace_pkgs,
                )
                if len(targets) != 1:
                    continue
                tfile = targets[0]
                for child in stmt.named_children:
                    if child.type != "import_clause":
                        continue
                    for alias in child.named_children:
                        if alias.type == "identifier":
                            file_imports.append((_ts_text(alias, content), tfile, "default"))
                        elif alias.type == "namespace_import":
                            for nm in alias.named_children:
                                if nm.type == "identifier":
                                    file_imports.append((_ts_text(nm, content), tfile, "*"))
                        elif alias.type == "named_imports":
                            for spec in alias.named_children:
                                orig = spec.child_by_field_name("name")
                                bound = spec.child_by_field_name("alias") or orig
                                if orig and bound:
                                    file_imports.append(
                                        (_ts_text(bound, content), tfile, _ts_text(orig, content))
                                    )
            elif stmt.type == "lexical_declaration":
                if not _ts_text(stmt, content).lstrip().startswith("const "):
                    continue
                for decl in stmt.named_children:
                    if decl.type != "variable_declarator":
                        continue
                    nm = decl.child_by_field_name("name")
                    val = decl.child_by_field_name("value")
                    if nm is not None and nm.type == "identifier" and val is not None:
                        ident = _ts_text(nm, content)
                        if ident not in reassigned:
                            const_decls.append((ident, val))
                            unwrapped = _ts_unwrap_expr(val)
                            if unwrapped is not None and unwrapped.type in {
                                "arrow_function",
                                "function_expression",
                            }:
                                fn_decls.append((ident, unwrapped))
            elif stmt.type == "function_declaration":
                nm = stmt.child_by_field_name("name")
                if nm is not None:
                    fn_decls.append((_ts_text(nm, content), stmt))
            elif stmt.type == "export_statement":
                text = _ts_text(stmt, content).lstrip()
                src_mod = _ts_string(stmt.child_by_field_name("source"), content)
                if src_mod:
                    targets = _resolve_js(
                        _Import(file, src_mod, stmt.start_point.row + 1),
                        sources,
                        tsconfigs,
                        workspace_pkgs,
                    )
                    if len(targets) != 1:
                        continue
                    tfile = targets[0]
                    has_clause = False
                    for child in stmt.named_children:
                        if child.type == "export_clause":
                            has_clause = True
                            for spec in child.named_children:
                                orig = spec.child_by_field_name("name")
                                alias = spec.child_by_field_name("alias") or orig
                                if orig and alias:
                                    reexports.append(
                                        (_ts_text(alias, content), tfile, _ts_text(orig, content))
                                    )
                    if not has_clause and re.match(r"export\s+\*", text):
                        reexports.append(("*", tfile, "*"))
                    continue
                is_default = text.startswith("export default ")
                for child in stmt.named_children:
                    if is_default and child.type == "identifier":
                        export_bindings.append(("default", _ts_text(child, content)))
                    elif child.type == "lexical_declaration":
                        if not _ts_text(child, content).lstrip().startswith("const "):
                            continue
                        for decl in child.named_children:
                            if decl.type != "variable_declarator":
                                continue
                            nm = decl.child_by_field_name("name")
                            val = decl.child_by_field_name("value")
                            if nm is not None and nm.type == "identifier" and val is not None:
                                ident = _ts_text(nm, content)
                                if ident not in reassigned:
                                    const_decls.append((ident, val))
                                    export_bindings.append((ident, ident))
                                    unwrapped = _ts_unwrap_expr(val)
                                    if unwrapped is not None and unwrapped.type in {
                                        "arrow_function",
                                        "function_expression",
                                    }:
                                        fn_decls.append((ident, unwrapped))
                    elif child.type == "function_declaration":
                        nm = child.child_by_field_name("name")
                        if nm is not None:
                            ident = _ts_text(nm, content)
                            fn_decls.append((ident, child))
                            export_bindings.append(("default" if is_default else ident, ident))
                    elif child.type == "export_clause":
                        for spec in child.named_children:
                            orig = spec.child_by_field_name("name")
                            alias = spec.child_by_field_name("alias") or orig
                            if orig and alias:
                                export_bindings.append(
                                    (_ts_text(alias, content), _ts_text(orig, content))
                                )
        if export_bindings or reexports:
            const_files.append(
                (file, content, file_imports, const_decls, export_bindings, reexports, fn_decls)
            )

    by_file_exports: dict[str, dict[str, str]] = defaultdict(dict)
    for _ in range(6):
        progressed = False
        for (
            file,
            content,
            file_imports,
            const_decls,
            export_bindings,
            reexports,
            fn_decls,
        ) in const_files:
            local_const_urls: dict[str, str] = {}
            local_ns_consts: dict[str, dict[str, str]] = {}
            local_ns_fns: dict[str, dict[str, str]] = {}
            local_wrappers: dict[str, _TsFetchWrapper] = {
                "fetch": _TsFetchWrapper(0, None, 1, None)
            }
            for local_name, tfile, orig_name in file_imports:
                if orig_name == "*":
                    if tfile in by_file_exports:
                        local_ns_consts[local_name] = by_file_exports[tfile]
                else:
                    if (tfile, orig_name) in exported_url_consts:
                        local_const_urls[local_name] = exported_url_consts[tfile, orig_name]
                    if (tfile, orig_name) in exported_url_objects:
                        local_ns_consts[local_name] = exported_url_objects[tfile, orig_name]
                    if (tfile, orig_name) in exported_url_obj_fns:
                        local_ns_fns[local_name] = exported_url_obj_fns[tfile, orig_name]
                    if (tfile, orig_name) in exported_fetch_wrappers:
                        local_wrappers[local_name] = exported_fetch_wrappers[tfile, orig_name]
            for ident, val_node in const_decls:
                maybe_url = _ts_url(
                    val_node, content, local_const_urls, local_ns_consts, None, local_ns_fns
                )
                if maybe_url and _http_path(maybe_url):
                    local_const_urls[ident] = maybe_url
                else:
                    obj_vals, obj_fns = _ts_extract_url_object(
                        val_node, content, local_const_urls, local_ns_consts, None, local_ns_fns
                    )
                    if obj_vals:
                        local_ns_consts[ident] = obj_vals
                    if obj_fns:
                        local_ns_fns[ident] = obj_fns
            for ident, fn_node in fn_decls:
                if ident not in local_wrappers:
                    detected = _ts_detect_wrapper(fn_node, content, local_wrappers)
                    if detected is not None:
                        local_wrappers[ident] = detected
            for exp_name, local_ident in export_bindings:
                val = local_const_urls.get(local_ident)
                if val is not None and exported_url_consts.get((file, exp_name)) != val:
                    exported_url_consts[file, exp_name] = val
                    by_file_exports[file][exp_name] = val
                    progressed = True
                obj_val = local_ns_consts.get(local_ident)
                if obj_val and exported_url_objects.get((file, exp_name)) != obj_val:
                    exported_url_objects[file, exp_name] = obj_val
                    progressed = True
                obj_fn_val = local_ns_fns.get(local_ident)
                if obj_fn_val and exported_url_obj_fns.get((file, exp_name)) != obj_fn_val:
                    exported_url_obj_fns[file, exp_name] = obj_fn_val
                    progressed = True
                wrap_val = local_wrappers.get(local_ident)
                if (
                    wrap_val is not None
                    and local_ident != "fetch"
                    and exported_fetch_wrappers.get((file, exp_name)) != wrap_val
                ):
                    exported_fetch_wrappers[file, exp_name] = wrap_val
                    progressed = True
            for exp_name, tfile, orig_name in reexports:
                if exp_name == "*" and orig_name == "*":
                    for k, val in by_file_exports.get(tfile, {}).items():
                        if k != "default" and exported_url_consts.get((file, k)) != val:
                            exported_url_consts[file, k] = val
                            by_file_exports[file][k] = val
                            progressed = True
                    for (tf, k), obj_val in list(exported_url_objects.items()):
                        if (
                            tf == tfile
                            and k != "default"
                            and exported_url_objects.get((file, k)) != obj_val
                        ):
                            exported_url_objects[file, k] = obj_val
                            progressed = True
                    for (tf, k), obj_fn_val in list(exported_url_obj_fns.items()):
                        if (
                            tf == tfile
                            and k != "default"
                            and exported_url_obj_fns.get((file, k)) != obj_fn_val
                        ):
                            exported_url_obj_fns[file, k] = obj_fn_val
                            progressed = True
                    for (tf, k), wrap_val in list(exported_fetch_wrappers.items()):
                        if (
                            tf == tfile
                            and k != "default"
                            and exported_fetch_wrappers.get((file, k)) != wrap_val
                        ):
                            exported_fetch_wrappers[file, k] = wrap_val
                            progressed = True
                else:
                    if (tfile, orig_name) in exported_url_consts:
                        val = exported_url_consts[tfile, orig_name]
                        if exported_url_consts.get((file, exp_name)) != val:
                            exported_url_consts[file, exp_name] = val
                            by_file_exports[file][exp_name] = val
                            progressed = True
                    if (tfile, orig_name) in exported_url_objects:
                        obj_val = exported_url_objects[tfile, orig_name]
                        if exported_url_objects.get((file, exp_name)) != obj_val:
                            exported_url_objects[file, exp_name] = obj_val
                            progressed = True
                    if (tfile, orig_name) in exported_url_obj_fns:
                        obj_fn_val = exported_url_obj_fns[tfile, orig_name]
                        if exported_url_obj_fns.get((file, exp_name)) != obj_fn_val:
                            exported_url_obj_fns[file, exp_name] = obj_fn_val
                            progressed = True
                    if (tfile, orig_name) in exported_fetch_wrappers:
                        wrap_val = exported_fetch_wrappers[tfile, orig_name]
                        if exported_fetch_wrappers.get((file, exp_name)) != wrap_val:
                            exported_fetch_wrappers[file, exp_name] = wrap_val
                            progressed = True
        if not progressed:
            break
    return (
        exported_clients,
        exported_url_consts,
        exported_url_objects,
        exported_url_obj_fns,
        exported_fetch_wrappers,
    )


def _exported_ts_clients(
    sources: dict[str, str],
) -> dict[tuple[str, str], tuple[str, str, str | None]]:
    return _exported_ts_symbols(sources)[0]


def _unwrap_client_receiver(node, content: bytes) -> str:
    """Extract `api` or `(options?.client ?? client)` receiver identifier."""
    current = node
    while (
        current is not None
        and current.type == "parenthesized_expression"
        and current.named_children
    ):
        current = current.named_children[0]
    if current is not None and current.type == "binary_expression":
        right = current.child_by_field_name("right")
        if right is not None:
            return _ts_text(right, content)
    return _ts_text(current, content)


def _typescript(
    graph: Graph,
    file: str,
    source: str,
    imports: list,
    routes: list,
    *,
    sources: dict[str, str] | None = None,
    tsconfigs: list | None = None,
    exported_clients: dict[tuple[str, str], tuple[str, str, str | None]] | None = None,
    exported_url_consts: dict[tuple[str, str], str] | None = None,
    exported_url_objects: dict[tuple[str, str], dict[str, str]] | None = None,
    exported_url_obj_fns: dict[tuple[str, str], dict[str, str]] | None = None,
    exported_fetch_wrappers: dict[tuple[str, str], _TsFetchWrapper] | None = None,
    workspace_pkgs: dict | None = None,
) -> None:
    content = source.encode("utf-8")
    tree = _parse_ts_content(_ts_language(file), content)
    if tree.root_node.has_error:
        graph.warnings.append(f"Source syntax errors; partial extraction: {file}")
    stack = [tree.root_node]
    nodes = []
    while stack:
        node = stack.pop()
        nodes.append(node)
        stack.extend(reversed(node.named_children))
    axios_names: set[str] = set()
    axios_instances: dict[str, tuple[str, str | None]] = {}
    openapi_clients: set[str] = set()
    client_factories: set[str] = set()
    reassigned: set[str] = set()
    for node in nodes:
        if node.type in {"assignment_expression", "augmented_assignment_expression"}:
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                reassigned.add(_ts_text(left, content))
        elif node.type == "update_expression":
            arg = node.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                reassigned.add(_ts_text(arg, content))
    const_urls: dict[str, str] = {}
    ns_url_consts: dict[str, dict[str, str]] = {}
    url_fns: dict[str, str] = {}
    ns_url_fns: dict[str, dict[str, str]] = {}
    fetch_wrappers: dict[str, _TsFetchWrapper] = {"fetch": _TsFetchWrapper(0, None, 1, None)}
    type_aliases: dict[str, list[str]] = {}
    ts_router_factories: set[str] = set()
    ts_router_ns: set[str] = set()
    ts_routers: set[str] = set()
    method_counts: dict[str, int] = defaultdict(int)
    for node in nodes:
        if node.type == "method_definition":
            mn = node.child_by_field_name("name")
            if mn is not None:
                method_counts[_ts_text(mn, content)] += 1
    local_fn_nodes: list[tuple[str, object]] = []
    for node in nodes:
        if node.type == "import_statement":
            module = _ts_string(node.child_by_field_name("source"), content)
            line_no = node.start_point.row + 1
            if module:
                imports.append(_Import(file, module, line_no))
            resolved_targets = (
                _resolve_js(_Import(file, module, line_no), sources, tsconfigs, workspace_pkgs)
                if module and sources is not None
                else []
            )
            target_file = resolved_targets[0] if len(resolved_targets) == 1 else None
            for child in node.named_children:
                if child.type != "import_clause":
                    continue
                for alias in child.named_children:
                    if alias.type == "identifier":
                        local_name = _ts_text(alias, content)
                        if module == "axios":
                            axios_names.add(local_name)
                        elif module in {
                            "express",
                            "fastify",
                            "koa",
                            "@koa/router",
                            "koa-router",
                            "hono",
                        }:
                            ts_router_ns.add(local_name)
                            ts_router_factories.add(local_name)
                        elif (
                            target_file
                            and exported_clients
                            and (target_file, "default") in exported_clients
                        ):
                            kind, pref, orig = exported_clients[target_file, "default"]
                            if kind == "axios":
                                axios_instances[local_name] = (pref, orig)
                            else:
                                openapi_clients.add(local_name)
                        elif (
                            target_file
                            and exported_url_consts
                            and (target_file, "default") in exported_url_consts
                        ):
                            const_urls[local_name] = exported_url_consts[target_file, "default"]
                        if (
                            target_file
                            and exported_url_objects
                            and (target_file, "default") in exported_url_objects
                        ):
                            ns_url_consts[local_name] = exported_url_objects[target_file, "default"]
                        if (
                            target_file
                            and exported_url_obj_fns
                            and (target_file, "default") in exported_url_obj_fns
                        ):
                            ns_url_fns[local_name] = exported_url_obj_fns[target_file, "default"]
                        if (
                            target_file
                            and exported_fetch_wrappers
                            and (target_file, "default") in exported_fetch_wrappers
                        ):
                            fetch_wrappers[local_name] = exported_fetch_wrappers[
                                target_file, "default"
                            ]
                    elif alias.type == "namespace_import":
                        for name in alias.named_children:
                            if name.type == "identifier":
                                ns_name = _ts_text(name, content)
                                if module == "axios":
                                    axios_names.add(ns_name)
                                elif target_file and exported_url_consts:
                                    ns_map = {
                                        k: v
                                        for (tf, k), v in exported_url_consts.items()
                                        if tf == target_file and k != "default"
                                    }
                                    if ns_map:
                                        ns_url_consts[ns_name] = ns_map
                    elif alias.type == "named_imports":
                        for spec in alias.named_children:
                            orig = spec.child_by_field_name("name")
                            bound = spec.child_by_field_name("alias") or orig
                            if not orig or not bound:
                                continue
                            orig_name, bound_name = (
                                _ts_text(orig, content),
                                _ts_text(bound, content),
                            )
                            if orig_name == "createClient":
                                client_factories.add(bound_name)
                            elif module in {
                                "express",
                                "fastify",
                                "koa",
                                "@koa/router",
                                "koa-router",
                                "hono",
                            } and orig_name in {"Router", "Hono", "fastify", "express"}:
                                ts_router_factories.add(bound_name)
                            elif (
                                target_file
                                and exported_clients
                                and (target_file, orig_name) in exported_clients
                            ):
                                kind, pref, orig_url = exported_clients[target_file, orig_name]
                                if kind == "axios":
                                    axios_instances[bound_name] = (pref, orig_url)
                                else:
                                    openapi_clients.add(bound_name)
                            elif (
                                target_file
                                and exported_url_consts
                                and (target_file, orig_name) in exported_url_consts
                            ):
                                const_urls[bound_name] = exported_url_consts[target_file, orig_name]
                            if (
                                target_file
                                and exported_url_objects
                                and (target_file, orig_name) in exported_url_objects
                            ):
                                ns_url_consts[bound_name] = exported_url_objects[
                                    target_file, orig_name
                                ]
                            if (
                                target_file
                                and exported_url_obj_fns
                                and (target_file, orig_name) in exported_url_obj_fns
                            ):
                                ns_url_fns[bound_name] = exported_url_obj_fns[
                                    target_file, orig_name
                                ]
                            if (
                                target_file
                                and exported_fetch_wrappers
                                and (target_file, orig_name) in exported_fetch_wrappers
                            ):
                                fetch_wrappers[bound_name] = exported_fetch_wrappers[
                                    target_file, orig_name
                                ]
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier" and value is not None:
                ident = _ts_text(name, content)
                parent_text = _ts_text(node.parent, content).lstrip() if node.parent else ""
                if parent_text.startswith("const ") and ident not in reassigned:
                    maybe_url = _ts_url(
                        value, content, const_urls, ns_url_consts, url_fns, ns_url_fns
                    )
                    if maybe_url and _http_path(maybe_url):
                        const_urls[ident] = maybe_url
                    else:
                        obj_vals, obj_fns = _ts_extract_url_object(
                            value, content, const_urls, ns_url_consts, url_fns, ns_url_fns
                        )
                        if obj_vals:
                            ns_url_consts[ident] = obj_vals
                        if obj_fns:
                            ns_url_fns[ident] = obj_fns
                unwrapped_val = _ts_unwrap_expr(value)
                if unwrapped_val is not None and unwrapped_val.type in {
                    "arrow_function",
                    "function_expression",
                }:
                    local_fn_nodes.append((ident, unwrapped_val))
                    ret_expr = _ts_fn_return_expr(unwrapped_val)
                    if ret_expr is not None:
                        u_ret = _ts_url(
                            ret_expr, content, const_urls, ns_url_consts, url_fns, ns_url_fns
                        )
                        if u_ret and _http_path(u_ret):
                            url_fns[ident] = u_ret
                if value.type == "call_expression":
                    function = value.child_by_field_name("function")
                    arguments = value.child_by_field_name("arguments")
                    args = arguments.named_children if arguments else []
                    fn_name = _ts_text(function, content)
                    if fn_name == "require" and args and _ts_string(args[0], content) == "axios":
                        axios_names.add(ident)
                    elif function is not None and function.type == "member_expression":
                        obj = _ts_text(function.child_by_field_name("object"), content)
                        prop = _ts_text(function.child_by_field_name("property"), content)
                        if obj in axios_names and prop == "create":
                            axios_instances[ident] = _axios_instance_base(
                                args[0] if args else None, content
                            )
                    elif fn_name in client_factories or fn_name == "createClient":
                        openapi_clients.add(ident)
                    elif fn_name in ts_router_factories or (
                        function is not None
                        and function.type == "member_expression"
                        and _ts_text(function.child_by_field_name("object"), content)
                        in ts_router_ns
                        and _ts_text(function.child_by_field_name("property"), content) == "Router"
                    ):
                        ts_routers.add(ident)
                elif value.type == "new_expression":
                    ctor = value.child_by_field_name("constructor")
                    if ctor is not None and _ts_text(ctor, content) in ts_router_factories:
                        ts_routers.add(ident)
        elif node.type == "function_declaration":
            fn_name_node = node.child_by_field_name("name")
            if fn_name_node is not None:
                fn_ident = _ts_text(fn_name_node, content)
                local_fn_nodes.append((fn_ident, node))
                ret_expr = _ts_fn_return_expr(node)
                if ret_expr is not None:
                    u_ret = _ts_url(
                        ret_expr, content, const_urls, ns_url_consts, url_fns, ns_url_fns
                    )
                    if u_ret and _http_path(u_ret):
                        url_fns[fn_ident] = u_ret
        elif node.type == "method_definition":
            mn = node.child_by_field_name("name")
            if mn is not None:
                m_ident = _ts_text(mn, content)
                if m_ident and method_counts.get(m_ident) == 1:
                    local_fn_nodes.append((f"this.{m_ident}", node))
        elif node.type == "type_alias_declaration":
            tname = node.child_by_field_name("name")
            tval = node.child_by_field_name("value")
            if tname is not None and tval is not None:
                vals = _ts_literal_union_strings(tval, content, type_aliases)
                if vals and 1 <= len(vals) <= 8 and all(v and "/" not in v for v in vals):
                    type_aliases[_ts_text(tname, content)] = vals
    for _ in range(3):
        added_wrapper = False
        for fn_ident, fn_node in local_fn_nodes:
            if fn_ident in fetch_wrappers:
                continue
            detected = _ts_detect_wrapper(fn_node, content, fetch_wrappers)
            if detected is not None:
                fetch_wrappers[fn_ident] = detected
                added_wrapper = True
        if not added_wrapper:
            break
    for node in nodes:
        line, end = node.start_point.row + 1, node.end_point.row + 1
        if node.type in {
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "method_definition",
            "interface_declaration",
            "type_alias_declaration",
        }:
            name = _ts_text(node.child_by_field_name("name"), content)
            if name:
                kind = "class" if node.type == "class_declaration" else "function"
                if node.type in {"interface_declaration", "type_alias_declaration"}:
                    kind = "type"
                _symbol(graph, file, name, kind, line, end)
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            if name and name.type == "identifier" and value is not None:
                if value.type in {"arrow_function", "function_expression", "generator_function"}:
                    _symbol(graph, file, _ts_text(name, content), "function", line, end)
                elif (
                    value.type == "call_expression"
                    and node.parent is not None
                    and node.parent.parent is not None
                    and node.parent.parent.type == "export_statement"
                ):
                    fn_txt = _ts_text(value.child_by_field_name("function"), content)
                    if fn_txt not in {"require", "import", "createClient"} and not fn_txt.endswith(
                        ".create"
                    ):
                        _symbol(graph, file, _ts_text(name, content), "function", line, end)
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (
                left is not None
                and left.type == "member_expression"
                and right is not None
                and right.type in {"arrow_function", "function_expression", "generator_function"}
            ):
                obj_txt = _ts_text(left.child_by_field_name("object"), content)
                prop_node = left.child_by_field_name("property")
                prop_txt = (
                    _ts_text(prop_node, content)
                    if prop_node is not None and prop_node.type == "property_identifier"
                    else ""
                )
                if prop_txt and not (obj_txt == "module" and prop_txt == "exports"):
                    _symbol(graph, file, prop_txt, "function", line, end)
        elif node.type == "pair":
            k_node = node.child_by_field_name("key")
            v_node = node.child_by_field_name("value")
            if (
                k_node is not None
                and k_node.type in {"property_identifier", "identifier"}
                and v_node is not None
                and v_node.type in {"arrow_function", "function_expression", "generator_function"}
            ):
                k_txt = _ts_text(k_node, content)
                if k_txt:
                    _symbol(graph, file, k_txt, "function", line, end)
        if node.type == "export_statement":
            module = _ts_string(node.child_by_field_name("source"), content)
            if module:
                imports.append(_Import(file, module, line))
        if node.type in {"member_expression", "subscript_expression"}:
            receiver = _ts_text(node.child_by_field_name("object"), content)
            if receiver in {"process.env", "import.meta.env"}:
                if node.type == "member_expression":
                    key = _ts_text(node.child_by_field_name("property"), content)
                else:
                    key = _ts_string(node.child_by_field_name("index"), content)
                if key and _ts_env_read(node, content):
                    cur = node
                    parent = cur.parent
                    while parent is not None and parent.type == "parenthesized_expression":
                        cur, parent = parent, parent.parent
                    has_default = False
                    if parent is not None and parent.type == "binary_expression":
                        op = parent.child_by_field_name("operator")
                        left = parent.child_by_field_name("left")
                        if (
                            op is not None
                            and left is not None
                            and left.id == cur.id
                            and _ts_text(op, content) in {"||", "??"}
                        ):
                            has_default = True
                    _add_env(graph, file, key, line, has_default=has_default)
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is not None and function.type == "await_expression" and function.named_children:
            function = function.named_children[0]
        arguments = node.child_by_field_name("arguments")
        args = arguments.named_children if arguments else []
        function_name = _ts_text(function, content)
        if function_name in {"require", "import"} and args:
            module = _ts_string(args[0], content)
            if module:
                imports.append(_Import(file, module, line))
        method, url, url_node, config, check_axios_config = None, None, None, None, False
        instance_prefix, instance_origin = "", None
        if function_name == "fetch" and args:
            url_node = args[0]
            url = _ts_url(url_node, content, const_urls, ns_url_consts, url_fns, ns_url_fns)
            config = args[1] if len(args) > 1 else None
            declared, known = _ts_option(config, "method", content)
            method = (
                (_ts_string(declared, content) or "") if declared else "GET" if known else ""
            ).upper()
        elif function_name in fetch_wrappers and function_name != "fetch" and args:
            wrapper = fetch_wrappers[function_name]
            if len(args) > wrapper.url_param:
                url_node = args[wrapper.url_param]
                url = _ts_url(
                    url_node,
                    content,
                    const_urls,
                    ns_url_consts,
                    url_fns,
                    ns_url_fns,
                )
                if wrapper.fixed_method is not None:
                    method = wrapper.fixed_method
                elif wrapper.method_param is not None and len(args) > wrapper.method_param:
                    method = (_ts_string(args[wrapper.method_param], content) or "").upper()
                elif wrapper.options_param is not None:
                    config = (
                        args[wrapper.options_param] if len(args) > wrapper.options_param else None
                    )
                    declared, known = _ts_option(config, "method", content)
                    method = (
                        (_ts_string(declared, content) or "")
                        if declared
                        else "GET"
                        if known
                        else ""
                    ).upper()
        elif function_name in {"useSWR", "useSWRImmutable"} and len(args) >= 2:
            fetcher_name = _ts_text(_ts_unwrap_expr(args[1]), content)
            fetcher_wrapper = fetch_wrappers.get(fetcher_name)
            if fetcher_wrapper is not None and fetcher_wrapper.fixed_method == "GET":
                url = _ts_url(args[0], content, const_urls, ns_url_consts, url_fns, ns_url_fns)
                if url:
                    method = "GET"
        elif (function_name == "__request" or function_name.endswith(".__request")) and len(
            args
        ) >= 2:
            declared_method = _ts_literal_pair(args[1], "method", content)
            declared_url = _ts_literal_pair(args[1], "url", content, const_urls, ns_url_consts)
            method = (declared_method or "").upper()
            url = declared_url
        elif (function_name in axios_names or function_name in axios_instances) and args:
            check_axios_config = True
            if function_name in axios_instances:
                instance_prefix, instance_origin = axios_instances[function_name]
            url = _ts_url(args[0], content, const_urls, ns_url_consts)
            config = (args[1] if len(args) > 1 else None) if url else args[0]
            if not url:
                declared_url, known = _ts_option(config, "url", content)
                url = _ts_url(declared_url, content, const_urls, ns_url_consts) if known else None
            declared, known = _ts_option(config, "method", content)
            method = (
                (_ts_string(declared, content) or "") if declared else "GET" if known else ""
            ).upper()
        elif function is not None and function.type == "member_expression":
            receiver = _unwrap_client_receiver(function.child_by_field_name("object"), content)
            raw_prop = _ts_text(function.child_by_field_name("property"), content)
            verb = raw_prop.upper()
            if (receiver in axios_names or receiver in axios_instances) and args:
                check_axios_config = True
                if receiver in axios_instances:
                    instance_prefix, instance_origin = axios_instances[receiver]
                if verb in METHODS:
                    method, url = verb, _ts_url(args[0], content, const_urls, ns_url_consts)
                    config_index = 2 if verb in {"POST", "PUT", "PATCH"} else 1
                    config = args[config_index] if len(args) > config_index else None
                elif verb == "REQUEST":
                    config = args[0]
                    declared_url, known = _ts_option(config, "url", content)
                    url = (
                        _ts_url(declared_url, content, const_urls, ns_url_consts) if known else None
                    )
                    declared, known = _ts_option(config, "method", content)
                    method = (
                        (_ts_string(declared, content) or "")
                        if declared
                        else "GET"
                        if known
                        else ""
                    ).upper()
            elif receiver in openapi_clients and args and verb in METHODS:
                method = verb
                url = (
                    _ts_literal_pair(args[0], "url", content, const_urls, ns_url_consts)
                    if args[0].type == "object"
                    else _ts_url(args[0], content, const_urls, ns_url_consts)
                )
            elif (
                raw_prop in METHODS
                and args
                and not any(a.type in {"arrow_function", "function_expression"} for a in args[1:])
            ):
                cand_url = (
                    _ts_literal_pair(args[0], "url", content, const_urls, ns_url_consts)
                    if args[0].type == "object"
                    else _ts_url(args[0], content, const_urls, ns_url_consts)
                )
                if cand_url and cand_url.startswith(("/", "http://", "https://")):
                    method, url = verb, cand_url
            elif (
                raw_prop == "request"
                and args
                and args[0].type == "object"
                and receiver not in axios_names
                and receiver not in axios_instances
            ):
                req_method = (_ts_literal_pair(args[0], "method", content) or "").upper()
                req_url = _ts_literal_pair(args[0], "url", content, const_urls, ns_url_consts)
                if (
                    req_method in METHODS
                    and req_url
                    and req_url.startswith(("/", "http://", "https://"))
                ):
                    method, url = req_method, req_url
            elif (
                (receiver in ts_routers or receiver in {"app", "router", "server", "fastify"})
                and receiver not in axios_names
                and receiver not in axios_instances
                and receiver not in openapi_clients
                and len(args) >= 2
                and verb in METHODS
                and (
                    any(_ts_looks_like_route_handler(a) for a in args[1:])
                    or (receiver in ts_routers and not any(a.type == "object" for a in args[1:]))
                )
            ):
                if rpath := _http_path(
                    _ts_url(args[0], content, const_urls, ns_url_consts, url_fns, ns_url_fns)
                ):
                    routes.append(_Route(file, verb, rpath, line, True))
                    continue
        if check_axios_config and method in METHODS and url:
            base_url, known = _ts_option(config, "baseURL", content)
            if base_url is not None or not known:
                graph.warnings.append(f"Unresolved axios baseURL/options: {file}:{line}")
                continue
        candidate_urls: list[str] = []
        if method in METHODS and url:
            if url_node is not None:
                param_unions = _ts_enclosing_param_unions(node, content, type_aliases)
                candidate_urls = _ts_expand_urls(
                    url_node,
                    content,
                    const_urls,
                    ns_url_consts,
                    url_fns,
                    ns_url_fns,
                    param_unions,
                )
            if not candidate_urls:
                candidate_urls = [url]
        for cand_u in candidate_urls:
            if instance_prefix and cand_u.startswith("/"):
                cand_u = instance_prefix + cand_u
            path = _http_path(cand_u)
            origin = _http_origin(cand_u) if cand_u else None
            if origin is None and instance_origin is not None:
                origin = instance_origin
            if method in METHODS and path:
                routes.append(_Route(file, method, path, line, False, origin))


def _python_roots_and_src_dirs(sources: dict[str, str]) -> tuple[list[str], set[str]]:
    global _PY_ROOTS_CACHE
    cache_id = id(sources)
    if _PY_ROOTS_CACHE is not None and _PY_ROOTS_CACHE[0] == cache_id:
        return _PY_ROOTS_CACHE[1], _PY_ROOTS_CACHE[2]
    src_dirs: set[str] = set()
    for file in sources:
        d = posixpath.dirname(file)
        while d and d not in src_dirs:
            src_dirs.add(d)
            d = posixpath.dirname(d)
    roots: set[str] = set()
    markers = {"pyproject.toml", "uv.lock", "setup.py", "setup.cfg", "Pipfile"}
    for file in sources:
        name = posixpath.basename(file)
        if name in markers or (name.startswith("requirements") and name.endswith(".txt")):
            directory = posixpath.dirname(file)
            if directory and f"{directory}/__init__.py" not in sources:
                roots.add(directory)
                if f"{directory}/src" in src_dirs:
                    roots.add(f"{directory}/src")
    sorted_roots = sorted(roots)
    _PY_ROOTS_CACHE = (cache_id, sorted_roots, src_dirs)
    return sorted_roots, src_dirs


def _resolve_python(reference: _Import, sources: dict[str, str]) -> tuple[list[str], bool]:
    """Resolve each imported module independently and retain package initializers."""
    parent = posixpath.dirname(reference.file)
    fallback_roots: list[str] = []
    if reference.level:
        parent_depth = len(parent.split("/")) if parent else 0
        if reference.level - 1 > parent_depth:
            return [], False
        for _ in range(reference.level - 1):
            parent = posixpath.dirname(parent)
        base = posixpath.join(parent, reference.module.replace(".", "/"))
        prefixes = [""]
    else:
        base = reference.module.replace(".", "/")
        # Both roots are candidates; an unknown runtime sys.path must not pick one.
        prefixes = ["", "src"]
        parts = parent.split("/") if parent else []
        for index, part in enumerate(parts):
            if part == "src":
                if index > 0:
                    prefixes.append("/".join(parts[:index]))
                prefixes.append("/".join(parts[: index + 1]))
        service_roots, src_dirs = _python_roots_and_src_dirs(sources)
        for depth in range(1, len(parts) + 1):
            ancestor = "/".join(parts[:depth])
            if f"{ancestor}/__init__.py" not in sources:
                prefixes.append(ancestor)
                if f"{ancestor}/src" in src_dirs:
                    prefixes.append(f"{ancestor}/src")
        prefixes = list(dict.fromkeys(prefixes))
        fallback_roots = [r for r in service_roots if r not in prefixes]

    def candidates(module: str, search_roots: list[str]) -> list[tuple[str, str]]:
        matches = {}
        for prefix in search_roots:
            path = posixpath.normpath(posixpath.join(prefix, module))
            for candidate in (path + ".py", posixpath.join(path, "__init__.py")):
                candidate = posixpath.normpath(candidate)
                if candidate in sources:
                    matches[candidate] = prefix
        return sorted(matches.items())

    active_prefixes = prefixes
    base_matches = candidates(base, active_prefixes)
    if not base_matches and fallback_roots:
        base_matches = candidates(base, fallback_roots)
        if base_matches:
            active_prefixes = fallback_roots
    if len(base_matches) > 1:
        return [], True
    resolved = list(base_matches)
    # Named imports can be attributes of the base module or child modules of a
    # package. In both cases importing the base executes its initialization.
    if not base_matches or posixpath.basename(base_matches[0][0]) == "__init__.py":
        roots = [base_matches[0][1]] if base_matches else active_prefixes
        for name in reference.names:
            if name == "*":
                continue
            children = candidates(posixpath.join(base, name), roots)
            if not children and not base_matches and fallback_roots and roots is active_prefixes:
                children = candidates(posixpath.join(base, name), fallback_roots)
            if len(children) > 1:
                return [], True
            resolved.extend(children)
    targets = set()
    for path, prefix in resolved:
        targets.add(path)
        relative = path[len(prefix) + 1 :] if prefix else path
        directories = relative.split("/")[:-1]
        for depth in range(1, len(directories) + 1):
            initializer = posixpath.join(prefix, *directories[:depth], "__init__.py")
            if initializer in sources:
                targets.add(initializer)
    return sorted(targets), False


def _probe_js_base(base: str, sources: dict[str, str]) -> list[str]:
    if base == ".." or base.startswith("../"):
        return []
    if base in sources:
        return [base]
    # TypeScript commonly imports its eventual emitted .js filename.
    if Path(base).suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        base = str(Path(base).with_suffix(""))
    direct = sorted({base + suffix for suffix in sorted(JS_SUFFIXES) if (base + suffix) in sources})
    if direct:
        return direct
    return sorted(
        {
            posixpath.join(base, "index" + suffix)
            for suffix in sorted(JS_SUFFIXES)
            if posixpath.join(base, "index" + suffix) in sources
        }
    )


def _rewrite_built_js_rel(rel: str) -> list[str]:
    clean = rel.lstrip("./")
    variants = [clean]
    for built_pref in ("dist/", "build/", "es/", "esm/", "cjs/", "lib/"):
        if clean.startswith(built_pref):
            tail = clean[len(built_pref) :]
            for src_pref in ("src/", "lib/", ""):
                cand = src_pref + tail
                if cand not in variants:
                    variants.append(cand)
    if clean.endswith((".d.ts", ".d.mts", ".d.cts")):
        stem = re.sub(r"\.d\.[mc]?ts$", "", clean)
        if stem not in variants:
            variants.append(stem)
    return variants


def _resolve_js(
    reference: _Import,
    sources: dict[str, str],
    tsconfigs: list[tuple[str, str, dict[str, list[str]]]] | None = None,
    workspace_pkgs: dict[str, tuple[str, dict[str, list[str]], list[str]]] | None = None,
) -> list[str]:
    if reference.module.startswith("."):
        base = posixpath.normpath(
            posixpath.join(posixpath.dirname(reference.file), reference.module)
        )
        return _probe_js_base(base, sources)
    configs = _tsconfig_paths(sources) if tsconfigs is None else tsconfigs
    for scope, base_dir, mappings in configs:
        if scope and not reference.file.startswith(scope + "/"):
            continue
        matched_targets: set[str] = set()
        for pattern, targets in mappings.items():
            if pattern.endswith("/*") and reference.module.startswith(pattern[:-1]):
                tail = reference.module[len(pattern) - 1 :]
                for target in targets:
                    mapped = (
                        (target[:-1] + tail)
                        if target.endswith("/*")
                        else posixpath.join(target, tail)
                    )
                    candidate_base = posixpath.normpath(posixpath.join(base_dir, mapped))
                    matched_targets.update(_probe_js_base(candidate_base, sources))
            elif pattern == reference.module:
                for target in targets:
                    candidate_base = posixpath.normpath(posixpath.join(base_dir, target))
                    matched_targets.update(_probe_js_base(candidate_base, sources))
        if matched_targets:
            return sorted(matched_targets)
        break

    ws_pkgs = _workspace_js_packages(sources) if workspace_pkgs is None else workspace_pkgs
    if ws_pkgs:
        matched_pkg = None
        for pkg_name in sorted(ws_pkgs, key=len, reverse=True):
            if reference.module == pkg_name or reference.module.startswith(pkg_name + "/"):
                matched_pkg = pkg_name
                break
        if matched_pkg is not None:
            pkg_dir, exports_map, entries = ws_pkgs[matched_pkg]
            sub = reference.module[len(matched_pkg) :].lstrip("/")
            rel_cands: list[str] = []
            exp_key = "." if not sub else f"./{sub}"
            for raw_t in exports_map.get(exp_key, ()):
                rel_cands.extend(_rewrite_built_js_rel(raw_t))
            for pat, raw_targets in exports_map.items():
                if pat.endswith("/*") and exp_key.startswith(pat[:-1]):
                    tail = exp_key[len(pat) - 1 :]
                    for rt in raw_targets:
                        expanded = (
                            (rt[:-1] + tail) if rt.endswith("/*") else posixpath.join(rt, tail)
                        )
                        rel_cands.extend(_rewrite_built_js_rel(expanded))
            if not sub:
                for ent in entries:
                    rel_cands.extend(_rewrite_built_js_rel(ent))
                rel_cands.extend(["src/index", "lib/index", "index"])
            else:
                rel_cands.extend([sub, posixpath.join("src", sub), posixpath.join("lib", sub)])
            for rc in dict.fromkeys(rel_cands):
                probe_base = (
                    posixpath.normpath(posixpath.join(pkg_dir, rc))
                    if pkg_dir
                    else posixpath.normpath(rc)
                )
                hits = _probe_js_base(probe_base, sources)
                if len(hits) == 1:
                    return hits
                if hits:
                    return hits
    return []


_GO_MOD_RE = re.compile(r"^\s*module\s+(\S+)", re.M)
_GO_IMP_BLOCK_RE = re.compile(r"\bimport\s*\(([\s\S]*?)\)")
_GO_IMP_SINGLE_RE = re.compile(r'^\s*import\s+(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"', re.M)
_GO_IMP_SPEC_RE = re.compile(r'^\s*(?:([A-Za-z_]\w*|\.)\s+)?"([^"]+)"', re.M)
_GO_QUAL_REF_RE = re.compile(r"(?<!\.)\b([A-Za-z_]\w*)\.([A-Z]\w*)\b")
_GO_UNQUAL_CALL_RE = re.compile(r"(?<!\bfunc\s)(?<!\.)\b([A-Za-z_]\w*)\s*\(")
_GO_BUILTINS = {
    "append",
    "cap",
    "clear",
    "close",
    "complex",
    "copy",
    "delete",
    "for",
    "if",
    "imag",
    "len",
    "make",
    "max",
    "min",
    "new",
    "panic",
    "print",
    "println",
    "real",
    "recover",
    "return",
    "switch",
}


def _link_go(graph: Graph, sources: dict[str, str]) -> None:
    go_files = [f for f in sources if f.endswith(".go") and not f.endswith((".pb.go",))]
    if not go_files:
        return
    go_mods: list[tuple[str, str]] = []
    for mf, msrc in sources.items():
        if mf == "go.mod" or mf.endswith("/go.mod"):
            mm = _GO_MOD_RE.search(msrc)
            if mm:
                go_mods.append((mm.group(1).rstrip("/"), posixpath.dirname(mf)))
    go_mods.sort(key=lambda item: (-len(item[0]), item[0]))
    dir_symbols: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    file_spans: dict[str, list[tuple[int, int, str, str]]] = defaultdict(list)
    dir_impl_files: dict[str, list[str]] = defaultdict(list)
    for f in go_files:
        if not f.endswith("_test.go"):
            dir_impl_files[posixpath.dirname(f)].append(f)
    for node in graph.nodes.values():
        if node.label != "Symbol":
            continue
        fp = str(node.properties.get("file") or node.properties.get("path") or "")
        if not fp.endswith(".go") or fp.endswith(".pb.go"):
            continue
        nm = node.properties.get("name", "")
        sl = int(node.properties.get("start_line", 1))
        el = int(node.properties.get("end_line", sl))
        file_spans[fp].append((sl, el, node.id, nm))
        if not fp.endswith("_test.go"):
            dir_symbols[posixpath.dirname(fp), nm].append((node.id, fp))

    for file in go_files:
        src = sources[file]
        cleaned = _strip_comments_keep_strings(src, c_style=True)
        nl_offsets = [m.start() for m in re.finditer(r"\n", cleaned)]
        cur_dir = posixpath.dirname(file)
        spans = file_spans.get(file, ())

        def line_no(pos: int, offsets: list[int] = nl_offsets) -> int:
            lo, hi = 0, len(offsets)
            while lo < hi:
                mid = (lo + hi) // 2
                if offsets[mid] < pos:
                    lo = mid + 1
                else:
                    hi = mid
            return lo + 1

        def owner_sym(ln: int, fspans: tuple | list = spans) -> tuple[str, str] | None:
            for sl, el, sid, snm in fspans:
                if sl <= ln <= el:
                    return sid, snm
            return None

        pkg_aliases: dict[str, str] = {}
        dot_dirs: list[str] = []
        if go_mods:
            raw_specs: list[tuple[str | None, str, int]] = []
            for m in _GO_IMP_SINGLE_RE.finditer(cleaned):
                raw_specs.append((m.group(1), m.group(2), line_no(m.start())))
            for bm in _GO_IMP_BLOCK_RE.finditer(cleaned):
                base_pos = bm.start(1)
                for sm in _GO_IMP_SPEC_RE.finditer(bm.group(1)):
                    raw_specs.append((sm.group(1), sm.group(2), line_no(base_pos + sm.start())))
            for alias, imp_path, imp_ln in raw_specs:
                matched_mod = next(
                    (
                        (mp, md)
                        for mp, md in go_mods
                        if imp_path == mp or imp_path.startswith(mp + "/")
                    ),
                    None,
                )
                if matched_mod is None:
                    continue
                mp, md = matched_mod
                rel_sub = imp_path[len(mp) :].strip("/")
                raw_dir = posixpath.join(md, rel_sub) if (md and rel_sub) else (md or rel_sub)
                sub_dir = "" if raw_dir == "." else posixpath.normpath(raw_dir)
                if sub_dir not in dir_impl_files:
                    continue
                if alias == ".":
                    dot_dirs.append(sub_dir)
                else:
                    eff_alias = alias or posixpath.basename(sub_dir)
                    pkg_aliases[eff_alias] = sub_dir
                # Link package entry file if unambiguous (<=2 impl files or <pkg>.go exists)
                impls = dir_impl_files[sub_dir]
                pkg_file = f"{sub_dir}/{posixpath.basename(sub_dir)}.go" if sub_dir else ""
                targets = [pkg_file] if pkg_file in impls else (impls if len(impls) <= 2 else [])
                for tf in targets:
                    if tf != file:
                        props = dict(file=file, line=imp_ln, evidence=f"imports {imp_path}")
                        graph.add_edge(f"File:{file}", "IMPORTS", f"File:{tf}", **props)
                        graph.add_edge(
                            f"File:{file}", "DEPENDS_ON", f"File:{tf}", kind="import", **props
                        )

        seen_call_pairs: set[tuple[str, str]] = set()
        if pkg_aliases:
            for m in _GO_QUAL_REF_RE.finditer(cleaned):
                pkg_a, sym_nm = m.group(1), m.group(2)
                t_dir = pkg_aliases.get(pkg_a)
                if t_dir is None:
                    continue
                cands = dir_symbols.get((t_dir, sym_nm))
                if not cands or len(cands) > 2:
                    continue
                ln = line_no(m.start())
                own = owner_sym(ln)
                for tid, tf in cands:
                    if tf == file or (file, tid) in seen_call_pairs:
                        continue
                    seen_call_pairs.add((file, tid))
                    if own:
                        graph.add_edge(
                            own[0],
                            "CALLS",
                            tid,
                            file=file,
                            line=ln,
                            evidence=f"{own[1]} calls {sym_nm}",
                            resolution="go-package-symbol",
                            confidence="static",
                        )
                    graph.add_edge(
                        f"File:{file}",
                        "DEPENDS_ON",
                        f"File:{tf}",
                        kind="call",
                        file=file,
                        line=ln,
                        evidence=f"calls {pkg_a}.{sym_nm}",
                        resolution="go-package-symbol",
                        confidence="static",
                    )

        search_dirs = [cur_dir, *dot_dirs]
        for m in _GO_UNQUAL_CALL_RE.finditer(cleaned):
            sym_nm = m.group(1)
            if sym_nm in _GO_BUILTINS:
                continue
            for s_dir in search_dirs:
                cands = dir_symbols.get((s_dir, sym_nm))
                if not cands or len(cands) > 2:
                    continue
                ln = line_no(m.start())
                own = owner_sym(ln)
                for tid, tf in cands:
                    if tf == file or (file, tid) in seen_call_pairs:
                        continue
                    seen_call_pairs.add((file, tid))
                    if own:
                        graph.add_edge(
                            own[0],
                            "CALLS",
                            tid,
                            file=file,
                            line=ln,
                            evidence=f"{own[1]} calls {sym_nm}",
                            resolution="go-local-symbol",
                            confidence="static",
                        )
                    graph.add_edge(
                        f"File:{file}",
                        "DEPENDS_ON",
                        f"File:{tf}",
                        kind="call",
                        file=file,
                        line=ln,
                        evidence=f"calls {sym_nm}",
                        resolution="go-local-symbol",
                        confidence="static",
                    )
                break


def _link(
    graph: Graph,
    sources: dict,
    imports: list[_Import],
    routes: list[_Route],
    tsconfigs: list | None = None,
    workspace_pkgs: dict | None = None,
    strip_prefixes: tuple[str, ...] = (),
) -> None:
    for reference in imports:
        if reference.file.endswith(".py"):
            matches, ambiguous = _resolve_python(reference, sources)
        else:
            matches = _resolve_js(reference, sources, tsconfigs, workspace_pkgs)
            ambiguous = len(matches) > 1
        if ambiguous:
            graph.warnings.append(
                f"Ambiguous local import: {reference.file}:{reference.line} ({reference.module})"
            )
            continue
        for match in matches:
            if match == reference.file:
                continue
            properties = dict(
                file=reference.file, line=reference.line, evidence=f"imports {reference.module}"
            )
            graph.add_edge(f"File:{reference.file}", "IMPORTS", f"File:{match}", **properties)
            graph.add_edge(
                f"File:{reference.file}", "DEPENDS_ON", f"File:{match}", kind="import", **properties
            )
    providers: dict[tuple[str, str], set[str]] = defaultdict(set)
    _link_go(graph, sources)
    canonical_providers: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for route in routes:
        if not route.provider:
            continue
        key = f"{route.method} {route.origin or ''}{route.path}"
        properties = dict(method=route.method, path=route.path, name=key)
        if route.origin:
            properties["origin"] = route.origin
        endpoint = graph.add_node("Endpoint", key, **properties)
        graph.add_edge(
            f"File:{route.file}",
            "EXPOSES_ROUTE",
            endpoint,
            file=route.file,
            line=route.line,
            evidence=key,
        )
        if not route.origin:
            providers[route.method, route.path].add(route.file)
            canonical_providers[route.method, _canonical_route_path(route.path)].append(
                (route.path, route.file)
            )
    for (method, path), files in sorted(providers.items()):
        if len(files) > 1:
            graph.add_node("Endpoint", f"{method} {path}", ambiguous=True)
            graph.warnings.append(
                f"Ambiguous HTTP provider: {method} {path} "
                f"({', '.join(sorted(files))}); no HTTP dependency inferred"
            )
    http_inferred = False
    for route in routes:
        if route.provider:
            continue
        target_path = route.path
        matched_files = set(providers.get((route.method, route.path), set()))
        if not route.origin and not matched_files:
            canon = canonical_providers.get((route.method, _canonical_route_path(route.path)), [])
            if not canon and strip_prefixes:
                for pref in strip_prefixes:
                    if route.path == pref or route.path.startswith(pref + "/"):
                        stripped = route.path[len(pref) :] or "/"
                        canon = canonical_providers.get(
                            (route.method, _canonical_route_path(stripped)), []
                        )
                        if canon:
                            break
            distinct_paths = {p for p, _ in canon}
            if len(distinct_paths) == 1:
                target_path = next(iter(distinct_paths))
            matched_files = {f for _, f in canon}
        key = f"{route.method} {route.origin or ''}{target_path}"
        properties = dict(method=route.method, path=target_path, name=key)
        if route.origin:
            properties["origin"] = route.origin
        endpoint = graph.add_node("Endpoint", key, **properties)
        graph.add_edge(
            f"File:{route.file}",
            "CALLS_ROUTE",
            endpoint,
            file=route.file,
            line=route.line,
            evidence=f"{route.method} {route.origin or ''}{route.path}",
        )
        if route.origin:
            graph.warnings.append(
                f"Unresolved HTTP origin: {route.file}:{route.line} "
                f"({route.method} {route.origin}{route.path}); no local dependency inferred"
            )
            continue
        if len(matched_files) == 1:
            provider = next(iter(matched_files))
            if provider != route.file:
                graph.add_edge(
                    f"File:{route.file}",
                    "DEPENDS_ON",
                    f"File:{provider}",
                    kind="http",
                    file=route.file,
                    line=route.line,
                    evidence=f"{route.method} {target_path}",
                    confidence="heuristic",
                    resolution="method-path",
                )
                http_inferred = True
    if http_inferred:
        graph.warnings.append(
            "HTTP dependencies match static method/path pairs; service origins are unverified"
        )
    declarations: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if edge.type == "DECLARES_ENV":
            declarations[edge.target].add(edge.source)
    env_inferred = False
    for edge in list(graph.edges):
        if edge.type == "READS_ENV":
            for provider in sorted(declarations[edge.target]):
                if provider != edge.source:
                    graph.add_edge(
                        edge.source,
                        "DEPENDS_ON",
                        provider,
                        kind="env",
                        confidence="heuristic",
                        resolution="env-key",
                        **edge.properties,
                    )
                    env_inferred = True
    if env_inferred:
        graph.warnings.append(
            "Environment dependencies match unscoped key names; service ownership is unverified"
        )


def index_repository(root: Path, *, _out_sources: dict[str, str] | None = None) -> Graph:
    """Index text files under root, leaving repository contents and code untouched."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")
    graph = Graph(
        metadata={"repository": root.name, "indexer": "blastradius", "version": __version__}
    )
    sources = _source_files(root, graph)
    if _out_sources is not None:
        _out_sources.update(sources)
    tsconfigs = _tsconfig_paths(sources)
    workspace_pkgs = _workspace_js_packages(sources)
    (
        exported_clients,
        exported_url_consts,
        exported_url_objects,
        exported_url_obj_fns,
        exported_fetch_wrappers,
    ) = _exported_ts_symbols(sources, tsconfigs, workspace_pkgs)
    exported_py_clients, exported_py_url_consts = _exported_py_symbols(sources)
    strip_prefixes = _proxy_strip_prefixes(sources)
    imports: list[_Import] = []
    routes: list[_Route] = []
    for file, source in sources.items():
        suffix = Path(file).suffix.lower()
        language = (
            "python"
            if suffix == ".py"
            else "dockerfile"
            if _is_dockerfile(file)
            else suffix.lstrip(".") or "text"
        )
        graph.add_node(
            "File", file, name=file, path=file, lang=language, loc=len(source.splitlines())
        )
    for file, source in sources.items():
        suffix = Path(file).suffix.lower()
        if _is_dotenv(file):
            for line, text in enumerate(source.splitlines(), 1):
                if match := DOTENV_KEY.match(text):
                    _add_env(graph, file, match.group(1), line, True)
        elif _is_dockerfile(file):
            _dockerfile_env(graph, file, source)
        elif suffix in {".yml", ".yaml"} and "compose" in Path(file).name.lower():
            _compose_env(graph, file, source)
        elif suffix in {".yml", ".yaml"}:
            _config_env(graph, file, source)
        elif suffix == ".py":
            _python(
                graph,
                file,
                source,
                imports,
                routes,
                sources=sources,
                exported_py_clients=exported_py_clients,
                exported_py_url_consts=exported_py_url_consts,
            )
        elif suffix in JS_SUFFIXES:
            _typescript(
                graph,
                file,
                source,
                imports,
                routes,
                sources=sources,
                tsconfigs=tsconfigs,
                exported_clients=exported_clients,
                exported_url_consts=exported_url_consts,
                exported_url_objects=exported_url_objects,
                exported_url_obj_fns=exported_url_obj_fns,
                exported_fetch_wrappers=exported_fetch_wrappers,
                workspace_pkgs=workspace_pkgs,
            )
        elif suffix in POLYGLOT_SUFFIXES:
            _polyglot(graph, file, source, routes)
    _link(
        graph,
        sources,
        imports,
        routes,
        tsconfigs=tsconfigs,
        workspace_pkgs=workspace_pkgs,
        strip_prefixes=strip_prefixes,
    )
    graph.warnings = sorted(set(graph.warnings))
    return graph
