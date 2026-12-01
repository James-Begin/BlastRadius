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
    if len(_TS_TREE_CACHE) >= 16384:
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
        for m in re.finditer(
            r'\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*"(/[^"\s]*)"',
            cleaned,
        ):
            add_route(m.group(1), m.group(2), line_at(m.start()), True)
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


def _add_env(graph: Graph, file: str, key: str, line: int, declaration: bool = False) -> None:
    if not ENV_KEY.fullmatch(key):
        return
    target = graph.add_node("EnvVar", key, name=key)
    relation = "DECLARES_ENV" if declaration else "READS_ENV"
    graph.add_edge(
        f"File:{file}",
        relation,
        target,
        file=file,
        line=line,
        evidence=f"{'declares' if declaration else 'reads'} environment key {key}",
    )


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


def _python(graph: Graph, file: str, source: str, imports: list, routes: list) -> None:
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
    has_self_client = False
    router_prefixes: dict[str, str | None] = {}
    assigned_names: set[str] = set()
    router_factories = {"APIRouter", "FastAPI", "Flask"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(_Import(file, alias.name, node.lineno))
                if alias.name == "os":
                    os_names.add(alias.asname or "os")
                if alias.name in {"requests", "httpx"}:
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
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned_names.update(target.id for target in targets if isinstance(target, ast.Name))
            if isinstance(value, ast.Call):
                function = _dotted(value.func)
                for target in targets:
                    if isinstance(target, ast.Name):
                        if (
                            function.endswith(
                                (".Client", ".AsyncClient", ".Session", ".TestClient")
                            )
                            and function.split(".")[0] in http_names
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
    if has_self_client:
        client_names.add("self.client")
    env_objects = {f"{name}.environ" for name in os_names} | environ_names
    env_getters = {f"{name}.getenv" for name in os_names} | getenv_names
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
                path = _literal(path_node)
                if path is None or not path.startswith("/"):
                    continue
                prefix = router_prefixes.get(receiver, "")
                if prefix is None:
                    graph.warnings.append(f"Unresolved route prefix: {file}:{decorator.lineno}")
                    continue
                path = prefix + path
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
                _add_env(graph, file, key, node.lineno)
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
            rpath = _literal(path_node)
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
        url = _literal(node.args[0] if node.args else keyword_url)
        if method == "REQUEST":
            keyword_method = next((k.value for k in node.keywords if k.arg == "method"), None)
            method = (_literal(node.args[0] if node.args else keyword_method) or "").upper()
            url = _literal(node.args[1] if len(node.args) >= 2 else keyword_url)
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


def _ts_url(node, content: bytes, const_urls: dict[str, str] | None = None) -> str | None:
    if node is None:
        return None
    if node.type == "identifier" and const_urls is not None:
        return const_urls.get(_ts_text(node, content))
    if node.type == "string":
        return _ts_string(node, content)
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
        if sub_idx == 0 and fragment == "" and after_sub.startswith("/"):
            # Leading base-URL expression (e.g. `${url()}/post_processing`)
            cursor = child.end_byte
            continue
        pieces.append("{param}")
        cursor = child.end_byte
    tail = content[cursor : node.end_byte - 1].decode("utf-8")
    if "\\" in tail:
        return None
    pieces.append(tail)
    return "".join(pieces)


def _ts_literal_pair(node, key: str, content: bytes) -> str | None:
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
            found = _ts_url(child.child_by_field_name("value"), content)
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
    entries: list[tuple[str, str, dict[str, list[str]]]] = []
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
            entries.append((scope, base_dir, merged_paths))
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


def _exported_ts_clients(
    sources: dict[str, str],
) -> dict[tuple[str, str], tuple[str, str, str | None]]:
    """Discover exported axios.create(...) and OpenAPI createClient(...) instances across files."""
    exported: dict[tuple[str, str], tuple[str, str, str | None]] = {}
    for file, source in sources.items():
        if Path(file).suffix.lower() not in JS_SUFFIXES:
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
        for node in nodes:
            if node.type == "import_statement":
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
                        exported[file, "default"] = local_clients[ident]
                elif child.type == "lexical_declaration":
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            nm = decl.child_by_field_name("name")
                            ident = _ts_text(nm, content) if nm else ""
                            if ident in local_clients:
                                exported[file, ident] = local_clients[ident]
                elif child.type == "export_clause":
                    for spec in child.named_children:
                        orig = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or orig
                        if orig and alias and _ts_text(orig, content) in local_clients:
                            exported[file, _ts_text(alias, content)] = local_clients[
                                _ts_text(orig, content)
                            ]
    return exported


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
                    elif alias.type == "namespace_import":
                        for name in alias.named_children:
                            if name.type == "identifier" and module == "axios":
                                axios_names.add(_ts_text(name, content))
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
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier" and value is not None:
                ident = _ts_text(name, content)
                parent_text = _ts_text(node.parent, content).lstrip() if node.parent else ""
                if parent_text.startswith("const ") and ident not in reassigned:
                    maybe_url = _ts_url(value, content, const_urls)
                    if maybe_url and _http_path(maybe_url):
                        const_urls[ident] = maybe_url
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
                    _add_env(graph, file, key, line)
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
        method, url, config, check_axios_config = None, None, None, False
        instance_prefix, instance_origin = "", None
        if function_name == "fetch" and args:
            url, method = _ts_url(args[0], content, const_urls), "GET"
            config = args[1] if len(args) > 1 else None
            declared, known = _ts_option(config, "method", content)
            method = (
                (_ts_string(declared, content) or "") if declared else "GET" if known else ""
            ).upper()
        elif (function_name == "__request" or function_name.endswith(".__request")) and len(
            args
        ) >= 2:
            declared_method = _ts_literal_pair(args[1], "method", content)
            declared_url = _ts_literal_pair(args[1], "url", content)
            method = (declared_method or "").upper()
            url = declared_url
        elif (function_name in axios_names or function_name in axios_instances) and args:
            check_axios_config = True
            if function_name in axios_instances:
                instance_prefix, instance_origin = axios_instances[function_name]
            url = _ts_url(args[0], content, const_urls)
            config = (args[1] if len(args) > 1 else None) if url else args[0]
            if not url:
                declared_url, known = _ts_option(config, "url", content)
                url = _ts_url(declared_url, content, const_urls) if known else None
            declared, known = _ts_option(config, "method", content)
            method = (
                (_ts_string(declared, content) or "") if declared else "GET" if known else ""
            ).upper()
        elif function is not None and function.type == "member_expression":
            receiver = _unwrap_client_receiver(function.child_by_field_name("object"), content)
            verb = _ts_text(function.child_by_field_name("property"), content).upper()
            if (receiver in axios_names or receiver in axios_instances) and args:
                check_axios_config = True
                if receiver in axios_instances:
                    instance_prefix, instance_origin = axios_instances[receiver]
                if verb in METHODS:
                    method, url = verb, _ts_url(args[0], content, const_urls)
                    config_index = 2 if verb in {"POST", "PUT", "PATCH"} else 1
                    config = args[config_index] if len(args) > config_index else None
                elif verb == "REQUEST":
                    config = args[0]
                    declared_url, known = _ts_option(config, "url", content)
                    url = _ts_url(declared_url, content, const_urls) if known else None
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
                    _ts_literal_pair(args[0], "url", content)
                    if args[0].type == "object"
                    else _ts_url(args[0], content, const_urls)
                )
            elif (
                receiver in {"app", "router", "server", "fastify"}
                and len(args) >= 2
                and verb in METHODS
                and any(a.type in {"arrow_function", "function_expression"} for a in args[1:])
            ):
                if rpath := _http_path(_ts_url(args[0], content, const_urls)):
                    routes.append(_Route(file, verb, rpath, line, True))
                    continue
        if check_axios_config and method in METHODS and url:
            base_url, known = _ts_option(config, "baseURL", content)
            if base_url is not None or not known:
                graph.warnings.append(f"Unresolved axios baseURL/options: {file}:{line}")
                continue
        if url and instance_prefix and url.startswith("/"):
            url = instance_prefix + url
        path = _http_path(url)
        origin = _http_origin(url) if url else None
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
_GO_QUAL_REF_RE = re.compile(r"\b([A-Za-z_]\w*)\.([A-Z]\w*)\b")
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
    exported_clients = _exported_ts_clients(sources)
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
        elif suffix == ".py":
            _python(graph, file, source, imports, routes)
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
                workspace_pkgs=workspace_pkgs,
            )
        elif suffix in POLYGLOT_SUFFIXES:
            _polyglot(graph, file, source, routes)
    _link(graph, sources, imports, routes, tsconfigs=tsconfigs, workspace_pkgs=workspace_pkgs)
    graph.warnings = sorted(set(graph.warnings))
    return graph
