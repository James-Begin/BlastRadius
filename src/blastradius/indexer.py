"""Deterministic, conservative source indexing without executing repository code.

Only static HTTP URLs are linked. Environment values and source bodies are never
copied into the graph. Derived DEPENDS_ON edges point from consumer to provider.
"""

from __future__ import annotations

import ast
import os
import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import pathspec
import yaml
from tree_sitter_language_pack import get_parser
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .graph import Graph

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
    for current_string, dirs, files in os.walk(root, followlinks=False):
        current = Path(current_string)
        rules = list(scoped_rules.pop(current, []))
        ignore = current / ".gitignore"
        if ignore.is_file() and not ignore.is_symlink():
            try:
                if ignore.stat().st_size <= MAX_FILE_BYTES:
                    content = ignore.read_text(encoding="utf-8")
                    base = current.relative_to(root).as_posix()
                    rules.append(
                        (
                            "" if base == "." else base,
                            pathspec.GitIgnoreSpec.from_lines(content.splitlines()),
                        )
                    )
            except (OSError, UnicodeError):
                graph.warnings.append(f"Could not read ignore rules: {ignore.relative_to(root)}")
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
            if path.is_symlink() or path.suffix.lower() in BINARY_SUFFIXES:
                continue
            if _ignored(relative, False, rules):
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    graph.warnings.append(f"Skipped oversized file: {relative}")
                    continue
                content = path.read_text(encoding="utf-8")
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
    except yaml.YAMLError:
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


def _http_path(url: str | None) -> str | None:
    if not url or "${" in url or "{" in url or "}" in url:
        return None
    if not url.startswith(("/", "http://", "https://")):
        return None
    try:
        path = urlsplit(url).path
    except ValueError:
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


def _python(graph: Graph, file: str, source: str, imports: list, routes: list) -> None:
    try:
        tree = ast.parse(source, filename=file)
    except SyntaxError as error:
        graph.warnings.append(f"Python syntax error: {file}:{error.lineno}")
        return
    os_names, environ_names, getenv_names = set(), set(), set()
    http_names, client_names = set(), set()
    router_prefixes: dict[str, str] = {}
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
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, ast.Call):
                function = _dotted(value.func)
                for target in targets:
                    if isinstance(target, ast.Name):
                        if (
                            function.endswith((".Client", ".AsyncClient", ".Session"))
                            and function.split(".")[0] in http_names
                        ):
                            client_names.add(target.id)
                        if function.split(".")[-1] in {"APIRouter", "FastAPI", "Flask"}:
                            prefix = next(
                                (_literal(k.value) for k in value.keywords if k.arg == "prefix"), ""
                            )
                            router_prefixes[target.id] = prefix or ""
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
                if receiver not in router_prefixes and receiver not in {"app", "router", "api"}:
                    continue
                path = _literal(decorator.args[0]) if decorator.args else None
                if path is None or not path.startswith("/"):
                    continue
                path = router_prefixes.get(receiver, "") + path
                methods = [method] if method in METHODS else []
                if method in {"ROUTE", "API_ROUTE"}:
                    declared = next(
                        (k.value for k in decorator.keywords if k.arg == "methods"), None
                    )
                    if isinstance(declared, (ast.List, ast.Tuple)):
                        methods = [(_literal(item) or "").upper() for item in declared.elts]
                    elif method == "ROUTE":
                        methods = ["GET"]
                for verb in methods:
                    if verb in METHODS:
                        routes.append(_Route(file, verb, path, decorator.lineno, True))
        if isinstance(node, ast.Subscript) and _dotted(node.value) in env_objects:
            key = _literal(node.slice)
            if key:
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
        if receiver not in http_names | client_names:
            continue
        method = node.func.attr.upper()
        url = _literal(node.args[0]) if node.args else None
        if method == "REQUEST" and len(node.args) >= 2:
            method = (_literal(node.args[0]) or "").upper()
            url = _literal(node.args[1])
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


def _ts_property(node, key: str, content: bytes):
    if node is not None and node.type == "object":
        for child in node.named_children:
            if child.type != "pair":
                continue
            name = child.child_by_field_name("key")
            if (_ts_string(name, content) or _ts_text(name, content)) == key:
                return child.child_by_field_name("value")
    return None


def _typescript(graph: Graph, file: str, source: str, imports: list, routes: list) -> None:
    language = "tsx" if Path(file).suffix in {".tsx", ".jsx"} else "typescript"
    content = source.encode("utf-8")
    tree = get_parser(language).parse(content)
    if tree.root_node.has_error:
        graph.warnings.append(f"Source syntax errors; partial extraction: {file}")
    stack = [tree.root_node]
    nodes = []
    while stack:
        node = stack.pop()
        nodes.append(node)
        stack.extend(reversed(node.named_children))
    axios_names = {"axios"}
    for node in nodes:
        if node.type == "import_statement":
            module = _ts_string(node.child_by_field_name("source"), content)
            if module:
                imports.append(_Import(file, module, node.start_point.row + 1))
            if module == "axios":
                for child in node.named_children:
                    if child.type == "import_clause":
                        for alias in child.named_children:
                            if alias.type == "identifier":
                                axios_names.add(_ts_text(alias, content))
                            elif alias.type == "namespace_import":
                                for name in alias.named_children:
                                    if name.type == "identifier":
                                        axios_names.add(_ts_text(name, content))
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
            if value and value.type in {"arrow_function", "function_expression"} and name:
                _symbol(graph, file, _ts_text(name, content), "function", line, end)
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
                if key:
                    _add_env(graph, file, key, line)
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        args = arguments.named_children if arguments else []
        function_name = _ts_text(function, content)
        if function_name in {"require", "import"} and args:
            module = _ts_string(args[0], content)
            if module:
                imports.append(_Import(file, module, line))
        method, url = None, None
        if function_name == "fetch" and args:
            url, method = _ts_string(args[0], content), "GET"
            if len(args) > 1:
                if args[1].type != "object":
                    method = ""
                declared = _ts_property(args[1], "method", content)
                if declared:
                    method = (_ts_string(declared, content) or "").upper()
        elif function_name in axios_names and args:
            url = _ts_string(args[0], content)
            config = args[1] if url and len(args) > 1 else args[0]
            if not url:
                url = _ts_string(_ts_property(config, "url", content), content)
            declared = _ts_property(config, "method", content)
            method = ((_ts_string(declared, content) or "") if declared else "GET").upper()
            if config.type != "object" and config is not args[0]:
                method = ""
        elif function is not None and function.type == "member_expression":
            receiver = _ts_text(function.child_by_field_name("object"), content)
            verb = _ts_text(function.child_by_field_name("property"), content).upper()
            if receiver in axios_names and args:
                if verb in METHODS:
                    method, url = verb, _ts_string(args[0], content)
                elif verb == "REQUEST":
                    url = _ts_string(_ts_property(args[0], "url", content), content)
                    declared = _ts_property(args[0], "method", content)
                    method = ((_ts_string(declared, content) or "") if declared else "GET").upper()
        path = _http_path(url)
        if method in METHODS and path:
            routes.append(_Route(file, method, path, line, False, _http_origin(url)))


def _resolve_python(reference: _Import, sources: dict[str, str]) -> tuple[list[str], bool]:
    """Resolve each imported module independently and retain package initializers."""
    parent = posixpath.dirname(reference.file)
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
        prefixes += ["/".join(parts[: i + 1]) for i, part in enumerate(parts) if part == "src"]
        prefixes = list(dict.fromkeys(prefixes))

    def candidates(module: str, search_roots: list[str]) -> list[tuple[str, str]]:
        matches = {}
        for prefix in search_roots:
            path = posixpath.normpath(posixpath.join(prefix, module))
            for candidate in (path + ".py", posixpath.join(path, "__init__.py")):
                candidate = posixpath.normpath(candidate)
                if candidate in sources:
                    matches[candidate] = prefix
        return sorted(matches.items())

    base_matches = candidates(base, prefixes)
    if len(base_matches) > 1:
        return [], True
    resolved = list(base_matches)
    # Named imports can be attributes of the base module or child modules of a
    # package. In both cases importing the base executes its initialization.
    if not base_matches or posixpath.basename(base_matches[0][0]) == "__init__.py":
        roots = [base_matches[0][1]] if base_matches else prefixes
        for name in reference.names:
            if name == "*":
                continue
            children = candidates(posixpath.join(base, name), roots)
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


def _resolve_js(reference: _Import, sources: dict[str, str]) -> list[str]:
    if not reference.module.startswith("."):
        return []
    base = posixpath.normpath(posixpath.join(posixpath.dirname(reference.file), reference.module))
    if base == ".." or base.startswith("../"):
        return []
    if base in sources:
        return [base]
    # TypeScript commonly imports its eventual emitted .js filename.
    if Path(base).suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        base = str(Path(base).with_suffix(""))
    return sorted(
        {
            candidate
            for suffix in sorted(JS_SUFFIXES)
            for candidate in (base + suffix, posixpath.join(base, "index" + suffix))
            if candidate in sources
        }
    )


def _link(graph: Graph, sources: dict, imports: list[_Import], routes: list[_Route]) -> None:
    for reference in imports:
        if reference.file.endswith(".py"):
            matches, ambiguous = _resolve_python(reference, sources)
        else:
            matches = _resolve_js(reference, sources)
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
    for route in routes:
        key = f"{route.method} {route.origin or ''}{route.path}"
        properties = dict(method=route.method, path=route.path, name=key)
        if route.origin:
            properties["origin"] = route.origin
        endpoint = graph.add_node("Endpoint", key, **properties)
        graph.add_edge(
            f"File:{route.file}",
            "EXPOSES_ROUTE" if route.provider else "CALLS_ROUTE",
            endpoint,
            file=route.file,
            line=route.line,
            evidence=key,
        )
        if route.provider and not route.origin:
            providers[route.method, route.path].add(route.file)
    for (method, path), files in sorted(providers.items()):
        if len(files) > 1:
            graph.add_node("Endpoint", f"{method} {path}", ambiguous=True)
            graph.warnings.append(
                f"Ambiguous HTTP provider: {method} {path} "
                f"({', '.join(sorted(files))}); no HTTP dependency inferred"
            )
    http_inferred = False
    for route in routes:
        if route.origin:
            graph.warnings.append(
                f"Unresolved HTTP origin: {route.file}:{route.line} "
                f"({route.method} {route.origin}{route.path}); no local dependency inferred"
            )
            continue
        files = providers[route.method, route.path]
        if not route.provider and len(files) == 1:
            provider = next(iter(files))
            if provider != route.file:
                graph.add_edge(
                    f"File:{route.file}",
                    "DEPENDS_ON",
                    f"File:{provider}",
                    kind="http",
                    file=route.file,
                    line=route.line,
                    evidence=f"{route.method} {route.path}",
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


def index_repository(root: Path) -> Graph:
    """Index text files under root, leaving repository contents and code untouched."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")
    graph = Graph(metadata={"repository": root.name, "indexer": "blastradius", "version": "0.1.0"})
    sources = _source_files(root, graph)
    imports: list[_Import] = []
    routes: list[_Route] = []
    for file, source in sources.items():
        suffix = Path(file).suffix.lower()
        language = "python" if suffix == ".py" else suffix.lstrip(".") or "text"
        graph.add_node(
            "File", file, name=file, path=file, lang=language, loc=len(source.splitlines())
        )
    for file, source in sources.items():
        suffix = Path(file).suffix.lower()
        if _is_dotenv(file):
            for line, text in enumerate(source.splitlines(), 1):
                if match := DOTENV_KEY.match(text):
                    _add_env(graph, file, match.group(1), line, True)
        elif suffix in {".yml", ".yaml"} and "compose" in Path(file).name.lower():
            _compose_env(graph, file, source)
        elif suffix == ".py":
            _python(graph, file, source, imports, routes)
        elif suffix in JS_SUFFIXES:
            _typescript(graph, file, source, imports, routes)
    _link(graph, sources, imports, routes)
    graph.warnings = sorted(set(graph.warnings))
    return graph
