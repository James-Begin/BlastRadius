"""Deterministic, conservative source indexing without executing repository code.

Only static HTTP URLs are linked. Environment values and source bodies are never
copied into the graph. Derived DEPENDS_ON edges point from consumer to provider.
"""

from __future__ import annotations

import ast
import os
import posixpath
import re
import stat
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
    unverified_origin: bool = False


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
            if path.is_symlink() or path.suffix.lower() in BINARY_SUFFIXES:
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


def _normalize_route_path(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0]
    return re.sub(r"(?<=/)(?:\{[^/{}]+\}|:[A-Za-z_]\w*)(?=/|$)", "{param}", path)


def _http_path(url: str | None) -> str | None:
    url = url.split("?", 1)[0].split("#", 1)[0] if url else None
    if not url or "${" in url:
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
    except (RecursionError, MemoryError):
        graph.warnings.append(f"Python parser resource limit: {file}")
        return
    os_names, environ_names, getenv_names = set(), set(), set()
    http_names, client_names = set(), set()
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
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned_names.update(target.id for target in targets if isinstance(target, ast.Name))
            if isinstance(value, ast.Call):
                function = _dotted(value.func)
                for target in targets:
                    if isinstance(target, ast.Name):
                        if (
                            function.endswith((".Client", ".AsyncClient", ".Session"))
                            and function.split(".")[0] in http_names
                        ):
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
        if receiver not in http_names | client_names:
            continue
        method = node.func.attr.upper()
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


def _ts_http_clients(content: bytes, nodes: list) -> dict[str, tuple[str, bool]]:
    clients = {}
    for node in nodes:
        if (
            node.type != "import_statement"
            or _ts_string(node.child_by_field_name("source"), content) != "axios"
        ):
            continue
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"), None
        )
        if clause:
            for child in clause.named_children:
                if child.type == "identifier":
                    clients[_ts_text(child, content)] = ("", False)
                elif child.type == "namespace_import":
                    for alias in child.named_children:
                        if alias.type == "identifier":
                            clients[_ts_text(alias, content)] = ("", False)
    for node in nodes:
        if node.type != "variable_declarator":
            continue
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if not name or name.type != "identifier" or not value or value.type != "call_expression":
            continue
        function = _ts_text(value.child_by_field_name("function"), content)
        arguments = value.child_by_field_name("arguments")
        args = arguments.named_children if arguments else []
        if function == "require" and args and _ts_string(args[0], content) == "axios":
            clients[_ts_text(name, content)] = ("", False)
        elif function.endswith(".create") and function[:-7] in clients:
            base, known = _ts_option(args[0] if args else None, "baseURL", content)
            prefix = _ts_string(base, content) if base else ""
            clients[_ts_text(name, content)] = (prefix or "", not known or prefix is None)
    for node in nodes:
        if node.type == "export_statement":
            text = _ts_text(node, content)
            match = re.fullmatch(r"export\s+default\s+([A-Za-z_$][\w$]*)\s*;?", text)
            if match and match[1] in clients:
                clients["default"] = clients[match[1]]
    return clients


def _ts_http_url(node, content: bytes) -> tuple[str | None, bool]:
    literal = _ts_string(node, content)
    if literal is not None:
        return literal, False
    if node is None or node.type != "template_string":
        return None, False
    value = _ts_text(node, content)[1:-1]
    if "\\" in value:
        return None, False
    leading = bool(re.match(r"^\$\{[^{}]*\}(?=/)", value))
    value = re.sub(r"^\$\{[^{}]*\}(?=/)", "", value)
    value = re.sub(r"(?<=/)\$\{[^{}]*\}(?=/|\?|$)", "{param}", value)
    return (value, leading) if "${" not in value.split("?", 1)[0] else (None, leading)


def _ts_http_routes(file: str, content: bytes, nodes: list, clients: dict) -> list[_Route]:
    routes = []
    # Resolve immutable local URL aliases in their lexical scope. A parameter or
    # mutable declaration shadows an outer constant even when its value is unknown.
    scope_types = {
        "program",
        "statement_block",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
    }
    bindings = {}

    def scope(node):
        parent = node.parent
        while parent is not None and parent.type not in scope_types:
            parent = parent.parent
        return parent

    def bind(pattern, owner, value=None):
        if pattern is None or owner is None:
            return
        if pattern.type == "identifier":
            bindings[owner.id, _ts_text(pattern, content)] = value
        elif pattern.type in {"object_pattern", "array_pattern", "rest_pattern"}:
            for child in pattern.named_children:
                bind(child, owner)
        elif pattern.type in {"pair_pattern", "assignment_pattern"}:
            bind(pattern.child_by_field_name("value") or pattern.child_by_field_name("left"), owner)
        elif pattern.type == "shorthand_property_identifier_pattern":
            bindings[owner.id, _ts_text(pattern, content)] = None

    for declaration in nodes:
        if declaration.type == "variable_declarator":
            parent = declaration.parent
            immutable = parent.type == "lexical_declaration" and parent.children[0].type == "const"
            bind(
                declaration.child_by_field_name("name"),
                scope(declaration),
                declaration.child_by_field_name("value") if immutable else None,
            )
        elif declaration.type in {"required_parameter", "optional_parameter"}:
            bind(declaration.child_by_field_name("pattern"), scope(declaration))
        elif declaration.type == "arrow_function":
            bind(declaration.child_by_field_name("parameter"), declaration)
        elif declaration.type == "formal_parameters":
            for parameter in declaration.named_children:
                if parameter.type not in {"required_parameter", "optional_parameter"}:
                    bind(parameter, scope(declaration))
        elif declaration.type == "catch_clause":
            bind(declaration.child_by_field_name("parameter"), declaration)
        elif declaration.type in {"function_declaration", "class_declaration"}:
            bind(declaration.child_by_field_name("name"), scope(declaration))

    def url_value(expression):
        seen = set()
        while expression is not None and expression.type == "identifier":
            name = _ts_text(expression, content)
            owner = expression.parent
            while owner is not None and (owner.id, name) not in bindings:
                owner = owner.parent
            value = bindings.get((owner.id, name)) if owner is not None else None
            if value is None or value.id in seen or value.start_byte >= expression.start_byte:
                return None, False
            seen.add(value.id)
            expression = value
        return _ts_http_url(expression, content)

    generated = any(
        node.type == "import_statement"
        and re.search(
            r"(?:client\.gen|core/request|@hey-api/client)",
            _ts_string(node.child_by_field_name("source"), content) or "",
        )
        for node in nodes
    )
    for node in nodes:
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        name = _ts_text(function, content)
        arguments = node.child_by_field_name("arguments")
        args = arguments.named_children if arguments else []
        if not args:
            continue
        receiver = _ts_text(function.child_by_field_name("object"), content) if function else ""
        verb = (
            _ts_text(function.child_by_field_name("property"), content).upper() if function else ""
        )
        method, url, config, unverified = "", None, None, False
        prefix = ""
        sdk = generated and bool(re.search(r"\bclient\b", receiver)) and verb in METHODS
        if name == "fetch":
            url, unverified = url_value(args[0])
            config = args[1] if len(args) > 1 else None
            declared, known = _ts_option(config, "method", content)
            method = (
                (_ts_string(declared, content) or "") if declared else "GET" if known else ""
            ).upper()
        elif receiver in clients and verb in METHODS:
            prefix, unverified = clients[receiver]
            url, dynamic = url_value(args[0])
            unverified |= dynamic
            method = verb
            index = 2 if verb in {"POST", "PUT", "PATCH"} else 1
            config = args[index] if len(args) > index else None
        elif (
            name in clients
            or receiver in clients
            and verb == "REQUEST"
            or name.split(".")[-1] in {"request", "__request"}
            or sdk
        ):
            prefix, unverified = clients.get(name, clients.get(receiver, ("", True)))
            url, dynamic = url_value(args[0]) if name in clients else (None, False)
            unverified |= dynamic
            config = (
                (args[1] if len(args) > 1 else None)
                if url
                else next((arg for arg in args if arg.type == "object"), None)
            )
            declared, known = _ts_option(config, "method", content)
            method = (
                verb
                if sdk
                else (
                    (_ts_string(declared, content) or "") if declared else "GET" if known else ""
                ).upper()
            )
            if not url:
                declared, known = _ts_option(config, "url", content)
                if not known and sdk:
                    # Generated SDK options are overridable; retain declared
                    # defaults as explicitly heuristic evidence, not certainty.
                    declared = next(
                        (
                            pair.child_by_field_name("value")
                            for pair in config.named_children
                            if pair.type == "pair"
                            and _ts_text(pair.child_by_field_name("key"), content).strip("\"'")
                            == "url"
                        ),
                        None,
                    )
                    unverified = True
                url, dynamic = url_value(declared) if known or sdk else (None, False)
                unverified |= dynamic
        if method not in METHODS or not url:
            continue
        if name != "fetch" and not sdk:
            override, known = _ts_option(config, "baseURL", content)
            if not known:
                continue
            if override is not None:
                override_prefix = _ts_string(override, content)
                if override_prefix is None:
                    continue
                prefix = override_prefix
        if prefix and url.startswith("/") and not url.startswith("//"):
            url = prefix.rstrip("/") + "/" + url.lstrip("/")
        path = _http_path(url)
        if path:
            routes.append(
                _Route(
                    file,
                    method,
                    path,
                    node.start_point.row + 1,
                    False,
                    _http_origin(url),
                    unverified,
                )
            )
    return routes


def _typescript(graph: Graph, file: str, source: str, imports: list, routes: list) -> None:
    suffix = Path(file).suffix.lower()
    language = (
        "tsx"
        if suffix == ".tsx"
        else "typescript"
        if suffix in {".ts", ".mts", ".cts"}
        else "javascript"
    )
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
    axios_names = set()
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
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            if value is not None and value.type == "call_expression" and name is not None:
                function = value.child_by_field_name("function")
                arguments = value.child_by_field_name("arguments")
                args = arguments.named_children if arguments else []
                if (
                    _ts_text(function, content) == "require"
                    and args
                    and _ts_string(args[0], content) == "axios"
                    and name.type == "identifier"
                ):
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
                if key and _ts_env_read(node, content):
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

    routes.extend(_ts_http_routes(file, content, nodes, _ts_http_clients(content, nodes)))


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
        # Monorepos commonly run a Python application from a nested project
        # directory. Use only this importer's enclosing project/package, never
        # every directory containing a similarly named module in the repository.
        directory = parent
        while directory:
            if any(
                posixpath.join(directory, marker) in sources
                for marker in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")
            ):
                prefixes.extend((directory, posixpath.join(directory, "src")))
                break
            directory = posixpath.dirname(directory)
        package = parent
        while package and posixpath.join(package, "__init__.py") in sources:
            package = posixpath.dirname(package)
        if package != parent:
            prefixes.append(package)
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
            **(
                {"origin_unverified": True, "confidence": "heuristic"}
                if route.unverified_origin
                else {}
            ),
        )
        if route.unverified_origin:
            graph.warnings.append(
                f"HTTP client origin/options are unverified: {route.file}:{route.line}"
            )
        if route.provider and not route.origin:
            providers[route.method, _normalize_route_path(route.path)].add(route.file)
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
        files = providers[route.method, _normalize_route_path(route.path)]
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
