"""Static source enrichment: services, symbol calls, router mounts and contracts.

This pass consumes only files admitted by the base indexer. It never imports source
modules, evaluates expressions, or exports source bodies, literals or env values.
Unresolved dispatch, database identities and runtime configuration remain unknown.
"""

from __future__ import annotations

import ast
import hashlib
import posixpath
import re
import stat
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml
from tree_sitter_language_pack import get_parser
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .graph import Edge, Graph
from .indexer import (
    ENV_KEY,
    JS_SUFFIXES,
    MAX_FILE_BYTES,
    METHODS,
    _dotted,
    _Import,
    _literal,
    _normalize_route_path,
    _resolve_js,
    _resolve_python,
    _ts_http_clients,
    _ts_http_routes,
    _ts_string,
    _ts_text,
    _yaml_value,
)


@dataclass
class _Symbol:
    id: str
    file: str
    name: str
    scope: tuple[str, ...]
    node: object
    start: int
    end: int
    kind: str
    bound: set[str] = field(default_factory=set)

    @property
    def qualified(self) -> tuple[str, ...]:
        return (*self.scope, self.name)


@dataclass
class _Binding:
    alias: str
    name: str
    files: list[str]
    scope: tuple[str, ...] = ()
    namespace: bool = False


@dataclass
class _Context:
    graph: Graph
    sources: dict[str, str]
    py: dict[str, ast.Module] = field(default_factory=dict)
    ts: dict[str, object] = field(default_factory=dict)
    parents: dict[str, dict] = field(default_factory=dict)
    symbols: dict[str, _Symbol] = field(default_factory=dict)
    symbols_by_file: dict[str, dict[str, _Symbol]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    by_node: dict[tuple[str, int], _Symbol] = field(default_factory=dict)
    bindings: dict[str, list[_Binding]] = field(default_factory=lambda: defaultdict(list))
    owners: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    service_keys: dict[str, str] = field(default_factory=dict)
    compose_env: dict[tuple[str, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    model_tables: dict[str, str] = field(default_factory=dict)
    service_databases: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def warn(self, message: str) -> None:
        self.graph.warnings.append(message)

    def symbol(self, file: str, node) -> _Symbol | None:
        current = node
        while current is not None:
            key = current.id if file in self.ts else id(current)
            if found := self.by_node.get((file, key)):
                return found
            current = current.parent if file in self.ts else self.parents[file].get(id(current))
        return None

    def line_symbol(self, file: str, line: int) -> _Symbol | None:
        candidates = [
            s
            for s in self.symbols_by_file[file].values()
            if s.start <= line <= s.end and s.kind != "class"
        ]
        return (
            min(candidates, key=lambda s: (s.end - s.start, -len(s.scope))) if candidates else None
        )

    def dependency(
        self,
        consumer: str,
        provider: str,
        kind: str,
        line: int,
        evidence: str,
        resolution: str = "static",
        confidence: str = "static",
        target_symbol: str | None = None,
    ) -> None:
        if consumer != provider:
            self.graph.add_edge(
                f"File:{consumer}",
                "DEPENDS_ON",
                f"File:{provider}",
                kind=kind,
                file=consumer,
                line=line,
                evidence=evidence,
                resolution=resolution,
                confidence=confidence,
                extractor="advanced",
                **({"target_symbol": target_symbol} if target_symbol else {}),
            )

    def usage(
        self,
        file: str,
        line: int,
        relation: str,
        contract: str,
        evidence: str,
        symbol: _Symbol | None = None,
        confidence: str = "static",
        schema_change: bool = False,
        resolution: str | None = None,
    ) -> None:
        properties = dict(
            file=file, line=line, evidence=evidence, confidence=confidence, extractor="advanced"
        )
        if schema_change:
            properties["schema_change"] = True
        if resolution:
            properties["resolution"] = resolution
        self.graph.add_edge(f"File:{file}", relation, contract, **properties)
        owner = symbol or self.line_symbol(file, line)
        if owner:
            self.graph.add_edge(owner.id, relation, contract, **properties)


def _sources(graph: Graph, root: Path) -> dict[str, str]:
    sources = {}
    for node in sorted(graph.nodes.values(), key=lambda n: n.id):
        if node.label != "File":
            continue
        relative = node.properties["path"]
        path = root / relative
        try:
            if Path(relative).is_absolute() or ".." in Path(relative).parts:
                raise ValueError("Unsafe source path")
            path.resolve().relative_to(root)
            if any(part.is_symlink() for part in (path, *path.parents) if part != root.parent):
                continue
            if not stat.S_ISREG(path.stat().st_mode):
                continue
            with path.open("rb") as stream:
                content = stream.read(MAX_FILE_BYTES + 1)
            if len(content) <= MAX_FILE_BYTES:
                sources[relative] = content.decode("utf-8")
        except (OSError, ValueError, UnicodeError):
            graph.warnings.append(f"Advanced source unavailable: {relative}")
    return sources


def _py_names(arguments: ast.arguments) -> list[str]:
    names = [a.arg for a in (*arguments.posonlyargs, *arguments.args)]
    if arguments.vararg:
        names.append("*" + arguments.vararg.arg)
    names.extend(a.arg for a in arguments.kwonlyargs)
    if arguments.kwarg:
        names.append("**" + arguments.kwarg.arg)
    return names


def _record_symbol(
    ctx: _Context,
    file: str,
    node,
    name: str,
    scope: tuple[str, ...],
    kind: str,
    start: int,
    end: int,
    arguments: list[str],
) -> _Symbol:
    node_id = ctx.graph.add_node(
        "Symbol",
        f"{file}:{name}:{start}",
        name=name,
        file=file,
        kind=kind,
        start_line=start,
        end_line=end,
        qualified_name=".".join((*scope, name)),
        signature=f"{name}({', '.join(arguments)})",
    )
    ctx.graph.add_edge(
        f"File:{file}",
        "DECLARES",
        node_id,
        file=file,
        line=start,
        evidence=f"declares {kind} {name}",
    )
    symbol = _Symbol(
        node_id, file, name, scope, node, start, end, kind, {name.lstrip("*") for name in arguments}
    )
    ctx.symbols[node_id] = symbol
    ctx.symbols_by_file[file][node_id] = symbol
    ctx.by_node[file, node.id if file in ctx.ts else id(node)] = symbol
    return symbol


def _python_symbols(ctx: _Context, file: str, source: str) -> None:
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, RecursionError, MemoryError):
        ctx.warn(f"Advanced Python parsing unavailable: {file}")
        return
    ctx.py[file] = tree
    ctx.parents[file] = {
        id(child): parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
    }
    # ast.walk visits parents first, so enclosing scopes already have symbols.
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        parent = ctx.symbol(file, ctx.parents[file].get(id(node)))
        scope = parent.qualified if parent else ()
        arguments = _py_names(node.args) if hasattr(node, "args") else []
        _record_symbol(
            ctx,
            file,
            node,
            node.name,
            scope,
            "class" if isinstance(node, ast.ClassDef) else "function",
            node.lineno,
            node.end_lineno or node.lineno,
            arguments,
        )
    for node in ast.walk(tree):
        owner = ctx.symbol(file, node)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if owner:
                owner.bound.update(
                    child.id
                    for target in targets
                    for child in ast.walk(target)
                    if isinstance(child, ast.Name)
                )
        if isinstance(node, ast.Import):
            scope = owner.qualified if owner else ()
            for alias in node.names:
                files, ambiguous = _resolve_python(
                    _Import(file, alias.name, node.lineno), ctx.sources
                )
                if not ambiguous:
                    ctx.bindings[file].append(
                        _Binding(alias.asname or alias.name, "", files, scope, True)
                    )
        elif isinstance(node, ast.ImportFrom):
            scope = owner.qualified if owner else ()
            for alias in node.names:
                files, ambiguous = _resolve_python(
                    _Import(file, node.module or "", node.lineno, node.level, (alias.name,)),
                    ctx.sources,
                )
                if not ambiguous:
                    namespace = any(
                        Path(path).stem == alias.name or path.endswith(f"/{alias.name}/__init__.py")
                        for path in files
                    )
                    ctx.bindings[file].append(
                        _Binding(
                            alias.asname or alias.name,
                            "" if namespace else alias.name,
                            files,
                            scope,
                            namespace,
                        )
                    )


def _ts_nodes(tree):
    yield from _ts_descendants(tree.root_node)


def _ts_descendants(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.named_children))


def _ts_pattern_names(node, content: bytes) -> list[str]:
    if node is None:
        return []
    if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
        return [_ts_text(node, content)]
    if node.type in {"required_parameter", "optional_parameter", "assignment_pattern"}:
        return _ts_pattern_names(
            node.child_by_field_name("pattern") or node.child_by_field_name("left"), content
        )
    if node.type == "pair_pattern":
        return _ts_pattern_names(node.child_by_field_name("value"), content)
    return [
        name
        for child in node.named_children
        for name in _ts_pattern_names(child, content)
        if child.type not in {"type_annotation", "string", "number"}
    ]


def _typescript_symbols(ctx: _Context, file: str, source: str) -> None:
    suffix = Path(file).suffix.lower()
    language = (
        "tsx"
        if suffix == ".tsx"
        else ("typescript" if suffix in {".ts", ".mts", ".cts"} else "javascript")
    )
    content = source.encode()
    tree = get_parser(language).parse(content)
    ctx.ts[file] = tree
    for node in _ts_nodes(tree):
        name_node = node.child_by_field_name("name")
        definition = node
        if node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is None or value.type not in {"arrow_function", "function_expression"}:
                continue
            definition = value
        elif node.type not in {
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "method_definition",
        }:
            continue
        if name_node is None or name_node.type not in {
            "identifier",
            "property_identifier",
            "type_identifier",
        }:
            continue
        name = _ts_text(name_node, content)
        parent = ctx.symbol(file, node.parent)
        scope = parent.qualified if parent else ()
        args = _ts_pattern_names(definition.child_by_field_name("parameters"), content)
        if definition.type == "arrow_function" and not args:
            args = _ts_pattern_names(definition.child_by_field_name("parameter"), content)
        symbol = _record_symbol(
            ctx,
            file,
            definition,
            name,
            scope,
            "class" if node.type == "class_declaration" else "function",
            node.start_point.row + 1,
            node.end_point.row + 1,
            args,
        )
        if definition is not node:
            ctx.by_node[file, node.id] = symbol
    for node in _ts_nodes(tree):
        if node.type == "variable_declarator":
            owner = ctx.symbol(file, node)
            if owner:
                owner.bound.update(_ts_pattern_names(node.child_by_field_name("name"), content))
        if node.type != "import_statement":
            continue
        module = _ts_string(node.child_by_field_name("source"), content)
        if module is None:
            continue
        files = _resolve_js(_Import(file, module, node.start_point.row + 1), ctx.sources)
        if len(files) != 1:
            continue
        for child in node.named_children:
            if child.type != "import_clause":
                continue
            for item in child.named_children:
                if item.type == "identifier":
                    ctx.bindings[file].append(_Binding(_ts_text(item, content), "default", files))
                elif item.type == "namespace_import":
                    names = [n for n in item.named_children if n.type == "identifier"]
                    if names:
                        ctx.bindings[file].append(
                            _Binding(_ts_text(names[0], content), "", files, namespace=True)
                        )
                elif item.type == "named_imports":
                    for spec in item.named_children:
                        name = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias") or name
                        if name and alias:
                            ctx.bindings[file].append(
                                _Binding(_ts_text(alias, content), _ts_text(name, content), files)
                            )


def _resolve_symbol(ctx: _Context, file: str, name: str, owner: _Symbol | None) -> _Symbol | None:
    scope = owner.qualified if owner else ()
    parts = name.split(".")
    enclosing_bound = any(
        parts[0] in symbol.bound
        for symbol in ctx.symbols_by_file[file].values()
        if scope[: len(symbol.qualified)] == symbol.qualified
    )
    if owner and enclosing_bound and parts[0] not in {"self", "cls", "this"}:
        local = [
            s
            for s in ctx.symbols_by_file[file].values()
            if s.name == name and s.scope == owner.qualified
        ]
        if not local:
            return None
    if parts[0] in {"self", "cls", "this"} and owner and owner.scope:
        candidates = [
            s
            for s in ctx.symbols_by_file[file].values()
            if s.qualified == (*owner.scope, *parts[1:])
        ]
    else:
        candidates = [
            s
            for s in ctx.symbols_by_file[file].values()
            if s.name == name and scope[: len(s.scope)] == s.scope
        ]
        if candidates:
            depth = max(len(s.scope) for s in candidates)
            candidates = [s for s in candidates if len(s.scope) == depth]
        elif owner and parts[0] in owner.bound:
            return None
        else:
            candidates = []
            for binding in ctx.bindings[file]:
                if scope[: len(binding.scope)] != binding.scope:
                    continue
                if name == binding.alias and not binding.namespace:
                    wanted = binding.name
                elif name.startswith(binding.alias + "."):
                    wanted = name[len(binding.alias) + 1 :]
                    if not binding.namespace:
                        wanted = binding.name + "." + wanted
                else:
                    continue
                for symbol in (
                    item
                    for target_file in binding.files
                    for item in ctx.symbols_by_file[target_file].values()
                ):
                    if ".".join(symbol.qualified) == wanted:
                        candidates.append(symbol)
                    elif wanted == "default" and symbol.scope == () and symbol.file in ctx.ts:
                        declaration = symbol.node
                        parent = declaration.parent
                        if parent and parent.type == "export_statement":
                            tokens = [child.type for child in parent.children]
                            if "default" in tokens:
                                candidates.append(symbol)
    unique = {s.id: s for s in candidates}
    return next(iter(unique.values())) if len(unique) == 1 else None


def _calls(ctx: _Context) -> None:
    def add(file: str, line: int, name: str, owner: _Symbol | None) -> None:
        target = _resolve_symbol(ctx, file, name, owner)
        if owner and target:
            ctx.graph.add_edge(
                owner.id,
                "CALLS",
                target.id,
                file=file,
                line=line,
                evidence=f"{owner.name} calls {target.name}",
                resolution="static-symbol",
                confidence="static",
            )
            ctx.dependency(
                file,
                target.file,
                "call",
                line,
                f"calls {target.name}",
                "static-symbol",
                target_symbol=target.id,
            )

    for file, tree in ctx.py.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                add(file, node.lineno, _dotted(node.func), ctx.symbol(file, node))
    for file, tree in ctx.ts.items():
        content = ctx.sources[file].encode()
        for node in _ts_nodes(tree):
            if node.type == "call_expression":
                add(
                    file,
                    node.start_point.row + 1,
                    _ts_text(node.child_by_field_name("function"), content),
                    ctx.symbol(file, node),
                )


def _scalar(node) -> str | None:
    return node.value if isinstance(node, ScalarNode) else None


def _relative(file: str, value: str | None) -> str | None:
    if value is None or "${" in value or value.startswith(("/", "~")) or "://" in value:
        return None
    path = posixpath.normpath(posixpath.join(posixpath.dirname(file), value))
    return None if path == ".." or path.startswith("../") else path


def _env_keys(node) -> list[tuple[str, int]]:
    if isinstance(node, MappingNode):
        pairs = [
            (key.value, key.start_mark.line + 1)
            for key, _ in node.value
            if isinstance(key, ScalarNode)
        ]
    elif isinstance(node, SequenceNode):
        pairs = [
            (entry.value.split("=", 1)[0].strip(), entry.start_mark.line + 1)
            for entry in node.value
            if isinstance(entry, ScalarNode)
        ]
    else:
        pairs = []
    return [(key, line) for key, line in pairs if ENV_KEY.fullmatch(key)]


def _services(ctx: _Context) -> None:
    contexts: list[tuple[str, str]] = []
    explicit_files: list[tuple[str, str]] = []
    for file, source in ctx.sources.items():
        if Path(file).suffix.lower() not in {".yml", ".yaml"} or "compose" not in Path(file).name:
            continue
        try:
            document = yaml.compose(source, Loader=yaml.SafeLoader)
        except (yaml.YAMLError, RecursionError, MemoryError):
            ctx.warn(f"Advanced Compose parsing unavailable: {file}")
            continue
        services = _yaml_value(document, "services")
        if not isinstance(services, MappingNode):
            continue
        for name_node, config in services.value:
            name = _scalar(name_node)
            if not name or not isinstance(config, MappingNode):
                continue
            key = f"{file}:{name}"
            service = ctx.graph.add_node(
                "Service", key, name=name, compose_file=file, runtime="unknown", scope=key
            )
            ctx.service_keys[service] = key
            environment = _yaml_value(config, "environment")
            database_urls = []
            if isinstance(environment, MappingNode):
                database_urls = [(_scalar(k), _scalar(v)) for k, v in environment.value]
            elif isinstance(environment, SequenceNode):
                database_urls = [
                    tuple(value.split("=", 1))
                    for entry in environment.value
                    if (value := _scalar(entry)) and "=" in value
                ]
            for variable, value in database_urls:
                if (
                    variable
                    not in {
                        "DATABASE_URL",
                        "DB_URL",
                        "SQLALCHEMY_DATABASE_URI",
                        "SQLALCHEMY_DATABASE_URL",
                    }
                    or not value
                ):
                    continue
                try:
                    url = urlsplit(value)
                    engine = url.scheme.split("+", 1)[0].lower()
                    engine = "postgresql" if engine == "postgres" else engine
                    host, database = (url.hostname or "").lower(), unquote(url.path.lstrip("/"))
                    if engine not in {"postgresql", "mysql", "mariadb"} or not host or not database:
                        continue
                    if any(char in host + database for char in "${}"):
                        continue
                    port = url.port or (5432 if engine == "postgresql" else 3306)
                    # Container loopback addresses belong to the individual service.
                    origin = key if host in {"localhost", "127.0.0.1", "::1"} else file
                    identity = repr((origin, engine, host, port, database))
                    scope = hashlib.sha256(identity.encode()).hexdigest()[:24]
                    ctx.service_databases[service].add(scope)
                except ValueError:
                    ctx.warn(f"Unresolved database identity: {file}:{name}")
            if len(ctx.service_databases[service]) == 1:
                ctx.graph.nodes[service].properties["database_scope"] = next(
                    iter(ctx.service_databases[service])
                )
            build = _yaml_value(config, "build")
            context = (
                _scalar(_yaml_value(build, "context"))
                if isinstance(build, MappingNode)
                else _scalar(build)
            )
            if build is not None and context is None and isinstance(build, MappingNode):
                context = "."
            relative = _relative(file, context)
            if relative is not None:
                ctx.graph.nodes[service].properties["context"] = relative
                ownership = relative
                dockerfile = (
                    _scalar(_yaml_value(build, "dockerfile"))
                    if isinstance(build, MappingNode)
                    else None
                )
                if dockerfile and (
                    variable := re.fullmatch(r"\$\{([A-Za-z_]\w*)(?::-(.*))?\}", dockerfile)
                ):
                    dotenv = ctx.sources.get(posixpath.join(posixpath.dirname(file), ".env"), "")
                    configured = re.search(
                        rf"(?m)^\s*(?:export\s+)?{re.escape(variable[1])}\s*=\s*(.*?)\s*$", dotenv
                    )
                    dockerfile = configured[1].strip("\"'") if configured else variable[2]
                docker_path = (
                    posixpath.normpath(posixpath.join(relative, dockerfile)) if dockerfile else ""
                )
                directory = posixpath.dirname(docker_path)
                if (
                    relative == "."
                    and docker_path in ctx.sources
                    and directory
                    not in {"", ".", "docker", "deploy", "deployment", "infra", ".devcontainer"}
                ):
                    ownership = directory
                contexts.append((service, ownership))
                ctx.graph.nodes[service].properties["ownership_prefix"] = ownership
            for env_name, line in _env_keys(_yaml_value(config, "environment")):
                env = ctx.graph.add_node(
                    "EnvVar", f"{key}:{env_name}", name=env_name, service=service, scope=key
                )
                props = dict(
                    file=file,
                    line=line,
                    evidence=f"service {name} declares {env_name}",
                    confidence="service-scoped",
                    extractor="advanced",
                )
                ctx.graph.add_edge(service, "DECLARES_ENV", env, **props)
                ctx.graph.add_edge(f"File:{file}", "DECLARES_ENV", env, **props)
                ctx.compose_env[service, env_name].add(file)
            env_files = _yaml_value(config, "env_file")
            entries = env_files.value if isinstance(env_files, SequenceNode) else [env_files]
            for entry in entries:
                value = (
                    _scalar(_yaml_value(entry, "path"))
                    if isinstance(entry, MappingNode)
                    else _scalar(entry)
                )
                path = _relative(file, value)
                if path is not None and path in ctx.sources:
                    explicit_files.append((service, path))
                elif entry is not None:
                    ctx.warn(f"Unresolved or excluded service env_file: {file}:{name}")
    for file in ctx.sources:
        matches = [
            (service, context)
            for service, context in contexts
            if context == "." or file == context or file.startswith(context.rstrip("/") + "/")
        ]
        if matches:
            longest = max(len(context) for _, context in matches)
            ctx.owners[file].update(
                service for service, context in matches if len(context) == longest
            )
    for service, file in explicit_files:
        ctx.owners[file].add(service)
    ambiguous_groups: dict[tuple[str, ...], int] = defaultdict(int)
    for file, services in sorted(ctx.owners.items()):
        manifests = Counter(
            ctx.graph.nodes[service].properties["compose_file"] for service in services
        )
        ambiguous = any(count > 1 for count in manifests.values())
        if ambiguous:
            ambiguous_groups[tuple(sorted(services))] += 1
        for service in sorted(services):
            ctx.graph.add_edge(
                service,
                "OWNS_FILE",
                f"File:{file}",
                file=file,
                line=1,
                evidence="Compose build context or explicit env_file",
                confidence="shared-context" if ambiguous else "static-context",
            )
        ctx.graph.nodes[f"File:{file}"].properties["services"] = sorted(services)
        ctx.graph.nodes[f"File:{file}"].properties["service_scope_ambiguous"] = ambiguous
    for services, count in sorted(ambiguous_groups.items()):
        ctx.warn(
            f"Shared Compose build context leaves service ownership ambiguous for {count} files "
            f"({', '.join(services)})"
        )
    for service in ctx.service_keys:
        extensions = {
            Path(file).suffix for file, services in ctx.owners.items() if service in services
        }
        languages = [
            lang
            for suffix, lang in [
                (".py", "python"),
                (".ts", "node"),
                (".js", "node"),
                (".go", "go"),
                (".java", "java"),
                (".cs", "dotnet"),
            ]
            if suffix in extensions
        ]
        ctx.graph.nodes[service].properties["runtime"] = (
            ",".join(sorted(set(languages))) or "unknown"
        )


def _remove_projection(ctx: _Context, kinds: set[str]) -> None:
    retained = [
        edge
        for edge in ctx.graph.edges
        if edge.type == "DEPENDS_ON" and edge.properties.get("kind") not in kinds
    ]
    ctx.graph.remove_edges("DEPENDS_ON")
    for edge in retained:
        ctx.graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)


def _env_wrappers_and_settings(ctx: _Context) -> None:
    wrappers = set()
    for file, tree in ctx.py.items():
        os_names = {
            a.asname or a.name
            for n in tree.body
            if isinstance(n, ast.Import)
            for a in n.names
            if a.name == "os"
        }
        getters = {f"{name}.getenv" for name in os_names}
        objects = {f"{name}.environ" for name in os_names}
        settings, modules = set(), set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                if node.module == "os":
                    getters.update(a.asname or a.name for a in node.names if a.name == "getenv")
                    objects.update(a.asname or a.name for a in node.names if a.name == "environ")
                if node.module in {"pydantic_settings", "pydantic"}:
                    settings.update(
                        a.asname or a.name for a in node.names if a.name == "BaseSettings"
                    )
            if isinstance(node, ast.Import):
                modules.update(
                    a.asname or a.name
                    for a in node.names
                    if a.name in {"pydantic_settings", "pydantic"}
                )
        getters.update(f"{name}.get" for name in objects)
        for symbol in ctx.symbols_by_file[file].values():
            function = symbol.node
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            arguments = [*function.args.posonlyargs, *function.args.args]
            if not arguments:
                continue
            first = arguments[0].arg
            for node in ast.walk(function):
                key = None
                if isinstance(node, ast.Call) and _dotted(node.func) in getters and node.args:
                    key = node.args[0]
                elif (
                    isinstance(node, ast.Subscript)
                    and isinstance(node.ctx, ast.Load)
                    and _dotted(node.value) in objects
                ):
                    key = node.slice
                if (
                    isinstance(key, ast.Name)
                    and key.id == first
                    and ctx.symbol(file, node) == symbol
                ):
                    wrappers.add(symbol.id)
        settings.update(f"{module}.BaseSettings" for module in modules)
        for node in tree.body:
            if not isinstance(node, ast.ClassDef) or not any(
                _dotted(base) in settings
                and _resolve_symbol(ctx, file, _dotted(base), None) is None
                for base in node.bases
            ):
                continue
            prefix = ""
            for item in node.body:
                if isinstance(item, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "model_config" for t in item.targets
                ):
                    options = item.value.keywords if isinstance(item.value, ast.Call) else []
                    for option in options:
                        if option.arg == "env_prefix":
                            prefix = _literal(option.value)
            if prefix is None:
                ctx.warn(f"Unresolved Pydantic environment prefix: {file}:{node.lineno}")
                continue
            for setting_field in node.body:
                if (
                    not isinstance(setting_field, ast.AnnAssign)
                    or not isinstance(setting_field.target, ast.Name)
                    or not re.fullmatch(r"[A-Z][A-Z0-9_]*", setting_field.target.id)
                ):
                    continue
                if (
                    isinstance(setting_field.annotation, ast.Subscript)
                    and _dotted(setting_field.annotation.value).split(".")[-1] == "ClassVar"
                ):
                    continue
                key = prefix + setting_field.target.id
                if isinstance(setting_field.value, ast.Call):
                    aliases = [
                        kw
                        for kw in setting_field.value.keywords
                        if kw.arg in {"validation_alias", "alias"}
                    ]
                    if aliases:
                        key = _literal(aliases[-1].value)
                if key and ENV_KEY.fullmatch(key):
                    target = ctx.graph.add_node("EnvVar", key, name=key)
                    ctx.usage(
                        file,
                        setting_field.lineno,
                        "READS_ENV",
                        target,
                        f"Pydantic settings reads environment key {key}",
                        resolution="pydantic-settings",
                    )
    for file, tree in ctx.py.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            key = _literal(node.args[0])
            if not key or not ENV_KEY.fullmatch(key):
                continue
            target = _resolve_symbol(ctx, file, _dotted(node.func), ctx.symbol(file, node))
            if target and target.id in wrappers:
                env = ctx.graph.add_node("EnvVar", key, name=key)
                ctx.usage(
                    file,
                    node.lineno,
                    "READS_ENV",
                    env,
                    f"Environment helper reads key {key}",
                    resolution="env-helper",
                )


def _env_call_scope(ctx: _Context) -> None:
    # Persist function-level provenance on file evidence so browser compaction
    # can omit symbols without widening a key into every user of a shared helper.
    readers = [edge for edge in ctx.graph.edges if edge.type == "READS_ENV"]
    ctx.graph.remove_edges("READS_ENV")
    for edge in readers:
        properties = dict(edge.properties)
        if edge.source.startswith("File:"):
            owner = ctx.line_symbol(edge.source[5:], properties.get("line", 0))
            if owner:
                properties["reader_symbol"] = owner.id
                ctx.graph.add_edge(owner.id, edge.type, edge.target, **properties)
        ctx.graph.add_edge(edge.source, edge.type, edge.target, **properties)
    keys, callers = defaultdict(set), defaultdict(set)
    for edge in ctx.graph.edges:
        if edge.type == "READS_ENV" and edge.source.startswith("Symbol:"):
            keys[edge.source].add(ctx.graph.nodes[edge.target].properties["name"])
        elif edge.type == "CALLS":
            callers[edge.target].add(edge.source)
    queue = deque(keys)
    while queue:
        target = queue.popleft()
        for caller in callers[target]:
            if keys[target] - keys[caller]:
                keys[caller].update(keys[target])
                queue.append(caller)
    for edge in ctx.graph.edges:
        if edge.type == "DEPENDS_ON" and edge.properties.get("target_symbol"):
            edge.properties["env_keys"] = sorted(keys[edge.properties["target_symbol"]])


def _scope_environment(ctx: _Context) -> None:
    declarations: dict[str, list[Edge]] = defaultdict(list)
    readers = []
    compose_files = {
        ctx.graph.nodes[service].properties["compose_file"] for service in ctx.service_keys
    }
    for edge in list(ctx.graph.edges):
        target = ctx.graph.nodes[edge.target]
        if target.label != "EnvVar" or target.properties.get("service"):
            continue
        if edge.type == "DECLARES_ENV" and edge.source.startswith("File:"):
            declarations[target.properties["name"]].append(edge)
        elif edge.type == "READS_ENV" and edge.source.startswith("File:"):
            readers.append(edge)
        else:
            continue
        target.properties["scope"] = "repository-aggregate"
    for name, edges in declarations.items():
        for edge in edges:
            file = edge.source.removeprefix("File:")
            # Aggregate base-indexer declarations in the manifest contain every
            # service key. Only the exact per-service mapping is authoritative.
            if file in compose_files:
                continue
            for service in ctx.owners.get(file, set()):
                ctx.compose_env[service, name].add(file)
                key = ctx.service_keys[service]
                scoped = ctx.graph.add_node(
                    "EnvVar", f"{key}:{name}", name=name, service=service, scope=key
                )
                ctx.graph.add_edge(
                    edge.source,
                    "DECLARES_ENV",
                    scoped,
                    **{**edge.properties, "extractor": "advanced"},
                )
    for edge in readers:
        file = edge.source.removeprefix("File:")
        name = ctx.graph.nodes[edge.target].properties["name"]
        services = ctx.owners.get(file, set())
        if ctx.graph.nodes[edge.source].properties.get("service_scope_ambiguous"):
            continue
        if services:
            for service in sorted(services):
                key = ctx.service_keys[service]
                scoped = ctx.graph.add_node(
                    "EnvVar", f"{key}:{name}", name=name, service=service, scope=key
                )
                ctx.graph.add_edge(
                    edge.source, "READS_ENV", scoped, **{**edge.properties, "extractor": "advanced"}
                )
                for provider in sorted(ctx.compose_env[service, name]):
                    ctx.dependency(
                        file,
                        provider,
                        "env",
                        edge.properties.get("line", 1),
                        f"reads service-scoped environment key {name}",
                        "compose-service-env",
                        "service-scoped",
                    )
        else:
            for declaration in declarations[name]:
                provider = declaration.source.removeprefix("File:")
                if not ctx.owners.get(provider):
                    ctx.dependency(
                        file,
                        provider,
                        "env",
                        edge.properties.get("line", 1),
                        f"reads unscoped environment key {name}",
                        "env-key",
                        "heuristic",
                    )


def _http_clients(ctx: _Context) -> None:
    descriptors, parsed = {}, {}
    for file, tree in ctx.ts.items():
        if "axios" not in ctx.sources[file]:
            descriptors[file] = {}
            continue
        content = ctx.sources[file].encode()
        nodes = list(_ts_nodes(tree))
        parsed[file] = (content, nodes)
        descriptors[file] = _ts_http_clients(content, nodes)
    for file, tree in ctx.ts.items():
        clients = dict(descriptors[file])
        for binding in ctx.bindings[file]:
            matches = [descriptors.get(target, {}).get(binding.name) for target in binding.files]
            matches = {value for value in matches if value is not None}
            if len(matches) == 1:
                clients[binding.alias] = next(iter(matches))
            if binding.namespace:
                for target in binding.files:
                    for name, descriptor in descriptors.get(target, {}).items():
                        if name != "default":
                            clients[f"{binding.alias}.{name}"] = descriptor
        if not clients:
            continue
        content, nodes = (
            parsed[file] if file in parsed else (ctx.sources[file].encode(), list(_ts_nodes(tree)))
        )
        for route in _ts_http_routes(file, content, nodes, clients):
            key = f"{route.method} {route.origin or ''}{route.path}"
            properties = {"method": route.method, "path": route.path, "name": key}
            if route.origin:
                properties["origin"] = route.origin
            endpoint = ctx.graph.add_node("Endpoint", key, **properties)
            ctx.graph.add_edge(
                f"File:{file}",
                "CALLS_ROUTE",
                endpoint,
                file=file,
                line=route.line,
                evidence=key,
                **(
                    {"origin_unverified": True, "confidence": "heuristic"}
                    if route.unverified_origin
                    else {}
                ),
            )
            if route.unverified_origin:
                ctx.warn(f"HTTP client origin/options are unverified: {file}:{route.line}")


def _scope_http(ctx: _Context) -> None:
    providers: dict[tuple[str, str], list[tuple[str, str, str | None]]] = defaultdict(list)
    calls = []
    for edge in list(ctx.graph.edges):
        if not edge.source.startswith("File:") or edge.type not in {"EXPOSES_ROUTE", "CALLS_ROUTE"}:
            continue
        endpoint = ctx.graph.nodes[edge.target]
        if endpoint.label != "Endpoint" or endpoint.properties.get("service"):
            continue
        file = edge.source.removeprefix("File:")
        method, path = endpoint.properties.get("method"), endpoint.properties.get("path")
        if not method or not path:
            continue
        if edge.type == "CALLS_ROUTE":
            calls.append(edge)
            continue
        endpoint.properties["scope"] = "repository-aggregate"
        services = ctx.owners.get(file, set())
        ambiguous = ctx.graph.nodes[edge.source].properties.get("service_scope_ambiguous")
        if not services or ambiguous:
            providers[method, _normalize_route_path(path)].append((file, edge.target, None))
        if ambiguous:
            continue
        for service in sorted(services):
            key = ctx.service_keys[service]
            target = ctx.graph.add_node(
                "Endpoint",
                f"{key}:{method} {path}",
                name=f"{method} {path}",
                method=method,
                path=path,
                service=service,
                scope=key,
            )
            ctx.graph.add_edge(
                edge.source, "EXPOSES_ROUTE", target, **{**edge.properties, "extractor": "advanced"}
            )
            providers[method, _normalize_route_path(path)].append((file, target, service))
    for edge in calls:
        file = edge.source.removeprefix("File:")
        endpoint = ctx.graph.nodes[edge.target]
        method, path = endpoint.properties["method"], endpoint.properties["path"]
        candidates = list(set(providers[method, _normalize_route_path(path)]))
        origin = endpoint.properties.get("origin")
        resolution, confidence = "method-path", "heuristic"
        if origin:
            try:
                host = urlsplit(origin).hostname
            except ValueError:
                continue
            caller_manifests = {
                ctx.graph.nodes[s].properties["compose_file"] for s in ctx.owners.get(file, set())
            }
            matching = {
                service
                for service in ctx.service_keys
                if ctx.graph.nodes[service].properties["name"] == host
                and (
                    not caller_manifests
                    or ctx.graph.nodes[service].properties["compose_file"] in caller_manifests
                )
            }
            candidates = [candidate for candidate in candidates if candidate[2] in matching]
            resolution, confidence = "compose-service-host", "service-scoped"
        else:
            local = [
                candidate for candidate in candidates if candidate[2] in ctx.owners.get(file, set())
            ]
            if local:
                candidates = local
            if any(candidate[2] for candidate in candidates):
                resolution = "relative-service-route"
        files = {candidate[0] for candidate in candidates}
        if len(files) != 1:
            if len(files) > 1:
                ctx.warn(
                    f"Ambiguous service-aware HTTP target: {file}:{edge.properties.get('line', 1)}"
                )
            continue
        provider = next(iter(files))
        if origin:
            old_warning = (
                f"Unresolved HTTP origin: {file}:{edge.properties.get('line', 1)} "
                f"({method} {origin}{path}); no local dependency inferred"
            )
            ctx.graph.warnings = [
                warning for warning in ctx.graph.warnings if warning != old_warning
            ]
        ctx.dependency(
            file,
            provider,
            "http",
            edge.properties.get("line", 1),
            f"{method} {path}",
            resolution,
            confidence,
        )
        for _, target, _ in sorted(candidates):
            if target != edge.target:
                ctx.graph.add_edge(
                    edge.source,
                    "CALLS_ROUTE",
                    target,
                    **{**edge.properties, "resolution": resolution, "extractor": "advanced"},
                )
            declared = ctx.graph.nodes[target]
            aggregate = f"Endpoint:{method} {declared.properties['path']}"
            if aggregate in ctx.graph.nodes and aggregate != edge.target:
                ctx.graph.add_edge(
                    edge.source,
                    "CALLS_ROUTE",
                    aggregate,
                    **{**edge.properties, "resolution": resolution, "extractor": "advanced"},
                )


def _configured_prefix(ctx: _Context, file: str, node) -> str | None:
    literal = _literal(node)
    if literal is not None:
        return literal
    if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
        return None
    sources = {(file, node.value.id)}
    for binding in ctx.bindings[file]:
        if binding.alias == node.value.id and not binding.namespace:
            sources.update((target, binding.name) for target in binding.files)
    values = set()
    for source, name in sources:
        for assignment in ctx.py.get(source, ast.Module(body=[], type_ignores=[])).body:
            if (
                not isinstance(assignment, ast.Assign)
                or not any(
                    isinstance(target, ast.Name) and target.id == name
                    for target in assignment.targets
                )
                or not isinstance(assignment.value, ast.Call)
            ):
                continue
            settings = _resolve_symbol(ctx, source, _dotted(assignment.value.func), None)
            if settings and isinstance(settings.node, ast.ClassDef):
                for field_node in settings.node.body:
                    if (
                        isinstance(field_node, ast.AnnAssign)
                        and isinstance(field_node.target, ast.Name)
                        and field_node.target.id == node.attr
                    ):
                        value = _literal(field_node.value)
                        if value is not None and (not value or value.startswith("/")):
                            values.add(value)
    if len(values) == 1:
        ctx.warn(f"Router prefix uses an overridable settings default: {file}:{node.lineno}")
        return next(iter(values))
    return None


@dataclass(frozen=True)
class _RouteRecord:
    file: str
    symbol: str
    method: str
    path: str
    line: int


def _mounted_routes(ctx: _Context) -> None:
    objects: dict[tuple[str, str], tuple[str | None, bool]] = {}
    routes: dict[tuple[str, str], list[_RouteRecord]] = defaultdict(list)
    mounts: dict[tuple[str, str], list[tuple[tuple[str, str], str | None, bool]]] = defaultdict(
        list
    )
    handled: set[tuple[str, int]] = set()
    for file, tree in ctx.py.items():
        factories = {"FastAPI", "APIRouter", "Flask", "Blueprint"}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in {"fastapi", "flask"}:
                factories.update(
                    a.asname or a.name
                    for a in node.names
                    if a.name in {"FastAPI", "APIRouter", "Flask", "Blueprint"}
                )
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(
                node.value, ast.Call
            ):
                continue
            call = node.value
            factory = _dotted(call.func).split(".")[-1]
            if factory not in factories:
                continue
            prefix_node = next(
                (k.value for k in call.keywords if k.arg in {"prefix", "url_prefix"}), None
            )
            prefix = _configured_prefix(ctx, file, prefix_node) if prefix_node is not None else ""
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    objects[file, target.id] = (prefix, factory in {"FastAPI", "Flask"})
    base_lines = {
        (edge.source.removeprefix("File:"), edge.properties.get("line"))
        for edge in ctx.graph.edges
        if edge.type == "EXPOSES_ROUTE" and edge.source.startswith("File:")
    }

    def resolve(file: str, name: str) -> tuple[str, str] | None:
        if (file, name) in objects:
            return file, name
        found = set()
        for binding in ctx.bindings[file]:
            if name == binding.alias and not binding.namespace:
                wanted = binding.name
            elif binding.namespace and name.startswith(binding.alias + "."):
                wanted = name[len(binding.alias) + 1 :]
            else:
                continue
            found.update(
                (target, wanted) for target in binding.files if (target, wanted) in objects
            )
        return next(iter(found)) if len(found) == 1 else None

    for file, tree in ctx.py.items():
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            symbol = ctx.by_node.get((file, id(node)))
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(
                    decorator.func, ast.Attribute
                ):
                    continue
                method = decorator.func.attr.upper()
                if method not in METHODS | {"ROUTE", "API_ROUTE"}:
                    continue
                receiver = _dotted(decorator.func.value)
                key = resolve(file, receiver)
                if key is None and (file, decorator.lineno) in base_lines:
                    key = (file, receiver)
                    objects.setdefault(key, ("", False))
                if key is None or symbol is None:
                    continue
                handled.add((file, decorator.lineno))
                path_node = (
                    decorator.args[0]
                    if decorator.args
                    else next(
                        (k.value for k in decorator.keywords if k.arg in {"path", "rule"}), None
                    )
                )
                path = _literal(path_node)
                if not path or not path.startswith("/"):
                    continue
                methods = [method] if method in METHODS else ["GET"]
                declared = next((k.value for k in decorator.keywords if k.arg == "methods"), None)
                if method not in METHODS and declared is not None:
                    if isinstance(declared, (ast.List, ast.Tuple, ast.Set)):
                        methods = [(_literal(item) or "").upper() for item in declared.elts]
                    elif not (isinstance(declared, ast.Constant) and declared.value is None):
                        methods = []
                if not all(verb in METHODS for verb in methods):
                    methods = []
                for verb in methods:
                    routes[key].append(_RouteRecord(file, symbol.id, verb, path, decorator.lineno))
    incoming = set()
    for file, tree in ctx.py.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            operation = node.func.attr
            if operation not in {"include_router", "register_blueprint", "mount"}:
                continue
            parent = resolve(file, _dotted(node.func.value))
            index = 1 if operation == "mount" else 0
            child_node = (
                node.args[index]
                if len(node.args) > index
                else next(
                    (k.value for k in node.keywords if k.arg in {"router", "blueprint", "app"}),
                    None,
                )
            )
            child = resolve(file, _dotted(child_node))
            if parent is None or child is None:
                ctx.warn(f"Unresolved router mount: {file}:{node.lineno}")
                continue
            if operation == "mount":
                prefix_node = (
                    node.args[0]
                    if node.args
                    else next((k.value for k in node.keywords if k.arg == "path"), None)
                )
            else:
                prefix_node = next(
                    (k.value for k in node.keywords if k.arg in {"prefix", "url_prefix"}), None
                )
            prefix = _configured_prefix(ctx, file, prefix_node) if prefix_node is not None else ""
            # Flask registration overrides a Blueprint default URL prefix.
            override = operation == "register_blueprint" and prefix_node is not None
            mounts[parent].append((child, prefix, override))
            incoming.add(child)
    output: list[tuple[_RouteRecord, str]] = []

    traversed = set()

    def walk(key: tuple[str, str], prefix: str, visited: set, override: bool = False) -> None:
        if key in visited or len(visited) > 64:
            ctx.warn(f"Cyclic or deeply nested router mount: {key[0]}")
            return
        traversed.add(key)
        local, _ = objects[key]
        if override:
            local = ""
        if local is None:
            ctx.warn(f"Unresolved mounted router prefix: {key[0]}")
            return
        combined = prefix + local
        output.extend((route, combined + route.path) for route in routes[key])
        for child, mount_prefix, child_override in mounts[key]:
            if mount_prefix is None:
                ctx.warn(f"Unresolved mounted router prefix: {key[0]}")
                continue
            walk(child, combined + mount_prefix, visited | {key}, child_override)

    for key in sorted(objects):
        if key not in incoming:
            walk(key, "", set())
    for key in sorted(set(objects) - traversed):
        if routes[key] or mounts[key]:
            ctx.warn(f"Unrooted or unresolved router mount: {key[0]}")
    retained = [
        edge
        for edge in ctx.graph.edges
        if edge.type == "EXPOSES_ROUTE"
        and (edge.source.removeprefix("File:"), edge.properties.get("line")) not in handled
    ]
    ctx.graph.remove_edges("EXPOSES_ROUTE")
    for edge in retained:
        ctx.graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
    for route, path in output:
        endpoint = ctx.graph.add_node(
            "Endpoint",
            f"{route.method} {path}",
            name=f"{route.method} {path}",
            method=route.method,
            path=path,
        )
        ctx.graph.add_edge(
            f"File:{route.file}",
            "EXPOSES_ROUTE",
            endpoint,
            file=route.file,
            line=route.line,
            evidence=f"{route.method} {path}",
            handler=route.symbol,
            resolution="static-router-mount",
            extractor="advanced",
        )


def _route_symbols(ctx: _Context) -> None:
    for edge in list(ctx.graph.edges):
        if not edge.source.startswith("File:") or edge.type not in {"EXPOSES_ROUTE", "CALLS_ROUTE"}:
            continue
        file = edge.source.removeprefix("File:")
        line = edge.properties.get("line", 1)
        symbol_id = edge.properties.get("handler")
        symbol = ctx.symbols.get(symbol_id) if symbol_id else ctx.line_symbol(file, line)
        if symbol:
            ctx.graph.add_edge(symbol.id, edge.type, edge.target, **edge.properties)


_TABLE = r'(?:[A-Za-z_][\w$]*|"[A-Za-z_][\w$]*"|`[A-Za-z_][\w$]*`|\[[A-Za-z_][\w$]*\])'
_TABLE_PATH = rf"{_TABLE}(?:\s*\.\s*{_TABLE})?"
_SQL = [
    ("READS_CONTRACT", re.compile(rf"\b(?:FROM|JOIN)\s+({_TABLE_PATH})", re.I)),
    (
        "WRITES_CONTRACT",
        re.compile(
            rf"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+({_TABLE_PATH})",
            re.I,
        ),
    ),
    (
        "DECLARES_CONTRACT",
        re.compile(rf"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({_TABLE_PATH})", re.I),
    ),
    (
        "WRITES_CONTRACT",
        re.compile(rf"\b(?:ALTER|DROP)\s+TABLE\s+(?:IF\s+EXISTS\s+)?({_TABLE_PATH})", re.I),
    ),
]


def _table(ctx: _Context, name: str, file: str) -> str | None:
    name = re.sub(r'[\s"`\[\]]', "", name).lower()
    if not re.fullmatch(r"[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?", name):
        return None
    owners = ctx.owners.get(file, set())
    identities = [ctx.service_databases[owner] for owner in owners]
    known = set().union(*identities) if identities else set()
    if known and (len(known) != 1 or any(len(identity) != 1 for identity in identities)):
        ctx.warn(f"SQL database identity is ambiguous; contract links suppressed: {file}")
        return None
    database = next(iter(known)) if known else ""
    key = f"sql:{database + ':' if database else ''}{name}"
    database_properties = {}
    if database:
        existing = ctx.graph.nodes.get(f"Contract:{key}")
        services = set(existing.properties.get("database_services", [])) if existing else set()
        services.update(ctx.graph.nodes[owner].properties["name"] for owner in owners)
        database_properties = {
            "database_scope": database,
            "database_services": sorted(services),
            "summary": (
                f"Table {name}; explicit database identity used by {', '.join(sorted(services))}"
            ),
        }
    return ctx.graph.add_node(
        "Contract",
        key,
        name=name,
        kind="sql_table",
        scope="database" if database else "repository",
        **database_properties,
        confidence="heuristic",
    )


def _sql_text(ctx: _Context, file: str, query: str, line: int) -> None:
    # Strip SQL values/comments while keeping newlines and quoted identifiers.
    sanitized = re.sub(
        r"--[^\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*'",
        lambda m: "\n" * m.group().count("\n") or " ",
        query,
    )
    ctes = {
        match.group(1).lower()
        for match in re.finditer(r"(?:\bWITH|,)\s*([A-Za-z_]\w*)\s+AS\s*\(", sanitized, re.I)
    }
    for relation, pattern in _SQL:
        for match in pattern.finditer(sanitized):
            table_name = match.group(1)
            if table_name.lower() in ctes:
                continue
            if contract := _table(ctx, table_name, file):
                at = line + sanitized[: match.start()].count("\n")
                ctx.usage(
                    file,
                    at,
                    relation,
                    contract,
                    f"SQL {relation.removesuffix('_CONTRACT').lower()} table "
                    f"{ctx.graph.nodes[contract].properties['name']}",
                    confidence="heuristic",
                    schema_change=bool(re.match(r"(?:ALTER|DROP)\s+TABLE\b", match.group(), re.I)),
                )


def _sql_contracts(ctx: _Context) -> None:
    for symbol in ctx.symbols.values():
        if symbol.kind != "class" or not isinstance(symbol.node, ast.ClassDef):
            continue
        table_name = None
        for item in symbol.node.body:
            if isinstance(item, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__tablename__" for t in item.targets
            ):
                table_name = _literal(item.value)
        is_table = any(
            keyword.arg == "table"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in symbol.node.keywords
        )
        if table_name is None and is_table:
            table_name = symbol.name.lower()
        if table_name and (contract := _table(ctx, table_name, symbol.file)):
            ctx.model_tables[symbol.id] = contract
            ctx.usage(
                symbol.file,
                symbol.start,
                "DECLARES_CONTRACT",
                contract,
                f"model declares table {table_name}",
                symbol,
            )
    for file, source in ctx.sources.items():
        if Path(file).suffix.lower() == ".sql":
            _sql_text(ctx, file, source, 1)
    for file, tree in ctx.py.items():
        op_aliases = {
            a.asname or a.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "alembic"
            for a in node.names
            if a.name == "op"
        }
        selectors = {
            a.asname or a.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module in {"sqlmodel", "sqlalchemy"}
            for a in node.names
            if a.name in {"select", "update", "delete", "insert"}
        }
        modules = {
            a.asname or a.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for a in node.names
            if a.name in {"sqlalchemy", "sqlmodel"}
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = _dotted(node.func)
            operation = function.split(".")[-1]
            if operation in {"execute", "executemany", "exec_driver_sql", "text", "query"}:
                if node.args and (query := _literal(node.args[0])):
                    _sql_text(ctx, file, query, node.lineno)
            if isinstance(node.func, ast.Attribute) and _dotted(node.func.value) in op_aliases:
                if operation in {
                    "create_table",
                    "drop_table",
                    "add_column",
                    "drop_column",
                    "alter_column",
                    "rename_table",
                    "create_index",
                }:
                    index = 1 if operation == "create_index" else 0
                    if len(node.args) > index and (name := _literal(node.args[index])):
                        if contract := _table(ctx, name, file):
                            relation = (
                                "DECLARES_CONTRACT"
                                if operation == "create_table"
                                else "WRITES_CONTRACT"
                            )
                            ctx.usage(
                                file,
                                node.lineno,
                                relation,
                                contract,
                                f"Alembic {operation} table {name}",
                                schema_change=True,
                            )
                    if operation == "rename_table" and len(node.args) > 1:
                        name = _literal(node.args[1])
                        if name and (contract := _table(ctx, name, file)):
                            ctx.usage(
                                file,
                                node.lineno,
                                "DECLARES_CONTRACT",
                                contract,
                                f"Alembic rename target table {name}",
                                schema_change=True,
                            )
            is_selector = function in selectors or (
                isinstance(node.func, ast.Attribute)
                and _dotted(node.func.value) in modules
                and operation in {"select", "update", "delete", "insert"}
            )
            model_reference = node.args[0] if node.args else None
            relation = "READS_CONTRACT" if operation in {"select", "get"} else "WRITES_CONTRACT"
            if operation == "add" and isinstance(model_reference, ast.Call):
                model_reference = model_reference.func
            if is_selector or operation in {"get", "add"}:
                target = _resolve_symbol(
                    ctx, file, _dotted(model_reference), ctx.symbol(file, node)
                )
                if target and target.id in ctx.model_tables:
                    declared = ctx.graph.nodes[ctx.model_tables[target.id]]
                    contract = _table(ctx, declared.properties["name"], file)
                    if contract:
                        ctx.usage(
                            file,
                            node.lineno,
                            relation,
                            contract,
                            f"model {operation} uses table",
                            confidence="heuristic",
                        )
    for file, tree in ctx.ts.items():
        content = ctx.sources[file].encode()
        for node in _ts_nodes(tree):
            if node.type != "call_expression":
                continue
            function = _ts_text(node.child_by_field_name("function"), content).split(".")[-1]
            if function not in {"query", "execute", "sql", "$queryRaw", "$executeRaw"}:
                continue
            arguments = node.child_by_field_name("arguments")
            args = (
                arguments.named_children
                if arguments and arguments.type == "arguments"
                else [arguments]
            )
            if args and (query := _ts_string(args[0], content)):
                _sql_text(ctx, file, query, node.start_point.row + 1)


def _proto_contracts(ctx: _Context) -> None:
    definitions: dict[str, set[tuple[str, str]]] = defaultdict(set)
    by_short: dict[str, set[str]] = defaultdict(set)
    trees = {}
    proto_nodes = {}
    packages = {}
    for file, source in ctx.sources.items():
        if Path(file).suffix != ".proto":
            continue
        content = source.encode()
        tree = get_parser("proto").parse(content)
        trees[file] = tree
        if tree.root_node.has_error:
            ctx.warn(f"Protobuf syntax errors; partial extraction: {file}")
        package_nodes = [node for node in tree.root_node.named_children if node.type == "package"]
        package = ""
        if package_nodes:
            package = next(
                (
                    _ts_text(child, content)
                    for child in package_nodes[0].named_children
                    if child.type == "full_ident"
                ),
                "",
            )
        packages[file] = package
        for node in _ts_nodes(tree):
            if node.type not in {"message", "service"}:
                continue
            name = next(
                (
                    _ts_text(child, content)
                    for child in node.named_children
                    if child.type in {"message_name", "service_name"}
                ),
                "",
            )
            if not re.fullmatch(r"[A-Za-z_]\w*", name):
                continue
            parent = node.parent
            enclosing = []
            while parent:
                if parent.type == "message":
                    enclosing.append(
                        next(
                            (
                                _ts_text(child, content)
                                for child in parent.named_children
                                if child.type == "message_name"
                            ),
                            "",
                        )
                    )
                parent = parent.parent
            qualified = ".".join(part for part in [package, *reversed(enclosing), name] if part)
            contract = ctx.graph.add_node(
                "Contract",
                f"proto:{qualified}",
                name=qualified,
                short_name=name,
                kind=f"proto_{node.type}",
                package=package,
                file=file,
                scope="protobuf-package",
            )
            definitions[qualified].add((contract, file))
            by_short[name].add(contract)
            proto_nodes[file, node.id] = contract
            ctx.usage(
                file,
                node.start_point.row + 1,
                "DECLARES_CONTRACT",
                contract,
                f"protobuf declares {node.type} {qualified}",
            )
    for qualified, declarations in definitions.items():
        if len(declarations) > 1:
            contract = next(iter(declarations))[0]
            ctx.graph.nodes[contract].properties.pop("file", None)
            ctx.graph.nodes[contract].properties.update(
                ambiguous=True, files=sorted(file for _, file in declarations)
            )
            by_short[ctx.graph.nodes[contract].properties["short_name"]].discard(contract)
            ctx.warn(f"Ambiguous protobuf declaration: {qualified}")
    for file, tree in trees.items():
        content = ctx.sources[file].encode()
        for node in _ts_nodes(tree):
            if node.type == "import":
                raw = next(
                    (
                        _ts_text(child, content)
                        for child in node.named_children
                        if "str" in child.type
                    ),
                    "",
                )
                try:
                    path = ast.literal_eval(raw)
                except (SyntaxError, ValueError):
                    continue
                matches = {
                    candidate for candidate in (path, _relative(file, path)) if candidate in trees
                }
                if len(matches) == 1:
                    provider = next(iter(matches))
                    ctx.graph.add_edge(
                        f"File:{file}",
                        "IMPORTS",
                        f"File:{provider}",
                        file=file,
                        line=node.start_point.row + 1,
                        evidence="protobuf imports schema",
                    )
                    ctx.dependency(
                        file,
                        provider,
                        "contract",
                        node.start_point.row + 1,
                        "protobuf imports schema",
                        "proto-import",
                    )
            elif node.type == "rpc":
                parent = node.parent
                while parent and (file, parent.id) not in proto_nodes:
                    parent = parent.parent
                if parent is None:
                    continue
                service = proto_nodes[file, parent.id]
                method = next(
                    (
                        _ts_text(child, content)
                        for child in node.named_children
                        if child.type == "rpc_name"
                    ),
                    "",
                )
                service_name = ctx.graph.nodes[service].properties["name"]
                if not method:
                    continue
                path = f"/{service_name}/{method}"
                endpoint = ctx.graph.add_node(
                    "Endpoint", f"GRPC {path}", name=f"GRPC {path}", method="GRPC", path=path
                )
                props = dict(
                    file=file, line=node.start_point.row + 1, evidence=f"gRPC method {path}"
                )
                ctx.graph.add_edge(f"File:{file}", "EXPOSES_ROUTE", endpoint, **props)
                ctx.graph.add_edge(service, "EXPOSES_ROUTE", endpoint, **props)
            if node.type != "message_or_enum_type":
                continue
            name = _ts_text(node, content).lstrip(".")
            options = [name, ".".join(p for p in [packages[file], name] if p)]
            parent = node.parent
            owner = None
            while parent:
                if (file, parent.id) in proto_nodes:
                    owner = proto_nodes[file, parent.id]
                    owner_name = ctx.graph.nodes[owner].properties["name"]
                    options.append(owner_name + "." + name)
                    break
                parent = parent.parent
            matches = {
                declaration for option in options for declaration in definitions.get(option, set())
            }
            if len(matches) == 1:
                contract, provider = next(iter(matches))
                ctx.usage(
                    file,
                    node.start_point.row + 1,
                    "READS_CONTRACT",
                    contract,
                    f"protobuf references type {name}",
                )
                if owner and owner != contract:
                    ctx.graph.add_edge(
                        owner,
                        "USES_CONTRACT",
                        contract,
                        file=file,
                        line=node.start_point.row + 1,
                        evidence=f"references {name}",
                    )
                ctx.dependency(
                    file,
                    provider,
                    "contract",
                    node.start_point.row + 1,
                    f"protobuf references type {name}",
                    "proto-type",
                )
    _generated_references(ctx, by_short, set(trees))


def _generated_references(
    ctx: _Context, by_short: dict[str, set[str]], proto_files: set[str]
) -> None:
    stems = {Path(file).stem for file in proto_files}
    packages = {
        node.properties.get("package", "").lower()
        for node in ctx.graph.nodes.values()
        if node.label == "Contract" and node.properties.get("kind", "").startswith("proto_")
    }

    def generated(module: str) -> bool:
        return (
            any(part in module.lower() for part in ("pb2", "proto", "generated", "grpc"))
            or any(stem in re.split(r"[./]", module) for stem in stems)
            or any(
                package
                and re.search(r"(?:^|[^\w.])" + re.escape(package) + r"(?:\.|$)", module.lower())
                for package in packages
            )
        )

    def contract(name: str, module: str = "") -> str | None:
        name = re.sub(r"(?:Stub|Servicer|Client|Server)$", "", name)
        if name.startswith("New"):
            name = name[3:]
        choices = set(by_short.get(name, set()))
        if len(choices) > 1 and module:
            module_stem = re.split(r"[./]", module)[-1]
            module_stem = re.sub(r"_pb2(?:_grpc)?$", "", module_stem)
            choices = {
                choice
                for choice in choices
                if Path(ctx.graph.nodes[choice].properties.get("file", "")).stem == module_stem
            }
        return next(iter(choices)) if len(choices) == 1 else None

    for file, tree in ctx.py.items():
        aliases, namespaces = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and generated(node.module or ""):
                for alias in node.names:
                    if target := contract(alias.name, node.module or ""):
                        aliases[alias.asname or alias.name] = target
                    elif alias.name.endswith(("_pb2", "_pb2_grpc")):
                        namespaces[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Import):
                namespaces.update(
                    {
                        alias.asname or alias.name: alias.name
                        for alias in node.names
                        if generated(alias.name)
                    }
                )
        for node in ast.walk(tree):
            target = None
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                target = aliases.get(node.id)
                owner = ctx.symbol(file, node)
                if owner and node.id in owner.bound:
                    target = None
            elif isinstance(node, ast.Attribute) and _dotted(node.value) in namespaces:
                target = contract(node.attr, namespaces[_dotted(node.value)])
            if target:
                ctx.usage(
                    file,
                    node.lineno,
                    "READS_CONTRACT",
                    target,
                    "references generated protobuf type",
                    confidence="generated-type-name",
                )
    for file, tree in ctx.ts.items():
        content = ctx.sources[file].encode()
        aliases, namespaces = {}, {}
        for node in _ts_nodes(tree):
            if node.type != "import_statement":
                continue
            module = _ts_string(node.child_by_field_name("source"), content)
            if not module or not generated(module):
                continue
            for child in _ts_descendants(node):
                if child.type == "import_specifier":
                    name = child.child_by_field_name("name")
                    alias = child.child_by_field_name("alias") or name
                    if name and alias and (target := contract(_ts_text(name, content), module)):
                        aliases[_ts_text(alias, content)] = target
                elif child.type == "namespace_import":
                    alias = next(
                        (part for part in child.named_children if part.type == "identifier"), None
                    )
                    if alias:
                        namespaces[_ts_text(alias, content)] = module
        for node in _ts_nodes(tree):
            if node.type in {"member_expression", "nested_type_identifier"}:
                obj = node.child_by_field_name("object") or node.child_by_field_name("module")
                name = node.child_by_field_name("property") or node.child_by_field_name("name")
                module = namespaces.get(_ts_text(obj, content))
                target = contract(_ts_text(name, content), module) if name and module else None
                if target:
                    ctx.usage(
                        file,
                        node.start_point.row + 1,
                        "READS_CONTRACT",
                        target,
                        "references generated protobuf type",
                        confidence="generated-type-name",
                    )
            if node.type not in {"identifier", "type_identifier"}:
                continue
            parent = node.parent
            while parent and parent.type != "import_statement":
                parent = parent.parent
            if parent is None and (target := aliases.get(_ts_text(node, content))):
                ctx.usage(
                    file,
                    node.start_point.row + 1,
                    "READS_CONTRACT",
                    target,
                    "references generated protobuf type",
                    confidence="generated-type-name",
                )
    for file, source in ctx.sources.items():
        if Path(file).suffix not in {".go", ".java", ".cs"}:
            continue
        # This coverage is explicitly name/provenance based, not a language call graph.
        uncommented = re.sub(
            r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
            lambda match: (
                match.group()
                if match.group().startswith('"')
                else "\n" * match.group().count("\n") or " "
            ),
            source,
        )
        tokens = re.finditer(r'"(?:\\.|[^"\\])*"|`[^`]*`|\b(?:import|using)\b', uncommented)
        statements = [
            re.match(
                r"(?:import\s*(?:\([\s\S]*?\)|[^;\n]+)|using\s+[^;\n]+)",
                uncommented[token.start() :],
            )
            for token in tokens
            if token.group() in {"import", "using"}
        ]
        if not any(statement and generated(statement.group()) for statement in statements):
            continue
        sanitized = re.sub(
            r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|`[^`]*`',
            lambda match: "\n" * match.group().count("\n") or " ",
            uncommented,
        )
        for match in re.finditer(r"\b([A-Z]\w*)\b", sanitized):
            if target := contract(match.group(1)):
                line = sanitized[: match.start()].count("\n") + 1
                ctx.usage(
                    file,
                    line,
                    "READS_CONTRACT",
                    target,
                    "references generated protobuf type",
                    confidence="generated-type-name",
                )


def _contract_projection(ctx: _Context) -> None:
    providers: dict[str, set[str]] = defaultdict(set)
    for edge in ctx.graph.edges:
        if (
            edge.type == "DECLARES_CONTRACT" or edge.properties.get("schema_change")
        ) and edge.source.startswith("File:"):
            providers[edge.target].add(edge.source.removeprefix("File:"))
    for edge in list(ctx.graph.edges):
        sql_declaration = (
            edge.type == "DECLARES_CONTRACT"
            and ctx.graph.nodes[edge.target].properties.get("kind") == "sql_table"
        )
        if (
            edge.type in {"READS_CONTRACT", "WRITES_CONTRACT"} or sql_declaration
        ) and edge.source.startswith("File:"):
            file = edge.source.removeprefix("File:")
            for provider in sorted(providers[edge.target]):
                ctx.dependency(
                    file,
                    provider,
                    "contract",
                    edge.properties.get("line", 1),
                    f"uses contract {ctx.graph.nodes[edge.target].properties['name']}",
                    "contract-declaration",
                    edge.properties.get("confidence", "static"),
                )


def enrich_source_graph(graph: Graph, root: Path) -> None:
    """Enrich one indexed snapshot in place; repeated calls on it are idempotent."""
    if graph.metadata.get("source_enrichment") == 1:
        return
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Source enrichment requires a repository directory")
    ctx = _Context(graph, _sources(graph, root))
    for file, source in ctx.sources.items():
        if Path(file).suffix == ".py":
            _python_symbols(ctx, file, source)
        elif Path(file).suffix.lower() in JS_SUFFIXES:
            _typescript_symbols(ctx, file, source)
    _calls(ctx)
    _services(ctx)
    _mounted_routes(ctx)
    _http_clients(ctx)
    _remove_projection(ctx, {"env", "http"})
    _env_wrappers_and_settings(ctx)
    _scope_environment(ctx)
    _env_call_scope(ctx)
    _scope_http(ctx)
    _route_symbols(ctx)
    _sql_contracts(ctx)
    _proto_contracts(ctx)
    _contract_projection(ctx)
    if not any(
        edge.type == "DEPENDS_ON"
        and edge.properties.get("kind") == "env"
        and edge.properties.get("resolution") == "env-key"
        for edge in graph.edges
    ):
        obsolete = (
            "Environment dependencies match unscoped key names; service ownership is unverified"
        )
        graph.warnings = [warning for warning in graph.warnings if warning != obsolete]
    if any(
        node.label == "Contract"
        and node.properties.get("kind") == "sql_table"
        and node.properties.get("scope") == "repository"
        for node in graph.nodes.values()
    ):
        ctx.warn(
            "SQL contract names are repository-scoped; database/catalog identity is unverified"
        )
    graph.metadata["source_enrichment"] = 1
    graph.metadata["source_coverage"] = {
        "calls": "static local/import aliases; runtime dispatch and rebinding unresolved",
        "services": "Compose build contexts and explicit env_file; volumes/proxies unresolved",
        "sql": (
            "literal SQL/models/Alembic; literal Compose database URLs scoped; "
            "other identities unknown"
        ),
        "protobuf": "schema declarations and provenance-based generated type references",
    }
    graph.warnings = sorted(set(graph.warnings))
