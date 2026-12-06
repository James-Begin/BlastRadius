"""Static source enrichment: services, symbol calls, router mounts and contracts.

This pass consumes only files admitted by the base indexer. It never imports source
modules, evaluates expressions, or exports source bodies, literals or env values.
Unresolved dispatch, database identities and runtime configuration remain unknown.
"""

from __future__ import annotations

import ast
import posixpath
import re
import stat
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .graph import Edge, Graph
from .indexer import (
    DOTENV_KEY,
    ENV_KEY,
    JS_SUFFIXES,
    MAX_FILE_BYTES,
    METHODS,
    _canonical_route_path,
    _dotted,
    _Import,
    _literal,
    _parse_python_ast,
    _parse_ts_content,
    _proxy_strip_prefixes,
    _resolve_js,
    _resolve_python,
    _strip_comments_keep_strings,
    _ts_string,
    _ts_text,
    _tsconfig_paths,
    _workspace_js_packages,
    _yaml_value,
    get_parser,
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
class _PyBuckets:
    defs: list[ast.AST] = field(default_factory=list)
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=list)
    classes: list[ast.ClassDef] = field(default_factory=list)
    assigns: list[ast.AST] = field(default_factory=list)
    imports: list[ast.Import | ast.ImportFrom] = field(default_factory=list)
    calls: list[ast.Call] = field(default_factory=list)
    attrs: list[ast.Attribute] = field(default_factory=list)


_TS_FLAT_CACHE: dict[int, list] = {}


@dataclass
class _Context:
    graph: Graph
    sources: dict[str, str]
    py: dict[str, ast.Module] = field(default_factory=dict)
    ts: dict[str, object] = field(default_factory=dict)
    py_buckets: dict[str, _PyBuckets] = field(default_factory=dict)
    tsconfigs: list = field(default_factory=list)
    workspace_pkgs: dict = field(default_factory=dict)
    barrel_imports: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    parents: dict[str, dict] = field(default_factory=dict)
    symbols: dict[str, _Symbol] = field(default_factory=dict)
    symbols_by_file: dict[str, list[_Symbol]] = field(default_factory=lambda: defaultdict(list))
    by_node: dict[tuple[str, int], _Symbol] = field(default_factory=dict)
    bindings: dict[str, list[_Binding]] = field(default_factory=lambda: defaultdict(list))
    owners: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    service_keys: dict[str, str] = field(default_factory=dict)
    compose_env: dict[tuple[str, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    model_tables: dict[str, str] = field(default_factory=dict)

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
            for s in self.symbols_by_file.get(file, ())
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
    ) -> None:
        properties = dict(
            file=file, line=line, evidence=evidence, confidence=confidence, extractor="advanced"
        )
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
    ctx.symbols_by_file[file].append(symbol)
    ctx.by_node[file, node.id if file in ctx.ts else id(node)] = symbol
    return symbol


def _python_symbols(ctx: _Context, file: str, source: str) -> None:
    try:
        tree = _parse_python_ast(source, filename=file)
    except (SyntaxError, RecursionError, MemoryError):
        ctx.warn(f"Advanced Python parsing unavailable: {file}")
        return
    ctx.py[file] = tree
    parents: dict[int, ast.AST] = {}
    buckets = _PyBuckets()
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            buckets.defs.append(parent)
            buckets.funcs.append(parent)
        elif isinstance(parent, ast.ClassDef):
            buckets.defs.append(parent)
            buckets.classes.append(parent)
        elif isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            buckets.assigns.append(parent)
        elif isinstance(parent, (ast.Import, ast.ImportFrom)):
            buckets.imports.append(parent)
        elif isinstance(parent, ast.Call):
            buckets.calls.append(parent)
        elif isinstance(parent, ast.Attribute):
            buckets.attrs.append(parent)
    ctx.parents[file] = parents
    ctx.py_buckets[file] = buckets
    # ast.walk visits parents first, so enclosing scopes already have symbols.
    for node in buckets.defs:
        parent = ctx.symbol(file, parents.get(id(node)))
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
    for node in (*buckets.assigns, *buckets.imports):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            owner = ctx.symbol(file, node)
            if owner:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                owner.bound.update(
                    child.id
                    for target in targets
                    for child in ast.walk(target)
                    if isinstance(child, ast.Name)
                )
        elif isinstance(node, ast.Import):
            owner = ctx.symbol(file, node)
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
            owner = ctx.symbol(file, node)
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


def _ts_nodes(tree) -> list:
    tid = id(tree)
    cached = _TS_FLAT_CACHE.get(tid)
    if cached is None:
        cached = list(_ts_descendants(tree.root_node))
        _TS_FLAT_CACHE[tid] = cached
    return cached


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
    content = source.encode("utf-8")
    tree = _parse_ts_content(language, content)
    ctx.ts[file] = tree
    for node in _ts_nodes(tree):
        name_node = node.child_by_field_name("name")
        definition = node
        if node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is None:
                continue
            if value.type in {
                "arrow_function",
                "function_expression",
                "generator_function",
            }:
                definition = value
            elif (
                value.type == "call_expression"
                and node.parent is not None
                and node.parent.parent is not None
                and node.parent.parent.type == "export_statement"
            ):
                fn_txt = _ts_text(value.child_by_field_name("function"), content)
                if fn_txt in {"require", "import", "createClient"} or fn_txt.endswith(".create"):
                    continue
                args_nd = value.child_by_field_name("arguments")
                cb = next(
                    (
                        ch
                        for ch in (args_nd.named_children if args_nd else ())
                        if ch.type in {"arrow_function", "function_expression"}
                    ),
                    None,
                )
                definition = cb or value
            else:
                continue
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (
                left is None
                or left.type != "member_expression"
                or right is None
                or right.type not in {"arrow_function", "function_expression", "generator_function"}
            ):
                continue
            obj_txt = _ts_text(left.child_by_field_name("object"), content)
            prop_node = left.child_by_field_name("property")
            if prop_node is None or prop_node.type != "property_identifier":
                continue
            if obj_txt == "module" and _ts_text(prop_node, content) == "exports":
                continue
            name_node = prop_node
            definition = right
        elif node.type == "pair":
            k_node = node.child_by_field_name("key")
            v_node = node.child_by_field_name("value")
            if (
                k_node is None
                or k_node.type not in {"property_identifier", "identifier"}
                or v_node is None
                or v_node.type
                not in {"arrow_function", "function_expression", "generator_function"}
            ):
                continue
            name_node = k_node
            definition = v_node
        elif node.type not in {
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "method_definition",
            "interface_declaration",
            "type_alias_declaration",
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
            "class"
            if node.type == "class_declaration"
            else (
                "type"
                if node.type in {"interface_declaration", "type_alias_declaration"}
                else "function"
            ),
            node.start_point.row + 1,
            node.end_point.row + 1,
            args,
        )
        if definition is not node:
            ctx.by_node[file, node.id] = symbol
    for node in _ts_nodes(tree):
        if node.type == "variable_declarator":
            owner = ctx.symbol(file, node)
            pat_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if owner:
                owner.bound.update(_ts_pattern_names(pat_node, content))
            if val_node is not None and val_node.type == "call_expression" and pat_node is not None:
                fn_node = val_node.child_by_field_name("function")
                args_node = val_node.child_by_field_name("arguments")
                args_list = args_node.named_children if args_node else []
                if fn_node is not None and _ts_text(fn_node, content) == "require" and args_list:
                    req_mod = _ts_string(args_list[0], content)
                    if req_mod:
                        req_files = _resolve_js(
                            _Import(file, req_mod, node.start_point.row + 1),
                            ctx.sources,
                            ctx.tsconfigs,
                            ctx.workspace_pkgs,
                        )
                        if len(req_files) == 1:
                            req_scope = owner.qualified if owner else ()
                            if pat_node.type == "identifier":
                                ident = _ts_text(pat_node, content)
                                ctx.bindings[file].append(
                                    _Binding(ident, "", req_files, req_scope, namespace=True)
                                )
                            elif pat_node.type == "object_pattern":
                                for sub in pat_node.named_children:
                                    if sub.type == "shorthand_property_identifier_pattern":
                                        p_nm = _ts_text(sub, content)
                                        ctx.bindings[file].append(
                                            _Binding(p_nm, p_nm, req_files, req_scope)
                                        )
                                    elif sub.type == "pair_pattern":
                                        k_sub = sub.child_by_field_name("key")
                                        v_sub = sub.child_by_field_name("value")
                                        if (
                                            k_sub is not None
                                            and v_sub is not None
                                            and v_sub.type == "identifier"
                                        ):
                                            ctx.bindings[file].append(
                                                _Binding(
                                                    _ts_text(v_sub, content),
                                                    _ts_text(k_sub, content),
                                                    req_files,
                                                    req_scope,
                                                )
                                            )
            continue
        if node.type != "import_statement":
            continue
        module = _ts_string(node.child_by_field_name("source"), content)
        if module is None:
            continue
        files = _resolve_js(
            _Import(file, module, node.start_point.row + 1),
            ctx.sources,
            ctx.tsconfigs,
            ctx.workspace_pkgs,
        )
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
    if not name:
        return None
    scope = owner.qualified if owner else ()
    parts = name.split(".")
    local_symbols = ctx.symbols_by_file.get(file, ())
    enclosing_bound = any(
        parts[0] in symbol.bound
        for symbol in local_symbols
        if scope[: len(symbol.qualified)] == symbol.qualified
    )
    if owner and enclosing_bound and parts[0] not in {"self", "cls", "this"}:
        local = [s for s in local_symbols if s.name == name and s.scope == owner.qualified]
        if not local:
            return None
    if parts[0] in {"self", "cls", "this"} and owner and owner.scope:
        wanted_qual = (*owner.scope, *parts[1:])
        candidates = [s for s in local_symbols if s.qualified == wanted_qual]
    else:
        candidates = [
            s for s in local_symbols if s.name == name and scope[: len(s.scope)] == s.scope
        ]
        if candidates:
            depth = max(len(s.scope) for s in candidates)
            candidates = [s for s in candidates if len(s.scope) == depth]
        elif owner and parts[0] in owner.bound:
            return None
        else:
            candidates = []
            for binding in ctx.bindings.get(file, ()):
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
                direct_hits = []
                for target_file in binding.files:
                    for symbol in ctx.symbols_by_file.get(target_file, ()):
                        if ".".join(symbol.qualified) == wanted:
                            direct_hits.append(symbol)
                        elif wanted == "default" and symbol.scope == () and symbol.file in ctx.ts:
                            declaration = symbol.node
                            parent = declaration.parent
                            if parent and parent.type == "export_statement":
                                tokens = [child.type for child in parent.children]
                                if "default" in tokens:
                                    direct_hits.append(symbol)
                if direct_hits:
                    candidates.extend(direct_hits)
                elif wanted != "default":
                    for target_file in binding.files:
                        for reexported_file in ctx.barrel_imports.get(target_file, ()):
                            for symbol in ctx.symbols_by_file.get(reexported_file, ()):
                                if ".".join(symbol.qualified) == wanted:
                                    candidates.append(symbol)
    unique = {s.id: s for s in candidates}
    return next(iter(unique.values())) if len(unique) == 1 else None


def _inheritance(ctx: _Context) -> None:
    def add_ext(file: str, line: int, sub_sym: _Symbol | None, base_name: str) -> None:
        if not sub_sym or not base_name:
            return
        target = _resolve_symbol(ctx, file, base_name, None)
        if target and target.id != sub_sym.id:
            ctx.graph.add_edge(
                sub_sym.id,
                "EXTENDS",
                target.id,
                file=file,
                line=line,
                evidence=f"{sub_sym.name} extends {target.name}",
                resolution="static-symbol",
                confidence="static",
            )
            ctx.dependency(
                file, target.file, "inheritance", line, f"extends {target.name}", "static-symbol"
            )

    for file, buckets in ctx.py_buckets.items():
        for cls_node in buckets.classes:
            sub = ctx.by_node.get((file, id(cls_node)))
            for base in cls_node.bases:
                bname = _dotted(base)
                if bname:
                    add_ext(file, cls_node.lineno, sub, bname)

    for file, tree in ctx.ts.items():
        content = ctx.sources[file].encode()
        for node in _ts_nodes(tree):
            if node.type not in {"class_declaration", "interface_declaration"}:
                continue
            sub = ctx.by_node.get((file, node.id))
            if not sub:
                continue
            for child in node.named_children:
                if child.type not in {"class_heritage", "extends_type_clause"}:
                    continue
                clauses = (
                    [child]
                    if child.type == "extends_type_clause"
                    else [
                        c
                        for c in child.named_children
                        if c.type in {"extends_clause", "implements_clause"}
                    ]
                )
                for clause in clauses:
                    for item in clause.named_children:
                        cand = item
                        if cand.type == "generic_type" and cand.named_children:
                            cand = cand.named_children[0]
                        if cand.type in {
                            "identifier",
                            "type_identifier",
                            "member_expression",
                            "nested_type_identifier",
                        }:
                            add_ext(file, clause.start_point.row + 1, sub, _ts_text(cand, content))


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
            ctx.dependency(file, target.file, "call", line, f"calls {target.name}", "static-symbol")

    for file, buckets in ctx.py_buckets.items():
        for node in buckets.calls:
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
            elif node.type in {"jsx_opening_element", "jsx_self_closing_element"}:
                tag_txt = _ts_text(node.child_by_field_name("name"), content)
                if tag_txt and (tag_txt[0].isupper() or "." in tag_txt):
                    add(
                        file,
                        node.start_point.row + 1,
                        tag_txt,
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


def _env_entries(node) -> list[tuple[str, str | None, int]]:
    entries: list[tuple[str, str | None, int]] = []
    if isinstance(node, MappingNode):
        for key, val in node.value:
            if isinstance(key, ScalarNode) and ENV_KEY.fullmatch(key.value):
                raw_val = val.value if isinstance(val, ScalarNode) else None
                entries.append((key.value, raw_val, key.start_mark.line + 1))
    elif isinstance(node, SequenceNode):
        for entry in node.value:
            if isinstance(entry, ScalarNode):
                key, sep, raw_val = entry.value.partition("=")
                key = key.strip()
                if ENV_KEY.fullmatch(key):
                    entries.append(
                        (key, raw_val.strip() if sep else None, entry.start_mark.line + 1)
                    )
    return entries


def _extract_service_hosts(env_key: str, raw_val: str | None, env_map: dict[str, str]) -> set[str]:
    expanded = _expand_compose_path(raw_val, env_map)
    if not expanded:
        return set()
    hosts: set[str] = set()
    if "://" in expanded:
        for m in re.finditer(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s,;\"']+", expanded):
            try:
                host = urlsplit(m.group(0)).hostname
                if host:
                    hosts.add(host)
            except ValueError:
                pass
    for m in re.finditer(
        r"\b(?:Host|Server|Data\s+Source)\s*=\s*([A-Za-z0-9_.-]+)", expanded, re.I
    ):
        hosts.add(m.group(1))
    upper = env_key.upper()
    if upper.endswith(
        ("_HOST", "_SERVER", "_ADDR", "_ADDRESS", "_BROKER", "_BROKERS", "_ENDPOINT")
    ):
        for part in expanded.split(","):
            part = part.strip()
            if m := re.fullmatch(r"([A-Za-z0-9_-]+)(?::\d+)?", part):
                hosts.add(m.group(1))
    return hosts


_COMPOSE_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-?+]([^}]*))?\}")


def _dotenv_lookup(sources: dict[str, str]) -> dict[str, dict[str, str]]:
    """Parse plain path-like .env entries in memory solely to resolve Compose build paths."""
    by_dir: dict[str, dict[str, str]] = defaultdict(dict)
    for file, source in sources.items():
        if Path(file).name != ".env":
            continue
        scope = posixpath.dirname(file)
        for raw_line in source.splitlines():
            if match := DOTENV_KEY.match(raw_line):
                key = match.group(1)
                value = raw_line.split("=", 1)[1].strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                    value = value[1:-1]
                by_dir[scope][key] = value
    return by_dir


def _expand_compose_path(value: str | None, env_map: dict[str, str]) -> str | None:
    if value is None:
        return None

    def replace(match: re.Match) -> str:
        name, fallback = match.group(1), match.group(2)
        if name in env_map:
            return env_map[name]
        return fallback if fallback is not None else match.group(0)

    return _COMPOSE_VAR.sub(replace, value)


def _logical_service_ambiguous(ctx: _Context, services: set[str]) -> bool:
    identities = {
        (
            posixpath.dirname(ctx.graph.nodes[service].properties["compose_file"]),
            ctx.graph.nodes[service].properties["name"],
        )
        for service in services
    }
    return len(identities) > 1


def _services(ctx: _Context) -> None:
    contexts: list[tuple[str, str]] = []
    explicit_files: list[tuple[str, str]] = []
    variant_dockerfiles: list[tuple[str, str]] = []
    dotenv_by_dir = _dotenv_lookup(ctx.sources)
    for file, source in ctx.sources.items():
        if (
            Path(file).suffix.lower() not in {".yml", ".yaml"}
            or "compose" not in Path(file).name.lower()
        ):
            continue
        try:
            document = yaml.compose(source, Loader=yaml.SafeLoader)
        except (yaml.YAMLError, RecursionError, MemoryError):
            ctx.warn(f"Advanced Compose parsing unavailable: {file}")
            continue
        services = _yaml_value(document, "services")
        if not isinstance(services, MappingNode):
            continue
        compose_dir = posixpath.dirname(file)
        env_map = dotenv_by_dir.get(compose_dir, {})
        manifest_services: dict[str, str] = {}
        pending_service_deps: list[tuple[str, str, str, int, str, str | None]] = []
        for name_node, config in services.value:
            name = _scalar(name_node)
            if not name or not isinstance(config, MappingNode):
                continue
            key = f"{file}:{name}"
            service = ctx.graph.add_node(
                "Service", key, name=name, compose_file=file, runtime="unknown", scope=key
            )
            ctx.service_keys[service] = key
            manifest_services[name] = service
            build = _yaml_value(config, "build")
            raw_context = (
                _scalar(_yaml_value(build, "context"))
                if isinstance(build, MappingNode)
                else _scalar(build)
            )
            raw_dockerfile = (
                _scalar(_yaml_value(build, "dockerfile"))
                if isinstance(build, MappingNode)
                else None
            )
            if build is not None and raw_context is None and isinstance(build, MappingNode):
                raw_context = "."
            expanded_context = _expand_compose_path(raw_context, env_map)
            expanded_dockerfile = _expand_compose_path(raw_dockerfile, env_map)
            relative = _relative(file, expanded_context)
            dockerfile_rel = _relative(file, expanded_dockerfile)
            compose_root = compose_dir or "."
            if relative == compose_root and dockerfile_rel is not None:
                df_name = Path(dockerfile_rel).name.lower()
                df_dir = posixpath.dirname(dockerfile_rel)
                if df_name == "dockerfile" and df_dir and df_dir != compose_root:
                    parts = df_dir.split("/")
                    if parts[0] not in {"docker", "deploy", ".docker"}:
                        if name in parts and parts[-1] == "src":
                            df_dir = "/".join(parts[: parts.index(name) + 1])
                        relative = df_dir
                    elif dockerfile_rel in ctx.sources:
                        explicit_files.append((service, dockerfile_rel))
                        relative = None
                elif df_name.startswith("dockerfile."):
                    if dockerfile_rel in ctx.sources:
                        variant_dockerfiles.append((service, dockerfile_rel))
                    relative = None
            if relative is not None:
                contexts.append((service, relative))
                ctx.graph.nodes[service].properties["context"] = relative
            for env_name, raw_env_val, line in _env_entries(_yaml_value(config, "environment")):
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
                for host_candidate in sorted(
                    _extract_service_hosts(env_name, raw_env_val, env_map)
                ):
                    pending_service_deps.append(
                        (service, name, host_candidate, line, "compose-env-host", env_name)
                    )
            depends_on = _yaml_value(config, "depends_on")
            if isinstance(depends_on, SequenceNode):
                for dep_item in depends_on.value:
                    if dep_name := _scalar(dep_item):
                        pending_service_deps.append(
                            (
                                service,
                                name,
                                dep_name,
                                dep_item.start_mark.line + 1,
                                "compose-depends-on",
                                None,
                            )
                        )
            elif isinstance(depends_on, MappingNode):
                for dep_key, _ in depends_on.value:
                    if dep_name := _scalar(dep_key):
                        pending_service_deps.append(
                            (
                                service,
                                name,
                                dep_name,
                                dep_key.start_mark.line + 1,
                                "compose-depends-on",
                                None,
                            )
                        )
            volumes = _yaml_value(config, "volumes")
            vol_entries = volumes.value if isinstance(volumes, SequenceNode) else []
            for vol in vol_entries:
                raw_vol_src = None
                if isinstance(vol, ScalarNode):
                    host_part = vol.value.split(":", 1)[0].strip()
                    expanded_host = _expand_compose_path(host_part, env_map)
                    if expanded_host and (
                        expanded_host.startswith((".", "/")) or "/" in expanded_host
                    ):
                        raw_vol_src = expanded_host
                elif isinstance(vol, MappingNode):
                    vol_type = (_scalar(_yaml_value(vol, "type")) or "bind").lower()
                    if vol_type == "bind":
                        raw_vol_src = _expand_compose_path(
                            _scalar(_yaml_value(vol, "source")), env_map
                        )
                vol_rel = _relative(file, raw_vol_src)
                if vol_rel is not None and vol_rel != compose_root:
                    if vol_rel in ctx.sources:
                        explicit_files.append((service, vol_rel))
                    else:
                        prefix = vol_rel.rstrip("/") + "/"
                        for candidate_src in ctx.sources:
                            if candidate_src.startswith(prefix):
                                explicit_files.append((service, candidate_src))
            env_files = _yaml_value(config, "env_file")
            entries = env_files.value if isinstance(env_files, SequenceNode) else [env_files]
            for entry in entries:
                value = (
                    _scalar(_yaml_value(entry, "path"))
                    if isinstance(entry, MappingNode)
                    else _scalar(entry)
                )
                optional = (
                    isinstance(entry, MappingNode)
                    and (_scalar(_yaml_value(entry, "required")) or "").lower() == "false"
                )
                path = _relative(file, value)
                if path is not None and path in ctx.sources:
                    explicit_files.append((service, path))
                elif entry is not None and not optional:
                    ctx.warn(f"Unresolved or excluded service env_file: {file}:{name}")
        for src_svc, src_name, target_name, line, res, env_name in pending_service_deps:
            target_svc = manifest_services.get(target_name)
            if target_svc and target_svc != src_svc:
                edge_props: dict[str, object] = dict(
                    kind="service",
                    file=file,
                    line=line,
                    evidence=(
                        f"service {src_name} connects to {target_name} via {env_name}"
                        if env_name
                        else f"service {src_name} depends_on {target_name}"
                    ),
                    resolution=res,
                    confidence="service-scoped",
                    extractor="advanced",
                )
                if env_name:
                    edge_props["env"] = env_name
                ctx.graph.add_edge(src_svc, "DEPENDS_ON", target_svc, **edge_props)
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
    for service, file in variant_dockerfiles:
        ctx.owners[file] = {service}
    ambiguous_groups: dict[tuple[str, ...], int] = defaultdict(int)
    for file, services in sorted(ctx.owners.items()):
        ambiguous = _logical_service_ambiguous(ctx, services)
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
                (".tsx", "node"),
                (".js", "node"),
                (".jsx", "node"),
                (".mjs", "node"),
                (".go", "go"),
                (".rs", "rust"),
                (".java", "java"),
                (".kt", "kotlin"),
                (".cs", "dotnet"),
                (".rb", "ruby"),
                (".php", "php"),
                (".cpp", "cpp"),
                (".cc", "cpp"),
                (".c", "cpp"),
                (".ex", "elixir"),
                (".exs", "elixir"),
                (".sql", "sql"),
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
        if _logical_service_ambiguous(ctx, services):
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


def _env_wrappers_and_settings(ctx: _Context) -> None:
    """Detect 1-hop Python env getter helpers and Pydantic BaseSettings declarations."""
    wrappers: dict[str, str] = {}
    settings_classes: set[tuple[str, str]] = set()
    for file, buckets in ctx.py_buckets.items():
        os_names: set[str] = set()
        environ_names: set[str] = set()
        getenv_names: set[str] = set()
        for node in buckets.imports:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "os":
                        os_names.add(alias.asname or "os")
            elif isinstance(node, ast.ImportFrom) and node.module == "os":
                for alias in node.names:
                    if alias.name == "environ":
                        environ_names.add(alias.asname or "environ")
                    elif alias.name == "getenv":
                        getenv_names.add(alias.asname or "getenv")
        env_objects = {f"{name}.environ" for name in os_names} | environ_names
        env_getters = (
            {f"{name}.getenv" for name in os_names}
            | getenv_names
            | {f"{name}.get" for name in env_objects}
        )
        for node in buckets.defs:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pos_args = [*node.args.posonlyargs, *node.args.args]
                if not pos_args:
                    continue
                first_param = pos_args[0].arg
                if first_param in {"self", "cls"} and len(pos_args) > 1:
                    first_param = pos_args[1].arg
                symbol = ctx.by_node.get((file, id(node)))
                if symbol is None:
                    continue
                reads_param = False
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and _dotted(sub.func) in env_getters and sub.args:
                        if isinstance(sub.args[0], ast.Name) and sub.args[0].id == first_param:
                            reads_param = True
                            break
                    elif (
                        isinstance(sub, ast.Subscript)
                        and isinstance(sub.ctx, ast.Load)
                        and _dotted(sub.value) in env_objects
                        and isinstance(sub.slice, ast.Name)
                        and sub.slice.id == first_param
                    ):
                        reads_param = True
                        break
                if reads_param:
                    wrappers[symbol.id] = first_param
            elif isinstance(node, ast.ClassDef):
                base_names = {_dotted(base).split(".")[-1] for base in node.bases}
                if "BaseSettings" in base_names:
                    settings_classes.add((file, node.name))
    settings_fields: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for file, buckets in ctx.py_buckets.items():
        for node in buckets.classes:
            if (file, node.name) in settings_classes:
                for item in node.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        field_name = item.target.id
                        if field_name == "model_config" or field_name.startswith("_"):
                            continue
                        alias_key = None
                        if (
                            isinstance(item.value, ast.Call)
                            and _dotted(item.value.func).split(".")[-1] == "Field"
                        ):
                            for kw in item.value.keywords:
                                if kw.arg in {"alias", "validation_alias"}:
                                    alias_key = _literal(kw.value)
                        env_key = alias_key or (
                            field_name if re.fullmatch(r"[A-Z][A-Z0-9_]*", field_name) else None
                        )
                        if env_key and ENV_KEY.fullmatch(env_key):
                            settings_fields[file, node.name, field_name].add(env_key)
                            target = ctx.graph.add_node("EnvVar", env_key, name=env_key)
                            ctx.graph.add_edge(
                                f"File:{file}",
                                "READS_ENV",
                                target,
                                file=file,
                                line=item.lineno,
                                evidence=f"reads environment key {env_key}",
                                resolution="pydantic-settings",
                                extractor="advanced",
                            )
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and not item.name.startswith("_"):
                        Referenced = set()
                        for sub in ast.walk(item):
                            if (
                                isinstance(sub, ast.Attribute)
                                and isinstance(sub.value, ast.Name)
                                and sub.value.id == "self"
                            ):
                                Referenced.update(
                                    settings_fields.get((file, node.name, sub.attr), ())
                                )
                        if Referenced:
                            settings_fields[file, node.name, item.name].update(Referenced)
    if not wrappers and not settings_classes:
        return
    wrapper_names = {ctx.symbols[wid].name for wid in wrappers if wid in ctx.symbols}
    _, _, instances = _python_string_constants(ctx) if settings_classes else ({}, {}, {})
    for file, buckets in ctx.py_buckets.items():
        cand_nodes = (
            *(buckets.calls if wrappers else ()),
            *(buckets.attrs if settings_classes else ()),
        )
        for node in cand_nodes:
            if wrappers and isinstance(node, ast.Call):
                fn_dotted = _dotted(node.func)
                if not fn_dotted or fn_dotted.split(".")[-1] not in wrapper_names:
                    continue
                callee = _resolve_symbol(ctx, file, fn_dotted, ctx.symbol(file, node))
                if callee is not None and callee.id in wrappers:
                    param_name = wrappers[callee.id]
                    arg_node = (
                        node.args[0]
                        if node.args
                        else next((kw.value for kw in node.keywords if kw.arg == param_name), None)
                    )
                    key = _literal(arg_node)
                    if key and ENV_KEY.fullmatch(key):
                        target = ctx.graph.add_node("EnvVar", key, name=key)
                        ctx.graph.add_edge(
                            f"File:{file}",
                            "READS_ENV",
                            target,
                            file=file,
                            line=node.lineno,
                            evidence=f"reads environment key {key}",
                            resolution="env-helper",
                            extractor="advanced",
                        )
            elif (
                settings_classes
                and isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
            ):
                base_name, attr = node.value.id, node.attr
                matched_classes: set[tuple[str, str]] = set()
                if (file, base_name) in instances:
                    cls_pair = instances[file, base_name]
                    if cls_pair in settings_classes:
                        matched_classes.add(cls_pair)
                for binding in ctx.bindings.get(file, ()):
                    if binding.alias == base_name and not binding.namespace:
                        for target_file in binding.files:
                            cls_pair = instances.get((target_file, binding.name))
                            if cls_pair and cls_pair in settings_classes:
                                matched_classes.add(cls_pair)
                if len(matched_classes) == 1:
                    cls_file, cls_name = next(iter(matched_classes))
                    if cls_file != file:
                        for env_key in sorted(settings_fields.get((cls_file, cls_name, attr), ())):
                            target = ctx.graph.add_node("EnvVar", env_key, name=env_key)
                            ctx.graph.add_edge(
                                f"File:{file}",
                                "READS_ENV",
                                target,
                                file=file,
                                line=node.lineno,
                                evidence=f"reads settings.{attr} ({env_key})",
                                resolution="pydantic-settings-attr",
                                extractor="advanced",
                            )


def _scope_http(ctx: _Context) -> None:
    strip_prefixes = _proxy_strip_prefixes(ctx.sources)
    providers: dict[tuple[str, str], list[tuple[str, str, str | None, str]]] = defaultdict(list)
    aggregate_targets: dict[tuple[str, str], set[str]] = defaultdict(set)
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
        canon = _canonical_route_path(path)
        aggregate_targets[method, canon].add(edge.target)
        services = ctx.owners.get(file, set())
        ambiguous = _logical_service_ambiguous(ctx, services)
        if not services or ambiguous:
            providers[method, canon].append((file, edge.target, None, path))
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
            providers[method, canon].append((file, target, service, path))
    stale_call_edges: set[tuple[str, str, int]] = set()
    for edge in calls:
        file = edge.source.removeprefix("File:")
        endpoint = ctx.graph.nodes[edge.target]
        method, path = endpoint.properties["method"], endpoint.properties["path"]
        canon = _canonical_route_path(path)
        all_candidates = list(set(providers[method, canon]))
        exact = [c for c in all_candidates if c[3] == path]
        candidates = exact or all_candidates
        origin = endpoint.properties.get("origin")
        resolution, confidence = "method-path", "heuristic"
        if not origin and not all_candidates and strip_prefixes:
            for pref in strip_prefixes:
                if path == pref or path.startswith(pref + "/"):
                    stripped = path[len(pref) :] or "/"
                    stripped_canon = _canonical_route_path(stripped)
                    if providers[method, stripped_canon]:
                        canon = stripped_canon
                        all_candidates = list(set(providers[method, stripped_canon]))
                        exact = [c for c in all_candidates if c[3] == stripped]
                        candidates = exact or all_candidates
                        resolution = "proxy-strip-prefix"
                        break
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
        matched_paths = {candidate[3] for candidate in candidates}
        canonical_display = next(iter(matched_paths)) if len(matched_paths) == 1 else path
        ctx.dependency(
            file,
            provider,
            "http",
            edge.properties.get("line", 1),
            f"{method} {canonical_display}",
            resolution,
            confidence,
        )
        if not origin and len(aggregate_targets[method, canon]) == 1:
            agg_target = next(iter(aggregate_targets[method, canon]))
            if agg_target != edge.target:
                ctx.graph.add_edge(
                    edge.source,
                    "CALLS_ROUTE",
                    agg_target,
                    **{**edge.properties, "resolution": resolution, "extractor": "advanced"},
                )
                stale_call_edges.add((edge.source, edge.target, edge.properties.get("line", 1)))
        for _, target, _, _ in sorted(candidates):
            if target != edge.target:
                ctx.graph.add_edge(
                    edge.source,
                    "CALLS_ROUTE",
                    target,
                    **{**edge.properties, "resolution": resolution, "extractor": "advanced"},
                )
    if stale_call_edges:
        kept_calls = [
            e
            for e in ctx.graph.edges
            if e.type == "CALLS_ROUTE"
            and (e.source, e.target, e.properties.get("line", 1)) not in stale_call_edges
        ]
        ctx.graph.remove_edges("CALLS_ROUTE")
        for e in kept_calls:
            ctx.graph.add_edge(e.source, e.type, e.target, **e.properties)


@dataclass(frozen=True)
class _RouteRecord:
    file: str
    symbol: str
    method: str
    path: str
    line: int


def _python_string_constants(
    ctx: _Context,
) -> tuple[
    dict[tuple[str, str], str],
    dict[tuple[str, str, str], str],
    dict[tuple[str, str], tuple[str, str]],
]:
    module_consts: dict[tuple[str, str], str] = {}
    class_consts: dict[tuple[str, str, str], str] = {}
    instances: dict[tuple[str, str], tuple[str, str]] = {}
    for file, tree in ctx.py.items():
        for stmt in tree.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                lit = _literal(stmt.value)
                for target in targets:
                    if isinstance(target, ast.Name):
                        if lit is not None:
                            module_consts[file, target.id] = lit
                        elif isinstance(stmt.value, ast.Call):
                            cls_sym = _resolve_symbol(ctx, file, _dotted(stmt.value.func), None)
                            if cls_sym and cls_sym.kind == "class":
                                instances[file, target.id] = (cls_sym.file, cls_sym.name)
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.Assign, ast.AnnAssign)):
                        targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                        lit = _literal(item.value)
                        if lit is not None:
                            for target in targets:
                                if isinstance(target, ast.Name):
                                    class_consts[file, stmt.name, target.id] = lit
    return module_consts, class_consts, instances


def _resolve_prefix_expr(
    ctx: _Context,
    file: str,
    node,
    module_consts: dict[tuple[str, str], str],
    class_consts: dict[tuple[str, str, str], str],
    instances: dict[tuple[str, str], tuple[str, str]],
) -> str | None:
    if node is None:
        return ""
    lit = _literal(node)
    if lit is not None:
        return lit
    if isinstance(node, ast.Name):
        if (file, node.id) in module_consts:
            return module_consts[file, node.id]
        found = set()
        for binding in ctx.bindings[file]:
            if binding.alias == node.id and not binding.namespace:
                for target in binding.files:
                    if (target, binding.name) in module_consts:
                        found.add(module_consts[target, binding.name])
        if len(found) == 1:
            return next(iter(found))
        # Fall back to an enclosing function parameter's string literal default (e.g. base_url="").
        cur = ctx.parents.get(file, {}).get(id(node))
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pos_args = [*cur.args.posonlyargs, *cur.args.args]
                defaults = list(cur.args.defaults)
                offset = len(pos_args) - len(defaults)
                for idx, arg in enumerate(pos_args):
                    if arg.arg == node.id and idx >= offset:
                        lit_default = _literal(defaults[idx - offset])
                        if lit_default is not None:
                            return lit_default
                for arg, kw_def in zip(cur.args.kwonlyargs, cur.args.kw_defaults, strict=False):
                    if arg.arg == node.id and kw_def is not None:
                        lit_default = _literal(kw_def)
                        if lit_default is not None:
                            return lit_default
                break
            cur = ctx.parents.get(file, {}).get(id(cur))
        return None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        base_name = node.value.id
        attr = node.attr
        candidates: set[str] = set()
        if (file, base_name) in instances:
            cls_file, cls_name = instances[file, base_name]
            if (cls_file, cls_name, attr) in class_consts:
                candidates.add(class_consts[cls_file, cls_name, attr])
        if (file, base_name, attr) in class_consts:
            candidates.add(class_consts[file, base_name, attr])
        for binding in ctx.bindings[file]:
            if binding.alias == base_name and not binding.namespace:
                for target in binding.files:
                    if (target, binding.name) in instances:
                        cls_file, cls_name = instances[target, binding.name]
                        if (cls_file, cls_name, attr) in class_consts:
                            candidates.add(class_consts[cls_file, cls_name, attr])
                    if (target, binding.name, attr) in class_consts:
                        candidates.add(class_consts[target, binding.name, attr])
            elif binding.alias == base_name and binding.namespace:
                for target in binding.files:
                    if (target, attr) in module_consts:
                        candidates.add(module_consts[target, attr])
        return next(iter(candidates)) if len(candidates) == 1 else None
    return None


def _mounted_routes(ctx: _Context) -> None:
    module_consts, class_consts, instances = _python_string_constants(ctx)
    objects: dict[tuple[str, str], tuple[str | None, bool]] = {}
    routes: dict[tuple[str, str], list[_RouteRecord]] = defaultdict(list)
    mounts: dict[tuple[str, str], list[tuple[tuple[str, str], str | None, bool]]] = defaultdict(
        list
    )
    handled: set[tuple[str, int]] = set()
    base_app_factories = {"FastAPI", "Flask"}
    base_router_factories = {"APIRouter", "Blueprint"}
    local_factories: dict[str, dict[str, bool]] = {}
    for file, buckets in ctx.py_buckets.items():
        fmap: dict[str, bool] = {
            "FastAPI": True,
            "Flask": True,
            "APIRouter": False,
            "Blueprint": False,
        }
        for node in buckets.imports:
            if isinstance(node, ast.ImportFrom) and node.module in {"fastapi", "flask"}:
                for alias in node.names:
                    if alias.name in base_app_factories:
                        fmap[alias.asname or alias.name] = True
                    elif alias.name in base_router_factories:
                        fmap[alias.asname or alias.name] = False
        local_factories[file] = fmap

    class_factories: dict[tuple[str, str], bool] = {}

    def _resolve_factory_kind(file: str, dotted: str) -> bool | None:
        if not dotted:
            return None
        fmap = local_factories.get(file, {})
        if dotted in fmap:
            return fmap[dotted]
        if "." in dotted:
            head, _, tail = dotted.partition(".")
            if head in {"fastapi", "flask"} and "." not in tail:
                if tail in base_app_factories:
                    return True
                if tail in base_router_factories:
                    return False
            found_kinds: set[bool] = set()
            for binding in ctx.bindings[file]:
                if binding.namespace and dotted.startswith(binding.alias + "."):
                    wanted = dotted[len(binding.alias) + 1 :]
                    for target in binding.files:
                        if (target, wanted) in class_factories:
                            found_kinds.add(class_factories[target, wanted])
            if len(found_kinds) == 1:
                return next(iter(found_kinds))
        leaf = dotted.split(".")[-1]
        if leaf in fmap:
            return fmap[leaf]
        return None

    for _ in range(8):
        progressed = False
        for file, buckets in ctx.py_buckets.items():
            fmap = local_factories[file]
            for binding in ctx.bindings[file]:
                if not binding.namespace and binding.alias not in fmap:
                    kinds = {
                        class_factories[target, binding.name]
                        for target in binding.files
                        if (target, binding.name) in class_factories
                    }
                    if len(kinds) == 1:
                        fmap[binding.alias] = next(iter(kinds))
                        progressed = True
            for cls in buckets.classes:
                if (file, cls.name) in class_factories:
                    continue
                for base in cls.bases:
                    kind = _resolve_factory_kind(file, _dotted(base))
                    if kind is not None:
                        class_factories[file, cls.name] = kind
                        fmap[cls.name] = kind
                        progressed = True
                        break
        if not progressed:
            break

    for file, buckets in ctx.py_buckets.items():
        for node in buckets.assigns:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(
                node.value, ast.Call
            ):
                continue
            call = node.value
            is_app = _resolve_factory_kind(file, _dotted(call.func))
            if is_app is None:
                continue
            prefix_node = next(
                (k.value for k in call.keywords if k.arg in {"prefix", "url_prefix"}), None
            )
            prefix = _resolve_prefix_expr(
                ctx, file, prefix_node, module_consts, class_consts, instances
            )
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    objects[file, target.id] = (prefix, is_app)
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

    for file, buckets in ctx.py_buckets.items():
        for node in buckets.funcs:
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
                if path is None or (path != "" and not path.startswith("/")):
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
    mount_wrappers: dict[tuple[str, str], tuple[int, int, str | None]] = {}
    for _ in range(3):
        added_mw = False
        for file, buckets in ctx.py_buckets.items():
            for fn in buckets.funcs:
                if (file, fn.name) in mount_wrappers:
                    continue
                pnames = [a.arg for a in fn.args.posonlyargs] + [a.arg for a in fn.args.args]
                if len(pnames) < 2:
                    continue
                pidx = {name: i for i, name in enumerate(pnames)}
                for sub in ast.walk(fn):
                    if not isinstance(sub, ast.Call):
                        continue
                    if isinstance(sub.func, ast.Attribute) and sub.func.attr in {
                        "include_router",
                        "register_blueprint",
                    }:
                        app_n = _dotted(sub.func.value)
                        r_node = (
                            sub.args[0]
                            if sub.args
                            else next(
                                (k.value for k in sub.keywords if k.arg in {"router", "blueprint"}),
                                None,
                            )
                        )
                        r_n = _dotted(r_node)
                        if app_n in pidx and r_n in pidx and app_n != r_n:
                            pref_kw = next(
                                (k.arg for k in sub.keywords if k.arg in {"prefix", "url_prefix"}),
                                "prefix",
                            )
                            mount_wrappers[file, fn.name] = (pidx[app_n], pidx[r_n], pref_kw)
                            added_mw = True
                            break
                    else:
                        callee_dotted = _dotted(sub.func)
                        mw_sig = mount_wrappers.get((file, callee_dotted))
                        if mw_sig is None:
                            for binding in ctx.bindings[file]:
                                if binding.alias == callee_dotted and not binding.namespace:
                                    for target in binding.files:
                                        if (target, binding.name) in mount_wrappers:
                                            mw_sig = mount_wrappers[target, binding.name]
                                            break
                        if mw_sig is not None:
                            a_i, r_i, p_kw = mw_sig
                            if len(sub.args) > max(a_i, r_i):
                                app_n = _dotted(sub.args[a_i])
                                r_n = _dotted(sub.args[r_i])
                                if app_n in pidx and r_n in pidx and app_n != r_n:
                                    mount_wrappers[file, fn.name] = (
                                        pidx[app_n],
                                        pidx[r_n],
                                        p_kw,
                                    )
                                    added_mw = True
                                    break
        if not added_mw:
            break
    incoming = set()
    for file, buckets in ctx.py_buckets.items():
        for node in buckets.calls:
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "include_router",
                "register_blueprint",
                "mount",
            }:
                operation = node.func.attr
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
                prefix = _resolve_prefix_expr(
                    ctx, file, prefix_node, module_consts, class_consts, instances
                )
                override = operation == "register_blueprint" and prefix_node is not None
                mounts[parent].append((child, prefix, override))
                incoming.add(child)
                continue
            if not mount_wrappers:
                continue
            callee_dotted = _dotted(node.func)
            mw_sig = mount_wrappers.get((file, callee_dotted))
            if mw_sig is None:
                for binding in ctx.bindings[file]:
                    if binding.alias == callee_dotted and not binding.namespace:
                        for target in binding.files:
                            if (target, binding.name) in mount_wrappers:
                                mw_sig = mount_wrappers[target, binding.name]
                                break
            if mw_sig is None:
                continue
            a_i, r_i, _ = mw_sig
            app_node = node.args[a_i] if len(node.args) > a_i else None
            router_node = node.args[r_i] if len(node.args) > r_i else None
            parent = resolve(file, _dotted(app_node))
            child = resolve(file, _dotted(router_node))
            if parent is None or child is None:
                continue
            prefix_node = next(
                (k.value for k in node.keywords if k.arg in {"prefix", "url_prefix"}), None
            )
            prefix = _resolve_prefix_expr(
                ctx, file, prefix_node, module_consts, class_consts, instances
            )
            mounts[parent].append((child, prefix, False))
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
        output.extend(
            (route, combined + route.path)
            for route in routes[key]
            if (combined + route.path).startswith("/")
        )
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
    resolved_prefix_warnings = {
        f"Unresolved route prefix: {route.file}:{route.line}" for route, _ in output
    }
    if resolved_prefix_warnings:
        ctx.graph.warnings = [w for w in ctx.graph.warnings if w not in resolved_prefix_warnings]


def _mounted_ts_routes(ctx: _Context) -> None:
    """Propagate Express/Koa/Hono `app.use('/prefix', childRouter)` mount prefixes."""
    ts_route_edges: dict[str, list[Edge]] = defaultdict(list)
    for edge in ctx.graph.edges:
        if edge.type == "EXPOSES_ROUTE" and edge.source.startswith("File:"):
            fpath = edge.source.removeprefix("File:")
            if Path(fpath).suffix.lower() in JS_SUFFIXES:
                ts_route_edges[fpath].append(edge)
    if not ts_route_edges:
        return
    mounts: dict[str, list[tuple[str, str]]] = defaultdict(list)
    incoming: set[str] = set()
    for file, tree in ctx.ts.items():
        src = ctx.sources[file]
        if ".use(" not in src:
            continue
        content = src.encode("utf-8")
        imported_files: dict[str, str] = {}
        for stmt in tree.root_node.named_children:
            if stmt.type != "import_statement":
                continue
            mod = _ts_string(stmt.child_by_field_name("source"), content)
            if not mod:
                continue
            targets = _resolve_js(
                _Import(file, mod, stmt.start_point.row + 1),
                ctx.sources,
                ctx.tsconfigs,
                ctx.workspace_pkgs,
            )
            if len(targets) != 1:
                continue
            tfile = targets[0]
            for ch in stmt.named_children:
                if ch.type != "import_clause":
                    continue
                for alias in ch.named_children:
                    if alias.type == "identifier":
                        imported_files[_ts_text(alias, content)] = tfile
                    elif alias.type == "named_imports":
                        for spec in alias.named_children:
                            orig = spec.child_by_field_name("name")
                            bound = spec.child_by_field_name("alias") or orig
                            if bound:
                                imported_files[_ts_text(bound, content)] = tfile
        if not imported_files:
            continue
        for node in _ts_nodes(tree):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                continue
            if _ts_text(fn.child_by_field_name("property"), content) != "use":
                continue
            args_node = node.child_by_field_name("arguments")
            args = args_node.named_children if args_node else []
            if len(args) < 2:
                continue
            pref = _ts_string(args[0], content)
            if not pref or not pref.startswith("/"):
                continue
            pref = "" if pref == "/" else pref.rstrip("/")
            if not pref:
                continue
            for arg in args[1:]:
                if arg.type == "identifier":
                    tfile = imported_files.get(_ts_text(arg, content))
                    if tfile and tfile != file:
                        pair = (tfile, pref)
                        if pair not in mounts[file]:
                            mounts[file].append(pair)
                        incoming.add(tfile)
    if not incoming:
        return
    file_prefixes: dict[str, set[str]] = defaultdict(set)

    def _walk_ts(cur: str, pref: str, visited: set[str]) -> None:
        if cur in visited or len(visited) > 16:
            return
        for child, seg in mounts.get(cur, ()):
            combined = pref + seg
            file_prefixes[child].add(combined)
            _walk_ts(child, combined, visited | {cur})

    for root_file in sorted(mounts):
        if root_file not in incoming:
            _walk_ts(root_file, "", set())
    mounted_files = {f for f, prefs in file_prefixes.items() if prefs and f in ts_route_edges}
    if not mounted_files:
        return
    kept = [
        e
        for e in ctx.graph.edges
        if not (
            e.type == "EXPOSES_ROUTE"
            and e.source.startswith("File:")
            and e.source.removeprefix("File:") in mounted_files
        )
    ]
    ctx.graph.remove_edges("EXPOSES_ROUTE")
    for e in kept:
        ctx.graph.add_edge(e.source, e.type, e.target, **e.properties)
    for fpath in sorted(mounted_files):
        for orig_edge in ts_route_edges[fpath]:
            ep_node = ctx.graph.nodes.get(orig_edge.target)
            if ep_node is None:
                continue
            verb = ep_node.properties.get("method")
            rpath = ep_node.properties.get("path")
            if not verb or not rpath:
                continue
            for pref in sorted(file_prefixes[fpath]):
                full_path = pref if rpath == "/" else (pref + rpath)
                new_ep = ctx.graph.add_node(
                    "Endpoint",
                    f"{verb} {full_path}",
                    name=f"{verb} {full_path}",
                    method=verb,
                    path=full_path,
                )
                ctx.graph.add_edge(
                    orig_edge.source,
                    "EXPOSES_ROUTE",
                    new_ep,
                    **{
                        **orig_edge.properties,
                        "evidence": f"{verb} {full_path}",
                        "resolution": "static-router-mount",
                        "extractor": "advanced",
                    },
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
_SQL_RESERVED = {
    "select",
    "from",
    "where",
    "join",
    "inner",
    "left",
    "right",
    "full",
    "outer",
    "cross",
    "on",
    "using",
    "set",
    "values",
    "into",
    "table",
    "only",
    "as",
    "by",
    "having",
    "limit",
    "offset",
    "union",
    "all",
    "distinct",
    "null",
    "true",
    "false",
    "and",
    "or",
    "not",
    "in",
    "is",
    "exists",
    "case",
    "when",
    "then",
    "else",
    "end",
    "lateral",
    "unnest",
    "dual",
    "stdin",
    "stdout",
}
_SQL = [
    ("READS_CONTRACT", re.compile(rf"\b(?:FROM|JOIN)\s+({_TABLE_PATH})", re.I)),
    (
        "WRITES_CONTRACT",
        re.compile(
            rf"\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|DELETE\s+FROM(?:\s+ONLY)?|TRUNCATE(?:\s+TABLE)?|LOCK\s+TABLE(?:\s+ONLY)?|MERGE\s+INTO)\s+({_TABLE_PATH})",
            re.I,
        ),
    ),
    (
        "WRITES_CONTRACT",
        re.compile(
            rf"\bUPDATE\s+(?:ONLY\s+)?({_TABLE_PATH})\s+(?:(?:AS\s+)?(?!SET\b)[A-Za-z_]\w*\s+)?SET\b",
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


def _table(ctx: _Context, name: str) -> str | None:
    raw_parts = [p.strip() for p in name.split(".")]
    for part in raw_parts:
        if part and part[0] not in {'"', "`", "["} and part.lower() in _SQL_RESERVED:
            return None
    name = re.sub(r'[\s"`\[\]]', "", name).lower()
    if not re.fullmatch(r"[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?", name):
        return None
    if name in _SQL_RESERVED:
        return None
    return ctx.graph.add_node(
        "Contract",
        f"sql:{name}",
        name=name,
        kind="sql_table",
        scope="repository",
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
            if contract := _table(ctx, table_name):
                at = line + sanitized[: match.start()].count("\n")
                ctx.usage(
                    file,
                    at,
                    relation,
                    contract,
                    f"SQL {relation.removesuffix('_CONTRACT').lower()} table "
                    f"{ctx.graph.nodes[contract].properties['name']}",
                    confidence="heuristic",
                )


def _sql_contracts(ctx: _Context) -> None:
    django_models: dict[str, str] = {}
    for symbol in ctx.symbols.values():
        if symbol.kind != "class" or not isinstance(symbol.node, ast.ClassDef):
            continue
        table_name = None
        for item in symbol.node.body:
            if isinstance(item, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__tablename__" for t in item.targets
            ):
                table_name = _literal(item.value)
            elif isinstance(item, ast.ClassDef) and item.name == "Meta":
                for meta_item in item.body:
                    if isinstance(meta_item, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == "db_table" for t in meta_item.targets
                    ):
                        table_name = _literal(meta_item.value)
        is_table = any(
            keyword.arg == "table"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in symbol.node.keywords
        )
        base_names = {_dotted(base).split(".")[-1] for base in symbol.node.bases}
        if table_name is None and is_table:
            table_name = symbol.name.lower()
        if table_name and (contract := _table(ctx, table_name)):
            ctx.model_tables[symbol.id] = contract
            if "Model" in base_names:
                django_models[symbol.id] = contract
            ctx.usage(
                symbol.file,
                symbol.start,
                "DECLARES_CONTRACT",
                contract,
                f"model declares table {table_name}",
                symbol,
            )
    prisma_models: dict[str, str] = {}
    for file, source in ctx.sources.items():
        lower_suffix = Path(file).suffix.lower()
        if lower_suffix == ".sql":
            _sql_text(ctx, file, source, 1)
        elif lower_suffix == ".prisma":
            cleaned_prisma = _strip_comments_keep_strings(source, c_style=True)
            for m in re.finditer(r"\bmodel\s+([A-Za-z_]\w*)\s*\{([\s\S]*?)\}", cleaned_prisma):
                model_name, body = m.group(1), m.group(2)
                mapped = re.search(r'@@map\s*\(\s*"([^"]+)"\s*\)', body)
                tname = mapped.group(1) if mapped else model_name.lower()
                if contract := _table(ctx, tname):
                    line = cleaned_prisma.count("\n", 0, m.start()) + 1
                    ctx.usage(
                        file,
                        line,
                        "DECLARES_CONTRACT",
                        contract,
                        f"Prisma model {model_name} declares table {tname}",
                    )
                    camel = model_name[0].lower() + model_name[1:]
                    prisma_models[camel] = contract
    for file, buckets in ctx.py_buckets.items():
        op_aliases: set[str] = set()
        selectors: set[str] = set()
        modules: set[str] = set()
        for node in buckets.imports:
            if isinstance(node, ast.ImportFrom):
                if node.module == "alembic":
                    op_aliases.update(a.asname or a.name for a in node.names if a.name == "op")
                elif node.module in {"sqlmodel", "sqlalchemy"}:
                    selectors.update(
                        a.asname or a.name
                        for a in node.names
                        if a.name in {"select", "update", "delete", "insert"}
                    )
            elif isinstance(node, ast.Import):
                modules.update(
                    a.asname or a.name for a in node.names if a.name in {"sqlalchemy", "sqlmodel"}
                )
        for node in buckets.calls:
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
                        if contract := _table(ctx, name):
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
                            )
                    if operation == "rename_table" and len(node.args) > 1:
                        name = _literal(node.args[1])
                        if name and (contract := _table(ctx, name)):
                            ctx.usage(
                                file,
                                node.lineno,
                                "DECLARES_CONTRACT",
                                contract,
                                f"Alembic rename target table {name}",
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
            if ctx.model_tables and (is_selector or operation in {"get", "add"}):
                target = _resolve_symbol(
                    ctx, file, _dotted(model_reference), ctx.symbol(file, node)
                )
                if target and target.id in ctx.model_tables:
                    ctx.usage(
                        file,
                        node.lineno,
                        relation,
                        ctx.model_tables[target.id],
                        f"model {operation} uses table",
                        confidence="heuristic",
                    )
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "objects"
            ):
                dj_target = _resolve_symbol(
                    ctx, file, _dotted(node.func.value.value), ctx.symbol(file, node)
                )
                if dj_target and dj_target.id in django_models:
                    dj_op = node.func.attr
                    if dj_op in {
                        "filter",
                        "get",
                        "all",
                        "exclude",
                        "values",
                        "values_list",
                        "count",
                        "exists",
                        "first",
                        "last",
                    }:
                        ctx.usage(
                            file,
                            node.lineno,
                            "READS_CONTRACT",
                            django_models[dj_target.id],
                            f"Django objects.{dj_op} reads table",
                            confidence="heuristic",
                        )
                    elif dj_op in {
                        "create",
                        "bulk_create",
                        "update",
                        "bulk_update",
                        "get_or_create",
                        "update_or_create",
                        "delete",
                    }:
                        ctx.usage(
                            file,
                            node.lineno,
                            "WRITES_CONTRACT",
                            django_models[dj_target.id],
                            f"Django objects.{dj_op} writes table",
                            confidence="heuristic",
                        )
    for file, tree in ctx.ts.items():
        content = ctx.sources[file].encode()
        for node in _ts_nodes(tree):
            if node.type == "tagged_template_expression":
                fn_node = node.child_by_field_name("function")
                tag = _ts_text(fn_node, content).split(".")[-1] if fn_node else ""
                if tag in {"sql", "$queryRaw", "$executeRaw", "query"}:
                    tmpl = next(
                        (c for c in node.named_children if c.type == "template_string"), None
                    )
                    if tmpl is not None:
                        raw_tmpl = _ts_text(tmpl, content)
                        if len(raw_tmpl) >= 2 and raw_tmpl[0] == "`" and raw_tmpl[-1] == "`":
                            sanitized_tmpl = re.sub(
                                r"\$\{[^}]*\}",
                                lambda m: "\n" * m.group(0).count("\n") + "$1",
                                raw_tmpl[1:-1],
                            )
                            _sql_text(ctx, file, sanitized_tmpl, node.start_point.row + 1)
                continue
            if node.type == "decorator":
                dec_text = _ts_text(node, content)
                if m := re.match(r'@Entity\s*\(\s*[\'"]([^\'"]+)[\'"]', dec_text):
                    if contract := _table(ctx, m.group(1)):
                        ctx.usage(
                            file,
                            node.start_point.row + 1,
                            "DECLARES_CONTRACT",
                            contract,
                            f"TypeORM @Entity declares table {m.group(1)}",
                        )
                continue
            if node.type != "call_expression":
                continue
            fn_full = _ts_text(node.child_by_field_name("function"), content)
            parts = fn_full.split(".")
            function = parts[-1]
            arguments = node.child_by_field_name("arguments")
            args = (
                arguments.named_children
                if arguments and arguments.type == "arguments"
                else [arguments]
            )
            if function in {"pgTable", "mysqlTable", "sqliteTable"} and args:
                if tname := _ts_string(args[0], content):
                    if contract := _table(ctx, tname):
                        ctx.usage(
                            file,
                            node.start_point.row + 1,
                            "DECLARES_CONTRACT",
                            contract,
                            f"Drizzle {function} declares table {tname}",
                        )
                continue
            if len(parts) >= 2 and parts[-2] in prisma_models:
                p_contract = prisma_models[parts[-2]]
                if function in {
                    "findMany",
                    "findUnique",
                    "findFirst",
                    "count",
                    "aggregate",
                    "groupBy",
                }:
                    ctx.usage(
                        file,
                        node.start_point.row + 1,
                        "READS_CONTRACT",
                        p_contract,
                        f"Prisma {parts[-2]}.{function} reads table",
                        confidence="heuristic",
                    )
                elif function in {
                    "create",
                    "createMany",
                    "update",
                    "updateMany",
                    "upsert",
                    "delete",
                    "deleteMany",
                }:
                    ctx.usage(
                        file,
                        node.start_point.row + 1,
                        "WRITES_CONTRACT",
                        p_contract,
                        f"Prisma {parts[-2]}.{function} writes table",
                        confidence="heuristic",
                    )
                continue
            if function not in {"query", "execute", "sql", "$queryRaw", "$executeRaw"}:
                continue
            if args and args[0] is not None:
                query = _ts_string(args[0], content)
                if query is None and args[0].type == "template_string":
                    raw_tmpl = _ts_text(args[0], content)
                    if len(raw_tmpl) >= 2 and raw_tmpl[0] == "`" and raw_tmpl[-1] == "`":
                        query = re.sub(
                            r"\$\{[^}]*\}",
                            lambda m: "\n" * m.group(0).count("\n") + "$1",
                            raw_tmpl[1:-1],
                        )
                if query:
                    _sql_text(ctx, file, query, node.start_point.row + 1)
    _polyglot_sql_contracts(ctx)
    _reconcile_sql_schemas(ctx)


def _unquote_go_or_c_string(token: str) -> str:
    if len(token) >= 2 and token[0] == "`" and token[-1] == "`":
        return token[1:-1]
    if len(token) >= 2 and token[0] in {'"', "'"} and token[-1] == token[0]:
        return token[1:-1].replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
    return ""


def _polyglot_sql_contracts(ctx: _Context) -> None:
    cs_entities: dict[str, str] = {}
    for file, source in ctx.sources.items():
        if Path(file).suffix.lower() != ".cs":
            continue
        cleaned = _strip_comments_keep_strings(source, c_style=True)
        for m in re.finditer(
            r'\[Table\s*\(\s*"([^"]+)"(?:\s*,\s*Schema\s*=\s*"([^"]+)")?\s*\)\][\s\S]{0,240}?\bclass\s+([A-Za-z_]\w*)',
            cleaned,
        ):
            tname, schema, cls_name = m.group(1), m.group(2), m.group(3)
            qualified = f"{schema}.{tname}" if schema else tname
            if contract := _table(ctx, qualified):
                line = cleaned.count("\n", 0, m.start()) + 1
                cs_entities[cls_name] = contract
                ctx.usage(
                    file,
                    line,
                    "DECLARES_CONTRACT",
                    contract,
                    f"EntityFramework [Table] declares {qualified}",
                )
    for file, source in ctx.sources.items():
        suffix = Path(file).suffix.lower()
        if suffix not in {".go", ".cs", ".java", ".kt", ".rs", ".php", ".rb"}:
            continue
        c_style = suffix not in {".rb"}
        hash_style = suffix in {".rb", ".php"}
        cleaned = _strip_comments_keep_strings(source, c_style=c_style, hash_style=hash_style)
        if suffix == ".go":
            for m in re.finditer(
                r"\.(?:Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext|NamedExec|Select|Get|Raw)\s*\((?:[^\"`)\n]*,\s*)?(`[^`]*`|\"(?:\\.|[^\"\\])*\")",
                cleaned,
            ):
                _sql_text(
                    ctx,
                    file,
                    _unquote_go_or_c_string(m.group(1)),
                    cleaned.count("\n", 0, m.start()) + 1,
                )
            for m in re.finditer(
                r"\bfunc\s*\([^)]+\)\s*TableName\s*\(\s*\)\s*string\s*\{\s*return\s*\"([^\"]+)\"",
                cleaned,
            ):
                if contract := _table(ctx, m.group(1)):
                    ctx.usage(
                        file,
                        cleaned.count("\n", 0, m.start()) + 1,
                        "DECLARES_CONTRACT",
                        contract,
                        f"GORM TableName declares table {m.group(1)}",
                    )
        elif suffix == ".cs":
            for m in re.finditer(r"\bDbSet<\s*([A-Za-z_]\w*)\s*>", cleaned):
                if contract := cs_entities.get(m.group(1)):
                    ctx.usage(
                        file,
                        cleaned.count("\n", 0, m.start()) + 1,
                        "READS_CONTRACT",
                        contract,
                        f"DbSet<{m.group(1)}> binds table",
                        confidence="static",
                    )
            typed_vars: dict[str, str] = {}
            for m in re.finditer(
                r"\b(?:var|[A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*new\s+([A-Za-z_]\w*)\b", cleaned
            ):
                if m.group(2) in cs_entities:
                    typed_vars[m.group(1)] = cs_entities[m.group(2)]
            for m in re.finditer(
                r"\.\s*(?:Add|AddAsync|AddRange|Update|Remove)\s*\(\s*(?:new\s+([A-Za-z_]\w*)|([A-Za-z_]\w*))\b",
                cleaned,
            ):
                contract = cs_entities.get(m.group(1) or "") or typed_vars.get(m.group(2) or "")
                if contract:
                    ctx.usage(
                        file,
                        cleaned.count("\n", 0, m.start()) + 1,
                        "WRITES_CONTRACT",
                        contract,
                        "EntityFramework mutates entity table",
                        confidence="heuristic",
                    )
            for m in re.finditer(
                r'\.(?:ExecuteSqlRaw|ExecuteSqlRawAsync|FromSqlRaw|QueryAsync|QueryFirstOrDefaultAsync|ExecuteAsync)\s*\(\s*"((?:\\.|[^"\\])*)"',
                cleaned,
            ):
                _sql_text(
                    ctx,
                    file,
                    _unquote_go_or_c_string(f'"{m.group(1)}"'),
                    cleaned.count("\n", 0, m.start()) + 1,
                )
        elif suffix in {".java", ".kt"}:
            for m in re.finditer(r"@Table\s*\(([^)]*)\)", cleaned):
                args_str = m.group(1)
                t_m = re.search(r'name\s*=\s*"([^"]+)"', args_str)
                s_m = re.search(r'schema\s*=\s*"([^"]+)"', args_str)
                if t_m:
                    qualified = f"{s_m.group(1)}.{t_m.group(1)}" if s_m else t_m.group(1)
                    if contract := _table(ctx, qualified):
                        ctx.usage(
                            file,
                            cleaned.count("\n", 0, m.start()) + 1,
                            "DECLARES_CONTRACT",
                            contract,
                            f"JPA @Table declares {qualified}",
                        )
            for m in re.finditer(
                r'(?:\.(?:prepareStatement|createNativeQuery|query|update|execute)|@Query\s*\(\s*(?:value\s*=\s*)?)\s*\(?\s*"((?:\\.|[^"\\])*)"',
                cleaned,
            ):
                _sql_text(
                    ctx,
                    file,
                    _unquote_go_or_c_string(f'"{m.group(1)}"'),
                    cleaned.count("\n", 0, m.start()) + 1,
                )
        elif suffix == ".rs":
            for m in re.finditer(
                r'(?:sqlx::query(?:_as|_scalar)?!?(?:\s*::<[^>]+>)?|\.(?:query|execute))\s*\(\s*(?:r#*("[\s\S]*?")#*|("(?:\\.|[^"\\])*"))',
                cleaned,
            ):
                raw_lit = m.group(1) or m.group(2)
                _sql_text(ctx, file, raw_lit[1:-1], cleaned.count("\n", 0, m.start()) + 1)
        elif suffix == ".php":
            for m in re.finditer(
                r"""(?:->|::)(?:query|prepare|exec|select|insert|update|statement)\s*\(\s*(['"](?:\\.|[^'"\\])*['"])""",
                cleaned,
                re.I,
            ):
                _sql_text(
                    ctx,
                    file,
                    _unquote_go_or_c_string(m.group(1)),
                    cleaned.count("\n", 0, m.start()) + 1,
                )
        elif suffix == ".rb":
            for m in re.finditer(r"""self\.table_name\s*=\s*['"]([^'"]+)['"]""", cleaned):
                if contract := _table(ctx, m.group(1)):
                    ctx.usage(
                        file,
                        cleaned.count("\n", 0, m.start()) + 1,
                        "DECLARES_CONTRACT",
                        contract,
                        f"ActiveRecord declares table {m.group(1)}",
                    )
            for m in re.finditer(
                r"""\.(?:find_by_sql|execute|exec_query)\s*\(\s*(['"](?:\\.|[^'"\\])*['"])""",
                cleaned,
            ):
                _sql_text(
                    ctx,
                    file,
                    _unquote_go_or_c_string(m.group(1)),
                    cleaned.count("\n", 0, m.start()) + 1,
                )


def _reconcile_sql_schemas(ctx: _Context) -> None:
    declared: set[str] = {
        edge.target for edge in ctx.graph.edges if edge.type == "DECLARES_CONTRACT"
    }
    by_short: dict[str, list[str]] = defaultdict(list)
    for cid in sorted(declared):
        node = ctx.graph.nodes.get(cid)
        if node and node.properties.get("kind") == "sql_table":
            name = node.properties.get("name", "")
            if "." in name:
                by_short[name.split(".", 1)[1]].append(cid)
    remap: dict[str, str] = {}
    for nid, node in list(ctx.graph.nodes.items()):
        if node.label != "Contract" or node.properties.get("kind") != "sql_table":
            continue
        name = node.properties.get("name", "")
        if "." not in name and nid not in declared and len(by_short.get(name, ())) == 1:
            remap[nid] = by_short[name][0]
    if not remap:
        return
    for rel in ("READS_CONTRACT", "WRITES_CONTRACT", "USES_CONTRACT"):
        existing = [e for e in ctx.graph.edges if e.type == rel]
        if not any(e.target in remap or e.source in remap for e in existing):
            continue
        ctx.graph.remove_edges(rel)
        for e in existing:
            ctx.graph.add_edge(
                remap.get(e.source, e.source),
                e.type,
                remap.get(e.target, e.target),
                **e.properties,
            )
    for old_id in remap:
        ctx.graph.nodes.pop(old_id, None)


_NEO4J_PKGS = {"neo4j", "langchain_neo4j", "py2neo", "neomodel", "neo4j-driver"}
_CYPHER_WRITE = re.compile(
    r"\b(?:MERGE|CREATE)\s*\(\s*[A-Za-z0-9_]*\s*:\s*(?:`([A-Za-z_][\w]*)`|([A-Za-z_][\w]*))"
)
_CYPHER_MATCH = re.compile(r"\bMATCH\b([^\n;]+)")
_CYPHER_NODE_LABEL = re.compile(
    r"\(\s*[A-Za-z0-9_]*\s*:\s*(?!\!)(?:`([A-Za-z_][\w]*)`|([A-Za-z_][\w]*))"
)


def _cypher_query_text(ctx: _Context, file: str, query: str, line: int) -> None:
    if "{" in query and re.search(r":\s*\{", query):
        query = re.sub(r"\{[^{}]*\}", "", query)
    for m in _CYPHER_WRITE.finditer(query):
        label = m.group(1) or m.group(2)
        if not label or label in {"Entity", "BlastRadiusSnapshot"}:
            continue
        contract = ctx.graph.add_node(
            "Contract",
            f"cypher:{label}",
            name=label,
            kind="cypher_label",
            scope="repository",
            confidence="heuristic",
        )
        at = line + query.count("\n", 0, m.start())
        ctx.usage(
            file,
            at,
            "DECLARES_CONTRACT",
            contract,
            f"Cypher merges/creates :{label}",
            confidence="heuristic",
        )
        ctx.usage(
            file, at, "WRITES_CONTRACT", contract, f"Cypher writes :{label}", confidence="heuristic"
        )
    for match_clause in _CYPHER_MATCH.finditer(query):
        clause_line = line + query.count("\n", 0, match_clause.start())
        for m in _CYPHER_NODE_LABEL.finditer(match_clause.group(1)):
            label = m.group(1) or m.group(2)
            if not label or label in {"Entity", "BlastRadiusSnapshot"}:
                continue
            contract = ctx.graph.add_node(
                "Contract",
                f"cypher:{label}",
                name=label,
                kind="cypher_label",
                scope="repository",
                confidence="heuristic",
            )
            ctx.usage(
                file,
                clause_line,
                "READS_CONTRACT",
                contract,
                f"Cypher matches :{label}",
                confidence="heuristic",
            )


def _cypher_and_graphql_contracts(ctx: _Context) -> None:
    neo4j_py_files: set[str] = set()
    for file, buckets in ctx.py_buckets.items():
        for node in buckets.imports:
            if isinstance(node, ast.Import):
                if any(
                    a.name.split(".")[0] in _NEO4J_PKGS or "graphs" in a.name for a in node.names
                ):
                    neo4j_py_files.add(file)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in _NEO4J_PKGS or "neo4j" in node.module.lower():
                    neo4j_py_files.add(file)
    for file in list(ctx.py):
        for binding in ctx.bindings.get(file, ()):
            if any(target in neo4j_py_files for target in binding.files):
                neo4j_py_files.add(file)
    module_consts, _, _ = _python_string_constants(ctx)
    for file in sorted(neo4j_py_files):
        for node in ctx.py_buckets[file].calls:
            op = _dotted(node.func).split(".")[-1]
            if (
                op not in {"query", "run", "execute_query", "execute_read", "execute_write"}
                or not node.args
            ):
                continue
            arg0 = node.args[0]
            text = _literal(arg0)
            if text is None and isinstance(arg0, ast.JoinedStr):
                text = "".join(
                    part.value
                    if isinstance(part, ast.Constant) and isinstance(part.value, str)
                    else "expr"
                    for part in arg0.values
                )
            elif text is None and isinstance(arg0, ast.Name):
                text = module_consts.get((file, arg0.id))
            if text:
                _cypher_query_text(ctx, file, text, node.lineno)
    gql_types: dict[str, str] = {}
    for file, source in ctx.sources.items():
        suffix = Path(file).suffix.lower()
        if suffix in {".cypher", ".cql"}:
            _cypher_query_text(ctx, file, source, 1)
        elif suffix in {".graphql", ".gql"}:
            cleaned = _strip_comments_keep_strings(source, c_style=False, hash_style=True)
            for m in re.finditer(r"\b(?:type|input|interface)\s+([A-Za-z_]\w*)\b", cleaned):
                tname = m.group(1)
                if tname in {"Query", "Mutation", "Subscription"}:
                    continue
                contract = ctx.graph.add_node(
                    "Contract",
                    f"graphql:{tname}",
                    name=tname,
                    kind="graphql_type",
                    file=file,
                    scope="repository",
                )
                gql_types[tname] = contract
                ctx.usage(
                    file,
                    cleaned.count("\n", 0, m.start()) + 1,
                    "DECLARES_CONTRACT",
                    contract,
                    f"GraphQL schema declares {tname}",
                )
    if gql_types:
        for file, tree in ctx.ts.items():
            content = ctx.sources[file].encode()
            for node in _ts_nodes(tree):
                if node.type in {"tagged_template_expression", "call_expression"}:
                    fn_node = node.child_by_field_name("function")
                    if fn_node and _ts_text(fn_node, content).split(".")[-1] in {"gql", "graphql"}:
                        tmpl = _ts_text(node, content)
                        for tname, contract in gql_types.items():
                            if re.search(rf"\b{re.escape(tname)}\b", tmpl):
                                ctx.usage(
                                    file,
                                    node.start_point.row + 1,
                                    "READS_CONTRACT",
                                    contract,
                                    f"GraphQL operation references {tname}",
                                    confidence="heuristic",
                                )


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
        go_pkg_m = re.search(r'\boption\s+go_package\s*=\s*"([^"]+)"', source)
        go_package = go_pkg_m.group(1).split(";")[0].strip().rstrip("/") if go_pkg_m else ""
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
                go_package=go_package,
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
    if not by_short:
        return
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
        buckets = ctx.py_buckets[file]
        aliases, namespaces = {}, {}
        for node in buckets.imports:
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
        if not aliases and not namespaces:
            continue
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
        src_text = ctx.sources[file]
        content = src_text.encode()
        head_lines = "\n".join(src_text.splitlines()[:25])
        proto_hint = ""
        if pkg_m := re.search(
            r'\bexport\s+const\s+protobufPackage\s*=\s*["\']([^"\']+)["\']', head_lines
        ):
            if pkg_m.group(1).lower() in packages:
                proto_hint = pkg_m.group(1)
        if not proto_hint and re.search(
            r"(?:protoc-gen-|generated by|do not edit)", head_lines, re.I
        ):
            if src_m := re.search(r"\b([A-Za-z0-9_.-]+)\.proto\b", head_lines):
                if src_m.group(1) in stems:
                    proto_hint = src_m.group(1)
        if proto_hint:
            seen_gen_targets: set[str] = set()
            for stmt in tree.root_node.named_children:
                inner = stmt
                if stmt.type == "export_statement":
                    inner = next(
                        (
                            ch
                            for ch in stmt.named_children
                            if ch.type
                            in {
                                "interface_declaration",
                                "type_alias_declaration",
                                "class_declaration",
                                "lexical_declaration",
                            }
                        ),
                        None,
                    )
                if inner is None:
                    continue
                decl_nodes = (
                    [ch for ch in inner.named_children if ch.type == "variable_declarator"]
                    if inner.type == "lexical_declaration"
                    else [inner]
                )
                for dnode in decl_nodes:
                    nm = dnode.child_by_field_name("name")
                    if nm is None:
                        continue
                    target = contract(_ts_text(nm, content), proto_hint)
                    if target and target not in seen_gen_targets:
                        seen_gen_targets.add(target)
                        ctx.usage(
                            file,
                            dnode.start_point.row + 1,
                            "READS_CONTRACT",
                            target,
                            "generated protobuf binding",
                            confidence="generated-type-name",
                        )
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
    polyglot_proto_suffixes = {
        ".go",
        ".java",
        ".kt",
        ".cs",
        ".rs",
        ".rb",
        ".php",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".ex",
        ".exs",
    }

    def _go_pkg_matches(import_path: str, go_pkg: str, proto_pkg: str) -> bool:
        imp = import_path.strip().rstrip("/").lower()
        gp = go_pkg.strip().rstrip("/").lower()
        if gp:
            if imp == gp or imp.endswith("/" + gp):
                return True
            if imp.endswith("connect"):
                parent_imp = posixpath.dirname(imp)
                if parent_imp == gp or parent_imp.endswith("/" + gp):
                    return True
            return False
        if proto_pkg:
            pp_slash = proto_pkg.lower().replace(".", "/")
            return (
                imp == pp_slash
                or imp.endswith("/" + pp_slash)
                or imp.endswith("/" + proto_pkg.lower())
            )
        return True

    def _go_contract_for_pkg(name: str, import_path: str) -> str | None:
        clean = re.sub(r"(?:Stub|Servicer|Client|Server|Handler)$", "", name)
        if clean.startswith("New"):
            clean = clean[3:]
        choices = {
            c
            for c in by_short.get(clean, set())
            if _go_pkg_matches(
                import_path,
                ctx.graph.nodes[c].properties.get("go_package", ""),
                ctx.graph.nodes[c].properties.get("package", ""),
            )
        }
        return next(iter(choices)) if len(choices) == 1 else None

    go_import_spec_re = re.compile(r'(?:^|[\n;(])\s*(?:([A-Za-z_]\w*)\s+)?"([^"\n]+)"')
    for file, source in ctx.sources.items():
        suffix = Path(file).suffix.lower()
        if suffix not in polyglot_proto_suffixes or file.endswith(
            (".pb.go", ".pb.cc", ".pb.h", ".g.cs")
        ):
            continue
        if suffix == ".go":
            head = "\n".join(source.splitlines()[:10])
            is_gen_go = bool(
                re.search(r"Code generated.*DO NOT EDIT", head, re.I)
            ) or file.endswith((".pb.gw.go", ".connect.go"))
            if not is_gen_go and "import" not in source:
                continue
            uncommented = _strip_comments_keep_strings(source, c_style=True, hash_style=False)
            go_proto_pkgs: dict[str, str] = {}
            for imp_m in re.finditer(r"\bimport\s*(?:\([\s\S]*?\)|[^\n;]+)", uncommented):
                imp_body = re.sub(r"^import\s*", "", imp_m.group(0))
                for spec in go_import_spec_re.finditer(imp_body):
                    explicit_alias, imp_path = spec.group(1), spec.group(2)
                    if explicit_alias in {"_", "."} or not generated(imp_path):
                        continue
                    alias = explicit_alias or imp_path.rstrip("/").rsplit("/", 1)[-1]
                    if alias and re.fullmatch(r"[A-Za-z_]\w*", alias):
                        go_proto_pkgs[alias] = imp_path
            file_dir = posixpath.dirname(file)
            same_pkg_contracts = (
                {
                    c
                    for cs in by_short.values()
                    for c in cs
                    if _go_pkg_matches(
                        file_dir,
                        ctx.graph.nodes[c].properties.get("go_package", ""),
                        ctx.graph.nodes[c].properties.get("package", ""),
                    )
                }
                if is_gen_go and file_dir
                else set()
            )
            if not go_proto_pkgs and not same_pkg_contracts:
                continue
            sanitized = re.sub(
                r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`',
                lambda match: "\n" * match.group().count("\n") or " ",
                uncommented,
            )
            seen_targets: set[str] = set()
            if go_proto_pkgs:
                for match in re.finditer(r"(?<!\.)\b([A-Za-z_]\w*)\.([A-Z]\w*)\b", sanitized):
                    imp_path = go_proto_pkgs.get(match.group(1))
                    if not imp_path:
                        continue
                    target = _go_contract_for_pkg(match.group(2), imp_path)
                    if target and target not in seen_targets:
                        seen_targets.add(target)
                        line = sanitized[: match.start()].count("\n") + 1
                        ctx.usage(
                            file,
                            line,
                            "READS_CONTRACT",
                            target,
                            "references generated protobuf type",
                            confidence="generated-type-name",
                        )
            if same_pkg_contracts:
                for match in re.finditer(r"\b([A-Z]\w*)\b", sanitized):
                    target = _go_contract_for_pkg(match.group(1), file_dir)
                    if target and target in same_pkg_contracts and target not in seen_targets:
                        seen_targets.add(target)
                        line = sanitized[: match.start()].count("\n") + 1
                        ctx.usage(
                            file,
                            line,
                            "READS_CONTRACT",
                            target,
                            "references generated protobuf type",
                            confidence="generated-type-name",
                        )
            continue
        # This coverage is explicitly name/provenance based, not a language call graph.
        c_style = suffix not in {".rb", ".ex", ".exs"}
        hash_style = suffix in {".rb", ".php", ".ex", ".exs"}
        uncommented = _strip_comments_keep_strings(source, c_style=c_style, hash_style=hash_style)
        tokens = re.finditer(
            r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`|\b(?:import|using|use|require|require_relative|alias|include_proto!)\b|#include\b',
            uncommented,
        )
        statements = []
        for token in tokens:
            kw = token.group(0)
            if kw[0] in {'"', "'", "`"}:
                continue
            if m := re.match(
                r"(?:import\s*(?:\([\s\S]*?\)|[^;\n]+)|using\s+[^;\n]+|use\s+[^;\n]+|require(?:_relative)?\s+[^\n;]+|#include\s+[<\"][^>\"]+[>\"]|alias\s+[^\n]+|include_proto!\s*\([^)]*\))",
                uncommented[token.start() :],
            ):
                statements.append(m.group(0))
        if not any(generated(stmt) for stmt in statements):
            continue
        sanitized = re.sub(
            r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`',
            lambda match: "\n" * match.group().count("\n") or " ",
            uncommented,
        )
        seen_targets = set()
        for match in re.finditer(r"\b([A-Z]\w*)\b", sanitized):
            target = contract(match.group(1))
            if target and target not in seen_targets:
                seen_targets.add(target)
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
        if edge.type == "DECLARES_CONTRACT" and edge.source.startswith("File:"):
            providers[edge.target].add(edge.source.removeprefix("File:"))
    for edge in list(ctx.graph.edges):
        if edge.type in {"READS_CONTRACT", "WRITES_CONTRACT"} and edge.source.startswith("File:"):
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


def enrich_source_graph(
    graph: Graph, root: Path, *, _preloaded_sources: dict[str, str] | None = None
) -> None:
    """Enrich one indexed snapshot in place; repeated calls on it are idempotent."""
    if graph.metadata.get("source_enrichment") == 1:
        return
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Source enrichment requires a repository directory")
    sources = _preloaded_sources if _preloaded_sources is not None else _sources(graph, root)
    _TS_FLAT_CACHE.clear()
    ctx = _Context(
        graph,
        sources,
        tsconfigs=_tsconfig_paths(sources),
        workspace_pkgs=_workspace_js_packages(sources),
    )
    barrel_names = {
        "index.js",
        "index.jsx",
        "index.ts",
        "index.tsx",
        "index.mjs",
        "index.cjs",
        "__init__.py",
    }
    for edge in graph.edges:
        if (
            edge.type == "IMPORTS"
            and edge.source.startswith("File:")
            and edge.target.startswith("File:")
        ):
            src_f = edge.source.removeprefix("File:")
            tgt_f = edge.target.removeprefix("File:")
            if posixpath.basename(src_f) in barrel_names and tgt_f not in ctx.barrel_imports[src_f]:
                ctx.barrel_imports[src_f].append(tgt_f)
    for file, source in ctx.sources.items():
        if Path(file).suffix == ".py":
            _python_symbols(ctx, file, source)
        elif Path(file).suffix.lower() in JS_SUFFIXES:
            _typescript_symbols(ctx, file, source)
    _inheritance(ctx)
    _calls(ctx)
    _services(ctx)
    _env_wrappers_and_settings(ctx)
    _mounted_routes(ctx)
    _mounted_ts_routes(ctx)
    _remove_projection(ctx, {"env", "http"})
    _scope_environment(ctx)
    _scope_http(ctx)
    _route_symbols(ctx)
    referenced_endpoints = {
        endpoint_id for edge in ctx.graph.edges for endpoint_id in (edge.source, edge.target)
    }
    for node_id in [
        nid
        for nid, node in ctx.graph.nodes.items()
        if node.label == "Endpoint" and nid not in referenced_endpoints
    ]:
        del ctx.graph.nodes[node_id]
    _sql_contracts(ctx)
    _cypher_and_graphql_contracts(ctx)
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
        node.label == "Contract" and node.properties.get("kind") == "sql_table"
        for node in graph.nodes.values()
    ):
        ctx.warn(
            "SQL contract names are repository-scoped; database/catalog identity is unverified"
        )
    graph.metadata["source_enrichment"] = 1
    graph.metadata["source_coverage"] = {
        "calls": "static local/import aliases; runtime dispatch and rebinding unresolved",
        "services": "Compose build contexts and explicit env_file; volumes/proxies unresolved",
        "sql": "literal SQL/models/Alembic; database identity unknown",
        "protobuf": "schema declarations and provenance-based generated type references",
    }
    graph.warnings = sorted(set(graph.warnings))
    _TS_FLAT_CACHE.clear()
