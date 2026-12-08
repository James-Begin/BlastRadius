"""Token-budgeted agent briefs, code slices, diff hazard gates, and incremental sync.

Coding agents get cross-boundary impact, callees and callers, missing co-change
partners, broken-symbol diff hazards, and target tests in one bounded call, so they
never need the multi-thousand-token raw graph JSON and never see secret values.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import stat
import subprocess
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import relate

from . import __version__
from .indexer import DOTENV_KEY, MAX_FILE_BYTES, _is_dotenv
from .paths import validate_output_path
from .queries import ImpactAnalyzer, _is_test
from .store import _parse_snapshot, read_graph, write_graph

try:
    import tiktoken as _tiktoken

    _ENCODING = _tiktoken.get_encoding("o200k_base")
except Exception:  # pragma: no cover - optional tokenizer
    _ENCODING = None

_BPE_PIECE = re.compile(r"[A-Z]?[a-z]{1,8}|[A-Z]{1,8}(?![a-z])|\d{1,4}|[ \t]+|\n|[^\w\s]")
_CROSS_BOUNDARY_KINDS = {
    "contract",
    "http",
    "env",
    "package",
    "DECLARES_CONTRACT",
    "READS_CONTRACT",
    "WRITES_CONTRACT",
    "EXPOSES_ROUTE",
    "CALLS_ROUTE",
    "READS_ENV",
    "DECLARES_ENV",
    "PACKAGE_REACHABILITY",
    "OWNS_FILE",
}
_BARREL_NAMES = {
    "index.js",
    "index.jsx",
    "index.ts",
    "index.tsx",
    "index.mjs",
    "index.cjs",
    "__init__.py",
    "mod.rs",
}
_NODE_PREFIXES = {
    "File",
    "Symbol",
    "EnvVar",
    "Endpoint",
    "Contract",
    "Service",
    "Package",
    "Vulnerability",
}
_GENERIC_STEMS = {
    "index",
    "__init__",
    "main",
    "utils",
    "common",
    "types",
    "code",
    "api",
    "model",
    "models",
    "views",
    "store",
    "base",
    "client",
    "server",
    "config",
    "helpers",
    "src",
    "lib",
    "app",
    "pkg",
    "internal",
    "core",
    "plugins",
    "modules",
    "components",
    "containers",
}
_GENERIC_QUERY_WORDS = {
    "length",
    "value",
    "values",
    "name",
    "names",
    "type",
    "types",
    "data",
    "item",
    "items",
    "key",
    "keys",
    "id",
    "ids",
    "index",
    "options",
    "props",
    "state",
    "config",
    "result",
    "results",
    "error",
    "errors",
    "info",
    "text",
    "title",
    "label",
    "status",
    "count",
    "size",
    "list",
    "get",
    "set",
    "run",
    "load",
    "save",
    "init",
    "main",
    "autofocus",
    "disabled",
    "loading",
    "onvalue",
    "onchange",
    "onclick",
}
_PROSE_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "into",
    "when",
    "where",
    "what",
    "which",
    "how",
    "does",
    "should",
    "would",
    "could",
    "have",
    "has",
    "had",
    "this",
    "that",
    "these",
    "those",
    "not",
    "only",
    "also",
    "fix",
    "bug",
    "add",
    "added",
    "adding",
    "update",
    "updated",
    "change",
    "changed",
    "support",
    "make",
    "allow",
    "ensure",
    "check",
    "handle",
    "handling",
    "file",
    "files",
    "function",
    "method",
    "class",
    "module",
    "package",
    "test",
    "tests",
    "using",
    "used",
    "use",
    "see",
}
_ASSET_SUFFIXES = {
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".lock",
}
_PATH_LIKE_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".rb",
    ".php",
    ".sql",
    ".proto",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".cue",
    ".pcss",
    ".css",
    ".scss",
    ".html",
    ".md",
    ".asciidoc",
}
_RESOLVE_CODE_EXTS = (
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".py",
    ".go",
    ".rs",
    ".sql",
    ".proto",
    ".yml",
    ".yaml",
    ".cue",
    ".json",
    "/index.ts",
    "/index.tsx",
    "/index.js",
    "/__init__.py",
)
_DOTTED_SYM_RE = re.compile(r"^[A-Za-z_]\w*\.[A-Za-z_]\w*$")
_HTTP_ROUTE_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s,;\"'`]+)")
_QUERY_TOKEN_RE = re.compile(r"@[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+|[A-Za-z0-9_./:-]+")
_GO_BUILD_RE = re.compile(r"^\s*//\s*(?:go:build|\+build)\s+(.+)$")


def _looks_like_repo_path(query: str) -> bool:
    if not query or " " in query or ":" in query:
        return False
    return "/" in query or Path(query).suffix.lower() in _PATH_LIKE_SUFFIXES


_FIXTURE_PARTS = {
    "testdata",
    "fixtures",
    "__snapshots__",
    "test_data",
    "locale",
    "locales",
    "i18n",
    "translations",
}


def _is_generated_path(path: str) -> bool:
    name = posixpath.basename(path).lower()
    parts = {p.lower() for p in Path(path).parts}
    return (
        name.endswith(("_gen.go", ".pb.go", ".pb.gw.go", "_generated.go", "_generated.ts"))
        or name in {"wire_gen.go", "wire_injectors.go"}
        or name.startswith(("mock_", "zz_generated."))
        or "mocks" in parts
    )


def _is_fixture_or_locale(path: str) -> bool:
    name = posixpath.basename(path)
    if name.startswith("._"):
        return True
    parts = {p.lower() for p in Path(path).parts}
    if parts & _FIXTURE_PARTS:
        return True
    return "public" in parts and "language" in parts and name.lower().endswith(".json")


def _is_code_identifier(tok: str) -> bool:
    if not tok:
        return False
    if "_" in tok or "." in tok or "/" in tok or ":" in tok:
        return True
    has_inner_upper = any(c.isupper() for c in tok[1:])
    has_lower = any(c.islower() for c in tok)
    return has_inner_upper and has_lower


def _clean_entity_token(raw: str) -> str:
    cleaned = raw.strip().strip("`'\"")
    for pref in ("/app/", "/testbed/", "./"):
        if cleaned.startswith(pref):
            cleaned = cleaned[len(pref) :]
    return cleaned


def _parse_query_and_entities(
    entities: list[str] | None,
    query: str | None,
) -> tuple[list[tuple[str, bool]], set[str], list[tuple[str, int, int | None, str]]]:
    """Return ([(item, from_explicit_entities)], wanted_symbols, pre_slice_hints)."""
    items: list[tuple[str, bool]] = []
    seen: set[str] = set()
    wanted_symbols: set[str] = set()
    pre_slices: list[tuple[str, int, int | None, str]] = []

    def add_item(tok: str, explicit: bool) -> None:
        c = _clean_entity_token(tok)
        if c.startswith(":"):
            c = c.lstrip(":")
        if not c:
            return
        # Split `path/to/file.py:symbol_or_line` while preserving `File:...`, `Symbol:...`
        if ":" in c and c.split(":", 1)[0] not in _NODE_PREFIXES and " " not in c:
            lhs, rhs = c.split(":", 1)
            lhs_clean = _clean_entity_token(lhs)
            rhs_clean = rhs.strip()
            if _looks_like_repo_path(lhs_clean):
                if lhs_clean not in seen:
                    seen.add(lhs_clean)
                    items.append((lhs_clean, explicit))
                line_str = rhs_clean.lstrip("Ll").split("-", 1)[0]
                if line_str.isdigit() and int(line_str) > 0:
                    lno = int(line_str)
                    pre_slices.append((lhs_clean, lno, None, f"line({lhs_clean}:{lno})"))
                elif rhs_clean:
                    wanted_symbols.add(rhs_clean)
                    if rhs_clean not in seen:
                        seen.add(rhs_clean)
                        items.append((rhs_clean, explicit))
                return
        if c not in seen:
            seen.add(c)
            items.append((c, explicit))

    for raw in entities or []:
        if isinstance(raw, str):
            add_item(raw, True)

    if isinstance(query, str) and query.strip():
        qtext = query.strip()
        for m in _HTTP_ROUTE_RE.finditer(qtext):
            ep = f"Endpoint:{m.group(1)} {m.group(2)}"
            add_item(ep, False)
        for m in _QUERY_TOKEN_RE.finditer(qtext):
            tok = _clean_entity_token(m.group(0).strip(".,;()[]{}"))
            if not tok or len(tok) < 2:
                continue
            low = tok.lower()
            if low in _PROSE_STOPWORDS:
                continue
            if ":" in tok or _looks_like_repo_path(tok) or _DOTTED_SYM_RE.match(tok):
                add_item(tok, False)
            elif len(tok) >= 3:
                wanted_symbols.add(tok)
                if low not in _GENERIC_QUERY_WORDS:
                    add_item(tok, False)

    return items, wanted_symbols, pre_slices


_LANG_OR_WORKSPACE_DIRS = {
    "rust",
    "python",
    "go",
    "java",
    "kotlin",
    "js",
    "ts",
    "node",
    "ruby",
    "php",
    "cpp",
    "dotnet",
    "packages",
    "crates",
    "clients",
    "services",
    "backend",
    "frontend",
}


def _extract_module_stems(seed_paths: set[str]) -> set[str]:
    stems: set[str] = set()
    for sp in seed_paths:
        p = Path(sp)
        st = p.stem.lower()
        if st not in _GENERIC_STEMS and len(st) >= 3:
            stems.add(st)
        for parent_part in reversed(p.parts[:-1]):
            low = parent_part.lower()
            if (
                low not in _GENERIC_STEMS
                and low not in _LANG_OR_WORKSPACE_DIRS
                and not low.startswith(".")
                and len(low) >= 3
            ):
                stems.add(low)
                break
    return stems


def _seed_symbol_outlines(
    database: Path,
    seed_paths: list[str],
    wanted_names: set[str] | None = None,
    *,
    explicit_paths: set[str] | None = None,
    conn: Any = None,
) -> tuple[list[str], list[tuple[str, int, int, str]]]:
    """Return (formatted_outline_lines, prioritized_symbol_spans[(file, sl, el, name)])."""
    if not seed_paths:
        return [], []
    explicit_set = explicit_paths or set()
    max_files = max(8, min(12, len(explicit_set)))
    chosen_seeds = seed_paths[:max_files]
    seed_ids = [f"File:{p}" for p in chosen_seeds]
    cap_per_file = 28 if len(chosen_seeds) <= 2 else (16 if len(chosen_seeds) <= 5 else 10)
    raw_by_file: dict[str, list[tuple[int, int, int, str, str]]] = {p: [] for p in chosen_seeds}
    seed_rank = {p: idx for idx, p in enumerate(chosen_seeds)}
    wanted_low = {w.lower() for w in (wanted_names or set()) if len(w) >= 3}
    wanted_subs = {w for w in wanted_low if len(w) >= 4 and w not in _GENERIC_QUERY_WORDS}

    cm = nullcontext(conn) if conn is not None else relate.connect(str(database), read_only=True)
    with cm as c:
        rows = c.execute(
            "MATCH (f:File)-[:DECLARES]->(s:Symbol) WHERE f.id IN $ids "
            "RETURN f.path AS path, s.name AS name, s.kind AS kind, "
            "s.start_line AS sl, s.end_line AS el "
            "ORDER BY f.path, s.start_line, s.name LIMIT 500",
            {"ids": seed_ids},
        ).fetchall()
    top_spans: list[tuple[int, int, str, int, int, str]] = []
    for r in rows:
        fp, nm, sl, el = r["path"], r["name"], r["sl"], r["el"]
        if not isinstance(fp, str) or not isinstance(nm, str) or fp not in raw_by_file:
            continue
        sl_i = sl if isinstance(sl, int) and sl > 0 else 0
        el_i = el if isinstance(el, int) and el >= sl_i else sl_i
        span = f"L{sl_i}-{el_i}" if sl_i and el_i > sl_i else (f"L{sl_i}" if sl_i else "")
        label = f"{nm}({span})" if span else nm
        nm_low = nm.lower()
        exact_want = nm_low in wanted_low
        sub_want = bool(wanted_subs and any(ws in nm_low for ws in wanted_subs))
        length = max(0, el_i - sl_i)
        prio = (
            0
            if (exact_want or sub_want)
            else (1 if (r["kind"] == "class" or (not nm.startswith("_") and length >= 4)) else 2)
        )
        raw_by_file[fp].append((prio, sl_i, el_i, label, nm))
        if sl_i > 0:
            exp_pen = 0 if (not explicit_set or fp in explicit_set) else 1
            span_prio = (
                (0 + exp_pen)
                if exact_want
                else ((1 + exp_pen) if sub_want else ((2 + exp_pen) if prio == 1 else 4))
            )
            top_spans.append((span_prio, seed_rank.get(fp, 99), fp, sl_i, max(sl_i, el_i), nm))
    out: list[str] = []
    for fp in chosen_seeds:
        items = raw_by_file.get(fp) or []
        if not items:
            continue
        if len(items) > cap_per_file:
            chosen = sorted(
                sorted(items, key=lambda t: (t[0], t[1]))[:cap_per_file], key=lambda t: t[1]
            )
            extra = f" (+{len(items) - cap_per_file} more)"
        else:
            chosen = sorted(items, key=lambda t: t[1])
            extra = ""
        out.append(f"- {fp}: {', '.join(t[3] for t in chosen)}{extra}")
    top_spans.sort(key=lambda t: (t[0], t[1], t[3]))
    return out, [(fp, sl, el, nm) for _, _, fp, sl, el, nm in top_spans]


def _seed_external_packages(
    database: Path, seed_paths: list[str], *, conn: Any = None
) -> list[str]:
    if not seed_paths:
        return []
    seed_ids = [f"File:{p}" for p in seed_paths[:8]]
    cm = nullcontext(conn) if conn is not None else relate.connect(str(database), read_only=True)
    with cm as c:
        rows = c.execute(
            "MATCH (f:File)-[:IMPORTS_PKG]->(p:Package) WHERE f.id IN $ids "
            "RETURN DISTINCT p.ecosystem AS eco, p.name AS name, p.version AS ver "
            "ORDER BY p.name LIMIT 8",
            {"ids": seed_ids},
        ).fetchall()
    out: list[str] = []
    for r in rows:
        nm = r["name"]
        if not isinstance(nm, str) or not nm:
            continue
        eco = f"{r['eco']}:" if isinstance(r["eco"], str) and r["eco"] else ""
        ver = f"@{r['ver']}" if isinstance(r["ver"], str) and r["ver"] else ""
        out.append(f"{eco}{nm}{ver}")
    return out


def _new_path_conventions(
    database: Path, missing_paths: list[str], *, conn: Any = None
) -> list[str]:
    if not missing_paths:
        return []
    out: list[str] = []
    seen_dirs: set[str] = set()
    cm = nullcontext(conn) if conn is not None else relate.connect(str(database), read_only=True)
    with cm as c:
        for mp in missing_paths[:3]:
            ext = Path(mp).suffix.lower()
            dir_p = posixpath.dirname(mp)
            if not dir_p or dir_p in seen_dirs:
                continue
            seen_dirs.add(dir_p)
            prefix = dir_p.rstrip("/") + "/"
            rows = c.execute(
                "MATCH (f:File) WHERE f.path STARTS WITH $prefix "
                "RETURN f.id AS id, f.path AS path ORDER BY f.path LIMIT 48",
                {"prefix": prefix},
            ).fetchall()
            siblings = [
                r
                for r in rows
                if isinstance(r["path"], str)
                and posixpath.dirname(r["path"]) == dir_p
                and not _is_test(r["path"])
                and (not ext or Path(r["path"]).suffix.lower() == ext)
            ][:4]
            # Subpackage fallback (e.g. creating `lib/auditd` where `lib/` has `lib/<pkg>/*.go`)
            if not siblings and rows:
                seen_sub: set[str] = set()
                for r in rows:
                    rp = r["path"]
                    if not isinstance(rp, str) or _is_test(rp) or _is_generated_path(rp):
                        continue
                    if ext and Path(rp).suffix.lower() != ext:
                        continue
                    rel_rest = rp[len(prefix) :]
                    sub = rel_rest.split("/", 1)[0]
                    if sub not in seen_sub:
                        seen_sub.add(sub)
                        siblings.append(r)
                        if len(siblings) >= 4:
                            break
            if not siblings:
                continue
            sib_paths = [r["path"] for r in siblings]
            sib_ids = [r["id"] for r in siblings]
            dep_rows = c.execute(
                "MATCH (f:File)-[:IMPORTS|DEPENDS_ON]->(d:File) WHERE f.id IN $ids "
                "RETURN d.path AS path, count(DISTINCT f) AS cnt "
                "ORDER BY cnt DESC, d.path LIMIT 5",
                {"ids": sib_ids},
            ).fetchall()
            common_deps = [
                r["path"]
                for r in dep_rows
                if isinstance(r["path"], str) and r["path"] not in sib_paths
            ][:4]
            line = f"- `{dir_p}/` exemplars: {', '.join(sib_paths[:3])}"
            if common_deps:
                line += f" (shared imports: {', '.join(common_deps)})"
            out.append(line)
    return out


def _outbound_dependencies(
    conn: Any,
    seed_paths: list[str],
    excluded_paths: set[str],
    wanted_tokens: set[str],
) -> tuple[list[dict[str, Any]], list[tuple[str, int, int | None, str]]]:
    """Return (1-hop outbound callees/contracts, same_or_cross_file_callee_slice_hints)."""
    if not seed_paths:
        return [], []
    seed_ids = [f"File:{p}" for p in seed_paths[:10]]
    seed_dirs = {posixpath.dirname(p) for p in seed_paths}
    by_path: dict[str, dict[str, Any]] = {}
    callee_slices: list[tuple[str, int, int | None, str]] = []

    # symbol-level CALLS first, so functions called by wanted symbols rank higher
    sym_call_rows = conn.execute(
        "MATCH (s:File)-[:DECLARES]->(caller:Symbol)-[r:CALLS]->"
        "(callee:Symbol)<-[:DECLARES]-(dep:File) "
        "WHERE s.id IN $ids "
        "RETURN s.path AS src, caller.name AS caller_name, callee.name AS callee_name, "
        "callee.start_line AS callee_sl, callee.end_line AS callee_el, "
        "dep.path AS path, r.line AS call_line "
        "ORDER BY dep.path, callee.start_line LIMIT 80",
        {"ids": seed_ids},
    ).fetchall()
    for r in sym_call_rows:
        path = r["path"]
        caller_nm = str(r["caller_name"] or "")
        callee_nm = str(r["callee_name"] or "")
        c_sl = r["callee_sl"] if isinstance(r["callee_sl"], int) and r["callee_sl"] > 0 else None
        c_el = r["callee_el"] if isinstance(r["callee_el"], int) and r["callee_el"] > 0 else None
        if not isinstance(path, str) or _is_test(path) or _is_generated_path(path):
            continue
        caller_hit = bool(
            wanted_tokens
            and any(wt == caller_nm.lower() or wt in caller_nm.lower() for wt in wanted_tokens)
        )
        callee_hit = bool(
            wanted_tokens
            and any(wt in callee_nm.lower() or wt in path.lower() for wt in wanted_tokens)
        )
        if path in excluded_paths:
            if caller_hit and c_sl and callee_nm.lower() not in wanted_tokens:
                callee_slices.append((path, c_sl, c_el, f"callee({caller_nm}->{callee_nm})"))
            continue
        span_str = f"(L{c_sl}-{c_el})" if (c_sl and c_el and c_el >= c_sl) else ""
        loc_str = (
            f" @{posixpath.basename(str(r['src']))}:{r['call_line']}" if r["call_line"] else ""
        )
        label = f"call({caller_nm} -> {callee_nm}{span_str}){loc_str}"
        cand = {
            "path": path,
            "caller_match": caller_hit,
            "sym_match": caller_hit or callee_hit,
            "cross": False,
            "same_pkg": posixpath.dirname(path) in seed_dirs,
            "line_str": f"->1h  {path} - {label}",
            "toon_row": f"  out1,{path},callee,{label}",
            "slice_file": path,
            "slice_line": c_sl or (r["call_line"] if isinstance(r["call_line"], int) else None),
            "slice_end": c_el,
            "label": f"callee({callee_nm})",
        }
        prev = by_path.get(path)
        if prev is None or (
            (cand["caller_match"], cand["sym_match"])
            > (prev.get("caller_match", False), prev["sym_match"])
        ):
            by_path[path] = cand

    dep_rows = conn.execute(
        "MATCH (s:File)-[r:DEPENDS_ON]->(dep:File) WHERE s.id IN $ids AND NOT dep.id IN $ids "
        "RETURN s.path AS src, dep.id AS id, dep.path AS path, properties(r) AS evidence "
        "ORDER BY dep.path LIMIT 64",
        {"ids": seed_ids},
    ).fetchall()
    for r in dep_rows:
        path = r["path"]
        if (
            not isinstance(path, str)
            or path in excluded_paths
            or _is_test(path)
            or _is_generated_path(path)
        ):
            continue
        ev = dict(r["evidence"] or {})
        ev.update({"source": f"File:{r['src']}", "target": r["id"], "type": "DEPENDS_ON"})
        label, s_file, s_line, is_cross = _step_summary(ev)
        sym_hit = bool(
            wanted_tokens and any(wt in label.lower() or wt in path.lower() for wt in wanted_tokens)
        )
        same_pkg = posixpath.dirname(path) in seed_dirs
        cand = {
            "path": path,
            "caller_match": False,
            "sym_match": sym_hit,
            "cross": is_cross,
            "same_pkg": same_pkg,
            "line_str": f"->1h  {path} - {label}",
            "toon_row": f"  out1,{path},{'cross' if is_cross else 'callee'},{label}",
            "slice_file": s_file or path,
            "slice_line": s_line,
            "slice_end": None,
            "label": label,
        }
        prev = by_path.get(path)
        if prev is None or (
            not prev.get("caller_match") and cand["sym_match"] and not prev["sym_match"]
        ):
            by_path[path] = cand

    peer_rows = conn.execute(
        "MATCH (s:File)-[:READS_CONTRACT|WRITES_CONTRACT|DECLARES_CONTRACT|"
        "EXPOSES_ROUTE|CALLS_ROUTE]->(c:Entity)"
        "<-[r2:READS_CONTRACT|WRITES_CONTRACT|DECLARES_CONTRACT|"
        "EXPOSES_ROUTE|CALLS_ROUTE]-(p:File) "
        "WHERE s.id IN $ids AND NOT p.id IN $ids "
        "RETURN p.path AS path, c.id AS cid, type(r2) AS rtype ORDER BY p.path LIMIT 24",
        {"ids": seed_ids},
    ).fetchall()
    for r in peer_rows:
        path = r["path"]
        if (
            not isinstance(path, str)
            or path in excluded_paths
            or path in by_path
            or _is_test(path)
            or _is_generated_path(path)
        ):
            continue
        cid = str(r["cid"])
        label = f"{r['rtype']}({cid})"
        sym_hit = bool(wanted_tokens and any(wt in label.lower() for wt in wanted_tokens))
        by_path[path] = {
            "path": path,
            "caller_match": False,
            "sym_match": sym_hit,
            "cross": True,
            "same_pkg": posixpath.dirname(path) in seed_dirs,
            "line_str": f"<->1h  {path} - {label}",
            "toon_row": f"  peer1,{path},cross,{label}",
            "slice_file": path,
            "slice_line": None,
            "slice_end": None,
            "label": label,
        }

    ordered = sorted(
        by_path.values(),
        key=lambda x: (
            0 if x.get("caller_match") else 1,
            0 if x["sym_match"] else 1,
            0 if x["cross"] else 1,
            0 if x["same_pkg"] else 1,
            x["path"],
        ),
    )
    return ordered[:8], callee_slices[:3]


def _discover_and_rank_tests(
    database: Path,
    tests: list[str],
    seed_paths: set[str],
    raw_affected: list[dict[str, Any]],
    *,
    wanted_names: set[str] | None = None,
    conn: Any = None,
) -> list[str]:
    hop_by_path = {
        str(it.get("path", "")): int(it.get("hops", 9))
        for it in raw_affected
        if isinstance(it.get("path"), str)
    }
    seed_stems = _extract_module_stems(seed_paths)
    seed_top_dirs = {sp.split("/", 1)[0] for sp in seed_paths if "/" in sp}
    query_stems = {
        w.lower()[:6]
        for w in (wanted_names or set())
        if len(w) >= 4 and w.lower() not in _GENERIC_QUERY_WORDS
    }

    merged = set(tests)
    cm = nullcontext(conn) if conn is not None else relate.connect(str(database), read_only=True)
    with cm as c:
        # 4-hop transitive test discovery filtered to test paths BEFORE LIMIT
        existing_seed_ids = [f"File:{sp}" for sp in sorted(seed_paths)[:10]]
        if existing_seed_ids:
            try:
                seen_ids = set(existing_seed_ids)
                frontier = list(existing_seed_ids)
                found_tests = 0
                for hop in range(1, 5):
                    if not frontier or found_tests >= 80:
                        break
                    step_rows = c.execute(
                        "MATCH (t:File)-[:DEPENDS_ON]->(s:File) "
                        "WHERE s.id IN $frontier "
                        "RETURN DISTINCT t.id AS id, t.path AS path",
                        {"frontier": frontier},
                    ).fetchall()
                    next_frontier: list[str] = []
                    for r in step_rows:
                        tid = r["id"]
                        tp = r["path"]
                        if isinstance(tid, str) and tid not in seen_ids:
                            seen_ids.add(tid)
                            next_frontier.append(tid)
                            if (
                                isinstance(tp, str)
                                and _is_test(tp)
                                and tp not in seed_paths
                                and found_tests < 80
                            ):
                                merged.add(tp)
                                hop_by_path.setdefault(tp, hop)
                                found_tests += 1
                    frontier = next_frontier
            except Exception:
                pass

        direct_matches = [
            t
            for t in merged
            if any(st in Path(t).stem.lower() or st in t.lower() for st in seed_stems)
        ]
        if seed_stems and len(direct_matches) < 3:
            for st in sorted(seed_stems, key=lambda s: (-len(s), s))[:4]:
                if len(st) < 4:
                    continue
                rows = c.execute(
                    "MATCH (f:File) WHERE toLower(f.path) CONTAINS $st "
                    "RETURN f.path AS path ORDER BY f.path LIMIT 16",
                    {"st": st},
                ).fetchall()
                for r in rows:
                    p = r["path"]
                    if isinstance(p, str) and _is_test(p) and p not in seed_paths:
                        merged.add(p)
                        hop_by_path.setdefault(p, 2)

    if len(merged) <= 1:
        return sorted(merged)

    def key(tpath: str) -> tuple[int, int, int, int, int, str]:
        tname = Path(tpath).stem.lower()
        tlow = tpath.lower()
        stem_file_hit = 0 if any(st in tname for st in seed_stems) else 1
        q_file_hit = 0 if (query_stems and any(qs in tname for qs in query_stems)) else 1
        stem_path_hit = 0 if any(st in tlow for st in seed_stems) else 1
        hop = hop_by_path.get(tpath, 9)
        top_dir_hit = 0 if (tpath.split("/", 1)[0] in seed_top_dirs) else 1
        return (stem_file_hit, q_file_hit, stem_path_hit, hop, top_dir_hit, tpath)

    return sorted(merged, key=key)


def _non_empty_barrels(conn: Any, raw_affected: list[dict[str, Any]]) -> set[str]:
    """Identify `__init__.py` / `index.ts` files that declare real functions/classes."""
    cand_ids: set[str] = set()
    for item in raw_affected:
        p = str(item.get("path") or "")
        if posixpath.basename(p) in _BARREL_NAMES:
            cand_ids.add(f"File:{p}")
        for step in item.get("evidence") or []:
            for k in ("source", "target", "file"):
                val = str(step.get(k) or "").removeprefix("File:")
                if posixpath.basename(val) in _BARREL_NAMES:
                    cand_ids.add(f"File:{val}")
    if not cand_ids:
        return set()
    rows = conn.execute(
        "MATCH (f:File)-[:DECLARES]->(s:Symbol) WHERE f.id IN $ids RETURN DISTINCT f.path AS path",
        {"ids": sorted(cand_ids)},
    ).fetchall()
    return {r["path"] for r in rows if isinstance(r["path"], str)}


def _is_barrel_import_hop(
    item: dict[str, Any],
    non_empty_barrels: set[str] | None = None,
    seed_sym_names: set[str] | None = None,
) -> bool:
    hops = int(item.get("hops", 1))
    if hops < 2:
        return False
    ev = item.get("evidence") or []
    if not ev:
        return False
    real_barrels = non_empty_barrels or set()
    traverses_barrel = False
    for step in ev[:-1]:
        for endpoint_key in ("source", "target", "file"):
            val = str(step.get(endpoint_key) or "").removeprefix("File:")
            if posixpath.basename(val) in _BARREL_NAMES and val not in real_barrels:
                traverses_barrel = True
                break
        if traverses_barrel:
            break
    if not traverses_barrel:
        return False
    last_step = ev[-1]
    last_kind = str(last_step.get("kind") or last_step.get("type") or "")
    if last_kind in {"call", "CALLS"} and seed_sym_names:
        last_ev_low = str(last_step.get("evidence") or "").lower()
        if any(sn in last_ev_low for sn in seed_sym_names):
            return False
    return True


def _py_arity_bounds(node: Any) -> tuple[int, int, bool]:
    args_obj = getattr(node, "args", None)
    if args_obj is None:
        return (0, 0, True)
    pos = list(args_obj.posonlyargs) + list(args_obj.args)
    if pos and pos[0].arg in {"self", "cls"}:
        pos = pos[1:]
    n_pos = len(pos)
    n_def = len(args_obj.defaults or [])
    min_req = max(0, n_pos - n_def)
    has_var = bool(args_obj.vararg or args_obj.kwarg)
    return (min_req, n_pos, has_var)


def _extract_live_file_symbols(
    rel_path: str, source: str
) -> tuple[set[str], list[str], dict[str, tuple[int, int, int, bool]]]:
    """Return (symbol_names, warnings, {name: (start_line, min_req, max_pos, has_varargs)})."""
    import ast

    from .graph import Graph
    from .indexer import (
        JS_SUFFIXES,
        POLYGLOT_SUFFIXES,
        _parse_python_ast,
        _polyglot,
        _python,
        _typescript,
    )

    g = Graph()
    g.add_node("File", rel_path, name=rel_path, path=rel_path)
    suffix = Path(rel_path).suffix.lower()
    arity_map: dict[str, tuple[int, int, int, bool]] = {}
    if suffix == ".py":
        _python(g, rel_path, source, [], [])
        try:
            tree = _parse_python_ast(source, filename=rel_path)
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    mn, mx, hv = _py_arity_bounds(n)
                    arity_map.setdefault(n.name, (n.lineno, mn, mx, hv))
        except Exception:
            pass
    elif suffix in JS_SUFFIXES:
        _typescript(
            g,
            rel_path,
            source,
            [],
            [],
            sources={rel_path: source},
            tsconfigs=[],
            exported_clients={},
            workspace_pkgs={},
        )
    elif suffix in POLYGLOT_SUFFIXES:
        _polyglot(g, rel_path, source, [])
    names = {
        str(n.properties.get("name", ""))
        for n in g.nodes.values()
        if n.label == "Symbol" and n.properties.get("name")
    }
    return names, list(g.warnings), arity_map


def _discover_exact_test_symbols(conn: Any, file_ids: list[str]) -> list[str]:
    if not file_ids:
        return []
    rows = conn.execute(
        "MATCH (f:File)-[:DECLARES]->(s:Symbol)<-[:CALLS*1..2]-(ts:Symbol)<-[:DECLARES]-(tf:File) "
        "WHERE f.id IN $ids AND NOT tf.id IN $ids "
        "RETURN DISTINCT tf.path AS tfile, ts.name AS tsym "
        "ORDER BY tf.path, ts.name LIMIT 12",
        {"ids": file_ids},
    ).fetchall()
    out: list[str] = []
    for r in rows:
        tf, tsym = r["tfile"], r["tsym"]
        if isinstance(tf, str) and isinstance(tsym, str) and _is_test(tf):
            sep = " -run " if tf.endswith(".go") else "::"
            out.append(f"{tf}{sep}{tsym}")
            if len(out) >= 6:
                break
    return out


def _analyze_diff_hazards(
    conn: Any,
    repo_root: Path,
    changed_files: list[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (blocking_hazards, info_notes, broken_symbols, untracked_files)."""
    hazards: list[str] = []
    notes: list[str] = []
    broken_symbols: list[str] = []
    untracked_files: list[str] = []

    try:
        ut_proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            check=False,
            timeout=5,
        )
        if ut_proc.returncode == 0 and ut_proc.stdout:
            for raw_b in ut_proc.stdout.split(b"\x00"):
                if not raw_b:
                    continue
                up = raw_b.decode("utf-8", errors="replace")
                if up.startswith((".blastradius/", ".codegraph/", ".pi/")):
                    continue
                if posixpath.basename(up).startswith("._"):
                    continue
                if Path(up).suffix.lower() not in _ASSET_SUFFIXES:
                    untracked_files.append(up)
    except (OSError, subprocess.SubprocessError):
        pass

    all_touched = sorted(
        f
        for f in (set(changed_files) | set(untracked_files))
        if not posixpath.basename(f).startswith("._")
    )
    touched_set = set(all_touched)

    # Collect live symbols across all touched + untracked files to detect same-diff symbol moves
    live_by_file: dict[str, set[str]] = {}
    live_arity_by_file: dict[str, dict[str, tuple[int, int, int, bool]]] = {}
    declared_anywhere_in_diff: dict[str, set[str]] = {}
    for fp in all_touched[:20]:
        full = repo_root / fp
        if not full.is_file():
            continue
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            src = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lsyms, parse_warns, larity = _extract_live_file_symbols(fp, src)
        live_by_file[fp] = lsyms
        live_arity_by_file[fp] = larity
        for sname in lsyms:
            declared_anywhere_in_diff.setdefault(sname, set()).add(fp)
        if fp in changed_files[:12]:
            syntax_warns = [w for w in parse_warns if "syntax error" in w.lower()]
            if syntax_warns:
                preexisting_syntax = False
                try:
                    head_proc = subprocess.run(
                        ["git", "-C", str(repo_root), "show", f"HEAD:{fp}"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=3,
                    )
                    if head_proc.returncode == 0 and head_proc.stdout:
                        _, head_warns, _ = _extract_live_file_symbols(fp, head_proc.stdout)
                        preexisting_syntax = any("syntax error" in w.lower() for w in head_warns)
                except (OSError, subprocess.SubprocessError):
                    pass
                if not preexisting_syntax:
                    for w in syntax_warns:
                        hazards.append(f"SYNTAX ERROR: {w}")

    inspect_files = [f for f in changed_files if not posixpath.basename(f).startswith("._")][:12]
    if inspect_files:
        fids = [f"File:{p}" for p in inspect_files]
        decl_rows = conn.execute(
            "MATCH (f:File)-[:DECLARES]->(s:Symbol) WHERE f.id IN $ids "
            "RETURN f.path AS file, s.name AS name, s.start_line AS sl",
            {"ids": fids},
        ).fetchall()
        old_by_file: dict[str, dict[str, int]] = {}
        for r in decl_rows:
            fp, nm = r["file"], r["name"]
            if isinstance(fp, str) and isinstance(nm, str):
                old_by_file.setdefault(fp, {}).setdefault(
                    nm, r["sl"] if isinstance(r["sl"], int) else 1
                )

        caller_rows = conn.execute(
            "MATCH (caller:Symbol)-[:CALLS]->(s:Symbol)<-[:DECLARES]-(f:File) "
            "WHERE f.id IN $ids AND coalesce(caller.file, caller.path, '') <> f.path "
            "RETURN f.path AS file, s.name AS name, coalesce(caller.file, caller.path) AS cfile "
            "LIMIT 120",
            {"ids": fids},
        ).fetchall()
        live_text_cache: dict[str, str] = {}

        def _live_file_text(rel: str) -> str | None:
            if rel in live_text_cache:
                return live_text_cache[rel]
            target = repo_root / rel
            if not target.is_file():
                return None
            try:
                txt = target.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            live_text_cache[rel] = txt
            return txt

        graph_callers: dict[tuple[str, str], list[str]] = {}
        for r in caller_rows:
            k = (str(r["file"]), str(r["name"]))
            cf = str(r["cfile"] or "")
            if not cf or not (repo_root / cf).is_file():
                continue
            if cf in touched_set:
                cf_text = _live_file_text(cf)
                if cf_text is None or not re.search(rf"\b{re.escape(k[1])}\b", cf_text):
                    continue
            if cf not in graph_callers.setdefault(k, []):
                graph_callers[k].append(cf)
        imp_rows = conn.execute(
            "MATCH (c:File)-[:IMPORTS|DEPENDS_ON]->(f:File) WHERE f.id IN $ids "
            "RETURN f.path AS file, c.path AS cfile LIMIT 400",
            {"ids": fids},
        ).fetchall()
        importers_by_file: dict[str, set[str]] = {}
        for r in imp_rows:
            if isinstance(r["file"], str) and isinstance(r["cfile"], str):
                importers_by_file.setdefault(r["file"], set()).add(r["cfile"])

        out_dep_rows = conn.execute(
            "MATCH (f:File)-[:IMPORTS|DEPENDS_ON]->(d:File) WHERE f.id IN $ids "
            "RETURN f.path AS file, d.path AS dfile LIMIT 400",
            {"ids": fids},
        ).fetchall()
        deps_by_file: dict[str, set[str]] = {}
        for r in out_dep_rows:
            if isinstance(r["file"], str) and isinstance(r["dfile"], str):
                deps_by_file.setdefault(r["file"], set()).add(r["dfile"])

        removed_candidates: list[tuple[str, str, int]] = []
        for fp in inspect_files:
            full = repo_root / fp
            old_syms = old_by_file.get(fp) or {}
            if not full.exists():
                for nm, sl in old_syms.items():
                    if len(nm) >= 3 and not nm.startswith("_"):
                        removed_candidates.append((fp, nm, sl))
                continue
            if fp not in live_by_file:
                continue
            live_syms = live_by_file[fp]
            related_coupled = deps_by_file.get(fp, set()) | importers_by_file.get(fp, set())
            for nm, sl in old_syms.items():
                if nm not in live_syms and len(nm) >= 3 and not nm.startswith("_"):
                    new_locs = declared_anywhere_in_diff.get(nm, set()) - {fp}
                    # Moving/hoisting a symbol into a base class, sibling file, or coupled module
                    # in the same diff is a valid refactor, not a broken removal
                    if any(
                        posixpath.dirname(nf) == posixpath.dirname(fp) or nf in related_coupled
                        for nf in new_locs
                    ):
                        continue
                    removed_candidates.append((fp, nm, sl))

            # Check Python required-arity increases against HEAD for untouched external callers
            if fp.endswith(".py") and live_arity_by_file.get(fp):
                try:
                    head_proc = subprocess.run(
                        ["git", "-C", str(repo_root), "show", f"HEAD:{fp}"],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=3,
                    )
                    if head_proc.returncode == 0 and head_proc.stdout:
                        _, _, head_arity = _extract_live_file_symbols(fp, head_proc.stdout)
                        for nm, (_, new_min, new_max, new_var) in live_arity_by_file[fp].items():
                            if nm not in head_arity:
                                continue
                            _, old_min, old_max, old_var = head_arity[nm]
                            untouched_callers = [
                                c for c in graph_callers.get((fp, nm), []) if c not in touched_set
                            ]
                            if not untouched_callers:
                                continue
                            if new_min > old_min:
                                hazards.append(
                                    f"SIGNATURE DRIFT: `{nm}` in {fp} now requires {new_min} "
                                    f"positional arg(s) (was {old_min}); untouched caller(s): "
                                    + ", ".join(untouched_callers[:4])
                                )
                            elif not new_var and not old_var and new_max < old_max:
                                hazards.append(
                                    f"SIGNATURE DRIFT: `{nm}` in {fp} accepts at most {new_max} "
                                    f"positional arg(s) (was {old_max}); untouched caller(s): "
                                    + ", ".join(untouched_callers[:4])
                                )
                except (OSError, subprocess.SubprocessError):
                    pass

        # Scoped lexical fallback: accept grep hits in live importers, matching module tests,
        # or same-dir files only for package-directory languages (Go/Java/C#/C++). Module-imported
        # languages (Python/JS/TS) require an actual import edge, avoiding sibling collisions.
        _grep_skip_names = {
            "finally",
            "catch",
            "then",
            "constructor",
            "toString",
            "valueOf",
            "toJSON",
            "default",
            "delete",
            "return",
            "yield",
            "super",
            "class",
            "import",
            "export",
            "cancel",
            "close",
            "reset",
            "clear",
            "start",
            "stop",
        }
        _pkg_dir_suffixes = {
            ".go",
            ".java",
            ".kt",
            ".cs",
            ".swift",
            ".c",
            ".cc",
            ".cpp",
            ".cxx",
            ".h",
            ".hpp",
        }
        need_grep = [
            (fp, nm, sl)
            for fp, nm, sl in removed_candidates[:8]
            if not graph_callers.get((fp, nm)) and nm not in _grep_skip_names
        ]
        dir_defined_syms: set[tuple[str, str]] = set()
        file_defined_syms: set[tuple[str, str]] = set()
        if need_grep:
            need_names = sorted({nm for _, nm, _ in need_grep})
            for r in conn.execute(
                "MATCH (f:File)-[:DECLARES]->(s:Symbol) "
                "WHERE s.name IN $names RETURN f.path AS fp, s.name AS nm",
                {"names": need_names},
            ).fetchall():
                d = r.to_dict()
                if isinstance(d.get("fp"), str) and isinstance(d.get("nm"), str):
                    dir_defined_syms.add((posixpath.dirname(d["fp"]), d["nm"]))
                    file_defined_syms.add((d["fp"], d["nm"]))
        grep_refs: dict[tuple[str, str], list[str]] = {}
        for fp, nm, _ in need_grep:
            fp_dir = posixpath.dirname(fp)
            fp_stems = _extract_module_stems({fp})
            fp_base_stem = Path(fp).stem
            allow_same_dir = Path(fp).suffix.lower() in _pkg_dir_suffixes
            allowed_imps = importers_by_file.get(fp, set())
            try:
                gp = subprocess.run(
                    ["git", "-C", str(repo_root), "grep", "-l", "-I", "-w", "--", nm],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=3,
                )
                if gp.returncode == 0 and gp.stdout:
                    scoped_others: list[str] = []
                    for ln in gp.stdout.splitlines():
                        cand = ln.strip()
                        if not cand or cand == fp or not (repo_root / cand).is_file():
                            continue
                        cand_dir = posixpath.dirname(cand)
                        in_same_dir = allow_same_dir and cand_dir == fp_dir
                        is_importer = cand in allowed_imps
                        if (
                            allow_same_dir
                            and not in_same_dir
                            and (cand_dir, nm) in dir_defined_syms
                        ):
                            continue
                        if (cand, nm) in file_defined_syms:
                            cand_txt = _live_file_text(cand) or ""
                            if not re.search(rf"\bimport\b[^\n]*\b{re.escape(nm)}\b", cand_txt):
                                continue
                        if is_importer and cand in touched_set and not allow_same_dir:
                            cand_txt = _live_file_text(cand) or ""
                            if fp_base_stem and fp_base_stem not in cand_txt:
                                is_importer = False
                        cand_stem = Path(cand).stem.lower()
                        is_matching_test = _is_test(cand) and bool(
                            fp_stems and any(st in cand_stem for st in fp_stems)
                        )
                        if is_importer or in_same_dir or is_matching_test:
                            scoped_others.append(cand)
                    if scoped_others:
                        grep_refs[(fp, nm)] = scoped_others[:4]
            except (OSError, subprocess.SubprocessError):
                pass
        for fp, nm, sl in removed_candidates[:8]:
            refs = graph_callers.get((fp, nm)) or grep_refs.get((fp, nm)) or []
            new_locs = declared_anywhere_in_diff.get(nm, set()) - {fp}
            if new_locs and refs and all(r in touched_set for r in refs):
                continue
            if refs:
                broken_symbols.append(f"{fp}:{nm}")
                hazards.append(
                    f"REMOVED symbol `{nm}` (was {fp}:L{sl}) is still referenced by: "
                    + ", ".join(refs[:4])
                )

    if "go.mod" in touched_set and "go.sum" not in touched_set and (repo_root / "go.sum").exists():
        notes.append(
            "`go.mod` was modified without `go.sum`. Keep `go.mod` as-is when offline, "
            "on `GOPROXY=off`, or using a local `replace`; do not revert it, and run "
            "`go mod tidy` only if online"
        )
    if (
        any(f == "go.mod" or f.endswith("/go.mod") for f in touched_set)
        and "go.work.sum" not in touched_set
        and (repo_root / "go.work.sum").exists()
    ):
        notes.append(
            "`go.mod` was modified without `go.work.sum`. Keep `go.mod` as-is when offline "
            "and do not revert it"
        )

    # Paired schema sync (e.g. flipt.schema.json <-> flipt.schema.cue)
    for fp in all_touched[:16]:
        if fp.endswith(".schema.json"):
            peer = fp[: -len(".schema.json")] + ".schema.cue"
            if peer not in touched_set and (repo_root / peer).is_file():
                hazards.append(f"Paired schema `{peer}` was NOT updated alongside `{fp}`")
        elif fp.endswith(".schema.cue"):
            peer = fp[: -len(".schema.cue")] + ".schema.json"
            if peer not in touched_set and (repo_root / peer).is_file():
                hazards.append(f"Paired schema `{peer}` was NOT updated alongside `{fp}`")
        if fp.endswith(".go"):
            full = repo_root / fp
            try:
                head_lines = full.read_text(encoding="utf-8", errors="replace").splitlines()[:8]
            except OSError:
                continue
            for hl in head_lines:
                if m := _GO_BUILD_RE.match(hl):
                    notes.append(
                        f"Build-tagged Go file `{fp}` (`{m.group(1).strip()}`): "
                        "compile/test on matching target OS/tags before finishing"
                    )
                    break

    return hazards, notes, broken_symbols, sorted(untracked_files)


DEFAULT_SKILL_MARKDOWN = (
    "---\n"
    "name: blast-radius\n"
    "description: Cross-stack impact brief and diff review gate on embedded Relate (.rl).\n"
    "---\n\n"
    "# BlastRadius agent routing\n\n"
    "For an exact string literal or a single symbol definition, `rg` or `grep` is faster.\n"
    "Before editing shared config, routes, SQL/ORM/Cypher, or Protobufs, run\n"
    "`blast-radius brief <target> --repo .` (or MCP `agent_brief`) once. Before committing,\n"
    "run `blast-radius what-if . --fail-on findings` "
    "(or MCP `verify_diff(transactional=True)`) using an index built at the clean Git base. "
    "Do not sync that baseline after editing.\n\n"
    "## Commands\n"
    "- `blast-radius sync .`: fast local refresh (preserves history, OSV, and vectors).\n"
    "- `blast-radius brief <entity...> --repo . --max-tokens 2200`: impact + `L<n>:` slices.\n"
    "- `blast-radius review . --base HEAD --max-tokens 1500`: diff gate + target tests.\n"
)


_FAST_TOKEN = re.compile(r"\w+|[^\w\s]")


def count_tokens(text: str, *, fast: bool = False) -> tuple[int, str]:
    """Return (token_count, method) using o200k_base when available, else lexical BPE estimate."""
    if not text:
        return 0, "o200k_base" if _ENCODING is not None else "bpe_estimate"
    if _ENCODING is not None and not fast:
        return len(_ENCODING.encode(text)), "o200k_base"
    if fast:
        return len(_FAST_TOKEN.findall(text)), "bpe_estimate"
    return len(_BPE_PIECE.findall(text)), "bpe_estimate"


def _read_repo_lines_safe(repo_root: Path, rel_path: str) -> list[str] | None:
    if not rel_path:
        return None
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    root = repo_root.resolve()
    full = root / rel
    try:
        for idx in range(1, len(rel.parts) + 1):
            if root.joinpath(*rel.parts[:idx]).is_symlink():
                return None
        if not full.resolve().is_relative_to(root):
            return None
        st = full.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        return full.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError, ValueError):
        return None


def _format_slice_lines(
    lines: list[str], rel_path: str, start: int, end: int, focus_line: int | None = None
) -> tuple[int, int, list[str]]:
    start_c = max(1, min(start, len(lines)))
    end_c = max(start_c, min(end, len(lines)))
    dotenv = _is_dotenv(rel_path)
    formatted: list[str] = []
    for ln in range(start_c, end_c + 1):
        raw_line = lines[ln - 1]
        if dotenv:
            if m := DOTENV_KEY.match(raw_line):
                raw_line = f"{m.group(1)}=<redacted>"
            elif raw_line.strip() and not raw_line.lstrip().startswith("#"):
                raw_line = "<redacted>"
        if len(raw_line) > 320:
            raw_line = raw_line[:317] + "..."
        marker = ">" if focus_line is not None and ln == focus_line else " "
        formatted.append(f"{marker} L{ln}: {raw_line}")
    return start_c, end_c, formatted


def _safe_slice(
    repo_root: Path, rel_path: str, center_line: int, *, radius: int = 3
) -> tuple[int, int, list[str]] | None:
    """Read ±radius lines around center_line safely, redacting .env values."""
    if center_line < 1:
        return None
    lines = _read_repo_lines_safe(repo_root, rel_path)
    if not lines:
        return None
    center = min(max(1, center_line), len(lines))
    return _format_slice_lines(
        lines, rel_path, max(1, center - radius), min(len(lines), center + radius), center
    )


def _find_leading_docstring_range(
    lines: list[str], rel_path: str, start_line: int, end_line: int
) -> tuple[int, int] | None:
    """Detect multi-line docstring/block-comment immediately inside a symbol header."""
    suffix = Path(rel_path).suffix.lower()
    scan_end = min(end_line, start_line + 12, len(lines))
    if suffix == ".py":
        for ln in range(start_line + 1, scan_end + 1):
            stripped = lines[ln - 1].strip()
            if not stripped or stripped.startswith("#"):
                continue
            for delim in ('"""', "'''"):
                if stripped.startswith(delim):
                    if (
                        len(stripped) > 3
                        and stripped.endswith(delim)
                        and stripped.count(delim) >= 2
                    ):
                        return None
                    for end_ln in range(ln + 1, min(end_line, len(lines)) + 1):
                        if delim in lines[end_ln - 1]:
                            return (ln, end_ln) if (end_ln - ln) >= 9 else None
                    return None
            if stripped.endswith((":", "\\", ",")) or stripped.startswith((")", "->")):
                continue
            break
    elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java"}:
        for ln in range(start_line, scan_end + 1):
            stripped = lines[ln - 1].strip()
            if stripped.startswith("/*") and "*/" not in stripped:
                for end_ln in range(ln + 1, min(end_line, len(lines)) + 1):
                    if "*/" in lines[end_ln - 1]:
                        return (ln, end_ln) if (end_ln - ln) >= 9 else None
                return None
    return None


def _find_import_header_end(lines: list[str], rel_path: str, max_header_lines: int = 28) -> int:
    """Find end line (1-based) of top-of-file package/import/require preamble."""
    if not lines:
        return 0
    suffix = Path(rel_path).suffix.lower()
    last_imp = 0
    in_block = False
    limit = min(len(lines), 65)
    for idx in range(limit):
        ln = idx + 1
        s = lines[idx].strip()
        if not s or s.startswith(("#", "//", "/*", "*", "'use strict'", '"use strict"')):
            continue
        if in_block:
            last_imp = ln
            if ")" in s:
                in_block = False
            continue
        if suffix == ".py" and s.startswith(("import ", "from ", "__future__")):
            last_imp = ln
            if s.endswith("(") and ")" not in s:
                in_block = True
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and (
            s.startswith(("import ", "export type ", "const ", "var ", "let "))
            and ("from " in s or "require(" in s or s.startswith("import "))
        ):
            last_imp = ln
            if "{" in s and "}" not in s and ";" not in s:
                in_block = True
        elif suffix == ".go" and s.startswith(("package ", "import ")):
            last_imp = ln
            if s.startswith("import") and "(" in s and ")" not in s:
                in_block = True
        elif last_imp > 0 and idx > last_imp + 3:
            break
    return min(last_imp, max_header_lines)


def _safe_span_slice(
    repo_root: Path,
    rel_path: str,
    start_line: int,
    end_line: int,
    *,
    max_lines: int = 58,
) -> tuple[int, int, list[str], bool] | None:
    """Read a symbol declaration span [start_line..end_line], collapsing giant docstrings."""
    if start_line < 1:
        return None
    lines = _read_repo_lines_safe(repo_root, rel_path)
    if not lines:
        return None
    s_ln = max(1, min(start_line - 1, len(lines)))
    target_end = min(max(start_line, end_line), len(lines))
    total_span = target_end - s_ln + 1
    if total_span > max_lines:
        doc_rng = _find_leading_docstring_range(lines, rel_path, start_line, target_end)
        if doc_rng is not None:
            doc_s, doc_e = doc_rng
            head_end = min(doc_s + 1, doc_e)
            _, _, head_fmt = _format_slice_lines(lines, rel_path, s_ln, head_end, start_line)
            rem_budget = max(14, max_lines - len(head_fmt) - 1)
            body_start = min(doc_e + 1, target_end)
            body_end = min(target_end, body_start + rem_budget - 1)
            _, b_end, body_fmt = _format_slice_lines(lines, rel_path, body_start, body_end, None)
            omitted_n = max(0, body_start - head_end - 1)
            combined = [
                *head_fmt,
                (
                    f"   ... [L{head_end + 1}-L{body_start - 1}: "
                    f"{omitted_n} docstring lines omitted] ..."
                ),
                *body_fmt,
            ]
            is_comp = b_end >= target_end and end_line > start_line
            return s_ln, b_end, combined, is_comp
    capped_end = min(target_end, s_ln + max_lines - 1)
    is_complete = capped_end >= target_end and end_line > start_line
    a, b, formatted = _format_slice_lines(lines, rel_path, s_ln, capped_end, start_line)
    return a, b, formatted, is_complete


def _compute_file_pagerank(
    candidate_files: list[str],
    edges: list[tuple[str, str]],
    explicit_set: set[str],
    seed_set: set[str],
) -> dict[str, float]:
    n = len(candidate_files)
    if n == 0:
        return {}
    idx = {f: i for i, f in enumerate(candidate_files)}
    adj: list[list[int]] = [[] for _ in range(n)]
    for u, v in edges:
        iu, iv = idx.get(u), idx.get(v)
        if iu is not None and iv is not None and iu != iv:
            adj[iu].append(iv)
            adj[iv].append(iu)
    r = [2.5 if f in explicit_set else (1.4 if f in seed_set else 0.25) for f in candidate_files]
    rsum = sum(r) or 1.0
    r = [x / rsum for x in r]
    s = list(r)
    alpha = 0.25
    for _ in range(20):
        nxt = [0.0] * n
        for i, si in enumerate(s):
            if si == 0.0:
                continue
            deg = len(adj[i])
            if deg == 0:
                nxt[i] += si
            else:
                share = si / deg
                for j in adj[i]:
                    nxt[j] += share
        s = [(1.0 - alpha) * nxt[i] + alpha * r[i] for i in range(n)]
    return {candidate_files[i]: s[i] for i in range(n)}


def _merge_intervals(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged = [ordered[0]]
    for s, e in ordered[1:]:
        ps, pe = merged[-1]
        if s <= pe + 2:
            merged[-1] = (ps, max(pe, e))
        else:
            merged.append((s, e))
    return merged


def _symbols_between(file_syms: list[tuple[int, int, str]], prev_end: int, next_start: int) -> str:
    between = [f"{nm}(L{sl})" for sl, _, nm in file_syms if prev_end < sl < next_start]
    if not between:
        return f"   ... [gap L{prev_end + 1}-L{next_start - 1}] ..."
    shown = ", ".join(between[:5])
    more = f", +{len(between) - 5} more" if len(between) > 5 else ""
    return f"   ... [gap L{prev_end + 1}-L{next_start - 1}: {shown}{more}] ..."


def _step_summary(step: dict[str, Any]) -> tuple[str, str | None, int | None, bool]:
    kind = str(step.get("kind") or step.get("type") or "dep")
    src = str(step.get("source", "")).removeprefix("File:")
    tgt = str(step.get("target", "")).removeprefix("File:")
    ev = str(step.get("evidence", ""))
    file_path = step.get("file") if isinstance(step.get("file"), str) else None
    line = step.get("line") if type(step.get("line")) is int and step.get("line") > 0 else None
    cross = kind in _CROSS_BOUNDARY_KINDS or str(step.get("type", "")) in _CROSS_BOUNDARY_KINDS
    loc = f"{posixpath.basename(file_path)}:{line}" if file_path and line else ""
    if ev and len(ev) <= 48:
        label = f"{kind}({ev})"
    else:
        label = f"{kind}({posixpath.basename(src)}->{posixpath.basename(tgt)})"
    if loc:
        label = f"{label} @{loc}"
    return label, file_path, line, cross


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, "UNKNOWN": 5}


def _file_metadata_and_cves(
    database: Path,
    file_ids: list[str],
    hop1_ids: list[str],
    *,
    conn: Any = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], float]:
    if not file_ids:
        return {}, [], 0.0
    elapsed = 0.0
    meta: dict[str, dict[str, Any]] = {}
    advisories: list[dict[str, Any]] = []
    cm = nullcontext(conn) if conn is not None else relate.connect(str(database), read_only=True)
    with cm as connection:
        cur = connection.execute(
            "MATCH (f:File) WHERE f.id IN $ids "
            "RETURN f.id AS id, f.hotspot_score AS hotspot, f.churn_90d AS churn, "
            "f.services AS services",
            {"ids": file_ids},
        )
        for row in cur.fetchall():
            d = row.to_dict()
            meta[d["id"]] = {
                "hotspot": float(d["hotspot"])
                if isinstance(d.get("hotspot"), (int, float))
                else 0.0,
                "churn": int(d["churn"]) if type(d.get("churn")) is int else 0,
                "services": d["services"] if isinstance(d.get("services"), list) else [],
            }
        elapsed += cur.consume().elapsed_ms

        if hop1_ids:
            cur2 = connection.execute(
                "MATCH (f:File)-[:IMPORTS_PKG]->(p:Package)<-[a:AFFECTS]-(v:Vulnerability) "
                "WHERE f.id IN $ids "
                "RETURN DISTINCT v.id AS vid, v.name AS name, v.severity AS severity, "
                "p.name AS package, p.version AS version, f.path AS path",
                {"ids": hop1_ids},
            )
            seen_adv: dict[tuple[str, str, str], dict[str, Any]] = {}
            for r in cur2.fetchall():
                d = r.to_dict()
                k = (str(d["name"]), str(d["package"]), str(d["version"]))
                if k not in seen_adv:
                    seen_adv[k] = d
            advisories = sorted(
                seen_adv.values(),
                key=lambda a: (
                    _SEV_ORDER.get(str(a.get("severity", "UNKNOWN")), 5),
                    str(a["name"]),
                ),
            )
            elapsed += cur2.consume().elapsed_ms
    return meta, advisories, elapsed


def _match_suffix_file(rows: list[Any], norm: str) -> list[Any]:
    n_low = norm.lower().strip("/")
    if not n_low:
        return []
    variants = {n_low, *(n_low + ext for ext in _RESOLVE_CODE_EXTS)}
    matched = []
    for r in rows:
        p = r["path"]
        if not isinstance(p, str):
            continue
        p_low = p.lower()
        if any(p_low == v or p_low.endswith("/" + v) for v in variants):
            matched.append(r)
    return matched


_HARD_CHAR_CEILING = 17500


def build_agent_brief(
    database: Path,
    *,
    repository: Path | None = None,
    entities: list[str] | None = None,
    query: str | None = None,
    diff_base: str | None = None,
    hops: int = 2,
    max_tokens: int = 3600,
    include_slices: bool = True,
    max_slices: int = 8,
    mode: str = "markdown",
    allow_empty: bool = False,
    session_cache: dict[str, tuple[str, list[tuple[int, int]]]] | None = None,
) -> dict[str, Any]:
    """Build a single-call, token-budgeted impact or diff-review brief for an AI agent."""
    t0 = time.perf_counter()
    if type(max_tokens) is not int or not 200 <= max_tokens <= 16000:
        raise ValueError("max_tokens must be an integer between 200 and 16000")
    if mode not in {"markdown", "toon"}:
        raise ValueError("mode must be 'markdown' or 'toon'")
    database = Path(database).resolve()
    repo_root = Path(repository).resolve() if repository is not None else None

    missing_target_paths: list[str] = []
    unseen_identifiers: list[str] = []
    diff_hazards: list[str] = []
    diff_notes: list[str] = []
    broken_symbols: list[str] = []
    untracked_files: list[str] = []
    seed_slice_hints: list[tuple[str, int, int | None, str]] = []
    wanted_symbol_names: set[str] = set()
    outbound_rows: list[dict[str, Any]] = []
    seed_outlines: list[str] = []
    outline_spans: list[tuple[str, int, int, str]] = []
    conventions: list[str] = []
    ext_pkgs: list[str] = []
    exact_test_symbols: list[str] = []
    explicit_seed_list: list[str] = []
    ordered_seed_list: list[str] = []
    file_symbols_map: dict[str, list[tuple[int, int, str]]] = {}
    explicit_pkg_query = any(
        isinstance(e, str) and e.startswith(("Package:", "Vulnerability:"))
        for e in (entities or [])
    )
    with relate.connect(str(database), read_only=True) as conn:
        if diff_base is not None:
            if repo_root is None:
                raise ValueError("repository path is required when diff_base is set")
            from .cli import audit_repository

            raw = audit_repository(database, repo_root, base=diff_base, hops=hops, connection=conn)
            kind = "review"
            changed_set = {
                f
                for f in raw.get("changed_files", [])
                if not posixpath.basename(f).startswith("._")
            }
            diff_hazards, diff_notes, broken_symbols, untracked_files = _analyze_diff_hazards(
                conn, repo_root, sorted(changed_set)
            )
            exact_test_symbols = _discover_exact_test_symbols(
                conn, [f"File:{f}" for f in sorted(changed_set)[:12]]
            )
            total_dirty = len(changed_set) + len(untracked_files)
            target_summary = (
                f"diff vs {diff_base} ({total_dirty} touched file(s))"
                if total_dirty
                else f"clean working tree vs {diff_base}"
            )
        else:
            parsed_items, wanted_symbol_names, pre_slices = _parse_query_and_entities(
                entities, query
            )
            seed_slice_hints.extend(pre_slices)
            if not parsed_items:
                if not allow_empty:
                    raise ValueError("Provide at least one entity/query or set diff_base")
                top_rows = conn.execute(
                    "MATCH (f:File) RETURN f.id AS id, f.path AS path, "
                    "coalesce(f.hotspot_score, 0.0) AS hs "
                    "ORDER BY hs DESC, f.path LIMIT 12"
                ).fetchall()
                fallback_files = [
                    r["path"]
                    for r in top_rows
                    if isinstance(r["path"], str)
                    and not _is_test(r["path"])
                    and not _is_fixture_or_locale(r["path"])
                ][:4]
                parsed_items = [(fp, False) for fp in fallback_files]
                if not parsed_items and top_rows:
                    parsed_items = [(str(top_rows[0]["path"]), False)]

            # Resolve ALL explicit entities BEFORE non-explicit query tokens
            explicit_items = [it for it in parsed_items if it[1]]
            query_items = [
                it for it in parsed_items if not it[1] and it[0].lower() not in _GENERIC_QUERY_WORDS
            ] + [it for it in parsed_items if not it[1] and it[0].lower() in _GENERIC_QUERY_WORDS]
            ordered_items = explicit_items + query_items

            snapshot_meta, warnings, meta_ms = _parse_snapshot(conn)
            cached_indexes: set[str] | None = None
            resolved_ids: list[str] = []
            explicit_seed_set: set[str] = set()
            query_seed_count = 0
            wanted_low_all = {
                w.lower()
                for w in wanted_symbol_names
                if len(w) >= 3 and w.lower() not in _GENERIC_QUERY_WORDS
            }

            def _record_seed_id(nid: str, path_hint: str | None, is_exp: bool) -> bool:
                nonlocal query_seed_count
                eff_path = path_hint or (
                    nid.removeprefix("File:") if nid.startswith("File:") else None
                )
                if not is_exp:
                    if eff_path and (_is_test(eff_path) or _is_fixture_or_locale(eff_path)):
                        return False
                    if explicit_seed_set and query_seed_count >= 3:
                        return False
                resolved_ids.append(nid)
                if eff_path:
                    if is_exp and eff_path not in explicit_seed_set:
                        explicit_seed_set.add(eff_path)
                        explicit_seed_list.append(eff_path)
                    elif not is_exp and eff_path not in explicit_seed_set:
                        query_seed_count += 1
                return True

            for cleaned, is_explicit in ordered_items:
                if cleaned.lower() in _GENERIC_QUERY_WORDS and resolved_ids:
                    wanted_symbol_names.add(cleaned)
                    continue
                is_ident_tok = (
                    _is_code_identifier(cleaned)
                    and "/" not in cleaned
                    and not _looks_like_repo_path(cleaned)
                    and cleaned.split(":", 1)[0] not in _NODE_PREFIXES
                )
                if not is_explicit:
                    if explicit_seed_set and query_seed_count >= 3 and not is_ident_tok:
                        continue
                    if not explicit_seed_set and len(resolved_ids) >= 8:
                        continue
                    if explicit_seed_set and not _is_code_identifier(cleaned):
                        # Plain lowercase word when explicit targets already exist: only allow if
                        # it matches a sibling file in the EXACT same directory as an explicit seed
                        exp_dirs = {posixpath.dirname(p) for p in explicit_seed_list}
                        restrict_to_exp_dirs = True
                    else:
                        exp_dirs = set()
                        restrict_to_exp_dirs = False
                else:
                    exp_dirs = set()
                    restrict_to_exp_dirs = False
                if not _looks_like_repo_path(cleaned):
                    wanted_symbol_names.add(cleaned)

                # exact node id, path, or symbol name
                rows = conn.execute(
                    "MATCH (n:Entity) WHERE n.id = $q OR n.id = $fq OR n.path = $q OR n.name = $q "
                    "RETURN n.id AS id, coalesce(n.path, n.file) AS path, "
                    "n.start_line AS sl, n.end_line AS el ORDER BY n.id LIMIT 12",
                    {"q": cleaned, "fq": f"File:{cleaned}"},
                ).fetchall()
                if rows:
                    cur_exp_tops = {p.split("/", 1)[0] for p in explicit_seed_list if "/" in p}
                    ranked_exact = sorted(
                        rows,
                        key=lambda r: (
                            0 if str(r["path"] or "") in explicit_seed_set else 1,
                            0
                            if (
                                not cur_exp_tops
                                or str(r["path"] or "").split("/", 1)[0] in cur_exp_tops
                            )
                            else 1,
                            1 if _is_fixture_or_locale(str(r["path"] or "")) else 0,
                            1 if _is_test(str(r["path"] or "")) else 0,
                            str(r["id"]),
                        ),
                    )
                    matched_step1 = False
                    for r in ranked_exact[:6]:
                        rp = r["path"] if isinstance(r["path"], str) else None
                        if not is_explicit and restrict_to_exp_dirs and rp:
                            if posixpath.dirname(rp) not in exp_dirs:
                                continue
                        if _record_seed_id(r["id"], rp, is_explicit):
                            matched_step1 = True
                            if rp and isinstance(r["sl"], int) and r["sl"] > 0:
                                el_val = r["el"] if isinstance(r["el"], int) else None
                                seed_slice_hints.append((rp, r["sl"], el_val, f"decl({cleaned})"))
                            if not is_explicit and rp in explicit_seed_set:
                                break
                    if matched_step1 or is_explicit:
                        continue

                # dotted Type.Method or pkg.Symbol
                if (
                    _DOTTED_SYM_RE.match(cleaned)
                    and Path(cleaned).suffix.lower() not in _PATH_LIKE_SUFFIXES
                ):
                    lhs, rhs = cleaned.rsplit(".", 1)
                    wanted_symbol_names.update({lhs, rhs})
                    drows = conn.execute(
                        "MATCH (s:Symbol) WHERE s.name = $rhs "
                        "RETURN s.id AS id, coalesce(s.file, s.path) AS path, "
                        "s.start_line AS sl, s.end_line AS el, "
                        "coalesce(s.qualified_name, s.id) AS qn "
                        "ORDER BY s.id LIMIT 12",
                        {"rhs": rhs},
                    ).fetchall()
                    if drows:
                        lhs_low = lhs.lower()
                        ranked_d = sorted(
                            drows,
                            key=lambda r: (
                                0 if str(r["path"] or "") in explicit_seed_set else 1,
                                0
                                if lhs_low in str(r["qn"] or "").lower()
                                or lhs_low in str(r["path"] or "").lower()
                                else 1,
                                str(r["id"]),
                            ),
                        )[:3]
                        for r in ranked_d:
                            rp = r["path"] if isinstance(r["path"], str) else None
                            if _record_seed_id(r["id"], rp, is_explicit):
                                if rp and isinstance(r["sl"], int) and r["sl"] > 0:
                                    el_v = r["el"] if isinstance(r["el"], int) else None
                                    seed_slice_hints.append((rp, r["sl"], el_v, f"decl({cleaned})"))
                        continue

                # path-like input: package, directory, or suffix match
                if _looks_like_repo_path(cleaned):
                    if "/" in cleaned:
                        pkg_rows = conn.execute(
                            "MATCH (p:Package) WHERE toLower(p.name) = toLower($q) "
                            "OR toLower(p.name) ENDS WITH toLower($suf) "
                            "RETURN p.id AS id ORDER BY p.id LIMIT 4",
                            {"q": cleaned, "suf": "/" + cleaned.strip("/")},
                        ).fetchall()
                        if pkg_rows:
                            for r in pkg_rows:
                                resolved_ids.append(r["id"])
                            continue

                        dir_clean = cleaned.rstrip("/")
                        dir_pref = dir_clean + "/"
                        dir_rows = conn.execute(
                            "MATCH (f:File) WHERE f.path STARTS WITH $pref "
                            "RETURN f.id AS id, f.path AS path ORDER BY f.path LIMIT 250",
                            {"pref": dir_pref},
                        ).fetchall()
                        if dir_rows:
                            non_test_dir = (
                                [
                                    r
                                    for r in dir_rows
                                    if isinstance(r["path"], str)
                                    and not _is_test(r["path"])
                                    and not _is_generated_path(r["path"])
                                    and not _is_fixture_or_locale(r["path"])
                                ]
                                or [
                                    r
                                    for r in dir_rows
                                    if isinstance(r["path"], str)
                                    and not _is_generated_path(r["path"])
                                ]
                                or dir_rows
                            )

                            def _dir_file_key(
                                row: Any, d_clean: str = dir_clean
                            ) -> tuple[int, int, int, str]:
                                p_str = str(row["path"])
                                stem_l = Path(p_str).stem.lower()
                                p_low = p_str.lower()
                                exact_stem = (
                                    0 if (wanted_low_all and stem_l in wanted_low_all) else 1
                                )
                                sub_hit = -sum(
                                    1 for w in wanted_low_all if len(w) >= 3 and w in p_low
                                )
                                is_direct = 0 if posixpath.dirname(p_str) == d_clean else 1
                                return (exact_stem, sub_hit, is_direct, p_str)

                            ranked_dir = sorted(non_test_dir, key=_dir_file_key)
                            for r in ranked_dir[:4]:
                                _record_seed_id(r["id"], str(r["path"]), is_explicit)
                            continue

                        norm_suf = re.sub(r"^@[^/]+/", "", cleaned).strip("/")
                        if len(norm_suf) >= 4:
                            cand_rows = conn.execute(
                                "MATCH (f:File) WHERE toLower(f.path) CONTAINS toLower($norm) "
                                "RETURN f.id AS id, f.path AS path ORDER BY f.path LIMIT 20",
                                {"norm": norm_suf},
                            ).fetchall()
                            suf_hits = _match_suffix_file(cand_rows, norm_suf)
                            if suf_hits:
                                for r in suf_hits[:3]:
                                    _record_seed_id(r["id"], str(r["path"]), is_explicit)
                                continue

                    if is_explicit:
                        missing_target_paths.append(cleaned)
                    continue

                # full-text and vector search, reusing the open connection
                from .search import search_code_graph

                if cached_indexes is None:
                    cached_indexes = {
                        r["name"] for r in conn.execute("SHOW INDEXES").fetchall() if "name" in r
                    }
                hits = search_code_graph(
                    database,
                    cleaned,
                    limit=6,
                    connection=conn,
                    snapshot_meta=snapshot_meta,
                    cached_indexes=cached_indexes,
                ).get("matches", [])
                cur_exp_tops = {p.split("/", 1)[0] for p in explicit_seed_list if "/" in p}
                hits_sorted = sorted(
                    hits,
                    key=lambda h: (
                        0
                        if str(
                            (h.get("properties") or {}).get("path")
                            or (h.get("properties") or {}).get("file")
                            or ""
                        )
                        in explicit_seed_set
                        else 1,
                        0
                        if (
                            not cur_exp_tops
                            or str(
                                (h.get("properties") or {}).get("path")
                                or (h.get("properties") or {}).get("file")
                                or ""
                            ).split("/", 1)[0]
                            in cur_exp_tops
                        )
                        else 1,
                    ),
                )
                matched_any = False
                kept_h = 0
                for h in hits_sorted:
                    if kept_h >= 3:
                        break
                    hid = h.get("id")
                    props = h.get("properties") or {}
                    hp = props.get("path") or props.get("file")
                    hl = props.get("start_line")
                    hel = props.get("end_line")
                    if isinstance(hp, str) and Path(hp).suffix.lower() in _ASSET_SUFFIXES:
                        continue
                    if not is_explicit and restrict_to_exp_dirs and isinstance(hp, str):
                        if posixpath.dirname(hp) not in exp_dirs:
                            continue
                    if isinstance(hid, str) and not hid.startswith(
                        ("Commit:", "Author:", "Vulnerability:")
                    ):
                        if _record_seed_id(hid, hp if isinstance(hp, str) else None, is_explicit):
                            matched_any = True
                            kept_h += 1
                            if isinstance(hp, str) and isinstance(hl, int) and hl > 0:
                                el_int = hel if isinstance(hel, int) else None
                                seed_slice_hints.append((hp, hl, el_int, f"symbol({cleaned})"))
                if matched_any:
                    continue
                if not is_explicit or repo_root is None or len(cleaned) < 3:
                    if is_ident_tok and len(cleaned) >= 4 and cleaned not in unseen_identifiers:
                        unseen_identifiers.append(cleaned)
                    continue

                # last resort: git grep for struct fields, SQL columns, config keys
                gp = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(repo_root),
                        "grep",
                        "-n",
                        "-I",
                        "--max-count",
                        "2",
                        "-F",
                        "--",
                        cleaned,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                if gp.returncode == 0 and gp.stdout:
                    cand_files: list[tuple[str, int]] = []
                    seen_f: set[str] = set()
                    for gln in gp.stdout.splitlines():
                        parts = gln.split(":", 2)
                        if len(parts) >= 2 and parts[0] not in seen_f and parts[1].isdigit():
                            if _is_fixture_or_locale(parts[0]):
                                continue
                            seen_f.add(parts[0])
                            cand_files.append((parts[0], int(parts[1])))
                            if len(cand_files) >= 6:
                                break
                    if cand_files:
                        f_ids = [f"File:{fp}" for fp, _ in cand_files]
                        valid_rows = conn.execute(
                            "MATCH (f:File) WHERE f.id IN $ids RETURN f.id AS id, f.path AS path",
                            {"ids": f_ids},
                        ).fetchall()
                        valid_paths = {r["path"]: r["id"] for r in valid_rows}
                        for fp, lno in cand_files:
                            if fp in valid_paths:
                                _record_seed_id(valid_paths[fp], fp, is_explicit)
                                seed_slice_hints.append((fp, lno, None, f"ref({cleaned})"))
                    elif is_ident_tok and len(cleaned) >= 4 and cleaned not in unseen_identifiers:
                        unseen_identifiers.append(cleaned)
                elif is_ident_tok and len(cleaned) >= 4 and cleaned not in unseen_identifiers:
                    unseen_identifiers.append(cleaned)
            if resolved_ids:
                dedup_ids = list(dict.fromkeys(resolved_ids))
                raw = ImpactAnalyzer(database).impact(dedup_ids, hops=hops, connection=conn)
            elif missing_target_paths:
                raw = {
                    "roots": [],
                    "affected": [],
                    "affected_symbols": [],
                    "co_change_warnings": [],
                    "suggested_tests": [],
                    "hops": hops,
                    "truncated": False,
                    "engine_elapsed_ms": 0.0,
                }
            else:
                fallback_ents = [it[0] for it in parsed_items]
                raw = ImpactAnalyzer(database).impact(fallback_ents, hops=hops, connection=conn)
            raw["warnings"] = warnings
            raw["engine_elapsed_ms"] = round(raw["engine_elapsed_ms"] + meta_ms, 4)
            kind = "brief"
            changed_set = set()
            for r in raw.get("roots", []):
                rid = r.get("id")
                if isinstance(rid, str) and rid.startswith("File:"):
                    changed_set.add(rid.removeprefix("File:"))
                elif isinstance(rid, str) and rid.startswith("Symbol:"):
                    props = r.get("properties") or {}
                    rpath = props.get("path") or props.get("file")
                    if isinstance(rpath, str) and rpath:
                        changed_set.add(rpath)
            ordered_seed_list = [p for p in explicit_seed_list if p in changed_set] + sorted(
                changed_set - set(explicit_seed_list)
            )
            disp_inputs = list(entities or []) + ([query] if query else [])
            target_summary = (
                (", ".join(disp_inputs[:4]) + (" ..." if len(disp_inputs) > 4 else ""))
                if disp_inputs
                else "repository overview"
            )
        raw_json_str = json.dumps(raw)
        raw_tokens, tokenizer_name = count_tokens(raw_json_str, fast=True)

        raw_affected_items: list[dict[str, Any]] = list(raw.get("affected", []))
        seed_and_target_paths = set(changed_set) | set(missing_target_paths)
        suggested_tests: list[str] = _discover_and_rank_tests(
            database,
            list(raw.get("suggested_tests", [])),
            seed_and_target_paths,
            raw_affected_items,
            wanted_names=wanted_symbol_names,
            conn=conn,
        )
        test_set = set(suggested_tests)
        seed_sym_names: set[str] = set()
        if changed_set:
            s_decl_rows = conn.execute(
                "MATCH (f:File)-[:DECLARES]->(s:Symbol) WHERE f.id IN $ids "
                "RETURN f.path AS path, s.name AS name, s.start_line AS sl, s.end_line AS el "
                "ORDER BY f.path, s.start_line LIMIT 600",
                {"ids": [f"File:{p}" for p in sorted(changed_set)[:12]]},
            ).fetchall()
            for r in s_decl_rows:
                if isinstance(r["name"], str) and len(r["name"]) >= 3:
                    seed_sym_names.add(r["name"].lower())
                if (
                    isinstance(r["path"], str)
                    and isinstance(r["name"], str)
                    and isinstance(r["sl"], int)
                ):
                    el_i = r["el"] if isinstance(r["el"], int) else r["sl"]
                    file_symbols_map.setdefault(r["path"], []).append((r["sl"], el_i, r["name"]))

        if len(raw_affected_items) > 8:
            real_barrels = _non_empty_barrels(conn, raw_affected_items)
            filtered_items = [
                it
                for it in raw_affected_items
                if not _is_barrel_import_hop(it, real_barrels, seed_sym_names)
            ]
            if kind == "review" and len(filtered_items) > 12:
                high_signal = _CROSS_BOUNDARY_KINDS | {"call", "CALLS"}
                filtered_items = [
                    it
                    for it in filtered_items
                    if _is_test(it["path"])
                    or any(
                        str(st.get("kind") or st.get("type") or "") in high_signal
                        for st in (it.get("evidence") or [])
                    )
                ]
            affected_items = filtered_items
        else:
            affected_items = raw_affected_items

        wanted_tokens = {w.lower() for w in wanted_symbol_names if len(w) >= 3}
        callee_slice_hints: list[tuple[str, int, int | None, str]] = []
        if diff_base is None and changed_set:
            seed_list_ordered = ordered_seed_list or sorted(changed_set)
            if explicit_pkg_query:
                ext_pkgs = _seed_external_packages(database, seed_list_ordered, conn=conn)
            seed_outlines, outline_spans = _seed_symbol_outlines(
                database,
                seed_list_ordered,
                wanted_symbol_names,
                explicit_paths=set(explicit_seed_list),
                conn=conn,
            )
            outbound_rows, callee_slice_hints = _outbound_dependencies(
                conn,
                seed_list_ordered,
                set(changed_set) | test_set,
                wanted_tokens,
            )
        if diff_base is None and missing_target_paths:
            conventions = _new_path_conventions(database, missing_target_paths, conn=conn)

        all_file_ids = sorted(
            {item["id"] for item in affected_items} | {f"File:{p}" for p in changed_set}
        )
        hop1_file_ids = sorted(
            {item["id"] for item in affected_items if int(item.get("hops", 99)) <= 1}
            | {f"File:{p}" for p in changed_set}
        )
        file_meta, direct_advisories, extra_ms = _file_metadata_and_cves(
            database, all_file_ids, hop1_file_ids, conn=conn
        )
        extra_sym_files = [
            p
            for p in (
                [r["path"] for r in outbound_rows[:6]] + [it["path"] for it in affected_items[:8]]
            )
            if p not in file_symbols_map
        ][:10]
        if extra_sym_files:
            e_rows = conn.execute(
                "MATCH (f:File)-[:DECLARES]->(s:Symbol) WHERE f.id IN $ids "
                "RETURN f.path AS path, s.name AS name, s.start_line AS sl, s.end_line AS el "
                "ORDER BY f.path, s.start_line LIMIT 400",
                {"ids": [f"File:{p}" for p in extra_sym_files]},
            ).fetchall()
            for r in e_rows:
                if (
                    isinstance(r["path"], str)
                    and isinstance(r["name"], str)
                    and isinstance(r["sl"], int)
                ):
                    el_i = r["el"] if isinstance(r["el"], int) else r["sl"]
                    file_symbols_map.setdefault(r["path"], []).append((r["sl"], el_i, r["name"]))
    engine_ms = round(float(raw.get("engine_elapsed_ms", 0.0)) + extra_ms, 4)

    # Build slice candidates: (prio, neg_hotspot, file, start_ln, end_ln_or_none, label)
    slice_candidates: list[tuple[int, float, str, int, int | None, str]] = []
    seen_slices: set[tuple[str, int]] = set()
    if diff_base is None and include_slices and repo_root is not None:
        exp_path_set = set(explicit_seed_list)
        for s_file, s_line, s_end, s_label in seed_slice_hints:
            bucket = (s_file, s_line // 6)
            if bucket not in seen_slices:
                seen_slices.add(bucket)
                sprio = 0 if (not exp_path_set or s_file in exp_path_set) else 1
                slice_candidates.append((sprio, 0.0, s_file, s_line, s_end, s_label))
        # Promote symbol-matched or primary seed symbol spans for every seed file
        seeded_files_with_span = {c[2] for c in slice_candidates}
        for o_file, o_sl, o_el, o_nm in outline_spans:
            bucket = (o_file, o_sl // 6)
            nm_l = o_nm.lower()
            exact_sym = nm_l in wanted_tokens
            is_wanted_sym = exact_sym or bool(
                wanted_tokens and any(len(wt) >= 4 and wt in nm_l for wt in wanted_tokens)
            )
            need_file_rep = o_file not in seeded_files_with_span
            if len([c for c in slice_candidates if c[0] <= 0]) >= 14 and not need_file_rep:
                continue
            if bucket not in seen_slices and (
                is_wanted_sym or need_file_rep or not seed_slice_hints
            ):
                seen_slices.add(bucket)
                seeded_files_with_span.add(o_file)
                lbl = f"decl({o_nm})" if is_wanted_sym else f"symbol({o_nm})"
                in_exp = not exp_path_set or o_file in exp_path_set
                sprio = -1 if (exact_sym and in_exp) else (0 if (is_wanted_sym and in_exp) else 1)
                slice_candidates.append((sprio, 0.0, o_file, o_sl, o_el, lbl))
        for c_file, c_sl, c_el, c_lbl in callee_slice_hints:
            bucket = (c_file, c_sl // 6)
            if bucket not in seen_slices:
                seen_slices.add(bucket)
                slice_candidates.append((1, 0.0, c_file, c_sl, c_el, c_lbl))
        # Small config/script seed file with 0 parsed symbols -> include top of file
        if not slice_candidates and changed_set:
            first_seed = (ordered_seed_list or sorted(changed_set))[0]
            seen_slices.add((first_seed, 0))
            slice_candidates.append((1, 0.0, first_seed, 1, 28, f"seed({first_seed})"))
    enriched_rows: list[dict[str, Any]] = []
    cross_boundary_count = 0
    inbound_paths_set: set[str] = set()

    for item in affected_items:
        path = item["path"]
        if path in test_set:
            continue
        inbound_paths_set.add(path)
        ev_list = item.get("evidence", [])
        summaries = [_step_summary(step) for step in ev_list]
        is_cross = any(s[3] for s in summaries)
        if is_cross:
            cross_boundary_count += 1
        meta = file_meta.get(item["id"], {})
        hotspot = float(meta.get("hotspot", 0.0))
        churn = int(meta.get("churn", 0))
        svcs = [str(s).split(":")[-1] for s in meta.get("services", [])[:2]]
        chain_str = " -> ".join(s[0] for s in summaries[-2:]) if summaries else "seed"
        tags = []
        if svcs:
            tags.append("svc:" + ",".join(svcs))
        if churn > 0:
            tags.append(f"churn90d:{churn}")
        tag_str = f" [{' · '.join(tags)}]" if tags else ""
        sym_match = bool(wanted_tokens and any(wt in chain_str.lower() for wt in wanted_tokens))
        gen_pen = 1 if _is_generated_path(path) else 0
        enriched_rows.append(
            {
                "hop": int(item["hops"]),
                "sym_match": sym_match,
                "cross": is_cross,
                "gen_pen": gen_pen,
                "hotspot": hotspot,
                "path": path,
                "line_str": f"{item['hops']}h  {path} - {chain_str}{tag_str}",
                "toon_row": (
                    f"  {item['hops']},{path},{'cross' if is_cross else 'code'},{chain_str}"
                ),
            }
        )
        if include_slices and repo_root is not None and not gen_pen:
            for label, s_file, s_line, s_cross in reversed(summaries):
                target_file = s_file or path
                target_line = s_line or 1
                bucket = (target_file, target_line // 6)
                if s_line and bucket not in seen_slices:
                    seen_slices.add(bucket)
                    l_match = bool(
                        wanted_tokens and any(wt in label.lower() for wt in wanted_tokens)
                    )
                    prio = (0 if l_match else 1) + (0 if s_cross else 1) + int(item["hops"])
                    slice_candidates.append((prio, -hotspot, target_file, target_line, None, label))
                    break

    # Deduplicate outbound rows that already appear as 1-hop inbound
    outbound_rows = [
        r
        for r in outbound_rows
        if r["path"] not in inbound_paths_set
        or r.get("caller_match")
        or r["sym_match"]
        or r["cross"]
    ]
    for orow in outbound_rows:
        if include_slices and repo_root is not None and orow["slice_line"]:
            bucket = (orow["slice_file"], int(orow["slice_line"]) // 6)
            if bucket not in seen_slices:
                seen_slices.add(bucket)
                prio = 1 if (orow.get("caller_match") or orow["sym_match"] or orow["cross"]) else 2
                slice_candidates.append(
                    (
                        prio,
                        0.0,
                        orow["slice_file"],
                        int(orow["slice_line"]),
                        orow.get("slice_end"),
                        orow["label"],
                    )
                )
    enriched_rows.sort(
        key=lambda r: (
            r["hop"],
            r["gen_pen"],
            0 if r["sym_match"] else 1,
            0 if r["cross"] else 1,
            -r["hotspot"],
            r["path"],
        )
    )
    slice_candidates.sort(key=lambda t: (t[0], t[1], t[2], t[3]))

    ghosts = list(raw.get("co_change_warnings", []))
    missing_ghosts = []
    for g in ghosts:
        partner = g.get("partner", "")
        if diff_base is None or partner not in (changed_set | set(untracked_files)):
            missing_ghosts.append(g)
    missing_ghosts.sort(
        key=lambda g: (
            -float(g.get("evidence", {}).get("confidence", 0.0)),
            -int(g.get("evidence", {}).get("shared_commits", 0)),
            g.get("partner", ""),
        )
    )

    # When rendering code on roomy briefs (max_tokens >= 900), cap metadata at <=30% so
    # 70-80% of the budget delivers complete verbatim files or import+body skeletons.
    lines_out: list[str] = []
    exact_used = 0
    chars_used = 0
    hard_chars = min(_HARD_CHAR_CEILING, max_tokens * 5)

    want_code_blocks = (
        diff_base is None
        and include_slices
        and repo_root is not None
        and bool(slice_candidates or changed_set)
        and mode == "markdown"
    )
    code_first_mode = want_code_blocks and max_tokens >= 900
    slice_reserve = (
        int(max_tokens * 0.68)
        if (want_code_blocks and max_tokens >= 1400)
        else (
            int(max_tokens * 0.52)
            if (want_code_blocks and max_tokens >= 900)
            else (
                min(240, int(max_tokens * 0.34)) if (want_code_blocks and max_tokens >= 320) else 0
            )
        )
    )

    def _try_extend(extra_lines: list[str], *, reserve_tokens: int = 12) -> bool:
        nonlocal exact_used, chars_used
        if not extra_lines:
            return True
        joined_extra = "\n".join(extra_lines)
        new_chars = chars_used + len(joined_extra) + 1
        if new_chars > hard_chars:
            return False
        delta_tok, _ = count_tokens(joined_extra + "\n")
        if exact_used + delta_tok + reserve_tokens > max_tokens:
            cand_text = "\n".join([*lines_out, *extra_lines]) + "\n"
            cand_tok, _ = count_tokens(cand_text)
            if cand_tok + reserve_tokens > max_tokens:
                return False
            lines_out.extend(extra_lines)
            exact_used = cand_tok
            chars_used = len(cand_text)
            return True
        lines_out.extend(extra_lines)
        exact_used += delta_tok
        chars_used = new_chars
        return True

    if mode == "toon":
        lines_out.append(
            "brief{kind,target,affected,cross_boundary,missing_ghosts,tests,engine_ms}:"
        )
        lines_out.append(
            f"  {kind},{target_summary},{len(enriched_rows)},{cross_boundary_count},"
            f"{len(missing_ghosts)},{len(suggested_tests)},{engine_ms}"
        )
    else:
        lines_out.append(f"# BlastRadius {kind.title()}: {target_summary}")
        lines_out.append(
            f"Impact: {len(enriched_rows)} caller file(s) ({cross_boundary_count} cross-boundary) "
            f"· {len(outbound_rows)} direct callee/contract file(s) "
            f"· {len(missing_ghosts)} ghost warning(s) · {len(suggested_tests)} test(s) "
            f"· {engine_ms:.2f} ms"
        )
        if diff_base is not None:
            gate_status = (
                f"ACTION REQUIRED ({len(diff_hazards)} hazard(s))"
                if diff_hazards
                else "CLEAN (0 blocking hazards)"
            )
            lines_out.append(f"Gate: {gate_status}")
        if diff_base is not None and changed_set:
            c_sorted = sorted(changed_set)
            changed_list = ", ".join(c_sorted[:8])
            if len(c_sorted) > 8:
                changed_list += f" (+{len(c_sorted) - 8} more)"
            lines_out.append(f"Changed: {changed_list}")
        if diff_base is not None and untracked_files:
            ut_list = ", ".join(untracked_files[:6])
            if len(untracked_files) > 6:
                ut_list += f" (+{len(untracked_files) - 6} more)"
            lines_out.append(f"Untracked new file(s): {ut_list}")
        elif diff_base is None and changed_set:
            seed_list = ordered_seed_list or sorted(changed_set)
            shown = ", ".join(seed_list[:8])
            if len(seed_list) > 8:
                shown += f" (+{len(seed_list) - 8} more)"
            lines_out.append(f"Seeds: {shown}")
            if ext_pkgs:
                lines_out.append("External packages: " + ", ".join(ext_pkgs[:6]))
        if unseen_identifiers:
            unseen_fmt = ", ".join(f"`{u}`" for u in unseen_identifiers[:6])
            lines_out.append(f"Not in index (to create or external): {unseen_fmt}")
        if missing_target_paths:
            lines_out.append(
                "New/unindexed target path(s) (not in HEAD): " + ", ".join(missing_target_paths[:5])
            )
        if raw.get("unindexed_changes"):
            lines_out.append(
                "Unindexed in diff (run `blast-radius sync`): "
                + ", ".join(raw["unindexed_changes"][:5])
            )
    init_text = "\n".join(lines_out) + "\n"
    exact_used, _ = count_tokens(init_text)
    chars_used = len(init_text)

    while len(lines_out) > 2 and exact_used > max_tokens:
        lines_out.pop()
        init_text = "\n".join(lines_out) + "\n"
        exact_used, _ = count_tokens(init_text)
        chars_used = len(init_text)

    if diff_hazards:
        h_hdr = (
            f"hazards[{len(diff_hazards)}]:"
            if mode == "toon"
            else "\n## Broken Symbol & Build Hazards"
        )
        if _try_extend([h_hdr], reserve_tokens=16):
            for hz in diff_hazards[:6]:
                row = f"  {hz}" if mode == "toon" else f"- {hz}"
                _try_extend([row], reserve_tokens=16)
    if diff_notes and mode == "markdown":
        n_hdr = "\n## Build & Environment Notes (Non-Blocking)"
        if _try_extend([n_hdr], reserve_tokens=16):
            for dn in diff_notes[:4]:
                _try_extend([f"- {dn}"], reserve_tokens=16)

    if diff_base is None and seed_outlines:
        outline_cap = (
            min(260, int(max_tokens * 0.10))
            if code_first_mode
            else max(100, int(max_tokens * 0.22))
        )
        hdr0 = f"seed_outline[{len(seed_outlines)}]:" if mode == "toon" else "\n## Seed Outline"
        start_tok = exact_used
        if _try_extend([hdr0, seed_outlines[0]], reserve_tokens=max(40, slice_reserve)):
            for sline in seed_outlines[1:]:
                if (exact_used - start_tok) >= outline_cap:
                    break
                if not _try_extend([sline], reserve_tokens=max(40, slice_reserve)):
                    break

    if diff_base is None and conventions:
        chdr = (
            f"dir_conventions[{len(conventions)}]:"
            if mode == "toon"
            else "\n## Directory Conventions (for new path)"
        )
        if _try_extend([chdr, conventions[0]], reserve_tokens=max(35, slice_reserve)):
            for cline in conventions[1:]:
                _try_extend([cline], reserve_tokens=max(35, slice_reserve))

    if missing_ghosts:
        header = (
            f"ghosts_missing[{len(missing_ghosts)}]{{source,partner,confidence,shared_commits}}:"
            if mode == "toon"
            else "\n## Ghost Coupling (Missing From Change)"
        )
        ghost_cap = 4 if code_first_mode else 8
        if _try_extend([header], reserve_tokens=max(25, slice_reserve)):
            for g in missing_ghosts[:ghost_cap]:
                ev = g.get("evidence", {})
                conf = float(ev.get("confidence", 0.0))
                shared = int(ev.get("shared_commits", 0))
                samples = g.get("sample_commits") or []
                subj = f', e.g. "{samples[0]["subject"][:48]}"' if samples else ""
                row = (
                    f"  {g['source']},{g['partner']},{conf:.0%},{shared}"
                    if mode == "toon"
                    else (
                        f"- {g['partner']} (co-changes {conf:.0%} / {shared} commits "
                        f"with {g['source']}){subj}"
                    )
                )
                _try_extend([row], reserve_tokens=max(25, slice_reserve))

    if suggested_tests or exact_test_symbols:
        top_tests = suggested_tests[:5]
        t_header = (
            f"tests[{len(suggested_tests)}]{{path}}:"
            if mode == "toon"
            else "\n## Verification Tests"
        )
        if mode == "toon":
            t_body = [f"  {t}" for t in top_tests]
        else:
            t_body = []
            if exact_test_symbols:
                t_body.append("- Exact test targets: " + ", ".join(exact_test_symbols[:5]))
            if top_tests:
                t_body.append(
                    "- Run: "
                    + ", ".join(top_tests)
                    + (
                        f" (+{len(suggested_tests) - len(top_tests)} indirect omitted)"
                        if len(suggested_tests) > len(top_tests)
                        else ""
                    )
                )
        _try_extend([t_header, *t_body], reserve_tokens=max(20, slice_reserve))

    if outbound_rows:
        o_hdr = (
            f"outbound[{len(outbound_rows)}]{{hop,path,boundary,evidence}}:"
            if mode == "toon"
            else "\n## Direct Dependencies (Callees & Contracts)"
        )
        out_cap = 6 if code_first_mode else 8
        if _try_extend([o_hdr], reserve_tokens=max(35, slice_reserve)):
            for orow in outbound_rows[:out_cap]:
                row = orow["toon_row"] if mode == "toon" else f"- {orow['line_str']}"
                if not _try_extend([row], reserve_tokens=max(35, slice_reserve)):
                    break

    # cap affected files in code-first mode so metadata does not crowd out code
    kept_files = 0
    if enriched_rows:
        i_header = (
            f"affected[{len(enriched_rows)}]{{hop,path,boundary,evidence}}:"
            if mode == "toon"
            else "\n## Affected Code Paths"
        )
        aff_row_cap = 10 if code_first_mode else len(enriched_rows)
        if _try_extend([i_header], reserve_tokens=max(30, slice_reserve)):
            for r in enriched_rows[:aff_row_cap]:
                row = r["toon_row"] if mode == "toon" else f"- {r['line_str']}"
                if _try_extend([row], reserve_tokens=max(35, slice_reserve)):
                    kept_files += 1
                else:
                    break
            omitted_files = len(enriched_rows) - kept_files
            if omitted_files > 0:
                _try_extend(
                    [f"  # +{omitted_files} caller file(s) omitted to prioritize verbatim source"],
                    reserve_tokens=max(16, slice_reserve),
                )

    if direct_advisories:
        a_header = (
            f"advisories[{len(direct_advisories)}]{{id,severity,package,file}}:"
            if mode == "toon"
            else "\n## Direct Package Advisories"
        )
        if _try_extend([a_header], reserve_tokens=max(20, slice_reserve // 2)):
            for adv in direct_advisories[:4]:
                sev = adv.get("severity", "UNKNOWN")
                pkg_ver = f"{adv['package']}@{adv['version']}"
                row = (
                    f"  {adv['name']},{sev},{pkg_ver},{adv['path']}"
                    if mode == "toon"
                    else f"- {adv['name']} ({sev}) on {pkg_ver} ({adv['path']})"
                )
                _try_extend([row], reserve_tokens=max(20, slice_reserve // 2))

    kept_slices = 0
    code_chars_emitted = 0
    if want_code_blocks and repo_root is not None:
        s_header = "\n## Code Slices"
        added_header = False
        exp_set_for_pr = set(explicit_seed_list)

        if code_first_mode:
            by_file_cands: dict[str, list[tuple[int, int, int | None, str]]] = {}
            best_prio_by_file: dict[str, int] = {}
            for prio, _, s_file, s_line, s_end, s_label in slice_candidates:
                by_file_cands.setdefault(s_file, []).append((prio, s_line, s_end, s_label))
                if s_file not in best_prio_by_file or prio < best_prio_by_file[s_file]:
                    best_prio_by_file[s_file] = prio
            for sp in ordered_seed_list or sorted(changed_set):
                if sp not in by_file_cands:
                    by_file_cands[sp] = [(0 if sp in exp_set_for_pr else 1, 1, 60, f"seed({sp})")]
                    best_prio_by_file[sp] = 0 if sp in exp_set_for_pr else 1

            cand_file_list = list(by_file_cands.keys())
            pr_edges: list[tuple[str, str]] = []
            for s_p in changed_set:
                for orow in outbound_rows:
                    pr_edges.append((s_p, orow["path"]))
                for erow in enriched_rows[:16]:
                    pr_edges.append((erow["path"], s_p))
            pr_scores = _compute_file_pagerank(
                cand_file_list, pr_edges, exp_set_for_pr, set(changed_set)
            )
            exp_order = {p: i for i, p in enumerate(explicit_seed_list)}
            ranked_code_files = sorted(
                cand_file_list,
                key=lambda fp: (
                    0 if fp in exp_set_for_pr else (1 if fp in changed_set else 2),
                    exp_order.get(fp, 99),
                    best_prio_by_file.get(fp, 9),
                    -pr_scores.get(fp, 0.0),
                    fp,
                ),
            )[:max_slices]

            out_caller_paths = {r["path"] for r in outbound_rows if r.get("caller_match")}
            weights = {
                fp: (
                    6.0
                    if fp in exp_set_for_pr
                    else (3.5 if fp in changed_set else (2.0 if fp in out_caller_paths else 0.25))
                )
                * (1.0 + pr_scores.get(fp, 0.0))
                for fp in ranked_code_files
            }
            for idx_f, s_file in enumerate(ranked_code_files):
                if kept_slices >= max_slices:
                    break
                rem_tokens = max_tokens - exact_used - 8
                if rem_tokens < 65:
                    break
                lines_raw = _read_repo_lines_safe(repo_root, s_file)
                if not lines_raw:
                    continue
                total_lines = len(lines_raw)
                file_sha = hashlib.sha1(
                    "\n".join(lines_raw).encode("utf-8", errors="replace")
                ).hexdigest()

                prev_ranges: list[tuple[int, int]] = []
                if session_cache is not None and s_file in session_cache:
                    prev_sha, p_rngs = session_cache[s_file]
                    if prev_sha == file_sha:
                        prev_ranges = list(p_rngs)
                        if any(rs <= 1 and re_ >= total_lines for rs, re_ in prev_ranges):
                            dedup_blk = [
                                *([s_header] if not added_header else []),
                                (
                                    f"### {s_file} (L1-L{total_lines} · unchanged; "
                                    "complete file already shown earlier in session)"
                                ),
                            ]
                            if _try_extend(dedup_blk, reserve_tokens=4):
                                added_header = True
                                kept_slices += 1
                            continue

                rem_w_below = sum(weights[o] for o in ranked_code_files[idx_f + 1 :])
                my_w = weights[s_file]
                share_tok = int(rem_tokens * (my_w / max(0.001, my_w + rem_w_below * 0.65)))
                min_floor = 650 if (s_file in exp_set_for_pr or s_file in changed_set) else 240
                file_tok_cap = min(rem_tokens, max(min_floor, share_tok))
                cands_f = sorted(
                    by_file_cands[s_file],
                    key=lambda x: (x[0], 1 if ((x[2] or x[1]) - x[1]) > 95 else 0, x[1]),
                )
                primary_lbl = cands_f[0][3]
                focus_ln = cands_f[0][1] if cands_f[0][1] > 0 else None
                wanted_intervals = [
                    (max(1, ln_s - 2), min(total_lines, (ln_e or (ln_s + 16))))
                    for _, ln_s, ln_e, _ in cands_f
                ]
                merged_wanted = _merge_intervals(wanted_intervals)
                wanted_cov = sum(e - s + 1 for s, e in merged_wanted)

                # whole file when it is short or mostly covered and still fits
                if not prev_ranges and (
                    total_lines <= 185 or wanted_cov >= int(total_lines * 0.58)
                ):
                    _, _, full_fmt = _format_slice_lines(
                        lines_raw, s_file, 1, total_lines, focus_ln
                    )
                    whole_hdr = (
                        f"### {s_file} (L1-L{total_lines} · {primary_lbl} · "
                        "COMPLETE FILE; do not re-read)"
                    )
                    whole_blk = [
                        *([s_header] if not added_header else []),
                        whole_hdr,
                        "```",
                        *full_fmt,
                        "```",
                    ]
                    whole_tok, _ = count_tokens("\n".join(whole_blk) + "\n")
                    allow_whole = min(
                        rem_tokens,
                        max(
                            1350 if (s_file in exp_set_for_pr and total_lines <= 125) else 0,
                            int(file_tok_cap * 1.3),
                        ),
                    )
                    if whole_tok <= allow_whole and _try_extend(whole_blk, reserve_tokens=4):
                        added_header = True
                        kept_slices += 1
                        code_chars_emitted += sum(len(x) + 1 for x in full_fmt)
                        if session_cache is not None:
                            session_cache[s_file] = (file_sha, [(1, total_lines)])
                        continue

                # otherwise the imports header plus the wanted symbol spans, with named gaps
                imp_end = _find_import_header_end(lines_raw, s_file, max_header_lines=24)
                planned_spans: list[tuple[int, int, list[str], bool]] = []
                delivered_intervals: list[tuple[int, int]] = []
                if imp_end >= 1 and not any(rs <= 1 and re_ >= imp_end for rs, re_ in prev_ranges):
                    ia, ib, ifmt = _format_slice_lines(lines_raw, s_file, 1, imp_end, None)
                    planned_spans.append((ia, ib, ifmt, True))
                    delivered_intervals.append((ia, ib))

                per_span_max = 72 if (s_file in exp_set_for_pr and max_tokens >= 2000) else 52
                for _, ln_s, ln_e, _ in cands_f[:5]:
                    if any(
                        ds <= ln_s and (ln_e or ln_s) <= de
                        for ds, de in [*delivered_intervals, *prev_ranges]
                    ):
                        continue
                    if isinstance(ln_e, int) and ln_e > ln_s:
                        sp_res = _safe_span_slice(
                            repo_root, s_file, ln_s, ln_e, max_lines=per_span_max
                        )
                        if sp_res is not None:
                            sa, sb, sfmt, _ = sp_res
                            planned_spans.append((sa, sb, sfmt, False))
                            delivered_intervals.append((sa, sb))
                            continue
                    sl_res = _safe_slice(repo_root, s_file, ln_s, radius=10)
                    if sl_res is not None:
                        sa, sb, sfmt = sl_res
                        planned_spans.append((sa, sb, sfmt, False))
                        delivered_intervals.append((sa, sb))

                if not planned_spans:
                    continue
                # planned_spans is already in priority order; sorting by line is only for display
                selected_spans: list[tuple[int, int, list[str]]] = []
                emitted_body_spans = 0
                hdr_cost = 36
                used_in_file = hdr_cost
                for sa, sb, sfmt, is_imp in planned_spans:
                    sp_tok, _ = count_tokens("\n".join(sfmt) + "\n")
                    gap_est = 18 if selected_spans else 0
                    if is_imp:
                        if used_in_file + sp_tok <= min(rem_tokens, file_tok_cap):
                            selected_spans.append((sa, sb, sfmt))
                            used_in_file += sp_tok
                        continue
                    if emitted_body_spans > 0 and (used_in_file + gap_est + sp_tok > file_tok_cap):
                        continue
                    if used_in_file + gap_est + sp_tok > rem_tokens or (
                        emitted_body_spans == 0
                        and used_in_file + gap_est + sp_tok
                        > max(file_tok_cap, min(rem_tokens, 980))
                    ):
                        avail_t = max(
                            80, min(rem_tokens, max(file_tok_cap, 980)) - used_in_file - gap_est
                        )
                        if avail_t < 70 and emitted_body_spans > 0:
                            continue
                        fit_n = max(8, int(len(sfmt) * (avail_t / max(1, sp_tok + 12))))
                        sfmt = sfmt[:fit_n]
                        sb = sa + len(sfmt) - 1
                        sp_tok, _ = count_tokens("\n".join(sfmt) + "\n")
                        if used_in_file + gap_est + sp_tok > rem_tokens:
                            continue
                    selected_spans.append((sa, sb, sfmt))
                    emitted_body_spans += 1
                    used_in_file += gap_est + sp_tok

                if not selected_spans:
                    continue
                selected_spans.sort(key=lambda t: t[0])
                stitched_lines: list[str] = []
                kept_spans_for_file: list[tuple[int, int]] = []
                file_syms = file_symbols_map.get(s_file, [])
                for sa, sb, sfmt in selected_spans:
                    if kept_spans_for_file and sa <= kept_spans_for_file[-1][1]:
                        if sb <= kept_spans_for_file[-1][1]:
                            continue
                        sa_new = kept_spans_for_file[-1][1] + 1
                        _, sb, sfmt = _format_slice_lines(lines_raw, s_file, sa_new, sb, focus_ln)
                        sa = sa_new
                    gap_line = (
                        [_symbols_between(file_syms, kept_spans_for_file[-1][1], sa)]
                        if kept_spans_for_file and sa > kept_spans_for_file[-1][1] + 1
                        else []
                    )
                    stitched_lines.extend([*gap_line, *sfmt])
                    kept_spans_for_file.append((sa, sb))
                if not kept_spans_for_file:
                    continue
                first_ln = kept_spans_for_file[0][0]
                last_ln = kept_spans_for_file[-1][1]
                tail_gap = (
                    [_symbols_between(file_syms, last_ln, total_lines + 1)]
                    if last_ln < total_lines - 2 and file_syms
                    else []
                )
                body_all = [*stitched_lines, *tail_gap]
                foc_hdr = f"### {s_file} (L{first_ln}-L{last_ln} of {total_lines} · {primary_lbl})"
                foc_blk = [
                    *([s_header] if not added_header else []),
                    foc_hdr,
                    "```",
                    *body_all,
                    "```",
                ]
                if _try_extend(foc_blk, reserve_tokens=4):
                    added_header = True
                    kept_slices += 1
                    code_chars_emitted += sum(len(x) + 1 for x in body_all)
                    if session_cache is not None:
                        merged_all = _merge_intervals([*prev_ranges, *kept_spans_for_file])
                        session_cache[s_file] = (file_sha, merged_all)
        else:
            for _prio, _, s_file, s_line, s_end, s_label in slice_candidates:
                if kept_slices >= max_slices or (max_tokens - exact_used) < 35:
                    break
                rendered_options: list[tuple[int, int, list[str], str]] = []
                if isinstance(s_end, int) and s_end > s_line and max_tokens >= 450:
                    span_res = _safe_span_slice(repo_root, s_file, s_line, s_end, max_lines=24)
                    if span_res is not None:
                        st_l, en_l, b_lines, is_comp = span_res
                        lbl = f"{s_label} · complete" if is_comp else s_label
                        rendered_options.append((st_l, en_l, b_lines, lbl))
                for rad in (4, 2, 1):
                    sliced = _safe_slice(repo_root, s_file, s_line, radius=rad)
                    if sliced is not None:
                        rendered_options.append((*sliced, s_label))
                for start_ln, end_ln, body_lines, hdr_lbl in rendered_options:
                    block = [
                        *([s_header] if not added_header else []),
                        f"### {s_file} (L{start_ln}-L{end_ln} · {hdr_lbl})",
                        "```",
                        *body_lines,
                        "```",
                    ]
                    if _try_extend(block, reserve_tokens=4):
                        added_header = True
                        kept_slices += 1
                        code_chars_emitted += sum(len(x) + 1 for x in body_lines)
                        break

    text = "\n".join(lines_out) + "\n"
    brief_tokens, _ = count_tokens(text)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    savings_pct = round((1.0 - (brief_tokens / raw_tokens)) * 100.0, 1) if raw_tokens > 0 else 0.0
    code_share_pct = round(100.0 * code_chars_emitted / max(1, len(text)), 1)
    return {
        "kind": kind,
        "mode": mode,
        "target": target_summary,
        "brief": text,
        "stats": {
            "brief_tokens": brief_tokens,
            "raw_json_tokens": raw_tokens,
            "token_reduction_pct": savings_pct,
            "compression_factor": round(raw_tokens / max(1, brief_tokens), 2),
            "tokenizer": tokenizer_name,
            "max_tokens": max_tokens,
            "affected_files": len(enriched_rows),
            "affected_shown": kept_files,
            "outbound_files": len(outbound_rows),
            "cross_boundary_files": cross_boundary_count,
            "missing_ghost_partners": len(missing_ghosts),
            "broken_symbol_hazards": len(broken_symbols),
            "suggested_tests": len(suggested_tests),
            "slices_included": kept_slices,
            "code_chars": code_chars_emitted,
            "code_share_pct": code_share_pct,
            "engine_elapsed_ms": engine_ms,
            "wall_elapsed_ms": wall_ms,
        },
        "changed_files": raw.get("changed_files", sorted(changed_set)),
        "untracked_files": untracked_files,
        "broken_symbols": broken_symbols,
        "missing_ghosts": [g["partner"] for g in missing_ghosts],
        "outbound_paths": [r["path"] for r in outbound_rows],
        "suggested_tests": suggested_tests,
        "affected_paths": [r["path"] for r in enriched_rows],
    }


_MANIFEST_FILENAMES = {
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


def _repo_file_fingerprints(root: Path) -> dict[str, str]:
    from .indexer import BINARY_SUFFIXES, EXCLUDED_DIRS

    out: dict[str, str] = {}
    for current_str, dirs, files in __import__("os").walk(root, followlinks=False):
        dirs[:] = [d for d in sorted(dirs) if d not in EXCLUDED_DIRS]
        current = Path(current_str)
        for name in sorted(files):
            if name.startswith("._"):
                continue
            p = current / name
            if p.is_symlink() or p.suffix.lower() in BINARY_SUFFIXES:
                continue
            try:
                st = p.stat()
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_BYTES:
                    rel = p.relative_to(root).as_posix()
                    out[rel] = f"{st.st_mtime_ns}:{st.st_size}"
            except OSError:
                continue
    return out


def sync_repository(database: Path, repository: Path) -> dict[str, Any]:
    """Fast local .rl refresh: skips clean trees and preserves history, OSV, and vectors."""
    t0 = time.perf_counter()
    database = Path(database).resolve()
    root = Path(repository).resolve()
    if not root.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")

    from .cli import _confirm_git_snapshot, _git_snapshot

    current_git = _git_snapshot(root)
    if not database.exists():
        from .pipeline import build_graph

        graph = build_graph(root)
        graph.metadata["file_fingerprints"] = _repo_file_fingerprints(root)
        if current_git is not None:
            _confirm_git_snapshot(root, current_git)
            graph.metadata["git"] = current_git
        write_graph(graph, database)
        return {
            "status": "indexed_fresh",
            "changed_files": len(graph.metadata["file_fingerprints"]),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    metadata, _, _ = _parse_snapshot_file(database)
    saved_git = metadata.get("git")
    current_fp = _repo_file_fingerprints(root)
    saved_fp = metadata.get("file_fingerprints")

    same_head = (
        isinstance(saved_git, dict)
        and isinstance(current_git, dict)
        and saved_git.get("commit") == current_git.get("commit")
    )
    if same_head and saved_git == current_git and saved_fp == current_fp:
        return {
            "status": "up_to_date",
            "changed_files": 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    changed_paths = sorted(
        set(current_fp) ^ set(saved_fp or {})
        | {k for k, v in current_fp.items() if isinstance(saved_fp, dict) and saved_fp.get(k) != v}
    )
    manifests_changed = any(
        Path(p).name in _MANIFEST_FILENAMES
        or (Path(p).name.startswith("requirements") and Path(p).name.endswith(".txt"))
        for p in changed_paths
    )

    previous = read_graph(database)
    from .advanced import enrich_source_graph
    from .commits import add_commit_history
    from .history import add_cochange_edges, scan_git_window
    from .indexer import index_repository
    from .supplychain import enrich_packages

    preloaded_sources: dict[str, str] = {}
    graph = index_repository(root, _out_sources=preloaded_sources)
    graph.metadata.update(
        {
            "repository": root.name,
            "blastradius_version": __version__,
            "pipeline_version": 2,
            "file_fingerprints": current_fp,
        }
    )
    if current_git:
        graph.metadata["git"] = current_git
    enrich_source_graph(graph, root, _preloaded_sources=preloaded_sources)
    enrich_packages(graph, root, _preloaded_sources=preloaded_sources)
    # Carry over Symbol embeddings for unchanged (file, name, signature)
    prev_vectors: dict[tuple[str, str, str], list[float]] = {}
    for node in previous.nodes.values():
        if node.label == "Symbol" and isinstance(node.properties.get("embedding"), list):
            key = (
                str(node.properties.get("file", "")),
                str(node.properties.get("name", "")),
                str(node.properties.get("signature", "")),
            )
            prev_vectors[key] = node.properties["embedding"]
    carried_vectors = 0
    for node in graph.nodes.values():
        if node.label == "Symbol":
            key = (
                str(node.properties.get("file", "")),
                str(node.properties.get("name", "")),
                str(node.properties.get("signature", "")),
            )
            if key in prev_vectors:
                node.properties["embedding"] = prev_vectors[key]
                carried_vectors += 1
    if "embedding" in previous.metadata and carried_vectors > 0:
        graph.metadata["embedding"] = {
            **previous.metadata["embedding"],
            "symbols": carried_vectors,
        }

    # Carry over Commit / Author / CO_CHANGED_WITH when HEAD is unchanged
    if same_head:
        for node in previous.nodes.values():
            if node.label in {"Commit", "Author"}:
                graph.nodes[node.id] = node
        for edge in previous.edges:
            if edge.type in {"TOUCHED", "AUTHORED", "CO_CHANGED_WITH"}:
                if edge.source in graph.nodes and edge.target in graph.nodes:
                    graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
        for key in ("cochange", "commits"):
            if key in previous.metadata:
                graph.metadata[key] = previous.metadata[key]
    else:
        git_win = scan_git_window(root, max_commits=200)
        add_cochange_edges(graph, root, max_commits=200, _preloaded_window=git_win)
        add_commit_history(graph, root, max_commits=200, _preloaded_window=git_win)
    # Carry over OSV Vulnerability nodes & AFFECTS edges if lockfiles did not change
    if not manifests_changed and "osv" in previous.metadata:
        for node in previous.nodes.values():
            if node.label == "Vulnerability":
                graph.nodes[node.id] = node
        for node in previous.nodes.values():
            if node.label == "Package" and node.id in graph.nodes:
                if "osv_status" in node.properties:
                    graph.nodes[node.id].properties["osv_status"] = node.properties["osv_status"]
        for edge in previous.edges:
            if edge.type == "AFFECTS" and edge.source in graph.nodes and edge.target in graph.nodes:
                graph.add_edge(edge.source, edge.type, edge.target, **edge.properties)
        graph.metadata["osv"] = previous.metadata["osv"]

    if current_git is not None:
        _confirm_git_snapshot(root, current_git)
    write_graph(graph, database)
    return {
        "status": "synced",
        "changed_files": len(changed_paths),
        "carried_vectors": carried_vectors,
        "reused_history": same_head,
        "reused_osv": bool(not manifests_changed and "osv" in previous.metadata),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _parse_snapshot_file(database: Path) -> tuple[dict, list[str], float]:
    with relate.connect(str(database), read_only=True) as conn:
        return _parse_snapshot(conn)


def install_agent_skill(repository: Path, *, target: str = "claude") -> list[Path]:
    """Install the BlastRadius SKILL.md routing guide into a repository's agent skill folder."""
    root = Path(repository).resolve()
    if not root.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")
    skill_src = Path(__file__).resolve().parents[2] / "skills" / "blast-radius" / "SKILL.md"
    content = (
        skill_src.read_text(encoding="utf-8") if skill_src.is_file() else DEFAULT_SKILL_MARKDOWN
    )
    destinations: dict[str, Path] = {
        "claude": root / ".claude" / "skills" / "blast-radius" / "SKILL.md",
        "cursor": root / ".cursor" / "rules" / "blast-radius.mdc",
        "agents": root / ".agents" / "skills" / "blast-radius" / "SKILL.md",
    }
    if target == "all":
        chosen = list(destinations.values())
    elif target in destinations:
        chosen = [destinations[target]]
    else:
        raise ValueError("target must be one of: claude, cursor, agents, all")
    written: list[Path] = []
    for dest in chosen:
        validate_output_path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written.append(dest)
    return written
