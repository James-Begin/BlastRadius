"""Counterfactual diff check that runs inside a Relate transaction and always
rolls back.

The check forks the store into scratch space, snapshots baseline route, contract,
env, and CVE queries, replays the changed or proposed files inside an uncommitted
transaction, runs the queries again, and rolls back.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import relate

from .advanced import enrich_source_graph
from .graph import Graph, Node, _edge_identity
from .indexer import _canonical_route_path, _is_dotenv, index_repository
from .queries import _is_test
from .store import _parse_snapshot
from .supplychain import enrich_packages, triage_cves

ORPHAN_ROUTE_CYPHER = (
    "MATCH (caller:Entity)-[cr:CALLS_ROUTE]->(ep:Endpoint) "
    "WHERE NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(ep) } "
    "OPTIONAL MATCH (owner:File)-[:DECLARES]->(caller) "
    "RETURN caller.id AS caller_id, labels(caller) AS clabels, "
    "coalesce(owner.path, caller.path) AS caller_file, "
    "caller.name AS caller_name, cr.line AS caller_line, "
    "ep.id AS ep_id, ep.name AS ep_name"
)

_SENSITIVE_ENV_RE = re.compile(
    r"(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|PRIVATE|CREDENTIAL|AUTH|DSN|DATABASE_URL|NEO4J|OPENAI|ANTHROPIC|AWS_)",
    re.I,
)


def _git_base(repository: Path, base: str) -> str:
    from .cli import _git

    top = Path(os.fsdecode(_git(repository, "rev-parse", "--show-toplevel")).removesuffix("\n"))
    if top.resolve() != repository:
        raise ValueError("Working-tree checks must run at the Git repository root")
    return (
        _git(repository, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}")
        .decode()
        .strip()
    )


def _git_changed_paths(repository: Path, base_sha: str) -> list[str]:
    from .cli import _git

    tracked = _git(
        repository, "diff", "--name-only", "--no-renames", "--no-ext-diff", "-z", base_sha, "--"
    )
    untracked = _git(repository, "ls-files", "--others", "--exclude-standard", "-z")
    return sorted({os.fsdecode(path) for path in (tracked + untracked).split(b"\0") if path})


def _verify_git_baseline(metadata: dict[str, Any], base_sha: str) -> None:
    indexed = metadata.get("git")
    if (
        not isinstance(indexed, dict)
        or indexed.get("commit") != base_sha
        or indexed.get("indexed_subdirectory") != ""
        or indexed.get("clean") is not True
    ):
        raise ValueError(
            "The saved index is not a verified clean snapshot of the requested Git base "
            f"{base_sha[:12]}. Run `blast-radius index` at that clean revision before editing."
        )


def _materialize_workspace(
    repository: Path, overlay_files: dict[str, str | None] | None
) -> tuple[Path, tempfile.TemporaryDirectory[str] | None, list[str]]:
    if not overlay_files:
        return repository, None, []
    tmp = tempfile.TemporaryDirectory(prefix="blastradius-overlay-")
    work = Path(tmp.name) / "repo"

    def _ignore(dirpath: str, names: list[str]) -> set[str]:
        return {
            n
            for n in names
            if n
            in {
                ".git",
                ".blastradius",
                ".venv",
                "venv",
                "node_modules",
                "__pycache__",
                ".pytest_cache",
                ".ruff_cache",
                "dist",
                "build",
            }
        }

    shutil.copytree(repository, work, symlinks=True, ignore_dangling_symlinks=True, ignore=_ignore)
    normalized_paths: list[str] = []
    for raw_rel, content in sorted(overlay_files.items()):
        rel = raw_rel.strip().replace("\\", "/").lstrip("./")
        if not rel or Path(rel).is_absolute() or ".." in Path(rel).parts:
            tmp.cleanup()
            raise ValueError(f"Invalid overlay file path: {raw_rel!r}")
        normalized_paths.append(rel)
        target = work / rel
        if content is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    return work, tmp, normalized_paths


def _query_cve_snapshot(
    conn: Any, metadata: dict[str, Any], warnings: list[str]
) -> tuple[dict, float]:
    elapsed = 0.0

    def fetch(stmt: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        nonlocal elapsed
        cur = conn.execute(stmt, params or {})
        rows = [r.to_dict() for r in cur.fetchall()]
        elapsed += cur.consume().elapsed_ms
        return rows

    advisory_rows = fetch(
        "MATCH (v:Vulnerability)-[a:AFFECTS]->(pkg:Package) "
        "RETURN v.id AS vid, properties(v) AS vprops, pkg.id AS pid, "
        "properties(pkg) AS pprops, properties(a) AS aprops ORDER BY v.id, pkg.id"
    )
    g = Graph(metadata=metadata, warnings=warnings)
    if advisory_rows:
        edge_rows = fetch(
            "MATCH (s:Entity)"
            "-[r:DEPENDS_ON|IMPORTS|IMPORTS_PKG|EXPOSES_ROUTE|DECLARES]->(t:Entity) "
            "RETURN s.id AS source, labels(s) AS slabels, type(r) AS type, "
            "properties(r) AS props, t.id AS target, labels(t) AS tlabels"
        )
        for row in advisory_rows:
            vp = dict(row["vprops"])
            vp.pop("id", None)
            pp = dict(row["pprops"])
            pp.pop("id", None)
            g.nodes[row["vid"]] = Node(row["vid"], "Vulnerability", vp)
            g.nodes[row["pid"]] = Node(row["pid"], "Package", pp)
            g.add_edge(row["vid"], "AFFECTS", row["pid"], **dict(row["aprops"]))
        for row in edge_rows:
            sl = next((x for x in row["slabels"] if x != "Entity"), None)
            tl = next((x for x in row["tlabels"] if x != "Entity"), None)
            if not sl or not tl:
                continue
            if row["source"] not in g.nodes:
                sp = {"path": row["source"].removeprefix("File:")} if sl == "File" else {}
                g.nodes[row["source"]] = Node(row["source"], sl, sp)
            if row["target"] not in g.nodes:
                tp = {"path": row["target"].removeprefix("File:")} if tl == "File" else {}
                g.nodes[row["target"]] = Node(row["target"], tl, tp)
            g.add_edge(row["source"], row["type"], row["target"], **dict(row["props"]))
    return triage_cves(g), elapsed


def _canonical_route_name(ep_id: str, ep_name: str | None) -> str:
    if isinstance(ep_name, str) and ep_name:
        return ep_name
    raw = ep_id.removeprefix("Endpoint:")
    # Strip optional service scope prefix (`compose.yml:service:POST /path`)
    for verb in ("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "OPTIONS ", "HEAD "):
        idx = raw.find(verb)
        if idx >= 0:
            return raw[idx:]
    return raw


def _canonical_route_key(route_name: str) -> str:
    verb, sep, path = route_name.partition(" ")
    if not sep:
        return route_name
    return f"{verb} {_canonical_route_path(path)}"


def _pick_replacement_route(
    old_route: str,
    hline: int | None,
    added_routes: list[str],
    post_h_map: dict[str, int | None],
) -> tuple[str | None, int | None]:
    if not added_routes:
        return None, None
    if len(added_routes) == 1:
        pick = added_routes[0]
        return pick, post_h_map.get(pick)
    old_verb, _, old_path = old_route.partition(" ")
    same_verb = [ar for ar in added_routes if ar.startswith(old_verb + " ")]
    if len(same_verb) == 1:
        pick = same_verb[0]
        return pick, post_h_map.get(pick)
    if old_path:
        if len(same_verb) > 1:
            suffix_hits = [ar for ar in same_verb if ar.partition(" ")[2].endswith(old_path)]
            if len(suffix_hits) == 1:
                pick = suffix_hits[0]
                return pick, post_h_map.get(pick)
            strip_hits = [ar for ar in same_verb if old_path.endswith(ar.partition(" ")[2])]
            if len(strip_hits) == 1:
                pick = strip_hits[0]
                return pick, post_h_map.get(pick)
            if hline is not None:
                near = [
                    ar
                    for ar in same_verb
                    if isinstance(post_h_map.get(ar), int) and abs(post_h_map[ar] - hline) <= 3
                ]
                if len(near) == 1:
                    pick = near[0]
                    return pick, post_h_map.get(pick)
        same_path = [ar for ar in added_routes if ar.partition(" ")[2] == old_path]
        if len(same_path) == 1:
            pick = same_path[0]
            return pick, post_h_map.get(pick)
    return None, None


def _pair_orphan_group(
    pre_list: list[dict[str, Any]],
    post_list: list[dict[str, Any]],
    unmatched_pre: list[int],
    unmatched_post: list[int],
    predicate,
) -> None:
    remaining_pre: list[int] = []
    for pi in unmatched_pre:
        pitem = pre_list[pi]
        pline = pitem.get("caller_line") or 0
        cands = [qi for qi in unmatched_post if predicate(pitem, post_list[qi])]
        if cands:
            best = min(
                cands,
                key=lambda qi: (
                    abs((post_list[qi].get("caller_line") or 0) - pline),
                    post_list[qi].get("caller_line") or 0,
                ),
            )
            unmatched_post.remove(best)
        else:
            remaining_pre.append(pi)
    unmatched_pre[:] = remaining_pre


def _new_orphan_items(
    pre_items: list[dict[str, Any]],
    post_items: list[dict[str, Any]],
    group_key,
) -> list[dict[str, Any]]:
    """Return only genuinely new orphan calls, ignoring line-number shifts of existing ones."""
    pre_groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    post_groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for item in pre_items:
        pre_groups[group_key(item)].append(item)
    for item in post_items:
        post_groups[group_key(item)].append(item)

    new_items: list[dict[str, Any]] = []
    for gkey in sorted(post_groups):
        post_list = sorted(
            post_groups[gkey],
            key=lambda x: (x.get("caller_line") or 0, x.get("caller_symbol") or ""),
        )
        pre_list = list(pre_groups.get(gkey, ()))
        if len(post_list) <= len(pre_list):
            continue
        unmatched_post = list(range(len(post_list)))
        unmatched_pre = list(range(len(pre_list)))
        _pair_orphan_group(
            pre_list,
            post_list,
            unmatched_pre,
            unmatched_post,
            lambda a, b: (
                a.get("caller_symbol") == b.get("caller_symbol")
                and a.get("caller_line") == b.get("caller_line")
            ),
        )
        _pair_orphan_group(
            pre_list,
            post_list,
            unmatched_pre,
            unmatched_post,
            lambda a, b: (
                a.get("caller_symbol") is not None
                and a.get("caller_symbol") == b.get("caller_symbol")
            ),
        )
        _pair_orphan_group(pre_list, post_list, unmatched_pre, unmatched_post, lambda _a, _b: True)
        new_items.extend(post_list[qi] for qi in unmatched_post)
    return new_items


def _boundary_snapshot(conn: Any) -> tuple[dict[str, Any], float]:
    elapsed = 0.0

    def fetch(stmt: str) -> list[dict[str, Any]]:
        nonlocal elapsed
        cur = conn.execute(stmt)
        rows = [r.to_dict() for r in cur.fetchall()]
        elapsed += cur.consume().elapsed_ms
        return rows

    exposer_rows = fetch(
        "MATCH (h:File)-[hr:EXPOSES_ROUTE]->(ep:Endpoint) "
        "RETURN h.path AS file, hr.line AS line, ep.id AS ep_id, ep.name AS ep_name"
    )
    exposers_by_route: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    exposers_by_canonical: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    routes_by_handler: dict[str, dict[str, int | None]] = defaultdict(dict)
    for r in exposer_rows:
        fpath = r.get("file")
        if not isinstance(fpath, str) or not fpath:
            continue
        rname = _canonical_route_name(str(r.get("ep_id") or ""), r.get("ep_name"))
        canon_rname = _canonical_route_key(rname)
        ln = int(r["line"]) if isinstance(r.get("line"), int) else None
        pair = (fpath, ln)
        if pair not in exposers_by_route[rname]:
            exposers_by_route[rname].append(pair)
        if pair not in exposers_by_canonical[canon_rname]:
            exposers_by_canonical[canon_rname].append(pair)
        routes_by_handler[fpath].setdefault(rname, ln)

    orphan_route_rows = fetch(ORPHAN_ROUTE_CYPHER)
    # Deduplicate File + Symbol and unscoped + service-scoped Endpoint findings by
    # (caller_file, caller_line_or_0, canonical_route_name)
    orphan_routes: dict[tuple[str, int, str], dict[str, Any]] = {}
    for r in orphan_route_rows:
        cfile = r.get("caller_file")
        if not isinstance(cfile, str) or not cfile:
            raw_cid = str(r.get("caller_id") or "")
            cfile = raw_cid.removeprefix("File:")
        cline = int(r["caller_line"]) if isinstance(r.get("caller_line"), int) else 0
        rname = _canonical_route_name(str(r.get("ep_id") or ""), r.get("ep_name"))
        # If ANY endpoint variant with this exact or canonical route still has an exposer, skip
        if exposers_by_route.get(rname) or exposers_by_canonical.get(_canonical_route_key(rname)):
            continue
        key = (cfile, cline, rname)
        entry = orphan_routes.setdefault(
            key,
            {
                "caller_file": cfile,
                "caller_line": cline or None,
                "caller_symbol": None,
                "route": rname,
            },
        )
        clabels = r.get("clabels") or []
        if "Symbol" in clabels and isinstance(r.get("caller_name"), str):
            entry["caller_symbol"] = r["caller_name"]

    declarer_rows = fetch(
        "MATCH (d:File)-[dr:DECLARES_CONTRACT]->(c:Contract) "
        "RETURN d.path AS file, dr.line AS line, c.id AS cid, c.name AS cname"
    )
    declarers_by_contract: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    for r in declarer_rows:
        fpath = r.get("file")
        cid = str(r.get("cid") or "")
        if isinstance(fpath, str) and fpath and cid:
            ln = int(r["line"]) if isinstance(r.get("line"), int) else None
            pair = (fpath, ln)
            if pair not in declarers_by_contract[cid]:
                declarers_by_contract[cid].append(pair)

    orphan_contract_rows = fetch(
        "MATCH (caller:Entity)-[rel:READS_CONTRACT|WRITES_CONTRACT]->(c:Contract) "
        "WHERE NOT EXISTS { MATCH (:Entity)-[:DECLARES_CONTRACT]->(c) } "
        "OPTIONAL MATCH (owner:File)-[:DECLARES]->(caller) "
        "RETURN caller.id AS caller_id, labels(caller) AS clabels, "
        "coalesce(owner.path, caller.path) AS caller_file, caller.name AS caller_name, "
        "rel.line AS caller_line, type(rel) AS rel, c.id AS contract, c.name AS cname"
    )
    orphan_contracts: dict[tuple[str, int, str, str], dict[str, Any]] = {}
    for r in orphan_contract_rows:
        cfile = r.get("caller_file")
        if not isinstance(cfile, str) or not cfile:
            cfile = str(r.get("caller_id") or "").removeprefix("File:")
        cline = int(r["caller_line"]) if isinstance(r.get("caller_line"), int) else 0
        rel_t = str(r.get("rel") or "READS_CONTRACT")
        cid = str(r.get("contract") or "")
        key = (cfile, cline, rel_t, cid)
        entry = orphan_contracts.setdefault(
            key,
            {
                "caller_file": cfile,
                "caller_line": cline or None,
                "caller_symbol": None,
                "relation": rel_t,
                "contract": cid,
                "contract_name": r.get("cname") or cid.removeprefix("Contract:"),
            },
        )
        if "Symbol" in (r.get("clabels") or []) and isinstance(r.get("caller_name"), str):
            entry["caller_symbol"] = r["caller_name"]

    undeclared_envs: dict[tuple[str, str], int | None] = {}
    for r in fetch(
        "MATCH (f:File)-[er:READS_ENV]->(e:EnvVar) "
        "WHERE e.service IS NULL AND coalesce(er.has_default, false) = false "
        "AND NOT EXISTS { MATCH (:Entity)-[:DECLARES_ENV]->(e) } "
        "RETURN f.path AS file, er.line AS line, e.name AS env_name"
    ):
        if isinstance(r.get("file"), str) and isinstance(r.get("env_name"), str):
            ln = int(r["line"]) if isinstance(r.get("line"), int) else None
            undeclared_envs.setdefault((r["file"], r["env_name"]), ln)

    missing_service_envs: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in fetch(
        "MATCH (f:File)-[er:READS_ENV]->(e:EnvVar) "
        "WHERE e.service IS NOT NULL AND coalesce(er.has_default, false) = false "
        "AND NOT EXISTS { MATCH (:Entity)-[:DECLARES_ENV]->(e) } "
        "MATCH (svc:Service {id: e.service}) "
        "WHERE EXISTS { MATCH (svc)-[:DECLARES_ENV]->(:EnvVar) } "
        "RETURN f.path AS file, er.line AS line, e.name AS env_name, "
        "svc.name AS service_name, svc.compose_file AS compose_file"
    ):
        fpath = r.get("file")
        ename = r.get("env_name")
        sname = r.get("service_name")
        cfile = r.get("compose_file")
        if (
            isinstance(fpath, str)
            and isinstance(ename, str)
            and isinstance(sname, str)
            and isinstance(cfile, str)
        ):
            ln = int(r["line"]) if isinstance(r.get("line"), int) else None
            entry = missing_service_envs.setdefault(
                (fpath, sname, ename), {"line": ln, "compose_files": []}
            )
            if ln is not None and (entry["line"] is None or ln < entry["line"]):
                entry["line"] = ln
            if cfile not in entry["compose_files"]:
                entry["compose_files"].append(cfile)
    primary_compose = {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}
    for entry in missing_service_envs.values():
        entry["compose_files"].sort(key=lambda cf: (0 if cf in primary_compose else 1, cf))

    return (
        {
            "exposers_by_route": exposers_by_route,
            "exposers_by_canonical": exposers_by_canonical,
            "routes_by_handler": routes_by_handler,
            "orphan_routes": orphan_routes,
            "declarers_by_contract": declarers_by_contract,
            "orphan_contracts": orphan_contracts,
            "undeclared_envs": undeclared_envs,
            "missing_service_envs": missing_service_envs,
        },
        elapsed,
    )


def transactional_diff(
    database: Path,
    repository: Path,
    *,
    base: str = "HEAD",
    overlay_files: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Evaluate working-tree or counterfactual edits inside a rolled-back Relate transaction."""
    t0 = time.perf_counter()
    database = Path(database).resolve()
    repository = Path(repository).resolve()
    if not database.is_file():
        raise ValueError(f"BlastRadius store does not exist: {database}")
    if not repository.is_dir():
        raise ValueError(f"Repository directory does not exist: {repository}")
    base_sha = _git_base(repository, base) if overlay_files is None else None

    store_sha_before = hashlib.sha256(database.read_bytes()).hexdigest()
    work_root, overlay_tmp, overlay_paths = _materialize_workspace(repository, overlay_files)
    scratch_dir = tempfile.mkdtemp(prefix="blastradius-tx-")
    os.chmod(scratch_dir, 0o700)
    scratch_db = Path(scratch_dir) / "tx_fork.rl"

    try:
        changed_paths = _git_changed_paths(repository, base_sha) if base_sha else overlay_paths
        shutil.copyfile(database, scratch_db)
        engine_ms = 0.0

        with relate.connect(str(scratch_db), read_only=False) as conn:
            metadata, warnings, meta_ms = _parse_snapshot(conn)
            if base_sha:
                _verify_git_baseline(metadata, base_sha)
            engine_ms += meta_ms

            def exec_cypher(
                stmt: str, params: dict[str, Any] | None = None
            ) -> list[dict[str, Any]]:
                nonlocal engine_ms
                cur = conn.execute(stmt, params or {})
                rows = [r.to_dict() for r in cur.fetchall()]
                engine_ms += cur.consume().elapsed_ms
                return rows

            pre_counts = exec_cypher(
                "MATCH (n:Entity) WITH count(n) AS nodes "
                "OPTIONAL MATCH (:Entity)-[r]->(:Entity) "
                "RETURN nodes, count(r) AS edges"
            )[0]
            pre_nodes, pre_edges = int(pre_counts["nodes"]), int(pre_counts["edges"])

            pre_cves, cve_pre_ms = _query_cve_snapshot(conn, metadata, warnings)
            engine_ms += cve_pre_ms
            pre_snap, inv_pre_ms = _boundary_snapshot(conn)
            engine_ms += inv_pre_ms

            if not changed_paths:
                store_sha_after = hashlib.sha256(database.read_bytes()).hexdigest()
                if store_sha_before != store_sha_after:
                    raise ValueError(
                        "The source graph changed during the check; rerun on a stable index"
                    )
                return {
                    "verdict": "CLEAN",
                    "changed_files": [],
                    "transaction": {
                        "mode": "relate_autocommit_false_rollback",
                        "pre_nodes": pre_nodes,
                        "pre_edges": pre_edges,
                        "tx_nodes": pre_nodes,
                        "tx_edges": pre_edges,
                        "post_rollback_nodes": pre_nodes,
                        "post_rollback_edges": pre_edges,
                        "rollback_verified": True,
                        "source_store_sha256": store_sha_before,
                        "source_store_unchanged": store_sha_before == store_sha_after,
                    },
                    "new_cve_exposures": [],
                    "broken_boundaries": [],
                    "missing_co_changes": [],
                    "affected_callers": [],
                    "suggested_tests": [],
                    "engine_elapsed_ms": round(engine_ms, 4),
                    "wall_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }

            fresh_sources: dict[str, str] = {}
            fresh_graph = index_repository(work_root, _out_sources=fresh_sources)
            enrich_source_graph(fresh_graph, work_root, _preloaded_sources=fresh_sources)
            enrich_packages(fresh_graph, work_root, _preloaded_sources=fresh_sources)

            changed_set = set(changed_paths)
            changed_file_ids = {f"File:{p}" for p in changed_paths}

            # Find unmodified files within 2 import hops of changed files whose
            # effective CALLS_ROUTE / EXPOSES_ROUTE targets changed (e.g. edited
            # exported URL constants or edited router-mount prefixes).
            fwd_imp: dict[str, set[str]] = defaultdict(set)
            rev_imp: dict[str, set[str]] = defaultdict(set)
            for edge in fresh_graph.edges:
                if (
                    edge.type == "IMPORTS"
                    and edge.source.startswith("File:")
                    and edge.target.startswith("File:")
                ):
                    sf = edge.source.removeprefix("File:")
                    tf = edge.target.removeprefix("File:")
                    fwd_imp[sf].add(tf)
                    rev_imp[tf].add(sf)
            for r in exec_cypher(
                "MATCH (a:File)-[:IMPORTS]->(b:File) "
                "WHERE a.path IN $paths OR b.path IN $paths "
                "RETURN a.path AS sf, b.path AS tf",
                {"paths": changed_paths},
            ):
                if isinstance(r.get("sf"), str) and isinstance(r.get("tf"), str):
                    fwd_imp[r["sf"]].add(r["tf"])
                    rev_imp[r["tf"]].add(r["sf"])
            hop1_importers = {u for p in changed_set for u in rev_imp.get(p, ())}
            hop2_importers = {u for p in hop1_importers for u in rev_imp.get(p, ())}
            hop1_imported = {v for p in changed_set for v in fwd_imp.get(p, ())}
            hop2_imported = {v for p in hop1_imported for v in fwd_imp.get(p, ())}
            transitive_cands = sorted(
                (hop1_importers | hop2_importers | hop1_imported | hop2_imported) - changed_set
            )
            route_refresh_set: set[str] = set()
            if transitive_cands:
                base_routes: dict[str, set[tuple[str, str]]] = defaultdict(set)
                for r in exec_cypher(
                    "MATCH (f:File)-[r:CALLS_ROUTE|EXPOSES_ROUTE]->(ep:Endpoint) "
                    "WHERE f.path IN $paths "
                    "RETURN f.path AS fp, type(r) AS rel, ep.id AS eid",
                    {"paths": transitive_cands},
                ):
                    if isinstance(r.get("fp"), str):
                        base_routes[r["fp"]].add((str(r["rel"]), str(r["eid"])))
                cand_set = set(transitive_cands)
                fresh_routes: dict[str, set[tuple[str, str]]] = defaultdict(set)
                for edge in fresh_graph.edges:
                    if edge.type in {"CALLS_ROUTE", "EXPOSES_ROUTE"} and edge.source.startswith(
                        "File:"
                    ):
                        sf = edge.source.removeprefix("File:")
                        if sf in cand_set:
                            fresh_routes[sf].add((edge.type, edge.target))
                for fp in transitive_cands:
                    if base_routes.get(fp, set()) != fresh_routes.get(fp, set()):
                        route_refresh_set.add(fp)
            route_refresh_paths = sorted(route_refresh_set)
            route_refresh_file_ids = {f"File:{p}" for p in route_refresh_set}

            conn.autocommit = False
            try:
                exec_cypher(
                    "MATCH (f:File) WHERE f.path IN $paths "
                    "OPTIONAL MATCH (f)-[:DECLARES]->(s:Symbol) "
                    "DETACH DELETE s, f",
                    {"paths": changed_paths},
                )
                exec_cypher(
                    "MATCH (a:File)-[r:IMPORTS|DEPENDS_ON|CALLS_ROUTE|EXPOSES_ROUTE|"
                    "READS_ENV|DECLARES_ENV|READS_CONTRACT|WRITES_CONTRACT|"
                    "DECLARES_CONTRACT|IMPORTS_PKG]->(b:Entity) "
                    "WHERE a.path IN $paths OR (b:File AND b.path IN $paths) "
                    "DELETE r",
                    {"paths": changed_paths},
                )
                exec_cypher(
                    "MATCH (s:Service)-[r:DECLARES_ENV]->(e:EnvVar) "
                    "WHERE s.compose_file IN $paths "
                    "DELETE r",
                    {"paths": changed_paths},
                )
                if route_refresh_paths:
                    exec_cypher(
                        "MATCH (f:File)-[r:CALLS_ROUTE|EXPOSES_ROUTE]->(:Endpoint) "
                        "WHERE f.path IN $paths DELETE r",
                        {"paths": route_refresh_paths},
                    )
                    exec_cypher(
                        "MATCH (f:File)-[:DECLARES]->(s:Symbol)"
                        "-[r:CALLS_ROUTE|EXPOSES_ROUTE]->(:Endpoint) "
                        "WHERE f.path IN $paths DELETE r",
                        {"paths": route_refresh_paths},
                    )
                store_pkgs = {
                    (
                        r["p"].get("ecosystem", ""),
                        str(r["p"].get("name", "")).lower(),
                        r["p"].get("version", ""),
                    ): r["id"]
                    for r in exec_cypher("MATCH (p:Package) RETURN p.id AS id, properties(p) AS p")
                }

                def _map_target(tid: str) -> str:
                    tnode = fresh_graph.nodes.get(tid)
                    if tnode and tnode.label == "Package":
                        key = (
                            tnode.properties.get("ecosystem", ""),
                            str(tnode.properties.get("name", "")).lower(),
                            tnode.properties.get("version", ""),
                        )
                        return store_pkgs.get(key, tid)
                    return tid

                touched_node_ids: set[str] = set()
                upsert_by_label: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for nid, node in fresh_graph.nodes.items():
                    if node.label == "File" and node.properties.get("path") in changed_set:
                        upsert_by_label[node.label].append(
                            {"id": nid, "properties": node.properties}
                        )
                        touched_node_ids.add(nid)
                    elif node.label == "Symbol" and node.properties.get("file") in changed_set:
                        upsert_by_label[node.label].append(
                            {"id": nid, "properties": node.properties}
                        )
                        touched_node_ids.add(nid)
                    elif (
                        node.label == "Service"
                        and node.properties.get("compose_file") in changed_set
                    ):
                        upsert_by_label[node.label].append(
                            {"id": nid, "properties": node.properties}
                        )
                        touched_node_ids.add(nid)

                compose_or_env_changed = any(
                    _is_dotenv(p) or "compose" in Path(p).name.lower() for p in changed_set
                )
                edges_by_rel: dict[str, list[dict[str, Any]]] = defaultdict(list)
                referenced_node_ids: set[str] = set()
                seen_e: set[tuple] = set()
                for edge in fresh_graph.edges:
                    if edge.type in {
                        "AFFECTS",
                        "DECLARES_PACKAGE",
                        "TOUCHED",
                        "AUTHORED",
                        "CO_CHANGED_WITH",
                    }:
                        continue
                    src_node = fresh_graph.nodes.get(edge.source)
                    dst_node = fresh_graph.nodes.get(edge.target)
                    src_in = (
                        edge.source in changed_file_ids
                        or edge.source in touched_node_ids
                        or (
                            src_node is not None
                            and (
                                src_node.properties.get("file") in changed_set
                                or src_node.properties.get("compose_file") in changed_set
                            )
                        )
                    )
                    dst_in = (
                        edge.target in changed_file_ids
                        or edge.target in touched_node_ids
                        or (dst_node is not None and dst_node.properties.get("file") in changed_set)
                    )
                    route_refresh_hit = (
                        bool(route_refresh_set)
                        and edge.type in {"CALLS_ROUTE", "EXPOSES_ROUTE"}
                        and (
                            edge.source in route_refresh_file_ids
                            or (
                                src_node is not None
                                and src_node.properties.get("file") in route_refresh_set
                            )
                        )
                    )
                    if not (
                        src_in
                        or dst_in
                        or route_refresh_hit
                        or (compose_or_env_changed and edge.type == "OWNS_FILE")
                    ):
                        continue
                    mapped_target = _map_target(edge.target)
                    ek = _edge_identity(edge.source, edge.type, mapped_target, edge.properties)
                    if ek in seen_e:
                        continue
                    seen_e.add(ek)
                    referenced_node_ids.add(edge.source)
                    referenced_node_ids.add(mapped_target)
                    edges_by_rel[edge.type].append(
                        {
                            "source": edge.source,
                            "target": mapped_target,
                            "properties": edge.properties,
                        }
                    )

                for nid in sorted(referenced_node_ids - touched_node_ids):
                    node = fresh_graph.nodes.get(nid)
                    if node is not None and node.label in {
                        "Endpoint",
                        "Contract",
                        "EnvVar",
                        "Service",
                    }:
                        upsert_by_label[node.label].append(
                            {"id": nid, "properties": node.properties}
                        )

                for label, rows in sorted(upsert_by_label.items()):
                    if rows:
                        exec_cypher(
                            f"UNWIND $rows AS row MERGE (n:Entity:{label} {{id: row.id}}) "
                            "SET n += row.properties SET n.id = row.id",
                            {"rows": rows},
                        )
                for rel_type, erows in sorted(edges_by_rel.items()):
                    if erows:
                        exec_cypher(
                            "UNWIND $edges AS edge "
                            "MATCH (s:Entity {id: edge.source}), (t:Entity {id: edge.target}) "
                            f"MERGE (s)-[r:{rel_type}]->(t) SET r += edge.properties",
                            {"edges": erows},
                        )

                tx_counts = exec_cypher(
                    "MATCH (n:Entity) WITH count(n) AS nodes "
                    "OPTIONAL MATCH (:Entity)-[r]->(:Entity) "
                    "RETURN nodes, count(r) AS edges"
                )[0]
                tx_nodes, tx_edges = int(tx_counts["nodes"]), int(tx_counts["edges"])

                # newly reachable or sink-activated CVEs, plus exposed secret env vars
                post_cves, cve_post_ms = _query_cve_snapshot(conn, metadata, warnings)
                engine_ms += cve_post_ms
                pre_map = {
                    (f["vulnerability_id"], f["package_id"]): f for f in pre_cves["findings"]
                }
                new_cve_exposures: list[dict[str, Any]] = []
                for finding in post_cves["reachable"]:
                    fkey = (finding["vulnerability_id"], finding["package_id"])
                    prev = pre_map.get(fkey)
                    prev_state = prev["state"] if prev else "not_observed"
                    prev_sink = prev.get("sink_status", "not_reached") if prev else "not_reached"
                    prev_matched = set(prev.get("matched_sinks", [])) if prev else set()
                    cur_sink = finding["sink_status"]
                    cur_matched = set(finding["matched_sinks"])

                    became_sink_reachable = cur_sink == "sink_reachable" and (
                        prev_sink != "sink_reachable" or bool(cur_matched - prev_matched)
                    )
                    became_pkg_reachable = cur_sink == "unscoped" and prev_state != "reachable"
                    if not (became_sink_reachable or became_pkg_reachable):
                        continue

                    path_files = [
                        nid for nid in finding["evidence"]["nodes"] if nid.startswith("File:")
                    ]
                    env_rows = exec_cypher(
                        "CALL () { "
                        "  MATCH (f:File)-[:DECLARES_ENV|READS_ENV]->(e:EnvVar) "
                        "  WHERE f.id IN $fids RETURN e.name AS ename "
                        "  UNION "
                        "  MATCH (f:File)<-[:OWNS_FILE]-(svc:Service)-[:OWNS_FILE]->(:File)"
                        "-[:DECLARES_ENV|READS_ENV]->(e:EnvVar) "
                        "  WHERE f.id IN $fids RETURN e.name AS ename "
                        "  UNION "
                        "  MATCH (:File)-[:DECLARES_ENV]->(e:EnvVar) RETURN e.name AS ename "
                        "} RETURN DISTINCT ename LIMIT 120",
                        {"fids": path_files},
                    )
                    raw_envs = {
                        r["ename"]
                        for r in env_rows
                        if isinstance(r.get("ename"), str) and r["ename"]
                    }
                    sensitive_envs = sorted(e for e in raw_envs if _SENSITIVE_ENV_RE.search(e))
                    new_cve_exposures.append(
                        {
                            "kind": (
                                "NEW_SINK_REACHABLE_CVE"
                                if became_sink_reachable
                                else "NEW_PACKAGE_REACHABLE_CVE"
                            ),
                            "cve_id": finding["cve_id"],
                            "advisory_id": finding["advisory_id"],
                            "severity": finding["severity"],
                            "cvss": finding["cvss"],
                            "package": (
                                f"{finding['ecosystem']}:{finding['package']}@{finding['version']}"
                            ),
                            "previous_status": (
                                prev_sink if prev_state == "reachable" else prev_state
                            ),
                            "current_status": cur_sink,
                            "matched_sinks": finding["matched_sinks"],
                            "entrypoint": finding["entrypoint"],
                            "proof_path": finding["evidence"]["nodes"],
                            "fixed_versions": finding["fixed_versions"],
                            "exposed_secret_envs": sensitive_envs[:12],
                            "summary": finding["summary"],
                        }
                    )

                # new orphaned routes, contracts, and env vars
                post_snap, inv_post_ms = _boundary_snapshot(conn)
                engine_ms += inv_post_ms
                broken_boundaries: list[dict[str, Any]] = []

                new_route_items = _new_orphan_items(
                    list(pre_snap["orphan_routes"].values()),
                    list(post_snap["orphan_routes"].values()),
                    lambda item: (item["caller_file"], _canonical_route_key(item["route"])),
                )
                for item in new_route_items:
                    cfile = item["caller_file"]
                    cline = item["caller_line"]
                    csym = item["caller_symbol"]
                    old_route = item["route"]
                    caller_span = f"{cfile}:{cline}" if cline else cfile
                    sym_note = f" ({csym})" if csym else ""

                    prev_handlers = (
                        pre_snap["exposers_by_route"].get(old_route)
                        or pre_snap["exposers_by_canonical"].get(_canonical_route_key(old_route))
                        or []
                    )
                    hfile, hline = prev_handlers[0] if prev_handlers else (None, None)
                    handler_span = (
                        f"{hfile}:{hline}" if hfile and hline else (hfile or "removed handler")
                    )
                    replacement_route: str | None = None
                    replacement_line: int | None = None
                    if hfile:
                        pre_h_routes = set(pre_snap["routes_by_handler"].get(hfile, {}))
                        post_h_map = post_snap["routes_by_handler"].get(hfile, {})
                        added_routes = sorted(set(post_h_map) - pre_h_routes)
                        replacement_route, replacement_line = _pick_replacement_route(
                            old_route, hline, added_routes, post_h_map
                        )
                    if replacement_route and hfile:
                        rep_span = f"{hfile}:{replacement_line}" if replacement_line else hfile
                        detail = (
                            f"{caller_span}{sym_note} calls {old_route}, removed from "
                            f"{handler_span} (now exposes {replacement_route} at {rep_span})."
                        )
                        next_step = f"Update {caller_span} to call {replacement_route}."
                    elif hfile:
                        detail = (
                            f"{caller_span}{sym_note} calls {old_route}, removed from "
                            f"{handler_span} with no remaining handler."
                        )
                        next_step = f"Update or remove the call to {old_route} at {caller_span}."
                    else:
                        detail = (
                            f"{caller_span}{sym_note} calls {old_route}, which has no indexed "
                            "handler."
                        )
                        next_step = f"Update or remove the call to {old_route} at {caller_span}."

                    broken_boundaries.append(
                        {
                            "kind": "ORPHANED_ROUTE",
                            "consumer": f"File:{cfile}",
                            "caller_file": cfile,
                            "caller_line": cline,
                            "caller_symbol": csym,
                            "boundary": f"Endpoint:{old_route}",
                            "old_route": old_route,
                            "handler_file": hfile,
                            "previous_handler_line": hline,
                            "replacement_route": replacement_route,
                            "replacement_handler_line": replacement_line,
                            "next_step": next_step,
                            "detail": detail,
                        }
                    )

                new_contract_items = _new_orphan_items(
                    list(pre_snap["orphan_contracts"].values()),
                    list(post_snap["orphan_contracts"].values()),
                    lambda item: (item["caller_file"], item["relation"], item["contract"]),
                )
                for item in new_contract_items:
                    cfile = item["caller_file"]
                    cline = item["caller_line"]
                    csym = item["caller_symbol"]
                    cid = item["contract"]
                    caller_span = f"{cfile}:{cline}" if cline else cfile
                    sym_note = f" ({csym})" if csym else ""
                    prev_decls = pre_snap["declarers_by_contract"].get(cid, [])
                    dfile, dline = prev_decls[0] if prev_decls else (None, None)
                    decl_span = f"{dfile}:{dline}" if dfile and dline else (dfile or "schema")
                    broken_boundaries.append(
                        {
                            "kind": "ORPHANED_CONTRACT",
                            "consumer": f"File:{cfile}",
                            "caller_file": cfile,
                            "caller_line": cline,
                            "caller_symbol": csym,
                            "boundary": cid,
                            "relation": item["relation"],
                            "declarant_file": dfile,
                            "previous_declarant_line": dline,
                            "detail": (
                                f"{caller_span}{sym_note} ({item['relation']}) references {cid}, "
                                f"whose declaration at {decl_span} was removed."
                            ),
                        }
                    )

                new_env_keys = sorted(
                    set(post_snap["undeclared_envs"]) - set(pre_snap["undeclared_envs"])
                )
                for fpath, env_name in new_env_keys:
                    if fpath in changed_set:
                        eln = post_snap["undeclared_envs"][(fpath, env_name)]
                        espan = f"{fpath}:{eln}" if eln else fpath
                        broken_boundaries.append(
                            {
                                "kind": "UNDECLARED_ENV",
                                "consumer": f"File:{fpath}",
                                "caller_file": fpath,
                                "caller_line": eln,
                                "boundary": f"EnvVar:{env_name}",
                                "detail": (
                                    f"{espan} reads EnvVar:{env_name}, which is not declared "
                                    "in any indexed config or manifest."
                                ),
                            }
                        )

                new_svc_env_keys = sorted(
                    set(post_snap["missing_service_envs"]) - set(pre_snap["missing_service_envs"])
                )
                for fpath, svc_name, env_name in new_svc_env_keys:
                    if (fpath, env_name) in post_snap["undeclared_envs"]:
                        continue
                    info = post_snap["missing_service_envs"][(fpath, svc_name, env_name)]
                    cfiles = info["compose_files"]
                    if fpath not in changed_set and not any(cf in changed_set for cf in cfiles):
                        continue
                    eln = info["line"]
                    espan = f"{fpath}:{eln}" if eln else fpath
                    compose_list = ", ".join(cfiles)
                    broken_boundaries.append(
                        {
                            "kind": "SERVICE_ENV_MISSING",
                            "consumer": f"File:{fpath}",
                            "caller_file": fpath,
                            "caller_line": eln,
                            "service": svc_name,
                            "compose_files": cfiles,
                            "boundary": f"EnvVar:{env_name}",
                            "next_step": (
                                f"Pass {env_name} to service {svc_name} in {cfiles[0]} "
                                f"or provide a default at {espan}."
                            ),
                            "detail": (
                                f"{espan} reads EnvVar:{env_name}, which is not passed to "
                                f"service {svc_name} in {compose_list}."
                            ),
                        }
                    )

                # ghost co-change partners left out of the change
                ghost_rows = exec_cypher(
                    "MATCH (f:File)-[g:CO_CHANGED_WITH]-(partner:File) "
                    "WHERE f.path IN $paths AND NOT partner.path IN $paths "
                    "RETURN f.path AS source, partner.path AS partner, "
                    "g.confidence AS confidence, g.shared_commits AS shared_commits "
                    "ORDER BY g.confidence DESC, g.shared_commits DESC, partner.path ASC LIMIT 15",
                    {"paths": changed_paths},
                )
                seen_partners: set[str] = set()
                missing_co_changes: list[dict[str, Any]] = []
                for gr in ghost_rows:
                    pt = gr["partner"]
                    if isinstance(pt, str) and pt not in seen_partners:
                        seen_partners.add(pt)
                        missing_co_changes.append(
                            {
                                "partner": pt,
                                "triggered_by": gr["source"],
                                "confidence": gr["confidence"],
                                "shared_commits": gr["shared_commits"],
                            }
                        )

                # affected callers and tests inside the transaction (4-hop frontier BFS avoids
                # exponential simple-path enumeration over parallel DEPENDS_ON edges)
                seen_dep_paths = set(changed_paths)
                dep_frontier = list(changed_paths)
                dep_hops: dict[str, int] = {}
                for hop in range(1, 5):
                    if not dep_frontier:
                        break
                    step_rows = exec_cypher(
                        "MATCH (caller:File)-[:DEPENDS_ON]->(seed:File) "
                        "WHERE seed.path IN $frontier RETURN DISTINCT caller.path AS path",
                        {"frontier": dep_frontier},
                    )
                    next_frontier: list[str] = []
                    for r in step_rows:
                        p = r.get("path")
                        if isinstance(p, str) and p not in seen_dep_paths:
                            seen_dep_paths.add(p)
                            dep_hops[p] = hop
                            next_frontier.append(p)
                    dep_frontier = next_frontier
                dep_rows = [
                    {"path": p, "hops": h}
                    for p, h in sorted(dep_hops.items(), key=lambda kv: (kv[1], kv[0]))[:80]
                ]
                affected_callers = [
                    {"path": r["path"], "hops": int(r["hops"])}
                    for r in dep_rows
                    if isinstance(r.get("path"), str) and not _is_test(r["path"])
                ][:25]
                suggested_tests = [
                    r["path"]
                    for r in dep_rows
                    if isinstance(r.get("path"), str) and _is_test(r["path"])
                ]
                for cp in changed_paths:
                    if _is_test(cp) and cp not in suggested_tests:
                        suggested_tests.insert(0, cp)
            finally:
                conn.rollback()

            post_rb = exec_cypher(
                "MATCH (n:Entity) WITH count(n) AS nodes "
                "OPTIONAL MATCH (:Entity)-[r]->(:Entity) "
                "RETURN nodes, count(r) AS edges"
            )[0]
            rb_nodes, rb_edges = int(post_rb["nodes"]), int(post_rb["edges"])

        store_sha_after = hashlib.sha256(database.read_bytes()).hexdigest()
        if (rb_nodes, rb_edges) != (pre_nodes, pre_edges) or store_sha_before != store_sha_after:
            raise ValueError("Rollback or source graph verification failed; no verdict was issued")
        has_blockers = bool(new_cve_exposures or broken_boundaries)
        return {
            "verdict": "ACTION_REQUIRED" if has_blockers else "CLEAN",
            "changed_files": changed_paths,
            "transaction": {
                "mode": "relate_autocommit_false_rollback",
                "pre_nodes": pre_nodes,
                "pre_edges": pre_edges,
                "tx_nodes": tx_nodes,
                "tx_edges": tx_edges,
                "post_rollback_nodes": rb_nodes,
                "post_rollback_edges": rb_edges,
                "rollback_verified": (rb_nodes == pre_nodes and rb_edges == pre_edges),
                "source_store_sha256": store_sha_before,
                "source_store_unchanged": (store_sha_before == store_sha_after),
            },
            "new_cve_exposures": new_cve_exposures,
            "broken_boundaries": broken_boundaries,
            "missing_co_changes": missing_co_changes,
            "affected_callers": affected_callers,
            "suggested_tests": suggested_tests[:15],
            "engine_elapsed_ms": round(engine_ms, 4),
            "wall_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        if overlay_tmp is not None:
            overlay_tmp.cleanup()


def format_transactional_diff_markdown(report: dict[str, Any]) -> str:
    """Format a compact, source-linked finding report for reviewers, CLI, and MCP agents."""
    tx = report["transaction"]
    verdict = report["verdict"]
    verdict_note = (
        "no new findings in the checked scope"
        if verdict == "CLEAN"
        else "broken contract or new exposure"
    )
    lines = [
        f"{verdict} ({verdict_note})",
        (
            f"changed: {', '.join(report['changed_files'][:8]) or 'none'} · "
            f"relate: {report['engine_elapsed_ms']:.2f} ms · "
            f"rollback: {tx['rollback_verified']} · "
            f"baseline sha256 unchanged: {tx['source_store_unchanged']} "
            f"({tx['source_store_sha256'][:12]}…)"
        ),
    ]
    if report["broken_boundaries"]:
        lines.append("")
        for brk in report["broken_boundaries"]:
            if brk["kind"] == "ORPHANED_ROUTE":
                cspan = (
                    f"{brk['caller_file']}:{brk['caller_line']}"
                    if brk.get("caller_line")
                    else brk["caller_file"]
                )
                sym = f" ({brk['caller_symbol']})" if brk.get("caller_symbol") else ""
                hfile = brk.get("handler_file")
                hline = brk.get("previous_handler_line")
                hspan = f"{hfile}:{hline}" if hfile and hline else (hfile or "removed handler")
                lines.append(f"ORPHANED_ROUTE: {brk['old_route']}")
                lines.append(f"  caller:  {cspan}{sym} still calls {brk['old_route']}")
                if brk.get("replacement_route") and hfile:
                    rspan = (
                        f"{hfile}:{brk['replacement_handler_line']}"
                        if brk.get("replacement_handler_line")
                        else hfile
                    )
                    lines.append(
                        f"  handler: {hspan} removed {brk['old_route']} "
                        f"-> now exposes {brk['replacement_route']} at {rspan}"
                    )
                else:
                    lines.append(f"  handler: {hspan} removed {brk['old_route']}")
                if brk.get("next_step"):
                    lines.append(f"  next:    {brk['next_step']}")
            else:
                lines.append(f"{brk['kind']}: {brk['detail']}")
    if report["new_cve_exposures"]:
        lines.append("")
        for exp in report["new_cve_exposures"]:
            sinks_str = (
                f" · matched sinks: {', '.join(exp['matched_sinks'])}"
                if exp["matched_sinks"]
                else ""
            )
            fix_str = f" · fix: {', '.join(exp['fixed_versions'])}" if exp["fixed_versions"] else ""
            lines.append(
                f"{exp['kind']}: {exp['cve_id']} ({exp['severity']}, CVSS {exp['cvss']}) "
                f"on {exp['package']} ({exp['previous_status']} -> {exp['current_status']}) "
                f"via {exp['entrypoint']}{sinks_str}{fix_str}"
            )
            lines.append(f"  path:    {' -> '.join(exp['proof_path'])}")
            if exp["exposed_secret_envs"]:
                lines.append(f"  secrets: {', '.join(exp['exposed_secret_envs'])}")
    if report["missing_co_changes"]:
        lines.append("\nHistorical co-change suggestions (not static failures):")
        for gh in report["missing_co_changes"][:5]:
            conf = round(float(gh.get("confidence") or 0.0) * 100)
            lines.append(
                f"  - {gh['partner']} (co-changed with {gh['triggered_by']} in "
                f"{gh['shared_commits']} commits, {conf}% confidence)"
            )
    if report["suggested_tests"]:
        lines.append("\nSuggested tests: " + ", ".join(report["suggested_tests"][:8]))
    return "\n".join(lines) + "\n"
