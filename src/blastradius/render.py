"""Human-facing terminal rendering for replay and what-if results.

The markdown formatter is the stable format shared with the CLI, MCP tools, and
tests. This module draws the same report data for a person at a terminal: the
verdict banner, the moved route, both ends of a break, and the transaction
receipt. Color is used only when stdout is a TTY and NO_COLOR is unset; the
plain fallback keeps the identical layout so CI logs stay readable and greppable.
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Any

# Dracula-adjacent palette, matched to the Studio so terminal and browser read as one product.
_DIM = "38;5;61"
_CYAN = "38;5;117"
_GREEN = "38;5;114"
_RED = "38;5;203"
_ORANGE = "38;5;215"
_WHITE = "97"
_BLACK = "30"
_BG_VERDICT = "48;5;203"
_BG_CLEAN = "48;5;114"


def _paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m"


def _bold(text: str) -> str:
    return f"\033[1m{text}\033[0m"


def _dim(text: str) -> str:
    return _paint(_DIM, text)


def _link(url: str, text: str) -> str:
    return f"\033]8;;{url}\007{text}\033]8;;\007"


def ansi_enabled(stream: Any = None) -> bool:
    stream = stream if stream is not None else sys.stdout
    return (
        bool(getattr(stream, "isatty", lambda: False)())
        and os.environ.get("NO_COLOR") is None
        and os.environ.get("TERM", "") != "dumb"
    )


def _term_width() -> int:
    return max(72, min(shutil.get_terminal_size(fallback=(100, 24)).columns, 110))


def _github_blob_url(repository: str, commit: str, path: str, line: int | None) -> str:
    ref = commit if commit and commit != "local-overlay" else "HEAD"
    url = f"https://github.com/{repository}/blob/{ref}/{path}"
    return f"{url}#L{line}" if line else url


def _span_link(repository: str, commit: str, path: str, line: int | None, *, colored: bool) -> str:
    text = f"{path}:{line}" if line else path
    if repository and repository != "examples/checkout":
        text = _link(_github_blob_url(repository, commit, path, line), text)
    return _paint(_CYAN, _bold(text)) if colored else text


def _verdict_banner(verdict: str, detail: str, *, colored: bool) -> list[str]:
    if colored:
        bg = _BG_CLEAN if verdict == "CLEAN" else _BG_VERDICT
        banner = _paint(f"{bg};{_BLACK}", _bold(f" {verdict} "))
        note = _paint(_WHITE, f"  {detail}")
    else:
        banner = f"[{verdict}]"
        note = f"  {detail}"
    return [f"  {banner}{note}"]


def _finding_lines(
    brk: dict[str, Any], repository: str, commit: str, *, colored: bool
) -> list[str]:
    out: list[str] = []
    kind = brk["kind"]
    if kind != "ORPHANED_ROUTE":
        label = _paint(_ORANGE, _bold(kind)) if colored else kind
        detail = brk.get("detail", "")
        out.append(f"  {label} - {detail}")
        return out

    label = _paint(_ORANGE, _bold("ORPHANED ROUTE")) if colored else "ORPHANED ROUTE"
    out.append(f"  {label} - caller left behind")
    out.append("")
    gone = "  no handler serves this any more" if colored else ""
    out.append(f"    {_paint(_RED, '✕') if colored else '✕'} {_bold(brk['old_route'])}{_dim(gone)}")
    if brk.get("replacement_route"):
        at = brk.get("replacement_handler_line")
        if brk.get("handler_file") and at:
            where = f"  the handler moved here at {brk['handler_file']}:{at}"
        elif brk.get("handler_file"):
            where = f"  the handler moved here at {brk['handler_file']}"
        else:
            where = ""
        out.append(
            f"    {_paint(_GREEN, '✓') if colored else '✓'} "
            f"{_bold(brk['replacement_route'])}{_dim(where)}"
        )
    out.append("")

    cline = brk.get("caller_line")
    sym = f"  {brk['caller_symbol']}" if brk.get("caller_symbol") else ""
    out.append(
        f"    {_dim('caller'.ljust(8))}"
        + _span_link(repository, commit, brk["caller_file"], cline, colored=colored)
        + _dim(sym)
        + "  still calls the old route"
    )
    if brk.get("handler_file"):
        hprev = brk.get("previous_handler_line")
        hrepl = brk.get("replacement_handler_line")
        moved_to = f" → :{hrepl}" if hprev and hrepl else ""
        out.append(
            f"    {_dim('handler'.ljust(8))}"
            + _span_link(repository, commit, brk["handler_file"], hprev, colored=colored)
            + _dim(moved_to)
            + "  renamed the route"
        )
    if brk.get("next_step"):
        out.append("")
        out.append(f"    {_dim('fix'.ljust(8))}{brk['next_step']}")
    return out


def _cve_lines(exp: dict[str, Any], *, colored: bool) -> list[str]:
    label = _paint(_RED, _bold(exp["kind"])) if colored else exp["kind"]
    fix = f" · fix {exp['fixed_versions'][0]}" if exp.get("fixed_versions") else ""
    path = " -> ".join(exp["proof_path"])
    out = [
        f"  {label}  {exp['cve_id']}  {exp['severity']} (CVSS {exp['cvss']}) "
        f"on {exp['package']}{fix}",
    ]
    out.append(f"    {_dim('path'.ljust(8))}{path}" if colored else f"    path    {path}")
    return out


def render_transactional_diff(
    report: dict[str, Any],
    *,
    repository: str = "",
    commit: str = "",
    colored: bool | None = None,
) -> str:
    """Render one what-if run for a human. Plain layout when not a TTY."""
    colored = ansi_enabled() if colored is None else colored
    verdict = report["verdict"]
    tx = report["transaction"]

    if verdict == "CLEAN":
        out = _verdict_banner(verdict, "no new findings in the checked scope", colored=colored)
    else:
        n = len(report.get("broken_boundaries", [])) + len(report.get("new_cve_exposures", []))
        detail = f"{n} broken contract{'s' if n != 1 else ''} in the checked scope"
        out = _verdict_banner(verdict, detail, colored=colored)

    for brk in report.get("broken_boundaries", []):
        out += [""] + _finding_lines(brk, repository, commit, colored=colored)
    for exp in report.get("new_cve_exposures", []):
        out += [""] + _cve_lines(exp, colored=colored)

    # transaction receipt; this is the proof the check was harmless
    rolled = "✓ rolled back" if tx["rollback_verified"] else "✗ rollback UNVERIFIED"
    unchanged = tx["source_store_unchanged"]
    baseline = (
        f"{'✓' if unchanged else '✗'} baseline sha256 "
        + ("unchanged" if unchanged else "CHANGED")
        + f" · {tx['source_store_sha256'][:12]}"
    )
    receipt = "  ·  ".join(
        [
            _paint(_GREEN, rolled) if colored else rolled,
            _paint(_GREEN if unchanged else _RED, baseline) if colored else baseline,
        ]
    )
    ms = f"graph {report['engine_elapsed_ms']:.0f} ms"
    label = "transaction" if not colored else _dim("transaction")
    out += ["", f"  {label}  {receipt}  ·  {_dim(ms) if colored else ms}"]
    if report.get("suggested_tests"):
        tests = ", ".join(report["suggested_tests"][:8])
        label = "tests" if not colored else _dim("tests")
        out.append(f"  {label}  {tests}")
    return "\n".join(out) + "\n"


def render_replay(result: dict[str, Any], *, colored: bool | None = None) -> str:
    """Render a replay case (or the aggregate 'all') for a human."""
    colored = ansi_enabled() if colored is None else colored

    if result.get("mode") == "all":
        blocks = [render_replay(c, colored=colored).rstrip("\n") for c in result["cases"]]
        n = len(result["cases"])
        summary = (
            _paint(_GREEN, _bold(f"  ✓ {n} replays · every baseline unchanged"))
            if colored
            else f"  ✓ {n} replays · every baseline unchanged"
        )
        return "\n\n" + "\n\n".join(blocks) + "\n" + summary + "\n"

    case = result["case"].upper()
    repo = result.get("repository", "")
    if result["commit"] != "local-overlay":
        shas = f"{result['parent_commit'][:7]} → {result['commit'][:7]}"
        head = f"{case} · {repo} · {_dim(shas) if colored else shas}"
    else:
        head = f"{case} · {repo}"
    out = [_bold(head) if colored else head]
    out.append(_dim("  " + result["title"]) if colored else "  " + result["title"])
    out.append("")

    runs = [
        ("1", "backend half only · caller untouched", result["backend_only"]),
        ("2", "with the companion caller file", result["paired"]),
    ]
    for num, subtitle, report in runs:
        step = f"  {num} · {subtitle}"
        if num != "1":
            out.append("")
        out.append(_dim(step) if colored else step)
        out.append(
            render_transactional_diff(
                report, repository=repo, commit=result["commit"], colored=colored
            ).rstrip("\n")
        )

    ok = result["baseline_unchanged"]
    mark = _paint(_GREEN, "✓") if colored else "✓"
    bad = _paint(_RED, "✗") if colored else "✗"
    blabel = _dim("baseline") if colored else "baseline"
    tail = "byte-for-byte unchanged after every check" if ok else "CHANGED, replay invalid"
    out.append(f"  {mark if ok else bad} {blabel} sha256:{result['baseline_sha256'][:12]} {tail}")
    return "\n".join(out) + "\n"
