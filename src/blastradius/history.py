"""Temporal co-change evidence, kept separate from static dependencies."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import unicodedata
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .graph import Graph

MAX_CHANGESET = 50
MAX_SAMPLES = 3
MAX_AUTHOR_NAMES = 3
MAX_SUBJECT_LENGTH = 160
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def _safe_history_text(text: str, maximum: int = MAX_SUBJECT_LENGTH) -> str:
    """Retain a short subject/name, redacting common credential and email forms."""
    text = _ANSI.sub("", text)
    text = "".join(" " if unicodedata.category(char).startswith("C") else char for char in text)

    def scrub_url(match: re.Match) -> str:
        try:
            url = urlsplit(match.group())
            host = url.hostname or ""
            if ":" in host:
                host = f"[{host}]"
            port = f":{url.port}" if url.port else ""
            return urlunsplit((url.scheme, host + port, url.path, "", ""))
        except ValueError:
            return "[redacted URL]"

    text = re.sub(r"https?://[^\s<>]+", scrub_url, text, flags=re.IGNORECASE)
    text = _EMAIL.sub("[email]", text)
    text = re.sub(
        r"\b(password|passwd|secret|token|api[_-]?key|authorization)\s*[=:]\s*"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1=[redacted]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\bBearer\s+[A-Za-z0-9._~+/-]+", "Bearer [redacted]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|"
        r"github_pat_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})",
        "[redacted token]",
        text,
    )
    return " ".join(text.split())[:maximum]


def _git(repo: Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout


def add_cochange_edges(
    graph: Graph,
    repo: Path,
    *,
    max_commits: int = 200,
    min_shared: int = 3,
    min_confidence: float = 0.5,
) -> None:
    """Add directional historical associations between statically disconnected files.

    Confidence is P(target changed | source changed) in the scanned non-merge
    history. A large commit is excluded from both numerator and denominator.
    This association is evidence to investigate, never a proven dependency.
    """
    if (
        type(max_commits) is not int
        or max_commits < 1
        or type(min_shared) is not int
        or min_shared < 1
        or isinstance(min_confidence, bool)
        or not isinstance(min_confidence, (int, float))
        or not 0 <= min_confidence <= 1
    ):
        raise ValueError("History limits must be positive and confidence must be between 0 and 1")

    # Re-analysis replaces the previous window and thresholds, including when
    # Git becomes unavailable. Stale associations must not look like new evidence.
    graph.remove_edges("CO_CHANGED_WITH")
    graph.metadata.pop("history", None)
    graph.warnings[:] = [
        warning for warning in graph.warnings if not warning.startswith("Git co-change")
    ]

    files = {
        node.properties["path"]: node.id
        for node in graph.nodes.values()
        if node.label == "File" and isinstance(node.properties.get("path"), str)
    }
    if not files:
        return

    # Static connectivity is unbounded and undirected: an indirect import chain
    # already explains coupling, irrespective of the direction of its edges.
    parents = {node_id: node_id for node_id in files.values()}

    def find(node_id: str) -> str:
        while parents[node_id] != node_id:
            parents[node_id] = parents[parents[node_id]]
            node_id = parents[node_id]
        return node_id

    for edge in graph.edges:
        if edge.type == "DEPENDS_ON" and edge.source in parents and edge.target in parents:
            parents[find(edge.source)] = find(edge.target)

    counts: Counter[str] = Counter()
    shared: Counter[tuple[str, str]] = Counter()
    latest: dict[tuple[str, str], str] = {}
    authors: dict[str, Counter[str]] = defaultdict(Counter)
    author_names: dict[str, str] = {}
    author_commits: Counter[str] = Counter()
    samples: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    detail_failures = 0
    skipped = 0
    scanned = 0
    indexed_commits = 0
    try:
        # Commit hashes contain no whitespace; filenames always use NUL framing.
        # Reading each tree separately avoids treating a filename as a log marker.
        root_text = os.fsdecode(_git(repo, "rev-parse", "--show-toplevel"))
        git_root = Path(root_text.removesuffix("\n")).resolve()
        prefix = repo.resolve().relative_to(git_root)
        shallow = _git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true"
        commits = _git(repo, "rev-list", "--no-merges", f"--max-count={max_commits + 1}", "HEAD")
        commit_ids = commits.splitlines()
        truncated = len(commit_ids) > max_commits
        for raw_sha in commit_ids[:max_commits]:
            sha = raw_sha.decode("ascii")
            raw_paths = _git(
                git_root,
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "--no-renames",
                "--no-ext-diff",
                "-r",
                "--root",
                "-z",
                sha,
                "--",
            )
            paths = {os.fsdecode(path) for path in raw_paths.split(b"\0") if path}
            scanned += 1
            if len(paths) > MAX_CHANGESET:
                skipped += 1
                continue
            changed = set()
            for path in paths:
                try:
                    relative = Path(path).relative_to(prefix).as_posix()
                except ValueError:
                    continue
                if relative in files:
                    changed.add(files[relative])
            counts.update(changed)
            indexed_commits += bool(changed)
            details = None
            if changed:
                try:
                    fields = _git(git_root, "show", "-s", "--format=%an%x00%ae%x00%s", sha).split(
                        b"\0", 2
                    )
                    if len(fields) != 3:
                        raise ValueError("Missing Git subject/author fields")
                    name, email, subject = [
                        field.decode("utf-8", errors="replace").strip() for field in fields
                    ]
                    identity = email.casefold() or name.casefold()
                    if identity:
                        author = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                        author_names.setdefault(author, _safe_history_text(name, 64))
                        for file in changed:
                            authors[file][author] += 1
                            author_commits[file] += 1
                    details = (sha, _safe_history_text(subject))
                except (OSError, subprocess.SubprocessError, ValueError):
                    detail_failures += 1
            for pair in combinations(sorted(changed), 2):
                if find(pair[0]) != find(pair[1]):
                    shared[pair] += 1
                    latest.setdefault(pair, sha)
                    if details is not None and len(samples[pair]) < MAX_SAMPLES:
                        samples[pair].append(details)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        graph.warnings.append(f"Git co-change history unavailable ({type(error).__name__})")
        return

    graph.metadata["history"] = {
        "commits_scanned": scanned,
        "commits_analyzed": scanned - skipped,
        "commits_with_indexed_files": indexed_commits,
        "max_commits": max_commits,
        "truncated": truncated,
        "shallow": shallow,
        "large_commits_skipped": skipped,
        "min_shared": min_shared,
        "min_confidence": min_confidence,
        "detail_failures": detail_failures,
        "sample_subject_limit": MAX_SAMPLES,
        "author_name_limit": MAX_AUTHOR_NAMES,
        "emails_retained": False,
    }
    if detail_failures:
        graph.warnings.append(
            f"Git co-change: author/subject details unavailable for {detail_failures} commits; "
            "additional evidence is incomplete"
        )
    if truncated:
        graph.warnings.append(
            f"Git co-change: analyzed only the latest {max_commits} non-merge commits; "
            "confidence applies to this history window"
        )
    if shallow:
        graph.warnings.append(
            "Git co-change: shallow repository history is incomplete; "
            "confidence applies only to the available history"
        )
    if skipped:
        graph.warnings.append(
            f"Git co-change: skipped {skipped} commits touching more than {MAX_CHANGESET} files"
        )
    for (left, right), support in sorted(shared.items()):
        if support < min_shared:
            continue
        jaccard = support / (counts[left] + counts[right] - support)
        for source, target in ((left, right), (right, left)):
            confidence = support / counts[source]
            if confidence >= min_confidence:
                source_authors, target_authors = set(authors[source]), set(authors[target])
                common = source_authors & target_authors
                union = source_authors | target_authors
                evidence = {
                    "sample_commit_shas": [sha for sha, _ in samples[left, right]],
                    "sample_commit_subjects": [subject for _, subject in samples[left, right]],
                    "author_evidence_complete": author_commits[source] == counts[source]
                    and author_commits[target] == counts[target],
                }
                if source_authors and target_authors:
                    source_primary = {
                        author
                        for author, count in authors[source].items()
                        if count == max(authors[source].values())
                    }
                    target_primary = {
                        author
                        for author, count in authors[target].items()
                        if count == max(authors[target].values())
                    }

                    def names(identities: set[str]) -> list[str]:
                        return sorted(
                            {author_names[author] for author in identities if author_names[author]}
                        )[:MAX_AUTHOR_NAMES]

                    evidence.update(
                        {
                            "author_overlap": len(common) / len(union),
                            "shared_author_count": len(common),
                            "source_author_count": len(source_authors),
                            "target_author_count": len(target_authors),
                            "primary_author_overlap": bool(source_primary & target_primary),
                            "source_primary_authors": names(source_primary),
                            "target_primary_authors": names(target_primary),
                            "shared_authors": names(common),
                        }
                    )
                graph.add_edge(
                    source,
                    "CO_CHANGED_WITH",
                    target,
                    shared_commits=support,
                    support=support,
                    confidence=confidence,
                    jaccard=jaccard,
                    last_sha=latest[(left, right)],
                    **evidence,
                )
