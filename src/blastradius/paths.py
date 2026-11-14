"""Output preflight shared by the CLI and Python persistence APIs."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .graph import Graph


def validate_output_path(destination: Path) -> None:
    """Keep generated artifacts out of Git metadata and away from link targets."""
    resolved = destination.resolve()
    if destination.is_symlink():
        raise ValueError(f"Output destination must not be a symbolic link: {destination}")
    if ".git" in destination.absolute().parts or ".git" in resolved.parts:
        raise ValueError("Output destination must be outside Git repository internals")
    if destination.exists() and not destination.is_file():
        raise ValueError(f"Output destination must be a regular file: {destination}")

    parent = resolved.parent
    while not parent.is_dir() and parent != parent.parent:
        parent = parent.parent
    # A separate Git directory need not be named .git, including linked worktrees.
    for arguments in (
        ["--absolute-git-dir"],
        ["--path-format=absolute", "--git-common-dir"],
    ):
        try:
            result = subprocess.run(
                ["git", "-C", str(parent), "rev-parse", *arguments],
                capture_output=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode:
            continue
        metadata = Path(os.fsdecode(result.stdout).removesuffix("\n")).resolve()
        if resolved == metadata or metadata in resolved.parents:
            raise ValueError("Output destination must be outside Git repository internals")


def validate_seed_destination(destination: Path, database: Path | None = None) -> None:
    if database is not None and (
        destination.resolve() == database.resolve()
        or (destination.exists() and database.exists() and destination.samefile(database))
    ):
        raise ValueError(
            "JSON seed destination must differ from the native database; use different paths"
        )
    validate_output_path(destination)
    if destination.exists():
        try:
            data = json.loads(destination.read_text())
            if not isinstance(data, dict):
                raise ValueError("Invalid seed object")
            Graph.from_dict(data)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
            raise ValueError(
                "Refusing to overwrite an existing file that is not a BlastRadius seed: "
                f"{destination}"
            ) from error
