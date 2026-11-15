#!/usr/bin/env python3
"""Download and verify the pinned Relate CLI into an explicit local directory."""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import subprocess
import tempfile
import urllib.request
from pathlib import Path

VERSION = "1.0.1"
BASE = f"https://github.com/relatedb/relate/releases/download/v{VERSION}"
# Same release key, identity and namespace as the official relatedb.ai installer.
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHgv/GHY5mtv/HopH/J/T7KrTT7eOVFEG2ueT4iRKwbK"


def install(destination: Path) -> Path:
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    machine = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(
        platform.machine()
    )
    if not system or not machine:
        raise ValueError("This installer supports macOS/Linux on arm64/amd64")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    asset = f"relate-{system}-{machine}"
    with tempfile.TemporaryDirectory(prefix=".relate-download-", dir=destination) as temporary:
        directory = Path(temporary)
        for name in ("SHA256SUMS", "SHA256SUMS.sig"):
            with urllib.request.urlopen(f"{BASE}/{name}", timeout=30) as response:
                (directory / name).write_bytes(response.read())
        signers = directory / "allowed_signers"
        signers.write_text(f"relate-release {KEY} relate-release\n", encoding="ascii")
        with (directory / "SHA256SUMS").open("rb") as manifest_file:
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(signers),
                    "-I",
                    "relate-release",
                    "-n",
                    "relate-release",
                    "-s",
                    str(directory / "SHA256SUMS.sig"),
                ],
                stdin=manifest_file,
                check=True,
                capture_output=True,
            )
        manifest = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        if not manifest or manifest[0] != f"# relate-release-version: v{VERSION}":
            raise ValueError("Signed manifest has the wrong release version")
        expected = [line.split()[0] for line in manifest if line.endswith(" " + asset)]
        if len(expected) != 1:
            raise ValueError("Signed manifest does not identify one platform binary")
        binary = directory / asset
        with urllib.request.urlopen(f"{BASE}/{asset}", timeout=60) as response:
            binary.write_bytes(response.read())
        if hashlib.sha256(binary.read_bytes()).hexdigest() != expected[0]:
            raise ValueError("Relate release SHA-256 does not match the signed manifest")
        binary.chmod(0o755)
        target = destination / "relate"
        os.replace(binary, target)
        return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        print(install(arguments.destination))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"install-relate: {error}\n")


if __name__ == "__main__":
    main()
