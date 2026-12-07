#!/usr/bin/env python3
"""Provision an immutable, checksum-pinned Cua v0.73.3 binary in a scratch folder.

Does not install system packages, request OS permissions, or run a daemon.
Use the returned binary path from CI or an explicit local test runner.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import sys
import tarfile
import tempfile
import time
from urllib.request import urlopen
import zipfile

RELEASE = "cua-driver-rs-v0.73.3"
BASE = f"https://github.com/trycua/cua/releases/download/{RELEASE}"
ARTIFACTS = {
    "darwin": (
        "cua-driver-rs-0.73.3-darwin-universal-binary.tar.gz",
        "45deaaa7a121a5f9bc5ff7e5d353f0f379a78baf34512eeea88ccd10b03b08c8",
    ),
    "linux": (
        "cua-driver-rs-0.73.3-linux-x86_64-binary.tar.gz",
        "e0b23d6b9ecb52d45ed609bbd7c0822beb1f6aa353d4a6dd39d2d64b8d20cb29",
    ),
    "win32": (
        "cua-driver-rs-0.73.3-windows-x86_64-binary.zip",
        "6a412392a163069975cc11dcce4982c9c068aeb978557e11063a04a95f21c15e",
    ),
}


def host() -> str:
    key = "win32" if sys.platform == "win32" else (
        "darwin" if sys.platform == "darwin" else "linux" if sys.platform.startswith("linux") else ""
    )
    machine = platform.machine().lower()
    if key not in ARTIFACTS or machine not in ("x86_64", "amd64") and key != "darwin":
        raise RuntimeError(f"Unsupported native host: {sys.platform}/{machine}")
    return key


def fetch(name: str, dst: Path) -> None:
    url = f"{BASE}/{name}"
    for attempt in range(3):
        try:
            with urlopen(url, timeout=45) as response, dst.open("wb") as output:
                if response.status != 200:
                    raise RuntimeError("Download returned non-200 status")
                shutil.copyfileobj(response, output, length=1024 * 1024)
            return
        except Exception:
            dst.unlink(missing_ok=True)
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def sha256_file(dst: Path) -> str:
    digest = hashlib.sha256()
    with dst.open("rb") as f:
        for part in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(part)
    return digest.hexdigest()


def extract_single(archive: Path, target: Path) -> None:
    executable = "cua-driver.exe" if archive.suffix.lower() == ".zip" else "cua-driver"
    if archive.suffix.lower() == ".zip":
        with zipfile.ZipFile(archive) as z:
            names = [
                name for name in z.namelist()
                if name.split("/")[-1].lower() == executable.lower()
                and not name.endswith("/")
            ]
            if len(names) != 1:
                raise RuntimeError("Expected exactly one native executable in Cua ZIP")
            with z.open(names[0]) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
    else:
        with tarfile.open(archive, "r:gz") as z:
            members = [
                m for m in z.getmembers()
                if m.isfile() and m.name.rsplit("/", 1)[-1] == executable
            ]
            if len(members) != 1:
                raise RuntimeError("Expected exactly one native executable in Cua TAR")
            source = z.extractfile(members[0])
            if source is None:
                raise RuntimeError("Unable to read native executable")
            with source, target.open("wb") as output:
                shutil.copyfileobj(source, output)
    if os.name != "nt":
        target.chmod(0o700)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=None,
                        help="Unique scratch directory; never a production install directory")
    args = parser.parse_args()
    key = host()
    name, expected = ARTIFACTS[key]
    root = Path(args.output).resolve() if args.output else Path(
        tempfile.mkdtemp(prefix="styx-native-cua-")
    )
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    archive = root / name
    executable = root / ("cua-driver.exe" if key == "win32" else "cua-driver")
    if executable.exists():
        raise RuntimeError("Refusing to overwrite an existing native executable")
    fetch(name, archive)
    actual = sha256_file(archive)
    if actual != expected:
        archive.unlink(missing_ok=True)
        raise RuntimeError("Cua archive SHA-256 mismatch")
    extract_single(archive, executable)
    archive.unlink(missing_ok=True)
    print(f"binary={executable}")
    print(f"version=0.73.3")
    print(f"artifact_sha256={actual}")


if __name__ == "__main__":
    main()
