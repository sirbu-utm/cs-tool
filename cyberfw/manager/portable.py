"""Portable builds of ``source: local`` tools: Nmap on Windows.

Nmap publishes nothing on GitHub Releases, so ``tools.lock`` cannot pin it. For
Windows nmap.org has a portable zip, which needs no administrator rights: cyberfw
unpacks it into ``tools_bin/nmap/`` through the same installer as every other tool.
The version and the SHA-256 (from https://nmap.org/dist/sigs/) are pinned here. 7.92
is the last release published as a zip; later ones only come as a setup program.

A copy on ``PATH`` always comes first. Linux and macOS have no portable build: there
the package manager installs Nmap (``apt`` / ``brew``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from cyberfw.exceptions import CyberfwError
from cyberfw.manager.lock import LockedAsset
from cyberfw.manager.platform_map import Mapping

__all__ = ["PortableBuild", "portable_build", "require_runtime"]


@dataclass(frozen=True)
class PortableBuild:
    """One pinned archive that runs from wherever it is unpacked."""

    version: str
    asset: LockedAsset

    @property
    def site(self) -> str:
        """Where it is downloaded from, as shown on screen: ``nmap.org``."""
        return urlsplit(self.asset.url).hostname or ""


_NMAP_WINDOWS = PortableBuild(
    version="7.92",
    asset=LockedAsset(
        name="nmap-7.92-win32.zip",
        url="https://nmap.org/dist/nmap-7.92-win32.zip",
        sha256="b54c54d4b478cad19567a504c7c6b7230dfd80acd881dc2e9015a628a3efa71e",
        source="checksums",
    ),
)

#: The DLLs of the Visual C++ runtime (x86) that the zip's nmap.exe loads.
_RUNTIME_DLLS = ("msvcp140.dll", "vcruntime140.dll")


def portable_build(binary: str, mapping: Mapping) -> PortableBuild | None:
    """The portable build that provides ``binary`` on ``mapping``'s platform, or ``None``.

    The Windows build is 32-bit x86, which every Windows runs (ARM64 emulates it)."""
    return _NMAP_WINDOWS if binary == "nmap" and mapping.os_name == "windows" else None


def require_runtime(name: str) -> None:
    """Raise :class:`CyberfwError` when Windows lacks the runtime the build needs.

    Checked before the download: without it the tool would look ``ready`` and fail
    on its first start."""
    if os.name != "nt":
        return
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    libraries = windows / "SysWOW64"  # 32-bit DLLs on a 64-bit Windows
    if not libraries.is_dir():
        libraries = windows / "System32"
    if not all((libraries / dll).is_file() for dll in _RUNTIME_DLLS):
        raise CyberfwError(
            f"{name} needs the Microsoft Visual C++ runtime (x86) — run "
            f"`winget install -e --id Microsoft.VCRedist.2015+.x86`, then `cyberfw init {name}`"
        )
