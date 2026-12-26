"""Safe download / verify / extract / permission handling for tool binaries — each
archive checked against its ``tools.lock`` hash.

Guards against `Zip Slip` (any member path escaping ``tools_bin/``), enforces an
upper bound on archive size, and makes extracted binaries executable on Unix.

Layout: each tool lives in its own ``tools_bin/<tool>/`` directory. A re-install
unpacks the new version into ``.<tool>.staging-*`` beside it and, once that holds
the tool's executable, swaps the two (the old one passing through
``.<tool>.previous-*`` on its way out), so a failed update leaves the installed
version as it was; the downloaded archive is deleted once extracted. The top level
of ``tools_bin/`` therefore only holds those directories plus the
``.<tool>.install.json`` state files written by :class:`ToolManager`.
"""

from __future__ import annotations

import contextlib
import fnmatch
import os
import shutil
import stat
import tarfile
import time
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING

from cyberfw.exceptions import ChecksumError, DownloadError
from cyberfw.logging import get_logger
from cyberfw.manager.archive import assert_extract_size, normalize, safe_extract_zip, safe_member
from cyberfw.manager.github_client import GitHubClient, GitHubRelease, ReleaseAsset
from cyberfw.manager.platform_map import Mapping, asset_patterns
from cyberfw.manager.registry import ToolSpec
from cyberfw.manager.verify import sha256_hex

if TYPE_CHECKING:  # lock.py imports select_asset from here
    from cyberfw.manager.lock import LockedAsset

__all__ = ["InstallResult", "ToolInstaller", "DEFAULT_MAX_ARCHIVE_SIZE", "select_asset"]

LOG = get_logger("manager.installer")

#: Upper bound on what an archive may extract to; ``Settings.max_archive_size``
#: overrides it (``CYBERFW_MAX_ARCHIVE_SIZE`` / ``config.local.yaml``).
DEFAULT_MAX_ARCHIVE_SIZE = 512 * 1024 * 1024

#: Seconds between tries to rename a directory Windows refuses to (about 6 s in all).
_LOCK_WAITS = (0.1, 0.2, 0.4, 0.8, 1.6, 3.0)

#: What the stdlib raises for a damaged or forged archive (bad CRC / size
#: headers, truncated gzip stream, invalid DEFLATE data).
_CORRUPT_ARCHIVE_ERRORS: tuple[type[BaseException], ...] = (
    zipfile.BadZipFile,
    tarfile.TarError,
    zlib.error,
    EOFError,
)


#: How release asset names spell each 64-bit architecture (``x64`` is gitleaks').
_ARCH_TOKENS: dict[str, tuple[str, ...]] = {
    "amd64": ("amd64", "x86_64", "x64"),
    "arm64": ("arm64", "aarch64"),
}

#: The architecture a platform can also run when there is no native build:
#: Windows 11 on ARM emulates x64 and Apple silicon runs x86_64 under Rosetta 2.
#: Linux has no such fallback — an aarch64 host cannot run an x86_64 binary.
_EMULATED_ARCH: dict[tuple[str, str], str] = {
    ("windows", "arm64"): "amd64",
    ("darwin", "arm64"): "amd64",
}


def _os_patterns(spec: ToolSpec, mapping: Mapping) -> list[str]:
    """The registry patterns for ``mapping``'s platform: those naming its OS
    (``macos`` counts as darwin) and not another architecture."""
    os_tokens = {mapping.os_name}
    if mapping.os_name == "darwin":
        os_tokens.add("macos")
    foreign = [token for arch, tokens in _ARCH_TOKENS.items() if arch != mapping.arch for token in tokens]
    return [
        pattern
        for pattern in spec.asset_patterns
        if any(token in pattern.lower() for token in os_tokens)
        and not any(token in pattern.lower() for token in foreign)
    ]


def _native_asset(release: GitHubRelease, spec: ToolSpec, mapping: Mapping) -> ReleaseAsset | None:
    """A build for exactly ``mapping``: the platform's own spellings (without the
    bare ``*windows*`` catch-all), then the registry patterns for that platform."""
    exact = [pattern for pattern in asset_patterns(mapping) if pattern != "*windows*"]
    asset = release.find_asset(*exact)
    if asset is None:
        os_patterns = _os_patterns(spec, mapping)
        if os_patterns:
            asset = release.find_asset(*os_patterns)
    return asset


def select_asset(release: GitHubRelease, spec: ToolSpec, mapping: Mapping) -> ReleaseAsset | None:
    """The asset of ``release`` that ``spec`` installs on ``mapping``'s platform, or ``None``.

    A native build first; failing that, the build the platform runs under
    emulation (x64 on Windows on ARM, x86_64 under Rosetta on Apple silicon);
    only then the bare ``*windows*`` catch-all. Registry patterns for another
    OS or another architecture are never eligible: a Linux build must never be
    picked on macOS, nor an aarch64 binary on an x86_64 host, just because it is
    listed first. Shared by the installer and ``tools.lock`` so they cannot disagree.
    """
    asset = _native_asset(release, spec, mapping)
    emulated = _EMULATED_ARCH.get((mapping.os_name, mapping.arch))
    if asset is None and emulated is not None:
        asset = _native_asset(release, spec, Mapping(mapping.os_name, emulated))
    if asset is None:
        asset = release.find_asset(*asset_patterns(mapping))
    return asset


class InstallResult:
    """Outcome of a successful install (or of finding the wanted version in place)."""

    def __init__(self, spec: ToolSpec, binary: Path, version: str, *, up_to_date: bool = False) -> None:
        self.spec = spec
        self.binary = binary
        self.version = version
        #: True when nothing was downloaded because this version was already installed.
        self.up_to_date = up_to_date

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"InstallResult(binary={self.binary}, version={self.version}, up_to_date={self.up_to_date})"


class ToolInstaller:
    """Installs one tool into ``tools_dir`` from GitHub Releases."""

    def __init__(
        self,
        client: GitHubClient,
        tools_dir: Path,
        mapping: Mapping,
        *,
        max_archive_size: int = DEFAULT_MAX_ARCHIVE_SIZE,
    ) -> None:
        self.client = client
        self.tools_dir = tools_dir
        self.mapping = mapping
        self.max_archive_size = max_archive_size

    # -- public --------------------------------------------------------------
    def install_locked(
        self, spec: ToolSpec, version: str, asset: LockedAsset, *, pinned_in: str = "tools.lock"
    ) -> InstallResult:
        """Install one platform's entry of a locked release, verified against the lock
        (``pinned_in`` names what holds the pin, for the mismatch error).

        The archive's SHA-256 must equal the lock's, and the archive must unpack —
        beside the installed version — to the tool's executable, before anything of
        the installed version is touched: a failed download, a wrong hash, a damaged
        or oversized archive, one without the executable, or a swap that fails all
        leave the working tool in place. The downloaded archive is always removed.
        """
        tool_dir = self.tools_dir / spec.name
        archive_path = self.tools_dir / asset.name
        staging = self.tools_dir / f".{spec.name}.staging-{uuid.uuid4().hex[:8]}"
        try:
            self.client.download(asset.url, archive_path)
            actual = sha256_hex(archive_path)
            if actual != asset.sha256:
                raise ChecksumError(
                    f"SHA-256 mismatch for {asset.name}: {pinned_in} has {asset.sha256}, got {actual}"
                )
            self._clear_leftovers(spec)
            staging.mkdir()
            unpacked = self._extract(spec, archive_path, staging)
            self._make_executable(unpacked)
            self._swap_in(staging, tool_dir)
        finally:
            archive_path.unlink(missing_ok=True)
            self._remove_tree(staging)  # a failed install's unpacked copy; a swapped-in one is gone
        binary = tool_dir / unpacked.relative_to(staging)
        self._remove_existing_binary(spec, keep=tool_dir)
        self._remove_stale_downloads(spec, keep=archive_path)
        LOG.debug("%s: installed %s from %s -> %s", spec.name, version, asset.name, binary)
        return InstallResult(spec=spec, binary=binary.resolve(), version=version)

    # -- pipeline ------------------------------------------------------------
    def _extract(self, spec: ToolSpec, archive_path: Path, tool_dir: Path) -> Path:
        kind = _archive_kind(spec.archive, archive_path.name)
        try:
            self._extract_kind(kind, spec, archive_path, tool_dir)
            if kind != "raw":
                self._unwrap_nested(tool_dir)
        except _CORRUPT_ARCHIVE_ERRORS as exc:
            # Truncated download, forged size/CRC headers, bad DEFLATE stream.
            # The stdlib already bounds each member to its declared size, so a
            # header-forged bomb cannot inflate past the limit checked above —
            # but the failure must read as a clean install error, not a traceback.
            raise DownloadError(f"corrupt archive {archive_path.name}: {exc}") from exc
        # Ensure everything is executable *before* locating, because just-unpacked
        # zip members carry no exec bit and ensure_binary refuses non-executables.
        self._make_tree_executable(tool_dir)
        return self._locate_binary(spec, tool_dir)

    def _extract_kind(self, kind: str, spec: ToolSpec, archive_path: Path, tool_dir: Path) -> None:
        if kind == "zip":
            self._extract_zip(archive_path, tool_dir)
        elif kind == "tar":
            self._extract_tar(archive_path, tool_dir)
        elif kind == "raw":
            if spec.binary is None:
                raise DownloadError(f"Raw asset for {spec.name} requires a binary name")
            binary_name = spec.binary
            if os.name == "nt" and not binary_name.lower().endswith(".exe"):
                binary_name += ".exe"
            # The download *is* the binary: move it under its tool name rather
            # than leaving a second copy behind under the release asset name.
            shutil.move(str(archive_path), str(tool_dir / binary_name))
        else:
            raise DownloadError(f"Unsupported archive format for {archive_path.name}")

    def _unwrap_nested(self, tool_dir: Path) -> None:
        """Unpack an archive that was all the release archive held.

        RustScan zips its macOS and x64 Linux tarballs once more
        (``aarch64-macos-rustscan.tar.gz.zip`` holds ``aarch64-macos-rustscan.tar.gz``,
        which holds ``rustscan``). One level only, and only when the archive is the
        single file: one shipped beside a tool's executable is the tool's own data.
        The inner archive passes the same path and size checks as the outer one.
        """
        files = [path for path in tool_dir.rglob("*") if path.is_file()]
        if len(files) != 1:
            return
        inner = files[0]
        kind = _archive_kind("auto", inner.name)
        if kind == "tar":
            self._extract_tar(inner, tool_dir)
        elif kind == "zip":
            self._extract_zip(inner, tool_dir)
        else:
            return
        inner.unlink()

    # -- extraction ----------------------------------------------------------
    def _extract_zip(self, archive_path: Path, dest: Path) -> None:
        safe_extract_zip(archive_path, dest, max_size=self.max_archive_size)

    def _extract_tar(self, archive_path: Path, dest: Path) -> None:
        with tarfile.open(archive_path, "r:*") as tf:
            total = sum(m.size for m in tf.getmembers() if m.isfile())
            assert_extract_size(total, archive_path.name, self.max_archive_size)
            for member in tf.getmembers():
                target = safe_member(normalize(member.name), dest)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue  # skip symlinks/devices — defence in depth
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(target, member.mode | stat.S_IRWXU)

    # -- helpers -------------------------------------------------------------
    def _make_tree_executable(self, root: Path) -> None:
        """Set the exec bit on every regular file under ``root`` (Unix only)."""
        if os.name == "nt":
            return
        for path in root.rglob("*"):
            if path.is_file():
                path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def _locate_binary(self, spec: ToolSpec, tool_dir: Path) -> Path:
        from cyberfw.manager.verify import ensure_binary

        return ensure_binary(tool_dir, spec.name, spec.binary)

    def _swap_in(self, staging: Path, tool_dir: Path) -> None:
        """Put the unpacked new version in ``tool_dir``'s place: the installed one moves
        aside first and is removed after, and a swap that fails — or is interrupted —
        puts it back. If even that fails, it stays aside, and the next install puts it
        back first (:meth:`_clear_leftovers`). (Windows renames a directory even while
        a tool inside it runs.)"""
        previous: Path | None = None
        if tool_dir.exists():
            previous = tool_dir.with_name(f".{tool_dir.name}.previous-{uuid.uuid4().hex[:8]}")
            try:
                _rename_dir(tool_dir, previous)
            except OSError as exc:
                raise DownloadError(
                    f"could not move the installed {tool_dir.name} aside: {exc}"
                ) from exc
        try:
            _rename_dir(staging, tool_dir)
        except BaseException as exc:
            if previous is not None:
                try:
                    _rename_dir(previous, tool_dir)
                except OSError as undo:
                    LOG.warning(
                        "%s: the installed version stays in %s (%s)", tool_dir.name, previous.name, undo
                    )
            if isinstance(exc, OSError):
                raise DownloadError(
                    f"could not put the new {tool_dir.name} in place: {exc}"
                ) from exc
            raise
        if previous is not None:
            self._remove_tree(previous)

    def _clear_leftovers(self, spec: ToolSpec) -> None:
        """Undo what an interrupted earlier install of this tool left beside it: an
        installed version it had moved aside goes back in place when nothing took
        that place; anything else is removed."""
        tool_dir = self.tools_dir / spec.name
        for path in sorted(self.tools_dir.glob(f".{spec.name}.previous-*")):
            if not tool_dir.exists():
                path.rename(tool_dir)
            else:
                self._remove_tree(path)
        for path in list(self.tools_dir.glob(f".{spec.name}.staging-*")):
            self._remove_tree(path)

    def _remove_tree(self, path: Path) -> None:
        """Remove ``path``: a file, or a directory and everything in it.

        A file Windows still holds open is parked under a ``.stale-*`` name (see
        :meth:`_unlink_or_park`), so it no longer shadows a binary of the same name;
        ``rmtree`` then leaves it, and its directory, in place. One that cannot even be
        renamed stays too: these directories are leftovers, which the next install clears,
        and failing here would hide why the install itself failed.
        """
        if path.is_dir():
            for item in list(path.rglob("*")):
                if item.is_file():
                    with contextlib.suppress(OSError):
                        self._unlink_or_park(item)
            shutil.rmtree(path, ignore_errors=True)
        elif path.exists():
            self._unlink_or_park(path)

    def _remove_stale_downloads(self, spec: ToolSpec, *, keep: Path) -> None:
        """Delete archives of *this* tool that earlier installs left at the top level.

        Only files matching the tool's own asset patterns are touched; other tools'
        files and the archive being installed right now are left alone.
        """
        patterns = [pattern.lower() for pattern in spec.asset_patterns]
        for path in list(self.tools_dir.iterdir()):
            if path == keep or not path.is_file():
                continue
            if any(fnmatch.fnmatch(path.name.lower(), pattern) for pattern in patterns):
                self._unlink_or_park(path)

    def _remove_existing_binary(self, spec: ToolSpec, *, keep: Path) -> None:
        """Remove stale copies of the binary anywhere under ``tools_dir`` but ``keep``.

        Covers the pre-per-tool-directory layout, where binaries sat at the top
        level. The ``.exe`` variant is stale on every OS (a checkout shared between
        Windows and WSL otherwise keeps both ``httpx`` and ``httpx.exe`` forever).
        """
        if spec.binary is None:
            return
        names = {spec.binary}
        if not spec.binary.lower().endswith(".exe"):
            names.add(spec.binary + ".exe")
        wanted = {name.lower() for name in names}
        for path in list(self.tools_dir.rglob("*")):
            if path.is_file() and path.name.lower() in wanted and keep not in path.parents:
                self._unlink_or_park(path)

    @staticmethod
    def _unlink_or_park(path: Path) -> None:
        """Delete ``path``; if Windows holds it open (running exe, AV scan), rename it aside.

        Windows refuses to delete a mapped executable but does allow renaming
        it, so parking the stale file frees its name for the fresh extract; the
        parked copy is removed if possible and otherwise left as harmless clutter.
        """
        try:
            path.unlink()
            return
        except PermissionError:
            pass
        parked = path.with_name(f"{path.name}.stale-{uuid.uuid4().hex[:8]}")
        path.replace(parked)
        try:
            parked.unlink()
        except OSError:  # still locked — a different name, so it no longer shadows the new binary
            pass

    def _make_executable(self, binary: Path) -> None:
        if os.name == "nt":
            return
        mode = binary.stat().st_mode | stat.S_IEXEC
        binary.chmod(mode)


def _rename_dir(source: Path, target: Path) -> None:
    """Rename a directory, waiting for Windows to let go of the files in it.

    Windows refuses while any file inside is open, and an antivirus or OneDrive opens
    each one just after it is unpacked. Elsewhere a refusal is final.
    """
    for wait in _LOCK_WAITS if os.name == "nt" else ():
        try:
            source.rename(target)
            return
        except PermissionError:
            LOG.debug("%s: in use, trying again in %.1f s", source.name, wait)
            time.sleep(wait)
    source.rename(target)


def _archive_kind(declared: str, name: str) -> str:
    if declared == "raw":
        return "raw"
    if declared == "zip" or name.lower().endswith(".zip"):
        return "zip"
    if declared == "tar" or name.lower().endswith((".tar.gz", ".tgz", ".tar", ".tar.xz", ".tar.bz2")):
        return "tar"
    return "unknown"  # pragma: no cover - defensive
