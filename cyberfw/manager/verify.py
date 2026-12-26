"""Single-file verification helpers: SHA-256 checksums and ``tools_bin`` state.

``cyberfw init`` and ``run`` call :func:`ensure_binary` to confirm a tool is
installed and executable before the pipeline spawns it, and :func:`init_tools`
to bring all registered tools up to date; and :func:`checksum_for` reads the
SHA-256 a release's ``checksums.txt`` lists for an asset when a tool is locked.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import stat
from pathlib import Path

from cyberfw.exceptions import ToolNotFoundError

__all__ = ["sha256_hex", "checksum_for", "ensure_binary", "find_in_path", "is_executable"]

_HASH_CHUNK = 1 << 20

#: Where macOS package managers put executables: Homebrew on Apple silicon and on
#: Intel (nmap's own .dmg uses the latter too), then MacPorts. A shell profile adds
#: them to PATH, so cron and an app started from the Dock run without them.
MAC_BIN_DIRS: tuple[str, ...] = ("/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin")


def sha256_hex(path: Path) -> str:
    """Return the lowercase hex SHA-256 of ``path`` (streaming)."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def find_in_path(cmd: str) -> str | None:
    """Return the absolute path to ``cmd`` if it is on ``PATH`` (Windows-safe) or, on
    macOS, in one of the package managers' directories (:data:`MAC_BIN_DIRS`)."""
    found = shutil.which(cmd)
    if found is None and platform.system() == "Darwin":
        found = shutil.which(cmd, path=os.pathsep.join(MAC_BIN_DIRS))
    return found


def is_executable(path: Path) -> bool:
    """True when ``path`` exists and carries the execute bit (or is on Windows)."""
    if not path.exists():
        return False
    if os.name == "nt":
        try:
            with path.open("rb") as handle:
                signature = handle.read(2)
        except OSError:
            return False
        # Native Windows binaries are PE files. Keep project-local shebang
        # wrappers usable in tests and development environments.
        return signature in (b"MZ", b"#!")
    mode = path.stat().st_mode
    return bool(mode & stat.S_IEXEC)


def install_leftover(path: Path, tools_dir: Path) -> bool:
    """True for a file inside a dot-directory of ``tools_dir``: a copy an install keeps
    beside the tool while it runs (``.<tool>.staging-*``, ``.<tool>.previous-*``), or
    left there when it was cut short — never the installed tool itself."""
    return any(part.startswith(".") for part in path.relative_to(tools_dir).parts[:-1])


def ensure_binary(tools_dir: Path, name: str, binary_hint: str | None = None) -> Path:
    """Locate the installed binary for ``name`` inside ``tools_dir``.

    Searches ``tools_dir/<name>`` first, then any extension Windows may add,
    then a recursive scan — ProjectDiscovery archives nest the binary one
    directory deep — that skips an install's leftovers (:func:`install_leftover`).
    The scan looks inside ``tools_dir/<name>/`` (where installs live) before the
    whole ``tools_dir``, so resolving one tool never walks another's tree — the
    hundreds of files under ``tools_bin/chromium/`` made the inventory slow.
    Raises :class:`ToolNotFoundError` with install guidance.
    """
    root = Path(tools_dir)
    search = binary_hint or name

    candidates = [root / search]
    if os.name == "nt" and not search.lower().endswith(".exe"):
        candidates.insert(0, root / (search + ".exe"))

    inaccessible: list[Path] = []

    def _remember(path: Path) -> None:
        if path not in inaccessible:  # the recursive scan can re-hit a candidate
            inaccessible.append(path)

    for candidate in candidates:
        if not candidate.is_file():
            continue
        if is_executable(candidate):
            return candidate
        _remember(candidate)

    # The tool's own directory first (the common, fast case); the whole tree only
    # as a fallback for a flat layout.
    scan_roots = [root / name] if (root / name).is_dir() else []
    scan_roots.append(root)
    for scan_root in scan_roots:
        for candidate in scan_root.rglob("*"):
            if not candidate.is_file() or install_leftover(candidate, root):
                continue
            if candidate.name == search or candidate.stem == search:
                if is_executable(candidate):
                    return candidate
                _remember(candidate)

    if inaccessible:
        locations = ", ".join(str(path) for path in inaccessible[:3])
        raise ToolNotFoundError(
            f"Tool {name!r} was downloaded but its executable could not be read or run: "
            f"{locations}. Windows Defender or another security product may have blocked "
            "the binary; restore/allow it and run `cyberfw init "
            f"{name}` again."
        )
    raise ToolNotFoundError(
        f"Tool {name!r} is not installed. Run `cyberfw init` to fetch its precompiled binary "
        f"into {root.resolve()} or check GITHUB_TOKEN for your release access."
    )


_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def checksum_for(checksums_text: str | bytes, asset_name: str) -> str | None:
    """The SHA-256 a ``checksums.txt`` lists for exactly ``asset_name``, or ``None``.

    Lines are ``<sha256>  [*][dir/]<name>``. The name must equal ``asset_name`` —
    a suffix match would take ``mytool_linux_amd64.zip``'s line for
    ``tool_linux_amd64.zip``. An entry that is not a SHA-256 (a SHA-512 file,
    say) counts as no entry. Returned lowercase.
    """
    if isinstance(checksums_text, bytes):
        checksums_text = checksums_text.decode("utf-8", errors="replace")
    for line in checksums_text.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2:
            continue
        digest, name = parts
        if name.lstrip("*").rsplit("/", 1)[-1] != asset_name:
            continue
        digest = digest.lower()
        return digest if _SHA256_HEX.fullmatch(digest) else None
    return None
