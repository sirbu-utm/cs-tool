"""Homebrew installs of ``source: local`` tools: Nmap on macOS.

nmap.org has no portable build for macOS (:mod:`cyberfw.manager.portable`), only an
installer package that needs an administrator. Homebrew needs none, so where it is
there cyberfw asks it for Nmap. Homebrew picks the version and verifies what it
downloads; nothing is pinned here or in ``tools.lock``.
"""

from __future__ import annotations

import os
import subprocess

from cyberfw.exceptions import DownloadError
from cyberfw.logging import get_logger
from cyberfw.manager.platform_map import Mapping
from cyberfw.manager.verify import find_in_path

__all__ = ["brew_formula", "brew_install", "find_brew"]

LOG = get_logger("manager.homebrew")


def brew_formula(binary: str, mapping: Mapping) -> str | None:
    """The formula that provides ``binary`` on ``mapping``'s platform, or ``None``."""
    return "nmap" if binary == "nmap" and mapping.os_name == "darwin" else None


def find_brew() -> str | None:
    """The ``brew`` executable, or ``None`` without Homebrew."""
    return find_in_path("brew")


def _run(brew: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run ``brew`` without a terminal to ask on, in the environment a tool gets plus
    Homebrew's own settings (a mirror, say) — never cyberfw's secrets."""
    from cyberfw.pipeline.executor import tool_environment  # that package imports this one

    settings = [name for name in os.environ if name.upper().startswith("HOMEBREW_")]
    try:
        return subprocess.run(
            [brew, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=tool_environment(settings),
            check=False,
        )
    except OSError as exc:
        raise DownloadError(f"could not run Homebrew ({brew}): {exc}") from exc


def brew_install(brew: str, formula: str) -> str:
    """Install ``formula`` and return its version (``—`` when brew does not say)."""
    LOG.debug("running %s install --formula %s", brew, formula)
    done = _run(brew, "install", "--formula", formula)
    if done.returncode != 0:
        raise DownloadError(f"`brew install {formula}` failed: {_reason(done)}")
    listed = _run(brew, "list", "--versions", "--formula", formula).stdout.split()
    return listed[-1] if len(listed) > 1 else "—"


def _reason(done: subprocess.CompletedProcess[str]) -> str:
    """The line that says why: brew's ``Error: …``, else the last thing it printed."""
    lines = [line.strip() for line in (done.stderr or done.stdout).splitlines() if line.strip()]
    errors = [line for line in lines if line.startswith("Error:")]
    if errors:
        return errors[0].removeprefix("Error:").strip()
    return lines[-1] if lines else f"exit code {done.returncode}"
