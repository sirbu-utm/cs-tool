"""Gowitness adapter — headless-browser screenshots of web pages.

Screenshots ``ctx.target`` URLs one by one (``per_target``). Targets gowitness
v3, whose command is ``scan single -u <url>`` (v2's bare ``single`` no longer
exists). ``--write-stdout`` prints only the URL of a page that was visited; what
gowitness learned about it goes to a JSON Lines file, one per URL, which
:meth:`GowitnessTool.parse_line` reads when that URL comes up and then removes.
Images land in ``--screenshot-path``.

gowitness drives a headless Chrome/Chromium. Chrome is not a portable binary,
so — following the same graceful-degradation rule as RustScan's optional Nmap —
the adapter checks for it up front and raises a clear, actionable error when it
is absent, instead of letting gowitness fail with a cryptic exit code and a
wall of usage text.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from cyberfw.exceptions import ToolNotFoundError
from cyberfw.pipeline.schemas import GowitnessResult
from cyberfw.plugin import BaseTool, ParseError, ToolContext, ToolPlugin, ToolRecord, ToolSpec

#: Executable names gowitness / chromedp look for on PATH.
_CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")

#: Common install locations that are not usually on PATH (Windows/macOS).
_CHROME_PATHS = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Chromium\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)


def _find_chrome(tools_dir: Path | None = None) -> str | None:
    """Return a Chrome/Chromium executable path, or ``None`` if none is found.

    A portable Chromium installed by the framework under ``tools_dir`` takes
    precedence over a system Chrome, so ``cyberfw init`` fully provisions the
    screenshot stage without depending on what the host happens to have.
    """
    if tools_dir is not None:
        from cyberfw.manager.chromium import find_chromium
        from cyberfw.manager.platform_map import get_target

        managed = find_chromium(tools_dir, get_target())
        if managed:
            return managed
    for name in _CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found
    local = os.environ.get("LOCALAPPDATA")
    extra = [Path(local) / r"Google\Chrome\Application\chrome.exe"] if local else []
    for candidate in [Path(p) for p in _CHROME_PATHS] + extra:
        if candidate.is_file():
            return str(candidate)
    return None


#: Said once, by both the pre-flight and the stage that would fail.
_NO_CHROME = (
    "Gowitness needs a headless Chrome/Chromium, which was not found. "
    "Run `cyberfw init` to download a portable Chromium automatically, or "
    "install Google Chrome (winget install Google.Chrome / brew install --cask "
    "google-chrome / apt install chromium) and run again."
)


class GowitnessTool(BaseTool):
    per_target = True
    # Headless Chromes that take screenshots at the same time hang each other: with four at
    # once every sixth page or so ran into --timeout, however long; one by one, none does.
    max_parallel = 1
    quiet_limit = 600.0  # one page

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        #: URL being visited -> the file gowitness writes its result to.
        self._results: dict[str, Path] = {}

    @classmethod
    def missing_requirement(cls, tools_dir: Path | None = None) -> str | None:
        return None if _find_chrome(tools_dir) is not None else _NO_CHROME

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        targets = ctx.inputs if ctx.inputs else ([ctx.target] if ctx.target else [])
        if not targets:
            raise ToolNotFoundError("Gowitness needs at least one target URL.")
        chrome = _find_chrome(self._tools_dir())
        if chrome is None:
            raise ToolNotFoundError(_NO_CHROME)
        base = targets[0]
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        # Inside the session, so the images sit next to the report and go with
        # it when the user declines to save; relative to the CWD only without one.
        screenshots = ctx.output_dir / "screenshots" if ctx.output_dir else Path("screenshots")
        result = screenshots / f"{hashlib.sha256(base.encode('utf-8')).hexdigest()[:16]}.jsonl"
        self._results[base] = result
        return [
            str(self.binary),
            "scan",
            "single",
            "-u",
            base,
            "--chrome-path",
            chrome,
            "--screenshot-path",
            str(screenshots),
            "--write-stdout",
            "--write-jsonl",
            "--write-jsonl-file",
            str(result),
            "--skip-html",
            "-q",
            *self.static_flags(),
        ]

    def parse_line(self, line: str, lineno: int) -> ToolRecord | None:
        """The result gowitness wrote for the URL it printed."""
        path = self._results.pop(line.strip(), None)
        if path is None:  # a gowitness that prints the result itself
            return super().parse_line(line, lineno)
        try:
            written = path.read_text(encoding="utf-8").splitlines()
            path.unlink()
        except OSError as exc:
            raise ParseError(f"[{self.name}:{lineno}] no result for {line.strip()}: {exc}") from exc
        if not written:
            raise ParseError(f"[{self.name}:{lineno}] no result for {line.strip()}")
        return super().parse_line(written[-1], lineno)

    def _tools_dir(self) -> Path | None:
        """``tools_bin/`` inferred from the installed binary (``tools_bin/gowitness/...``)."""
        parent = self.binary.parent
        return parent.parent if parent.name == self.name else parent

    @property
    def input_flag(self) -> str | None:
        return None


PLUGIN = ToolPlugin(contract=1, adapter=GowitnessTool, record=GowitnessResult)
