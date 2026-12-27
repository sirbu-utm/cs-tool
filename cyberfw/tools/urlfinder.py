"""urlfinder adapter — addresses of a domain that web archives remember (ProjectDiscovery).

Passive: it asks the archives (Wayback Machine, Common Crawl, AlienVault), never the
target. What it finds may be long gone, or forgotten and still there.

An archive that does not answer is only a warning on stderr, and the list just comes out
shorter or empty. The Wayback Machine does that every other time, so such an archive is
asked again (:meth:`UrlfinderTool.follow_up`), and one that never answers is named in the
report, which must not pass it off as "nothing in the archives".
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from cyberfw.pipeline.schemas import UrlfinderResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord, ToolSpec
from cyberfw.tools.targets import hostname_of

#: The most addresses kept of one run: archives hold millions for a large domain.
LIMIT = 5000

#: How many times an archive that does not answer is asked in all.
TRIES = 4

#: Files a page is decorated with: nothing to look into, and most of what archives hold.
_DECORATION = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".webm", ".ogg", ".avi", ".mov",
})
_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
_FAILED = re.compile(r"Could not run source (\w+): (.+)")


class UrlfinderTool(BaseTool):
    target_prompt = "Domain"
    #: The domain asked about; the archives answer for its whole registered domain.
    _domain = ""
    _kept = 0
    _tries = 1
    follow_up_pause = 20.0

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        self._cmd: list[str] = []
        #: The archives that failed in the last run, and why.
        self._failed: dict[str, str] = {}

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(host) for host in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        # Only -v mentions an archive that fails.
        cmd: list[str] = [
            str(self.binary), "-jsonl", "-v", "-disable-update-check", "-no-color", "-collect-sources",
            *self.static_flags(),
        ]
        if ctx.target:
            self._domain = hostname_of(ctx.target).lower()
            cmd += ["-list", self._domain]
        elif ctx.input_file:
            cmd += ["-list", str(ctx.input_file)]
        self._cmd = cmd
        return cmd

    def follow_up(self) -> list[str] | None:
        """Ask the archives that failed once more, a few times."""
        failed, self._failed = self._failed, {}
        if failed and self._tries < TRIES:
            self._tries += 1
            return [*self._cmd, "-sources", ",".join(failed)]
        self.notes += [f"{source} did not answer ({why}), so its addresses are missing" for source, why in failed.items()]
        return None

    def parse_line(self, line: str, lineno: int) -> ToolRecord | None:
        record = super().parse_line(line, lineno)
        if record is None or not self._wanted(record.target):
            return None
        self._kept += 1
        if self._kept == LIMIT + 1:
            self.notes.append(f"only the first {LIMIT:,} addresses were kept")
        return record if self._kept <= LIMIT else None

    def _wanted(self, url: str) -> bool:
        host = hostname_of(url).lower()
        if self._domain and host != self._domain and not host.endswith(f".{self._domain}"):
            return False
        try:
            return PurePosixPath(urlsplit(url).path).suffix.lower() not in _DECORATION
        except ValueError:  # archives hold broken addresses too
            return False

    def read_stderr(self, line: str) -> None:
        failed = _FAILED.search(_COLOUR.sub("", line))
        if failed:
            source, reason = failed.groups()
            status = re.search(r"status code (\d+)", reason)
            why = f"status {status[1]}" if status else "timed out" if "deadline exceeded" in reason else "an error"
            self._failed[source] = why


PLUGIN = ToolPlugin(contract=1, adapter=UrlfinderTool, record=UrlfinderResult)
