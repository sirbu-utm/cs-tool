"""Nuclei adapter — template-driven vulnerability scanning (ProjectDiscovery).

A full scan is some fifteen thousand requests per address, so nuclei is not given every
page of a crawl but what :func:`cyberfw.tools.leads.sites` makes of it.

An address that stops answering is given up in the middle of the scan, and what the rest
of the checks would have said is missing. nuclei mentions it on stderr alone, and not with
``-silent``; :meth:`NucleiTool.read_stderr` keeps it for the report.

A scan of an hour and one that will never end look alike, so nuclei is made to say every
ten seconds how many requests it has sent (``-stats``).
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from cyberfw.pipeline.processes import is_running
from cyberfw.pipeline.schemas import NucleiResult, as_int, as_mapping
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord, ToolSpec
from cyberfw.tools.leads import sites

#: The file, in the temporary directory, that a nuclei updating its templates holds.
_LOCK = "nuclei-templates-update.lock"

_GAVE_UP = re.compile(r"Skipped (\S+) from target list as found unresponsive")


def drop_stale_lock() -> None:
    """Remove the template update lock of a nuclei that no longer runs.

    A nuclei stopped in the middle of an update (Ctrl+C, a timeout, a power cut) leaves
    it behind, and every later one waits for it for minutes before it starts, printing
    nothing. The file holds the process id, so a nuclei still updating keeps its lock.
    """
    lock = Path(tempfile.gettempdir()) / _LOCK
    try:
        if not is_running(int(lock.read_text(encoding="ascii"))):
            lock.unlink(missing_ok=True)
    except (OSError, ValueError):  # no lock, or not one we understand
        return


class NucleiTool(BaseTool):
    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        #: Addresses it has given up on.
        self._silent: set[str] = set()

    def read_stderr(self, line: str) -> None:
        gone = _GAVE_UP.search(line)
        if gone and gone[1] not in self._silent:
            self._silent.add(gone[1])
            self.notes.append(f"gave up on {gone[1]}, which stopped answering: its checks are incomplete")

    def progress(self, text: str) -> tuple[int, int] | None:
        if not text.startswith('{"duration"'):
            return None
        try:
            stats = as_mapping(json.loads(text))
        except ValueError:  # the start of a line
            return None
        done, total = as_int(stats.get("requests")), as_int(stats.get("total"))
        return (done, max(done, total)) if total else None

    @property
    def input_flag(self) -> str | None:
        return "-l"

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        return sites(records)

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        drop_stale_lock()
        cmd: list[str] = [
            str(self.binary), "-jsonl", "-no-color", "-stats", "-stats-json", "-stats-interval", "10",
            *self.static_flags(),
        ]
        if ctx.controls.severity:
            cmd += ["-severity", ctx.controls.severity]
        if ctx.controls.tags:
            cmd += ["-tags", ctx.controls.tags]
        cmd += self.rate_args(ctx)  # nuclei: -rate-limit
        if ctx.target:
            cmd += ["-u", ctx.target]
        elif ctx.input_file:
            cmd += ["-l", str(ctx.input_file)]
        return cmd


PLUGIN = ToolPlugin(contract=1, adapter=NucleiTool, record=NucleiResult)
