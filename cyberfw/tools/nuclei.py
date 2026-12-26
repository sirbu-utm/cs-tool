"""Nuclei adapter — template-driven vulnerability scanning (ProjectDiscovery)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from cyberfw.pipeline.processes import is_running
from cyberfw.pipeline.schemas import NucleiResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin

#: The file, in the temporary directory, that a nuclei updating its templates holds.
_LOCK = "nuclei-templates-update.lock"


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
    @property
    def input_flag(self) -> str | None:
        return "-l"

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        drop_stale_lock()
        cmd: list[str] = [str(self.binary), "-silent", "-jsonl", *self.static_flags()]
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
