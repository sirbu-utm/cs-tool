"""Provenance for a report: what was scanned, with which tool versions, when.

A finding without this cannot be reproduced or attributed to a scanner
release. The CLI fills a :class:`RunInfo` from the pipeline name, seed target,
session id, platform and the versions recorded in ``tools_bin/.<tool>.install.json``;
the engine supplies the timing on :class:`PipelineResult`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cyberfw import __version__
from cyberfw.pipeline.engine import PipelineResult

__all__ = ["RunInfo", "replace_text"]

#: How often, and seconds apart, a report another program has open is tried.
_TRIES, _PAUSE = 10, 0.1


@dataclass
class RunInfo:
    pipeline: str | None = None
    seed: str | None = None
    session_id: str | None = None
    #: ``<os>/<arch>`` the binaries were installed for, e.g. ``windows/amd64``.
    platform: str | None = None
    #: Installed version per tool used by the run; ``None`` when unrecorded.
    tool_versions: dict[str, str | None] = field(default_factory=dict)
    #: The plugin package each plugin tool of the run came from: ``{"foo": "cyberfw-foo 0.3"}``.
    tool_plugins: dict[str, str] = field(default_factory=dict)

    def as_dict(self, result: PipelineResult) -> dict[str, Any]:
        """The ``run`` block of ``report.json`` (timestamps ISO-8601, UTC). ``tool_plugins``
        is there only for a run that used a plugin tool: reports without it read as before.
        ``unfinished`` is there, and true, for a scan that was stopped or is still going."""
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "cyberfw_version": __version__,
            "pipeline": self.pipeline,
            "seed": self.seed,
            "session_id": self.session_id,
            "platform": self.platform,
            "started_at": _iso(result.started_at),
            "finished_at": _iso(result.finished_at),
            "duration_s": result.duration_s,
            "tool_versions": dict(self.tool_versions),
            **({"tool_plugins": dict(self.tool_plugins)} if self.tool_plugins else {}),
            **({"unfinished": True} if result.unfinished else {}),
        }


def replace_text(path: Path, text: str) -> None:
    """Write a report in one step: the scan rewrites it as it goes, and whoever opens it, or
    cuts the scan off, finds a whole one. Windows replaces no file that another program has
    open: it is waited for a little, then written over in place."""
    fresh = path.with_name(f"{path.name}.part")
    try:
        fresh.write_text(text, encoding="utf-8")
        for _ in range(_TRIES):
            try:
                fresh.replace(path)
                return
            except PermissionError:
                time.sleep(_PAUSE)
        path.write_text(text, encoding="utf-8")
    finally:
        fresh.unlink(missing_ok=True)


def _iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat(timespec="seconds")
