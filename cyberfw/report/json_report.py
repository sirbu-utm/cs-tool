"""JSON report generation from a pipeline result.

Writes a machine-readable summary and per-record listing to ``reports/<session>/<name>.json``.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cyberfw.exceptions import ReportError
from cyberfw.logging import get_logger
from cyberfw.pipeline.engine import PipelineResult
from cyberfw.report.run_info import RunInfo, replace_text

if TYPE_CHECKING:
    from cyberfw.report.diff import RunDiff

LOG = get_logger("report.json")

__all__ = ["generate_json_report", "report_payload"]


def report_payload(result: PipelineResult, run: RunInfo | None = None) -> dict[str, Any]:
    """The ``report.json`` document for ``result``, built in memory.

    The same shape :func:`generate_json_report` writes — what an earlier run's
    file holds — so a run can be compared with one before it is saved.
    """
    return {
        "ok": result.succeeded(),
        "run": (run or RunInfo()).as_dict(result),
        "stages": [
            {
                "tool": nr.node.tool,
                "stage": nr.node.stage,
                "ok": nr.ok,
                "skipped": nr.skipped,
                "count": nr.count,
                "error": nr.error,
                **({"cut": nr.cut} if nr.cut else {}),
                **({"notes": nr.notes} if nr.notes else {}),
                **({"stalled": True} if nr.stalled else {}),
                **({"unfinished": True} if nr.unfinished else {}),
            }
            for nr in result.nodes
        ],
        "checks": list(result.checks),
        "total_records": len(result.records),
        "records": [r.as_dict() for r in result.records],
    }


def generate_json_report(
    result: PipelineResult,
    output_path: Path | None = None,
    *,
    session_id: str | None = None,
    reports_dir: Path | None = None,
    run: RunInfo | None = None,
    changes: RunDiff | None = None,
    interim: bool = False,
) -> Path:
    """Write the JSON report and return its path.

    ``output_path`` takes priority; otherwise ``reports_dir / session_id /
    report.json`` is used (creating directories as needed). ``run`` fills the
    provenance block (``run``: pipeline, seed, timing, tool versions); it is
    always present so consumers can rely on its keys. ``changes`` — the
    comparison with an earlier run — adds a ``changes`` block when given. An ``interim``
    report, one of many while the scan goes on, is not announced in the log.
    """
    path = _resolve_path(output_path, session_id, reports_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = report_payload(result, run)
    if changes is not None:
        payload["changes"] = changes.as_dict()
    try:
        replace_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    except OSError as exc:
        raise ReportError(f"cannot write {path}: {exc}") from exc
    LOG.log(logging.DEBUG if interim else logging.INFO, "JSON report written to %s", path)
    return path


def _resolve_path(output_path: Path | None, session_id: str | None, reports_dir: Path | None) -> Path:
    if output_path is not None:
        return output_path
    base = reports_dir or Path.cwd() / "reports"
    session = session_id or "default"
    return base / session / "report.json"
