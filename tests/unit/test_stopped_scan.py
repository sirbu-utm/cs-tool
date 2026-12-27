"""A scan that does not get to its end leaves a report with what it had found: stopped with
Ctrl+C, or cut off with no warning at all."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from cyberfw import api
from cyberfw.cli import app
from cyberfw.core import finish
from cyberfw.pipeline import engine
from cyberfw.report import run_info

from . import test_cli as base
from ._cli import cli, patch_cli

PIPELINE = ("recon-to-vuln", "example.com")
QUIET: dict[str, Any] = {"mail": False, "network": False, "takeover": False, "intel": False}


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    base._write_fake_binaries(tmp_path / "tools_bin")
    base._write_registry(tmp_path)
    base._slow_tool(tmp_path, "nuclei", 30)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CYBERFW_ANIMATIONS", "false")
    return tmp_path


@pytest.fixture(autouse=True)
def _ctrl_c_works() -> Iterator[None]:
    """A shell starts what runs in its background with Ctrl+C ignored, the tests too."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


def _report(workspace: Path, session: str = "s") -> dict[str, Any]:
    document: dict[str, Any] = json.loads((workspace / "reports" / session / "report.json").read_text(encoding="utf-8"))
    return document


class CtrlC(api.RunObserver):
    """Presses Ctrl+C when a tool starts."""

    def __init__(self, tool: str) -> None:
        self.tool = tool

    def on_stage(self, event: api.StageEvent) -> None:
        if event.kind == "start" and event.tool == self.tool:
            signal.raise_signal(signal.SIGINT)


def _asked() -> bool:
    raise AssertionError("whoever stops a scan is not asked whether to keep it")


def test_ctrl_c_writes_the_report_and_still_interrupts(workspace: Path) -> None:
    started = time.monotonic()

    with pytest.raises(KeyboardInterrupt) as caught:
        api.run_pipeline(*PIPELINE, session="s", observer=CtrlC("nuclei"), save=_asked)

    assert time.monotonic() - started < 20  # nuclei would have taken 30 s
    assert isinstance(caught.value, api.ScanStopped)
    outcome = caught.value.outcome
    assert not outcome.succeeded and outcome.result.unfinished and set(outcome.reports) == {"json", "html"}
    document = _report(workspace)
    assert document["run"]["unfinished"] is True and document["ok"] is False
    assert [record["tool"] for record in document["records"]][:2] == ["subfinder", "httpx"]
    (nuclei,) = [stage for stage in document["stages"] if stage["tool"] == "nuclei"]
    assert (nuclei["ok"], nuclei["unfinished"], nuclei["error"]) == (False, True, "it had not finished")
    page = outcome.reports["html"].read_text(encoding="utf-8")
    assert "The scan was stopped, or is still running:" in page and "vulns (not finished)" in page
    assert "sub.example.com" in page and "not finished: 3 of 4 stages done" in page


def test_a_stopped_scan_that_is_not_to_be_saved_leaves_nothing(workspace: Path) -> None:
    with pytest.raises(api.ScanStopped) as caught:
        api.run_pipeline(*PIPELINE, session="s", observer=CtrlC("nuclei"), save=False)

    assert caught.value.outcome.reports == {} and not (workspace / "reports" / "s").exists()


def test_no_report_means_none_when_it_is_stopped_too(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = cli._CliObserver.on_stage

    def on_stage(self: Any, event: api.StageEvent) -> None:
        before(self, event)
        CtrlC("nuclei").on_stage(event)

    monkeypatch.setattr(cli._CliObserver, "on_stage", on_stage)

    result = CliRunner().invoke(
        app, ["pipeline", *PIPELINE[:1], "-t", PIPELINE[1], "--session", "s", "--no-vt", "--no-report", "--no-parse"]
    )

    assert result.exit_code == 130, result.stdout
    assert not (workspace / "reports" / "s").exists()
    assert result.stdout.count("live_http") == 1  # the stage table of --no-parse, once


def test_a_stopped_scan_leaves_the_report_of_an_earlier_one(workspace: Path) -> None:
    base._write_fake_binaries(workspace / "tools_bin")
    api.run_pipeline(*PIPELINE, session="nightly", **QUIET)
    whole = _report(workspace, "nightly")

    with pytest.raises(api.ScanStopped) as caught:
        api.run_pipeline(*PIPELINE, session="nightly", observer=CtrlC("subfinder"), **QUIET)

    assert _report(workspace, "nightly") == whole and caught.value.outcome.reports == {}
    assert any("was left as it was" in note.text for note in caught.value.outcome.notes)


def test_a_scan_in_the_same_session_again_is_compared_with_the_last_one(workspace: Path) -> None:
    """`--session nightly --alert` every night: the earlier run is in the session itself."""
    base._write_fake_binaries(workspace / "tools_bin")
    api.run_pipeline(*PIPELINE, session="nightly", **QUIET)
    time.sleep(1.1)  # reports tell the time to the second
    finding = {"template-id": "new", "matched-at": "https://sub.example.com/", "info": {"name": "New", "severity": "high"}}
    base.TestBaselineComparison._tool_prints(workspace, "nuclei", finding)

    again = api.run_pipeline(*PIPELINE, session="nightly", **QUIET)

    assert again.alert_hits("high") == 1 and again.exit_code("high") == 3


def test_a_report_that_cannot_be_written_does_not_turn_an_interruption_into_an_error(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_a: object, **_k: object) -> None:
        raise api.ReportError("cannot write report.json: the disk is full")

    monkeypatch.setattr(finish, "write_reports", full)

    with pytest.raises(api.ScanStopped) as caught:
        api.run_pipeline(*PIPELINE, session="s", observer=CtrlC("nuclei"), **QUIET)

    assert caught.value.outcome.reports == {}
    assert "the disk is full" in caught.value.outcome.notes[-1].text


def test_ctrl_c_during_the_lookups_keeps_the_whole_scan(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base._write_fake_binaries(workspace / "tools_bin")

    def interrupted(*_a: object, **_k: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("cyberfw.core.steps.check_mail", interrupted)
    with pytest.raises(api.ScanStopped) as caught:
        api.run_pipeline(*PIPELINE, session="s", save=_asked, network=False)

    assert caught.value.outcome.succeeded  # every stage had ended
    assert _report(workspace)["ok"] is True


def test_the_command_line_shows_what_there_is_and_exits_130(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    observer = cli._CliObserver
    before = observer.on_stage

    def on_stage(self: Any, event: api.StageEvent) -> None:
        before(self, event)
        CtrlC("nuclei").on_stage(event)

    monkeypatch.setattr(observer, "on_stage", on_stage)

    result = CliRunner().invoke(app, ["pipeline", *PIPELINE[:1], "-t", PIPELINE[1], "--session", "s", "--no-vt"])

    assert result.exit_code == 130, result.stdout
    assert "Stopped. The report has what was found by then." in result.stdout
    assert " stopped " in result.stdout and "cut off  vulns (nuclei)" in result.stdout
    assert "report.html" in result.stdout and _report(workspace)["run"]["unfinished"] is True


def test_the_launcher_goes_on_after_a_stopped_scan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def stopped(*_a: object) -> bool:
        raise typer.Exit(130)

    answers = iter(["r", "0"])
    patch_cli(monkeypatch, "_ensure_tools", lambda: None)
    patch_cli(monkeypatch, "_prompt_choice", lambda _names: next(answers))
    calls: list[str] = []

    def dispatch(choice: str, names: list[str]) -> bool:
        calls.append(choice)
        return False if choice == "0" else stopped()

    patch_cli(monkeypatch, "_dispatch_choice", dispatch)
    cli.interactive_menu()

    assert calls == ["r", "0"] and "The operation failed" not in capsys.readouterr().out


def test_a_scan_killed_outright_has_left_its_report(workspace: Path) -> None:
    """A closed window, a power cut: nothing runs any more, so the report has to be there already."""
    code = (
        "import cyberfw.pipeline.engine as e; e._SNAPSHOT_GAP = 0.1\n"
        "from cyberfw import api\n"
        "api.run_pipeline('recon-to-vuln', 'example.com', session='s', mail=False, network=False, takeover=False, intel=False)\n"
    )
    root = Path(__file__).resolve().parents[2]
    process = subprocess.Popen(
        [sys.executable, "-c", code], cwd=workspace, env={**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(root), os.environ.get("PYTHONPATH")]))},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    path = workspace / "reports" / "s" / "report.json"
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):  # it is being replaced
                if len(_report(workspace)["records"]) >= 2:
                    break
            time.sleep(0.3)
    finally:
        process.kill()
        process.wait()

    document = _report(workspace)
    assert document["run"]["unfinished"] is True and document["run"]["pipeline"] == "recon-to-vuln"
    assert {"subfinder", "httpx"} <= {record["tool"] for record in document["records"]}
    assert (path.parent / "report.html").is_file() and not list(path.parent.glob("*.part"))


def test_later_scans_are_not_compared_with_half_a_scan(workspace: Path) -> None:
    with pytest.raises(api.ScanStopped):
        api.run_pipeline(*PIPELINE, session="half", observer=CtrlC("nuclei"), **QUIET)
    base._write_fake_binaries(workspace / "tools_bin")

    first = api.run_pipeline(*PIPELINE, session="whole", **QUIET)
    second = api.run_pipeline(*PIPELINE, session="again", **QUIET)

    assert first.changes is None  # nor with itself, though its report was there before it ended
    assert second.changes is not None and second.changes.baseline["session_id"] == "whole"


def test_an_earlier_report_in_the_same_session_is_left_until_the_end(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base._write_fake_binaries(workspace / "tools_bin")
    written: list[str] = []
    monkeypatch.setattr(engine, "_SNAPSHOT_GAP", 0.0)
    monkeypatch.setattr(api, "write_interim_reports", lambda *_a, session_id, **_k: written.append(session_id))

    api.run_pipeline(*PIPELINE, session="s", **QUIET)
    first = len(written)
    api.run_pipeline(*PIPELINE, session="s", **QUIET)

    assert first >= 1 and len(written) == first


def test_a_report_another_program_has_open_is_written_all_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows replaces no file that is open."""
    monkeypatch.setattr(run_info, "_PAUSE", 0.01)
    path = tmp_path / "report.json"
    run_info.replace_text(path, "old and longer")

    with path.open(encoding="utf-8"):
        run_info.replace_text(path, "new")

    assert path.read_text(encoding="utf-8") == "new" and not list(tmp_path.glob("*.part"))


def test_a_report_open_for_a_moment_is_waited_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    replace, refused = Path.replace, [PermissionError("open elsewhere")] * 3

    def busy(self: Path, target: Path) -> Path:
        if refused:
            raise refused.pop()
        return replace(self, target)

    monkeypatch.setattr(run_info, "_PAUSE", 0.01)
    monkeypatch.setattr(Path, "replace", busy)
    monkeypatch.setattr(run_info, "_TRIES", 4)

    run_info.replace_text(tmp_path / "report.json", "new")

    assert not refused and (tmp_path / "report.json").read_text(encoding="utf-8") == "new"


def test_muted_findings_are_muted_in_the_interim_report_too(workspace: Path) -> None:
    (workspace / "triage.yaml").write_text("mutes:\n  - {template: xss, target: '*', reason: accepted}\n", encoding="utf-8")
    base._write_fake_binaries(workspace / "tools_bin")
    outcome = api.run_pipeline(*PIPELINE, session="s", **QUIET)
    for record in outcome.result.records:
        if record.kind == "vuln":
            record.muted = None  # type: ignore[attr-defined]

    finish.write_interim_reports(
        outcome.result, session_id="s", settings=api.Settings(root_dir=workspace), run=outcome.run
    )

    (finding,) = [record for record in _report(workspace)["records"] if record["kind"] == "vuln"]
    assert finding["muted"]["reason"] == "accepted"
