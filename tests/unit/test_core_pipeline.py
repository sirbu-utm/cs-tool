"""Preparing and running a pipeline in cyberfw.core, against the fake tools the CLI tests use."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from cyberfw.config import Settings
from cyberfw.core import scan
from cyberfw.core.events import Note, RunObserver, StepEvent
from cyberfw.core.scan import (
    Blocker,
    PreparedPipeline,
    choose_wordlist,
    execute_pipeline,
    plan_of,
    prepare_pipeline,
)
from cyberfw.core.sessions import open_session
from cyberfw.core.workspace import open_manager
from cyberfw.exceptions import CyberfwError, RegistryError
from cyberfw.manager import ToolManager
from cyberfw.pipeline.engine import Node, NodeResult, PipelineEngine, PipelineResult, StageEvent
from cyberfw.pipeline.schemas import ToolRecord

from .test_cli import _break_tool, _write_fake_binaries, _write_registry

pytestmark = pytest.mark.usefixtures("prints_nothing")


class Recorder(RunObserver):
    """Everything the run sends, in order, as short labels."""

    def __init__(self) -> None:
        self.log: list[str] = []
        self.records: list[ToolRecord] = []
        self.notes: list[Note] = []

    def on_stage(self, event: StageEvent) -> None:
        self.log.append(f"stage:{event.stage}:{event.kind}")

    def on_record(self, record: ToolRecord) -> None:
        self.records.append(record)

    def on_output(self, line: str, stream: str) -> None:
        self.log.append(f"output:{stream}")

    def on_step(self, event: StepEvent) -> None:
        self.log.append(f"{event.step}:{event.kind}")

    def on_note(self, note: Note) -> None:
        self.log.append(f"note:{note.level}")
        self.notes.append(note)


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    _write_fake_binaries(tmp_path / "tools_bin")
    _write_registry(tmp_path)
    monkeypatch.chdir(tmp_path)
    return Settings(root_dir=tmp_path)


@pytest.fixture
def manager(settings: Settings) -> Iterator[ToolManager]:
    manager = open_manager(settings)
    yield manager
    manager.close()


def test_an_unknown_pipeline_is_a_registry_error(settings: Settings, manager: ToolManager) -> None:
    with pytest.raises(RegistryError):
        prepare_pipeline("no-such-pipeline", "example.com", settings=settings, manager=manager)


def test_a_ready_pipeline_lists_its_stages_and_their_tools(settings: Settings, manager: ToolManager) -> None:
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)

    assert [node.tool for node in prepared.nodes] == ["subfinder", "httpx", "httpx", "nuclei"]
    assert prepared.states == {"subfinder": "ready", "httpx": "ready", "nuclei": "ready"}
    assert prepared.ready and prepared.blocking == [] and prepared.warnings == []


def test_a_missing_binary_blocks_its_stage(settings: Settings, manager: ToolManager) -> None:
    (settings.tools_dir / "nuclei").unlink()

    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)

    assert prepared.blocking == [("vulns", "nuclei", "not installed")]
    assert prepared.states["nuclei"] == "not installed" and not prepared.ready


def test_a_missing_optional_dependency_is_only_a_warning(
    settings: Settings, manager: ToolManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager.spec("subfinder"), "check_deps", ["nmap"])
    monkeypatch.setattr("shutil.which", lambda *_args, **_kwargs: None)

    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)

    assert prepared.ready
    assert len(prepared.warnings) == 1 and prepared.warnings[0].startswith("subfinder works best with `nmap`")


def test_the_scan_is_a_step_around_every_stage_event(settings: Settings, manager: ToolManager) -> None:
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)
    session = open_session(settings.reports_dir, kind="pipeline", name="recon-to-vuln", session="s", stream=True)
    seen = Recorder()

    result = execute_pipeline(prepared, session=session, wordlist=None, observer=seen)

    assert seen.log[0] == "scan:start" and seen.log[-1] == "scan:done"
    assert "stage:vulns:done" in seen.log and "output:stdout" in seen.log
    assert [record.tool for record in seen.records] == [record.tool for record in result.records]
    assert result.succeeded() and len(result.records) == 3


def test_hosts_kept_out_of_scope_are_noted_after_the_scan(
    settings: Settings, manager: ToolManager
) -> None:
    scoped = settings.model_copy(update={"exclude": ["sub.example.com"]})
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=scoped, manager=manager)
    session = open_session(scoped.reports_dir, kind="pipeline", name="recon-to-vuln", session=None, stream=True)
    seen = Recorder()

    execute_pipeline(prepared, session=session, wordlist=None, observer=seen)

    assert seen.log[-2:] == ["scan:done", "note:info"]
    assert seen.notes == [Note("info", "scope: 1 host(s) excluded")]


def test_a_failing_engine_still_ends_the_scan_and_closes_the_manager(
    settings: Settings, manager: ToolManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(self: PipelineEngine, *_a: object, **_k: object) -> object:
        raise CyberfwError("the engine broke")

    closed: list[bool] = []
    monkeypatch.setattr(PipelineEngine, "run", broken)
    monkeypatch.setattr(manager, "close", lambda: closed.append(True))
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)
    session = open_session(settings.reports_dir, kind="pipeline", name="recon-to-vuln", session=None, stream=True)
    seen = Recorder()

    with pytest.raises(CyberfwError, match="the engine broke"):
        execute_pipeline(prepared, session=session, wordlist=None, observer=seen)

    assert seen.log == ["scan:start", "scan:done"] and closed == [True]


def test_a_given_wordlist_is_used_as_is(settings: Settings) -> None:
    seen = Recorder()

    assert choose_wordlist(settings, "mine.txt", ffuf=True, observer=seen) == "mine.txt"
    assert seen.notes == []


def test_ffuf_without_a_wordlist_says_which_list_it_falls_back_to(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    (settings.root_dir / "wordlists").mkdir()
    (settings.root_dir / "wordlists" / "common.txt").write_text("admin\n", encoding="utf-8")
    seen = Recorder()

    assert choose_wordlist(settings, None, ffuf=True, observer=seen) is None
    assert seen.notes[0] == Note(
        "info", "ffuf: no wordlist given, using the bundled common.txt (pass --wordlist <path> to override)"
    )

    monkeypatch.setattr(scan, "default_wordlist", lambda: None)
    choose_wordlist(settings, None, ffuf=True, observer=seen)
    assert seen.notes[1].level == "warn" and "the fuzz stage will be skipped" in seen.notes[1].text


def test_a_script_driving_the_core_writes_nothing_to_either_stream(settings: Settings) -> None:
    # A plain script sets up no logging: the engine's warning about a failed
    # stage must not fall through to Python's last-resort handler on stderr.
    _break_tool(settings.root_dir, "httpx")
    script = (
        "from pathlib import Path\n"
        "from cyberfw.config import Settings\n"
        "from cyberfw.core.events import RunObserver\n"
        "from cyberfw.core.scan import execute_pipeline, prepare_pipeline\n"
        "from cyberfw.core.sessions import open_session\n"
        "from cyberfw.core.workspace import open_manager\n"
        "settings = Settings(root_dir=Path.cwd())\n"
        "prepared = prepare_pipeline('recon-to-vuln', 'example.com', settings=settings,\n"
        "                            manager=open_manager(settings))\n"
        "session = open_session(settings.reports_dir, kind='pipeline', name='recon-to-vuln',\n"
        "                       session=None, stream=True)\n"
        "result = execute_pipeline(prepared, session=session, wordlist=None, observer=RunObserver())\n"
        "assert not result.succeeded()\n"
    )

    run = subprocess.run(
        [sys.executable, "-c", script],
        cwd=settings.root_dir,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "PYTHONUTF8": "1"},
        timeout=120,
    )

    assert run.returncode == 0, run.stderr
    assert (run.stdout, run.stderr) == ("", "")


class _Ends(RunObserver):
    """Keeps the done events."""

    def __init__(self) -> None:
        self.ends: list[StepEvent] = []

    def on_step(self, event: StepEvent) -> None:
        if event.kind == "done":
            self.ends.append(event)


def test_the_scan_ends_with_its_result(settings: Settings, manager: ToolManager) -> None:
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)
    session = open_session(settings.reports_dir, kind="pipeline", name="recon-to-vuln", session=None, stream=True)
    seen = _Ends()

    result = execute_pipeline(prepared, session=session, wordlist=None, observer=seen)

    assert [event.step for event in seen.ends] == ["scan"] and seen.ends[0].summary is result


def test_the_scan_still_ends_when_closing_the_manager_fails(settings: Settings, manager: ToolManager) -> None:
    def stuck() -> None:
        raise OSError("connection pool [stuck]")

    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)
    session = open_session(settings.reports_dir, kind="pipeline", name="recon-to-vuln", session=None, stream=True)
    seen = _Ends()

    with pytest.MonkeyPatch.context() as patch:  # the fixture closes the real manager afterwards
        patch.setattr(manager, "close", stuck)
        with pytest.raises(OSError, match="stuck"):
            execute_pipeline(prepared, session=session, wordlist=None, observer=seen)

    assert [event.step for event in seen.ends] == ["scan"]
    assert isinstance(seen.ends[0].summary, PipelineResult) and seen.ends[0].summary.succeeded()


def test_a_plan_lists_each_stage_with_what_it_reads_and_its_tool_state(
    settings: Settings, manager: ToolManager
) -> None:
    (settings.tools_dir / "nuclei").unlink()

    plan = plan_of(prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager))

    assert [(s.index, s.tool, s.stage, s.consumes, s.state) for s in plan.stages] == [
        (1, "subfinder", "subdomains", "seed", "ready"),
        (2, "httpx", "live_http", "seed, subdomains", "ready"),
        (3, "httpx", "leads", "live_http", "ready"),
        (4, "nuclei", "vulns", "live_http, leads", "not installed"),
    ]
    assert plan.blocking == (Blocker("vulns", "nuclei", "not installed"),) and not plan.ready
    assert (plan.name, plan.target, plan.warnings) == ("recon-to-vuln", "example.com", ())


def test_a_planned_stage_shows_its_own_options_and_the_stage_it_reads(
    settings: Settings, manager: ToolManager
) -> None:
    nodes = [
        Node(tool="subfinder", stage="subs"),
        Node(tool="httpx", stage="live", rate_limit=50),
        Node(tool="nuclei", stage="vulns", input_from="subs", severity="high", tags="cve", max_records=10),
    ]
    prepared = PreparedPipeline(
        name="custom", target=None, nodes=nodes, blocking=[], warnings=["subfinder works best with x"],
        states={"subfinder": "ready", "httpx": "ready", "nuclei": "ready"}, settings=settings, manager=manager,
    )

    plan = plan_of(prepared)

    assert [stage.consumes for stage in plan.stages] == ["seed", "subs", "subs"]
    assert [stage.options for stage in plan.stages] == [
        (), (("rate", "50"),), (("severity", "high"), ("tags", "cve"), ("max", "10")),
    ]
    assert plan.ready and plan.warnings == ("subfinder works best with x",)



@pytest.mark.parametrize(("flag", "warned"), [(None, False), (True, True)])
def test_a_yaml_pipeline_warns_only_about_options_the_user_gave(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    flag: bool | None, warned: bool,
) -> None:
    (settings.pipelines_dir).mkdir(exist_ok=True)
    (settings.pipelines_dir / "hosts.yaml").write_text("nodes:\n  - {tool: subfinder, stage: hosts}\n", encoding="utf-8")
    monkeypatch.setattr(scan, "resolve_gowitness", lambda flag, manager, tools_dir: True if flag is None else flag)
    manager = open_manager(settings)
    try:
        with caplog.at_level("WARNING"):
            scan.prepare_pipeline("hosts", "example.com", settings=settings, manager=manager, gowitness=flag)
    finally:
        manager.close()

    assert ("ignoring" in caplog.text) is warned


# -- stages the pipeline can do without ------------------------------------------------
_SITE = """\
nodes:
  - {tool: httpx, stage: live}
  - {tool: subfinder, stage: crawl, input_from: live, optional: true}
  - {tool: nuclei, stage: vulns, input_from: [live, crawl]}
  - {tool: ffuf, stage: secrets, input_from: crawl, optional: true}
"""


@pytest.fixture
def site_pipeline(settings: Settings) -> str:
    settings.pipelines_dir.mkdir()
    (settings.pipelines_dir / "site.yaml").write_text(_SITE, encoding="utf-8")
    return "site"


def _reads(prepared: PreparedPipeline) -> dict[str, str]:
    return {stage.stage: stage.consumes for stage in plan_of(prepared).stages}


def test_a_plan_names_every_stage_a_stage_reads(settings: Settings, manager: ToolManager, site_pipeline: str) -> None:
    prepared = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager)

    assert _reads(prepared) == {"live": "seed", "crawl": "live", "vulns": "live, crawl", "secrets": "crawl"}


def test_an_optional_stage_without_its_tool_is_left_out_with_what_reads_only_it(
    settings: Settings, manager: ToolManager, site_pipeline: str
) -> None:
    (settings.tools_dir / "subfinder").unlink()

    prepared = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager)

    assert prepared.ready and _reads(prepared) == {"live": "seed", "vulns": "live"}
    assert prepared.warnings == [
        "subfinder is not installed, so the crawl and secrets stages are left out: run `cyberfw init subfinder`"
    ]


def test_an_optional_stage_whose_tool_lacks_something_is_left_out(
    settings: Settings, manager: ToolManager, site_pipeline: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gowitness is of no use without a browser; an optional stage must not stop the run for it."""
    monkeypatch.setattr(manager.adapter_class("ffuf"), "missing_requirement", classmethod(lambda *_a: "It needs a browser."))

    prepared = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager)

    assert prepared.ready and "secrets" not in _reads(prepared)
    assert prepared.warnings == ["the secrets stage is left out: It needs a browser."]


def test_a_stage_only_the_user_leaves_out_blocks_the_run_without_its_tool(
    settings: Settings, manager: ToolManager, site_pipeline: str
) -> None:
    file = settings.pipelines_dir / "site.yaml"
    file.write_text(_SITE.replace("optional: true", "optional: skip"), encoding="utf-8")
    (settings.tools_dir / "subfinder").unlink()

    prepared = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager)
    by_hand = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager, skip=["subfinder"])

    assert prepared.blocking == [("crawl", "subfinder", "not installed")] and prepared.warnings == []
    assert by_hand.ready and _reads(by_hand) == {"live": "seed", "vulns": "live"}


def test_an_optional_tool_the_registry_does_not_list_is_left_out_without_a_word(
    settings: Settings, manager: ToolManager
) -> None:
    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)

    assert "katana" not in manager.registry.names()
    assert _reads(prepared) == {
        "subdomains": "seed", "live_http": "seed, subdomains", "leads": "live_http", "vulns": "live_http, leads",
    }
    assert prepared.warnings == []


@pytest.mark.parametrize("name", ["subfinder", "crawl"], ids=["by tool", "by stage"])
def test_a_stage_can_be_skipped(settings: Settings, manager: ToolManager, site_pipeline: str, name: str) -> None:
    prepared = prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager, skip=[name])

    assert _reads(prepared) == {"live": "seed", "vulns": "live"} and prepared.warnings == []


@pytest.mark.parametrize("name", ["nuclei", "no-such-tool"])
def test_a_stage_the_pipeline_needs_cannot_be_skipped(
    settings: Settings, manager: ToolManager, site_pipeline: str, name: str
) -> None:
    with pytest.raises(RegistryError, match=f"cannot skip '{name}'.*can do without ffuf, subfinder"):
        prepare_pipeline(site_pipeline, "example.com", settings=settings, manager=manager, skip=[name])


def test_a_required_stage_left_with_nothing_to_read_is_an_error(settings: Settings, manager: ToolManager) -> None:
    settings.pipelines_dir.mkdir()
    (settings.pipelines_dir / "odd.yaml").write_text(
        "nodes:\n  - {tool: httpx, stage: live, optional: true}\n  - {tool: nuclei, stage: vulns}\n", encoding="utf-8"
    )

    with pytest.raises(RegistryError, match="'vulns' reads only live"):
        prepare_pipeline("odd", "example.com", settings=settings, manager=manager, skip=["httpx"])


def test_what_a_tool_says_about_its_run_is_passed_on() -> None:
    result = PipelineResult(nodes=[NodeResult(node=Node(tool="urlfinder", stage="archive"), notes=["an archive is down"])])
    seen = Recorder()

    scan.send_tool_notes(result, seen)

    assert seen.notes == [Note("warn", "urlfinder: an archive is down")]


def test_a_second_stage_of_a_needed_tool_is_skipped_by_its_own_name(settings: Settings, manager: ToolManager) -> None:
    def prepare(name: str) -> PreparedPipeline:
        return prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager, skip=[name])

    assert "leads" not in _reads(prepare("leads"))
    with pytest.raises(RegistryError, match="cannot skip 'httpx': this pipeline can do without dnsx, katana, leads"):
        prepare("httpx")


def test_a_needed_tool_that_is_missing_blocks_and_is_not_warned_of_as_well(settings: Settings, manager: ToolManager) -> None:
    (settings.tools_dir / "httpx").unlink()

    prepared = prepare_pipeline("recon-to-vuln", "example.com", settings=settings, manager=manager)

    assert prepared.blocking == [("live_http", "httpx", "not installed")] and prepared.warnings == []
