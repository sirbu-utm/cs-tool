"""A stuck tool is stopped and a busy one is not: the judgement on a clock of its own, then
real processes under ``run_stage`` and the engine."""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

from cyberfw.config import Settings
from cyberfw.exceptions import ExecutionError, StalledError
from cyberfw.manager import ToolManager
from cyberfw.manager.registry import ToolRegistry, ToolSpec
from cyberfw.pipeline import engine as engine_module
from cyberfw.pipeline.engine import Node, PipelineEngine, StageEvent
from cyberfw.pipeline.executor import run_stage
from cyberfw.pipeline.processes import ProcessGroup, Usage, _seconds
from cyberfw.pipeline.schemas import ToolRecord
from cyberfw.pipeline.watchdog import Watchdog
from cyberfw.plugin import BaseTool, ToolContext
from cyberfw.tools import adapter_for

IDLE = Usage(cpu=1.0, io=100)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Watched:
    """A watchdog and what it is told, ten seconds at a time."""

    def __init__(self, stall: float = 300, quiet: float = 1800) -> None:
        self.clock = Clock()
        self.dog = Watchdog(stall, quiet, clock=self.clock)
        self.cpu, self.io, self.done = 0.0, 0, 0

    def run(
        self, seconds: int, *, cpu: float = 0.0, io: float = 0, requests: float | None = None, prints: bool = False
    ) -> str | None:
        """``cpu`` and ``io`` a second for so long; the first verdict that is not "fine"."""
        for _ in range(seconds // 10):
            self.clock.now += 10
            self.cpu, self.io = self.cpu + 10 * cpu, self.io + int(10 * io)
            if requests is not None:
                self.done += int(10 * requests)
                self.dog.progress(self.done, 100_000)
            if prints:
                self.dog.heard()
            if verdict := self.dog.check(Usage(self.cpu, self.io)):
                return verdict
        return None


class TestVerdict:
    def test_a_process_that_does_nothing_hangs(self) -> None:
        watched = Watched()

        assert watched.run(290) is None
        assert watched.run(30) == "it hung: no output and next to no activity for 5 min"

    @pytest.mark.parametrize("sign", [{"cpu": 0.05}, {"io": 6}, {"prints": True}], ids=["CPU", "network", "output"])
    def test_any_sign_of_life_is_enough(self, sign: dict[str, float]) -> None:
        assert Watched().run(1700, **sign) is None  # type: ignore[arg-type]

    def test_waking_up_now_and_then_is_no_sign_of_life(self) -> None:
        assert "it hung" in (Watched().run(400, cpu=0.002, io=0.2) or "")

    def test_a_busy_process_that_never_prints_is_in_a_loop(self) -> None:
        watched = Watched(quiet=900)

        assert watched.run(890, cpu=1.0) is None
        assert watched.run(20, cpu=1.0) == "it has been busy for 15 min without printing anything, as in an endless loop"

    def test_progress_that_stops_is_stuck_however_busy_it_looks(self) -> None:
        watched = Watched()

        assert watched.run(600, cpu=0.5, requests=150) is None
        assert watched.run(290, cpu=0.5, io=50, requests=0) is None
        assert watched.run(30, cpu=0.5, io=50, requests=0) == "its progress stopped for 5 min at 90,000 of 100,000"

    def test_a_crawl_at_the_end_is_a_standstill_and_a_slow_scan_is_not(self) -> None:
        watched = Watched()
        watched.run(300, requests=200)

        assert "its progress all but stopped" in (watched.run(700, requests=0.5) or "")
        assert Watched().run(3000, requests=0.5) is None  # as slow, from the start

    def test_a_scan_held_up_by_a_silent_address_is_not_stuck(self) -> None:
        """nuclei on a port that takes connections and says nothing: from 200 requests a second to 3."""
        watched = Watched()
        watched.run(300, requests=200)

        assert watched.run(1200, requests=3) is None

    def test_a_tool_that_freezes_after_its_last_report_is_noticed_as_soon(self) -> None:
        """It no longer repeats its number: nothing comes any more, however far it had got."""
        watched = Watched()
        watched.run(600, cpu=0.5, requests=150)

        assert watched.run(290, cpu=0.5) is None
        assert "its progress stopped for 5 min at 90,000" in (watched.run(20, cpu=0.5) or "")

    def test_two_reports_read_at_once_are_no_pace(self) -> None:
        """cyberfw was busy for a moment and reads ffuf's redraws a microsecond apart."""
        clock = Clock()
        dog = Watchdog(300, 1800, clock=clock)
        for second in range(1500):
            clock.now += 1
            dog.progress(100 * second, 1_000_000)
            if second % 100 == 50:
                clock.now += 1e-6
                dog.progress(100 * second + 60, 1_000_000)
            assert second % 10 or dog.check(None) is None

    def test_where_reads_and_writes_are_not_counted_any_cpu_time_is_life(self) -> None:
        verdicts = []
        for cpu in (0.02, 0.0):  # each ten seconds
            clock = Clock()
            dog = Watchdog(300, 1800, clock=clock)
            for n in range(40):
                clock.now += 10
                verdict = dog.check(Usage(cpu * n, None))
            verdicts.append(verdict)

        assert verdicts[0] is None and "it hung" in (verdicts[1] or "")

    def test_findings_are_progress_too(self) -> None:
        assert Watched().run(900, requests=0, prints=True) is None

    def test_a_computer_that_slept_does_not_make_a_tool_stuck(self) -> None:
        watched = Watched()
        watched.run(200)
        watched.clock.now += 8 * 3600

        assert watched.run(290) is None
        assert "it hung" in (watched.run(40) or "")

    def test_without_the_system_s_counters_only_output_counts(self) -> None:
        clock = Clock()
        dog = Watchdog(300, 900, clock=clock)
        verdicts = []
        for _ in range(95):
            clock.now += 10
            verdicts.append(dog.check(None))

        assert verdicts[:89] == [None] * 89 and "endless loop" in (verdicts[-1] or "")


@pytest.mark.parametrize(
    ("clock", "seconds"), [("00:01.25", 1.25), ("12:03", 723.0), ("1:00:01", 3601.0), ("2-00:00:01", 172801.0), ("?", 0.0)]
)
def test_ps_time_is_read_as_seconds(clock: str, seconds: float) -> None:
    assert _seconds(clock) == seconds


# -- real processes -----------------------------------------------------------------------------
HANG = "import time; print('{\"n\": 1}', flush=True); time.sleep(60)"
#: Prints a finding, then nothing, however hard it works.
LOOP = "print('{\"n\": 1}', flush=True)\nwhile True: pass"


def _record(line: str, lineno: int) -> ToolRecord:
    return ToolRecord(tool="t", line_number=lineno, raw=line, target=line, kind="host")


async def _run(code: str, **options: object) -> list[ToolRecord]:
    return await run_stage(  # type: ignore[arg-type]
        [sys.executable, "-c", code], tool="t", stage="s", context=None, parse_line=_record, **options
    )


@pytest.mark.parametrize(
    ("code", "limits", "why"),
    [(HANG, (1.0, 60.0), "it hung"), (LOOP, (0.5, 4.0), "endless loop")],
    ids=["hangs", "loops"],
)
async def test_a_stuck_process_is_stopped_with_what_it_found(code: str, limits: tuple[float, float], why: str) -> None:
    started = time.monotonic()

    with pytest.raises(StalledError, match=f"t got stuck and was stopped: .*{why}") as caught:
        await _run(code, stall_timeout=limits[0], quiet_limit=limits[1])

    assert time.monotonic() - started < 20
    assert [record.raw for record in caught.value.partial_records] == ['{"n": 1}']


async def test_a_busy_process_is_left_to_finish() -> None:
    code = "import time\nend = time.time() + 2.5\nwhile time.time() < end: pass\nprint('done')"

    assert [record.raw for record in await _run(code, stall_timeout=0.8, quiet_limit=30)] == ["done"]


async def test_the_watch_can_be_turned_off() -> None:
    code = "import time; time.sleep(1.5); print('done')"

    assert len(await _run(code, stall_timeout=0)) == 1


async def test_progress_redrawn_in_place_is_read_before_its_line_ends() -> None:
    """ffuf draws its progress over and over in one line."""
    code = (
        "import sys, time\n"
        "for n in range(4):\n"
        "    sys.stderr.write(f'\\r:: Progress: [{n}/9] :: Errors: 0 ::'); sys.stderr.flush(); time.sleep(0.2)\n"
        "sys.stderr.write('\\nbye\\n')\n"
    )
    seen: list[tuple[int, int]] = []
    lines: list[str] = []

    async def on_progress(done: int, total: int) -> None:
        seen.append((done, total))

    async def on_stderr(line: str) -> None:
        lines.append(line)

    ffuf = adapter_for(ToolSpec(name="ffuf", repo="org/ffuf"), Path("ffuf"))
    await _run(code, read_progress=ffuf.progress, on_progress=on_progress, on_stderr=on_stderr)

    assert seen[0] == (0, 9) and seen[-1] == (3, 9) and len(set(seen)) >= 3
    assert lines[-1] == "bye" and lines[0].count("Progress") == 4  # the line itself still comes whole


async def test_a_line_redrawn_in_place_is_output() -> None:
    code = (
        "import sys, time\n"
        "for n in range(12):\n"
        "    sys.stderr.write(f'\\rwaiting {n}s'); sys.stderr.flush(); time.sleep(0.4)\n"
        "print('done')\n"
    )

    assert len(await _run(code, stall_timeout=2.0)) == 1


async def test_an_error_after_the_progress_stays_in_the_tail() -> None:
    code = "import sys; sys.stderr.write('\\r:: Progress: [3/9] ::\\rthe disk is full\\n'); sys.exit(1)"
    ffuf = adapter_for(ToolSpec(name="ffuf", repo="org/ffuf"), Path("ffuf"))

    with pytest.raises(ExecutionError) as caught:
        await _run(code, read_progress=ffuf.progress)

    assert caught.value.stderr_tail == ["the disk is full"]


@pytest.mark.parametrize("answer", [None, 7, (1, 2, 3)], ids=["raises", "a number", "three"])
async def test_a_plugin_s_own_attribute_called_progress_costs_nothing(answer: object) -> None:
    def progress(text: str) -> object:
        if answer is None:
            raise TypeError("takes no text")
        return answer

    found = await _run("import sys; print('found'); print('note', file=sys.stderr)", read_progress=progress, stall_timeout=30)

    assert [record.raw for record in found] == ["found"]


@pytest.mark.skipif(sys.platform == "win32", reason="a Job Object holds every child")
async def test_a_child_that_left_the_group_does_not_hold_the_stage() -> None:
    code = (
        "import subprocess, time\n"
        "subprocess.Popen(['sleep', '40'], start_new_session=True)\n"
        "print('found', flush=True)\ntime.sleep(60)\n"
    )
    started = time.monotonic()

    with pytest.raises(StalledError) as caught:
        await _run(code, stall_timeout=1.5)

    assert time.monotonic() - started < 20 and len(caught.value.partial_records) == 1


@pytest.mark.skipif(sys.platform == "darwin", reason="only CPU time is counted there")
async def test_one_connection_a_second_is_activity() -> None:
    """A port scanner with a low rate limit and nothing to report."""
    code = (
        "import socket, time\n"
        "for n in range(8):\n"
        "    for port in range(20001, 20009):\n"
        "        s = socket.socket(); s.settimeout(0.05); s.connect_ex(('127.0.0.1', port)); s.close(); time.sleep(0.1)\n"
        "print('done')\n"
    )

    assert len(await _run(code, stall_timeout=2.5)) == 1


async def test_a_group_tells_what_it_has_used() -> None:
    group = ProcessGroup()
    assert group.usage() is None
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-c", "while True: pass", **group.spawn_options()
    )
    try:
        group.adopt(process.pid)
        await asyncio.sleep(1.0)
        first = await asyncio.to_thread(group.usage)
        await asyncio.sleep(1.0)
        second = await asyncio.to_thread(group.usage)
    finally:
        group.close()
        await process.wait()

    assert first is not None and second is not None
    assert second.cpu - first.cpu > 0.3


def test_nuclei_says_how_far_it_is() -> None:
    nuclei = adapter_for(ToolSpec(name="nuclei", repo="org/nuclei"), Path("nuclei"))
    line = '{"duration":"0:00:40","errors":"12","percent":"36","requests":"7848","rps":"194","total":"21762"}'

    assert nuclei.progress(line) == (7848, 21762)
    assert nuclei.progress(line[:40]) is None and nuclei.progress("[INF] Templates loaded: 11736") is None
    assert "-stats-json" in nuclei.build_cmd(ToolContext(target="https://example.com"))


# -- the engine -----------------------------------------------------------------------------------
class _Scripted(BaseTool):
    """Runs a Python script per target: a target called ``stuck…`` hangs."""

    per_target = True
    code = (
        "import sys, time\nprint(sys.argv[1], flush=True)\n"
        "if sys.argv[1].startswith('stuck'): time.sleep(60)\nprint(sys.argv[1] + ' done', flush=True)"
    )

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        return [sys.executable, "-c", self.code, ctx.target or "+".join(ctx.inputs)]

    def parse_line(self, line: str, lineno: int) -> ToolRecord:
        return ToolRecord(tool=self.name, line_number=lineno, raw=line, target=line.split()[0], kind="host")


class _Whole(_Scripted):
    per_target = False

    @property
    def input_flag(self) -> str | None:
        return "-l"


def _engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **tools: type[BaseTool]) -> PipelineEngine:
    settings = Settings(root_dir=tmp_path, stall_timeout=2.0, concurrency=2)
    specs = {name: ToolSpec(name=name, source="local", path=sys.executable) for name in tools}
    engine = PipelineEngine(settings, ToolManager(settings, ToolRegistry(specs)))
    monkeypatch.setattr(engine, "build_tool", lambda name: tools[name](specs[name], Path(sys.executable)))
    return engine


class _Seeds(_Scripted):
    """Lists the targets of the test."""

    per_target = False
    targets: tuple[str, ...] = ()

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        return [sys.executable, "-c", f"print({chr(10).join(self.targets)!r})"]


def _seeds(*names: str) -> type[_Seeds]:
    return type("_These", (_Seeds,), {"targets": names})


async def test_only_the_stuck_target_is_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = _engine(tmp_path, monkeypatch, seeds=_seeds("a", "stuck", "b", "c"), scan=_Scripted)

    result = await engine.run([Node(tool="seeds", stage="seeds"), Node(tool="scan", stage="scan")], "x")

    scan = result.nodes[1]
    assert scan.ok and not scan.stalled
    assert [record.raw for record in result.records if record.tool == "scan"] == ["a", "a done", "stuck", "b", "b done", "c", "c done"]
    (note,) = scan.notes
    assert note.startswith("stuck: scan got stuck and was stopped: it hung") and note.endswith("so its results are incomplete")


async def test_a_tool_that_keeps_getting_stuck_is_given_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = [f"stuck{n}" for n in range(9)]
    engine = _engine(tmp_path, monkeypatch, seeds=_seeds(*names), scan=_Scripted)
    started = time.monotonic()

    result = await engine.run([Node(tool="seeds", stage="seeds"), Node(tool="scan", stage="scan")], "x")

    scan = result.nodes[1]
    assert not scan.ok and scan.stalled
    assert "got stuck 3 times in a row and was given up" in (scan.error or "")
    assert 3 <= scan.count < 6 and time.monotonic() - started < 30


async def test_what_a_stuck_tool_found_goes_on_to_the_next_stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A tool with all its targets in one process: that is stopped, not the scan."""
    engine = _engine(tmp_path, monkeypatch, seeds=_seeds("stuck-list"), whole=_Whole, after=_Scripted)
    nodes = [Node(tool="seeds", stage="seeds"), Node(tool="whole", stage="whole"), Node(tool="after", stage="after")]
    monkeypatch.setattr(_Scripted, "code", _Scripted.code.replace("print(sys.argv[1], flush=True)", "print('found', flush=True)", 1))

    result = await engine.run(nodes, "x")

    assert [(node.ok, node.stalled, node.skipped) for node in result.nodes] == [(True, False, False), (False, True, False), (True, False, False)]
    assert not result.succeeded()


# -- what a run has so far -------------------------------------------------------------------------
async def test_a_snapshot_has_what_arrived_and_says_what_is_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = _engine(tmp_path, monkeypatch, seeds=_seeds("stuck"), scan=_Scripted, after=_Scripted)
    engine.settings.stall_timeout = 0
    nodes = [Node(tool=name, stage=name) for name in ("seeds", "scan", "after")]
    monkeypatch.setattr(engine_module, "_SNAPSHOT_EVERY", 0.2)
    monkeypatch.setattr(engine_module, "_SNAPSHOT_GAP", 0.05)
    handed_out = []

    async def on_snapshot(result: engine_module.PipelineResult) -> None:
        handed_out.append(result)

    engine.set_snapshot_callback(on_snapshot)
    run = asyncio.ensure_future(engine.run(nodes, "x"))
    while not any(record.tool == "scan" for record in (handed_out[-1].records if handed_out else [])):
        await asyncio.sleep(0.05)
    run.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run

    for result in (handed_out[-1], engine.snapshot()):  # while it ran, and once it was stopped
        assert result.unfinished and not result.succeeded()
        assert [(node.ok, node.skipped, node.unfinished, node.count) for node in result.nodes] == [
            (True, False, False, 1), (False, False, True, 1), (False, True, True, 0),
        ]
        assert [record.raw for record in result.records] == ["stuck", "stuck"]


async def test_a_report_that_cannot_be_written_does_not_stop_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    engine = _engine(tmp_path, monkeypatch, seeds=_seeds("a"), scan=_Scripted)
    calls: list[int] = []

    async def on_snapshot(_result: object) -> None:
        calls.append(1)
        raise OSError("the disk is full")

    engine.set_snapshot_callback(on_snapshot)
    monkeypatch.setattr(engine_module, "_SNAPSHOT_GAP", 0.0)
    with caplog.at_level("WARNING", logger="cyberfw.engine"):
        result = await engine.run([Node(tool="seeds", stage="seeds"), Node(tool="scan", stage="scan")], "x")

    assert result.succeeded() and caplog.text.count("the disk is full") == 1  # said once, tried each time


async def test_a_stuck_stage_hands_on_each_port_once_and_no_more_than_its_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Ports(_Whole):
        code = "import time\nfor port in (80, 80, 443, 22, 25): print(f'a:{port}', flush=True)\ntime.sleep(60)"

        def parse_line(self, line: str, lineno: int) -> ToolRecord:
            return ToolRecord(tool=self.name, line_number=lineno, raw=line, target=line, kind="port")

    engine = _engine(tmp_path, monkeypatch, scan=Ports)

    result = await engine.run([Node(tool="scan", stage="scan", max_records=3)], "x")

    assert [record.target for record in result.records] == ["a:80", "a:443", "a:22"]
    assert (result.nodes[0].stalled, result.nodes[0].count, result.nodes[0].cut) == (True, 3, 1)


async def test_a_single_process_passes_its_progress_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Counting(_Whole):
        code = "import sys; [print(f'at {n}', file=sys.stderr) for n in (1, 7)]"

        def progress(self, text: str) -> tuple[int, int] | None:
            return (int(text.split()[1]), 9) if text.startswith("at ") else None

    engine = _engine(tmp_path, monkeypatch, scan=Counting)
    events: list[StageEvent] = []

    async def on_stage(event: StageEvent) -> None:
        events.append(event)

    engine.set_stage_callback(on_stage)
    await engine.run([Node(tool="scan", stage="scan")], "x")

    assert [(event.done, event.total) for event in events if event.kind == "progress"] == [(1, 9), (7, 9)]
