"""Unit tests for the PipelineEngine using a stubbed tool adapter.

The engine is tested end-to-end but with a fake child process, so no real
security binary is required (and no network is touched).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from cyberfw.config import Settings
from cyberfw.exceptions import ExecutionError
from cyberfw.manager import ToolManager
from cyberfw.manager.registry import load_registry
from cyberfw.pipeline.context import SessionContext
from cyberfw.pipeline.engine import Node, PipelineEngine, StageEvent
from cyberfw.pipeline.schemas import SubfinderResult, ToolRecord
from cyberfw.plugin import BaseTool, ToolContext, ToolSpec


class _StubTool(BaseTool):
    """Adapter whose ``build_cmd`` runs a tiny JSONL printer for the target."""

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        target = ctx.target or (ctx.inputs[0] if ctx.inputs else "")
        return [sys.executable, str(self.binary), target]


class _CaptureCmdTool(BaseTool):
    """Adapter that records the argv it receives (for threading regression test).

    This mimics real adapters (httpx, nuclei, subfinder, naabu) which prefer
    `input_file` with `-l` when available, and only fall back to `target` with `-u`
    when there's no input file.
    """

    last_cmd: list[str] | None = None

    @property
    def input_flag(self) -> str | None:
        return "-l"

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [sys.executable, str(self.binary)]
        if ctx.target:
            cmd += ["-u", ctx.target]
        elif ctx.input_file:
            cmd += ["-l", str(ctx.input_file)]
        _CaptureCmdTool.last_cmd = cmd
        return cmd


class _PerTargetTool(BaseTool):
    per_target = True

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        return [ctx.target or ""]


class _CaptureCtxTool(BaseTool):
    """Records the ToolContext it was built with (controls + prepared inputs),
    then runs a no-op so the stage succeeds with no records."""

    seen: ToolContext | None = None

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        type(self).seen = ctx
        return [sys.executable, "-c", "pass"]


def _make_engine(tmp_path: Path, registry_path: Path) -> PipelineEngine:
    settings = Settings(root_dir=tmp_path, reports_dir=tmp_path / "reports")
    settings.ensure_dirs()
    registry = load_registry(registry_path)
    manager = ToolManager(settings, registry)
    context = SessionContext(tmp_path / "reports", "sess")
    return PipelineEngine(settings, manager, context=context)


def _stub_binary(tmp_path: Path) -> Path:
    script = tmp_path / "stub_probe.py"
    script.write_text(
        'import json, sys\n'
        't = sys.argv[1] if len(sys.argv) > 1 else "seed.example.com"\n'
        'sys.stdout.write(json.dumps({"host": t, "source": "stub"}) + "\\n")\n',
        encoding="utf-8",
    )
    return script


class TestEngine:
    async def test_runs_single_node_and_records(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="subdomains")], seed="seed.example.com")
        assert result.succeeded()
        assert len(result.records) == 1
        assert result.records[0].target == "seed.example.com"
        assert result.totals_by_tool["subfinder"] == 1

    async def test_scan_controls_from_settings_reach_the_stage(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "nuclei:\n  repo: org/nuclei\n  asset_patterns: []\n  binary: stub.py\n", encoding="utf-8"
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.severity = "high"
        engine.settings.rate_limit = 10
        capture = _CaptureCtxTool(engine.tool_manager.spec("nuclei"), tmp_path / "stub.py")
        engine.build_tool = lambda name: capture  # type: ignore[method-assign]

        await engine.run([Node(tool="nuclei", stage="vulns")], seed="example.com")

        assert _CaptureCtxTool.seen is not None
        assert _CaptureCtxTool.seen.controls.severity == "high"
        assert _CaptureCtxTool.seen.controls.rate_limit == 10

    async def test_a_node_option_overrides_the_run_wide_control(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "nuclei:\n  repo: org/nuclei\n  asset_patterns: []\n  binary: stub.py\n", encoding="utf-8"
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.severity = "low"  # the run-wide default
        capture = _CaptureCtxTool(engine.tool_manager.spec("nuclei"), tmp_path / "stub.py")
        engine.build_tool = lambda name: capture  # type: ignore[method-assign]

        await engine.run([Node(tool="nuclei", stage="vulns", severity="critical")], seed="example.com")

        assert _CaptureCtxTool.seen is not None
        assert _CaptureCtxTool.seen.controls.severity == "critical"  # the node wins for its stage

    async def test_a_node_without_an_option_falls_back_to_the_run_wide_control(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "nuclei:\n  repo: org/nuclei\n  asset_patterns: []\n  binary: stub.py\n", encoding="utf-8"
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.rate_limit = 7
        capture = _CaptureCtxTool(engine.tool_manager.spec("nuclei"), tmp_path / "stub.py")
        engine.build_tool = lambda name: capture  # type: ignore[method-assign]

        await engine.run([Node(tool="nuclei", stage="vulns")], seed="example.com")

        assert _CaptureCtxTool.seen is not None
        assert _CaptureCtxTool.seen.controls.rate_limit == 7

    async def test_excluded_hosts_are_not_scanned_downstream(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: two.py\n"
            "httpx:\n  repo: org/httpx\n  asset_patterns: []\n  binary: cap.py\n",
            encoding="utf-8",
        )
        two_hosts = tmp_path / "two.py"
        two_hosts.write_text(
            'import json, sys\n'
            'for h in ("api.example.com", "x.dev.example.com"):\n'
            '    sys.stdout.write(json.dumps({"host": h, "source": "stub"}) + "\\n")\n',
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.exclude = ["*.dev.example.com"]
        discover = _StubTool(engine.tool_manager.spec("subfinder"), two_hosts)
        capture = _CaptureCtxTool(engine.tool_manager.spec("httpx"), tmp_path / "cap.py")
        engine.build_tool = lambda name: discover if name == "subfinder" else capture  # type: ignore[method-assign]

        result = await engine.run(
            [Node(tool="subfinder", stage="subs"), Node(tool="httpx", stage="live")], seed="example.com"
        )

        # The discovery record for the excluded host is kept...
        assert {r.target for r in result.records} == {"api.example.com", "x.dev.example.com"}
        # ...but the next stage only scans the in-scope host.
        assert _CaptureCtxTool.seen is not None
        assert _CaptureCtxTool.seen.inputs == ["api.example.com"]
        assert result.excluded == ["x.dev.example.com"]

    async def test_max_records_caps(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        script = tmp_path / "many.py"
        script.write_text(
            'import json, sys\n'
            'for i in range(10):\n'
            '    sys.stdout.write(json.dumps({"host": f"h{i}.x"}) + "\\n")\n',
            encoding="utf-8",
        )
        stub = _StubTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="sub", max_records=3)], seed="x")
        assert result.succeeded()
        assert len(result.records) == 3

    async def test_crash_recorded_not_raised(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        script = tmp_path / "crash.py"
        script.write_text("import sys\nsys.exit(9)\n", encoding="utf-8")
        stub = _StubTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="x")
        assert not result.succeeded()
        assert result.nodes[0].ok is False
        assert result.nodes[0].error is not None

    async def test_build_cmd_toolnotfound_is_clean_stage_failure(self, tmp_path: Path) -> None:
        """A pre-flight ToolNotFoundError (e.g. Ffuf without a wordlist) must be a
        clean stage failure carrying the message — not a propagated traceback."""
        from cyberfw.exceptions import ToolNotFoundError

        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)

        class _NoWordlistTool(_StubTool):
            def build_cmd(self, ctx: ToolContext) -> list[str]:
                raise ToolNotFoundError("Ffuf needs a wordlist.")

        stub = _NoWordlistTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="fuzz")], seed="x")

        assert result.nodes[0].ok is False
        assert "wordlist" in (result.nodes[0].error or "")

    async def test_run_threads_extra_input_to_stages(self, tmp_path: Path) -> None:
        """engine.run(extra_input=...) must reach adapters (Ffuf wordlist path)."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        seen: list[str | None] = []

        class _RecordingTool(_StubTool):
            def build_cmd(self, ctx: ToolContext) -> list[str]:
                seen.append(ctx.extra_input)
                return super().build_cmd(ctx)

        stub = _RecordingTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        await engine.run(
            [Node(tool="subfinder", stage="sub")], seed="x", extra_input="/tmp/words.txt"
        )
        assert seen == ["/tmp/words.txt"]

    async def test_threads_records_between_nodes(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        script = tmp_path / "echo_one.py"
        script.write_text(
            'import json, sys\n'
            'sys.stdout.write(json.dumps({"host": sys.argv[1]}) + "\\n")\n',
            encoding="utf-8",
        )
        stub = _StubTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        # Two nodes; the second runs per_target? No — both single. Verify dedup threading:
        result = await engine.run(
            [Node(tool="subfinder", stage="a"), Node(tool="subfinder", stage="b")], seed="s.example.com"
        )
        assert len(result.records) == 2
        assert result.nodes[0].count == 1
        assert result.nodes[1].count == 1

    async def test_stage2_uses_input_file_not_seed(self, tmp_path: Path) -> None:
        """
        Regression test for the threading bug: stage 2+ must receive -l <input_file>
        with previous stage's results, NOT -u <original_seed>.

        This test uses an adapter that captures the command it receives.
        The stub binary echoes back whatever target it gets.
        """
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        script = tmp_path / "echo_target.py"
        script.write_text(
            'import json, sys\n'
            'sys.stdout.write(json.dumps({"host": sys.argv[1]}) + "\\n")\n',
            encoding="utf-8",
        )
        stub = _CaptureCmdTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        # Run a two-stage pipeline: seed "seed.example.com" -> stage "a" produces "a1.example.com"
        # Stage "b" should receive "a1.example.com" via input file, NOT "seed.example.com"
        await engine.run(
            [Node(tool="subfinder", stage="a"), Node(tool="subfinder", stage="b")], seed="seed.example.com"
        )

        # Stage 2 (node "b") should have been invoked with the output from stage 1
        assert _CaptureCmdTool.last_cmd is not None
        # The command should use -l <input_file> (threaded input), NOT -u <seed>
        cmd_str = " ".join(_CaptureCmdTool.last_cmd)
        assert "-l" in cmd_str, f"Stage 2 should use -l <input_file>, got: {cmd_str}"
        assert "-u" not in cmd_str, f"Stage 2 should NOT use -u <seed>, got: {cmd_str}"
        # The input file should be the stage-specific one (b.input for stage "b")
        assert "b.input" in cmd_str, f"Stage 2 should use its own input file, got: {cmd_str}"

    async def test_input_from_reads_a_named_earlier_stage_not_the_previous_one(self, tmp_path: Path) -> None:
        """nuclei/ffuf/gowitness must all fan out over httpx's live hosts, not over each other's findings."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        script = tmp_path / "append_x.py"
        script.write_text(
            'import json, sys\n'
            'sys.stdout.write(json.dumps({"host": sys.argv[1] + "x"}) + "\\n")\n',
            encoding="utf-8",
        )
        seen_inputs: list[list[str]] = []

        class _RecordingTool(_StubTool):
            def build_cmd(self, ctx: ToolContext) -> list[str]:
                seen_inputs.append(list(ctx.inputs))
                return super().build_cmd(ctx)

        stub = _RecordingTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run(
            [
                Node(tool="subfinder", stage="a"),
                Node(tool="subfinder", stage="b"),
                Node(tool="subfinder", stage="c", input_from="a"),
            ],
            seed="s",
        )

        # a: s -> sx ; b: sx -> sxx ; c reads a's output (sx), not b's (sxx)
        assert seen_inputs == [[], ["sx"], ["sx"]]
        assert [r.target for r in result.records] == ["sx", "sxx", "sxx"]

    async def test_input_from_unknown_stage_is_rejected_up_front(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        with pytest.raises(ValueError, match="input_from"):
            await engine.run(
                [Node(tool="subfinder", stage="a"), Node(tool="subfinder", stage="b", input_from="nope")],
                seed="s",
            )

    async def test_input_list_is_materialised_without_a_session_context(self, tmp_path: Path) -> None:
        """`run <tool> --list hosts.txt` without --save has no SessionContext but must still get -l <file>."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.context = None
        script = tmp_path / "copy_list.py"
        # The list only exists while the stage runs, so the tool copies what it was given.
        script.write_text(
            "import pathlib, sys\n"
            "given = pathlib.Path(sys.argv[sys.argv.index('-l') + 1]).read_text(encoding='utf-8')\n"
            "pathlib.Path(sys.argv[0]).with_name('listed.txt').write_text(given, encoding='utf-8')\n",
            encoding="utf-8",
        )
        stub = _CaptureCmdTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        node_result, _ = await engine._run_node(Node(tool="subfinder", stage="s"), None, ["a.example.com", "b.example.com"])

        assert node_result.ok, node_result.error
        assert _CaptureCmdTool.last_cmd is not None and "-l" in _CaptureCmdTool.last_cmd
        listed = (tmp_path / "listed.txt").read_text(encoding="utf-8").split()
        assert listed == ["a.example.com", "b.example.com"]
        assert not Path(_CaptureCmdTool.last_cmd[-1]).exists(), "the temp list is removed after the stage"

    async def test_adapter_can_normalise_inputs_before_they_are_materialised(self, tmp_path: Path, monkeypatch) -> None:
        """RustScan wants bare hosts in its --addresses file even when upstream handed over URLs / host:port."""
        from cyberfw.tools.rustscan import RustscanTool

        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "rustscan:\n  repo: org/rustscan\n  asset_patterns: []\n  binary: rustscan\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        adapter = RustscanTool(engine.tool_manager.spec("rustscan"), tmp_path / "rustscan")
        captured: list[list[str]] = []

        async def fake_run_stage(command, **kwargs):
            captured.append(command)
            return []

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        await engine._dispatch(
            adapter,
            ToolContext(inputs=["https://a.example.com/login", "10.0.0.1:8080", "a.example.com"]),
            Node(tool="rustscan", stage="ports"),
        )

        cmd = captured[0]
        addresses = Path(cmd[cmd.index("--addresses") + 1])
        assert addresses.read_text(encoding="utf-8").split() == ["a.example.com", "10.0.0.1"]

    @pytest.mark.parametrize(("own_limit", "expected_peak"), [(0, 2), (1, 1), (5, 2)])
    async def test_fan_out_honors_concurrency_limit(
        self, tmp_path: Path, monkeypatch, own_limit: int, expected_peak: int
    ) -> None:
        """The setting caps every tool; a tool may ask for less (gowitness), never for more."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.concurrency = 2
        adapter = _PerTargetTool(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        adapter.max_parallel = own_limit
        active = 0
        peak = 0

        async def fake_run_stage(command, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return [ToolRecord(tool="subfinder", target=command[0], kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        records = await engine._fan_out(
            adapter,
            ToolContext(inputs=[f"host-{index}" for index in range(5)]),
            Node(tool="subfinder", stage="fan-out"),
        )

        assert peak == expected_peak
        assert [record.target for record in records] == [f"host-{index}" for index in range(5)]

    async def test_fan_out_keeps_other_targets_when_one_crashes(self, tmp_path: Path, monkeypatch) -> None:
        """One unreachable host (ffuf/gowitness exits non-zero) must not discard the other 49."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        adapter = _PerTargetTool(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")

        async def flaky_run_stage(command, **kwargs):
            if command[0] == "host-1":
                raise ExecutionError("gowitness exited with code 1", exit_code=1, stderr_tail=["connection reset"])
            return [ToolRecord(tool="subfinder", target=command[0], kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", flaky_run_stage)
        records = await engine._fan_out(
            adapter,
            ToolContext(inputs=["host-0", "host-1", "host-2"]),
            Node(tool="subfinder", stage="fan-out"),
        )

        assert [record.target for record in records] == ["host-0", "host-2"]

    async def test_fan_out_fails_the_stage_only_when_every_target_fails(self, tmp_path: Path, monkeypatch) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        adapter = _PerTargetTool(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")

        async def always_fail(command, **kwargs):
            raise ExecutionError("boom", exit_code=1, stderr_tail=[])

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", always_fail)
        with pytest.raises(ExecutionError, match="all 2 target"):
            await engine._fan_out(
                adapter, ToolContext(inputs=["host-0", "host-1"]), Node(tool="subfinder", stage="fan-out")
            )

    async def test_fan_out_keeps_what_failing_targets_found(self, tmp_path: Path, monkeypatch) -> None:
        """A target that times out after some hits keeps them, whether or not its siblings succeed."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        adapter = _PerTargetTool(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")

        async def times_out_after_one_hit(command, **kwargs):
            found = [ToolRecord(tool="subfinder", target=f"{command[0]}/admin", kind="fuzz")]
            raise ExecutionError("ffuf timed out after 1s", partial_records=found)

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", times_out_after_one_hit)
        with pytest.raises(ExecutionError, match="all 2 target") as exc_info:
            await engine._fan_out(
                adapter, ToolContext(inputs=["host-0", "host-1"]), Node(tool="subfinder", stage="fan-out")
            )

        assert [r.target for r in exc_info.value.partial_records] == ["host-0/admin", "host-1/admin"]


class TestToolContextDefaults:
    def test_empty_context(self) -> None:
        ctx = ToolContext()
        assert ctx.target is None
        assert ctx.inputs == []
        assert ctx.input_file is None
        assert ctx.extra_input is None
        assert ctx.output_dir is None


class TestOutputDir:
    """Tools that write files of their own (gowitness screenshots) get the session directory."""

    @staticmethod
    def _capture(per_target: bool) -> type[BaseTool]:
        class _Capture(BaseTool):
            seen: list[Path | None] = []

            def build_cmd(self, ctx: ToolContext) -> list[str]:
                type(self).seen.append(ctx.output_dir)
                return ["unused"]

        _Capture.per_target = per_target
        return _Capture

    @pytest.mark.parametrize("per_target", [True, False], ids=["fan-out", "single-process"])
    async def test_stage_runs_with_the_session_dir(self, tmp_path: Path, monkeypatch, per_target: bool) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        adapter_cls = self._capture(per_target)
        adapter = adapter_cls(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        engine.build_tool = lambda name: adapter  # type: ignore[method-assign]

        async def no_process(command, **kwargs):
            return []

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", no_process)
        await engine.run([Node(tool="subfinder", stage="shots")], seed="https://example.com")

        assert engine.context is not None
        assert adapter_cls.seen == [engine.context.session_dir]  # type: ignore[attr-defined]


class TestUnsavedRunHostList:
    """`run --list` without --save has no session, so its host list goes to the temp dir — and must not stay."""

    @pytest.mark.parametrize("fails", [False, True], ids=["stage-ok", "stage-failed"])
    async def test_the_temporary_host_list_is_removed_after_the_stage(
        self, tmp_path: Path, monkeypatch, fails: bool
    ) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        settings = Settings(root_dir=tmp_path, reports_dir=tmp_path / "reports")
        settings.ensure_dirs()
        engine = PipelineEngine(settings, ToolManager(settings, load_registry(registry_path)), context=None)
        temp = tmp_path / "tmp"
        temp.mkdir()
        monkeypatch.setattr("cyberfw.pipeline.engine.tempfile.gettempdir", lambda: str(temp))
        adapter = _CaptureCmdTool(engine.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        engine.build_tool = lambda name: adapter  # type: ignore[method-assign]
        seen: list[str] = []

        async def reads_the_list(command, **kwargs):
            seen.append(Path(command[command.index("-l") + 1]).read_text(encoding="utf-8"))
            if fails:
                raise ExecutionError("subfinder exited with code 1", exit_code=1)
            return []

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", reads_the_list)
        await engine.run_single(
            Node(tool="subfinder", stage="subfinder"), ToolContext(inputs=["a.example.com", "b.example.com"])
        )

        assert seen == ["a.example.com\nb.example.com\n"], "the tool still gets its list"
        assert list(temp.iterdir()) == []


class TestBuildToolRedaction:
    """Every adapter the engine builds carries the run's redact_secrets setting."""

    @pytest.mark.parametrize("redact", [True, False])
    def test_gitleaks_adapter_inherits_the_setting(self, tmp_path: Path, redact: bool) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "gitleaks:\n  repo: org/gitleaks\n  asset_patterns: []\n  binary: gitleaks\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        binary = engine.settings.tools_dir / "gitleaks"
        binary.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        engine.settings.redact_secrets = redact

        adapter = engine.build_tool("gitleaks")

        assert adapter.redact_secrets is redact
        assert ("--redact" in adapter.build_cmd(ToolContext(target=str(tmp_path)))) is redact


class TestBuildToolDependencyCheck:
    """RustScan's Nmap dependency degrades gracefully: warn, never block."""

    async def test_missing_dependency_warns_but_still_builds(
        self, tmp_path: Path, monkeypatch, caplog
    ) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "rustscan:\n"
            "  repo: org/rustscan\n"
            "  asset_patterns: []\n"
            "  binary: rustscan\n"
            '  check_deps: ["nmap"]\n',
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        binary = engine.settings.tools_dir / "rustscan"
        binary.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        binary.chmod(0o755)

        monkeypatch.setattr("shutil.which", lambda *_args, **_kwargs: None)
        with caplog.at_level("WARNING", logger="cyberfw.engine"):
            adapter = engine.build_tool("rustscan")

        assert adapter.name == "rustscan"
        assert any("nmap" in record.message for record in caplog.records)

    async def test_present_dependency_stays_quiet(self, tmp_path: Path, monkeypatch, caplog) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "rustscan:\n"
            "  repo: org/rustscan\n"
            "  asset_patterns: []\n"
            "  binary: rustscan\n"
            '  check_deps: ["nmap"]\n',
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        binary = engine.settings.tools_dir / "rustscan"
        binary.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        binary.chmod(0o755)

        monkeypatch.setattr("shutil.which", lambda *_args, **_kwargs: "/usr/bin/nmap")
        with caplog.at_level("WARNING", logger="cyberfw.engine"):
            engine.build_tool("rustscan")

        assert not caplog.records


class TestContextStoreLifecycle:
    async def test_stage_files_are_released_once_the_stage_is_over(self, tmp_path: Path, monkeypatch) -> None:
        """The store keeps a stage's JSONL file open while records stream in; the engine
        must close it when the stage finishes, so nothing outlives the run."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]
        assert engine.context is not None

        await engine.run([Node(tool="subfinder", stage="sub")], seed="seed.example.com")

        opens = 0
        real_open = Path.open

        def counting_open(self: Path, *args, **kwargs):
            nonlocal opens
            opens += 1
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", counting_open)
        engine.context.append("sub", ToolRecord(tool="subfinder", target="late.example.com", kind="host"))
        engine.context.close()

        assert opens == 1, "the stage file was still open after the run"


class TestStageTimeout:
    async def test_a_hung_tool_is_a_clean_stage_failure(self, tmp_path: Path) -> None:
        """Without a limit a stuck scanner blocks the whole pipeline until Ctrl+C;
        with ``stage_timeout`` it becomes an ordinary failed NodeResult."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: hang.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.stage_timeout = 0.3
        script = tmp_path / "hang.py"
        script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
        stub = _StubTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="x")

        assert not result.succeeded()
        assert result.nodes[0].error is not None
        assert "timed out" in result.nodes[0].error

    @pytest.mark.parametrize(
        ("tail", "timeout", "why"),
        [("time.sleep(30)", 0.5, "timed out"), ("sys.exit(9)", None, "exited with code 9")],
        ids=["timeout", "non-zero-exit"],
    )
    async def test_findings_before_the_failure_stay_in_the_result(
        self, tmp_path: Path, tail: str, timeout: float | None, why: str
    ) -> None:
        """The stage still fails, but what it found before failing reaches the report."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: partial.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        engine.settings.stage_timeout = timeout
        script = tmp_path / "partial.py"
        script.write_text(
            "import json, sys, time\n"
            "print(json.dumps({'host': 'early.example.com'}), flush=True)\n"
            f"{tail}\n",
            encoding="utf-8",
        )
        stub = _StubTool(engine.tool_manager.spec("subfinder"), script)
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="x")

        assert result.nodes[0].ok is False
        assert why in (result.nodes[0].error or "")
        assert result.nodes[0].count == 1
        assert [r.target for r in result.records] == ["early.example.com"]


class TestRunSingle:
    async def test_public_single_node_entry_point(self, tmp_path: Path) -> None:
        """``cyberfw run`` drives one node through the same fan-out/timeout/error handling
        as a pipeline stage, via a public method rather than the engine's internals."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        node_result, records = await engine.run_single(
            Node(tool="subfinder", stage="subfinder"), ToolContext(target="seed.example.com")
        )

        assert node_result.ok
        assert [r.target for r in records] == ["seed.example.com"]


class TestMissingBinaryIsAStageFailure:
    async def test_uninstalled_tool_fails_its_stage_and_the_rest_still_runs(self, tmp_path: Path) -> None:
        """A registered tool whose binary is absent (``--gowitness`` never installed) must
        become a failed NodeResult like any other stage error — not abort the run and
        throw away the report for the stages that already completed."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "gowitness:\n  repo: org/gowitness\n  asset_patterns: []\n  binary: gowitness\n"
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        real_build_tool = engine.build_tool
        engine.build_tool = lambda name: stub if name == "subfinder" else real_build_tool(name)  # type: ignore[method-assign]

        result = await engine.run(
            [Node(tool="subfinder", stage="sub"), Node(tool="gowitness", stage="shots", input_from="sub")],
            seed="seed.example.com",
        )

        assert result.nodes[0].ok is True
        assert result.nodes[1].ok is False
        assert "not installed" in (result.nodes[1].error or "")
        # the failure does not discard what the stage before it found
        assert [r.target for r in result.records] == ["seed.example.com"]


class TestRunTiming:
    async def test_result_records_when_the_run_started_and_finished(self, tmp_path: Path) -> None:
        from datetime import datetime, timezone

        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]
        before = datetime.now(timezone.utc)

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="x")

        assert result.started_at is not None and result.finished_at is not None
        assert result.started_at.tzinfo is not None, "timestamps must be timezone-aware (UTC)"
        assert before <= result.started_at <= result.finished_at <= datetime.now(timezone.utc)
        assert result.duration_s is not None and result.duration_s >= 0


# -- stage lifecycle events (what a live progress view subscribes to) -----------------
_REGISTRY = "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n"


def _engine_with(tmp_path: Path, adapter_factory) -> tuple[PipelineEngine, list[StageEvent]]:
    registry_path = tmp_path / "registry.yaml"
    registry_path.write_text(_REGISTRY, encoding="utf-8")
    engine = _make_engine(tmp_path, registry_path)
    adapter: BaseTool = adapter_factory(engine)
    engine.build_tool = lambda name: adapter  # type: ignore[method-assign]
    events: list[StageEvent] = []

    async def on_stage(event: StageEvent) -> None:
        events.append(event)

    engine.set_stage_callback(on_stage)
    return engine, events


class TestStageEvents:
    async def test_single_process_stage_emits_start_then_done(self, tmp_path: Path) -> None:
        engine, events = _engine_with(
            tmp_path, lambda e: _StubTool(e.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        )

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="seed.example.com")

        assert [(e.kind, e.stage, e.tool) for e in events] == [("start", "sub", "subfinder"), ("done", "sub", "subfinder")]
        assert events[0].result is None
        assert events[1].result is result.nodes[0]
        assert events[1].result is not None and events[1].result.ok

    async def test_fan_out_reports_progress_per_target(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        engine, events = _engine_with(
            tmp_path, lambda e: _PerTargetTool(e.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        )

        async def fake_run_stage(command, **kwargs):
            return [ToolRecord(tool="subfinder", target=command[0], kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        await engine.run_single(
            Node(tool="subfinder", stage="shots"), ToolContext(inputs=["host-0", "host-1", "host-2"])
        )

        kinds = [e.kind for e in events]
        assert kinds == ["start", "progress", "progress", "progress", "done"]
        assert [(e.done, e.total) for e in events if e.kind == "progress"] == [(1, 3), (2, 3), (3, 3)]
        assert (events[0].done, events[0].total) == (0, 3), "start announces how many targets there are"

    async def test_a_port_printed_twice_is_scanned_and_counted_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, events = _engine_with(
            tmp_path, lambda e: _PerTargetTool(e.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        )
        scanned: list[str] = []

        async def fake_run_stage(command, **kwargs):
            scanned.append(command[0])
            return [ToolRecord(tool="subfinder", target=command[0], kind="port")] * 2

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        result, records = await engine.run_single(
            Node(tool="subfinder", stage="services"), ToolContext(inputs=["h:22", "h:80", "h:22"])
        )

        assert sorted(scanned) == ["h:22", "h:80"]
        assert events[0].total == 2
        assert result.count == 2 and [r.target for r in records] == ["h:22", "h:80"]

    async def test_progress_counts_failed_targets_too(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A host that errors out is still a finished unit of work — the bar must reach total."""
        engine, events = _engine_with(
            tmp_path, lambda e: _PerTargetTool(e.tool_manager.spec("subfinder"), tmp_path / "stub_probe.py")
        )

        async def flaky_run_stage(command, **kwargs):
            if command[0] == "host-1":
                raise ExecutionError("exited with code 1", exit_code=1, stderr_tail=[])
            return [ToolRecord(tool="subfinder", target=command[0], kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", flaky_run_stage)
        await engine.run_single(Node(tool="subfinder", stage="shots"), ToolContext(inputs=["host-0", "host-1"]))

        assert [(e.done, e.total) for e in events if e.kind == "progress"] == [(1, 2), (2, 2)]

    async def test_failed_stage_emits_done_carrying_the_failure(self, tmp_path: Path) -> None:
        script = tmp_path / "crash.py"
        script.write_text("import sys\nsys.exit(9)\n", encoding="utf-8")
        engine, events = _engine_with(tmp_path, lambda e: _StubTool(e.tool_manager.spec("subfinder"), script))

        await engine.run([Node(tool="subfinder", stage="sub")], seed="x")

        done = events[-1]
        assert done.kind == "done"
        assert done.result is not None and done.result.ok is False
        assert "code 9" in (done.result.error or "")

    async def test_no_subscriber_is_fine(self, tmp_path: Path) -> None:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(_REGISTRY, encoding="utf-8")
        engine = _make_engine(tmp_path, registry_path)
        stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
        engine.build_tool = lambda name: stub  # type: ignore[method-assign]

        result = await engine.run([Node(tool="subfinder", stage="sub")], seed="x")

        assert result.succeeded()

    def test_event_is_a_plain_value(self) -> None:
        event = StageEvent(kind="start", stage="sub", tool="subfinder", done=0, total=1)
        assert event == StageEvent(kind="start", stage="sub", tool="subfinder", done=0, total=1)
        assert event.result is None


class TestFailedSourceIsNotSilentlyReplacedByTheSeed:
    """A stage exists to scan what the stage before it found. If that stage failed,
    running anyway against the bare seed quietly changes what the pipeline means:
    `ports-to-vuln` with a blocked naabu probed the seed URL instead of open ports.
    """

    @staticmethod
    def _engine(tmp_path: Path):
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "naabu:\n  repo: org/naabu\n  asset_patterns: []\n  binary: stub_probe.py\n"
            "httpx:\n  repo: org/httpx\n  asset_patterns: []\n  binary: stub_probe.py\n"
            "nuclei:\n  repo: org/nuclei\n  asset_patterns: []\n  binary: stub_probe.py\n",
            encoding="utf-8",
        )
        return _make_engine(tmp_path, registry_path)

    @staticmethod
    def _tools(engine, tmp_path: Path, crashing: set[str]):
        crash = tmp_path / "crash.py"
        crash.write_text("import sys\nsys.exit(4)\n", encoding="utf-8")
        probe = _stub_binary(tmp_path)

        def build(name: str):
            spec = engine.tool_manager.spec(name)
            return _StubTool(spec, crash if name in crashing else probe)

        engine.build_tool = build  # type: ignore[method-assign]

    async def test_next_stage_is_skipped_when_its_source_failed(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        self._tools(engine, tmp_path, crashing={"naabu"})

        result = await engine.run(
            [Node(tool="naabu", stage="ports"), Node(tool="httpx", stage="live_http")],
            seed="https://example.com",
        )

        assert result.nodes[0].ok is False
        assert result.nodes[1].ok is False
        assert result.nodes[1].skipped is True
        assert "ports" in (result.nodes[1].error or "")
        assert result.records == []

    async def test_skip_propagates_down_the_chain(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        self._tools(engine, tmp_path, crashing={"naabu"})

        result = await engine.run(
            [
                Node(tool="naabu", stage="ports"),
                Node(tool="httpx", stage="live_http"),
                Node(tool="nuclei", stage="vulns", input_from="live_http"),
            ],
            seed="https://example.com",
        )

        assert [n.skipped for n in result.nodes] == [False, True, True]
        assert all(not n.ok for n in result.nodes)

    async def test_a_named_source_that_ran_fine_is_unaffected(self, tmp_path: Path) -> None:
        """Only the stage that reads the failed one is skipped; a sibling reading an
        earlier, healthy stage still runs."""
        engine = self._engine(tmp_path)
        self._tools(engine, tmp_path, crashing={"httpx"})

        result = await engine.run(
            [
                Node(tool="naabu", stage="ports"),
                Node(tool="httpx", stage="live_http"),
                Node(tool="nuclei", stage="vulns", input_from="ports"),
            ],
            seed="https://example.com",
        )

        by_stage = {n.node.stage: n for n in result.nodes}
        assert by_stage["live_http"].ok is False and by_stage["live_http"].skipped is False
        assert by_stage["vulns"].ok is True, "reads `ports`, which succeeded"

    async def test_an_empty_but_successful_source_still_runs_the_next_stage(self, tmp_path: Path) -> None:
        """Finding nothing is a result, not a failure: the next tool decides what to do
        with an empty list (it simply has no targets)."""
        engine = self._engine(tmp_path)
        silent = tmp_path / "silent.py"
        silent.write_text("pass\n", encoding="utf-8")
        probe = _stub_binary(tmp_path)
        engine.build_tool = lambda name: _StubTool(  # type: ignore[method-assign]
            engine.tool_manager.spec(name), silent if name == "naabu" else probe
        )

        result = await engine.run(
            [Node(tool="naabu", stage="ports"), Node(tool="httpx", stage="live_http")],
            seed="https://example.com",
        )

        assert result.nodes[0].ok is True and result.nodes[0].count == 0
        assert result.nodes[1].skipped is False

    async def test_the_first_stage_still_uses_the_seed(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        self._tools(engine, tmp_path, crashing=set())

        result = await engine.run([Node(tool="naabu", stage="ports")], seed="seed.example.com")

        assert result.succeeded()
        # naabu's schema normalises a record to host:port; the stub prints no port.
        assert [r.target for r in result.records] == ["seed.example.com:0"]

    async def test_a_skipped_stage_reports_done_so_the_view_stays_in_sync(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        self._tools(engine, tmp_path, crashing={"naabu"})
        events: list[StageEvent] = []

        async def on_stage(event: StageEvent) -> None:
            events.append(event)

        engine.set_stage_callback(on_stage)
        await engine.run(
            [Node(tool="naabu", stage="ports"), Node(tool="httpx", stage="live_http")],
            seed="https://example.com",
        )

        skipped = [e for e in events if e.stage == "live_http"]
        assert [e.kind for e in skipped] == ["done"], "a skipped stage never starts"
        assert skipped[0].result is not None and skipped[0].result.skipped is True


class TestParallelStages:
    """Stages that do not depend on one another run at the same time.

    The dependency graph is ``input_from`` (or, when unset, the immediately
    preceding stage). Two stages that read the same upstream stage — nmap and
    httpx both probing naabu's open ports, or nuclei/ffuf/gowitness all reading
    httpx's live hosts — have no edge between them, so the engine runs them
    concurrently instead of one after another.
    """

    _REGISTRY_4 = (
        "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n"
        "httpx:\n  repo: org/httpx\n  asset_patterns: []\n  binary: stub_probe.py\n"
        "nuclei:\n  repo: org/nuclei\n  asset_patterns: []\n  binary: stub_probe.py\n"
        "ffuf:\n  repo: org/ffuf\n  asset_patterns: []\n  binary: stub_probe.py\n"
    )

    @classmethod
    def _engine(cls, tmp_path: Path) -> PipelineEngine:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(cls._REGISTRY_4, encoding="utf-8")
        engine = _make_engine(tmp_path, registry_path)
        engine.build_tool = lambda name: _StubTool(  # type: ignore[method-assign]
            engine.tool_manager.spec(name), tmp_path / "stub_probe.py"
        )
        return engine

    async def test_independent_stages_run_concurrently(self, tmp_path: Path, monkeypatch) -> None:
        """A diamond — two stages both reading the root — runs those two at once."""
        engine = self._engine(tmp_path)
        active = 0
        peak = 0

        async def fake_run_stage(command, *, tool, stage, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
            active -= 1
            return [ToolRecord(tool=tool, target="h", kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        await engine.run(
            [
                Node(tool="subfinder", stage="root"),
                Node(tool="httpx", stage="a", input_from="root"),
                Node(tool="nuclei", stage="b", input_from="root"),
            ],
            seed="seed.example.com",
        )

        assert peak == 2, "the two independent stages should overlap"

    async def test_concurrency_setting_caps_stages_running_at_once(self, tmp_path: Path, monkeypatch) -> None:
        """``concurrency`` is a budget across stages (its docstring), not per stage:
        with 1, two otherwise-independent stages must serialise."""
        engine = self._engine(tmp_path)
        engine.settings.concurrency = 1
        active = 0
        peak = 0

        async def fake_run_stage(command, *, tool, stage, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
            active -= 1
            return [ToolRecord(tool=tool, target="h", kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        await engine.run(
            [
                Node(tool="subfinder", stage="root"),
                Node(tool="httpx", stage="a", input_from="root"),
                Node(tool="nuclei", stage="b", input_from="root"),
            ],
            seed="seed.example.com",
        )

        assert peak == 1, "concurrency=1 must serialise even independent stages"

    async def test_results_stay_in_plan_order_regardless_of_finish_order(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Stage ``b`` finishes before ``a``, but the report keeps plan order so a
        run is reproducible and the summary reads top-to-bottom."""
        engine = self._engine(tmp_path)

        async def fake_run_stage(command, *, tool, stage, **kwargs):
            await asyncio.sleep(0.03 if stage == "a" else 0.0)
            return [ToolRecord(tool=tool, target=f"{stage}-host", kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        result = await engine.run(
            [
                Node(tool="subfinder", stage="root"),
                Node(tool="httpx", stage="a", input_from="root"),
                Node(tool="nuclei", stage="b", input_from="root"),
            ],
            seed="seed.example.com",
        )

        assert [n.node.stage for n in result.nodes] == ["root", "a", "b"]
        assert [r.target for r in result.records] == ["root-host", "a-host", "b-host"]

    async def test_a_failed_stage_skips_its_dependents_but_not_its_siblings(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """root → (a, b); c reads a. When a fails, c is skipped but b — which reads
        root, not a — still runs."""
        engine = self._engine(tmp_path)

        async def fake_run_stage(command, *, tool, stage, **kwargs):
            if stage == "a":
                raise ExecutionError("boom", exit_code=1, stderr_tail=[])
            return [ToolRecord(tool=tool, target=f"{stage}-host", kind="host")]

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        result = await engine.run(
            [
                Node(tool="subfinder", stage="root"),
                Node(tool="httpx", stage="a", input_from="root"),
                Node(tool="nuclei", stage="b", input_from="root"),
                Node(tool="ffuf", stage="c", input_from="a"),
            ],
            seed="seed.example.com",
        )

        by_stage = {n.node.stage: n for n in result.nodes}
        assert by_stage["root"].ok is True
        assert by_stage["a"].ok is False and by_stage["a"].skipped is False
        assert by_stage["b"].ok is True, "sibling reads root, not the failed stage"
        assert by_stage["c"].skipped is True, "dependent of the failed stage is skipped"


class TestToolProcessEnvironment:
    """A stage runs with the environment its recipe allows — as one process or one per target."""

    async def test_a_stage_gets_its_recipe_s_env_and_never_cyberfw_s_secrets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cyberfw.tools.nmap import NmapTool
        from cyberfw.tools.subfinder import SubfinderTool

        monkeypatch.setenv("CYBERFW_GITHUB_TOKEN", "ghp_secret")
        monkeypatch.setenv("FOO_API_KEY", "foo")
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  env: [FOO_API_KEY]\n"
            "nmap:\n  source: local\n  env: [FOO_API_KEY]\n",
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)
        manager = engine.tool_manager
        seen: list[dict[str, str]] = []

        async def fake_run_stage(command, **kwargs):
            seen.append(kwargs["env"])
            return []

        monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", fake_run_stage)
        await engine._dispatch(
            SubfinderTool(manager.spec("subfinder"), tmp_path / "subfinder"),
            ToolContext(target="example.com"),
            Node(tool="subfinder", stage="subdomains"),
        )
        await engine._dispatch(
            NmapTool(manager.spec("nmap"), tmp_path / "nmap"),
            ToolContext(inputs=["a.example.com:22"]),
            Node(tool="nmap", stage="services"),
        )

        assert len(seen) == 2, "one process per path: the single run and the fan-out"
        assert all(env.get("FOO_API_KEY") == "foo" and "CYBERFW_GITHUB_TOKEN" not in env for env in seen)


class TestADependentStageNeverRunsOnTheSeed:
    """A stage scans what the stage it reads found. When that is nothing — it found
    nothing, or every host it found is out of scope — the stage has nothing to scan:
    its tool does not run, least of all on the seed."""

    @staticmethod
    def _engine(tmp_path: Path, launched: list[tuple[str, str | None]], *, finds: bool = True) -> PipelineEngine:
        """httpx and nuclei (one process per target) record each process they would
        launch; subfinder finds ``sub.example.com`` — or, without ``finds``, nothing."""
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "".join(f"{tool}:\n  repo: org/{tool}\n  asset_patterns: []\n" for tool in ("subfinder", "httpx", "nuclei")),
            encoding="utf-8",
        )
        engine = _make_engine(tmp_path, registry_path)

        class Launching(BaseTool):
            """Records each process its stage would launch, then launches a no-op."""

            def build_cmd(self, ctx: ToolContext) -> list[str]:
                launched.append((self.name, ctx.target))
                return [sys.executable, "-c", "pass"]

        class LaunchingPerTarget(Launching):
            per_target = True

        source = tmp_path / "source.py"
        source.write_text(
            "print('{\"host\": \"sub.example.com\", \"source\": \"stub\"}')\n" if finds else "pass\n",
            encoding="utf-8",
        )
        tools = {
            "httpx": lambda spec: Launching(spec, tmp_path / "httpx"),
            "nuclei": lambda spec: LaunchingPerTarget(spec, tmp_path / "nuclei"),
        }
        engine.build_tool = lambda name: (  # type: ignore[method-assign]
            tools[name](engine.tool_manager.spec(name)) if name in tools
            else _StubTool(engine.tool_manager.spec(name), source)
        )
        return engine

    _NODES = [
        Node(tool="subfinder", stage="subdomains"),
        Node(tool="httpx", stage="live_http", input_from="subdomains"),
        Node(tool="nuclei", stage="vulns", input_from="subdomains"),
    ]

    async def test_a_source_that_found_nothing_runs_nothing_after_it(self, tmp_path: Path) -> None:
        launched: list[tuple[str, str | None]] = []
        engine = self._engine(tmp_path, launched, finds=False)

        result = await engine.run(self._NODES, seed="example.com")

        assert launched == []
        # Nothing to scan is no failure: each stage ran, found nothing, and is no
        # reason to skip what reads it.
        assert [(node.ok, node.skipped, node.count) for node in result.nodes] == [(True, False, 0)] * 3

    async def test_a_stage_reading_the_previous_one_by_default_follows_the_same_rule(self, tmp_path: Path) -> None:
        # Without ``input_from`` a stage reads the stage before it: a chain where the
        # first finds nothing runs nothing at all after it.
        launched: list[tuple[str, str | None]] = []
        engine = self._engine(tmp_path, launched, finds=False)
        chain = [
            Node(tool="subfinder", stage="subdomains"),
            Node(tool="httpx", stage="live_http"),
            Node(tool="nuclei", stage="vulns"),
        ]

        await engine.run(chain, seed="example.com")

        assert launched == []

    async def test_a_source_whose_every_host_is_out_of_scope_runs_nothing_after_it(self, tmp_path: Path) -> None:
        launched: list[tuple[str, str | None]] = []
        engine = self._engine(tmp_path, launched)
        engine.settings.exclude = ["*.example.com"]

        result = await engine.run(self._NODES, seed="example.com")

        assert launched == []
        assert result.excluded and all(node.ok for node in result.nodes)

    async def test_a_source_that_found_hosts_hands_over_those_and_not_the_seed(self, tmp_path: Path) -> None:
        launched: list[tuple[str, str | None]] = []
        engine = self._engine(tmp_path, launched)

        await engine.run(self._NODES, seed="example.com")

        assert sorted(launched) == [("httpx", None), ("nuclei", "sub.example.com")]


class TestStageFilesStayInTheSession:
    """Nothing a stage writes lands outside the session, whatever the stage is called."""

    @staticmethod
    def _engine(tmp_path: Path, *, session: bool = True) -> PipelineEngine:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text("subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n", encoding="utf-8")
        engine = _make_engine(tmp_path, registry_path)
        if not session:
            engine.context = None
        return engine

    async def test_a_stage_name_that_is_no_plain_name_is_refused_before_anything_runs(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)

        with pytest.raises(ValueError, match="'../outside' is not a plain name"):
            await engine.run([Node(tool="subfinder", stage="../outside")], seed="example.com")

        assert not list(tmp_path.rglob("*outside*"))

    async def test_two_stages_that_would_share_one_file_are_refused(self, tmp_path: Path) -> None:
        engine = self._engine(tmp_path)
        nodes = [Node(tool="subfinder", stage="live http"), Node(tool="subfinder", stage="live_http")]

        with pytest.raises(ValueError, match="would share one file"):
            await engine.run(nodes, seed="example.com")

    @pytest.mark.parametrize("session", [True, False], ids=["session", "no-session"])
    def test_a_list_input_lands_in_its_directory_whatever_the_stage_is_called(
        self, tmp_path: Path, session: bool
    ) -> None:
        # ``cyberfw run <tool> --list`` names its one stage after the tool, unchecked.
        engine = self._engine(tmp_path, session=session)

        path = engine._materialize("../../outside", ["a.example.com"])
        try:
            expected = engine.context.session_dir if engine.context is not None else Path(tempfile.gettempdir())
            assert path.parent == expected
            assert ".." not in path.name and path.read_text(encoding="utf-8") == "a.example.com\n"
        finally:
            path.unlink(missing_ok=True)


async def test_every_run_stops_its_tools_on_a_signal_that_would_end_cyberfw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pipeline and a single run both run their tools under ``stopping_tools_on_signals``
    (tests/unit/test_process_tree.py shows what that does)."""
    entered: list[str] = []

    @contextlib.contextmanager
    def spy() -> Iterator[None]:
        entered.append("in")
        yield
        entered.append("out")

    monkeypatch.setattr("cyberfw.pipeline.engine.stopping_tools_on_signals", spy)
    registry_path = tmp_path / "registry.yaml"
    registry_path.write_text(
        "subfinder:\n  repo: org/subfinder\n  asset_patterns: []\n  binary: stub_probe.py\n", encoding="utf-8"
    )
    engine = _make_engine(tmp_path, registry_path)
    stub = _StubTool(engine.tool_manager.spec("subfinder"), _stub_binary(tmp_path))
    engine.build_tool = lambda name: stub  # type: ignore[method-assign]

    await engine.run([Node(tool="subfinder", stage="subdomains")], seed="seed.example.com")
    await engine.run_single(Node(tool="subfinder", stage="subfinder"), ToolContext(target="seed.example.com"))

    assert entered == ["in", "out", "in", "out"]


class _GraphTool(BaseTool):
    """Prints one record per name in ``emits``, after ``delay`` seconds; remembers what it was given."""

    def __init__(self, spec: ToolSpec, binary: Path, *, emits: tuple[str, ...] = (), delay: float = 0.0, code: int = 0) -> None:
        super().__init__(spec, binary)
        self.emits, self.delay, self.code = emits, delay, code
        self.seen: ToolContext | None = None

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        self.seen = ctx
        lines = [json.dumps({"host": name, "source": "stub"}) for name in self.emits]
        script = f"import sys, time; time.sleep({self.delay}); print({chr(10).join(lines)!r}); sys.exit({self.code})"
        return [sys.executable, "-c", script]


class TestStageGraph:
    """Stages that read several stages, the seed, or what a tool wants of the records."""

    def _engine(self, tmp_path: Path, **tools: dict[str, object]) -> tuple[PipelineEngine, dict[str, _GraphTool]]:
        registry_path = tmp_path / "registry.yaml"
        registry_path.write_text(
            "".join(f"{name}:\n  repo: org/{name}\n  asset_patterns: []\n" for name in tools), encoding="utf-8"
        )
        engine = _make_engine(tmp_path, registry_path)
        built: dict[str, _GraphTool] = {}
        for name, options in tools.items():
            tool = _GraphTool(engine.tool_manager.spec(name), tmp_path / name, **options)  # type: ignore[arg-type]
            tool._record = SubfinderResult
            built[name] = tool
        engine.build_tool = lambda name: built[name]  # type: ignore[method-assign]
        return engine, built

    async def test_a_stage_reads_several_stages_and_the_seed(self, tmp_path: Path) -> None:
        engine, tools = self._engine(
            tmp_path, one={"emits": ("a.example.com",)}, two={"emits": ("b.example.com",)}, last={}, own={}
        )

        result = await engine.run([
            Node(tool="one", stage="one"),
            Node(tool="two", stage="two"),
            Node(tool="last", stage="last", input_from=("one", "two")),
            Node(tool="own", stage="own", input_from="seed"),
        ], seed="example.com")

        assert result.succeeded()
        assert tools["last"].seen is not None and tools["last"].seen.inputs == ["a.example.com", "b.example.com"]
        assert tools["own"].seen is not None and tools["own"].seen.target == "example.com"

    async def test_one_failed_source_costs_only_its_targets(self, tmp_path: Path) -> None:
        engine, tools = self._engine(
            tmp_path, one={"emits": ("a.example.com",)}, two={"emits": ("b.example.com",), "code": 3}, last={}, alone={}
        )

        result = await engine.run([
            Node(tool="one", stage="one"),
            Node(tool="two", stage="two", input_from="one"),
            Node(tool="last", stage="last", input_from=("one", "two")),
            Node(tool="alone", stage="alone", input_from="two"),
        ], seed="example.com")

        assert [(node.node.stage, node.ok, node.skipped) for node in result.nodes] == [
            ("one", True, False), ("two", False, False), ("last", True, False), ("alone", False, True),
        ]
        assert tools["last"].seen is not None and tools["last"].seen.inputs == ["a.example.com"]

    async def test_a_stage_whose_every_source_failed_is_skipped(self, tmp_path: Path) -> None:
        engine, tools = self._engine(tmp_path, one={"code": 1}, two={"code": 1}, last={})

        result = await engine.run([
            Node(tool="one", stage="one"),
            Node(tool="two", stage="two", input_from="seed"),
            Node(tool="last", stage="last", input_from=("one", "two")),
        ], seed="example.com")

        assert result.nodes[2].skipped and tools["last"].seen is None
        assert result.nodes[2].error == "skipped: stages 'one' and 'two' failed, so they produced no targets"

    async def test_a_stage_starts_when_its_own_sources_are_done(self, tmp_path: Path) -> None:
        """A slow stage beside it (a web archive) holds up only the stages that read it."""
        engine, _ = self._engine(tmp_path, slow={"delay": 3.0}, quick={"emits": ("a.example.com",)}, reader={})
        finished: list[str] = []

        async def on_stage(event: StageEvent) -> None:
            if event.kind == "done":
                finished.append(event.stage)

        engine.set_stage_callback(on_stage)
        result = await engine.run([
            Node(tool="slow", stage="slow"),
            Node(tool="quick", stage="quick", input_from="seed"),
            Node(tool="reader", stage="reader", input_from="quick"),
        ], seed="example.com")

        assert finished == ["quick", "reader", "slow"]
        assert [node.node.stage for node in result.nodes] == ["slow", "quick", "reader"]  # the plan's order

    async def test_a_failing_callback_stops_the_stages_still_running(self, tmp_path: Path) -> None:
        engine, _ = self._engine(tmp_path, slow={"delay": 60.0}, quick={})

        async def on_stage(event: StageEvent) -> None:
            if event.kind == "done":
                raise RuntimeError("the view broke")

        engine.set_stage_callback(on_stage)
        nodes = [Node(tool="slow", stage="slow"), Node(tool="quick", stage="quick", input_from="seed")]
        with pytest.raises(RuntimeError, match="the view broke"):
            await asyncio.wait_for(engine.run(nodes, seed="example.com"), timeout=30)

    async def test_the_stages_share_a_directory_that_goes_with_the_run(self, tmp_path: Path) -> None:
        engine, tools = self._engine(tmp_path, one={"emits": ("a.example.com",)}, two={})

        await engine.run([Node(tool="one", stage="one"), Node(tool="two", stage="two")], seed="example.com")

        first, second = (tools[name].seen for name in ("one", "two"))
        assert first is not None and second is not None
        assert first.work_dir is not None and first.work_dir == second.work_dir
        assert not first.work_dir.exists()

    async def test_a_tool_on_its_own_gets_no_shared_directory(self, tmp_path: Path) -> None:
        engine, tools = self._engine(tmp_path, one={})

        await engine.run_single(Node(tool="one", stage="one"), ToolContext(target="example.com"))

        assert tools["one"].seen is not None and tools["one"].seen.work_dir is None

    async def test_records_over_the_limit_are_counted(self, tmp_path: Path) -> None:
        engine, _ = self._engine(tmp_path, one={"emits": ("a.example.com", "b.example.com", "c.example.com")})

        result = await engine.run([Node(tool="one", stage="one", max_records=2)], seed="example.com")

        assert (result.nodes[0].count, result.nodes[0].cut, len(result.records)) == (2, 1, 2)

    async def test_what_a_tool_says_about_its_run_is_kept(self, tmp_path: Path) -> None:
        class Talkative(_GraphTool):
            def build_cmd(self, ctx: ToolContext) -> list[str]:
                return [sys.executable, "-c", "import sys; print('archive down', file=sys.stderr)"]

            def read_stderr(self, line: str) -> None:
                self.notes.append(line)

        engine, _ = self._engine(tmp_path, one={})
        tool = Talkative(engine.tool_manager.spec("one"), tmp_path / "one")
        engine.build_tool = lambda name: tool  # type: ignore[method-assign]
        heard: list[str] = []

        async def on_stderr(line: str) -> None:
            heard.append(line)

        engine.set_stderr_callback(on_stderr)
        result = await engine.run([Node(tool="one", stage="one")], seed="example.com")

        assert result.nodes[0].notes == ["archive down"] and heard == ["archive down"]

    async def test_a_line_is_cleaned_before_anything_sees_it(self, tmp_path: Path) -> None:
        class Secretive(_GraphTool):
            def clean_line(self, line: str) -> str:
                return line.replace("secret", "hidden")

        engine, _ = self._engine(tmp_path, one={})
        tool = Secretive(engine.tool_manager.spec("one"), tmp_path / "one", emits=("secret.example.com",))
        tool._record = SubfinderResult
        engine.build_tool = lambda name: tool  # type: ignore[method-assign]
        shown: list[str] = []

        async def on_stdout(line: str) -> None:
            shown.append(line)

        engine.set_stdout_raw_callback(on_stdout)
        node = Node(tool="one", stage="one")
        parsed = await engine.run([node], seed="example.com")
        _, raw = await engine.run_single(node, ToolContext(target="example.com"), parse=False)

        assert [record.target for record in parsed.records] == ["hidden.example.com"]
        assert "secret" not in "".join([*shown, *(record.raw for record in raw)])

    async def test_a_stage_may_read_the_seed_beside_other_stages(self, tmp_path: Path) -> None:
        """subfinder does not list the domain itself; and when it fails, the domain is still there."""
        for code, inputs in ((0, ["example.com", "a.example.com"]), (1, ["example.com"])):
            engine, tools = self._engine(tmp_path, one={"emits": ("a.example.com",), "code": code}, last={})

            await engine.run([
                Node(tool="one", stage="one"),
                Node(tool="last", stage="last", input_from=("seed", "one")),
            ], seed="example.com")

            assert tools["last"].seen is not None and tools["last"].seen.inputs == inputs

    async def test_a_name_a_tool_reads_out_of_a_record_is_held_to_the_scope(self, tmp_path: Path) -> None:
        class Digger(_GraphTool):
            def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
                return [seed or "", "https://private.example.com/x", "open.example.com", str(tmp_path)]

        engine, _ = self._engine(tmp_path, one={"emits": ("a.example.com",)}, last={})
        engine.settings.exclude = ["private.*", "example.com", "c*", "/*"]
        first = engine.build_tool("one")
        digger = Digger(engine.tool_manager.spec("last"), tmp_path / "last")
        engine.build_tool = lambda name: digger if name == "last" else first  # type: ignore[method-assign]

        await engine.run([Node(tool="one", stage="one"), Node(tool="last", stage="last")], seed="example.com")

        # The seed was given by hand: it is never excluded.
        assert digger.seen is not None and digger.seen.inputs == ["example.com", "open.example.com", str(tmp_path)]

    async def test_a_tool_may_run_again_for_what_one_run_cannot_give(self, tmp_path: Path) -> None:
        class Twice(_GraphTool):
            left = 1

            def follow_up(self) -> list[str] | None:
                if not self.left:
                    return None
                self.left -= 1
                return self.build_cmd(ToolContext())

        engine, _ = self._engine(tmp_path, one={})
        for code, ok_records in ((0, 2), (3, 2)):
            tool = Twice(engine.tool_manager.spec("one"), tmp_path / "one", emits=("a.example.com",))
            tool._record = SubfinderResult
            engine.build_tool = lambda name, tool=tool: tool  # type: ignore[method-assign, misc]
            original = tool.follow_up

            def failing(tool: Twice = tool, code: int = code, original: object = original) -> list[str] | None:
                tool.code = code
                return original()  # type: ignore[operator, no-any-return]

            tool.follow_up = failing  # type: ignore[method-assign]
            result = await engine.run([Node(tool="one", stage="one")], seed="example.com")

            assert result.succeeded() and len(result.records) == ok_records
            assert result.nodes[0].notes == (["part of its work is missing: one exited with code 3"] if code else [])

    @pytest.mark.parametrize("source", ["nowhere", ("one", "nowhere"), ()])
    async def test_a_source_that_is_no_earlier_stage_is_refused(self, tmp_path: Path, source: str | tuple[str, ...]) -> None:
        engine, _ = self._engine(tmp_path, one={})

        with pytest.raises(ValueError, match="not an earlier stage"):
            await engine.run([Node(tool="one", stage="one"), Node(tool="one", stage="two", input_from=source)], seed="x")
