"""PipelineEngine — Pipes and Filters over typed, object context.

A pipeline is an ordered list of :class:`Node` values. Each node runs its tool
with a :class:`ToolContext` seeded either from the original ``-d`` target or from
an earlier stage's validated records — the immediately preceding node by
default, or the node named by ``Node.input_from``. That single edge per node
makes the stages a dependency graph, so nodes with no edge between them (two
stages reading the same upstream stage) run concurrently; a whole ``concurrency``
budget of tool processes is shared across every stage in flight. Tools that
accept a host list run in one process via ``-l``/``-iL``; ``per_target`` tools
fan out one invocation per input.
A crashed, non-zero or timed-out child (:class:`ExecutionError`) is recorded on
the node but never aborts the whole pipeline — the stage keeps whatever records
it emitted before failing, and the stages that read it are skipped.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cyberfw.config import Settings
from cyberfw.exceptions import ExecutionError, ToolNotFoundError
from cyberfw.logging import get_logger
from cyberfw.manager import ToolManager, find_in_path
from cyberfw.pipeline.context import (
    SessionContext,
    check_stage_files,
    check_stage_name,
    stage_file_name,
)
from cyberfw.pipeline.executor import run_stage, tool_environment
from cyberfw.pipeline.processes import stopping_tools_on_signals
from cyberfw.pipeline.schemas import ToolRecord
from cyberfw.plugin import BaseTool, ScanControls, ToolContext
from cyberfw.tools.targets import hostname_of, in_scope

LOG = get_logger("engine")

__all__ = ["Node", "NodeResult", "PipelineResult", "PipelineEngine", "StageEvent", "dependency_hint"]

#: Native package-manager hints for external dependencies declared in
#: ``registry.yaml`` (e.g. ``nmap`` for RustScan's service/version detection).
#: Graceful degradation per spec: a missing dependency only produces a warning,
#: it never blocks a stage or the framework's initialization.
_DEP_INSTALL_HINTS: dict[str, dict[str, str]] = {
    "nmap": {
        "win": "winget install -e --id Insecure.Nmap",
        "darwin": "brew install nmap",
        "linux": "sudo apt-get install nmap (or: dnf install nmap / pacman -S nmap)",
    },
}


def dependency_hint(dep: str, *, fetchable: bool = False) -> str:
    """Return an install command for ``dep`` on the current platform: cyberfw's own when
    it can fetch the tool (``fetchable``), else the package manager's."""
    if fetchable:
        return f"run `cyberfw init {dep}`"
    hints = _DEP_INSTALL_HINTS.get(dep)
    if not hints:
        return f"install `{dep}` and make sure it is on PATH"
    platform_key = "win" if sys.platform.startswith("win") else "darwin" if sys.platform == "darwin" else "linux"
    return hints.get(platform_key, hints["linux"])


@dataclass
class Node:
    """One stage of a pipeline.

    ``input_from`` names an *earlier* node's ``stage`` whose targets this node
    consumes; by default a node consumes the immediately preceding node's
    records. Several nodes may read the same upstream stage (e.g. nuclei, ffuf
    and gowitness all scanning httpx's live hosts).
    """

    tool: str
    stage: str
    max_records: int = 0  # 0 = unlimited
    input_from: str | None = None
    #: Per-stage scan controls; each overrides the run-wide control (settings /
    #: CLI) for this stage, and an unset one falls back to it.
    severity: str = ""
    tags: str = ""
    rate_limit: int | None = None

    def __post_init__(self) -> None:
        allow = {"-", "_", ".", "/", "\\", ":"}
        self.stage_id = "".join(ch if ch.isalnum() or ch in allow else "_" for ch in self.stage)


@dataclass
class NodeResult:
    """Outcome of running one node."""

    node: Node
    ok: bool = True
    count: int = 0
    error: str | None = None
    #: True when the node never ran because the stage it reads had failed.
    skipped: bool = False


@dataclass
class StageEvent:
    """Lifecycle notification for one stage — what a live progress view subscribes to.

    ``start`` is sent once the amount of work is known (``total`` targets for a
    fan-out stage, 1 for a single process), ``progress`` after each fan-out
    target finishes (successfully or not), ``done`` with the final
    :class:`NodeResult` — also for a stage that failed before it could start,
    in which case no ``start`` precedes it.
    """

    kind: str  # "start" | "progress" | "done"
    stage: str
    tool: str
    done: int = 0
    total: int = 0
    result: NodeResult | None = None


@dataclass
class PipelineResult:
    """Aggregate of a whole pipeline run."""

    nodes: list[NodeResult] = field(default_factory=list)
    records: list[ToolRecord] = field(default_factory=list)
    #: Discovered hostnames dropped as out of scope (``--exclude``), in order.
    excluded: list[str] = field(default_factory=list)
    #: Wall-clock bounds of :meth:`PipelineEngine.run` (UTC); ``None`` until it ran.
    started_at: datetime | None = None
    finished_at: datetime | None = None
    #: The checks after the scan that ran to the end (``surface``, ``takeover``): they leave no record
    #: when they find nothing, so the comparison needs to be told they ran.
    checks: list[str] = field(default_factory=list)

    def succeeded(self) -> bool:
        return bool(self.nodes) and all(n.ok for n in self.nodes)

    @property
    def duration_s(self) -> float | None:
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def totals_by_tool(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for n in self.nodes:
            totals[n.node.tool] = totals.get(n.node.tool, 0) + n.count
        return totals


class PipelineEngine:
    """Executes an ordered chain of tool nodes."""

    def __init__(
        self,
        settings: Settings,
        tool_manager: ToolManager,
        context: SessionContext | None = None,
        *,
        report_missing_deps: bool = True,
        output_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.tool_manager = tool_manager
        self.context = context
        #: False when the caller has already told the user about missing optional
        #: dependencies (the CLI's pipeline pre-flight), so the same sentence is
        #: not repeated as each stage starts — where the live region buries it.
        self.report_missing_deps = report_missing_deps
        #: Where a tool writes files of its own when there is no session store.
        self.output_dir = output_dir
        self._on_record: Any = None
        self._on_stderr: Any = None
        self._on_stdout_raw: Any = None
        self._on_stage: Callable[[StageEvent], Awaitable[None]] | None = None
        #: One budget of concurrent tool processes shared by every stage running
        #: at once (``concurrency``). Built lazily on the running loop, and reset
        #: at the start of each :meth:`run` / :meth:`run_single` so it never
        #: carries over to a different event loop.
        self._proc_sem: asyncio.Semaphore | None = None

    # -- public --------------------------------------------------------------
    def set_record_callback(self, callback: Callable[[ToolRecord], Awaitable[None]]) -> None:
        """Register an ``async (ToolRecord) -> None`` hook (Rich live table)."""
        self._on_record = callback

    def set_stderr_callback(self, callback: Callable[[str], Awaitable[None]]) -> None:
        """Register an ``async (line) -> None`` hook for live stderr passthrough."""
        self._on_stderr = callback

    def set_stage_callback(self, callback: Callable[[StageEvent], Awaitable[None]]) -> None:
        """Register an ``async (StageEvent) -> None`` hook for stage start/progress/done."""
        self._on_stage = callback

    async def _emit(self, event: StageEvent) -> None:
        if self._on_stage is not None:
            await self._on_stage(event)

    def set_stdout_raw_callback(self, callback: Callable[[str], Awaitable[None]]) -> None:
        """Register an ``async (line) -> None`` hook for live raw-stdout passthrough.

        Fires for every stdout line regardless of parsing, so a pipeline can show
        exactly what each tool prints while still parsing records for threading.
        """
        self._on_stdout_raw = callback

    def build_tool(self, name: str) -> BaseTool:
        spec = self.tool_manager.spec(name)
        for dep in spec.check_deps if self.report_missing_deps else ():
            if find_in_path(dep) is None and self.tool_manager.portable_binary(dep) is None:
                LOG.warning(
                    "%s works best with `%s`, which was not found on PATH — %s.",
                    name,
                    dep,
                    dependency_hint(dep, fetchable=self.tool_manager.fetchable(dep)),
                )
        binary = self.tool_manager.binary_path(name)
        return self.tool_manager.adapter_for(name, binary)

    async def run(
        self, nodes: list[Node], seed: str | None, *, extra_input: str | None = None
    ) -> PipelineResult:
        """Run ``nodes`` as a dependency graph, threading results forward.

        Each node consumes the targets of the node named by its ``input_from``,
        or of the immediately preceding node when unset. Nodes with no edge
        between them — two stages reading the same upstream stage (nmap and
        httpx both probing naabu's open ports; nuclei, ffuf and gowitness all
        reading httpx's live hosts) — run concurrently, bounded by
        ``concurrency`` (a budget shared across every stage running at once).
        ``extra_input`` (e.g. an Ffuf wordlist) is offered to every stage that
        wants it; stages that don't consume it simply ignore it. The aggregate
        keeps the nodes and their records in plan order, so a run reads
        top-to-bottom and reproduces however the stages happen to interleave.
        A signal that would end cyberfw stops the tools first
        (:func:`~cyberfw.pipeline.processes.stopping_tools_on_signals`).
        """
        self._validate_wiring(nodes)
        with stopping_tools_on_signals():
            return await self._run_graph(nodes, seed, extra_input)

    async def _run_graph(self, nodes: list[Node], seed: str | None, extra_input: str | None) -> PipelineResult:
        """:meth:`run`, its wiring checked."""
        self._proc_sem = None  # a fresh budget, built on this loop at this concurrency
        result = PipelineResult(started_at=datetime.now(timezone.utc))
        # Resolve each stage's single upstream dependency: its ``input_from``,
        # else the stage immediately before it (the positional default), else
        # None for a root stage that seeds from the ``-d`` target.
        deps: dict[str, str | None] = {}
        previous: str | None = None
        for node in nodes:
            deps[node.stage] = node.input_from if node.input_from is not None else previous
            previous = node.stage
        order = {node.stage: index for index, node in enumerate(nodes)}

        outputs: dict[str, list[str]] = {}  # stage -> in-scope targets it produced
        failed: set[str] = set()  # failed/skipped stages: their consumers cannot run
        done: set[str] = set()  # stages already processed (ran or skipped)
        node_results: dict[str, NodeResult] = {}
        stage_records: dict[str, list[ToolRecord]] = {}
        excluded: dict[str, list[str]] = {}  # per-stage out-of-scope hosts
        try:
            remaining = list(nodes)
            while remaining:
                ready = [n for n in remaining if deps[n.stage] is None or deps[n.stage] in done]
                if not ready:  # pragma: no cover - wiring validation makes a stall impossible
                    raise RuntimeError("pipeline stalled: unresolved stage dependencies")
                runnable = await self._skip_failed(ready, deps, failed, done, node_results, stage_records)
                gathered = await asyncio.gather(
                    *(self._run_in_graph(node, deps, outputs, seed, extra_input) for node in runnable)
                )
                # Fold the wave in plan order so the aggregate is deterministic.
                for node, (node_result, step_records) in sorted(gathered, key=lambda pair: order[pair[0].stage]):
                    node_results[node.stage] = node_result
                    stage_records[node.stage] = step_records
                    if not node_result.ok:
                        failed.add(node.stage)
                    in_scope_inputs: list[str] = []
                    out_of_scope: list[str] = []
                    for target in (r.target for r in step_records):
                        if in_scope(target, self.settings.exclude):
                            in_scope_inputs.append(target)
                        else:
                            out_of_scope.append(hostname_of(target))
                    outputs[node.stage] = in_scope_inputs
                    excluded[node.stage] = out_of_scope
                    done.add(node.stage)
                remaining = [n for n in remaining if n.stage not in done]
        finally:
            result.finished_at = datetime.now(timezone.utc)
        # Emit nodes, records and excluded hosts in plan order (the latter
        # deduplicated, keeping the first stage that dropped each host).
        seen: set[str] = set()
        for node in nodes:
            result.nodes.append(node_results[node.stage])
            result.records.extend(stage_records[node.stage])
            for host in excluded.get(node.stage, []):
                if host not in seen:
                    seen.add(host)
                    result.excluded.append(host)
        return result

    async def _skip_failed(
        self,
        ready: list[Node],
        deps: dict[str, str | None],
        failed: set[str],
        done: set[str],
        node_results: dict[str, NodeResult],
        stage_records: dict[str, list[ToolRecord]],
    ) -> list[Node]:
        """Record a skipped ``done`` event for each ready node whose source failed,
        and return the nodes that may actually run."""
        runnable: list[Node] = []
        for node in ready:
            source = deps[node.stage]
            if source in failed:
                node_result = NodeResult(
                    node=node,
                    ok=False,
                    skipped=True,
                    error=f"skipped: stage {source!r} failed, so it produced no targets",
                )
                await self._emit(
                    StageEvent(kind="done", stage=node.stage, tool=node.tool, result=node_result)
                )
                node_results[node.stage] = node_result
                stage_records[node.stage] = []
                failed.add(node.stage)
                done.add(node.stage)
                LOG.warning("stage %s skipped: source stage %s failed", node.stage, source)
            else:
                runnable.append(node)
        return runnable

    async def _run_in_graph(
        self,
        node: Node,
        deps: dict[str, str | None],
        outputs: dict[str, list[str]],
        seed: str | None,
        extra_input: str | None,
    ) -> tuple[Node, tuple[NodeResult, list[ToolRecord]]]:
        """Run one node against its upstream stage's in-scope targets — or, for a node
        that reads no stage, the seed. A node whose source found nothing in scope has
        nothing to scan: it gets no seed instead, so its tool does not run."""
        source = deps[node.stage]
        if source is None:
            return node, await self._run_node(node, seed, [], extra_input=extra_input)
        return node, await self._run_node(node, None, outputs.get(source, []), extra_input=extra_input)

    async def run_single(
        self, node: Node, ctx: ToolContext, *, parse: bool = True
    ) -> tuple[NodeResult, list[ToolRecord]]:
        """Run one node on its own (``cyberfw run``).

        Same fan-out, list materialisation, timeout and failure handling as a
        pipeline stage; ``ctx.inputs`` plays the role of the previous stage.
        """
        self._proc_sem = None  # a fresh budget, built on this loop at this concurrency
        with stopping_tools_on_signals():
            return await self._run_node(
                node, ctx.target, ctx.inputs, parse=parse, extra_input=ctx.extra_input
            )

    def _proc_semaphore(self) -> asyncio.Semaphore:
        """The shared tool-process budget, created lazily on the running loop.

        Sized to ``concurrency`` so the total number of external processes in
        flight is bounded across every stage running at once — not merely within
        one fan-out, which is what the setting always promised.
        """
        if self._proc_sem is None:
            self._proc_sem = asyncio.Semaphore(max(1, self.settings.concurrency))
        return self._proc_sem

    @staticmethod
    def _validate_wiring(nodes: list[Node]) -> None:
        """Fail fast — before anything is written — on a pipeline with a stage name
        that is no plain name, two stages that would share one file, or an
        ``input_from`` that names a missing/later stage."""
        for node in nodes:
            check_stage_name(node.stage)
        check_stage_files([node.stage for node in nodes])
        seen: set[str] = set()
        for node in nodes:
            if node.input_from is not None and node.input_from not in seen:
                raise ValueError(
                    f"node {node.stage!r} has input_from={node.input_from!r}, "
                    f"which is not an earlier stage (known: {sorted(seen) or '<none>'})"
                )
            seen.add(node.stage)

    # -- internals -----------------------------------------------------------
    def _controls(self, node: Node | None = None) -> ScanControls:
        """The scan knobs for a stage: the run-wide controls (settings / CLI),
        with a node's own ``severity`` / ``tags`` / ``rate_limit`` overriding them
        for that stage when set."""
        return ScanControls(
            rate_limit=(node.rate_limit if node and node.rate_limit is not None else self.settings.rate_limit),
            severity=(node.severity if node and node.severity else self.settings.severity),
            tags=(node.tags if node and node.tags else self.settings.tags),
        )

    async def _run_node(
        self,
        node: Node,
        seed: str | None,
        inputs: list[str],
        *,
        parse: bool = True,
        extra_input: str | None = None,
    ) -> tuple[NodeResult, list[ToolRecord]]:
        ctx = ToolContext(
            target=seed,
            inputs=inputs,
            extra_input=extra_input if extra_input is not None else self.settings.wordlist,
            controls=self._controls(node),
        )

        node_result, records = await self._attempt(node, ctx, parse=parse)
        await self._emit(StageEvent(kind="done", stage=node.stage, tool=node.tool, result=node_result))
        return node_result, records

    async def _attempt(
        self, node: Node, ctx: ToolContext, *, parse: bool
    ) -> tuple[NodeResult, list[ToolRecord]]:
        """Run the node and fold every failure mode into a ``NodeResult``."""
        try:
            # Inside the try: a registered-but-uninstalled tool is a failed
            # stage like any other, not the end of the run (and its report).
            adapter = self.build_tool(node.tool)
            records = await self._dispatch(adapter, ctx, node, parse=parse)
        except ExecutionError as exc:
            LOG.warning("stage %s failed: %s (stderr tail: %s)", node.stage, exc, exc.stderr_tail)
            # Still a failed stage (its consumers are skipped), but what the tool
            # found before timing out or crashing belongs in the report.
            partial = exc.partial_records[: node.max_records] if node.max_records else exc.partial_records
            return NodeResult(node=node, ok=False, count=len(partial), error=str(exc)), partial
        except (ToolNotFoundError, ValueError) as exc:
            # Expected, user-actionable pre-flight errors (missing wordlist,
            # missing target): a clean stage failure, no scary traceback.
            LOG.warning("stage %s skipped: %s", node.stage, exc)
            return NodeResult(node=node, ok=False, count=0, error=str(exc)), []
        except Exception as exc:  # noqa: BLE001 - never let one tool stop the pipeline
            LOG.exception("stage %s raised %s", node.stage, type(exc).__name__)
            return NodeResult(node=node, ok=False, count=0, error=f"{type(exc).__name__}: {exc}"), []
        finally:
            # The store keeps this stage's JSONL file open while records stream
            # in; release just this stage's file now rather than leaving it to the
            # caller (or GC). Only this stage's — a sibling stage running
            # concurrently keeps streaming to its own file.
            if self.context is not None:
                self.context.close_stage(node.stage_id)

        records = self._distinct_ports(records)
        if node.max_records:
            records = records[: node.max_records]
        return NodeResult(node=node, ok=True, count=len(records)), records

    async def _dispatch(
        self, adapter: BaseTool, ctx: ToolContext, node: Node, *, parse: bool = True
    ) -> list[ToolRecord]:
        if adapter.per_target:
            return await self._fan_out(adapter, ctx, node, parse=parse)

        # For stages 2+, ctx.inputs contains results from previous stage.
        # We must NOT pass target=seed in that case, otherwise adapters
        # will use -u <seed> instead of -l <input_file>.
        has_inputs = bool(ctx.inputs)
        use_inputs = ctx.inputs or ([ctx.target] if ctx.target else [])
        if not use_inputs:
            return []

        inputs = self._uniq(adapter.prepare_inputs(ctx.inputs)) if has_inputs else []
        input_file: Path | None = None
        if adapter.input_flag and inputs:
            input_file = self._materialize(node.stage_id, inputs)

        run_ctx = ToolContext(
            target=ctx.target if not has_inputs else None,
            inputs=inputs,
            input_file=input_file,
            extra_input=ctx.extra_input,
            output_dir=self._output_dir(),
            controls=ctx.controls,
        )
        try:
            cmd = adapter.build_cmd(run_ctx)
            await self._emit(StageEvent(kind="start", stage=node.stage, tool=node.tool, done=0, total=1))
            async with self._proc_semaphore():
                return await run_stage(
                    cmd,
                    tool=node.tool,
                    stage=node.stage_id,
                    context=self.context,
                    on_record=self._on_record,
                    on_stderr=self._on_stderr,
                    on_stdout_raw=self._on_stdout_raw,
                    parse_line=adapter.parse_line,
                    parse_buffer=adapter.parse_output if adapter.buffered else None,
                    parse=parse,
                    timeout=self.settings.stage_timeout,
                    env=tool_environment(adapter.spec.env),
                )
        finally:
            # A session keeps its .input next to the stage's JSONL; without one
            # it is a temp file only this process uses, so it goes with the stage.
            if input_file is not None and self.context is None:
                input_file.unlink(missing_ok=True)

    async def _fan_out(
        self, adapter: BaseTool, ctx: ToolContext, node: Node, *, parse: bool = True
    ) -> list[ToolRecord]:
        # A port scanner may print a port twice: one process per distinct target.
        targets = self._uniq(ctx.inputs) or ([ctx.target] if ctx.target else [])
        semaphore = self._proc_semaphore()
        # A tool's own limit is waited for first, so its queue holds no shared slot.
        own = asyncio.Semaphore(adapter.max_parallel) if adapter.max_parallel else contextlib.nullcontext()
        failures: list[tuple[str, ExecutionError]] = []
        finished = 0
        await self._emit(StageEvent(kind="start", stage=node.stage, tool=node.tool, done=0, total=len(targets)))

        async def report_progress() -> None:
            nonlocal finished
            finished += 1
            await self._emit(
                StageEvent(kind="progress", stage=node.stage, tool=node.tool, done=finished, total=len(targets))
            )

        output_dir = self._output_dir()
        env = tool_environment(adapter.spec.env)

        async def run_target(target: str) -> list[ToolRecord]:
            async with own, semaphore:
                cmd = adapter.build_cmd(
                    ToolContext(
                        target=target, extra_input=ctx.extra_input, output_dir=output_dir, controls=ctx.controls
                    )
                )
                try:
                    return await run_stage(
                        cmd,
                        tool=node.tool,
                        stage=node.stage_id,
                        context=self.context,
                        on_record=self._on_record,
                        on_stderr=self._on_stderr,
                        on_stdout_raw=self._on_stdout_raw,
                        parse_line=adapter.parse_line,
                        parse_buffer=adapter.parse_output if adapter.buffered else None,
                        parse=parse,
                        timeout=self.settings.stage_timeout,
                        env=env,
                    )
                except ExecutionError as exc:
                    # One unreachable host must not throw away every other
                    # host's results: record it and let the siblings finish.
                    LOG.warning(
                        "%s failed for %s: %s (stderr tail: %s)", node.tool, target, exc, exc.stderr_tail
                    )
                    failures.append((target, exc))
                    return exc.partial_records
                finally:
                    await report_progress()

        batches = await asyncio.gather(*(run_target(target) for target in targets))
        records = [record for batch in batches for record in batch]
        if targets and len(failures) == len(targets):
            first = failures[0][1]
            raise ExecutionError(
                f"{node.tool} failed for all {len(targets)} target(s); first error: {first}",
                exit_code=first.exit_code,
                stderr_tail=first.stderr_tail,
                partial_records=records,
            )
        return records

    def _output_dir(self) -> Path | None:
        """Where a tool writes files of its own: the session directory, if there is one,
        else the directory the engine was given."""
        return self.context.session_dir if self.context is not None else self.output_dir

    def _materialize(self, stage_id: str, inputs: list[str]) -> Path:
        """Write ``inputs`` one per line and return the file the tool's list flag should point at.

        Lives in the session directory when there is one; an ad-hoc ``run --list``
        without ``--save`` has no session, so fall back to the system temp dir
        rather than refusing to run the tool (:meth:`_dispatch` removes it again).
        """
        name = stage_file_name(stage_id)  # one segment, whatever the stage is called
        if self.context is not None:
            path = self.context.session_dir / f"{name}.input"
        else:
            path = Path(tempfile.gettempdir()) / f"cyberfw-{os.getpid()}-{name}.input"
        path.write_text("\n".join(self._uniq(inputs)) + "\n", encoding="utf-8")
        return path

    @staticmethod
    def _distinct_ports(records: list[ToolRecord]) -> list[ToolRecord]:
        """``records`` with each open port once: naabu can print one it confirmed twice."""
        seen: set[tuple[str, str]] = set()
        out: list[ToolRecord] = []
        for record in records:
            if record.kind == "port":
                key = (record.target, str(getattr(record, "protocol", "")))
                if key in seen:
                    continue
                seen.add(key)
            out.append(record)
        return out

    @staticmethod
    def _uniq(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out
