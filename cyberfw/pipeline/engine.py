"""PipelineEngine — Pipes and Filters over typed, object context.

A pipeline is an ordered list of :class:`Node` values. Each node runs its tool
with a :class:`ToolContext` seeded either from the original ``-d`` target or from
earlier stages' validated records — the immediately preceding node by default, or
the ones named by ``Node.input_from``. Those edges make the stages a dependency
graph: a node starts as soon as everything it reads is there, so nodes with no edge
between them (two stages reading the same upstream stage) run concurrently, and a
slow one holds up only the stages that read it. A whole ``concurrency`` budget of
tool processes is shared across every stage in flight. Tools that
accept a host list run in one process via ``-l``/``-iL``; ``per_target`` tools
fan out one invocation per input.
A crashed, non-zero or timed-out child (:class:`ExecutionError`) is recorded on
the node but never aborts the whole pipeline — the stage keeps whatever records
it emitted before failing, and the stages that read it are skipped.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cyberfw.config import Settings
from cyberfw.exceptions import ExecutionError, StalledError, ToolNotFoundError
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
    consumes, or several of them; :data:`SEED` stands for the target of the whole
    pipeline. By default a node consumes the immediately preceding node's
    records. Several nodes may read the same upstream stage (e.g. nuclei, ffuf
    and gowitness all scanning httpx's live hosts). A node that reads several stages
    runs on what the ones that finished gave it, and is skipped only when all failed.
    """

    tool: str
    stage: str
    max_records: int = 0  # 0 = unlimited
    input_from: str | tuple[str, ...] | None = None
    #: Per-stage scan controls; each overrides the run-wide control (settings /
    #: CLI) for this stage, and an unset one falls back to it.
    severity: str = ""
    tags: str = ""
    rate_limit: int | None = None
    #: The pipeline is worth running without this stage: it is left out, with a
    #: warning, when its tool is not installed (see :mod:`cyberfw.core.scan`).
    optional: bool = False
    #: With ``optional``: only the user leaves it out (``--skip``). Without its tool the run
    #: does not start, so a scan that is meant to be complete is never quietly less.
    by_hand: bool = False

    def __post_init__(self) -> None:
        allow = {"-", "_", ".", "/", "\\", ":"}
        self.stage_id = "".join(ch if ch.isalnum() or ch in allow else "_" for ch in self.stage)


#: What ``Node.input_from`` calls the target the whole pipeline was given.
SEED = "seed"

#: How often, in seconds, a run hands out what it has so far while a stage goes on; and the
#: least time between two such moments, however many stages end meanwhile.
_SNAPSHOT_EVERY = 30.0
_SNAPSHOT_GAP = 5.0

#: A fan-out whose processes get stuck this many times in a row is given up: it is the
#: tool then, not a target.
_STUCK_IN_A_ROW = 3


def stage_sources(nodes: list[Node]) -> dict[str, tuple[str, ...]]:
    """The stages each stage reads, by name; none for one that reads the seed alone, and
    :data:`SEED` among them for one that reads the seed and a stage.

    Raises :class:`ValueError` for an ``input_from`` that names no earlier stage.
    """
    sources: dict[str, tuple[str, ...]] = {}
    previous: str | None = None
    for node in nodes:
        named = node.input_from
        if named is None:
            sources[node.stage] = () if previous is None else (previous,)
        elif named in (SEED, (SEED,)) and SEED not in sources:
            sources[node.stage] = ()
        else:
            wanted = (named,) if isinstance(named, str) else tuple(named)
            missing = [name for name in wanted if name not in sources and name != SEED]
            if missing or not wanted:
                raise ValueError(
                    f"node {node.stage!r} has input_from={named!r}, "
                    f"which is not an earlier stage (known: {sorted(sources) or '<none>'})"
                )
            sources[node.stage] = wanted
        previous = node.stage
    return sources


@dataclass
class NodeResult:
    """Outcome of running one node."""

    node: Node
    ok: bool = True
    count: int = 0
    error: str | None = None
    #: True when the node never ran because every stage it reads had failed.
    skipped: bool = False
    #: Records over the node's ``max_records``: found, and left out of the result.
    cut: int = 0
    #: What the tool had to say about its own run (``BaseTool.notes``).
    notes: list[str] = field(default_factory=list)
    #: True when the tool got stuck and was stopped: what it had found is there, and the
    #: stages that read it go on with that.
    stalled: bool = False
    #: True in a result taken before the run ended, for a stage that had not: it was still
    #: running, or (``skipped`` too) had not started.
    unfinished: bool = False


@dataclass
class StageEvent:
    """Lifecycle notification for one stage — what a live progress view subscribes to.

    ``start`` is sent once the amount of work is known (``total`` targets for a
    fan-out stage, 1 for a single process), ``progress`` after each fan-out
    target finishes (successfully or not) and whenever a single process says how far it
    is (in its own units: nuclei counts requests), ``done`` with the final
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
    #: True for what a run had so far: it was stopped, or is still going.
    unfinished: bool = False

    def succeeded(self) -> bool:
        return bool(self.nodes) and not self.unfinished and all(n.ok for n in self.nodes)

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
        #: The directory the stages of a pipeline run share, while one runs.
        self._work_dir: Path | None = None
        self._on_snapshot: Callable[[PipelineResult], Awaitable[None]] | None = None
        # The state of a pipeline run: its stages, those that ended with their records, those
        # under way, and every record as it arrived.
        self._plan: list[Node] = []
        self._started_at: datetime | None = None
        self._finished: dict[str, NodeResult] = {}
        self._records: dict[str, list[ToolRecord]] = {}
        self._under_way: set[str] = set()
        self._streamed: dict[str, list[ToolRecord]] = {}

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

    def set_snapshot_callback(self, callback: Callable[[PipelineResult], Awaitable[None]]) -> None:
        """Register an ``async (PipelineResult) -> None`` hook that gets what the run has so
        far, after stages end and every half a minute: whoever saves it loses little when
        the run is cut off. One that fails is called again the next time; the run goes on."""
        self._on_snapshot = callback

    def snapshot(self) -> PipelineResult:
        """What the pipeline run has found so far, as a result: a stage that has not ended
        has the records that arrived. Works after an interruption too."""
        result = PipelineResult(
            started_at=self._started_at, finished_at=datetime.now(timezone.utc), unfinished=True
        )
        for node in self._plan:
            ended = self._finished.get(node.stage)
            if ended is not None:
                records = self._records[node.stage]
            elif node.stage in self._under_way:
                records, cut = self._within_limits(node, self._streamed.get(node.stage, []))
                ended = NodeResult(
                    node=node, ok=False, count=len(records), cut=cut, error="it had not finished", unfinished=True
                )
            else:
                records = []
                ended = NodeResult(node=node, ok=False, skipped=True, error="it had not started", unfinished=True)
            result.nodes.append(ended)
            result.records.extend(records)
        result.excluded = self._out_of_scope(result.records)
        return result

    def _out_of_scope(self, records: list[ToolRecord]) -> list[str]:
        """The hosts of ``records`` that ``--exclude`` keeps out, each once."""
        return self._uniq([
            hostname_of(record.target) for record in records if not in_scope(record.target, self.settings.exclude)
        ])

    async def _hand_out_snapshots(self, changed: asyncio.Event, ending: asyncio.Event) -> None:
        """Call the snapshot hook as the run goes on, until ``ending``; ``changed`` is set when
        a stage ends, and with ``ending``. A run where nothing arrived has nothing to hand out."""
        assert self._on_snapshot is not None
        last: tuple[int, int] | None = None
        warned = False
        while True:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(changed.wait(), _SNAPSHOT_EVERY)
            changed.clear()
            if ending.is_set():
                return
            state = (len(self._finished), sum(map(len, self._streamed.values())))
            if state == last:
                continue
            try:
                await self._on_snapshot(self.snapshot())
                last = state
            except Exception as exc:  # noqa: BLE001 - the scan matters more than its interim report
                LOG.log(logging.DEBUG if warned else logging.WARNING, "the report could not be updated during the scan: %s", exc)
                warned = True
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(ending.wait(), _SNAPSHOT_GAP)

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

        Each node consumes the targets of the nodes named by its ``input_from``,
        or of the immediately preceding node when unset, and starts as soon as
        they are done. Nodes with no edge between them — two stages reading the
        same upstream stage (nmap and httpx both probing naabu's open ports;
        nuclei, ffuf and gowitness all reading httpx's live hosts) — run
        concurrently, bounded by ``concurrency`` (a budget shared across every
        stage running at once).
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
        sources = stage_sources(nodes)
        self._plan, self._started_at = list(nodes), result.started_at
        self._under_way, self._streamed = set(), {}
        finished = self._finished = {}
        records = self._records = {}
        changed, ending = asyncio.Event(), asyncio.Event()
        saver = (
            asyncio.ensure_future(self._hand_out_snapshots(changed, ending))
            if self._on_snapshot is not None else None
        )
        in_scope_records: dict[str, list[ToolRecord]] = {}
        waiting = list(nodes)
        running: dict[asyncio.Task[tuple[NodeResult, list[ToolRecord]]], Node] = {}
        # Windows Defender may still hold a page it is scanning: what cannot go now is
        # the system's temporary files' to clean.
        with tempfile.TemporaryDirectory(prefix="cyberfw-", ignore_cleanup_errors=True) as work_dir:
            self._work_dir = Path(work_dir)
            try:
                while waiting or running:
                    ready = [
                        node for node in waiting
                        if all(name in finished or name not in sources for name in sources[node.stage])
                    ]
                    waiting = [node for node in waiting if node not in ready]
                    for node in ready:
                        self._under_way.add(node.stage)
                        task = asyncio.ensure_future(
                            self._run_in_graph(node, sources[node.stage], finished, in_scope_records, seed, extra_input)
                        )
                        running[task] = node
                    if not running:  # pragma: no cover - wiring validation makes a stall impossible
                        raise RuntimeError("pipeline stalled: unresolved stage dependencies")
                    ended, _ = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                    for task in ended:
                        node = running.pop(task)
                        ended_as, found = task.result()
                        records[node.stage], finished[node.stage] = found, ended_as
                        changed.set()
                        in_scope_records[node.stage] = [
                            record for record in records[node.stage] if in_scope(record.target, self.settings.exclude)
                        ]
            finally:
                # Only an interruption or a failing callback leaves stages running: their
                # tools are stopped before the run ends.
                for task in running:
                    task.cancel()
                await asyncio.gather(*running, return_exceptions=True)
                self._work_dir = None
                if saver is not None:  # not cancelled: it may be in the middle of writing
                    ending.set()
                    changed.set()
                    await saver
                result.finished_at = datetime.now(timezone.utc)
        # Nodes, records and excluded hosts in plan order, however the stages happened to
        # interleave (the latter deduplicated, keeping the first stage that dropped each).
        for node in nodes:
            result.nodes.append(finished[node.stage])
            result.records.extend(records[node.stage])
        result.excluded = self._out_of_scope(result.records)
        return result

    async def _run_in_graph(
        self,
        node: Node,
        sources: tuple[str, ...],
        finished: dict[str, NodeResult],
        in_scope_records: dict[str, list[ToolRecord]],
        seed: str | None,
        extra_input: str | None,
    ) -> tuple[NodeResult, list[ToolRecord]]:
        """Run one node against its upstream stages' in-scope records — or, for a node
        that reads no stage, the seed. A node whose sources found nothing in scope has
        nothing to scan: it gets no seed instead, so its tool does not run. One whose
        sources all failed is skipped, with a ``done`` event that says so."""
        if not sources:
            return await self._run_node(node, seed, [], extra_input=extra_input)
        # What a tool found before it got stuck is as good as any.
        usable = [
            name for name in sources
            if name in finished and (finished[name].ok or (finished[name].stalled and in_scope_records[name]))
        ]
        if usable or any(name not in finished for name in sources):
            upstream = [record for name in usable for record in in_scope_records[name]]
            if seed and any(name not in finished for name in sources):
                upstream.insert(0, ToolRecord(tool=SEED, kind="host", target=seed))
            return await self._run_node(node, None, [], extra_input=extra_input, upstream=upstream, whole=seed)
        failed = " and ".join(repr(name) for name in sources)
        node_result = NodeResult(
            node=node,
            ok=False,
            skipped=True,
            error=(
                f"skipped: stage {failed} failed, so it produced no targets"
                if len(sources) == 1
                else f"skipped: stages {failed} failed, so they produced no targets"
            ),
        )
        await self._emit(StageEvent(kind="done", stage=node.stage, tool=node.tool, result=node_result))
        LOG.warning("stage %s skipped: source stage %s failed", node.stage, failed)
        return node_result, []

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
        stage_sources(nodes)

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
        upstream: list[ToolRecord] | None = None,
        whole: str | None = None,
    ) -> tuple[NodeResult, list[ToolRecord]]:
        """Run ``node`` on the seed, on ``inputs``, or on what its tool takes from the
        ``upstream`` records of the stages it reads (``whole`` is the pipeline's seed then)."""
        ctx = ToolContext(
            target=seed,
            inputs=inputs,
            extra_input=extra_input if extra_input is not None else self.settings.wordlist,
            controls=self._controls(node),
            work_dir=self._work_dir,
        )

        node_result, records = await self._attempt(node, ctx, parse=parse, upstream=upstream, whole=whole)
        await self._emit(StageEvent(kind="done", stage=node.stage, tool=node.tool, result=node_result))
        return node_result, records

    async def _attempt(
        self,
        node: Node,
        ctx: ToolContext,
        *,
        parse: bool,
        upstream: list[ToolRecord] | None = None,
        whole: str | None = None,
    ) -> tuple[NodeResult, list[ToolRecord]]:
        """Run the node and fold every failure mode into a ``NodeResult``."""
        notes: list[str] = []
        try:
            # Inside the try: a registered-but-uninstalled tool is a failed
            # stage like any other, not the end of the run (and its report).
            adapter = self.build_tool(node.tool)
            notes = adapter.notes
            if upstream is not None:
                # A tool may take names out of a record that is in scope itself: a
                # certificate covers more than its host. The seed was given by hand, and
                # a directory on this computer (trufflehog's) is no host.
                given = hostname_of(whole) if whole else None
                ctx.inputs = [
                    target for target in adapter.inputs_from(upstream, whole)
                    if in_scope(target, self.settings.exclude)
                    or hostname_of(target) == given
                    or Path(target).is_absolute()
                ]
            records = await self._dispatch(adapter, ctx, node, parse=parse)
        except ExecutionError as exc:
            LOG.warning("stage %s failed: %s (stderr tail: %s)", node.stage, exc, exc.stderr_tail)
            # Still a failed stage (its consumers are skipped), but what the tool
            # found before timing out or crashing belongs in the report.
            partial, cut = self._within_limits(node, exc.partial_records)
            return NodeResult(
                node=node, ok=False, count=len(partial), cut=cut, error=str(exc), notes=notes,
                stalled=isinstance(exc, StalledError),
            ), partial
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

        records, cut = self._within_limits(node, records)
        return NodeResult(node=node, ok=True, count=len(records), cut=cut, notes=notes), records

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
        if has_inputs and not inputs:  # nothing among them is this tool's to scan
            return []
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
            work_dir=ctx.work_dir,
        )
        try:
            cmd = adapter.build_cmd(run_ctx)
            await self._emit(StageEvent(kind="start", stage=node.stage, tool=node.tool, done=0, total=1))
            targets = len(inputs) or 1
            records = await self._run_whole(cmd, adapter, node, parse=parse, targets=targets)
            while (more := adapter.follow_up()) is not None:
                await asyncio.sleep(adapter.follow_up_pause)
                try:
                    records += await self._run_whole(more, adapter, node, parse=parse, targets=targets)
                except ExecutionError as exc:
                    LOG.warning("stage %s: a further run failed: %s (stderr tail: %s)", node.stage, exc, exc.stderr_tail)
                    records += exc.partial_records
                    adapter.notes.append(f"part of its work is missing: {exc}")
                    break
            return records
        finally:
            # A session keeps its .input next to the stage's JSONL; without one
            # it is a temp file only this process uses, so it goes with the stage.
            if input_file is not None and self.context is None:
                input_file.unlink(missing_ok=True)

    async def _run_whole(
        self, cmd: list[str], adapter: BaseTool, node: Node, *, parse: bool, targets: int
    ) -> list[ToolRecord]:
        """Run one command for all of a stage's targets."""

        async def on_progress(done: int, total: int) -> None:
            await self._emit(StageEvent(kind="progress", stage=node.stage, tool=node.tool, done=done, total=total))

        async with self._proc_semaphore():
            return await self._launch(cmd, adapter, node, parse=parse, targets=targets, on_progress=on_progress)

    async def _launch(
        self,
        cmd: list[str],
        adapter: BaseTool,
        node: Node,
        *,
        parse: bool,
        targets: int = 1,
        on_progress: Callable[[int, int], Awaitable[None]] | None = None,
    ) -> list[ToolRecord]:
        """Start one process of a stage's tool, for so many ``targets``, and read it to its end."""
        return await run_stage(
            cmd,
            tool=node.tool,
            stage=node.stage_id,
            context=self.context,
            on_record=self._record_keeper(node),
            on_stderr=self._stderr_reader(adapter),
            on_stdout_raw=self._on_stdout_raw,
            clean_line=adapter.clean_line,
            parse_line=adapter.parse_line,
            parse_buffer=adapter.parse_output if adapter.buffered else None,
            parse=parse,
            timeout=self.settings.stage_timeout,
            env=tool_environment(adapter.spec.env),
            stall_timeout=self.settings.stall_timeout,
            quiet_limit=adapter.quiet_limit * max(1, targets),
            read_progress=adapter.progress,
            on_progress=on_progress,
        )

    def _record_keeper(self, node: Node) -> Callable[[ToolRecord], Awaitable[None]]:
        """Keep each record as it arrives (:meth:`snapshot`), then hand it to whoever listens."""
        kept = self._streamed.setdefault(node.stage, [])

        async def keep(record: ToolRecord) -> None:
            kept.append(record)
            if self._on_record is not None:
                await self._on_record(record)

        return keep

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
        stuck_in_a_row = 0
        given_up: list[str] = []
        await self._emit(StageEvent(kind="start", stage=node.stage, tool=node.tool, done=0, total=len(targets)))

        async def report_progress() -> None:
            nonlocal finished
            finished += 1
            await self._emit(
                StageEvent(kind="progress", stage=node.stage, tool=node.tool, done=finished, total=len(targets))
            )

        output_dir = self._output_dir()

        async def run_target(target: str) -> list[ToolRecord]:
            nonlocal stuck_in_a_row
            async with own, semaphore:
                if stuck_in_a_row >= _STUCK_IN_A_ROW:
                    given_up.append(target)
                    await report_progress()
                    return []
                cmd = adapter.build_cmd(
                    ToolContext(
                        target=target, extra_input=ctx.extra_input, output_dir=output_dir, controls=ctx.controls,
                        work_dir=ctx.work_dir,
                    )
                )
                try:
                    found = await self._launch(cmd, adapter, node, parse=parse)
                    stuck_in_a_row = 0
                    return found
                except StalledError as exc:
                    # That process alone: the other targets go on.
                    LOG.warning("%s: %s", target, exc)
                    adapter.notes.append(f"{target}: {exc}, so its results are incomplete")
                    stuck_in_a_row += 1
                    failures.append((target, exc))
                    return exc.partial_records
                except ExecutionError as exc:
                    stuck_in_a_row = 0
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
        if given_up:
            raise StalledError(
                f"{node.tool} got stuck {_STUCK_IN_A_ROW} times in a row and was given up: "
                f"{len(given_up)} of {len(targets)} target(s) were not looked at",
                stderr_tail=failures[-1][1].stderr_tail,
                partial_records=records,
            )
        if targets and len(failures) == len(targets):
            first = failures[0][1]
            stuck = all(isinstance(exc, StalledError) for _, exc in failures)
            raise (StalledError if stuck else ExecutionError)(
                f"{node.tool} failed for all {len(targets)} target(s); first error: {first}",
                exit_code=first.exit_code,
                stderr_tail=first.stderr_tail,
                partial_records=records,
            )
        return records

    def _stderr_reader(self, adapter: BaseTool) -> Callable[[str], Awaitable[None]]:
        """Show each stderr line to the adapter, then to whoever listens to the run."""

        async def read(line: str) -> None:
            adapter.read_stderr(line)
            if self._on_stderr is not None:
                await self._on_stderr(line)

        return read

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

    def _within_limits(self, node: Node, records: list[ToolRecord]) -> tuple[list[ToolRecord], int]:
        """The records a stage hands on, each open port once and no more than its
        ``max_records``, and how many that cut off."""
        records = self._distinct_ports(records)
        cut = max(0, len(records) - node.max_records) if node.max_records else 0
        return (records[: node.max_records] if cut else records), cut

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
