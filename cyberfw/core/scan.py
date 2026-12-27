"""Preparing and running a pipeline scan without printing.

:func:`prepare_pipeline` builds the stages and checks them before anything
runs — what blocks a stage, what only weakens it; :func:`execute_pipeline` runs
them, sending every stage, record and output line to the observer, with the scan
itself as a ``scan`` step around them.
"""

from __future__ import annotations

import asyncio
import functools
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NamedTuple

import anyio

from cyberfw.config import Settings
from cyberfw.core.events import Note, RunObserver, StepEvent
from cyberfw.core.sessions import Session
from cyberfw.core.workspace import tool_state
from cyberfw.exceptions import RegistryError
from cyberfw.manager import ToolManager, find_in_path
from cyberfw.pipeline.engine import (
    SEED,
    Node,
    PipelineEngine,
    PipelineResult,
    StageEvent,
    dependency_hint,
    stage_sources,
)
from cyberfw.pipeline.schemas import ToolRecord
from cyberfw.pipelines import PIPELINES, build
from cyberfw.resources import default_wordlist


class Blocker(NamedTuple):
    """A stage that cannot run as things stand, and why."""

    stage: str
    tool: str
    reason: str


@dataclass(frozen=True)
class PlanStage:
    """One stage of a planned pipeline."""

    #: Its place in the pipeline, counted from 1.
    index: int
    tool: str
    stage: str
    #: ``seed``, or the stages whose targets it reads: ``live_http, crawl``.
    consumes: str
    #: ``ready`` / ``blocked`` / ``not installed``.
    state: str
    #: The stage's own scan controls, when set, as ``(name, value)`` pairs:
    #: ``severity``, ``tags``, ``rate``, ``max``.
    options: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Plan:
    """A pipeline as it would run: its stages, what blocks them, what only weakens them."""

    name: str
    target: str | None
    stages: tuple[PlanStage, ...]
    blocking: tuple[Blocker, ...]
    warnings: tuple[str, ...]

    @property
    def ready(self) -> bool:
        return not self.blocking


@dataclass
class PreparedPipeline:
    """A pipeline ready to run — or to show as a plan: its stages and what stands in their way."""

    name: str
    target: str | None
    nodes: list[Node]
    #: Each stage that cannot run as things stand, and why.
    blocking: list[Blocker]
    #: Missing optional dependencies: they cost capability, not the run.
    warnings: list[str]
    #: ``ready`` / ``blocked`` / ``not installed`` for each tool the stages use.
    states: dict[str, str]
    settings: Settings
    manager: ToolManager

    @property
    def ready(self) -> bool:
        return not self.blocking


def resolve_gowitness(flag: bool | None, manager: ToolManager, tools_dir: Path) -> bool:
    """Whether recon-to-vuln should run gowitness.

    An explicit ``--gowitness`` / ``--no-gowitness`` is taken as given. The
    vanilla default (``None``) includes it only when it can actually run —
    registered, installed, and a Chrome/Chromium present — so a plain run gains
    screenshots where possible and never fails for the lack of a browser."""
    if flag is not None:
        return flag
    from cyberfw.tools.gowitness import _find_chrome

    return (
        "gowitness" in manager.registry.names()
        and manager.is_installed("gowitness")
        and _find_chrome(tools_dir) is not None
    )


def _without(nodes: list[Node], leaving: Collection[str]) -> tuple[list[Node], list[Node]]:
    """``nodes`` without the stages named in ``leaving``: what is left, and what else had
    to go because it read nothing but those.

    A stage that reads one of them among others goes on with the others. Raises
    :class:`RegistryError` when a stage the pipeline cannot do without would have
    nothing to read.
    """
    sources = stage_sources(nodes)
    gone = set(leaving)
    kept: list[Node] = []
    followed: list[Node] = []
    for node in nodes:
        if node.stage in gone:
            continue
        reads = tuple(name for name in sources[node.stage] if name not in gone)
        if sources[node.stage] and not reads:
            if not node.optional:
                raise RegistryError(f"stage {node.stage!r} reads only {', '.join(sources[node.stage])}, which is left out")
            gone.add(node.stage)
            followed.append(node)
        elif reads:
            kept.append(replace(node, input_from=reads[0] if len(reads) == 1 else reads))  # may be the seed alone
        else:
            kept.append(node)
    return kept, followed


def _skip(nodes: list[Node], names: Sequence[str]) -> list[Node]:
    """``nodes`` without the stages the user named, by tool or by stage (``--skip``)."""
    needed = {node.tool for node in nodes if not node.optional}
    # By stage alone when a stage the pipeline needs has the same tool.
    called = {node.stage: {node.stage} if node.tool in needed else {node.tool, node.stage} for node in nodes if node.optional}
    leaving = {stage for stage, given in called.items() if given & set(names)}
    can = sorted({node.stage if node.tool in needed else node.tool for node in nodes if node.optional})
    for name in names:
        if not any(name in given for given in called.values()):
            raise RegistryError(
                f"cannot skip {name!r}: " + (f"this pipeline can do without {', '.join(can)}" if can else
                                             "this pipeline has no stage it can do without")
            )
    return _without(nodes, leaving)[0] if leaving else nodes


def _leave_out_missing(nodes: list[Node], manager: ToolManager, tools_dir: Path) -> tuple[list[Node], list[str]]:
    """``nodes`` without the optional ones whose tool cannot run, and a warning for each.
    Those only the user leaves out (``Node.by_hand``) stay, and block the run.

    A tool the registry does not list is left out without a word, as gowitness is: whose
    registry it is chose its tools.
    """
    listed = set(manager.registry.names())
    states = {
        node.tool: tool_state(manager, node.tool, tools_dir)
        for node in nodes if node.optional and not node.by_hand and node.tool in listed
    }
    needed = {node.tool for node in nodes if not node.optional}  # without one of those nothing runs: a blocker
    # Installed, and still of no use: gowitness without a browser.
    requirements = {
        name: missing for name, state in states.items()
        if state == "ready" and (missing := manager.adapter_class(name).missing_requirement(tools_dir)) is not None
    }
    leaving = [
        node for node in nodes
        if node.optional and not node.by_hand and node.tool not in needed
        and (states.get(node.tool) != "ready" or node.tool in requirements)
    ]
    if not leaving:
        return nodes, []
    kept, followed = _without(nodes, {node.stage for node in leaving})
    warnings = []
    for node in leaving:
        if node.tool in requirements:
            warnings.append(f"the {node.stage} stage is left out: {requirements[node.tool]}")
            continue
        if node.tool in states:
            also = [other.stage for other in followed if node.stage in stage_sources(nodes)[other.stage]]
            stages = f"the {' and '.join([node.stage, *also])} stage{'s are' if also else ' is'} left out"
            warnings.append(f"{node.tool} is {states[node.tool]}, so {stages}: run `cyberfw init {node.tool}`")
    return kept, warnings


def _preflight(
    manager: ToolManager, nodes: list[Node], tools_dir: Path
) -> tuple[list[Blocker], list[str], dict[str, str]]:
    """What stands between this plan and a useful run, in plan order.

    Returns ``(blocking, warnings, states)``. Blocking: a binary that cannot run,
    or a hard external requirement the adapter reports missing (gowitness without
    Chrome) — the stage could only fail. Warnings: a ``check_deps`` entry that is
    neither on PATH nor fetched by cyberfw (RustScan's Nmap), which costs capability,
    not the run.
    """
    blocking: list[Blocker] = []
    warnings: list[str] = []
    states: dict[str, str] = {}
    for node in nodes:
        if node.tool in states:
            continue
        state = states[node.tool] = tool_state(manager, node.tool, tools_dir)
        if state != "ready":
            blocking.append(Blocker(node.stage, node.tool, state))
            continue
        requirement = manager.adapter_class(node.tool).missing_requirement(tools_dir)
        if requirement is not None:
            blocking.append(Blocker(node.stage, node.tool, requirement))
        for dep in manager.spec(node.tool).check_deps:
            if find_in_path(dep) is None and manager.portable_binary(dep) is None:
                warnings.append(
                    f"{node.tool} works best with `{dep}`, which is not on PATH — "
                    f"{dependency_hint(dep, fetchable=manager.fetchable(dep))}"
                )
    return blocking, warnings, states


def prepare_pipeline(
    name: str,
    target: str | None,
    *,
    settings: Settings,
    manager: ToolManager,
    ffuf: bool = False,
    gowitness: bool | None = None,
    max_httpx: int = 0,
    skip: Sequence[str] = (),
) -> PreparedPipeline:
    """Build the pipeline's stages and check them before anything runs.

    ``skip`` leaves out optional stages, by tool or stage name; an optional stage whose
    tool is not installed is left out too, with a warning. Every other tool must be registered and have an adapter — a YAML pipeline may name
    one the registry (or the code) lacks — else :class:`RegistryError`. Then each
    tool's state, what blocks a stage and what only weakens it.
    """
    nodes = build(
        name,
        pipelines_dir=settings.pipelines_dir,
        include_ffuf=ffuf,
        # Only the built-in pipeline has a gowitness stage to add; a YAML one is told only
        # what the user asked for, so it warns about that alone.
        include_gowitness=(
            resolve_gowitness(gowitness, manager, settings.tools_dir) if name in PIPELINES else bool(gowitness)
        ),
        max_httpx=max_httpx,
    )
    if gowitness is False:  # a YAML pipeline may have the stage
        skip = [*skip, *(node.stage for node in nodes if node.tool == "gowitness" and node.optional)]
    nodes, left_out = _leave_out_missing(_skip(nodes, skip), manager, settings.tools_dir)
    for node in nodes:
        manager.spec(node.tool)
        manager.adapter_class(node.tool)
    blocking, warnings, states = _preflight(manager, nodes, settings.tools_dir)
    warnings = left_out + warnings
    return PreparedPipeline(
        name=name, target=target, nodes=nodes, blocking=blocking, warnings=warnings, states=states,
        settings=settings, manager=manager,
    )


def plan_of(prepared: PreparedPipeline) -> Plan:
    """The plan a prepared pipeline would run: each stage, the stage it reads, its
    tool's state and its own scan controls, then what blocks and what weakens it."""
    stages: list[PlanStage] = []
    sources = stage_sources(prepared.nodes)
    for index, node in enumerate(prepared.nodes, start=1):
        controls = (("severity", node.severity), ("tags", node.tags), ("rate", node.rate_limit), ("max", node.max_records))
        stages.append(PlanStage(
            index=index,
            tool=node.tool,
            stage=node.stage,
            consumes=", ".join(sources[node.stage]) or SEED,
            state=prepared.states[node.tool],
            options=tuple((key, str(value)) for key, value in controls if value),
        ))
    return Plan(
        name=prepared.name, target=prepared.target, stages=tuple(stages),
        blocking=tuple(prepared.blocking), warnings=tuple(prepared.warnings),
    )


def choose_wordlist(settings: Settings, wordlist: str | None, *, ffuf: bool, observer: RunObserver) -> str | None:
    """The wordlist every stage is offered: the one given, else the configured one.

    When ``ffuf`` runs and there is neither, its stage falls back to the bundled list — the
    note says which, or that there is none and the stage will be skipped."""
    chosen = wordlist or settings.wordlist
    if ffuf and not chosen:
        bundled = default_wordlist()
        if bundled is not None:
            observer.on_note(Note(
                "info", f"ffuf: no wordlist given, using the bundled {bundled.name} (pass --wordlist <path> to override)"
            ))
        else:
            observer.on_note(Note(
                "warn",
                "ffuf needs a wordlist and the bundled default was not found; "
                "the fuzz stage will be skipped. Re-run with --wordlist <path>.",
            ))
    return chosen


def wire_observer(engine: PipelineEngine, observer: RunObserver) -> None:
    """Send the engine's stage, record and raw-output callbacks to ``observer``."""

    async def on_stage(event: StageEvent) -> None:
        observer.on_stage(event)

    async def on_record(record: ToolRecord) -> None:
        observer.on_record(record)

    async def on_stdout(line: str) -> None:
        observer.on_output(line, "stdout")

    async def on_stderr(line: str) -> None:
        observer.on_output(line, "stderr")

    engine.set_stage_callback(on_stage)
    engine.set_record_callback(on_record)
    engine.set_stdout_raw_callback(on_stdout)
    engine.set_stderr_callback(on_stderr)


def send_tool_notes(result: PipelineResult, observer: RunObserver) -> None:
    """Pass on what the tools had to say about their own runs: an archive that did not
    answer, a list that was cut."""
    for ran in result.nodes:
        for note in ran.notes:
            observer.on_note(Note("warn", f"{ran.node.tool}: {note}"))


def end_scan(manager: ToolManager, observer: RunObserver, result: PipelineResult | None) -> None:
    """Close the tool manager, then end the ``scan`` step with its result (``None``
    when it raised) — the ``done`` goes out even if closing fails."""
    try:
        manager.close()
    finally:
        observer.on_step(StepEvent("done", "scan", summary=result))


def execute_pipeline(
    prepared: PreparedPipeline,
    *,
    session: Session,
    wordlist: str | None,
    observer: RunObserver,
    save: Callable[[PipelineResult], None] | None = None,
) -> PipelineResult:
    """Run the prepared stages, streaming every stage, record and output line to the observer.

    The scan is a step of its own: ``start`` before the engine runs and ``done``,
    carrying the result, after it — also when it raises — then the tools' own notes
    and one for any hosts kept out of scope.
    The tool manager is closed once the stages have run.

    ``save`` is called, on another thread, with what the scan has so far as it goes on.
    Ctrl+C stops the tools and returns what they had found: ``unfinished`` is set on it.
    """
    # The pre-flight already reported any missing optional dependency.
    engine = PipelineEngine(prepared.settings, prepared.manager, context=session.context, report_missing_deps=False)
    wire_observer(engine, observer)
    if save is not None:
        writing = save

        async def on_snapshot(so_far: PipelineResult) -> None:
            await asyncio.to_thread(writing, so_far)

        engine.set_snapshot_callback(on_snapshot)
    observer.on_step(StepEvent("start", "scan"))
    try:
        result = anyio.run(functools.partial(engine.run, extra_input=wordlist), prepared.nodes, prepared.target)
    except KeyboardInterrupt:
        result = engine.snapshot()
        if not result.nodes:  # it had not even begun
            end_scan(prepared.manager, observer, None)
            raise
    except BaseException:
        end_scan(prepared.manager, observer, None)
        raise
    end_scan(prepared.manager, observer, result)
    send_tool_notes(result, observer)
    if result.excluded:
        observer.on_note(Note("info", f"scope: {len(result.excluded)} host(s) excluded"))
    return result
