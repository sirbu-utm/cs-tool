"""Pipelines defined as YAML files.

Any ``<name>.yaml`` under the pipelines directory (``Settings.pipelines_dir``,
``pipelines/`` in the repo by default) is a pipeline the CLI can run by its file
stem, next to the built-in Python ones::

    description: Active port scan, HTTP probe, then nuclei on the live services
    nodes:
      - tool: naabu
        stage: ports
      - tool: httpx
        stage: live_http
      - tool: nuclei
        stage: vulns
        input_from: live_http   # optional: defaults to the previous stage; a list
                                # names several, `seed` is the pipeline's target
        optional: true          # optional: left out when the tool is not installed, or
                                # with --skip; `skip`: with --skip alone
        max_records: 50         # optional: 0 = unlimited
        severity: critical,high # optional: nuclei -severity for this stage
        tags: cve               # optional: nuclei -tags for this stage
        rate_limit: 50          # optional: this stage's rate cap (>=1)

The per-stage ``severity`` / ``tags`` / ``rate_limit`` override the run-wide
controls (``--severity`` / ``--tags`` / ``--rate-limit`` / settings) for that
stage; a stage that omits one falls back to the run-wide value.

The engine is already data-driven, so this is only a validated loader: unknown
keys, an ``input_from`` that does not name an earlier stage, duplicate stage
names, a stage name that is no plain name (it names the stage's files in the
session: no ``/``, ``\\`` or ``:``, not ``.`` or ``..``) and two stages whose
file names would collide are rejected up front with the file named, as
:class:`RegistryError`.
Whether each ``tool`` is registered is the caller's check (it needs the registry).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cyberfw.exceptions import RegistryError
from cyberfw.pipeline.context import check_stage_files, check_stage_name
from cyberfw.pipeline.engine import Node, stage_sources

__all__ = ["NodeSpec", "PipelineSpec", "load_pipeline_file", "discover_pipelines"]


class NodeSpec(BaseModel):
    """One ``nodes:`` entry."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    input_from: str | list[str] | None = None
    #: ``true``: leave the stage out, with a warning, when its tool is not installed;
    #: ``skip``: only when the user says so (``--skip``).
    optional: bool | Literal["skip"] = False
    max_records: int = Field(default=0, ge=0)
    #: Per-stage scan controls (override the run-wide --severity/--tags/--rate-limit
    #: for this stage); unset falls back to the run-wide value.
    severity: str = ""
    tags: str = ""
    rate_limit: int | None = Field(default=None, ge=1)


class PipelineSpec(BaseModel):
    """The whole document."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    nodes: list[NodeSpec] = Field(min_length=1)


def load_pipeline_file(path: Path) -> list[Node]:
    """Parse and validate one pipeline file into the engine's ``Node`` list."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RegistryError(f"cannot read pipeline {path.name}: {exc}") from exc
    if not isinstance(document, dict):
        raise RegistryError(f"pipeline {path.name}: expected a mapping with a `nodes:` list")
    try:
        spec = PipelineSpec.model_validate(document)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}" for err in exc.errors()
        )
        raise RegistryError(f"pipeline {path.name}: {problems}") from exc

    try:
        for node in spec.nodes:
            check_stage_name(node.stage)
        check_stage_files(list(dict.fromkeys(node.stage for node in spec.nodes)))
    except ValueError as exc:
        raise RegistryError(f"pipeline {path.name}: {exc}") from exc

    seen: set[str] = set()
    for node in spec.nodes:
        if node.stage in seen:
            raise RegistryError(f"pipeline {path.name}: stage {node.stage!r} is defined twice")
        seen.add(node.stage)

    nodes = [
        Node(
            tool=node.tool,
            stage=node.stage,
            max_records=node.max_records,
            input_from=tuple(node.input_from) if isinstance(node.input_from, list) else node.input_from,
            optional=bool(node.optional),
            by_hand=node.optional == "skip",
            severity=node.severity,
            tags=node.tags,
            rate_limit=node.rate_limit,
        )
        for node in spec.nodes
    ]
    try:
        stage_sources(nodes)
    except ValueError as exc:
        raise RegistryError(f"pipeline {path.name}: {exc}") from exc
    return nodes


def discover_pipelines(pipelines_dir: Path | None) -> dict[str, Path]:
    """Map pipeline names (file stems) to their ``.yaml`` files; ``{}`` when the dir is absent."""
    if pipelines_dir is None or not pipelines_dir.is_dir():
        return {}
    return {path.stem: path for path in sorted(pipelines_dir.glob("*.yaml")) if path.is_file()}
