"""Tests for pipelines defined as YAML files (``pipelines/<name>.yaml``)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cyberfw.exceptions import RegistryError
from cyberfw.pipelines import PIPELINES, available_pipelines, build
from cyberfw.pipelines.loader import discover_pipelines, load_pipeline_file

REPO_ROOT = Path(__file__).resolve().parents[2]

PORTS_TO_VULN = """\
description: Active port scan, HTTP probe, then nuclei on the live services
nodes:
  - tool: naabu
    stage: ports
  - tool: httpx
    stage: live_http
  - tool: nuclei
    stage: vulns
    input_from: live_http
    max_records: 50
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    pipelines_dir = tmp_path / "pipelines"
    pipelines_dir.mkdir(exist_ok=True)
    path = pipelines_dir / f"{name}.yaml"
    path.write_text(text, encoding="utf-8")
    return path


class TestLoadPipelineFile:
    def test_nodes_are_read_in_order_with_wiring(self, tmp_path: Path) -> None:
        nodes = load_pipeline_file(_write(tmp_path, "ports-to-vuln", PORTS_TO_VULN))

        assert [(n.tool, n.stage) for n in nodes] == [("naabu", "ports"), ("httpx", "live_http"), ("nuclei", "vulns")]
        assert nodes[2].input_from == "live_http"
        assert nodes[2].max_records == 50
        assert nodes[0].input_from is None and nodes[0].max_records == 0

    def test_a_stage_may_read_several_stages_or_the_seed_and_be_optional(self, tmp_path: Path) -> None:
        nodes = load_pipeline_file(_write(
            tmp_path, "graph",
            "nodes:\n  - {tool: httpx, stage: live}\n  - {tool: katana, stage: crawl, optional: true}\n"
            "  - {tool: nuclei, stage: vulns, input_from: [live, crawl]}\n"
            "  - {tool: urlfinder, stage: archive, input_from: seed}\n",
        ))

        assert [n.input_from for n in nodes] == [None, None, ("live", "crawl"), "seed"]
        assert [n.optional for n in nodes] == [False, True, False, False]

    def test_per_stage_scan_options_are_read(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path, "tuned",
            "nodes:\n  - tool: nuclei\n    stage: vulns\n"
            "    severity: critical,high\n    tags: cve\n    rate_limit: 50\n",
        )
        node = load_pipeline_file(path)[0]

        assert node.severity == "critical,high" and node.tags == "cve" and node.rate_limit == 50

    def test_a_stage_without_options_leaves_them_unset(self, tmp_path: Path) -> None:
        node = load_pipeline_file(_write(tmp_path, "plain", "nodes:\n  - tool: httpx\n    stage: live\n"))[0]

        assert node.severity == "" and node.tags == "" and node.rate_limit is None

    def test_a_bad_per_stage_rate_limit_is_rejected(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "slow", "nodes:\n  - tool: nuclei\n    stage: v\n    rate_limit: 0\n")
        with pytest.raises(RegistryError, match="rate_limit"):
            load_pipeline_file(path)

    def test_unknown_key_is_rejected_with_the_file_named(self, tmp_path: Path) -> None:
        """A typo such as ``inputs_from`` must not be silently ignored."""
        path = _write(tmp_path, "typo", "nodes:\n  - tool: httpx\n    stage: a\n    inputs_from: x\n")
        with pytest.raises(RegistryError, match=r"typo\.yaml.*inputs_from"):
            load_pipeline_file(path)

    def test_input_from_must_name_an_earlier_stage(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "bad-wiring", "nodes:\n  - tool: httpx\n    stage: a\n    input_from: later\n  - tool: nuclei\n    stage: later\n")
        with pytest.raises(RegistryError, match="input_from"):
            load_pipeline_file(path)

    def test_duplicate_stage_names_are_rejected(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "dupe", "nodes:\n  - tool: httpx\n    stage: a\n  - tool: nuclei\n    stage: a\n")
        with pytest.raises(RegistryError, match="stage"):
            load_pipeline_file(path)

    def test_empty_pipeline_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(RegistryError):
            load_pipeline_file(_write(tmp_path, "empty", "nodes: []\n"))

    def test_non_mapping_document_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(RegistryError, match="mapping"):
            load_pipeline_file(_write(tmp_path, "list", "- just\n- a list\n"))

    def test_invalid_yaml_is_a_registry_error(self, tmp_path: Path) -> None:
        with pytest.raises(RegistryError):
            load_pipeline_file(_write(tmp_path, "broken", "nodes: [\n"))


class TestDiscoverAndBuild:
    def test_discover_maps_file_stems_to_paths(self, tmp_path: Path) -> None:
        a = _write(tmp_path, "ports-to-vuln", PORTS_TO_VULN)
        b = _write(tmp_path, "web-only", "nodes:\n  - tool: httpx\n    stage: live\n")
        (tmp_path / "pipelines" / "notes.txt").write_text("ignored", encoding="utf-8")

        assert discover_pipelines(tmp_path / "pipelines") == {"ports-to-vuln": a, "web-only": b}

    def test_discover_tolerates_a_missing_directory(self, tmp_path: Path) -> None:
        assert discover_pipelines(tmp_path / "nowhere") == {}

    def test_available_pipelines_merges_python_and_yaml(self, tmp_path: Path) -> None:
        _write(tmp_path, "ports-to-vuln", PORTS_TO_VULN)

        assert available_pipelines(tmp_path / "pipelines") == sorted({*PIPELINES, "ports-to-vuln"})

    def test_build_resolves_a_yaml_pipeline_by_name(self, tmp_path: Path) -> None:
        _write(tmp_path, "ports-to-vuln", PORTS_TO_VULN)

        nodes = build("ports-to-vuln", pipelines_dir=tmp_path / "pipelines")

        assert [n.tool for n in nodes] == ["naabu", "httpx", "nuclei"]

    def test_python_builder_wins_over_a_yaml_file_of_the_same_name(self, tmp_path: Path) -> None:
        _write(tmp_path, "recon-to-vuln", "nodes:\n  - tool: httpx\n    stage: only\n")

        nodes = build("recon-to-vuln", pipelines_dir=tmp_path / "pipelines")

        assert [n.tool for n in nodes][:3] == ["subfinder", "dnsx", "httpx"]

    def test_unknown_name_lists_both_kinds(self, tmp_path: Path) -> None:
        _write(tmp_path, "ports-to-vuln", PORTS_TO_VULN)

        with pytest.raises(RegistryError, match="recon-to-vuln.*ports-to-vuln|ports-to-vuln.*recon-to-vuln"):
            build("nope", pipelines_dir=tmp_path / "pipelines")

    def test_recon_options_are_ignored_for_yaml_pipelines_with_a_warning(self, tmp_path: Path, caplog) -> None:
        _write(tmp_path, "ports-to-vuln", PORTS_TO_VULN)

        with caplog.at_level("WARNING", logger="cyberfw.pipelines"):
            nodes = build("ports-to-vuln", pipelines_dir=tmp_path / "pipelines", include_ffuf=True)

        assert [n.tool for n in nodes] == ["naabu", "httpx", "nuclei"]
        assert any("include_ffuf" in r.getMessage() for r in caplog.records)


class TestShippedPipelineFiles:
    """Every pipelines/*.yaml committed to the repository must load and only use tools
    that are both registered in registry.yaml and backed by an adapter."""

    def test_repo_pipelines_load_and_reference_known_tools(self) -> None:
        from cyberfw.manager.registry import load_registry
        from cyberfw.tools import ADAPTERS

        files = discover_pipelines(REPO_ROOT / "pipelines")
        assert files, "expected at least one shipped pipeline file"
        registry = load_registry(REPO_ROOT / "registry.yaml")
        for name, path in files.items():
            for node in load_pipeline_file(path):
                assert node.tool in registry, f"{name}: {node.tool} is not in registry.yaml"
                assert node.tool in ADAPTERS, f"{name}: {node.tool} has no adapter"


class TestPackagedPipelines:
    """The wheel carries pipelines/ as cyberfw/data/pipelines; an installed cyberfw run
    outside the checkout must still know ports-to-vuln, and a user file of the same
    name in Settings.pipelines_dir wins."""

    def test_packaged_pipelines_are_available(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        packaged = tmp_path / "site" / "pipelines"
        packaged.mkdir(parents=True)
        (packaged / "shipped.yaml").write_text("nodes:\n  - tool: httpx\n    stage: live\n", encoding="utf-8")
        monkeypatch.setattr("cyberfw.pipelines.packaged_data", lambda *parts: packaged)

        assert "shipped" in available_pipelines(tmp_path / "no-such-dir")
        assert [n.tool for n in build("shipped", pipelines_dir=tmp_path / "no-such-dir")] == ["httpx"]

    def test_user_file_shadows_the_packaged_one(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        packaged = tmp_path / "site" / "pipelines"
        packaged.mkdir(parents=True)
        (packaged / "dup.yaml").write_text("nodes:\n  - tool: httpx\n    stage: live\n", encoding="utf-8")
        monkeypatch.setattr("cyberfw.pipelines.packaged_data", lambda *parts: packaged)
        _write(tmp_path, "dup", "nodes:\n  - tool: nuclei\n    stage: mine\n")

        assert [n.tool for n in build("dup", pipelines_dir=tmp_path / "pipelines")] == ["nuclei"]


class TestStageNamesStayInTheSession:
    """A stage's name names its files in the session (``<stage>.jsonl``, ``<stage>.input``):
    one that is no plain name, or one that two stages would share as a file name, is
    rejected when the file is read — before anything is written."""

    @pytest.mark.parametrize(
        "stage", ["../outside", "/etc/outside", "C:\\outside", "C:outside", "a\\b", "a/b", ".", ".."]
    )
    def test_a_stage_name_that_is_no_plain_name_is_rejected(self, tmp_path: Path, stage: str) -> None:
        text = f"nodes:\n  - tool: subfinder\n    stage: {json.dumps(stage)}\n"

        with pytest.raises(RegistryError, match=r"broken\.yaml: stage .* is not a plain name"):
            load_pipeline_file(_write(tmp_path, "broken", text))

    def test_two_stages_that_would_share_one_file_are_rejected(self, tmp_path: Path) -> None:
        text = "nodes:\n  - tool: subfinder\n    stage: live http\n  - tool: httpx\n    stage: live_http\n"

        with pytest.raises(RegistryError, match="'live http' and 'live_http' would share one file"):
            load_pipeline_file(_write(tmp_path, "twins", text))

    def test_dots_and_spaces_inside_a_name_are_fine(self, tmp_path: Path) -> None:
        text = "nodes:\n  - tool: subfinder\n    stage: sub domains.v2\n"

        assert [node.stage for node in load_pipeline_file(_write(tmp_path, "dotted", text))] == ["sub domains.v2"]
