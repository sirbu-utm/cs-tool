"""Gitleaks must never silently discard a requested directory list."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberfw import api
from cyberfw.cli import app
from cyberfw.config import Settings
from cyberfw.manager import ToolManager
from cyberfw.manager.registry import ToolRegistry, ToolSpec
from cyberfw.pipeline.schemas import KatanaResult, ToolRecord
from cyberfw.plugin import ToolContext
from cyberfw.tools import adapter_for
from cyberfw.tools.gitleaks import GitleaksTool


@pytest.fixture
def manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ToolManager:
    spec = ToolSpec(name="gitleaks", source="local", path=sys.executable)
    settings = Settings(root_dir=tmp_path, animations=False, log_to_file=False)
    result = ToolManager(settings, ToolRegistry({"gitleaks": spec}))
    monkeypatch.setattr(api, "open_manager", lambda _settings: result)
    return result


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []

    async def run(cmd: list[str], **_kwargs: object) -> list[ToolRecord]:
        calls.append(cmd)
        return []

    monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", run)
    return calls


@pytest.mark.parametrize("with_target", [False, True], ids=["list-only", "target-and-list"])
def test_adapter_rejects_a_nonempty_directory_list(manager: ToolManager, with_target: bool) -> None:
    adapter = GitleaksTool(manager.spec("gitleaks"), Path(sys.executable))
    ctx = ToolContext(target=str(manager.settings.root_dir) if with_target else None, inputs=["repo-one", "repo-two"])

    with pytest.raises(ValueError, match="--list"):
        adapter.build_cmd(ctx)


@pytest.mark.parametrize("with_target", [False, True], ids=["list-only", "target-and-list"])
def test_api_reports_the_unsupported_list_without_starting_a_process(
    manager: ToolManager, commands: list[list[str]], with_target: bool
) -> None:
    outcome = api.run_tool(
        "gitleaks", inputs=[str(manager.settings.root_dir)], settings=manager.settings,
        target=str(manager.settings.root_dir) if with_target else None,
    )

    assert not outcome.succeeded
    assert outcome.exit_code() == 1
    assert "--list" in (outcome.result.nodes[0].error or "")
    assert outcome.result.records == []
    assert commands == []


def test_cli_reports_the_unsupported_list_without_starting_a_process(
    manager: ToolManager, commands: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cyberfw.cli.scan._setup", lambda **_kwargs: manager.settings)
    list_file = manager.settings.root_dir / "directories.txt"
    list_file.write_text(str(manager.settings.root_dir) + "\n", encoding="utf-8")

    result = CliRunner().invoke(app, ["run", "gitleaks", "--list", str(list_file), "--no-save"])

    assert result.exit_code == 1
    assert "--list" in result.output
    assert "--target" in result.output
    assert commands == []


def test_a_single_explicit_directory_still_runs(manager: ToolManager, commands: list[list[str]]) -> None:
    target = str(manager.settings.root_dir)

    outcome = api.run_tool("gitleaks", target=target, settings=manager.settings)

    assert outcome.succeeded
    assert len(commands) == 1
    assert commands[0][1:3] == ["dir", target]


def test_an_empty_list_still_runs_nothing(manager: ToolManager, commands: list[list[str]]) -> None:
    outcome = api.run_tool("gitleaks", inputs=[], settings=manager.settings)

    assert outcome.succeeded
    assert outcome.result.records == []
    assert commands == []


def test_a_directory_list_is_still_refused_after_the_pages_of_a_crawl(manager: ToolManager, tmp_path: Path) -> None:
    adapter = GitleaksTool(manager.spec("gitleaks"), Path(sys.executable))
    page = KatanaResult(tool="katana", kind="page", target="https://a.example.com/", stored=str(tmp_path / "a" / "0f.txt"))

    pages = adapter.inputs_from([page])

    assert pages == [str(tmp_path / "a")]
    assert adapter.build_cmd(ToolContext(inputs=pages))[1:3] == ["dir", pages[0]] and adapter.follow_up() is None
    with pytest.raises(ValueError, match="--list"):
        adapter.build_cmd(ToolContext(inputs=[*pages, "repo"]))
    assert adapter.inputs_from([]) == []


def _leak(file: str, line: int, commit: str = "") -> dict[str, object]:
    return {"RuleID": "gitlab-pat", "Description": "A token", "File": file, "StartLine": line, "Secret": "x", "Commit": commit}


def test_a_repository_s_history_is_read_after_its_files(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    tool = adapter_for(ToolSpec(name="gitleaks", repo="org/gitleaks"), Path("gitleaks"))

    first = tool.build_cmd(ToolContext(target=str(tmp_path)))
    second = tool.follow_up()

    assert first[1:3] == ["dir", str(tmp_path)] and second is not None and second[1:3] == ["git", str(tmp_path)]
    assert "--redact" in second and first[3:] == second[3:]
    assert tool.follow_up() is None


def test_a_plain_directory_has_no_history(tmp_path: Path) -> None:
    tool = adapter_for(ToolSpec(name="gitleaks", repo="org/gitleaks"), Path("gitleaks"))
    tool.build_cmd(ToolContext(target=str(tmp_path)))

    assert tool.follow_up() is None


def test_history_adds_only_what_the_files_do_not_have() -> None:
    tool = adapter_for(ToolSpec(name="gitleaks", repo="org/gitleaks"), Path("gitleaks"))

    files = tool.parse_output(json.dumps([_leak(r"C:\repo\src\app.py", 3)]))
    history = tool.parse_output(json.dumps([_leak("src/app.py", 3, "abc"), _leak("src/removed.py", 1, "def")]))

    assert len(files) == 1 and [record.target for record in history] == ["src/removed.py"]
