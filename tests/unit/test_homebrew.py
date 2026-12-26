"""The Nmap cyberfw asks Homebrew for on macOS, and finding what Homebrew installed."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cyberfw.cli import app
from cyberfw.cli.common import _tool_source
from cyberfw.config import Settings
from cyberfw.exceptions import CyberfwError, DownloadError, ToolNotFoundError
from cyberfw.manager import ToolManager, load_registry
from cyberfw.manager.homebrew import brew_formula, brew_install, brew_version
from cyberfw.manager.platform_map import SUPPORTED_PLATFORMS, Mapping
from cyberfw.manager.verify import find_in_path

_BREW = "/opt/homebrew/bin/brew"
_MAC = Mapping("darwin", "arm64")
_NMAP = "nmap:\n  source: local\n  binary: nmap\n"


def _cellar(root: Path, name: str) -> Path:
    """Where Homebrew's link to ``name`` leads."""
    return root / "Cellar" / name / "7.98" / "bin" / name


@pytest.fixture
def formulae(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A Homebrew that installs, and no nmap yet: the formulae it was asked for."""
    asked: list[str] = []

    def install(_brew: str, formula: str) -> None:
        asked.append(formula)

    def find(cmd: str) -> str | None:
        return str(_cellar(tmp_path, cmd)) if cmd in asked else None

    monkeypatch.setattr("cyberfw.manager.find_brew", lambda: _BREW)
    monkeypatch.setattr("cyberfw.manager.brew_install", install)
    monkeypatch.setattr("cyberfw.manager.find_in_path", find)
    return asked


def _manager(root: Path, registry: str = _NMAP, mapping: Mapping = _MAC) -> ToolManager:
    (root / "registry.yaml").write_text(registry, encoding="utf-8")
    manager = ToolManager(Settings(root_dir=root), load_registry(root / "registry.yaml"), mapping)
    manager.settings.ensure_dirs()
    return manager


def test_only_macos_has_a_formula() -> None:
    assert {m.os_name for m in SUPPORTED_PLATFORMS if brew_formula("nmap", m) is not None} == {"darwin"}
    assert brew_formula("masscan", _MAC) is None


def test_the_manager_installs_nmap_once(tmp_path: Path, formulae: list[str]) -> None:
    manager = _manager(tmp_path)
    assert _tool_source(manager, "nmap") == "Homebrew"
    with pytest.raises(ToolNotFoundError, match="cyberfw init nmap"):
        manager.binary_path("nmap")

    (result,) = manager.install_all()

    assert result.binary == _cellar(tmp_path, "nmap") and result.version == "7.98"
    assert manager.fetchable("nmap") is False
    assert _tool_source(manager, "nmap") == "Homebrew" and manager.installed_version("nmap") == "7.98"
    assert manager.install("nmap", force=True).up_to_date, "a system package is never reinstalled"
    assert formulae == ["nmap"]
    assert not manager.lock_path.exists(), "Homebrew picks the version, tools.lock does not"


def test_a_formula_homebrew_did_not_link_is_an_error(
    tmp_path: Path, formulae: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("cyberfw.manager.find_in_path", lambda _cmd: None)

    with pytest.raises(DownloadError, match="brew link nmap"):
        _manager(tmp_path).install("nmap")


@pytest.mark.parametrize(
    ("registry", "mapping", "brew"),
    [
        (_NMAP, Mapping("linux", "amd64"), _BREW),
        (_NMAP + "  path: /opt/own/nmap\n", _MAC, _BREW),
        (_NMAP, _MAC, None),
    ],
    ids=["linux", "its own path", "no Homebrew"],
)
def test_otherwise_nmap_stays_the_users_to_install(
    tmp_path: Path,
    formulae: list[str],
    monkeypatch: pytest.MonkeyPatch,
    registry: str,
    mapping: Mapping,
    brew: str | None,
) -> None:
    monkeypatch.setattr("cyberfw.manager.find_brew", lambda: brew)
    manager = _manager(tmp_path, registry, mapping)

    assert manager.fetchable("nmap") is False
    assert manager.install_all() == []
    with pytest.raises(CyberfwError, match="package manager"):
        manager.install("nmap")
    assert formulae == []


class TestCommands:
    @pytest.fixture(autouse=True)
    def _workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "registry.yaml").write_text(_NMAP, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CYBERFW_ROOT_DIR", str(tmp_path))
        monkeypatch.setattr("cyberfw.manager.get_target", lambda: _MAC)

    @pytest.mark.parametrize("command", [["init"], ["init", "nmap"], ["prepare"]])
    def test_nmap_is_installed(self, formulae: list[str], command: list[str]) -> None:
        result = CliRunner().invoke(app, command)

        assert result.exit_code == 0, result.stdout
        assert formulae == ["nmap"]
        assert "7.98" in result.stdout and "skipping" not in result.stdout

    def test_a_failure_is_a_failed_row(self, formulae: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
        def fail(_brew: str, _formula: str) -> str:
            raise DownloadError("no bottle [/arm64] available")  # brew's brackets, not markup

        monkeypatch.setattr("cyberfw.manager.brew_install", fail)

        result = CliRunner().invoke(app, ["init", "nmap"])

        assert result.exit_code == 1
        assert "[/arm64]" in result.stdout and "1 failed" in result.stdout


class _Brew:
    """Stands in for ``subprocess.run``: answers ``brew`` calls and remembers them."""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr
        self.calls: list[list[str]] = []
        self.kwargs: dict[str, object] = {}

    def __call__(self, cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        self.kwargs = kwargs
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


def test_the_formula_is_what_brew_is_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    brew = _Brew()
    monkeypatch.setattr(subprocess, "run", brew)

    brew_install(_BREW, "nmap")

    assert brew.calls == [[_BREW, "install", "--formula", "nmap"]]
    assert brew.kwargs["stdin"] == subprocess.DEVNULL, "brew has nobody to ask"


@pytest.mark.parametrize(
    ("path", "version"),
    [
        ("opt/homebrew/Cellar/nmap/7.98_1/bin/nmap", "7.98_1"),
        ("usr/local/bin/nmap", None),
        ("home/Cellar/nmap", None),
    ],
)
def test_the_version_is_read_from_where_the_link_leads(tmp_path: Path, path: str, version: str | None) -> None:
    assert brew_version(tmp_path / path) == version


@pytest.mark.skipif(os.name == "nt", reason="a symlink needs a privilege on Windows")
def test_a_link_is_followed(tmp_path: Path) -> None:
    target = _cellar(tmp_path, "nmap")
    target.parent.mkdir(parents=True)
    target.touch()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "nmap").symlink_to("../Cellar/nmap/7.98/bin/nmap")

    assert brew_version(tmp_path / "bin" / "nmap") == "7.98"


def test_another_copy_on_path_stays_local(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cyberfw.manager.find_in_path", lambda cmd: str(tmp_path / cmd))
    manager = _manager(tmp_path)

    assert _tool_source(manager, "nmap") == "local" and manager.installed_version("nmap") is None


def test_brew_gets_its_own_settings_but_no_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    brew = _Brew()
    monkeypatch.setattr(subprocess, "run", brew)
    monkeypatch.setenv("HOMEBREW_BOTTLE_DOMAIN", "https://mirror.test")
    monkeypatch.setenv("CYBERFW_GITHUB_TOKEN", "secret")

    brew_install(_BREW, "nmap")

    env = brew.kwargs["env"]
    assert isinstance(env, dict)
    assert env["HOMEBREW_BOTTLE_DOMAIN"] == "https://mirror.test"
    assert "CYBERFW_GITHUB_TOKEN" not in env


@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        ("Warning: slow\nError: Running Homebrew as root is not supported.\nSee docs\n", "Running Homebrew as root"),
        ("curl: (6) Could not resolve host\n", "Could not resolve host"),
        ("", "exit code 1"),
    ],
)
def test_a_failure_says_why(monkeypatch: pytest.MonkeyPatch, stderr: str, reason: str) -> None:
    monkeypatch.setattr(subprocess, "run", _Brew(returncode=1, stderr=stderr))

    with pytest.raises(DownloadError, match="brew install nmap") as caught:
        brew_install(_BREW, "nmap")
    assert reason in str(caught.value)


def test_a_brew_that_cannot_run_is_a_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(subprocess, "run", refuse)

    with pytest.raises(DownloadError, match="could not run Homebrew"):
        brew_install(_BREW, "nmap")


@pytest.mark.parametrize(("system", "found"), [("Darwin", True), ("Linux", False)])
def test_homebrews_directory_is_searched_on_a_mac_without_it_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, system: str, found: bool
) -> None:
    """cron and an app started from the Dock run with a PATH that lacks it."""
    name = "nmap.exe" if os.name == "nt" else "nmap"
    exe = tmp_path / name
    exe.write_bytes(b"#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    monkeypatch.setattr("cyberfw.manager.verify.MAC_BIN_DIRS", (str(tmp_path),))
    monkeypatch.setattr("platform.system", lambda: system)

    assert (find_in_path(name) is not None) is found
