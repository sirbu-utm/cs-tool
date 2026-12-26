"""The portable Nmap cyberfw fetches on Windows when PATH has none."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import shutil
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from cyberfw.cli import app
from cyberfw.cli.common import _tool_source
from cyberfw.config import Settings
from cyberfw.core.workspace import tool_state
from cyberfw.exceptions import ChecksumError, CyberfwError, DownloadError, ToolNotFoundError
from cyberfw.manager import ToolInstaller, ToolManager, load_registry
from cyberfw.manager import portable as portable_module
from cyberfw.manager.platform_map import SUPPORTED_PLATFORMS, Mapping
from cyberfw.manager.portable import PortableBuild, portable_build, require_runtime
from cyberfw.pipeline.engine import PipelineEngine, dependency_hint

_WINDOWS = Mapping("windows", "amd64")
_NMAP = "nmap:\n  source: local\n  binary: nmap\n"


def _archive() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("nmap-7.92/nmap.exe", b"MZ" + b"\x00" * 64)
        zf.writestr("nmap-7.92/nmap-services", b"ssh 22/tcp\n")
    return buffer.getvalue()


class _FakeClient:
    """Serves one archive for every download and remembers the URLs."""

    def __init__(self, archive: bytes) -> None:
        self.archive = archive
        self.urls: list[str] = []

    def download(self, url: str, destination: Path, *, expected_size: int | None = None) -> None:
        self.urls.append(url)
        destination.write_bytes(self.archive)

    def close(self) -> None:
        pass


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> _FakeClient:
    """No nmap on PATH, the runtime in place, and the pinned hash that of the archive served."""
    fake = _FakeClient(_archive())
    pinned = portable_module._NMAP_WINDOWS
    asset = pinned.asset.model_copy(update={"sha256": hashlib.sha256(fake.archive).hexdigest()})
    monkeypatch.setattr(portable_module, "_NMAP_WINDOWS", PortableBuild(pinned.version, asset))
    monkeypatch.setattr("cyberfw.manager.require_runtime", lambda _name: None)
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)
    return fake


def _manager(root: Path, client: _FakeClient, registry: str = _NMAP, mapping: Mapping = _WINDOWS) -> ToolManager:
    (root / "registry.yaml").write_text(registry, encoding="utf-8")
    manager = ToolManager(Settings(root_dir=root), load_registry(root / "registry.yaml"), mapping)
    manager.settings.ensure_dirs()
    manager._client = client  # type: ignore[assignment]
    return manager


class TestBuild:
    def test_only_windows_has_one(self) -> None:
        having = {m.os_name for m in SUPPORTED_PLATFORMS if portable_build("nmap", m) is not None}

        assert having == {"windows"}
        assert portable_build("masscan", _WINDOWS) is None

    def test_it_is_pinned_and_comes_from_nmap_org(self) -> None:
        build = portable_build("nmap", _WINDOWS)

        assert build is not None
        assert build.site == "nmap.org"
        assert build.version in build.asset.name and build.asset.url.endswith(build.asset.name)
        assert len(build.asset.sha256) == 64


class TestInstall:
    def test_it_unpacks_into_tools_bin_and_is_ready(self, tmp_path: Path, client: _FakeClient) -> None:
        manager = _manager(tmp_path, client)
        assert tool_state(manager, "nmap", manager.settings.tools_dir) == "not installed"
        with pytest.raises(ToolNotFoundError, match="cyberfw init nmap"):
            manager.binary_path("nmap")

        result = manager.install("nmap")

        assert result.version == "7.92" and not result.up_to_date
        assert manager.binary_path("nmap").resolve() == result.binary
        assert result.binary.relative_to(manager.settings.tools_dir.resolve()).parts[0] == "nmap"
        assert (result.binary.parent / "nmap-services").is_file(), "nmap reads its data files next to itself"
        assert tool_state(manager, "nmap", manager.settings.tools_dir) == "ready"
        assert manager.installed_version("nmap") == "7.92"
        assert not manager.lock_path.exists(), "the build is pinned in cyberfw, not in tools.lock"

    def test_a_second_install_downloads_nothing_unless_forced(self, tmp_path: Path, client: _FakeClient) -> None:
        manager = _manager(tmp_path, client)
        manager.install("nmap")

        assert manager.install("nmap").up_to_date is True
        assert len(client.urls) == 1
        assert manager.install("nmap", force=True).up_to_date is False
        assert len(client.urls) == 2

    def test_a_deleted_copy_is_fetched_again(self, tmp_path: Path, client: _FakeClient) -> None:
        manager = _manager(tmp_path, client)
        shutil.rmtree(manager.install("nmap").binary.parent)

        assert manager.is_installed("nmap") is False
        assert manager.install("nmap").up_to_date is False
        assert manager.is_installed("nmap") is True

    def test_another_archive_is_refused(self, tmp_path: Path, client: _FakeClient) -> None:
        manager = _manager(tmp_path, client)
        client.archive += b"tampered"

        with pytest.raises(ChecksumError, match="cyberfw has"):
            manager.install("nmap")
        assert manager.is_installed("nmap") is False

    @pytest.mark.skipif(os.name != "nt", reason="only Windows refuses to rename a directory in use")
    def test_a_file_held_open_for_a_moment_does_not_fail_it(
        self, tmp_path: Path, client: _FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An antivirus or OneDrive opens the files just unpacked; the install waits for it."""
        manager = _manager(tmp_path, client)
        unpack = ToolInstaller._extract

        def unpack_and_hold(self: ToolInstaller, *args: Any) -> Path:
            binary = unpack(self, *args)
            held = (binary.parent / "nmap-services").open("rb")
            threading.Timer(0.3, held.close).start()
            return binary

        monkeypatch.setattr(ToolInstaller, "_extract", unpack_and_hold)
        with pytest.raises(DownloadError, match="in place"):
            manager.install("nmap")

        monkeypatch.setattr("cyberfw.manager.installer._LOCK_WAITS", (0.1,) * 50)
        manager.install("nmap")
        assert manager.is_installed("nmap") is True

    def test_install_all_includes_it(self, tmp_path: Path, client: _FakeClient) -> None:
        results = _manager(tmp_path, client).install_all()

        assert [result.spec.name for result in results] == ["nmap"]


class TestWhoseCopy:
    def test_the_one_on_path_wins(
        self, tmp_path: Path, client: _FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        manager = _manager(tmp_path, client)
        manager.install("nmap")
        assert _tool_source(manager, "nmap") == "nmap.org"

        monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: "/usr/bin/nmap")

        assert manager.binary_path("nmap") == Path("/usr/bin/nmap")
        assert manager.fetchable("nmap") is False
        assert manager.installed_version("nmap") is None, "7.92 is the portable copy's version, not this one's"
        assert _tool_source(manager, "nmap") == "local"

    def test_a_configured_path_is_never_replaced(self, tmp_path: Path, client: _FakeClient) -> None:
        manager = _manager(tmp_path, client, _NMAP + "  path: C:/nmap/nmap.exe\n")

        assert manager.fetchable("nmap") is False
        with pytest.raises(CyberfwError, match="package manager"):
            manager.install("nmap")

    def test_other_platforms_and_tools_stay_the_users(self, tmp_path: Path, client: _FakeClient) -> None:
        registry = _NMAP + "masscan:\n  source: local\n"

        assert _manager(tmp_path, client, registry, Mapping("linux", "amd64")).fetchable("nmap") is False
        assert _manager(tmp_path, client, registry).fetchable("masscan") is False


class TestRuntime:
    @pytest.mark.skipif(os.name != "nt", reason="the runtime is a Windows matter")
    def test_a_missing_runtime_is_named_before_the_download(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        libraries = tmp_path / "SysWOW64"
        libraries.mkdir()
        monkeypatch.setenv("SystemRoot", str(tmp_path))

        with pytest.raises(CyberfwError, match="VCRedist"):
            require_runtime("nmap")

        for dll in ("msvcp140.dll", "vcruntime140.dll"):
            (libraries / dll).write_bytes(b"MZ")
        require_runtime("nmap")


class TestRustscanDependency:
    _REGISTRY = _NMAP + 'rustscan:\n  repo: org/rustscan\n  binary: rustscan\n  check_deps: ["nmap"]\n'

    def test_the_portable_copy_satisfies_it(
        self,
        tmp_path: Path,
        client: _FakeClient,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # A CLI test that ran before may have cut the logger off from caplog's handler.
        monkeypatch.setattr(logging.getLogger("cyberfw"), "propagate", True)
        manager = _manager(tmp_path, client, self._REGISTRY)
        rustscan = manager.settings.tools_dir / "rustscan"
        rustscan.write_bytes(b"#!/bin/sh\n")
        rustscan.chmod(0o755)
        engine = PipelineEngine(manager.settings, manager)

        with caplog.at_level("WARNING", logger="cyberfw"):
            engine.build_tool("rustscan")
            assert "cyberfw init nmap" in caplog.text
            caplog.clear()
            manager.install("nmap")
            engine.build_tool("rustscan")
        assert "works best with" not in caplog.text

    def test_the_hint_names_cyberfw_only_when_it_can_fetch(self) -> None:
        assert dependency_hint("nmap", fetchable=True) == "run `cyberfw init nmap`"
        assert "cyberfw" not in dependency_hint("nmap")


class TestCommands:
    @pytest.fixture
    def workspace(self, tmp_path: Path, client: _FakeClient, monkeypatch: pytest.MonkeyPatch) -> Path:
        (tmp_path / "registry.yaml").write_text(_NMAP, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CYBERFW_ROOT_DIR", str(tmp_path))
        monkeypatch.setattr("cyberfw.manager.get_target", lambda: _WINDOWS)
        monkeypatch.setattr("cyberfw.manager.GitHubClient", lambda **_kwargs: client)
        return tmp_path

    @pytest.mark.parametrize("command", [["init"], ["init", "nmap"], ["prepare"]])
    def test_nmap_is_installed(self, workspace: Path, client: _FakeClient, command: list[str]) -> None:
        result = CliRunner().invoke(app, command)

        assert result.exit_code == 0, result.stdout
        assert client.urls == ["https://nmap.org/dist/nmap-7.92-win32.zip"]
        assert "7.92" in result.stdout
        assert list((workspace / "tools_bin" / "nmap").rglob("nmap.exe"))

    def test_an_nmap_on_path_is_left_alone(
        self, workspace: Path, client: _FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: "/usr/bin/nmap")

        result = CliRunner().invoke(app, ["init", "nmap"])

        assert result.exit_code == 0, result.stdout
        assert "found at" in result.stdout and "skipping" in result.stdout
        assert client.urls == []
