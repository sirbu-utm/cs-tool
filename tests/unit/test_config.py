"""Unit tests for pydantic-settings driven configuration."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from cyberfw.config import Settings, load_settings
from cyberfw.exceptions import ConfigError


class TestSettings:
    def test_defaults(self, tmp_path: Path) -> None:
        settings = Settings(root_dir=tmp_path)
        assert settings.cache_dir == Path.home() / ".cache" / "cyberfw"
        assert settings.concurrency == 4
        # New parsing / logging settings default to sensible values.
        assert settings.parse is True
        assert settings.log_level == "INFO"
        assert settings.log_to_file is True

    def test_relative_dirs_resolved_against_root(self, tmp_path: Path) -> None:
        settings = Settings(root_dir=tmp_path)
        # tools_dir defaults to "tools_bin" -> resolved against root_dir
        assert settings.tools_dir.is_absolute()
        assert str(settings.tools_dir).startswith(str(tmp_path))

    def test_ensure_dirs_creates_directories(self, tmp_path: Path) -> None:
        settings = Settings(root_dir=tmp_path, reports_dir=tmp_path / "reports", logs_dir=tmp_path / "logs")
        settings.ensure_dirs()
        assert (settings.reports_dir).is_dir()
        assert (settings.logs_dir).is_dir()

    def test_environment_overrides_yaml(self, tmp_path: Path, monkeypatch) -> None:
        yaml_file = tmp_path / "config.local.yaml"
        yaml_file.write_text("concurrency: 42\n", encoding="utf-8")
        monkeypatch.setenv("CYBERFW_CONCURRENCY", "7")
        settings = load_settings(root_dir=tmp_path, local_file=yaml_file)
        assert settings.concurrency == 7

    def test_yaml_relative_dir_is_resolved_and_validated(self, tmp_path: Path) -> None:
        """YAML overrides must go through the same validators as constructor kwargs."""
        yaml_file = tmp_path / "config.local.yaml"
        yaml_file.write_text("reports_dir: out\nlog_level: debug\n", encoding="utf-8")
        settings = load_settings(root_dir=tmp_path, local_file=yaml_file)
        assert settings.reports_dir == (tmp_path / "out").resolve()
        assert settings.log_level == "DEBUG"

    def test_yaml_invalid_value_is_rejected(self, tmp_path: Path) -> None:
        yaml_file = tmp_path / "config.local.yaml"
        yaml_file.write_text("concurrency: 0\n", encoding="utf-8")
        with pytest.raises(ValidationError):
            load_settings(root_dir=tmp_path, local_file=yaml_file)

    def test_yaml_beats_default(self, tmp_path: Path) -> None:
        yaml_file = tmp_path / "config.local.yaml"
        yaml_file.write_text("concurrency: 13\n", encoding="utf-8")
        settings = load_settings(root_dir=tmp_path, local_file=yaml_file)
        assert settings.concurrency == 13


    def test_parse_toggle_via_yaml(self, tmp_path: Path) -> None:
        yaml_file = tmp_path / "config.local.yaml"
        yaml_file.write_text("parse: false\n", encoding="utf-8")
        settings = load_settings(root_dir=tmp_path, local_file=yaml_file)
        assert settings.parse is False

    def test_log_level_is_case_insensitive(self, tmp_path: Path) -> None:
        assert Settings(root_dir=tmp_path, log_level="debug").log_level == "DEBUG"

    def test_invalid_log_level_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError, match="invalid log_level"):
            Settings(root_dir=tmp_path, log_level="verbose")


class TestSettingsEnv:
    def test_env_prefix(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_REQUEST_TIMEOUT", "12.5")
        settings = Settings(root_dir=tmp_path)
        assert settings.request_timeout == 12.5

    def test_parse_and_log_level_via_env(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_PARSE", "false")
        monkeypatch.setenv("CYBERFW_LOG_LEVEL", "warning")
        settings = Settings(root_dir=tmp_path)
        assert settings.parse is False
        assert settings.log_level == "WARNING"


    def test_max_archive_size_via_env(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_MAX_ARCHIVE_SIZE", "1024")
        assert Settings(root_dir=tmp_path).max_archive_size == 1024

    def test_zero_max_archive_size_rejected(self, tmp_path: Path) -> None:
        """A zero limit would reject every archive — misconfiguration, not a valid choice."""
        with pytest.raises(ValidationError):
            Settings(root_dir=tmp_path, max_archive_size=0)

    def test_view_defaults_to_topology(self, tmp_path: Path) -> None:
        assert Settings(root_dir=tmp_path).view == "topology"

    def test_view_via_env_is_case_insensitive(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_VIEW", "Table")
        assert Settings(root_dir=tmp_path).view == "table"

    def test_invalid_view_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError):
            Settings(root_dir=tmp_path, view="fancy")

    def test_found_secrets_are_kept_by_default(self, tmp_path: Path) -> None:
        assert Settings(root_dir=tmp_path).redact_secrets is False

    def test_redact_secrets_via_env(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_REDACT_SECRETS", "true")
        assert Settings(root_dir=tmp_path).redact_secrets is True

    def test_stage_timeout_defaults_to_unlimited(self, tmp_path: Path) -> None:
        assert Settings(root_dir=tmp_path).stage_timeout is None

    def test_stage_timeout_via_env(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("CYBERFW_STAGE_TIMEOUT", "900")
        assert Settings(root_dir=tmp_path).stage_timeout == 900.0

    def test_zero_stage_timeout_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError):
            Settings(root_dir=tmp_path, stage_timeout=0)

    def test_pipelines_dir_resolves_against_root(self, tmp_path: Path) -> None:
        assert Settings(root_dir=tmp_path).pipelines_dir == (tmp_path / "pipelines").resolve()

    def test_scan_controls_default_to_off(self, tmp_path: Path) -> None:
        settings = Settings(root_dir=tmp_path)
        assert settings.severity == "" and settings.tags == ""
        assert settings.rate_limit is None and settings.exclude == []

    def test_scan_controls_via_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CYBERFW_SEVERITY", "critical,high")
        monkeypatch.setenv("CYBERFW_TAGS", "cve,exposure")
        monkeypatch.setenv("CYBERFW_RATE_LIMIT", "50")
        settings = Settings(root_dir=tmp_path)
        assert settings.severity == "critical,high" and settings.tags == "cve,exposure"
        assert settings.rate_limit == 50

    def test_zero_rate_limit_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValidationError):
            Settings(root_dir=tmp_path, rate_limit=0)


class TestRootDirDiscovery:
    """``load_settings()`` without an explicit root: the current directory when it is a
    workspace (has registry.yaml), otherwise the per-user data directory — so an
    installed ``cyberfw`` run from an arbitrary folder does not litter it."""

    def test_workspace_cwd_is_the_root(self, tmp_path: Path, monkeypatch) -> None:
        (tmp_path / "registry.yaml").write_text("{}\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("CYBERFW_ROOT_DIR", raising=False)

        settings = load_settings()

        assert settings.root_dir == tmp_path
        assert settings.tools_dir == (tmp_path / "tools_bin").resolve()

    def test_non_workspace_cwd_falls_back_to_the_user_data_dir(self, tmp_path: Path, monkeypatch) -> None:
        cwd = tmp_path / "somewhere-else"
        cwd.mkdir()
        monkeypatch.chdir(cwd)
        monkeypatch.delenv("CYBERFW_ROOT_DIR", raising=False)
        monkeypatch.setattr("cyberfw.config.user_data_dir", lambda: tmp_path / "data")

        settings = load_settings()

        assert settings.root_dir == tmp_path / "data"
        assert settings.tools_dir == (tmp_path / "data" / "tools_bin").resolve()
        assert not any(cwd.iterdir()), "nothing may be created in an unrelated working directory"

    def test_env_root_dir_wins(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CYBERFW_ROOT_DIR", str(tmp_path / "custom"))

        assert load_settings().root_dir == tmp_path / "custom"

    def test_config_file_is_read_from_the_root(self, tmp_path: Path, monkeypatch) -> None:
        data = tmp_path / "data"
        data.mkdir()
        (data / "config.local.yaml").write_text("concurrency: 9\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("CYBERFW_ROOT_DIR", raising=False)
        monkeypatch.delenv("CYBERFW_CONCURRENCY", raising=False)
        monkeypatch.setattr("cyberfw.config.user_data_dir", lambda: data)

        assert load_settings().concurrency == 9



class TestConfigFileProblems:
    """A config file cyberfw cannot use is said to be so, never quietly dropped."""

    def test_a_file_that_is_not_yaml_is_an_error(self, tmp_path: Path) -> None:
        (tmp_path / "config.local.yaml").write_text("exclude: ['*.gov'\nrate_limit: 5\n", encoding="utf-8")

        with pytest.raises(ConfigError, match="config.local.yaml"):
            load_settings(root_dir=tmp_path)

    def test_a_file_that_is_not_a_mapping_is_an_error(self, tmp_path: Path) -> None:
        (tmp_path / "config.local.yaml").write_text("- rate_limit\n", encoding="utf-8")

        with pytest.raises(ConfigError, match="mapping"):
            load_settings(root_dir=tmp_path)

    def test_an_unknown_key_is_an_error_that_suggests_the_right_one(self, tmp_path: Path) -> None:
        (tmp_path / "config.local.yaml").write_text("excludes: ['*.gov']\n", encoding="utf-8")

        with pytest.raises(ConfigError, match=r"excludes.*exclude"):
            load_settings(root_dir=tmp_path)

    def test_an_empty_file_is_no_settings(self, tmp_path: Path) -> None:
        (tmp_path / "config.local.yaml").write_text("# nothing yet\n", encoding="utf-8")

        assert load_settings(root_dir=tmp_path).exclude == []
