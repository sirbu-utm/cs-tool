"""Configuration layer for cyberfw.

Loads settings from environment variables (``CYBERFW_*``) merged over a
``config.local.yaml`` file using ``pydantic-settings`` — a single consistent
source of truth for the whole framework.
"""

from __future__ import annotations

import difflib
import logging
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from cyberfw.exceptions import ConfigError
from cyberfw.resources import user_data_dir, workspace_root

__all__ = ["Settings", "load_settings"]


class Settings(BaseSettings):
    """Runtime configuration for the framework.

    Attribute precedence (highest first):

    1. ``CYBERFW_*`` environment variables
    2. ``config.local.yaml`` (gitignored, machine-specific)
    3. defaults below
    """

    model_config = SettingsConfigDict(
        env_prefix="CYBERFW_",
        env_file=".env",
        extra="ignore",
        validate_assignment=True,
    )

    # Directories.
    root_dir: Path = Field(default_factory=lambda: Path.cwd())
    tools_dir: Path = Field(default=Path("tools_bin"))
    reports_dir: Path = Field(default=Path("reports"))
    logs_dir: Path = Field(default=Path("logs"))
    pipelines_dir: Path = Field(
        default=Path("pipelines"), description="Directory of user-defined <name>.yaml pipelines."
    )
    triage_file: Path = Field(
        default=Path("triage.yaml"),
        description="Findings to silence on future scans (false positives / accepted risk); "
        "managed with `cyberfw mute` / `unmute` / `mutes`.",
    )
    plugins_file: Path = Field(
        default=Path("plugins.yaml"),
        description="The plugin packages enabled — and, of those, the code packages allowed to run "
        "Python inside cyberfw; managed with `cyberfw plugins enable` / `disable`.",
    )
    cache_dir: Path = Field(default=Path.home() / ".cache" / "cyberfw")
    # Remote behaviour.
    github_token: str | None = Field(default=None, exclude=True)
    github_rate_fallback: bool = Field(default=True, description="Cache GitHub API responses to save rate limit.")
    # Integrations.
    vt_api_key: str | None = Field(
        default=None,
        exclude=True,
        description="VirusTotal API key for reputation enrichment and the `vt` command. "
        "Also read from VT_API_KEY / VTCLI_APIKEY / ~/.vt.toml; prompted for when interactive.",
    )
    vt_prompted: bool = Field(
        default=False,
        exclude=True,
        description="Internal: set once the console has offered to save a VirusTotal key, so a "
        "default pipeline run asks only the first time rather than before every scan.",
    )
    # Pipeline behaviour.
    concurrency: int = Field(default=4, ge=1, description="Max parallel jobs across pipeline stages.")
    request_timeout: float = Field(
        default=60.0,
        gt=0,
        description="Network timeout (seconds) for GitHub API calls and asset downloads. Applies to each "
        "connect/read/write operation, not to the whole transfer, so a slow-but-alive download is not cut off.",
    )
    stage_timeout: float | None = Field(
        default=None,
        gt=0,
        description="Max seconds one tool process may run before it is stopped and the stage "
        "fails (each fan-out target is its own process). Unset = no limit.",
    )
    stall_timeout: float = Field(
        default=300.0,
        ge=0,
        description="Seconds without a sign of life (output, CPU time, network, the tool's own progress) "
        "after which one tool process is taken for stuck and stopped; what it found is kept and the scan "
        "goes on. 0 = never.",
    )
    wordlist: str | None = Field(default=None, description="Custom fuzz wordlist path for Ffuf.")
    # Scan controls (all optional; empty/None = no control, today's behaviour).
    severity: str = Field(
        default="", description="Comma list for nuclei -severity (e.g. critical,high); empty = all."
    )
    tags: str = Field(default="", description="Comma list for nuclei -tags (e.g. cve,exposure); empty = all.")
    rate_limit: int | None = Field(
        default=None, ge=1, description="Max requests/sec, mapped to each tool's own rate flag; unset = no cap."
    )
    exclude: list[str] = Field(
        default_factory=list,
        description="Hostname globs to keep out of scope: a discovered host matching any is not scanned.",
    )
    parse: bool = Field(
        default=True,
        description="Validate tool stdout against Pydantic schemas. Set false (or pass --no-parse) "
        "to stream every raw stdout/stderr line exactly as the tool prints it.",
    )
    view: Literal["table", "topology"] = Field(
        default="topology",
        description="Default live view for `pipeline`: 'topology' (animated map) or 'table' "
        "(stage table). Override per run with --topology / --no-topology.",
    )
    animations: bool = Field(
        default=True,
        description="Animate the terminal UI: the banner intro, spinners, progress bars and "
        "counters. Off — or on a pipe, in CI, on a dumb terminal — only the final frames are printed.",
    )
    # Logging.
    log_level: str = Field(default="INFO", description="Console/file log level (DEBUG/INFO/WARNING/ERROR).")
    log_to_file: bool = Field(default=True, description="Also write diagnostics to logs/cyberfw.log.")
    # Security.
    max_archive_size: int = Field(
        default=512 * 1024 * 1024,
        gt=0,
        description="Largest size (bytes) a downloaded tool archive may extract to.",
    )
    redact_secrets: bool = Field(
        default=False,
        description="Replace the keys and passwords gitleaks and trufflehog find with REDACTED, on the "
        "screen, in the reports and in the context store. Off: they are kept as they are. "
        "--show-secrets / --hide-secrets decide for one run.",
    )

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalise_log_level(cls, value: object) -> str:
        """Accept case-insensitive level names; reject unknown ones early."""
        name = str(value).upper()
        if isinstance(logging.getLevelName(name), int):
            return name
        raise ValueError(f"invalid log_level {value!r}; use DEBUG/INFO/WARNING/ERROR")

    @field_validator("view", mode="before")
    @classmethod
    def _normalise_view(cls, value: object) -> str:
        """Accept case-insensitive view names (CYBERFW_VIEW=Topology)."""
        return str(value).strip().lower()

    @model_validator(mode="after")
    def _make_dirs_absolute(self) -> Settings:
        """Resolve relative paths against ``root_dir`` (the CWD)."""
        for name in ("tools_dir", "reports_dir", "logs_dir", "pipelines_dir", "triage_file", "plugins_file"):
            value: Path = getattr(self, name)
            if not value.is_absolute():
                setattr(self, name, (self.root_dir / value).resolve())
        return self

    def ensure_dirs(self) -> None:
        """Create all directories referenced by the settings."""
        for name in ("tools_dir", "reports_dir", "logs_dir", "cache_dir"):
            getattr(self, name).mkdir(parents=True, exist_ok=True)


def _read_config_file(path: Path) -> dict[str, Any]:
    """``config.local.yaml``'s settings. Raises :class:`ConfigError` for a file that is
    no YAML mapping, or that names a setting there is none of: a scan must never run
    without the scope or the limits the user wrote down."""
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: cannot be read as YAML: {exc}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigError(f"{path}: expected a mapping of settings (key: value)")
    for key in loaded:
        if key not in Settings.model_fields:
            close = difflib.get_close_matches(str(key), list(Settings.model_fields), n=1)
            hint = f" — did you mean {close[0]!r}?" if close else ""
            raise ConfigError(f"{path}: unknown setting {key!r}{hint}")
    return {str(key): value for key, value in loaded.items()}


def load_settings(root_dir: Path | None = None, local_file: Path | None = None) -> Settings:
    """Build settings, merging an optional ``config.local.yaml`` override.

    The root — where ``config.local.yaml`` is read and relative directories
    resolve — is ``root_dir``, else ``CYBERFW_ROOT_DIR``, else the current
    directory when it is a workspace (has ``registry.yaml``), else the per-user
    data directory, so an installed ``cyberfw`` never litters an unrelated CWD.

    YAML fields are injected as extra kwargs so pydantic-settings treats them
    with the same precedence as their ``CYBERFW_*`` alternatives — YAML beats
    code defaults, environment beats YAML.
    """
    env_root = os.environ.get("CYBERFW_ROOT_DIR")
    cwd = root_dir or (Path(env_root) if env_root else None) or workspace_root() or user_data_dir()
    candidate = local_file or cwd / "config.local.yaml"
    raw = _read_config_file(candidate) if candidate.exists() else {}
    # Environment beats YAML; YAML beats file defaults.
    patches: dict[str, Any] = {}
    for key, value in raw.items():
        if f"CYBERFW_{key.upper()}" in os.environ:
            continue
        patches[key] = value
    # Construct (not ``model_copy(update=...)``, which skips validation) so the
    # YAML values pass through the same field/model validators as kwargs do.
    return Settings(**{"root_dir": cwd, **patches})
