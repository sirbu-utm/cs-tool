"""Custom exception hierarchy for cyberfw.

Every failure mode the framework can hit (platform mismatch, tool missing,
network trouble, bad output, unsafe archive) maps to a dedicated exception so
callers can react precisely instead of catching bare ``OSError``/``ValueError``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # schemas imports this module; the annotation must not
    from cyberfw.api import RunOutcome
    from cyberfw.pipeline.schemas import ToolRecord

__all__ = [
    "CyberfwError",
    "ConfigError",
    "RegistryError",
    "ToolNotFoundError",
    "UnsupportedPlatformError",
    "DownloadError",
    "ChecksumError",
    "LockError",
    "ArchiveSafetyError",
    "ExecutionError",
    "StalledError",
    "ParseError",
    "ContextStoreError",
    "ReportError",
    "PreflightError",
    "ScanStopped",
]


class CyberfwError(Exception):
    """Base class for all framework errors."""


class ConfigError(CyberfwError):
    """Invalid or unreadable configuration."""


class RegistryError(CyberfwError):
    """Malformed or missing tool registry (``registry.yaml``)."""


class ToolNotFoundError(CyberfwError):
    """Requested tool is not present in ``tools_bin`` or the registry."""


class UnsupportedPlatformError(CyberfwError):
    """A tool offers no asset for the current OS/arch combination."""


class DownloadError(CyberfwError):
    """Downloading a release asset from GitHub failed."""


class ChecksumError(CyberfwError):
    """SHA-256 verification failed for a downloaded archive."""


class LockError(CyberfwError):
    """``tools.lock`` is malformed, out of date for the registry, or cannot be written."""


class ChromiumUnsupportedError(CyberfwError):
    """Chrome for Testing publishes no portable build for the current OS/arch."""


class ArchiveSafetyError(CyberfwError):
    """An archive tried to write outside the extraction directory (Zip Slip)."""


class ExecutionError(CyberfwError):
    """An external tool ran but failed (non-zero exit, crash, OOM, timeout).

    ``partial_records`` holds what the tool emitted before it failed, so a scan
    that times out late still delivers its findings to the report.
    """

    def __init__(
        self,
        message: str,
        *,
        exit_code: int | None = None,
        stderr_tail: Sequence[str] | None = None,
        partial_records: Sequence[ToolRecord] | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stderr_tail = list(stderr_tail or [])
        self.partial_records = list(partial_records or [])


class StalledError(ExecutionError):
    """A tool's process got stuck and was stopped (:mod:`cyberfw.pipeline.watchdog`)."""


class ParseError(CyberfwError):
    """A single output line could not be parsed into a typed record."""


class ContextStoreError(CyberfwError):
    """Reading or writing the JSONL context store failed."""


class ReportError(CyberfwError):
    """Generation of an HTML/JSON report failed."""


class PreflightError(CyberfwError):
    """Stages of a pipeline cannot run as things stand, and ``force_start`` was not given."""

    def __init__(self, blocking: Sequence[tuple[str, str, str]]) -> None:
        #: ``(stage, tool, reason)`` for each stage that cannot run.
        self.blocking = list(blocking)
        super().__init__("; ".join(f"{tool} ({stage}): {reason}" for stage, tool, reason in self.blocking))


class ScanStopped(KeyboardInterrupt):
    """Ctrl+C during a pipeline run, once its report was written with what it had found by
    then. A :class:`KeyboardInterrupt`, so a caller that does not know of it is interrupted
    as before."""

    def __init__(self, outcome: RunOutcome) -> None:
        #: The run as far as it got.
        self.outcome = outcome
        super().__init__("the scan was stopped")


class ManifestError(CyberfwError):
    """A manifest plugin's manifest is not valid: the tool cannot be used (``broken``)."""


class ContractError(CyberfwError):
    """A plugin is written for a plugin contract this cyberfw does not load (``incompatible``)."""

    def __init__(self, message: str, *, contract: int) -> None:
        #: The contract version the plugin is written for.
        self.contract = contract
        super().__init__(message)


class PluginError(CyberfwError):
    """``plugins.yaml`` cannot be read or written, or names a package that is not installed."""
