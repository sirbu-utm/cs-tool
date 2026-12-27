"""Executor — anyio wrapper over ``asyncio.create_subprocess_exec``.

Spawns an external tool without a TTY, parses its stdout as JSONL line-by-line
and its stderr separately (kept as a bounded tail for diagnostics), and on
cancellation (Ctrl+C / SIGTERM) asks the tool to exit (SIGTERM), waits a short
grace period and only then SIGKILLs it — the tool and every process it started
(:mod:`cyberfw.pipeline.processes`) — so a long scan never orphans a process
yet a tool that flushes on SIGTERM gets to. A non-zero exit (including SIGSEGV /
OOM kill by the OS) is surfaced as :class:`ExecutionError` carrying the last
stderr lines; the pipeline engine catches it and does not crash the parent.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import os
import signal
import subprocess
from collections.abc import Awaitable, Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from cyberfw.exceptions import ExecutionError, ParseError, StalledError
from cyberfw.logging import get_logger
from cyberfw.pipeline.context import SessionContext
from cyberfw.pipeline.processes import ProcessGroup, watch_children_with_waitpid
from cyberfw.pipeline.schemas import ToolRecord, validate_record
from cyberfw.pipeline.watchdog import Watchdog

LOG = get_logger("executor")

#: How many trailing stderr lines to keep for error reporting.
_STDERR_KEEP = 25

#: Seconds a child gets to exit after SIGTERM before it is SIGKILLed.
_TERM_GRACE = 3.0

#: Seconds a process the tool left behind may keep the tool's output open once the
#: tool itself has exited, before the tool's group is ended — and its output with it.
_LEFTOVER_GRACE = 3.0

#: How often a run whose output is still open looks whether its tool has exited.
_EXIT_POLL = 0.1

#: Max bytes one stdout/stderr line may hold before the reader gives up on it.
#: asyncio's StreamReader defaults to 64 KiB, and a single ``nuclei -jsonl``
#: finding (large extracted/matched content) can exceed that, which used to fail
#: the whole stage with "Separator is not found, and chunk exceed the limit".
#: Raise it generously; :func:`_readline` still degrades an even bigger line to
#: a dropped record rather than a dead stage.
_STREAM_LIMIT = 8 * 1024 * 1024

#: How much of a line not yet ended the progress is looked for in: ffuf redraws its own
#: in place and ends the line when it is done.
_PROGRESS_TAIL = 2048


async def _readline(reader: asyncio.StreamReader) -> bytes:
    """``readline`` that survives a line longer than the reader's buffer limit.

    When a single line grows past the limit, ``StreamReader.readline`` drains the
    offending bytes from its buffer and raises :class:`ValueError` ("Separator is
    ... limit"). We already give the stream a generous limit, but a pathological
    line (a scanner dumping a huge blob on one line) must not kill the stage:
    swallow that error and read the next line instead, so the oversized line is
    dropped and the stage keeps going.
    """
    while True:
        try:
            return await reader.readline()
        except ValueError as exc:
            LOG.debug("dropping an over-limit output line (%s)", exc)


def _prepare_cmd(cmd: list[str]) -> list[str]:
    """Make Windows shebang scripts runnable via bash when the target is a file.

    Python's subprocess on Windows cannot directly execute a bare Unix shell
    script without an executable extension. Many tool fixtures and some portable
    wrappers are written as ``#!/usr/bin/env bash`` scripts in a project-local
    ``tools_bin`` directory, so intercept them here and hand them to ``bash``.
    """
    if os.name != "nt" or not cmd:
        return cmd

    exe = cmd[0]
    path = Path(exe)
    if not path.is_file():
        return cmd

    suffix = path.suffix.lower()
    if suffix in {".exe", ".bat", ".cmd", ".com", ".ps1"}:
        return cmd

    try:
        with path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return cmd

    if not first.startswith(b"#!"):
        return cmd

    bash = _find_bash()
    if not bash:
        return cmd

    return [bash, _to_posix_path(path, bash), *cmd[1:]]


#: Directories whose ``bash.exe`` is the WSL launcher, not a native shell.
_WSL_SHIM_DIRS = ("\\windows\\system32", "\\microsoft\\windowsapps")


def _find_bash() -> str | None:
    """Locate a ``bash.exe``, preferring Git Bash / MSYS2 over the WSL shim.

    ``C:\\Windows\\System32\\bash.exe`` (and its WindowsApps alias) launches a WSL
    distribution: it fails outright when none is installed, takes seconds to
    boot, and sees the filesystem under ``/mnt/c``. It frequently precedes Git's
    ``usr\\bin`` on PATH, so a plain ``shutil.which`` would pick it. Walk every
    PATH entry plus Git for Windows' default install locations, and only fall
    back to the WSL shim when no native bash exists anywhere.
    """
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    git_dirs = [
        os.path.join(program_files, "Git", "bin"),
        os.path.join(program_files, "Git", "usr", "bin"),
        os.path.join(local_appdata, "Programs", "Git", "bin") if local_appdata else "",
        os.path.join(local_appdata, "Programs", "Git", "usr", "bin") if local_appdata else "",
    ]
    path_dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]

    shim: str | None = None
    for directory in [*path_dirs, *git_dirs]:
        if not directory:
            continue
        candidate = os.path.join(directory, "bash.exe")
        if not os.path.isfile(candidate):
            continue
        # Normalise separators so the markers also match on a POSIX host (CI).
        if any(marker in candidate.lower().replace("/", "\\") for marker in _WSL_SHIM_DIRS):
            shim = shim or candidate
            continue
        return candidate
    return shim


def _find_cygpath(bash: str) -> Path | None:
    """Locate the ``cygpath`` that belongs to ``bash``.

    Git for Windows ships two bashes and one cygpath: ``Git\\usr\\bin`` has
    both, ``Git\\bin`` has only bash. Looking solely next to bash therefore
    finds nothing exactly when PATH offered ``Git\\bin`` first — which is what
    PowerShell and the GitHub Windows runner do.
    """
    bash_dir = Path(bash).parent
    for candidate in (
        bash_dir / "cygpath.exe",
        bash_dir.parent / "usr" / "bin" / "cygpath.exe",
        bash_dir.parent.parent / "usr" / "bin" / "cygpath.exe",
    ):
        if candidate.is_file():
            return candidate
    return None


def _to_posix_path(path: Path, bash: str) -> str:
    """Convert a Windows path to the POSIX form the resolved ``bash`` expects.

    MSYS2/Git Bash mounts drives at ``/c/...`` while WSL mounts them at
    ``/mnt/c/...``; passing the wrong one makes bash report "No such file or
    directory" even though the file exists. ``cygpath`` performs the exact
    conversion the running shell expects, so prefer it; without it, guess from
    *which* bash was resolved — the WSL layout only for the WSL shim, the MSYS
    one for everything else. (Guessing WSL unconditionally is how a Git Bash
    launched from `Git\\bin` was handed /mnt/c/... and exited 127.)
    """
    cygpath = _find_cygpath(bash)
    if cygpath is not None:
        try:
            result = subprocess.run(
                [str(cygpath), "-u", str(path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except OSError:
            result = None
        if result is not None and result.returncode == 0:
            converted = result.stdout.strip()
            if converted:
                return converted

    posix_path = path.as_posix()
    if len(posix_path) >= 3 and posix_path[1] == ":" and posix_path[2] == "/":
        drive = posix_path[0].lower()
        is_wsl = any(marker in bash.lower().replace("/", "\\") for marker in _WSL_SHIM_DIRS)
        prefix = "/mnt/" if is_wsl else "/"
        posix_path = prefix + drive + posix_path[2:]
    return posix_path


#: What any program needs to run, whatever it is: the search path, the home, the
#: temporary, per-user and Windows system directories, proxy and certificate
#: settings, the locale and the terminal (plus every ``LC_*``). Nothing else in
#: cyberfw's environment — its own secrets least of all — reaches a tool process
#: unless the tool's recipe names it under ``env:``.
TOOL_ENV = frozenset(
    {
        "PATH", "PATHEXT", "HOME", "USER", "LOGNAME", "USERNAME", "SHELL",
        "TMP", "TEMP", "TMPDIR",
        "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
        "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
        "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PROGRAMDATA", "ALLUSERSPROFILE", "PUBLIC",
        "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
        "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
        "OS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION",
        "NUMBER_OF_PROCESSORS", "COMPUTERNAME", "USERDOMAIN",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "LANG", "LANGUAGE", "TZ", "TERM", "COLORTERM", "NO_COLOR",
    }
)


def tool_environment(extra: Iterable[str] = (), *, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment a tool process runs with: the variables of :data:`TOOL_ENV`
    and those its recipe names (``extra``), as cyberfw has them. Names match in
    any case — Windows spells them as it likes, and so may a recipe."""
    source = os.environ if environ is None else environ
    wanted = TOOL_ENV | {name.upper() for name in extra}
    return {name: value for name, value in source.items() if name.upper() in wanted or name.upper().startswith("LC_")}


async def run_stage(
    cmd: list[str],
    *,
    tool: str,
    stage: str,
    context: SessionContext | None,
    on_record: Callable[[ToolRecord], Awaitable[None]] | None = None,
    on_stderr: Callable[[str], Awaitable[None]] | None = None,
    on_stdout_raw: Callable[[str], Awaitable[None]] | None = None,
    parse: bool = True,
    parse_line: Callable[[str, int], ToolRecord | None] | None = None,
    parse_buffer: Callable[[str], list[ToolRecord]] | None = None,
    clean_line: Callable[[str], str] | None = None,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
    stall_timeout: float = 0.0,
    quiet_limit: float = 1800.0,
    read_progress: Callable[[str], tuple[int, int] | None] | None = None,
    on_progress: Callable[[int, int], Awaitable[None]] | None = None,
) -> list[ToolRecord]:
    """Run ``cmd``, streaming + validating its stdout records.

    Returns the list of validated records. Raises :class:`ExecutionError` if the
    process exits non-zero, dies from a signal/OOM, or is still running after
    ``timeout`` seconds (it is then stopped like on cancellation); records already
    streamed stay in the context store and ride along as the error's
    ``partial_records``. ``on_record`` is awaited
    per validated record (Rich live table), before persisting to ``context``.
    ``on_stderr`` is awaited per stderr line as it arrives (e.g. ``--no-parse``
    passthrough), independently of the bounded tail kept for error reporting.
    ``clean_line`` rewrites every stdout line before anything reads, shows or keeps it.
    ``parse_line`` may adapt a tool's non-JSON output format, or leave a line out by
    returning ``None``. ``parse_buffer``
    is for tools that emit a single JSON document (not JSONL, e.g. gitleaks):
    the whole stdout is collected and parsed once after the process exits or
    is stopped. A usable document survives a failed exit or timeout; an invalid
    one is diagnosed without replacing the original process error.
    The process runs with ``env``, else with :func:`tool_environment` — never
    with cyberfw's whole environment.

    With a ``stall_timeout`` a process that gets stuck (:mod:`~cyberfw.pipeline.watchdog`)
    is stopped and :class:`StalledError` raised, with what it had found; ``quiet_limit`` is
    how long it may be busy without printing. ``read_progress`` reads how far the tool
    says it is, ``(done, total)``, out of a stderr line, and ``on_progress`` is told.
    """
    logger = LOG
    cmd = _prepare_cmd(cmd)
    group = ProcessGroup()
    watch_children_with_waitpid(asyncio.get_running_loop())
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=_STREAM_LIMIT,
            env=dict(env) if env is not None else tool_environment(),
            **group.spawn_options(),
        )
    except OSError as exc:
        raise ExecutionError(
            f"{tool} could not start: {exc}. The installed binary may target another OS or architecture.",
            stderr_tail=[str(exc)],
        ) from exc
    try:
        group.adopt(proc.pid)
    except OSError as exc:
        # Never a tool cyberfw could not stop as a whole — nor one left suspended.
        _kill_if_running(proc)
        await proc.wait()
        _close_transport(proc)
        raise ExecutionError(
            f"{tool} could not start: its process could not be given a group of its own ({exc})",
            stderr_tail=[str(exc)],
        ) from exc
    stderr_tail: collections.deque[str] = collections.deque(maxlen=_STDERR_KEEP)
    records: list[ToolRecord] = []
    parser = parse_line
    buffered = parse and parse_buffer is not None
    buffer_lines: list[str] = []
    unparsed = 0
    watchdog = Watchdog(stall_timeout, quiet_limit) if stall_timeout > 0 else None
    stuck: str | None = None

    async def _progressed(text: str) -> bool:
        """Whether ``text`` says how far the tool is, passing it on if so."""
        if read_progress is None:
            return False
        try:
            said = read_progress(text)
            if said is None:
                return False
            done, total = said
        except Exception as exc:  # a plugin's own ``progress``, meant for something else
            logger.debug("%s: its progress could not be read: %s: %s", tool, type(exc).__name__, exc)
            return False
        if watchdog is not None:
            watchdog.progress(done, total)
        if on_progress is not None:
            await on_progress(done, total)
        return True

    async def _stderr_line(raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if not text:
            return
        # Progress redrawn in place ends in the same line as what is said next.
        said = text.rpartition("\r")[2] if await _progressed(text) else text
        if said and (said is text or not await _progressed(said)):
            stderr_tail.append(said)
            if watchdog is not None:
                watchdog.heard()
        if on_stderr is not None:
            await on_stderr(text)

    async def _drain_stderr() -> None:
        assert proc.stderr is not None
        pending = bytearray()
        while chunk := await proc.stderr.read(65536):
            start = 0
            while (end := chunk.find(b"\n", start)) >= 0:
                pending += chunk[start:end]
                await _stderr_line(bytes(pending))
                pending.clear()
                start = end + 1
            pending += chunk[start:]
            if pending:
                redrawn = pending[-_PROGRESS_TAIL:].decode("utf-8", errors="replace")
                if not await _progressed(redrawn) and watchdog is not None:
                    watchdog.heard()
                del pending[:-_STREAM_LIMIT]
        await _stderr_line(bytes(pending))

    async def _drain_stdout() -> None:
        nonlocal unparsed
        assert proc.stdout is not None
        lineno = 0
        while True:
            raw = await _readline(proc.stdout)
            if not raw:
                break
            lineno += 1
            if watchdog is not None:
                watchdog.heard()
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if clean_line is not None:
                text = clean_line(text)
            if on_stdout_raw is not None:
                # Every stdout line verbatim, independent of parsing — lets a
                # caller show exactly what the tool prints while records are
                # still parsed under the hood (e.g. verbose pipeline view).
                await on_stdout_raw(text)
            if buffered:
                # Whole-document tools: collect now, parse once after exit.
                buffer_lines.append(text)
                continue
            if not text and parse:
                continue
            rec: ToolRecord | None
            if not parse:
                rec = ToolRecord(
                    tool=tool,
                    line_number=lineno,
                    raw=text,
                    target=text,
                    kind="raw",
                )
                records.append(rec)
                if on_record is not None:
                    await on_record(rec)
                if context is not None:
                    context.append(stage, rec)
                continue
            try:
                if parser is None:
                    rec = validate_record(tool, text, lineno)
                else:
                    rec = parser(text, lineno)
            except ParseError as exc:
                logger.debug("%s", exc)
                unparsed += 1
                rec = None
            except Exception as exc:
                # A schema's ValidationError, a plugin's TypeError, a line nested too
                # deep: the line is not the tool's output as its parser knows it, and
                # costs that line, never the stage and its other records.
                logger.debug("[%s:%d] %s: %s", tool, lineno, type(exc).__name__, exc)
                unparsed += 1
                rec = None
            if rec is not None:
                records.append(rec)
                if on_record is not None:
                    await on_record(rec)
                if context is not None:
                    context.append(stage, rec)

    async def _end_leftovers() -> None:
        # Nor does an exit mean EOF: a process the tool left behind can hold its
        # output open, and the stage would wait for it however long it ran. Once the
        # tool has exited, that process gets a grace period, then the group goes.
        while proc.returncode is None:
            await asyncio.sleep(_EXIT_POLL)
        await asyncio.sleep(_LEFTOVER_GRACE)
        group.kill()

    async def _watch() -> None:
        # Stops a stuck process. Its output then ends as when the tool exits; it is given a
        # moment for that, since a child that left the group may hold it open for good.
        nonlocal stuck
        assert watchdog is not None
        while proc.returncode is None:
            await asyncio.sleep(watchdog.interval)
            if proc.returncode is None and (why := watchdog.check(await asyncio.to_thread(group.usage))):
                stuck = why
                await _stop(proc, group)
                await asyncio.sleep(_LEFTOVER_GRACE)

    async def _drain_and_wait() -> int:
        # EOF does not mean the tool exited: it can close both pipes and keep
        # running. Both operations belong to the same timeout and cancellation.
        leftovers = asyncio.ensure_future(_end_leftovers())
        watching = asyncio.ensure_future(_watch()) if watchdog is not None else None
        try:
            output = asyncio.gather(_drain_stdout(), _drain_stderr())
            try:
                if watching is not None:
                    either: set[asyncio.Future[Any]] = {output, watching}
                    await asyncio.wait(either, return_when=asyncio.FIRST_COMPLETED)
                if output.done() or stuck is None:
                    await output
            finally:
                leftovers.cancel()
                output.cancel()
                ending: set[asyncio.Future[Any]] = {leftovers, output}
                await asyncio.wait(ending)
                with contextlib.suppress(asyncio.CancelledError):
                    output.exception()  # seen, or asyncio complains that nobody looked
            exit_code = await proc.wait()
        finally:
            if watching is not None:
                watching.cancel()
                await asyncio.wait({watching})
        group.close()  # what the tool left running ends now, while the group is surely its own
        return exit_code

    async def _parse_stdout_buffer(*, failed: bool) -> None:
        if not buffered or parse_buffer is None:
            return
        try:
            parsed = parse_buffer("\n".join(buffer_lines))
        except Exception as exc:
            if not failed:
                raise
            logger.warning(
                "%s: could not parse buffered output after process failure: %s: %s",
                tool, type(exc).__name__, exc,
            )
            return
        # Only parser failures are tolerated above. Observer/store failures
        # still propagate, as they do for streaming records.
        for rec in parsed:
            records.append(rec)
            if on_record is not None:
                await on_record(rec)
            if context is not None:
                context.append(stage, rec)

    try:
        try:
            exit_code = await asyncio.wait_for(_drain_and_wait(), timeout)
        except asyncio.CancelledError:
            await _stop(proc, group)
            await _parse_stdout_buffer(failed=True)  # what it had printed is worth keeping
            raise
        except asyncio.TimeoutError:
            await _stop(proc, group)
            await _parse_stdout_buffer(failed=True)
            raise ExecutionError(
                f"{tool} timed out after {timeout:g}s",
                stderr_tail=list(stderr_tail),
                partial_records=records,
            ) from None
        await _parse_stdout_buffer(failed=exit_code != 0 or stuck is not None)
        if stuck is not None:
            raise StalledError(
                f"{tool} got stuck and was stopped: {stuck}", stderr_tail=list(stderr_tail), partial_records=records
            )
        if exit_code != 0:
            raise ExecutionError(
                f"{tool} {_describe_crash(exit_code)}",
                exit_code=exit_code,
                stderr_tail=list(stderr_tail),
                partial_records=records,
            )
        if unparsed:
            # One summary, not one line per failure: a tool whose JSON shape
            # drifted would otherwise lose every finding with only DEBUG noise.
            logger.warning(
                "%s: %d stdout line(s) did not match the expected schema and were dropped "
                "(re-run with --no-parse to see the raw output)",
                tool,
                unparsed,
            )
        return records
    finally:
        # Leaving this block with a live child — a callback or Context Store
        # error mid-stream, or a second cancellation during the grace period —
        # must never orphan a scanner, nor anything it started: the group goes
        # too, with whatever a finished tool left running. (transport.close()
        # below also kills, but via a private attribute.)
        _kill_if_running(proc)
        group.close()
        # Release pipe transports while the loop is still alive, so their
        # __del__ doesn't fire noisy ResourceWarnings at interpreter shutdown.
        _close_transport(proc)


def _close_transport(proc: asyncio.subprocess.Process) -> None:
    """Close the child's pipe transports so they don't outlive the event loop.

    On Windows the ProactorEventLoop otherwise leaves ``_ProactorBasePipeTransport``
    objects for GC, whose ``__del__`` runs after the loop is closed and prints a
    noisy ``unclosed transport`` / ``I/O operation on closed pipe`` ResourceWarning
    at interpreter shutdown. Closing them here is best-effort and harmless once the
    process has already been drained.
    """
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:  # noqa: BLE001 - cleanup must never raise
            pass


def _kill_if_running(proc: asyncio.subprocess.Process) -> None:
    """Hard-kill the child if it has not exited yet (best effort, never raises)."""
    if proc.returncode is not None:
        return
    try:
        proc.kill()
    except (ProcessLookupError, PermissionError):  # pragma: no cover - already gone
        pass


async def _stop(proc: asyncio.subprocess.Process, group: ProcessGroup, grace: float = _TERM_GRACE) -> None:
    """Ask the tool to exit, wait up to ``grace`` seconds, then hard-kill it — the
    tool and every process in its ``group``.

    ``terminate()`` is one SIGTERM to the tool's whole process group on POSIX (which
    well-behaved scanners handle by flushing and exiting; a second could make one
    quit at once) and the end of its Job Object on Windows (immediate, so the wait
    returns at once); only a tool with no group to reach is terminated on its own.
    Whatever is still in the group once the tool's own process has exited is
    killed. Awaiting here — instead of scheduling the kill on a detached task —
    means nothing outlives ``run_stage``.
    """
    if proc.returncode is None:
        if not group.terminate():
            try:
                proc.terminate()
            except ProcessLookupError:  # pragma: no cover - already gone
                pass
        try:
            await asyncio.wait_for(proc.wait(), grace)
        except asyncio.TimeoutError:
            _kill_if_running(proc)
            await proc.wait()
    group.kill()


#: NTSTATUS codes Windows reports as a process exit code when it dies.
_WINDOWS_CRASH_CODES: dict[int, str] = {
    0xC0000005: "crashed with an access violation (0xC0000005)",
    0xC00000FD: "crashed with a stack overflow (0xC00000FD)",
    0xC0000409: "crashed with a stack buffer overrun / fast-fail (0xC0000409)",
}


def _describe_crash(exit_code: int) -> str:
    """Human wording for a non-zero exit: signal name on POSIX, NTSTATUS on Windows."""
    if exit_code < 0:  # POSIX: asyncio reports death-by-signal as -signum
        signum = -exit_code
        try:
            name = signal.Signals(signum).name
        except ValueError:
            return f"killed by signal {signum}"
        if signum == signal.SIGSEGV:
            return f"crashed with {name}"
        return f"killed by {name} (signal {signum})"
    described = _WINDOWS_CRASH_CODES.get(exit_code)
    if described is not None:
        return described
    return f"exited with code {exit_code}"
