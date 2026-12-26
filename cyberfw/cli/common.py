"""Plumbing the commands share: bootstrap, registry and lock paths, prompts, terminal and screen helpers."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated, Any, TextIO

import typer
from rich.console import Console
from rich.markup import escape
from rich.prompt import Confirm as _RichConfirm
from rich.prompt import Prompt as _RichPrompt
from rich.text import Text, TextType

from cyberfw import completion
from cyberfw.config import Settings, load_settings
from cyberfw.core.sessions import checked_session
from cyberfw.core.workspace import open_manager, tool_state
from cyberfw.logging import console, get_logger, setup_logging
from cyberfw.manager import ToolManager

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    _kernel32.GetConsoleMode.restype = wintypes.BOOL

LOG = get_logger("cli")


class Prompt(_RichPrompt):
    """Every question asked the same way: ``» Target (domain, URL or host):``.

    Callers still pass the plain wording (it comes from the adapters), so a
    test that patches ``cyberfw.cli.Prompt.ask`` sees exactly that wording.
    Questions go to the app's console unless told otherwise: Rich's global
    console has no theme, and the lead-in's style would quietly drop.
    A question asked inside :func:`completion.offering` reads its answer with
    Tab completion when a person is at the terminal.
    """

    def __init__(self, prompt: TextType = "", *, console: Console | None = None, **kwargs: Any) -> None:
        super().__init__(prompt, console=console or _app_console(), **kwargs)

    def make_prompt(self, default: Any) -> Text:
        return Text.assemble(("» ", "accent"), super().make_prompt(default))

    @classmethod
    def get_input(cls, console: Console, prompt: TextType, password: bool, stream: TextIO | None = None) -> str:
        options = completion.offered()
        if options and not password and stream is None and completion.available(console):
            return completion.read_line(console, prompt, options)
        return super().get_input(console, prompt, password, stream=stream)


class Confirm(_RichConfirm):
    """A yes/no question with the same ``» `` lead-in as :class:`Prompt`."""

    def __init__(self, prompt: TextType = "", *, console: Console | None = None, **kwargs: Any) -> None:
        super().__init__(prompt, console=console or _app_console(), **kwargs)

    def make_prompt(self, default: Any) -> Text:
        return Text.assemble(("» ", "accent"), super().make_prompt(default))


def _app_console() -> Console:
    """The themed console, looked up at call time (tests swap it)."""
    return console


# -- shared plumbing ------------------------------------------------------------
#: ``-v/--verbose`` — raise this run's log level to DEBUG so the resolve /
#: download / extract steps are traced. Shared by init/status/run/pipeline.
VerboseOption = Annotated[
    bool,
    typer.Option(
        "--verbose",
        "-v",
        help="Trace what runs under the hood at DEBUG (release resolution, downloads, extraction).",
    ),
]


def _setup(*, verbose: bool = False) -> Settings:
    """Load the settings, make sure their directories exist, wire logging.

    ``verbose`` forces this process's log level to DEBUG regardless of the
    configured ``log_level``, so ``-v`` surfaces the install/download trace
    without a permanent config change.
    """
    settings = load_settings()
    if verbose and settings.log_level != "DEBUG":
        settings = settings.model_copy(update={"log_level": "DEBUG"})
    settings.ensure_dirs()
    setup_logging(level=settings.log_level, log_dir=settings.logs_dir, log_to_file=settings.log_to_file)
    return settings


def _bootstrap(*, verbose: bool = False) -> tuple[Settings, ToolManager]:
    """:func:`_setup`, and a tool manager over the registry in use."""
    settings = _setup(verbose=verbose)
    return settings, open_manager(settings)


def _is_null_device(stream: TextIO | None) -> bool:
    """Whether ``stream`` is the null device, or there is no stream at all: nobody sees
    what is written to it, and nobody can answer through it."""
    if stream is None:
        return True
    try:
        fd = stream.fileno()
        if sys.platform == "win32":
            # NUL is a character device, so isatty() takes it for a terminal; only a
            # real console has a console mode.
            mode = wintypes.DWORD()
            return os.isatty(fd) and not _kernel32.GetConsoleMode(msvcrt.get_osfhandle(fd), ctypes.byref(mode))
        return os.path.samestat(os.fstat(fd), os.stat(os.devnull))
    except (OSError, ValueError):  # no file behind it, or a closed one
        return False


def _is_interactive() -> bool:
    """True when there is a user at the keyboard to answer a prompt.

    A pipe for the output, a CI job or the null device at either end must never block
    on a question. A pipe for the input may: ``echo y | cyberfw …`` is answering it.
    """
    return bool(console.is_interactive) and not (_is_null_device(sys.stdin) or _is_null_device(sys.stdout))


def _wants_to_save(decided: bool | None, *, default: bool, what: str) -> bool:
    """Whether to keep this run's artefacts: the flag if given, else ask, else default."""
    if decided is not None:
        return decided
    if not _is_interactive():
        return default
    return bool(Confirm.ask(f"Save the {what} report?", default=default))


def _after_live() -> None:
    """``Live`` leaves its last frame on screen; on a pipe that frame ends
    without a newline, and the next line would be glued to its last row."""
    if not console.is_terminal:
        console.line()


def _live_fps(settings: Settings) -> int:
    """Redraws per second for a live view: smooth when animating, else just current."""
    return 12 if settings.animations else 4


def _checked_session(session: str) -> str:
    """``--session`` as a plain directory name under ``reports/``, else a usage error (exit 2)."""
    try:
        return checked_session(session)
    except ValueError:
        console.print(f"[err]--session must be a plain directory name under reports/, got {escape(repr(session))}.[/err]")
        raise typer.Exit(2) from None


def _tool_version(manager: ToolManager, name: str) -> str:
    return manager.installed_version(name) or ""


def _tool_source(manager: ToolManager, name: str) -> str:
    """Where ``name`` comes from: its repository, the site of its portable build,
    Homebrew, or ``local``."""
    spec = manager.spec(name)
    if not spec.is_local:
        return spec.repo
    if not manager.fetchable(name):
        return "Homebrew" if manager.installed_version(name) else "local"
    build = manager.portable(name)
    return build.site if build is not None else "Homebrew"


def _tool_states(manager: ToolManager, tools_dir: Path) -> list[str]:
    """One state per registered tool, in registry order."""
    return [tool_state(manager, name, tools_dir) for name in manager.registry.names()]


def _clear_screen() -> None:
    """Clear the screen *and* the scrollback, so nothing is left to scroll back to.

    ``console.clear()`` erases only the visible screen (CSI 2J) and homes the
    cursor; the frame that was there stays in the terminal's scrollback. CSI 3J
    erases that too, so the launcher reopens on a truly blank screen. It is sent
    only to a real terminal — the same gate Rich's own ``clear`` uses — so a
    dumb terminal gets neither code; a pipe/CI never reaches here (callers guard
    on :func:`_is_interactive`)."""
    console.clear()
    if console.is_terminal and not console.is_dumb_terminal:
        console.file.write("\x1b[3J")
        console.file.flush()


def _fresh_screen() -> None:
    """Title the window and clear it — only for a person at a terminal; a pipe,
    a log or a test keeps its plain transcript."""
    if not _is_interactive():
        return
    console.set_window_title("CS-TOOL")
    _clear_screen()
