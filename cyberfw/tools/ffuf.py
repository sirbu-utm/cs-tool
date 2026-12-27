"""Ffuf adapter — web fuzzing / directory & parameter brute-force.

Ffuf targets a single URL template, so ``per_target`` fans the stage out across
whatever live hosts the previous stage handed over. Ffuf cannot run without a
wordlist (``-w``): one may be supplied via ``--wordlist`` (CLI) / ``wordlist``
(config), and otherwise the framework falls back to the small bundled list
(``wordlists/common.txt``), so ``--ffuf`` works out of the box.

A request that fails twice is given up, and its word with it. ffuf only counts those on
stderr; :meth:`FfufTool.read_stderr` keeps the count for the report, where a short list
would otherwise read as "nothing else there".
"""

from __future__ import annotations

import re
from pathlib import Path

from cyberfw.exceptions import ToolNotFoundError
from cyberfw.pipeline.schemas import FfufResult
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolSpec
from cyberfw.resources import default_wordlist

#: The progress ffuf ends with: every word done, and how many requests failed.
_DONE = re.compile(r"Progress: \[(\d+)/\1\][^\n]*?Errors: (\d+)")
_PROGRESS = re.compile(r"Progress: \[(\d+)/(\d+)\]")


class FfufTool(BaseTool):
    per_target = True

    extra_input_prompt = "Wordlist path"

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        self._lost = 0

    def progress(self, text: str) -> tuple[int, int] | None:
        said = _PROGRESS.findall(text)
        return (int(said[-1][0]), int(said[-1][1])) if said else None

    def read_stderr(self, line: str) -> None:
        done = _DONE.findall(line)  # printed twice at the end, with the same count
        if done and int(done[-1][1]):
            self._lost += int(done[-1][1])
            self.notes[:] = [
                f"{self._lost:,} request(s) got no answer, so paths may be missing: try a lower --rate-limit"
            ]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        targets = ctx.inputs if ctx.inputs else ([ctx.target] if ctx.target else [])
        if not targets:
            raise ToolNotFoundError("Ffuf needs at least one target URL.")
        wordlist = ctx.extra_input
        if not wordlist:
            bundled = default_wordlist()
            if bundled is not None:
                wordlist = str(bundled)
        if not wordlist:
            raise ToolNotFoundError(
                "Ffuf needs a wordlist and the bundled default was not found. "
                "Pass one with --wordlist <path> (or set `wordlist:` in config.local.yaml)."
            )
        wordlist = str(Path(wordlist).expanduser())  # ffuf gets no shell to expand ~
        if not Path(wordlist).is_file():
            raise ToolNotFoundError(f"Ffuf wordlist not found: {wordlist}")
        base = targets[0]
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"  # bare host from subfinder -> https seed
        base = base.rstrip("/")
        cmd: list[str] = [
            str(self.binary),
            "-u",
            f"{base}/FUZZ",
            "-w",
            wordlist,
            "-json",
            *self.static_flags(),
            *self.rate_args(ctx, "-rate"),  # ffuf: requests/sec
        ]
        return cmd

    @property
    def input_flag(self) -> str | None:
        return None


PLUGIN = ToolPlugin(contract=1, adapter=FfufTool, record=FfufResult)
