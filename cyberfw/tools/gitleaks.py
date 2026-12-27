"""Gitleaks adapter — secret & key detection in a local directory.

In a pipeline it reads the pages and scripts katana saved, as trufflehog does: each knows
keys the other does not. A finding then names the file's address on the site and the line
in it.

Targets gitleaks v8.x, whose scanning commands are ``dir`` (files) and ``git``
(repos); the old ``detect`` verb is gone. We scan a directory of files with
``dir <path> -f json -r - --exit-code 0``:

* ``-r -`` streams the report to stdout,
* ``--exit-code 0`` keeps a *successful* scan that found leaks from looking like
  a crash (gitleaks otherwise exits 1 when it finds secrets),
* ``--redact`` (unless ``redact_secrets`` is off) makes gitleaks replace the
  secret value with ``REDACTED`` in its own output, so a live credential is
  never written to the reports the framework keeps or sends,
* a repository is then read once more with ``git``, through its whole history: a key
  that was committed and removed is still in every clone,
* the report is a single pretty-printed JSON *array* (not JSONL), so the adapter
  is ``buffered`` and parses the whole document at once via :meth:`parse_output`.
"""

from __future__ import annotations

import json
from pathlib import Path

from cyberfw.pipeline.schemas import GitleaksResult, as_int
from cyberfw.plugin import BaseTool, ParseError, ToolContext, ToolPlugin, ToolRecord
from cyberfw.tools.pages import place_of, saved_pages


class GitleaksTool(BaseTool):
    # gitleaks writes one JSON array to stdout, not line-delimited JSON.
    buffered = True

    target_prompt = "Local repository path"

    #: The directory of the pages katana saved, when it is those it reads.
    _pages: str | None = None
    #: The repository whose history is still to be read.
    _history: str | None = None
    #: What the files gave: ``(rule, line, path)``. History has the same again.
    _in_files: tuple[tuple[str, str, str], ...] = ()

    @classmethod
    def validate_target(cls, target: str) -> None:
        if not Path(target).expanduser().is_dir():
            raise ValueError(
                "gitleaks requires an existing local repository directory; URLs are not supported."
            )

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        """The one directory katana saved the pages in."""
        found = saved_pages(records)
        self._pages = found[0] if found else None
        return found

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        if self._pages is not None and ctx.inputs == [self._pages]:
            return self._command("dir", self._pages)
        if ctx.inputs:
            raise ValueError("gitleaks does not support --list / inputs; use --target with one local directory.")
        folder = Path(ctx.target or "").expanduser()
        self._history = str(folder) if ctx.target and (folder / ".git").exists() else None
        return self._command("dir", ctx.target)

    def follow_up(self) -> list[str] | None:
        """The history of a repository, after its files."""
        folder, self._history = self._history, None
        return self._command("git", folder) if folder else None

    def _command(self, mode: str, folder: str | None) -> list[str]:
        cmd: list[str] = [str(self.binary), mode]
        if folder:
            cmd.append(folder)
        cmd += ["--report-format", "json", "--report-path", "-", "--exit-code", "0", "--no-banner"]
        if self.redact_secrets:
            cmd.append("--redact")
        cmd += self.static_flags()
        return cmd

    def parse_output(self, text: str) -> list[ToolRecord]:
        """Parse gitleaks' JSON-array report into one record per finding.

        With ``redact_secrets`` on (the default) the secret is scrubbed here too,
        not only at the tool: a gitleaks that ignores ``--redact``, or a future
        output change, must never leave a live credential in ``secret`` or in the
        ``raw`` line the context store and reports persist.
        """
        text = text.strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"[gitleaks] invalid JSON report: {exc}") from exc
        if not isinstance(data, list):
            raise ParseError("[gitleaks] expected a JSON array report")
        records: list[ToolRecord] = []
        for index, item in enumerate(data, start=1):
            if not isinstance(item, dict):
                continue
            if self.redact_secrets:
                item = self._redact(item)
            if self._pages is not None:
                on_site = _on_site(item)
                if on_site is None:
                    continue
                item = on_site
            rec = GitleaksResult(tool=self.name, line_number=index, raw=json.dumps(item), **item)
            rec.target = rec.file_path
            rec.kind = "secret"
            path = rec.file_path.replace("\\", "/")
            if rec.commit and any(
                (rule, line) == (rec.rule_id, rec.line) and (known == path or known.endswith(f"/{path}"))
                for rule, line, known in self._in_files
            ):
                continue
            records.append(rec)
            if not rec.commit:
                self._in_files += ((rec.rule_id, rec.line, path),)
        return records

    @staticmethod
    def _redact(item: dict[str, object]) -> dict[str, object]:
        """Replace the secret-bearing fields of one finding with ``REDACTED``."""
        redacted = dict(item)
        for key in ("Secret", "Match"):
            if redacted.get(key):
                redacted[key] = "REDACTED"
        return redacted

    @property
    def input_flag(self) -> str | None:
        return None


def _on_site(item: dict[str, object]) -> dict[str, object] | None:
    """A finding in a page katana saved, by the page's address and the line in it; ``None``
    when it is not in what the site sent."""
    found = place_of(str(item.get("File") or ""), as_int(item.get("StartLine")))
    if found is None or not found[0].startswith(("http://", "https://")):  # katana's own list of pages
        return None
    where, line = found
    return {**item, "File": where, "StartLine": line, "EndLine": line, "Fingerprint": f"{where}:{item.get('RuleID')}:{line}"}


PLUGIN = ToolPlugin(contract=1, adapter=GitleaksTool, record=GitleaksResult)
