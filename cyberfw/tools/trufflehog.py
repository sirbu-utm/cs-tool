"""TruffleHog adapter — keys and passwords left in a site's scripts (Truffle Security).

In a pipeline it reads the pages and scripts katana saved, so the target gets no request;
on its own it scans a local directory. A finding names the file's address on the site and
the line in it. Only what the site sent counts: katana saves its own request and the
response headers in the same file, and a session cookie there is not a leaked key.

``--no-verification`` is not negotiable: TruffleHog would otherwise log in with every key
it finds, at the service it belongs to, with somebody else's credentials.

TruffleHog cannot be told to hide what it finds, so with ``redact_secrets`` on (the
default) :meth:`TrufflehogTool.clean_line` does it, before anything shows or keeps the line.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from cyberfw.pipeline.schemas import KatanaResult, TrufflehogResult, as_mapping
from cyberfw.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord

#: The fields that hold no part of the key. Any other may, in this version or the next.
_SAFE = ("SourceMetadata", "DetectorName", "DetectorDescription", "DecoderName", "Verified", "Redacted", "ExtraData")
_HIDDEN = "REDACTED"
_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)? \d{3}")


class TrufflehogTool(BaseTool):
    # A finding's place is read from its file: once TruffleHog is done, not while it prints.
    buffered = True

    target_prompt = "Local directory"

    @classmethod
    def validate_target(cls, target: str) -> None:
        if not Path(target).expanduser().exists():
            raise ValueError("trufflehog scans a local file or directory; URLs are not supported.")

    def inputs_from(self, records: list[ToolRecord], seed: str | None = None) -> list[str]:
        """The one directory katana saved the pages in."""
        saved = [record.stored for record in records if isinstance(record, KatanaResult) and record.stored]
        return [os.path.commonpath([os.path.dirname(path) for path in saved])] if saved else []

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd = [str(self.binary), "filesystem", "--json", "--no-verification", "--no-update", *self.static_flags()]
        return [*cmd, *(ctx.inputs or [str(Path(ctx.target or "").expanduser())])]

    def clean_line(self, line: str) -> str:
        if not self.redact_secrets:
            return line
        try:
            data = as_mapping(json.loads(line))
        except ValueError:
            return line  # not a finding
        if "DetectorName" not in data:
            return line
        return json.dumps(
            {**{name: data[name] for name in _SAFE if name in data}, "Raw": data.get("Redacted") or _HIDDEN},
            ensure_ascii=False,
        )

    def parse_output(self, text: str) -> list[ToolRecord]:
        """One record per key and place; TruffleHog may print one it decoded twice."""
        records: dict[tuple[str, str, str, str], ToolRecord] = {}
        for lineno, line in enumerate(text.splitlines(), start=1):
            try:
                data = as_mapping(json.loads(self.clean_line(line)))
            except ValueError:
                continue
            if "DetectorName" not in data:
                continue
            source = as_mapping(as_mapping(as_mapping(data.get("SourceMetadata")).get("Data")).get("Filesystem"))
            found = _place(str(source.get("file") or ""), int(source.get("line") or 0))
            if found is None:
                continue
            where, number = found
            source.update(file=where, line=number)
            rule, secret = str(data["DetectorName"]), str(data.get("Raw") or "")
            records.setdefault((rule, where, str(number), secret), TrufflehogResult(
                tool=self.name,
                line_number=lineno,
                raw=json.dumps(data, ensure_ascii=False),
                target=where,
                kind="secret",
                rule_id=rule,
                description=str(data.get("DetectorDescription") or ""),
                secret=secret,
                file_path=where,
                line=str(number or ""),
                verified=data.get("Verified") is True,
                facts=as_mapping(data.get("ExtraData")),
            ))
        return list(records.values())


def _place(path: str, line: int) -> tuple[str, int] | None:
    """Where a key is: the page katana saved as ``path`` and the line in it, or any other
    file as it is. ``None`` when it is not in what the site sent.

    A saved page is its address, katana's request, the response headers and the body.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            address = handle.readline().strip()
            if not address.startswith(("http://", "https://")) or handle.readline().strip():
                return path, line
            answered = False
            for number, text in enumerate(handle, start=3):
                if not answered:
                    answered = _STATUS_LINE.match(text) is not None
                elif not text.strip():
                    return (address, line - number) if line > number else None
    except OSError:
        return path, line
    return (address, line) if answered else (path, line)


PLUGIN = ToolPlugin(contract=1, adapter=TrufflehogTool, record=TrufflehogResult)
