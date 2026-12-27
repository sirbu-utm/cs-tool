"""The pages and scripts katana saved, for the tools that look for keys in files.

A saved page is its address, katana's request, the response headers and the body. Only
what the site sent counts: a session cookie in the headers is not a leaked key.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

from cyberfw.pipeline.schemas import KatanaResult
from cyberfw.plugin import ToolRecord

__all__ = ["place_of", "saved_pages"]

_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)? \d{3}")


def saved_pages(records: Iterable[ToolRecord]) -> list[str]:
    """The one directory katana saved the pages in; none when it saved nothing."""
    saved = [record.stored for record in records if isinstance(record, KatanaResult) and record.stored]
    return [os.path.commonpath([os.path.dirname(path) for path in saved])] if saved else []


def place_of(path: str, line: int) -> tuple[str, int] | None:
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
