"""Hosts a scan ran into without looking for them.

subfinder asks passive sources for subdomains. The hosts it finds then name more of
them on their own: a certificate lists every name it covers, a Content-Security-Policy
the hosts the site talks to, a page links to its API, a redirect or a CNAME points at a
sibling. httpx already collected all of that; this module reads it and keeps the names
that belong to the seed and that no stage found.

No connection is made here, and a name found this way was not scanned: it is recorded
as a host, for the report and the comparison with an earlier run. Names outside the
seed's domain are left out — they are someone else's.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from urllib.parse import urlsplit

from cyberfw.pipeline.schemas import HttpxResult, SurfaceHost, ToolRecord
from cyberfw.posture.mail import mail_domain
from cyberfw.tools.targets import hostname_of

__all__ = ["TOOL", "hosts"]

#: ``tool`` of the hosts this check adds.
TOOL = "surface"
#: How many of the URLs a name was seen on a record keeps.
_SEEN_ON = 5

_NAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _mentions(record: HttpxResult) -> Iterator[tuple[str, str]]:
    """``(name, source)`` for every hostname a live host's record mentions."""
    tls = record.tls or {}
    for name in [*_strings(tls.get("subject_an")), str(tls.get("subject_cn") or "")]:
        yield name, "certificate"
    for name in _strings(record.csp.get("fqdn")):
        yield name, "csp"
    for name in record.body_fqdn:
        yield name, "page"
    # A relative redirect names no host.
    if record.location.startswith(("http://", "https://", "//")):
        try:
            yield urlsplit(record.location).hostname or "", "redirect"
        except ValueError:  # e.g. an invalid IPv6 literal
            pass
    for name in record.cname:
        yield name, "cname"


def hosts(records: Iterable[ToolRecord], seed: str) -> list[SurfaceHost]:
    """The seed's hosts that httpx's records mention and no record is about, by name.

    A seed that is an IP address has no domain to tell its own names by: none then.
    A wildcard (``*.dev.example.com``) is not a host and is left out.
    """
    domain = mail_domain(seed)
    if domain is None:
        return []
    known: set[str] = set()
    mentioned: dict[str, tuple[list[str], list[str]]] = {}
    for record in records:
        known.add(hostname_of(record.target).rstrip(".").lower())
        if not isinstance(record, HttpxResult):
            continue
        for raw, source in _mentions(record):
            name = raw.strip().rstrip(".").lower()
            if not _NAME.match(name) or not (name == domain or name.endswith(f".{domain}")):
                continue
            sources, urls = mentioned.setdefault(name, ([], []))
            if source not in sources:
                sources.append(source)
            if record.url not in urls and len(urls) < _SEEN_ON:
                urls.append(record.url)
    return [
        SurfaceHost(tool=TOOL, kind="host", target=name, host=name, source=", ".join(sources), seen_on=urls)
        for name, (sources, urls) in sorted(mentioned.items())
        if name not in known
    ]
