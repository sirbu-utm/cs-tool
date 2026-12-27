"""What the records of a scan lead to: the targets a later stage takes from them.

An adapter turns targets into a command and output into records; which targets are worth
its time follows from the records alone, whatever tool made them, and is worked out here.
Every function reads typed records and returns addresses or names, with no request made.

* :func:`first_look` — names and open ports to try for a site, each site once;
* :func:`open_ports` — the open ports, each once however many names its address has;
* :func:`sites` — the sites, their applications and the bare open ports, for a scanner
  that is too slow to be given every page;
* :func:`old_addresses` — archived addresses that may still answer;
* :func:`named_hosts` — hosts of the domain that a certificate, a script or an archive
  names and no tool looked at.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, urlsplit

from cyberfw.pipeline.schemas import (
    DnsxResult,
    HttpxResult,
    KatanaResult,
    TlsxResult,
    UrlfinderResult,
    as_mapping,
    targets_of,
)
from cyberfw.plugin import ToolRecord
from cyberfw.tools.targets import domain_of, hostname_of

__all__ = [
    "APPLICATIONS_PER_SITE", "OLD_LIMIT", "OLD_PER_HOST", "NamedHost", "applications", "first_look", "named_hosts",
    "old_addresses", "open_ports", "sites",
]

#: The most directories of one site scanned besides the site: each costs as much as it does.
APPLICATIONS_PER_SITE = 5

#: The most old addresses opened in one run, and on one host.
OLD_LIMIT = 200
OLD_PER_HOST = 50

#: How many of the places a name was seen on are kept.
_SEEN_ON = 5


# -- names and open ports ------------------------------------------------------------
#: The kinds of record a port scanner makes: one per port, or one per host with its ports.
_PORT_KINDS = ("port", "scan")


def first_look(records: Iterable[ToolRecord]) -> list[str]:
    """What to try for a site: every name and every open port.

    A name whose port 80 or 443 is known to be open is tried there, and not by name as
    well: httpx would list one site twice, as ``https://a`` and ``https://a:443``, and
    every later stage would scan it twice.
    """
    found = [(record.kind in _PORT_KINDS, target) for record in records for target in targets_of(record)]
    ports = {target.lower() for is_port, target in found if is_port}

    def tried_by_port(target: str) -> bool:
        name = target.rpartition("://")[2].rstrip("/").lower()
        return f"{name}:443" in ports or f"{name}:80" in ports

    return [target for is_port, target in found if is_port or not tried_by_port(target)]


def open_ports(records: Iterable[ToolRecord]) -> list[str]:
    """The targets of the records, an open port once however many of the names share its
    address: the same server answers there. It goes under the first of them."""
    seen: set[tuple[str, str]] = set()
    found: list[str] = []
    for record in records:
        address = str(getattr(record, "ip", "") or "") if record.kind in _PORT_KINDS else ""
        for target in targets_of(record):
            port = (address, target.rpartition(":")[2])
            if address and port in seen:
                continue
            seen.add(port)
            found.append(target)
    return found


# -- sites and their applications ----------------------------------------------------
def _names(technologies: Iterable[str]) -> set[str]:
    """``WordPress:5.8.1`` -> ``wordpress``: the version does not make it another one."""
    return {name.partition(":")[0].strip().lower() for name in technologies}


def _address(target: str) -> str:
    """``https://a.example.com/x`` and ``a.example.com:443`` are one address."""
    try:
        parts = urlsplit(target if "://" in target else f"//{target}")
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:  # not an address: itself
        return target
    return f"{parts.hostname}:{port}" if port else target


def applications(records: Iterable[ToolRecord]) -> list[str]:
    """Top directories of the crawled sites that run something the site's front does not:
    a WordPress under ``/blog/``, or an API that answers in JSON under ``/api/``.

    Templates look for an application at the address they are given, so one that lives
    in a directory is only found when nuclei is pointed at the directory. A page that only
    a web archive remembered counts as a page of the crawl.
    """
    front: dict[str, set[str]] = {}
    inside: list[tuple[str, str, KatanaResult | HttpxResult]] = []
    for record in records:
        if not isinstance(record, (HttpxResult, KatanaResult)):
            continue
        try:
            parts = urlsplit(record.target)
        except ValueError:  # e.g. an invalid IPv6 literal in a page
            continue
        site = f"{parts.scheme}://{parts.netloc}"
        folders = parts.path.split("/")[1:-1]
        if (isinstance(record, KatanaResult) or record.archived) and folders and folders[0]:
            inside.append((site, folders[0], record))
        else:
            front.setdefault(site, set()).update(_names(record.tech))
    found: dict[str, list[str]] = {}
    for site, folder, page in inside:
        known = found.setdefault(site, [])
        if folder in known or len(known) >= APPLICATIONS_PER_SITE or not (200 <= page.status_code < 300):
            continue
        if page.content_type == "text/html":
            separate = bool(_names(page.tech) - front.get(site, set()))
        else:
            answers = page.content_type == "application/json" or page.content_type.endswith("+json")
            separate = answers and not PurePosixPath(urlsplit(page.target).path).suffix
        if separate:
            known.append(folder)
    return [f"{site}/{folder}/" for site, folders in found.items() for folder in folders]


def sites(records: Iterable[ToolRecord]) -> list[str]:
    """What is worth a scan that costs thousands of requests per address: the sites, the
    applications in their directories, and the open ports with no site on them."""
    records = list(records)
    with_site = {_address(record.target) for record in records if isinstance(record, HttpxResult)}
    listed = open_ports(
        record for record in records
        if not isinstance(record, KatanaResult) and not getattr(record, "archived", False)
    )
    found = [target for target in listed if "://" in target or _address(target) not in with_site]
    if not found:  # a crawl alone
        found = ["/".join(record.target.split("/")[:3]) for record in records if isinstance(record, KatanaResult)]
    return [*found, *applications(records)]


# -- old addresses -------------------------------------------------------------------
#: What makes an old address worth a look: a copy or a dump left behind, a page that runs
#: code, a place people forget.
_LEFT_BEHIND = frozenset({
    ".bak", ".old", ".orig", ".save", ".swp", ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".sql", ".db", ".sqlite",
    ".log", ".conf", ".cfg", ".ini", ".env", ".yml", ".yaml", ".csv", ".xls", ".xlsx",
})
_RUNS_CODE = frozenset({".php", ".asp", ".aspx", ".jsp", ".jspx", ".do", ".action", ".cgi", ".pl", ".cfm"})
_FORGOTTEN = re.compile(
    r"admin|login|signin|api|graphql|swagger|debug|test|dev|stag|backup|config|upload|intern|private|console|manage|old",
    re.IGNORECASE,
)


def _promise(url: str) -> int:
    """How likely an old address is to matter; ``0`` for an ordinary page."""
    parts = urlsplit(url)
    suffix = PurePosixPath(parts.path).suffix.lower()
    return (
        4 * (suffix in _LEFT_BEHIND) + 2 * (suffix in _RUNS_CODE)
        + 2 * bool(_FORGOTTEN.search(parts.path)) + bool(parts.query)
    )


def _shape(url: str) -> tuple[str, str, tuple[str, ...]]:
    """An address without what varies from page to page: the scheme and its own port,
    numbers, values."""
    parts = urlsplit(url)
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
    site = re.sub(r":(?:80|443)$", "", parts.netloc.lower())
    return site, re.sub(r"\d+", "0", parts.path.rstrip("/")), tuple(names)


def old_addresses(records: Iterable[ToolRecord]) -> list[str]:
    """Archived addresses of live hosts that the crawl did not come across, the most
    promising first, one of each shape."""
    records = list(records)
    live = {hostname_of(record.target) for record in records if isinstance(record, HttpxResult)}
    shapes = {_shape(record.url) for record in records if isinstance(record, (HttpxResult, KatanaResult))}
    found: list[tuple[int, str]] = []
    for record in records:
        if not isinstance(record, UrlfinderResult) or hostname_of(record.url) not in live:
            continue
        shape = _shape(record.url)
        if shape not in shapes:
            shapes.add(shape)
            found.append((-_promise(record.url), record.url))
    counts: dict[str, int] = {}
    chosen: list[str] = []
    for _, url in sorted(found, key=lambda pair: pair[0]):  # stable: the archive's order within a rank
        host = hostname_of(url)
        counts[host] = counts.get(host, 0) + 1
        if counts[host] <= OLD_PER_HOST:
            chosen.append(url)
    return chosen[:OLD_LIMIT]


# -- hosts named in passing --------------------------------------------------------------
_NAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _mentions(record: ToolRecord) -> Iterator[tuple[str, str]]:
    """``(name, source)`` for every hostname a record mentions besides its own."""
    if isinstance(record, HttpxResult):
        yield from _in_probe(record)
    elif isinstance(record, TlsxResult):
        try:
            tls = as_mapping(json.loads(record.raw or "{}"))
        except ValueError:
            return
        for name in [*_strings(tls.get("subject_an")), str(tls.get("subject_cn") or "")]:
            yield name, "certificate"
    elif isinstance(record, KatanaResult) and record.kind == "link":
        yield hostname_of(record.url), "link"
    elif isinstance(record, UrlfinderResult):
        yield hostname_of(record.url), "web archive"
    elif isinstance(record, DnsxResult):
        for name in [*record.cname, *record.mx, *record.ns]:
            yield name, "dns"


def _in_probe(record: HttpxResult) -> Iterator[tuple[str, str]]:
    """What httpx saw at a live host."""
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


@dataclass
class NamedHost:
    """A host of the domain that no tool looked at, and what named it."""

    name: str
    sources: list[str] = field(default_factory=list)
    seen_on: list[str] = field(default_factory=list)


def named_hosts(records: Iterable[ToolRecord], seed: str) -> list[NamedHost]:
    """The seed's hosts that the records mention and no tool looked at, by name.

    Names outside the seed's domain are left out: they are someone else's. A seed that is
    an IP address has no domain to tell its own names by: none then. A wildcard
    (``*.dev.example.com``) is not a host and is left out.
    """
    domain = domain_of(seed)
    if domain is None:
        return []
    known: set[str] = set()
    mentioned: dict[str, NamedHost] = {}
    for record in records:
        if not isinstance(record, UrlfinderResult):  # an archive's address is a mention itself
            known.add(hostname_of(record.target).rstrip(".").lower())
        for raw, source in _mentions(record):
            name = raw.strip().rstrip(".").lower()
            if not _NAME.match(name) or not (name == domain or name.endswith(f".{domain}")):
                continue
            host = mentioned.setdefault(name, NamedHost(name))
            if source not in host.sources:
                host.sources.append(source)
            if record.target not in host.seen_on and len(host.seen_on) < _SEEN_ON:
                host.seen_on.append(record.target)
    return [host for name, host in sorted(mentioned.items()) if name not in known]
