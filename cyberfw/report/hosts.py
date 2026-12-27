"""Everything a run learned about each host, gathered from the records of all its tools.

A host is keyed by name: a nuclei match on ``https://a.example.com/x`` lands on the host
subfinder found as ``a.example.com``. Records keep the fields the pipeline works with; the
rest of what a tool printed is still in ``raw``, and :func:`printed` reads it from there.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from cyberfw.pipeline.schemas import NetworkInfo, NmapResult, ToolRecord, as_int, as_mapping
from cyberfw.tools.targets import hostname_of

__all__ = ["SEVERITIES", "Host", "Port", "collect_hosts", "printed", "severity_of", "texts"]

#: Worst first. Anything else a tool says counts as ``unknown``.
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

def _about_a_host(record: ToolRecord) -> bool:
    """False for a record about something else: ``mail`` is about a domain and has a section
    of its own, and a ``secret`` in a file names the file (``hostname_of("src/app.py")``
    would invent a host called ``src``) — unless the file is one a site serves."""
    if record.kind == "secret":
        return record.target.startswith(("http://", "https://"))
    return bool(record.target) and record.kind != "mail"


def printed(record: ToolRecord) -> dict[str, Any]:
    """The JSON object the tool printed for ``record``, or an empty one when it was not JSON."""
    if not record.raw.lstrip().startswith("{"):
        return {}
    try:
        data = json.loads(record.raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def texts(value: Any) -> list[str]:
    """``value`` as a list of non-empty strings; tools print lists, or one comma-joined string."""
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(part) for part in value if part not in (None, "")]
    return [] if value in (None, "") else [str(value)]


#: What a server says of an address that is no more.
_GONE = frozenset({0, 404, 410})

_VULNERS = re.compile(r"^\s*(CVE-\d{4}-\d+)\s+([\d.]+)\s+\S+(\s+\*EXPLOIT\*)?", re.MULTILINE)


def _known_cves(output: str) -> list[tuple[str, float, bool]]:
    """The CVEs in what the ``vulners`` script printed."""
    found: dict[str, tuple[str, float, bool]] = {}
    for cve, score, exploit in _VULNERS.findall(output):
        _, known, public = found.get(cve, (cve, 0.0, False))
        found[cve] = (cve, max(known, float(score.strip(".") or 0)), public or bool(exploit))
    return sorted(found.values(), key=lambda item: (-item[1], item[0]))


def severity_of(record: ToolRecord) -> str:
    severity = str(getattr(record, "severity", "") or "").lower()
    return severity if severity in SEVERITIES else "unknown"


@dataclass
class Port:
    """An open port and what answers on it."""

    number: int
    protocol: str = "tcp"
    seen_by: list[str] = field(default_factory=list)
    service: str = ""
    #: ``OpenSSH 8.9p1 (Ubuntu Linux; protocol 2.0)``
    product: str = ""
    encrypted: bool = False
    system: str = ""
    cpe: list[str] = field(default_factory=list)
    #: ``(CVE, score, whether an exploit is public)`` that nmap's ``vulners`` script lists
    #: for the version, the most severe first.
    cves: list[tuple[str, float, bool]] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class Host:
    """One host and everything the run found out about it."""

    name: str
    order: int
    addresses: list[str] = field(default_factory=list)
    reverse_names: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    #: The CDN or WAF in front of it: ``cloudflare (waf)``.
    front: list[str] = field(default_factory=list)
    found_by: list[str] = field(default_factory=list)
    #: URLs that gave the name away (see :mod:`cyberfw.posture.surface`).
    seen_on: list[str] = field(default_factory=list)
    ports: dict[tuple[int, str], Port] = field(default_factory=dict)
    pages: list[ToolRecord] = field(default_factory=list)
    visits: list[ToolRecord] = field(default_factory=list)
    paths: list[ToolRecord] = field(default_factory=list)
    findings: list[ToolRecord] = field(default_factory=list)
    reputation: list[ToolRecord] = field(default_factory=list)
    dns: list[ToolRecord] = field(default_factory=list)
    #: What the crawl reached, and what web archives remember.
    crawled: list[ToolRecord] = field(default_factory=list)
    archived: list[ToolRecord] = field(default_factory=list)
    #: Archived addresses that were opened and are still there.
    recovered: list[ToolRecord] = field(default_factory=list)
    #: Email addresses on its pages, and the other hosts they link to with one address each.
    emails: list[str] = field(default_factory=list)
    links: dict[str, ToolRecord] = field(default_factory=dict)
    tls: list[ToolRecord] = field(default_factory=list)
    #: Keys and passwords in the files it serves.
    secrets: list[ToolRecord] = field(default_factory=list)
    #: Whose network each of its addresses is in.
    networks: list[NetworkInfo] = field(default_factory=list)
    #: A tool found the name, so the stages after it looked at it; one that a page or an
    #: archive merely mentions was looked at by none.
    listed: bool = False
    #: Records of a kind only a plugin's tool makes.
    other: list[ToolRecord] = field(default_factory=list)

    @property
    def severities(self) -> Counter[str]:
        """Checks that matched here, by severity; one that matched twice counts once."""
        checks = {
            (severity_of(r), r.tool, str(getattr(r, "template_id", "")), str(getattr(r, "name", ""))) for r in self.findings
        }
        return Counter(severity for severity, *_ in checks)

    @property
    def resolves(self) -> bool:
        """True when dnsx found an address for the name."""
        return any(getattr(record, "a", None) or getattr(record, "aaaa", None) for record in self.dns)

    @property
    def name_only(self) -> bool:
        """True when some source knows the name and no tool found out more (a VirusTotal
        verdict has a section of its own; an archived address says nothing about today)."""
        return not (
            self.ports or self.pages or self.visits or self.paths or self.findings or self.other
            or self.resolves or self.crawled or self.tls or self.secrets
        )

    def risk(self) -> tuple[Any, ...]:
        """Sort key: most criticals first, then highs, leaked keys and so on; then answering
        before silent, and resolving before the rest."""
        counts = self.severities
        critical, high, *rest = (-counts[severity] for severity in SEVERITIES)
        return (
            critical, high, -len(self.secrets), *rest,
            not self.pages, not self.ports, not self.resolves, self.order,
        )

    def port(self, number: int, protocol: str, tool: str) -> Port:
        port = self.ports.setdefault((number, protocol or "tcp"), Port(number, protocol or "tcp"))
        _add(port.seen_by, tool)
        return port


def _add(items: list[str], *values: str) -> None:
    items.extend(value for value in dict.fromkeys(values) if value and value not in items)


def collect_hosts(records: Iterable[ToolRecord]) -> list[Host]:
    """The run's hosts, riskiest first."""
    hosts: dict[str, Host] = {}
    services: list[NmapResult] = []
    networks: list[NetworkInfo] = []

    def host_for(name: str) -> Host:
        return hosts.setdefault(name, Host(name=name, order=len(hosts)))

    for record in records:
        if not _about_a_host(record):
            continue
        if isinstance(record, NetworkInfo):
            networks.append(record)
            continue
        if isinstance(record, NmapResult):
            services.append(record)
            continue
        name = hostname_of(record.target).strip()
        if name:
            _file(host_for(name), record)
    by_address: dict[str, list[str]] = {}
    for host in hosts.values():
        for address in host.addresses:
            by_address.setdefault(address, []).append(host.name)
    for service in services:
        # nmap names a host scanned by address after its reverse DNS name: it is the host
        # known by that address, unless several share it.
        same = by_address.get(service.ip, [])
        names = (service.host, service.ip, same[0] if len(same) == 1 else "")
        known = next((name for name in names if name in hosts), service.host or service.ip)
        if known:
            _file_service(host_for(known), service)
        # nmap looks at a port of an address once: the other names that have it open share
        # the server behind it.
        for name in same:
            if name != known and (service.port, service.protocol or "tcp") in hosts[name].ports:
                _file_service(hosts[name], service)
    for network in networks:
        for host in hosts.values():
            if network.ip in host.addresses or network.ip == host.name:
                host.networks.append(network)
                _add(host.reverse_names, *network.ptr)
    return sorted(hosts.values(), key=Host.risk)


def _file(host: Host, record: ToolRecord) -> None:
    """Put ``record`` where it belongs in ``host``."""
    data = printed(record)
    kind = record.kind
    if kind == "host":
        _add(host.found_by, *texts(data.get("sources") or getattr(record, "source", "")) or [record.tool])
        _add(host.seen_on, *texts(getattr(record, "seen_on", None)))
        host.listed = host.listed or record.tool != "surface"
    elif kind == "dns":
        host.dns.append(record)
        _add(host.addresses, *texts(getattr(record, "a", None)), *texts(getattr(record, "aaaa", None)))
        _add(host.aliases, *texts(getattr(record, "cname", None)))
    elif kind == "page":
        host.crawled.append(record)
    elif kind == "contact":
        _add(host.emails, *texts(getattr(record, "emails", None)))
    elif kind == "link":
        host.links.setdefault(hostname_of(str(getattr(record, "url", ""))), record)
    elif kind == "archive":
        host.archived.append(record)
        _add(host.found_by, *texts(getattr(record, "source", "")))
    elif kind == "tls":
        host.tls.append(record)
        _add(host.addresses, str(getattr(record, "ip", "") or ""))
    elif kind == "secret":
        host.secrets.append(record)
    elif kind == "port":
        number = as_int(getattr(record, "port", 0))
        _add(host.addresses, str(data.get("ip") or ""))
        if number:
            port = host.port(number, str(getattr(record, "protocol", "") or "tcp"), record.tool)
            port.encrypted = port.encrypted or data.get("tls") is True
    elif kind == "scan":
        _add(host.addresses, str(getattr(record, "ip", "") or ""))
        for open_port in texts(getattr(record, "ports_list", "")):
            if open_port.isdigit():
                host.port(int(open_port), "tcp", record.tool)
    elif kind == "http" and getattr(record, "archived", False):
        if as_int(getattr(record, "status_code", 0)) not in _GONE:
            host.recovered.append(record)
    elif kind == "http":
        host.pages.append(record)
        _add(host.addresses, *texts(data.get("a")), *texts(data.get("aaaa")), str(data.get("host_ip") or ""))
        _add(host.aliases, *texts(data.get("cname")))
        if data.get("cdn_name"):
            _add(host.front, f"{data['cdn_name']} ({data.get('cdn_type') or 'cdn'})")
        number = as_int(data.get("port"))
        if number:
            port = host.port(number, "tcp", record.tool)
            port.encrypted = port.encrypted or data.get("scheme") == "https"
    elif kind == "fuzz":
        host.paths.append(record)
    elif kind == "screenshot":
        host.visits.append(record)
    elif kind == "vuln":
        host.findings.append(record)
        _add(host.addresses, str(data.get("ip") or ""))
    elif kind == "reputation":
        host.reputation.append(record)
    else:
        host.other.append(record)


def _file_service(host: Host, record: NmapResult) -> None:
    _add(host.addresses, record.ip)
    _add(host.reverse_names, record.ptr)
    port = host.port(record.port, record.protocol, record.tool)
    port.service = record.service or port.service
    product = " ".join(part for part in (record.product, record.version) if part)
    extra = f"({record.extrainfo})" if product and record.extrainfo else record.extrainfo
    port.product = " ".join(part for part in (product, extra) if part) or port.product
    port.encrypted = port.encrypted or record.tunnel == "ssl"
    port.system = ", ".join(part for part in (record.ostype, record.devicetype) if part) or port.system
    _add(port.cpe, *record.cpe)
    port.scripts.update({str(k): str(v) for k, v in as_mapping(record.scripts).items()})
    port.cves = _known_cves(port.scripts.get("vulners", "")) or port.cves
