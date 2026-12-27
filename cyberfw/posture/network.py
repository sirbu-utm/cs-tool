"""Whose network each address is in, and what Shodan already knows about it.

Two free lookups by address, without keys, and nothing sent to the target:

* the owner of the network, from Team Cymru's IP-to-ASN zone, and the address's own name
  from reverse DNS, both asked over DNS-over-HTTPS;
* Shodan's InternetDB (``internetdb.shodan.io``): open ports, software and CVEs from its
  last pass over the internet.

InternetDB is updated weekly and guesses CVEs from versions alone, so what it says is
shown as a hint and never becomes a finding. Behind a CDN the address, with everything
Shodan saw on it, is the CDN's. Private addresses are never sent anywhere.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable, Iterable
from typing import Any

import httpx

from cyberfw.pipeline.schemas import DnsxResult, HttpxResult, NetworkInfo, ToolRecord, as_mapping
from cyberfw.posture import mail
from cyberfw.tools.targets import hostname_of

__all__ = ["LIMIT", "TOOL", "addresses", "scan"]

#: ``tool`` of the records this check adds.
TOOL = "network"
#: The most addresses looked up in one run.
LIMIT = 100
_PARALLEL = 5
_INTERNETDB = "https://internetdb.shodan.io/"


class LookupFailed(RuntimeError):
    """InternetDB did not answer."""


def _public(value: object) -> str | None:
    """``value`` as an address the whole internet can reach, or ``None``."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(address) if address.is_global and not address.is_multicast else None


def addresses(records: Iterable[ToolRecord]) -> list[str]:
    """Every public address the run came across, in order."""
    found: dict[str, None] = {}
    for record in records:
        values: list[object] = [getattr(record, "ip", "")]
        if isinstance(record, (DnsxResult, HttpxResult)):
            values += [*record.a, *record.aaaa]
        if record.kind in {"host", "port", "http", "scan", "service"}:
            values.append(hostname_of(record.target))
        found.update(dict.fromkeys(address for address in map(_public, values) if address))
    return list(found)


# -- lookups -----------------------------------------------------------------------
async def internetdb(client: httpx.AsyncClient, address: str) -> dict[str, Any] | None:
    """Shodan's record of ``address``, or ``None`` when it has none."""
    try:
        response = await client.get(_INTERNETDB + address)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return as_mapping(response.json())
    except httpx.HTTPStatusError as exc:
        raise LookupFailed(f"status {exc.response.status_code}") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise LookupFailed(str(exc) or type(exc).__name__) from exc


def _origin_name(address: str) -> str:
    """``1.2.3.4`` -> ``4.3.2.1.origin.asn.cymru.com``; an IPv6 address by its digits."""
    pointer = ipaddress.ip_address(address).reverse_pointer
    labels, version = pointer.removesuffix(".arpa").rsplit(".", 1)
    return f"{labels}.{'origin6' if version == 'ip6' else 'origin'}.asn.cymru.com"


def _fields(answer: str) -> list[str]:
    return [part.strip() for part in mail.txt_text(answer).split("|")]


def _owner(description: str) -> str:
    """``HETZNER-AS - Hetzner Online GmbH, DE`` -> ``Hetzner Online GmbH``."""
    name, comma, country = description.rpartition(",")
    if comma and len(country.strip()) == 2:
        description = name
    return description.partition(" - ")[2].strip() or description.strip()


async def _network_of(client: httpx.AsyncClient, address: str) -> dict[str, str]:
    """``asn``, ``prefix`` and ``country`` of the narrowest network ``address`` is in."""
    rows = [_fields(answer) for answer in await mail.doh_query(client, _origin_name(address), "TXT")]
    rows = [row for row in rows if len(row) >= 3 and row[0]]
    if not rows:
        return {}
    row = max(rows, key=lambda row: int(row[1].rpartition("/")[2]) if row[1].rpartition("/")[2].isdigit() else 0)
    return {"asn": row[0].split()[0], "prefix": row[1], "country": row[2]}


async def _name_of(client: httpx.AsyncClient, asn: str) -> str:
    rows = [_fields(answer) for answer in await mail.doh_query(client, f"AS{asn}.asn.cymru.com", "TXT")]
    return next((_owner(row[4]) for row in rows if len(row) >= 5), "")


def _strings(value: object) -> list[str]:
    return [str(item) for item in value if isinstance(item, (str, int))] if isinstance(value, list) else []


async def _reverse(client: httpx.AsyncClient, address: str) -> list[str]:
    """The names reverse DNS gives ``address``."""
    pointer = ipaddress.ip_address(address).reverse_pointer
    return [name.rstrip(".").lower() for name in await mail.doh_query(client, pointer, "PTR") if name.rstrip(".")]


def _record(
    address: str, network: dict[str, str], owner: str, ptr: list[str], known: dict[str, Any] | None
) -> NetworkInfo:
    data = known or {}
    asn = f"AS{network['asn']}" if network.get("asn") else ""
    ports = sorted(int(port) for port in _strings(data.get("ports")) if port.isdigit())
    vulns = sorted(_strings(data.get("vulns")), reverse=True)
    parts = [
        " ".join(part for part in (asn, owner) if part),
        f"ports {', '.join(map(str, ports))}" if ports else "",
        f"{len(vulns)} CVE{'' if len(vulns) == 1 else 's'}" if vulns else "",
    ]
    return NetworkInfo(
        tool=TOOL, kind="network", target=address, ip=address,
        asn=asn, owner=owner, prefix=network.get("prefix", ""), country=network.get("country", ""),
        in_shodan=known is not None, ports=ports, vulns=vulns, cpes=_strings(data.get("cpes")),
        hostnames=_strings(data.get("hostnames")), tags=_strings(data.get("tags")), ptr=ptr,
        detail="; ".join(part for part in parts if part),
    )


async def scan(
    wanted: list[str], *, client: httpx.AsyncClient | None = None, progress: Callable[[int], None] | None = None
) -> tuple[list[NetworkInfo], list[str]]:
    """A record for each address either source knows something about, and what went wrong.

    A source that fails is not asked again: the other's answers are kept.
    """
    if client is None:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as own:
            return await scan(wanted, client=own, progress=progress)
    http = client
    notes: list[str] = []
    down: set[str] = set()
    names: dict[str, asyncio.Task[str]] = {}
    slots = asyncio.Semaphore(_PARALLEL)
    finished = 0
    if len(wanted) > LIMIT:
        notes.append(f"only the first {LIMIT} of {len(wanted)} addresses were looked up")

    def failed(source: str, exc: Exception) -> None:
        if source not in down:
            down.add(source)
            notes.append(f"{source} did not answer: {exc}")

    async def look_up(address: str) -> NetworkInfo | None:
        nonlocal finished
        async with slots:
            network: dict[str, str] = {}
            owner, known = "", None
            ptr: list[str] = []
            if "the network owner lookup" not in down:
                try:
                    network = await _network_of(http, address)
                    asn = network.get("asn", "")
                    if asn:
                        if asn not in names:
                            names[asn] = asyncio.ensure_future(_name_of(http, asn))
                        owner = await names[asn]
                    ptr = await _reverse(http, address)
                except mail.DnsError as exc:
                    failed("the network owner lookup", exc)
            if "Shodan InternetDB" not in down:
                try:
                    known = await internetdb(http, address)
                except LookupFailed as exc:
                    failed("Shodan InternetDB", exc)
        finished += 1
        if progress is not None:
            progress(finished)
        return _record(address, network, owner, ptr, known) if network or ptr or known is not None else None

    found = await asyncio.gather(*(look_up(address) for address in wanted[:LIMIT]))
    return [record for record in found if record is not None], notes
