"""Who owns each address and what Shodan knows about it (offline: fake resolver and InternetDB)."""

from __future__ import annotations

import json
from collections.abc import Callable

import anyio
import httpx
import pytest

from cyberfw.pipeline.schemas import NetworkInfo, NmapResult, ToolRecord, validate_record
from cyberfw.posture import mail, network

_DNS = {
    "4.3.2.8.origin.asn.cymru.com": [
        '"24940 | 8.0.0.0/8 | DE | ripencc | 2010-01-01"', '"24940 213230 | 8.2.3.0/24 | DE | ripencc | 2018-01-01"',
    ],
    "4.3.2.8.in-addr.arpa": ["static.8-2-3-4.clients.example.net."],
    "AS24940.asn.cymru.com": ['"24940 | DE | ripencc | 2002-06-03 | HETZNER-AS - Hetzner Online GmbH, DE"'],
}
_SHODAN = {"8.2.3.4": {"ip": "8.2.3.4", "ports": [443, 22], "vulns": ["CVE-2019-1", "CVE-2023-2"], "tags": ["cloud"],
                       "cpes": ["cpe:/a:nginx:nginx"], "hostnames": ["a.example.com"]}}


def _rec(tool: str, obj: dict[str, object]) -> ToolRecord:
    return validate_record(tool, json.dumps(obj), 1)


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Both sources up; returns what each was asked, in order."""
    log: list[str] = []

    async def resolve(client: object, name: str, rtype: str) -> list[str]:
        log.append(name)
        return _DNS.get(name, [])

    async def shodan(client: object, address: str) -> dict[str, object] | None:
        log.append(address)
        return _SHODAN.get(address)

    monkeypatch.setattr(mail, "doh_query", resolve)
    monkeypatch.setattr(network, "internetdb", shodan)
    return log


def _scan(addresses: list[str]) -> tuple[list[NetworkInfo], list[str]]:
    return anyio.run(network.scan, addresses)


def test_only_public_addresses_are_collected_each_once() -> None:
    records = [
        _rec("dnsx", {"host": "a.example.com", "a": ["8.2.3.4", "10.0.0.1"], "aaaa": ["2606:4700::1", "::1"]}),
        _rec("httpx", {"url": "https://a.example.com", "status_code": 200, "host_ip": "8.2.3.4", "a": ["8.2.3.5"]}),
        _rec("naabu", {"ip": "192.168.1.5", "port": 22}),
        NmapResult(tool="nmap", kind="service", target="9.9.9.9:22", host="9.9.9.9", port=22),
        _rec("katana", {"request": {"endpoint": "http://8.8.8.8/linked"}, "response": {"status_code": 200}}),
        _rec("httpx", {"url": "http://127.0.0.1:8080", "status_code": 200, "host_ip": "127.0.0.1"}),
    ]

    assert network.addresses(records) == ["8.2.3.4", "2606:4700::1", "8.2.3.5", "9.9.9.9"]


def test_an_address_gets_its_owner_and_what_shodan_saw(asked: list[str]) -> None:
    (record,), notes = _scan(["8.2.3.4"])

    assert notes == []
    assert (record.kind, record.tool, record.target) == ("network", "network", "8.2.3.4")
    assert (record.asn, record.owner, record.prefix, record.country) == ("AS24940", "Hetzner Online GmbH", "8.2.3.0/24", "DE")
    assert record.in_shodan and record.ports == [22, 443] and record.vulns == ["CVE-2023-2", "CVE-2019-1"]
    assert record.ptr == ["static.8-2-3-4.clients.example.net"]
    assert record.detail == "AS24940 Hetzner Online GmbH; ports 22, 443; 2 CVEs"


def test_an_address_nobody_knows_leaves_no_record_and_an_owner_is_asked_once(
    asked: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(_DNS, "5.3.2.8.origin.asn.cymru.com", ['"24940 | 8.2.3.0/24 | DE | ripencc | 2018-01-01"'])

    records, _ = _scan(["8.2.3.4", "8.2.3.5", "9.9.9.9"])

    assert [record.target for record in records] == ["8.2.3.4", "8.2.3.5"]
    assert not records[1].in_shodan and records[1].owner == "Hetzner Online GmbH"
    assert asked.count("AS24940.asn.cymru.com") == 1


def test_an_ipv6_address_is_asked_about_digit_by_digit(asked: list[str]) -> None:
    _scan(["2606:4700::1"])

    assert asked[0] == "1." + "0." * 23 + "0.0.7.4.6.0.6.2.origin6.asn.cymru.com"


@pytest.mark.parametrize(
    ("description", "owner"),
    [("AMAZON-02 - Amazon.com, Inc., US", "Amazon.com, Inc."), ("OVH, FR", "OVH"), ("Some Net", "Some Net")],
)
def test_the_owner_s_name_is_read_out_of_the_description(description: str, owner: str) -> None:
    assert network._owner(description) == owner


def test_a_source_that_is_down_is_said_once_and_the_other_still_counts(
    asked: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def down(*_a: object) -> None:
        asked.append("shodan")
        raise network.LookupFailed("status 429")

    monkeypatch.setattr(network, "internetdb", down)
    monkeypatch.setattr(network, "_PARALLEL", 1)

    records, notes = _scan(["8.2.3.4", "8.2.3.5", "8.2.3.6"])

    assert [record.owner for record in records] == ["Hetzner Online GmbH"]
    assert notes == ["Shodan InternetDB did not answer: status 429"] and asked.count("shodan") == 1


def test_a_long_list_is_cut_and_says_so(asked: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "LIMIT", 1)

    records, notes = _scan(["8.2.3.4", "8.2.3.5"])

    assert len(records) == 1 and notes == ["only the first 1 of 2 addresses were looked up"]


#: The function itself: conftest puts a stand-in in its place for every test.
_INTERNETDB = network.internetdb


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (httpx.Response(200, json={"ports": [80]}), {"ports": [80]}),
        (httpx.Response(404, json={"detail": "No information available"}), None),
        (httpx.Response(200, json=["odd"]), {}),
    ],
)
def test_internetdb_s_answers(answer: httpx.Response, expected: object) -> None:
    assert anyio.run(_ask, lambda request: answer) == expected


@pytest.mark.parametrize("answer", [httpx.Response(429), httpx.Response(200, text="<html>")])
def test_internetdb_not_answering_is_a_failed_lookup(answer: httpx.Response) -> None:
    with pytest.raises(network.LookupFailed):
        anyio.run(_ask, lambda request: answer)


async def _ask(handler: Callable[[httpx.Request], httpx.Response]) -> object:
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        return await _INTERNETDB(client, "8.2.3.4")
