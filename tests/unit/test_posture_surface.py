"""Hosts the scanned ones give away: certificates, CSP, pages, redirects, CNAMEs (offline)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cyberfw.core import steps
from cyberfw.core.events import Note, RunObserver
from cyberfw.pipeline.engine import Node, NodeResult, PipelineResult
from cyberfw.pipeline.schemas import ToolRecord, validate_record
from cyberfw.posture import surface
from cyberfw.report.diff import compare
from cyberfw.report.json_report import report_payload

pytestmark = pytest.mark.usefixtures("prints_nothing")


def _http(url: str, **fields: Any) -> ToolRecord:
    return validate_record("httpx", json.dumps({"url": url, "status_code": 200, **fields}), 1)


def _names(records: list[ToolRecord], seed: str = "example.com") -> dict[str, str]:
    return {host.host: host.source for host in surface.hosts(records, seed)}


def test_every_source_is_read() -> None:
    record = _http(
        "https://www.example.com",
        tls={"subject_cn": "www.example.com", "subject_an": ["www.example.com", "vpn.example.com"]},
        csp={"fqdn": ["static.example.com"]},
        body_fqdn=["api.example.com"],
        location="https://login.example.com/start",
        cname=["edge.example.com."],
    )
    assert _names([record]) == {
        "api.example.com": "page",
        "edge.example.com": "cname",
        "login.example.com": "redirect",
        "static.example.com": "csp",
        "vpn.example.com": "certificate",
    }


def test_only_unknown_hosts_under_the_seed_are_kept() -> None:
    known = validate_record("subfinder", json.dumps({"host": "API.example.com"}), 1)
    record = _http("https://example.com", body_fqdn=[
        "api.example.com",  # subfinder has it
        "example.com",  # the page's own host
        "cdn.example.net", "notexample.com",  # someone else's
        "*.dev.example.com", "", "bad name.example.com",  # not a host
    ])
    assert _names([known, record]) == {}


def test_a_name_seen_twice_is_one_host_with_both_sources() -> None:
    records = [
        _http("https://a.example.com", body_fqdn=["api.example.com"]),
        _http("https://b.example.com", tls={"subject_an": ["api.example.com"]}),
    ]
    (host,) = surface.hosts(records, "https://www.example.com/")
    assert (host.kind, host.tool, host.target) == ("host", "surface", "api.example.com")
    assert host.source == "page, certificate"
    assert host.seen_on == ["https://a.example.com", "https://b.example.com"]


def test_an_ip_seed_has_no_names_of_its_own() -> None:
    assert _names([_http("https://192.0.2.1", tls={"subject_an": ["a.example.com"]})], "192.0.2.1") == {}


@pytest.mark.parametrize("fields", [
    {"tls": {"subject_an": "x", "subject_cn": None}}, {"csp": "none"}, {"csp": {"fqdn": 5}},
    {"body_fqdn": {"a": 1}}, {"location": 7}, {"cname": None}, {"location": "https://[bad"}, {"location": "/login"},
])
def test_an_unexpected_shape_costs_nothing(fields: dict[str, Any]) -> None:
    record = _http("https://example.com", title="Home", **fields)
    assert record.target == "https://example.com"
    assert _names([record]) == {}


# -- as a step after the scan --------------------------------------------------------
class _Notes(RunObserver):
    def __init__(self) -> None:
        self.notes: list[Note] = []

    def on_note(self, note: Note) -> None:
        self.notes.append(note)


def _run(*bodies: list[str], ok: bool = True) -> tuple[PipelineResult, _Notes]:
    result = PipelineResult(
        nodes=[NodeResult(node=Node(tool="httpx", stage="live_http"), ok=ok)],
        records=[_http(f"https://h{i}.example.com", body_fqdn=body) for i, body in enumerate(bodies)],
    )
    seen = _Notes()
    steps.check_surface(result, "example.com", seen)
    return result, seen


def test_the_step_adds_the_hosts_and_says_so() -> None:
    result, seen = _run([f"n{i}.example.com" for i in range(7)])
    assert len([r for r in result.records if r.tool == "surface"]) == 7
    assert result.checks == ["surface"]
    (note,) = seen.notes
    assert note.level == "info" and "7 more host(s)" in note.text and note.text.endswith("and 2 more")


def test_a_failed_probe_does_not_vouch_for_the_check() -> None:
    result, _seen = _run(["api.example.com"], ok=False)
    assert result.checks == [] and result.records[-1].target == "api.example.com"


def test_a_new_name_is_news_and_a_vanished_one_is_not() -> None:
    quiet, linked = (report_payload(_run(body)[0]) for body in ([], ["api.example.com"]))
    assert [(c.label, c.subject) for c in compare(quiet, linked).changes] == [("new subdomain", "api.example.com")]
    assert compare(linked, quiet).changes == []


def test_scripts_archives_dns_and_other_certificates_name_hosts_too() -> None:
    def rec(tool: str, obj: dict[str, object]) -> ToolRecord:
        return validate_record(tool, json.dumps(obj), 1)

    page = "https://a.example.com/app.js"
    found = surface.hosts([
        rec("httpx", {"url": "https://a.example.com", "status_code": 200}),
        rec("katana", {"request": {"endpoint": "https://api.example.com/v1", "source": page}, "error": "out of scope"}),
        rec("urlfinder", {"url": "http://old.example.com/x", "sources": ["waybackarchive"]}),
        rec("dnsx", {"host": "a.example.com", "a": ["192.0.2.1"], "mx": ["mx.example.com"], "ns": ["ns.hoster.example"]}),
        rec("tlsx", {"host": "a.example.com", "port": "993", "subject_an": ["imap.example.com"]}),
    ], "example.com")

    assert {host.host: (host.source, host.seen_on) for host in found} == {
        "api.example.com": ("link", [page]),
        "old.example.com": ("web archive", ["http://old.example.com/x"]),
        "mx.example.com": ("dns", ["a.example.com"]),
        "imap.example.com": ("certificate", ["a.example.com:993"]),
    }
