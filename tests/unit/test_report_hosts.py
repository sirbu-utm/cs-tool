"""What the report knows about each host: records of all tools, folded by name."""

from __future__ import annotations

import json

from cyberfw.pipeline.schemas import (
    NetworkInfo,
    NmapResult,
    SurfaceHost,
    ToolRecord,
    TrufflehogResult,
    validate_record,
)
from cyberfw.report.hosts import Host, collect_hosts, printed


def _rec(tool: str, obj: dict[str, object], lineno: int = 1) -> ToolRecord:
    return validate_record(tool, json.dumps(obj), lineno)


def _by_name(*records: ToolRecord) -> dict[str, Host]:
    return {host.name: host for host in collect_hosts(records)}


def _ssh(host: str, ip: str, **fields: object) -> NmapResult:
    return NmapResult(tool="nmap", kind="service", target=f"{host}:22", host=host, ip=ip, port=22, service="ssh", **fields)


def test_a_host_gathers_what_every_tool_said_about_it() -> None:
    hosts = _by_name(
        _rec("subfinder", {"host": "a.example.com", "input": "example.com", "sources": ["crtsh", "anubis"]}),
        _rec("naabu", {"host": "a.example.com", "ip": "192.0.2.1", "port": 443, "tls": True}),
        _rec("rustscan", {"host": "a.example.com", "ports_list": "22,443"}),
        _rec("httpx", {"url": "https://a.example.com", "status_code": 200, "port": "443", "scheme": "https",
                       "a": ["192.0.2.1"], "aaaa": ["2001:db8::1"], "cname": ["a.hoster.example"],
                       "cdn_name": "cloudflare", "cdn_type": "waf"}),
        _ssh("a.example.com", "192.0.2.1", product="OpenSSH", version="8.9p1", extrainfo="Ubuntu Linux", ostype="Linux",
             cpe=["cpe:/a:openbsd:openssh:8.9p1"], scripts={"ssh-hostkey": "3072 SHA256:abc (RSA)"}),
        _rec("ffuf", {"url": "https://a.example.com/admin", "status": 301}),
        _rec("gowitness", {"url": "https://a.example.com", "file_name": "a.jpeg", "response_code": 200}),
        _rec("nuclei", {"template-id": "t", "matched-at": "https://a.example.com/x", "info": {"severity": "high"}}),
    )
    host = hosts["a.example.com"]

    assert list(hosts) == ["a.example.com"]
    assert host.found_by == ["crtsh", "anubis"]
    assert host.addresses == ["192.0.2.1", "2001:db8::1"]
    assert host.aliases == ["a.hoster.example"] and host.front == ["cloudflare (waf)"]
    assert (len(host.pages), len(host.paths), len(host.visits), len(host.findings)) == (1, 1, 1, 1)
    ssh, web = host.ports[22, "tcp"], host.ports[443, "tcp"]
    assert ssh.seen_by == ["rustscan", "nmap"] and ssh.product == "OpenSSH 8.9p1 (Ubuntu Linux)"
    assert ssh.system == "Linux" and ssh.scripts == {"ssh-hostkey": "3072 SHA256:abc (RSA)"}
    assert web.seen_by == ["naabu", "rustscan", "httpx"] and web.encrypted and not ssh.encrypted


def test_nmap_s_reverse_dns_name_does_not_make_a_second_host() -> None:
    """Scanned by address, a host is reported under its reverse DNS name."""
    port = _rec("naabu", {"host": "192.0.2.1", "ip": "192.0.2.1", "port": 22})
    site = _rec("httpx", {"url": "https://a.example.com", "status_code": 200, "host_ip": "192.0.2.2"})
    hosts = _by_name(
        port, site,
        _ssh("vps1.hoster.example", "192.0.2.1", ptr="vps1.hoster.example"),
        _ssh("vps2.hoster.example", "192.0.2.2", ptr="vps2.hoster.example"),
    )

    assert sorted(hosts) == ["192.0.2.1", "a.example.com"]
    assert hosts["192.0.2.1"].reverse_names == ["vps1.hoster.example"]
    assert hosts["a.example.com"].ports[22, "tcp"].service == "ssh"  # the only host at that address


def test_an_address_several_hosts_share_says_nothing_about_which_one_it_is() -> None:
    sites = [_rec("httpx", {"url": f"https://{name}.example.com", "status_code": 200, "host_ip": "192.0.2.1"}) for name in "ab"]
    hosts = _by_name(*sites, _ssh("vps1.hoster.example", "192.0.2.1"))

    assert "vps1.hoster.example" in hosts and not hosts["a.example.com"].ports


def test_a_service_is_told_of_every_name_that_has_the_port_open() -> None:
    """nmap looks at a port of an address once, under one of the names."""
    hosts = _by_name(
        _rec("naabu", {"host": "a.example.com", "ip": "192.0.2.1", "port": 22}),
        _rec("rustscan", {"host": "b.example.com", "ip": "192.0.2.1", "ports_list": "22"}),
        _rec("naabu", {"host": "c.example.com", "ip": "192.0.2.1", "port": 443}),
        _rec("naabu", {"host": "d.example.com", "ip": "192.0.2.9", "port": 22}),
        _ssh("a.example.com", "192.0.2.1", product="OpenSSH"),
    )

    assert [hosts[f"{name}.example.com"].ports[22, "tcp"].product for name in "abd"] == ["OpenSSH", "OpenSSH", ""]
    assert list(hosts["c.example.com"].ports) == [(443, "tcp")]
    assert hosts["b.example.com"].addresses == ["192.0.2.1"]


def test_a_name_nobody_looked_at_is_known_by_name_only() -> None:
    hosts = _by_name(
        _rec("subfinder", {"host": "old.example.com", "source": "crtsh"}),
        SurfaceHost(tool="surface", kind="host", target="api.example.com", host="api.example.com",
                    source="certificate, page", seen_on=["https://a.example.com"]),
        _rec("virustotal", {"target": "old.example.com", "vt_kind": "domain", "found": True, "harmless": 60}),
        _rec("naabu", {"host": "live.example.com", "port": 80}),
    )

    assert hosts["old.example.com"].name_only and hosts["api.example.com"].name_only
    assert hosts["api.example.com"].found_by == ["certificate", "page"]
    assert hosts["api.example.com"].seen_on == ["https://a.example.com"]
    assert not hosts["live.example.com"].name_only


def test_the_riskiest_host_comes_first_and_a_check_counts_once() -> None:
    def match(host: str, check: str, severity: str, lineno: int) -> ToolRecord:
        info = {"name": check, "severity": severity}
        return _rec("nuclei", {"template-id": check, "matched-at": f"https://{host}/{lineno}", "info": info}, lineno)

    hosts = collect_hosts([
        match("low.example.com", "headers", "low", 1),
        match("low.example.com", "headers", "low", 2),
        match("bad.example.com", "rce", "critical", 3),
    ])

    assert [host.name for host in hosts] == ["bad.example.com", "low.example.com"]
    assert hosts[1].severities == {"low": 1} and len(hosts[1].findings) == 2


def test_a_file_with_a_secret_is_not_a_host() -> None:
    assert collect_hosts([_rec("gitleaks", {"RuleID": "aws-key", "File": "src/config.py"})]) == []


def test_printed_reads_json_only() -> None:
    assert printed(_rec("httpx", {"url": "https://a", "favicon": "-123"}))["favicon"] == "-123"
    assert printed(ToolRecord(tool="rustscan", raw="192.0.2.1 -> [22]")) == {}
    assert printed(ToolRecord(tool="x", raw="{broken")) == {}


def _page(url: str) -> ToolRecord:
    return _rec("katana", {"request": {"endpoint": url}, "response": {"status_code": 200}})


def _key(where: str) -> TrufflehogResult:
    return TrufflehogResult(tool="trufflehog", kind="secret", target=where, file_path=where, rule_id="Github")


def test_a_name_that_resolves_is_more_than_a_name() -> None:
    hosts = _by_name(
        _rec("subfinder", {"host": "alive.example.com", "sources": ["crtsh"]}),
        _rec("subfinder", {"host": "gone.example.com", "sources": ["crtsh"]}),
        _rec("dnsx", {"host": "alive.example.com", "a": ["192.0.2.1"], "cname": ["edge.example.net"], "mx": ["mx.example.net"]}),
        _rec("urlfinder", {"url": "https://old.example.com/admin", "sources": ["waybackarchive"]}),
    )

    assert not hosts["alive.example.com"].name_only and hosts["alive.example.com"].aliases == ["edge.example.net"]
    assert hosts["gone.example.com"].name_only and hosts["gone.example.com"].listed
    old = hosts["old.example.com"]
    assert old.name_only and not old.listed and old.found_by == ["waybackarchive"] and len(old.archived) == 1


def test_a_key_in_a_served_file_belongs_to_the_host_and_one_on_disk_to_none() -> None:
    hosts = _by_name(_page("https://a.example.com/app.js"), _key("https://a.example.com/app.js"), _key("src/app.py"))

    assert list(hosts) == ["a.example.com"]
    assert len(hosts["a.example.com"].secrets) == 1 and len(hosts["a.example.com"].crawled) == 1


def test_a_leaked_key_outranks_a_medium_finding() -> None:
    medium = _rec("nuclei", {"template-id": "t", "matched-at": "https://a.example.com", "info": {"severity": "medium"}})

    assert [host.name for host in collect_hosts([medium, _key("https://b.example.com/x.js")])] == ["b.example.com", "a.example.com"]


def test_a_network_is_told_of_every_host_on_its_address() -> None:
    hosts = _by_name(
        _rec("dnsx", {"host": "a.example.com", "a": ["192.0.2.1"]}),
        _rec("dnsx", {"host": "b.example.com", "a": ["192.0.2.1", "192.0.2.9"]}),
        NetworkInfo(tool="network", kind="network", target="192.0.2.1", ip="192.0.2.1", owner="Example Net"),
    )

    assert sorted(hosts) == ["a.example.com", "b.example.com"]  # the address is no host of its own
    assert all([network.owner for network in host.networks] == ["Example Net"] for host in hosts.values())


_VULNERS = """
  vsftpd 2.3.4:
    \tPACKETSTORM:162145\t10.0\thttps://vulners.com/packetstorm/PACKETSTORM:162145\t*EXPLOIT*
    \tCVE-2011-2523\t9.8\thttps://vulners.com/cve/CVE-2011-2523
    \tCVE-2021-30047\t7.5\thttps://vulners.com/cve/CVE-2021-30047\t*EXPLOIT*
"""


def test_the_cves_nmap_lists_for_a_version_are_read_out() -> None:
    (host,) = collect_hosts([_ssh("a.example.com", "192.0.2.1", scripts={"vulners": _VULNERS})])

    assert host.ports[22, "tcp"].cves == [("CVE-2011-2523", 9.8, False), ("CVE-2021-30047", 7.5, True)]


def test_an_old_address_that_answers_is_kept_apart_from_the_site() -> None:
    def old(path: str, status: int) -> ToolRecord:
        return _rec("httpx", {"url": f"https://a.example.com/{path}", "status_code": status, "archived": True})

    (host,) = collect_hosts([
        _rec("httpx", {"url": "https://a.example.com", "status_code": 200}), old("admin.php", 200), old("x", 404), old("y", 403),
    ])

    assert len(host.pages) == 1
    assert [page.target for page in host.recovered] == ["https://a.example.com/admin.php", "https://a.example.com/y"]


def test_what_pages_mention_belongs_to_their_host() -> None:
    def said(url: str, **more: object) -> ToolRecord:
        return _rec("katana", {"request": {"endpoint": url, "source": "https://a.example.com/", **more}, "error": "out of scope"})

    (host,) = collect_hosts([
        said("https://social.example.net/us"), said("https://a.example.com/", custom_fields={"email": ["info@example.com"]}),
    ])

    assert list(host.links) == ["social.example.net"] and host.emails == ["info@example.com"]
    assert host.name_only  # being mentioned is not answering
