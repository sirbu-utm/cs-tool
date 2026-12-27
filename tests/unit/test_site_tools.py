"""katana, dnsx, urlfinder, tlsx and trufflehog: their commands, what they take from other
stages, and what is made of their output. The output is what the real tools print."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cyberfw.exceptions import ParseError
from cyberfw.pipeline.schemas import (
    DnsxResult,
    KatanaResult,
    RustscanResult,
    TlsxResult,
    TrufflehogResult,
    validate_record,
)
from cyberfw.plugin import BaseTool, ScanControls, ToolContext, ToolRecord, ToolSpec
from cyberfw.tools import adapter_for, leads, urlfinder
from cyberfw.tools.leads import APPLICATIONS_PER_SITE, applications


def _tool(name: str, **flags: str) -> BaseTool:
    return adapter_for(ToolSpec(name=name, repo=f"org/{name}", interactive_input=flags), Path(name))


def _page(url: str, *, status: int = 200, kind: str = "text/html", tech: tuple[str, ...] = (), **request: object) -> str:
    return json.dumps({
        "timestamp": "2026-12-27T01:43:57+02:00",
        "request": {"method": "GET", "endpoint": url, **request},
        "response": {
            "status_code": status, "headers": {"Content-Type": f"{kind}; charset=utf-8", "Server": "nginx"},
            "content_length": 400, "technologies": list(tech),
            "forms": [{"method": "POST", "action": "https://a.example.com/login", "parameters": ["user", "pass"]}],
            "stored_response_path": r"C:\Users\someone\Temp\cyberfw-x\pages\a.example.com\0f.txt",
        },
    })


def _crawled(url: str, **options: object) -> KatanaResult:
    record = validate_record("katana", _page(url, **options), 1)  # type: ignore[arg-type]
    assert isinstance(record, KatanaResult)
    return record


def _live(url: str, *tech: str) -> ToolRecord:
    return validate_record("httpx", json.dumps({"url": url, "status_code": 200, "tech": list(tech)}), 1)


# -- katana -----------------------------------------------------------------------
class TestKatana:
    def test_it_stays_on_the_host_and_fills_in_no_form(self) -> None:
        cmd = _tool("katana").build_cmd(ToolContext(target="https://a.example.com"))

        assert cmd[cmd.index("-field-scope") + 1] == "fqdn"
        assert cmd[-2:] == ["-u", "https://a.example.com"]
        assert "-js-crawl" in cmd and "-form-extraction" in cmd
        assert "-automatic-form-fill" not in cmd and "-headless" not in cmd
        # Without it an API whose every address answers "unauthorized" is listed as one address.
        assert "-disable-unique-filter" in cmd

    def test_the_run_s_rate_limit_overrides_the_registry_s(self) -> None:
        tool = _tool("katana", **{"-rate-limit": "50"})

        cmd = tool.build_cmd(ToolContext(target="a.example.com", controls=ScanControls(rate_limit=5)))

        assert [cmd[i + 1] for i, part in enumerate(cmd) if part == "-rate-limit"] == ["50", "5"]  # the last one counts

    def test_it_saves_the_pages_only_for_a_stage_that_may_read_them(self, tmp_path: Path) -> None:
        tool = _tool("katana")

        with_run = tool.build_cmd(ToolContext(target="https://a.example.com", work_dir=tmp_path))
        alone = tool.build_cmd(ToolContext(target="https://a.example.com"))

        assert with_run[with_run.index("-store-response-dir") + 1] == str(tmp_path / "pages")
        assert "-store-response" not in alone

    def test_a_bare_host_is_a_site(self) -> None:
        assert _tool("katana").prepare_inputs(["a.example.com", "http://b.example.com"]) == [
            "https://a.example.com", "http://b.example.com",
        ]

    def test_a_record_is_a_page_with_its_forms_and_where_it_was_found(self) -> None:
        page = _crawled(
            "https://a.example.com/api/v1", kind="application/json", tag="js", attribute="regex",
            source="https://a.example.com/app.js",
        )

        assert (page.kind, page.target, page.status_code) == ("page", "https://a.example.com/api/v1", 200)
        assert (page.content_type, page.found_in, page.source) == (
            "application/json", "js regex", "https://a.example.com/app.js",
        )
        assert page.forms[0]["parameters"] == ["user", "pass"]

    def test_where_the_page_was_saved_never_reaches_a_report(self) -> None:
        page = _crawled("https://a.example.com/")

        assert page.stored.endswith("0f.txt")
        assert "someone" not in page.raw and "someone" not in json.dumps(page.as_dict())

    def test_an_address_that_did_not_answer_is_no_page(self) -> None:
        line = json.dumps({"request": {"method": "GET", "endpoint": "https://a.example.com/x"}, "error": "refused"})

        assert _tool("katana").parse_line(line, 1) is None

    def test_what_a_site_mentions_is_kept_once_and_never_becomes_a_target(self) -> None:
        def said(page: str, url: str, **more: object) -> str:
            return json.dumps({"request": {"method": "GET", "endpoint": url, "source": page, **more}, "error": "out of scope"})

        tool, home, about = _tool("katana"), "https://a.example.com/", "https://a.example.com/about"
        printed = [
            said(home, "https://api.example.com/v2"), said(about, "https://api.example.com/v3"),
            said("", home, custom_fields={"email": ["info@example.com", "logo@2x.png"]}),
            said("", about, custom_fields={"email": ["info@example.com"]}),
        ]

        kept = [record for n, line in enumerate(printed) if isinstance(record := tool.parse_line(line, n), KatanaResult)]

        assert [(r.kind, r.target, r.url, r.emails) for r in kept] == [
            ("link", home, "https://api.example.com/v2", []), ("contact", home, home, ["info@example.com"]),
        ]
        assert _tool("nuclei").inputs_from([_live(home), *kept]) == [home]

    @pytest.mark.parametrize("line", ["", "[]", "{}", '{"request": 1}', "not json"])
    def test_a_line_that_is_not_katana_s_is_a_parse_error(self, line: str) -> None:
        with pytest.raises(ParseError):
            _tool("katana").parse_line(line, 1)


# -- what nuclei takes from a crawl --------------------------------------------------
class TestApplications:
    def test_a_directory_that_runs_something_else_is_an_application(self) -> None:
        records = [
            _live("https://a.example.com/", "Nginx:1.18.0"),
            _crawled("https://a.example.com/", tech=("Nginx:1.18.0",)),
            _crawled("https://a.example.com/blog/", tech=("Nginx:1.18.0", "WordPress:5.8.1")),
            _crawled("https://a.example.com/blog/post/", tech=("WordPress:5.8.1",)),
            _crawled("https://a.example.com/news/today", tech=("Nginx:1.20.0",)),  # another version is not another app
        ]

        assert _tool("nuclei").inputs_from(records) == ["https://a.example.com/", "https://a.example.com/blog/"]

    def test_an_api_is_an_application_and_a_json_file_is_not(self) -> None:
        records = [
            _crawled("https://a.example.com/api/v1/users", kind="application/json"),
            _crawled("https://a.example.com/static/manifest.json", kind="application/json"),
            _crawled("https://a.example.com/old/x", kind="application/json", status=404),
        ]

        assert applications(records) == ["https://a.example.com/api/"]

    def test_a_site_gets_only_so_many(self) -> None:
        records = [_crawled(f"https://a.example.com/app{n}/", tech=("PHP",)) for n in range(20)]
        records.append(_crawled("https://b.example.com:8443/shop/", tech=("Magento",)))

        found = applications(records)

        assert len(found) == APPLICATIONS_PER_SITE + 1
        assert found[-1] == "https://b.example.com:8443/shop/"

    def test_an_address_nuclei_gave_up_on_is_named_once(self) -> None:
        tool = _tool("nuclei")

        assert "-silent" not in tool.build_cmd(ToolContext(target="https://a.example.com"))  # it would hide the lines below
        for reason in ("permanently: port closed", "100 times", "100 times"):
            tool.read_stderr(f"[INF] Skipped a.example.com:443 from target list as found unresponsive {reason}")
        tool.read_stderr("[INF] Scan completed in 35.4s. 35 matches found.")

        assert tool.notes == ["gave up on a.example.com:443, which stopped answering: its checks are incomplete"]

    def test_a_port_with_no_site_on_it_is_scanned_too(self) -> None:
        def port(number: int) -> ToolRecord:
            return validate_record("naabu", json.dumps({"host": "a.example.com", "ip": "192.0.2.1", "port": number}), 1)

        records = [_live("https://a.example.com"), _live("http://a.example.com:8080"), port(443), port(8080), port(21)]

        assert _tool("nuclei").inputs_from(records) == [
            "https://a.example.com", "http://a.example.com:8080", "a.example.com:21",
        ]

    def test_an_old_page_is_not_a_site_but_may_show_an_application(self) -> None:
        old = _live("https://a.example.com/oldshop/index.php", "Magento")
        old.archived = True  # type: ignore[attr-defined]
        old.content_type = "text/html"  # type: ignore[attr-defined]

        assert _tool("nuclei").inputs_from([_live("https://a.example.com/"), old]) == [
            "https://a.example.com/", "https://a.example.com/oldshop/",
        ]

    def test_a_crawl_alone_still_gives_the_sites(self) -> None:
        records: list[ToolRecord] = [_crawled("https://a.example.com/x/y"), _crawled("https://a.example.com/z")]

        assert set(_tool("nuclei").inputs_from(records)) == {"https://a.example.com"}


# -- what httpx is led to -----------------------------------------------------------
def _remembered(*urls: str) -> list[ToolRecord]:
    return [validate_record("urlfinder", _old(url), n) for n, url in enumerate(urls)]


class TestLeads:
    def test_the_first_look_takes_the_names_as_they_are(self) -> None:
        names = [validate_record("subfinder", json.dumps({"host": h}), 1) for h in ("a.example.com", "b.example.com")]

        assert _tool("httpx").inputs_from(names, "example.com") == ["a.example.com", "b.example.com"]
        assert _tool("httpx").inputs_from(_remembered("https://a.example.com/x"), "example.com") == ["https://a.example.com/x"]

    def test_hosts_of_the_domain_that_nobody_listed_are_tried(self) -> None:
        site = validate_record("httpx", json.dumps({
            "url": "https://a.example.com", "status_code": 200, "tls": {"subject_an": ["a.example.com", "cert.example.com"]},
        }), 1)
        link = validate_record("katana", json.dumps({
            "request": {"endpoint": "https://api.example.com/v2", "source": "https://a.example.com/app.js"},
            "error": "out of scope",
        }), 1)
        elsewhere = validate_record("katana", json.dumps({
            "request": {"endpoint": "https://social.example.net/x", "source": "https://a.example.com/"}, "error": "out of scope",
        }), 1)
        mail = validate_record("dnsx", '{"host":"a.example.com","a":["192.0.2.1"],"mx":["mail.example.com"]}', 1)
        records = [site, link, elsewhere, mail, *_remembered("http://old.example.com/", "https://a.example.com/")]

        assert _tool("httpx").inputs_from(records, "example.com") == [
            "api.example.com", "cert.example.com", "mail.example.com", "old.example.com",
        ]

    def test_old_addresses_of_live_hosts_come_the_most_promising_first(self) -> None:
        records = [
            _live("https://a.example.com"), _crawled("https://a.example.com/shop/item7"),
            *_remembered(
                "https://a.example.com/news/today", "https://a.example.com/shop/item1", "https://a.example.com/admin/index.php?id=1",
                "https://a.example.com/admin/index.php?id=2", "https://a.example.com/backup.sql", "https://gone.example.com/x",
            ),
        ]

        assert leads.old_addresses(records) == [
            "https://a.example.com/backup.sql", "https://a.example.com/admin/index.php?id=1", "https://a.example.com/news/today",
        ]

    def test_a_host_and_a_run_get_only_so_many(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(leads, "OLD_PER_HOST", 3)
        monkeypatch.setattr(leads, "OLD_LIMIT", 5)
        words = ("one", "two", "three", "four", "five")
        urls = [f"https://{host}.example.com/{word}" for host in "ab" for word in words]

        found = leads.old_addresses([_live("https://a.example.com"), _live("https://b.example.com"), *_remembered(*urls)])

        assert len(found) == 5 and sum(url.startswith("https://a.") for url in found) == 3

    def test_what_comes_back_is_told_from_a_site(self) -> None:
        tool = _tool("httpx")
        tool.inputs_from([_live("https://a.example.com"), *_remembered("https://a.example.com/old.php")], "example.com")

        old = tool.parse_line('{"url":"https://a.example.com/old.php","input":"https://a.example.com/old.php","status_code":200}', 1)
        new = tool.parse_line('{"url":"https://b.example.com","input":"b.example.com","status_code":200}', 2)

        assert old is not None and new is not None
        assert (old.as_dict()["archived"], new.as_dict()["archived"]) == (True, False)
        assert _tool("gowitness").inputs_from([old, new]) == ["https://b.example.com"]


# -- dnsx -----------------------------------------------------------------------------
class TestDnsx:
    def test_it_asks_for_every_kind_of_record_by_name(self) -> None:
        tool = _tool("dnsx")

        assert tool.prepare_inputs(["https://a.example.com:8443/x", "b.example.com"]) == ["a.example.com", "b.example.com"]
        cmd = tool.build_cmd(ToolContext(target="https://a.example.com/x"))
        assert cmd[-2:] == ["-l", "a.example.com"]
        assert {"-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-caa"} <= set(cmd)

    def test_a_record_holds_the_answers(self) -> None:
        line = (
            '{"host":"www.example.com","ttl":300,"a":["192.0.2.1"],"aaaa":["2001:db8::1"],"cname":["edge.example.net"],'
            '"mx":[""],"txt":["v=spf1 -all"],"status_code":"NOERROR"}'
        )

        record = validate_record("dnsx", line, 1)

        assert isinstance(record, DnsxResult)
        assert (record.kind, record.target) == ("dns", "www.example.com")
        assert record.detail == "edge.example.net, 192.0.2.1, 2001:db8::1"
        assert record.mx == []  # example.com's "null MX" is an empty name

    def test_an_empty_answer_is_no_record(self) -> None:
        assert _tool("dnsx").parse_line('{"host":"gone.example.com","status_code":"NXDOMAIN"}', 1) is None


# -- urlfinder --------------------------------------------------------------------------
def _old(url: str) -> str:
    return json.dumps({"url": url, "input": "example.com", "sources": ["waybackarchive"]})


class TestUrlfinder:
    def test_it_keeps_the_domain_s_own_pages(self) -> None:
        tool = _tool("urlfinder")
        tool.build_cmd(ToolContext(target="https://shop.example.com/"))

        kept = [
            url
            for url in (
                "https://shop.example.com/admin.php?x=1", "https://old.shop.example.com/", "https://www.example.com/",
                "https://shop.example.com/logo.PNG", "https://notshop.example.com/", "http://[broken/",
                "https://shop.example.com/app.js",
            )
            if tool.parse_line(_old(url), 1) is not None
        ]

        assert kept == [
            "https://shop.example.com/admin.php?x=1", "https://old.shop.example.com/", "https://shop.example.com/app.js",
        ]

    def test_a_long_list_is_cut_and_says_so_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(urlfinder, "LIMIT", 3)
        tool = _tool("urlfinder")

        kept = [record for n in range(9) if (record := tool.parse_line(_old(f"https://example.com/{n}"), n)) is not None]

        assert [(r.kind, r.target) for r in kept][-1] == ("archive", "https://example.com/2") and len(kept) == 3
        assert tool.notes == ["only the first 3 addresses were kept"]

    def test_an_archive_that_did_not_answer_is_noted(self) -> None:
        tool = _tool("urlfinder")

        tool.read_stderr("[\x1b[34mINF\x1b[0m] Enumerating urls for example.com")
        tool.read_stderr("[\x1b[33mWRN\x1b[0m] Could not run source waybackarchive: unexpected status code 503 received from http://x")
        tool.read_stderr("[WRN] Could not run source commoncrawl: Get \"http://y\": context deadline exceeded (Client.Timeout)")
        tool._tries = urlfinder.TRIES  # type: ignore[attr-defined]

        assert tool.follow_up() is None
        assert tool.notes == [
            "waybackarchive did not answer (status 503), so its addresses are missing",
            "commoncrawl did not answer (timed out), so its addresses are missing",
        ]
        assert "-v" in tool.build_cmd(ToolContext(target="example.com"))  # without it those lines are not printed

    def test_an_archive_that_did_not_answer_is_asked_again(self) -> None:
        tool = _tool("urlfinder")
        first = tool.build_cmd(ToolContext(target="example.com"))
        assert tool.follow_up() is None  # all answered

        for _ in range(urlfinder.TRIES - 1):
            tool.read_stderr("[WRN] Could not run source waybackarchive: unexpected status code 503")
            assert tool.follow_up() == [*first, "-sources", "waybackarchive"]

        assert tool.follow_up() is None and tool.notes == []  # it answered in the end


# -- names and open ports ------------------------------------------------------------------
def _open(host: str, port: int, ip: str = "192.0.2.1") -> ToolRecord:
    return validate_record("naabu", json.dumps({"host": host, "ip": ip, "port": port}), 1)


class TestOpenPorts:
    @pytest.mark.parametrize(
        ("seed", "port", "asked"),
        [
            ("a.example.com", 443, ["a.example.com:443"]),
            ("https://A.example.com/", 443, ["a.example.com:443"]),
            ("a.example.com", 80, ["a.example.com:80"]),
            ("a.example.com", 8443, ["a.example.com", "a.example.com:8443"]),
            ("https://a.example.com/app", 443, ["https://a.example.com/app", "a.example.com:443"]),
        ],
    )
    def test_a_site_is_asked_for_by_name_or_by_port_but_not_twice(self, seed: str, port: int, asked: list[str]) -> None:
        records = [ToolRecord(tool="seed", kind="host", target=seed), _open("a.example.com", port)]

        assert _tool("httpx").inputs_from(records) == asked

    def test_a_port_two_names_share_is_looked_at_once(self) -> None:
        records = [
            _open("a.example.com", 22), _open("b.example.com", 22), _open("b.example.com", 25),
            _open("c.example.com", 22, ip="192.0.2.2"), _live("https://d.example.com"),
        ]
        once = ["a.example.com:22", "b.example.com:25", "c.example.com:22", "https://d.example.com"]

        assert _tool("nmap").inputs_from(records) == once
        assert _tool("nuclei").inputs_from(records) == once

    def test_an_address_crawled_on_its_own_port_is_not_an_old_one(self) -> None:
        archived = [validate_record("urlfinder", json.dumps({"url": f"https://a.example.com/{page}"}), 1) for page in ("x", "y")]
        records = [_live("https://a.example.com:443"), _crawled("https://a.example.com:443/x"), *archived]

        assert leads.old_addresses(records) == ["https://a.example.com/y"]


# -- tlsx -------------------------------------------------------------------------------
_TLS = json.dumps({
    "host": "a.example.com", "ip": "192.0.2.1", "port": "8443", "tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256",
    "not_after": "2027-01-04T23:38:43Z", "subject_cn": "a.example.com", "issuer_cn": "R11",
    "version_enum": ["tls13", "tls10", "tls12"],
    "cipher_enum": [
        {"version": "tls13", "ciphers": {}},
        {"version": "tls12", "ciphers": {"secure": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"], "insecure": ["TLS_RSA_WITH_RC4_128_SHA"]}},
        {"version": "tls10", "ciphers": {"weak": ["TLS_RSA_WITH_AES_128_CBC_SHA"]}},
    ],
})


class TestTlsx:
    def test_it_takes_https_sites_and_every_open_port(self) -> None:
        tool = _tool("tlsx")
        records: list[ToolRecord] = [
            _live("https://a.example.com/login"),
            _live("http://b.example.com"),
            validate_record("naabu", '{"host":"c.example.com","ip":"192.0.2.3","port":993}', 1),
            RustscanResult(tool="rustscan", kind="scan", target="192.0.2.4", host="192.0.2.4", ports_list="22, 443"),
            _live("https://[2001:db8::1]:8443/"),
        ]

        assert tool.prepare_inputs(tool.inputs_from(records)) == [
            "a.example.com:443", "c.example.com:993", "192.0.2.4:22", "192.0.2.4:443", "[2001:db8::1]:8443",
        ]

    def test_a_record_lists_versions_and_ciphers(self) -> None:
        record = validate_record("tlsx", _TLS, 1)

        assert isinstance(record, TlsxResult)
        assert (record.kind, record.target, record.versions) == ("tls", "a.example.com:8443", ["tls10", "tls12", "tls13"])
        assert record.ciphers["tls12"]["insecure"] == ["TLS_RSA_WITH_RC4_128_SHA"]
        assert "tls13" not in record.ciphers

    @pytest.mark.parametrize("extra", ['"cipher_enum": 3', '"cipher_enum": [1, {"version": null}]', '"version_enum": null'])
    def test_an_unexpected_shape_costs_the_field_not_the_record(self, extra: str) -> None:
        record = validate_record("tlsx", '{"host":"a.example.com","port":"443",' + extra + "}", 1)

        assert record.target == "a.example.com:443"


# -- trufflehog ---------------------------------------------------------------------------
_SAVED = (
    "https://a.example.com/app.js\n\n\nGET /app.js HTTP/1.1\nHost: a.example.com\nCookie: s=request\n\n\n\n"
    "HTTP/1.1 200 OK\nSet-Cookie: s=session\nContent-Type: application/javascript\n\nconst a = 1;\nconst key = 'KEY';\n"
)


def _leak(file: Path, line: int, secret: str = "ghp_live", **extra: object) -> str:
    return json.dumps({
        "SourceMetadata": {"Data": {"Filesystem": {"file": str(file), "line": line}}},
        "DetectorName": "Github", "DetectorDescription": "GitHub is a platform. Tokens open it.", "DecoderName": "PLAIN",
        "Verified": False, "Raw": secret, "RawV2": f"{secret}:v2", "Redacted": "", "SecretParts": {"key": secret},
        "ExtraData": {"token_type": "PAT"}, **extra,
    })


class TestTrufflehog:
    def test_it_never_tries_a_key(self, tmp_path: Path) -> None:
        cmd = _tool("trufflehog").build_cmd(ToolContext(target=str(tmp_path)))

        assert "--no-verification" in cmd and "--no-update" in cmd
        assert cmd[-1] == str(tmp_path)

    def test_a_url_is_not_a_target(self) -> None:
        with pytest.raises(ValueError, match="file or directory"):
            type(_tool("trufflehog")).validate_target("https://a.example.com")

    def test_it_reads_the_directory_katana_saved_into(self, tmp_path: Path) -> None:
        def saved(site: str) -> KatanaResult:
            return _crawled(f"https://{site}/").model_copy(update={"stored": str(tmp_path / "pages" / site / "0f.txt")})

        tool = _tool("trufflehog")

        assert tool.inputs_from([saved("a.example.com"), saved("b.example.com")]) == [str(tmp_path / "pages")]
        assert tool.inputs_from([saved("a.example.com")]) == [str(tmp_path / "pages" / "a.example.com")]
        assert tool.inputs_from([_live("https://a.example.com")]) == []

    def test_a_finding_names_the_address_and_the_line_on_the_site(self, tmp_path: Path) -> None:
        file = tmp_path / "0f.txt"
        file.write_text(_SAVED, encoding="utf-8")

        (record,) = _tool("trufflehog").parse_output("\n".join([_leak(file, 15), _leak(file, 15, DecoderName="BASE64")]))

        assert isinstance(record, TrufflehogResult)
        assert (record.kind, record.target, record.line) == ("secret", "https://a.example.com/app.js", "2")
        assert (record.rule_id, record.verified, record.facts) == ("Github", False, {"token_type": "PAT"})
        assert str(tmp_path.name) not in record.raw

    @pytest.mark.parametrize("line", [6, 11], ids=["the request", "a response header"])
    def test_a_session_cookie_is_not_a_leaked_key(self, tmp_path: Path, line: int) -> None:
        file = tmp_path / "0f.txt"
        file.write_text(_SAVED, encoding="utf-8")

        assert _tool("trufflehog").parse_output(_leak(file, line)) == []

    def test_a_file_of_the_user_s_own_is_named_as_it_is(self, tmp_path: Path) -> None:
        file = tmp_path / "config.py"
        file.write_text("KEY = 'ghp_live'\n", encoding="utf-8")

        (record,) = _tool("trufflehog").parse_output(_leak(file, 1))

        assert (record.target, getattr(record, "line", "")) == (str(file), "1")

    def test_the_key_is_hidden_wherever_trufflehog_puts_it(self, tmp_path: Path) -> None:
        tool = _tool("trufflehog")
        line = _leak(tmp_path / "x", 1, Somewhere={"new": "ghp_live"})

        assert "ghp_live" not in tool.clean_line(line)
        (record,) = tool.parse_output(line)
        assert "ghp_live" not in json.dumps(record.as_dict()) and getattr(record, "secret", "") == "REDACTED"

    def test_what_trufflehog_itself_calls_redacted_is_shown(self, tmp_path: Path) -> None:
        (record,) = _tool("trufflehog").parse_output(_leak(tmp_path / "x", 1, Redacted="AKIAEXAMPLE"))

        assert getattr(record, "secret", "") == "AKIAEXAMPLE"

    def test_the_key_is_kept_when_asked_for(self, tmp_path: Path) -> None:
        tool = _tool("trufflehog")
        tool.redact_secrets = False

        (record,) = tool.parse_output(_leak(tmp_path / "x", 1))

        assert getattr(record, "secret", "") == "ghp_live"

    def test_its_log_is_not_a_finding(self) -> None:
        assert _tool("trufflehog").parse_output('{"level":"info-0","msg":"finished scanning"}\nnot json\n') == []


