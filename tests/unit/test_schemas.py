"""Unit tests for JSONL record schemas and dispatch."""

from __future__ import annotations

import json

import pytest

from cyberfw.exceptions import ParseError
from cyberfw.pipeline.schemas import (
    FfufResult,
    GitleaksResult,
    GowitnessResult,
    HttpxResult,
    NaabuResult,
    NucleiResult,
    SubfinderResult,
    validate_record,
)


def _line(obj: dict[str, object]) -> str:
    return json.dumps(obj)


class TestValidation:
    def test_subfinder(self) -> None:
        rec = validate_record("subfinder", _line({"host": "api.example.com", "source": "crt.sh"}), 1)
        assert isinstance(rec, SubfinderResult)
        assert rec.target == "api.example.com"
        assert rec.kind == "host"

    def test_naabu(self) -> None:
        rec = validate_record("naabu", _line({"host": "1.2.3.4", "port": 443, "protocol": "tcp"}), 2)
        assert isinstance(rec, NaabuResult)
        assert rec.target == "1.2.3.4:443"
        assert rec.kind == "port"

    def test_naabu_given_an_ip_prints_no_host(self) -> None:
        """naabu 2.6.1 on an IP target; without this the next stages were handed ``:443``."""
        rec = validate_record("naabu", _line({"ip": "192.0.2.1", "port": 443, "protocol": "tcp", "tls": False}), 1)
        assert isinstance(rec, NaabuResult)
        assert (rec.host, rec.target) == ("192.0.2.1", "192.0.2.1:443")

    def test_naabu_brackets_an_ipv6_address(self) -> None:
        assert validate_record("naabu", _line({"ip": "2001:db8::1", "port": 443}), 1).target == "[2001:db8::1]:443"

    def test_httpx(self) -> None:
        rec = validate_record("httpx", _line({"url": "https://a.com/", "status_code": 200, "tech": ["n\nginix"]}), 3)
        assert isinstance(rec, HttpxResult)
        assert rec.kind == "http"
        assert rec.target == "https://a.com/"

    def test_httpx_keeps_the_tls_grab_block(self) -> None:
        tls = {"host": "a.com", "not_after": "2026-12-25T22:56:35Z", "subject_an": ["a.com"], "expired": True}
        rec = validate_record("httpx", _line({"url": "https://a.com/", "status_code": 200, "tls": tls}), 3)
        assert isinstance(rec, HttpxResult) and rec.tls == tls
        assert rec.as_dict()["tls"]["expired"] is True  # carried into report.json

    def test_httpx_keeps_where_the_host_lives_and_what_it_mentions(self) -> None:
        rec = validate_record("httpx", _line({
            "url": "https://a.com", "host_ip": "192.0.2.1", "a": ["192.0.2.1"], "cname": ["a.cdn.net"],
            "cdn_name": "cloudflare", "cdn_type": "waf", "content_type": "text/html", "location": "/login",
            "body_fqdn": ["api.a.com"], "csp": {"fqdn": ["cdn.a.com"]},
        }), 3)
        assert isinstance(rec, HttpxResult)
        assert (rec.ip, rec.a, rec.cname) == ("192.0.2.1", ["192.0.2.1"], ["a.cdn.net"])
        assert (rec.cdn_name, rec.cdn_type, rec.content_type) == ("cloudflare", "waf", "text/html")
        assert (rec.location, rec.body_fqdn, rec.csp) == ("/login", ["api.a.com"], {"fqdn": ["cdn.a.com"]})

    def test_httpx_tolerates_a_null_or_missing_tls_block(self) -> None:
        """A surprising tls value must never cost the whole live-host record."""
        for raw in ({"url": "http://a.com/", "status_code": 200}, {"url": "https://a.com/", "tls": None}):
            rec = validate_record("httpx", _line(raw), 3)
            assert isinstance(rec, HttpxResult) and rec.tls is None

    def test_ffuf(self) -> None:
        rec = validate_record("ffuf", _line({"input1": "FUZZ", "status": 200, "url": "https://a.com/x"}), 4)
        assert isinstance(rec, FfufResult)
        assert rec.kind == "fuzz"

    def test_ffuf_decodes_the_word_it_tried(self) -> None:
        raw = {"input": {"FFUFHASH": "YTMz", "FUZZ": "LmdpdC9jb25maWc="}, "status": 200, "words": 5, "lines": 5,
               "content-type": "text/plain", "url": "https://a.com/.git/config"}
        rec = validate_record("ffuf", _line(raw), 4)
        assert isinstance(rec, FfufResult)
        assert (rec.word, rec.words, rec.lines, rec.content_type) == (".git/config", 5, 5, "text/plain")

    @pytest.mark.parametrize("value", [None, "x", {}, {"FUZZ": 5}, {"FUZZ": "not base64!"}])
    def test_ffuf_without_a_readable_word_keeps_the_record(self, value: object) -> None:
        rec = validate_record("ffuf", _line({"input": value, "status": 200, "url": "https://a.com/x"}), 4)
        assert isinstance(rec, FfufResult) and rec.word == "" and rec.target == "https://a.com/x"

    def test_nuclei_keeps_what_the_template_extracted(self) -> None:
        raw = {"template-id": "php-detect", "matched-at": "https://a.com", "info": {"severity": "info"},
               "matcher-name": "header", "extracted-results": ["7.4.3"], "type": "http", "ip": "192.0.2.1",
               "curl-command": "curl -X GET https://a.com"}
        rec = validate_record("nuclei", _line(raw), 5)
        assert isinstance(rec, NucleiResult)
        assert (rec.matcher_name, rec.extracted_results, rec.protocol) == ("header", ["7.4.3"], "http")
        assert (rec.ip, rec.curl_command) == ("192.0.2.1", "curl -X GET https://a.com")

    def test_nuclei(self) -> None:
        raw = {"template-id": "CVE-2020-1234", "matched-at": "https://a.com/", "info": {"severity": "high"}}
        rec = validate_record("nuclei", _line(raw), 5)
        assert isinstance(rec, NucleiResult)
        assert rec.severity == "high"
        assert rec.kind == "vuln"

    def test_gitleaks_keeps_where_and_by_whom(self) -> None:
        raw = {"RuleID": "aws-key", "File": "a.env", "StartLine": 2, "Author": "Ann", "Date": "2026-01-02",
               "Fingerprint": "a.env:aws-key:2"}
        rec = validate_record("gitleaks", _line(raw), 6)
        assert isinstance(rec, GitleaksResult)
        assert (rec.line, rec.author, rec.date, rec.fingerprint) == ("2", "Ann", "2026-01-02", "a.env:aws-key:2")

    def test_gitleaks(self) -> None:
        raw = {"RuleID": "aws-key", "Secret": "AKIAXXXX", "File": "src/config.py", "Description": "AWS key"}
        rec = validate_record("gitleaks", _line(raw), 6)
        assert isinstance(rec, GitleaksResult)
        assert rec.file_path == "src/config.py"
        assert rec.kind == "secret"

    def test_gowitness_v3_names(self) -> None:
        """gowitness v3 writes ``file_name`` / ``response_code``, not ``filename`` / ``status_code``."""
        line = _line({"url": "https://a.com", "file_name": "https-a.com.jpeg", "response_code": 302, "title": "A"})
        rec = validate_record("gowitness", line, 1)
        assert isinstance(rec, GowitnessResult)
        assert (rec.filename, rec.status_code, rec.kind) == ("https-a.com.jpeg", 302, "screenshot")

    def test_subfinder_keeps_every_source(self) -> None:
        rec = validate_record("subfinder", _line({"host": "a.example.com", "sources": ["crtsh", "anubis"]}), 1)
        assert isinstance(rec, SubfinderResult)
        assert (rec.sources, rec.source) == (["crtsh", "anubis"], "crtsh, anubis")

    def test_gowitness_legacy_names_still_read(self) -> None:
        rec = validate_record("gowitness", _line({"url": "https://a.com", "filename": "a.png", "status_code": 200}), 1)
        assert isinstance(rec, GowitnessResult)
        assert (rec.filename, rec.status_code) == ("a.png", 200)

    def test_extra_fields_ignored(self) -> None:
        # Unknown keys are tolerated (extra="ignore"), e.g. subfinder "input".
        rec = validate_record("subfinder", _line({"host": "x.com", "unexpected": 1}), 7)
        assert rec.target == "x.com"


class TestParse:
    def test_invalid_json_raises(self) -> None:
        with pytest.raises(ParseError, match="invalid JSON"):
            validate_record("subfinder", "not json", 1)

    def test_non_object_raises(self) -> None:
        with pytest.raises(ParseError, match="expected a JSON object"):
            validate_record("subfinder", _line([1, 2]), 1)

    def test_unknown_tool_raises(self) -> None:
        with pytest.raises(ParseError, match="no schema"):
            validate_record("doesnotexist", _line({}), 1)


class TestRecordDecodability:
    def test_as_dict_roundtrip(self) -> None:
        rec = validate_record("httpx", _line({"url": "https://x", "status_code": 200}), 1)
        payload = rec.as_dict()
        assert payload["tool"] == "httpx"
        assert payload["kind"] == "http"
        assert payload["url"] == "https://x"
