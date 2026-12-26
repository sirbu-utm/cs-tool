"""Unit tests for report generation (HTML + JSON) and the report package surface."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cyberfw import __version__
from cyberfw.exceptions import ReportError
from cyberfw.pipeline.engine import Node, NodeResult, PipelineResult
from cyberfw.pipeline.schemas import NucleiResult, SubfinderResult, ToolRecord, validate_record
from cyberfw.report import generate_html_report, generate_json_report
from cyberfw.report.html_report import generate_html_report as html_report_gen
from cyberfw.report.json_report import generate_json_report as json_report_gen
from cyberfw.report.run_info import RunInfo


def _ok_result() -> PipelineResult:
    records = [
        SubfinderResult.from_json("subfinder", '{"host": "api.example.com", "source": "stub"}', 1),
        NucleiResult.from_json(
            "nuclei",
            '{"template-id": "t1", "matched-at": "https://api.example.com/", '
            '"info": {"name": "Chk", "severity": "low"}}',
            1,
        ),
    ]
    nodes = [
        NodeResult(node=Node(tool="subfinder", stage="subfinder"), ok=True, count=1),
        NodeResult(node=Node(tool="nuclei", stage="nuclei"), ok=True, count=1),
    ]
    return PipelineResult(nodes=nodes, records=records)


def _failed_result() -> PipelineResult:
    nodes = [NodeResult(node=Node(tool="subfinder", stage="subfinder"), ok=False, count=0, error="boom")]
    return PipelineResult(nodes=nodes, records=[])


class TestPackageSurface:
    def test_report_exports_both_generators(self) -> None:
        assert html_report_gen is generate_html_report
        assert json_report_gen is generate_json_report


class TestJsonReport:
    def test_writes_valid_report(self, tmp_path: Path) -> None:
        path = json_report_gen(_ok_result(), session_id="sess1", reports_dir=tmp_path)
        assert path == tmp_path / "sess1" / "report.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["ok"] is True
        assert payload["total_records"] == 2
        assert len(payload["stages"]) == 2
        assert any(r["target"] == "api.example.com" for r in payload["records"])

    def test_stages_carry_outcome_not_just_node_config(self, tmp_path: Path) -> None:
        """Each stage entry must expose the *run* outcome (ok/count/error), not only the Node config."""
        path = json_report_gen(_failed_result(), output_path=tmp_path / "r.json")
        stage = json.loads(path.read_text(encoding="utf-8"))["stages"][0]
        assert stage == {
            "tool": "subfinder",
            "stage": "subfinder",
            "ok": False,
            "skipped": False,
            "count": 0,
            "error": "boom",
        }

    def test_skipped_stages_are_marked_as_such(self, tmp_path: Path) -> None:
        """A consumer reading the report must be able to tell "this tool found nothing"
        from "this stage never ran because its source failed"."""
        nodes = [
            NodeResult(node=Node(tool="naabu", stage="ports"), ok=False, error="not installed"),
            NodeResult(node=Node(tool="httpx", stage="live_http"), ok=False, skipped=True, error="skipped: ..."),
        ]
        path = json_report_gen(PipelineResult(nodes=nodes, records=[]), output_path=tmp_path / "r.json")

        stages = json.loads(path.read_text(encoding="utf-8"))["stages"]
        assert stages[0]["skipped"] is False
        assert stages[1]["skipped"] is True

    def test_explicit_output_path_wins(self, tmp_path: Path) -> None:
        out = tmp_path / "custom" / "r.json"
        path = json_report_gen(_ok_result(), output_path=out)
        assert path == out
        assert out.exists()

    def test_unwritable_target_raises(self, tmp_path: Path) -> None:
        blocked = tmp_path / "is-a-dir"
        blocked.mkdir()
        with pytest.raises(ReportError):
            json_report_gen(_ok_result(), output_path=blocked)

    def test_json_report_carries_the_changes_block(self, tmp_path: Path) -> None:
        from cyberfw.report.diff import Change, RunDiff

        changes = RunDiff(baseline={"session_id": "s-old"}, changes=[Change("subdomain", "added", "new subdomain", "x.example.com")])
        path = json_report_gen(_ok_result(), output_path=tmp_path / "r.json", changes=changes)
        block = json.loads(path.read_text(encoding="utf-8"))["changes"]
        assert block["summary"] == ["1 new subdomain"] and block["baseline"]["session_id"] == "s-old"
        assert "changes" not in json.loads(json_report_gen(_ok_result(), output_path=tmp_path / "plain.json").read_text("utf-8"))


class TestHtmlReport:
    def test_writes_self_contained_page(self, tmp_path: Path) -> None:
        path = html_report_gen(_ok_result(), session_id="s", reports_dir=tmp_path)
        text = path.read_text(encoding="utf-8")
        assert "<title>cyberfw report</title>" in text
        assert "success" in text
        assert "api.example.com" in text
        assert "Chk" in text
        assert "How the scan ran" in text and "All records" in text
        assert "<link" not in text and 'src="http' not in text  # nothing is loaded from elsewhere

    def test_a_failed_stage_is_said_at_the_top_and_explained(self, tmp_path: Path) -> None:
        text = html_report_gen(_failed_result(), output_path=tmp_path / "r.html").read_text(encoding="utf-8")
        assert '<span class="bad">The scan is incomplete.</span>' in text
        assert "1 failed of 1 stage" in text
        assert "<td>boom</td>" in text

    def test_empty_result_renders_placeholders(self, tmp_path: Path) -> None:
        empty = PipelineResult(nodes=[], records=[])
        text = html_report_gen(empty, output_path=tmp_path / "e.html").read_text(encoding="utf-8")
        assert "no stages ran" in text
        assert "no records" in text

    def test_target_is_html_escaped(self, tmp_path: Path) -> None:
        result = PipelineResult(
            nodes=[NodeResult(node=Node(tool="subfinder", stage="subfinder"), ok=True, count=1)],
            records=[SubfinderResult.from_json("subfinder", '{"host": "<script>x</script>"}', 1)],
        )
        text = html_report_gen(result, output_path=tmp_path / "x.html").read_text(encoding="utf-8")
        assert "<script>x</script>" not in text
        assert "&lt;script&gt;x&lt;/script&gt;" in text


class TestRunProvenance:
    """A security report must say what was scanned, with which tool versions and when —
    otherwise a finding cannot be reproduced or attributed to a scanner release."""

    @staticmethod
    def _run_info() -> RunInfo:
        return RunInfo(
            pipeline="recon-to-vuln",
            seed="example.com",
            session_id="pipeline-recon-to-vuln-20260922-120000",
            platform="windows/amd64",
            tool_versions={"subfinder": "2.6.6", "nuclei": None},
        )

    def test_json_report_carries_the_run_block(self, tmp_path: Path) -> None:
        result = _ok_result()
        result.started_at = datetime(2026, 9, 22, 12, 0, 0, tzinfo=timezone.utc)
        result.finished_at = datetime(2026, 9, 22, 12, 0, 42, tzinfo=timezone.utc)

        path = json_report_gen(result, output_path=tmp_path / "r.json", run=self._run_info())

        run = json.loads(path.read_text(encoding="utf-8"))["run"]
        assert run["pipeline"] == "recon-to-vuln"
        assert run["seed"] == "example.com"
        assert run["session_id"] == "pipeline-recon-to-vuln-20260922-120000"
        assert run["platform"] == "windows/amd64"
        assert run["tool_versions"] == {"subfinder": "2.6.6", "nuclei": None}
        assert run["started_at"] == "2026-09-22T12:00:00+00:00"
        assert run["finished_at"] == "2026-09-22T12:00:42+00:00"
        assert run["duration_s"] == 42.0
        assert run["cyberfw_version"] == __version__
        assert run["generated_at"].endswith("+00:00")

    def test_json_report_without_run_info_still_has_the_block(self, tmp_path: Path) -> None:
        path = json_report_gen(_ok_result(), output_path=tmp_path / "r.json")

        run = json.loads(path.read_text(encoding="utf-8"))["run"]
        assert run["cyberfw_version"] == __version__
        assert run["pipeline"] is None and run["duration_s"] is None

    def test_html_report_shows_the_provenance(self, tmp_path: Path) -> None:
        result = _ok_result()
        result.started_at = datetime(2026, 9, 22, 12, 0, 0, tzinfo=timezone.utc)
        result.finished_at = datetime(2026, 9, 22, 12, 0, 42, tzinfo=timezone.utc)

        text = html_report_gen(result, output_path=tmp_path / "r.html", run=self._run_info()).read_text(
            encoding="utf-8"
        )

        assert "recon-to-vuln" in text
        assert "example.com" in text
        assert "subfinder 2.6.6" in text
        assert "windows/amd64" in text
        assert "42.0 s" in text and "22 September 2026, 12:00 UTC" in text

    def test_html_seed_is_escaped(self, tmp_path: Path) -> None:
        run = RunInfo(pipeline="p", seed="<script>alert(1)</script>")
        text = html_report_gen(_ok_result(), output_path=tmp_path / "r.html", run=run).read_text(encoding="utf-8")
        assert "<script>alert(1)</script>" not in text
        assert "&lt;script&gt;" in text


def _rec(tool: str, obj: dict[str, object], lineno: int = 1) -> ToolRecord:
    return validate_record(tool, json.dumps(obj), lineno)


def _scan_result() -> PipelineResult:
    """A recon-to-vuln shaped run: subfinder → httpx → (nuclei, gowitness) fan-out, plus gitleaks."""
    records = [
        _rec("subfinder", {"host": "a.example.com", "source": "crtsh"}),
        _rec("subfinder", {"host": "b.example.com", "source": "crtsh"}, 2),
        _rec("httpx", {"url": "https://a.example.com", "status_code": 200, "title": "<img src=x onerror=alert(1)>"}),
        _rec("nuclei", {"template-id": "CVE-2024-1", "matched-at": "https://a.example.com/x",
                        "info": {"name": "Bad Thing", "severity": "critical",
                                 "classification": {"cve-id": ["CVE-2024-1"], "cvss-score": 9.8}}}),
        _rec("nuclei", {"template-id": "t2", "matched-at": "javascript:alert(1)", "info": {"severity": "info"}}, 2),
        _rec("gowitness", {"url": "https://a.example.com", "file_name": "dir/https a.example.com.jpeg", "response_code": 200}),
        _rec("gitleaks", {"RuleID": "aws-key", "Description": "AWS key", "File": "src/config.py"}),
    ]
    nodes = [
        NodeResult(node=Node(tool="subfinder", stage="subs"), ok=True, count=2),
        NodeResult(node=Node(tool="httpx", stage="live"), ok=True, count=1),
        NodeResult(node=Node(tool="nuclei", stage="vulns", input_from="live"), ok=True, count=2),
        NodeResult(node=Node(tool="gowitness", stage="shots", input_from="live"), ok=False, skipped=True, error="skipped"),
        NodeResult(node=Node(tool="gitleaks", stage="leaks"), ok=True, count=1),
    ]
    return PipelineResult(nodes=nodes, records=records)


class TestHtmlPage:
    @staticmethod
    def _page(tmp_path: Path, result: PipelineResult | None = None, run: RunInfo | None = None, **kwargs: object) -> str:
        path = html_report_gen(result or _scan_result(), output_path=tmp_path / "r.html", run=run, **kwargs)  # type: ignore[arg-type]
        return path.read_text(encoding="utf-8")

    @staticmethod
    def _section(text: str, anchor: str) -> str:
        return text.split(f'<section id="{anchor}">', 1)[1].split("</section>", 1)[0]

    @staticmethod
    def _one(record: ToolRecord, *more: ToolRecord) -> PipelineResult:
        """A finished one-stage run that found these records."""
        records = [record, *more]
        return PipelineResult(nodes=[NodeResult(node=Node(tool=record.tool, stage="s"), count=len(records))], records=records)

    # -- the page itself
    def test_csp_admits_exactly_the_inline_scripts(self, tmp_path: Path) -> None:
        """Editing a script without its hash would silently switch the page's JS off."""
        text = self._page(tmp_path)
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', text)
        assert csp is not None
        scripts = re.findall(r"<script>(.*?)</script>", text, flags=re.S)
        assert len(scripts) == 2
        for script in scripts:
            digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
            assert f"'sha256-{digest}'" in csp.group(1)
        assert "'unsafe-inline'" not in csp.group(1).split("script-src", 1)[1].split(";", 1)[0]

    def test_scan_data_is_escaped_and_only_web_urls_are_links(self, tmp_path: Path) -> None:
        text = self._page(tmp_path)
        assert "<img src=x onerror" not in text
        assert "&lt;img src=x onerror=alert(1)&gt;" in text
        assert 'href="javascript:' not in text
        assert 'href="https://a.example.com/x" target="_blank" rel="noopener noreferrer">' in text

    def test_braces_in_scan_data_reach_the_page_as_they_are(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(_rec("httpx", {"url": "https://a.example.com", "status_code": 200, "title": "{x} {{y}}"})))
        assert "{x} {{y}}" in text

    def test_every_section_is_in_the_contents_in_order(self, tmp_path: Path) -> None:
        text = self._page(tmp_path)
        contents = re.findall(r'<li><span class="no">(\d+)</span><a href="#(\w+)">', text)
        sections = re.findall(r'<section id="(\w+)"><h2>(\d+)\. ', text)
        assert [(number, anchor) for number, anchor in contents] == [(number, anchor) for anchor, number in sections]
        assert [anchor for _, anchor in contents] == ["findings", "secrets", "hosts", "observations", "screenshots", "scan", "records"]

    # -- what came of it
    def test_the_opening_says_what_was_found(self, tmp_path: Path) -> None:
        opening = self._page(tmp_path, run=RunInfo(seed="example.com")).split("</header>", 1)[0]
        assert "<h1>Scan of example.com</h1>" in opening
        assert '<a href="#hosts">3 hosts</a>: 1 of them answers over HTTP' in opening
        assert "1 is known by name only" in opening
        assert '<a href="#findings">1 problem</a>' in opening and "1 observation describes the setup" in opening
        assert '<a href="#secrets">1 secret</a>' in opening
        assert "The scan is incomplete." in opening and "shots (skipped)" in opening
        assert '<th scope="col" class="critical">critical</th>' in opening and "<td>1</td><td>0</td>" in opening

    def test_nothing_found_is_said_only_when_nuclei_ran(self, tmp_path: Path) -> None:
        ran = PipelineResult(nodes=[NodeResult(node=Node(tool="nuclei", stage="v"), ok=True, count=0)])
        assert "No problems were found" in self._page(tmp_path, ran)
        skipped = PipelineResult(nodes=[NodeResult(node=Node(tool="nuclei", stage="v"), ok=False, skipped=True, error="skipped")])
        assert "No problems were found" not in self._page(tmp_path, skipped)

    def test_cve_intel_puts_exploited_findings_first(self, tmp_path: Path) -> None:
        from cyberfw.pipeline.schemas import CveIntel

        hot = _rec("nuclei", {"template-id": "CVE-2021-44228", "matched-at": "https://a.example.com/",
                              "info": {"name": "Log4Shell", "severity": "medium"}})
        cold = _rec("nuclei", {"template-id": "t-crit", "matched-at": "https://a.example.com/c",
                               "info": {"name": "Cold critical", "severity": "critical"}}, 2)
        dull = _rec("nuclei", {"template-id": "t-low", "matched-at": "https://a.example.com/l",
                               "info": {"name": "Dull low", "severity": "low"}}, 3)
        assert isinstance(hot, NucleiResult)
        hot.intel = CveIntel(
            cves=["CVE-2021-44228"], priority="now", kev=True, kev_added="2021-12-10",
            ransomware=True, epss=0.944, exploits=["50592"], metasploit=True,
        )
        text = self._page(tmp_path, self._one(cold, dull, hot))

        first = text.split('<ol class="first">', 1)[1].split("</ol>", 1)[0]
        assert first.index("Log4Shell") < first.index("Cold critical") and "Dull low" not in first
        why = "Fix now: exploited in real attacks (CISA KEV since 2021-12-10); used by ransomware; 94% chance"
        assert why in first and why in self._section(text, "findings")
        assert 'href="https://www.exploit-db.com/exploits/50592"' in first

    def test_epss_near_certainty_is_not_rounded_to_100_percent(self, tmp_path: Path) -> None:
        from cyberfw.pipeline.schemas import CveIntel

        rec = _rec("nuclei", {"template-id": "CVE-2021-44228", "matched-at": "https://a.example.com/",
                              "info": {"name": "Log4Shell", "severity": "critical"}})
        assert isinstance(rec, NucleiResult)
        rec.intel = CveIntel(cves=["CVE-2021-44228"], priority="soon", epss=0.99999)
        text = self._page(tmp_path, self._one(rec))
        assert "&gt;99.9% chance" in text and "100% chance" not in text

    # -- findings and observations
    def test_one_check_in_many_places_is_one_entry(self, tmp_path: Path) -> None:
        def missing(host: str, header: str, lineno: int) -> ToolRecord:
            return _rec("nuclei", {"template-id": "headers", "matched-at": f"https://{host}", "matcher-name": header,
                                   "request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK",
                                   "info": {"name": "Missing headers", "severity": "info"}}, lineno)

        text = self._page(tmp_path, self._one(
            missing("a.example.com", "hsts", 1), missing("a.example.com", "csp", 2), missing("b.example.com", "csp", 3),
        ))
        section = self._section(text, "observations")
        assert section.count('<span class="name">Missing headers</span>') == 1
        assert "<span>hsts, csp</span><span>2 hosts</span>" in section
        assert "<td>hsts, csp</td>" in section  # both headers on the one row of a.example.com
        assert "Request and response (2)" in section  # the same answer is not repeated per header

    def test_a_finding_shows_everything_nuclei_said(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(_rec("nuclei", {
            "template-id": "CVE-2021-41773", "matched-at": "https://a.example.com/cgi-bin/", "ip": "192.0.2.1",
            "template-url": "https://cloud.projectdiscovery.io/public/CVE-2021-41773",
            "timestamp": "2026-12-26T14:31:07.1234567+02:00", "matcher-name": "passwd",
            "extracted-results": ["root:x:0:0:"], "curl-command": "curl -X 'GET' 'https://a.example.com'",
            "request": "GET /cgi-bin/ HTTP/1.1\r\nHost: a.example.com", "response": "HTTP/1.1 200 OK\r\n\r\n<b>" + "x" * 5000,
            "info": {"name": "Path traversal", "severity": "high", "author": ["someone"], "tags": ["cve", "apache"],
                     "description": "Reads `/etc/passwd`.", "impact": "Files leak.", "remediation": "Upgrade.",
                     "reference": ["https://httpd.apache.org/x"], "metadata": {"vendor": "apache"},
                     "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"], "cvss-score": 7.5,
                                        "cvss-metrics": "CVSS:3.1/AV:N", "cpe": "cpe:2.3:a:apache:http_server"}},
        })))
        entry = self._section(text, "findings")
        for shown in (
            "Reads <code>/etc/passwd</code>.", "Files leak.", "Upgrade.", "7.5 CVSS:3.1/AV:N", "someone", "cve, apache",
            'href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773"', 'href="https://cwe.mitre.org/data/definitions/22.html"',
            'href="https://httpd.apache.org/x"', "cpe:2.3:a:apache:http_server", "vendor: apache", "<td>passwd</td>",
            "root:x:0:0:", "192.0.2.1", "12:31:07", "curl -X &#x27;GET&#x27;", "Host: a.example.com", "&lt;b&gt;xxx",
            "more characters in report.json",
        ):
            assert shown in entry, shown
        assert "x" * 4001 not in entry  # a long response is cut, and says so

    def test_muted_findings_are_set_aside_not_counted(self, tmp_path: Path) -> None:
        active = _rec("nuclei", {"template-id": "rce", "matched-at": "https://a.example.com/x",
                                 "info": {"name": "Critical RCE", "severity": "critical"}})
        muted = _rec("nuclei", {"template-id": "self-signed", "matched-at": "https://dev.example.com/",
                                "info": {"name": "Self-signed cert", "severity": "medium"}}, 2)
        assert isinstance(muted, NucleiResult)
        muted.muted = {"reason": "accepted_risk", "rule": "m1", "note": "internal dev box", "until": "2027-06-01"}
        text = self._page(tmp_path, self._one(active, muted))

        assert "1 problem</a> to look at" in text
        findings, aside = self._section(text, "findings"), self._section(text, "muted")
        assert "Critical RCE" in findings and "Self-signed cert" not in findings
        assert "Self-signed cert" in aside and "accepted risk" in aside
        assert "internal dev box" in aside and "2027-06-01" in aside
        assert "Self-signed cert (muted)" in self._section(text, "hosts")  # the host still has it

    # -- hosts
    def test_a_host_s_row_holds_all_that_is_known_about_it(self, tmp_path: Path) -> None:
        text = self._page(tmp_path)
        hosts = self._section(text, "hosts")
        assert hosts.count('<span class="name">a.example.com</span>') == 1  # four tools, one row
        assert '<span class="sev critical">1 critical</span>' in hosts
        assert "b.example.com" in hosts.split("Known by name only", 1)[1]
        assert '<span class="name">src</span>' not in hosts  # a gitleaks file path is not a host

    def test_response_headers_and_mentioned_hosts_are_shown(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(_rec("httpx", {
            "url": "https://a.example.com", "status_code": 200, "webserver": "nginx/1.18.0", "tech": ["PHP:7.4.3"],
            "header": {"x_powered_by": "PHP/7.4.3"}, "csp": {"fqdn": ["cdn.example.net"]}, "body_fqdn": ["api.example.com"],
            "time": "2.3722687s", "words": 7, "lines": 1, "content_length": 1960, "location": "https://b.example.com/",
        })))
        hosts = self._section(text, "hosts")
        for shown in ("nginx/1.18.0", "PHP:7.4.3", "x-powered-by: PHP/7.4.3", "cdn.example.net, api.example.com",
                      "2.37 s", "2.0 kB, 7 words, 1 line", 'href="https://b.example.com/"'):
            assert shown in hosts, shown

    def test_a_browser_visit_shows_cookies_console_and_other_hosts(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(_rec("gowitness", {
            "url": "https://a.example.com", "final_url": "https://a.example.com/home", "file_name": "a.jpeg", "response_code": 200,
            "technologies": [{"value": "jQuery:3.4.1"}], "console": [{"type": "warning", "value": "debug <build>"}],
            "cookies": [{"name": "sid", "value": "s3cret", "domain": "a.example.com", "secure": False, "http_only": True, "session": True}],
            "network": [{"url": "https://a.example.com/", "status_code": 200}, {"url": "https://cdn.example.net/a.js", "status_code": 404}],
        })))
        hosts = self._section(text, "hosts")
        for shown in ("https://a.example.com/home", "jQuery:3.4.1", "debug &lt;build&gt;", "cdn.example.net (1)",
                      "with the session", "Requests the page made (2)", 'href="screenshots/a.jpeg"'):
            assert shown in hosts, shown
        assert "s3cret" not in text  # a cookie's value is not for a page that gets mailed

    def test_a_page_without_a_screenshot_says_why(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(_rec("gowitness", {
            "url": "https://a.example.com", "file_name": "", "failed": True, "failed_reason": "context deadline exceeded",
        })))
        assert "not taken: context deadline exceeded" in self._section(text, "hosts")
        assert '<section id="screenshots">' not in text

    def test_screenshots_link_into_the_session(self, tmp_path: Path) -> None:
        assert 'src="screenshots/https%20a.example.com.jpeg"' in self._section(self._page(tmp_path), "screenshots")
        assert '<section id="screenshots">' not in self._page(tmp_path, _ok_result())

    # -- certificates, email, reputation
    def test_certificates_are_listed_soonest_to_run_out_first(self, tmp_path: Path) -> None:
        now = datetime(2026, 10, 9, 12, 0, tzinfo=timezone.utc)

        def site(host: str, days: int, **flags: object) -> ToolRecord:
            not_after = (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            tls = {"host": host, "port": "443", "probe_status": True, "tls_version": "tls12",
                   "issuer_cn": "R11", "not_after": not_after, **flags}
            return _rec("httpx", {"url": f"https://{host}", "status_code": 200, "tls": tls})

        result = PipelineResult(
            nodes=[NodeResult(node=Node(tool="httpx", stage="live"), ok=True, count=3)],
            records=[site("later.example.com", 200, subject_an=["later.example.com", "www.example.com"], serial="62:BA",
                          fingerprint_hash={"sha256": "f16f"}),
                     site("soon.example.com", 5), site("dead.example.com", -3, expired=True)],
            started_at=now - timedelta(minutes=1),
            finished_at=now,  # days are counted from the end of the scan
        )
        text = self._page(tmp_path, result)
        table = self._section(text, "certificates")
        assert table.index("dead.example.com") < table.index("soon.example.com") < table.index("later.example.com")
        assert '<span class="bad">expired (2026-10-06)</span>' in table
        assert '<span class="bad">5 days left (2026-10-14)</span>' in table
        assert "<td>200 days left (2027-04-27)</td>" in table  # nothing to flag
        assert "later.example.com, www.example.com" in table and "62:BA" in table and "f16f" in table
        assert "1 certificate has expired and 1 certificate runs out within 30 days" in text

    def test_email_section_carries_the_verdict_and_the_records(self, tmp_path: Path) -> None:
        from cyberfw.posture import mail

        posture, found = mail.assess(
            "shop.test", mx=["mx.shop.test"], null_mx=False, spf=["v=spf1 mx ~all"],
            spf_policy="~all", dmarc=[], dmarc_domain="",
        )
        text = self._page(tmp_path, self._one(posture, *found))
        section = self._section(text, "email")
        assert '<span class="bad">Anyone can send mail that looks like it comes from shop.test.</span>' in section
        assert "v=spf1 mx ~all" in section and "mx.shop.test" in section and "<td>none</td>" in section
        finding = self._section(text, "findings")
        assert "No DMARC record" in finding and "How to fix" in finding
        assert "<code>_dmarc.shop.test</code>" in finding  # backticked DNS names render as code
        assert '<a href="#email">Mail can be forged</a> in the name of shop.test.' in text

    def test_reputation_names_the_engines_and_the_unknown(self, tmp_path: Path) -> None:
        text = self._page(tmp_path, self._one(
            _rec("virustotal", {
                "target": "evil.example.com", "vt_kind": "domain", "found": True, "malicious": 7, "harmless": 50,
                "permalink": "https://www.virustotal.com/gui/domain/evil.example.com",
                "flagged_by": ["Fortinet (malware)"], "facts": {"registrar": "Example Registrar"},
            }),
            _rec("virustotal", {"target": "new.example.com", "vt_kind": "domain", "found": False}),
        ))
        section = self._section(text, "reputation")
        assert 'href="https://www.virustotal.com/gui/domain/evil.example.com"' in section
        assert '<span class="bad">7</span>' in section
        assert "Fortinet (malware)" in section and "registrar: Example Registrar" in section
        assert "VirusTotal has never seen new.example.com." in section

    # -- changes, the scan, the records
    def test_changes_section_lists_what_changed_since_the_earlier_run(self, tmp_path: Path) -> None:
        from cyberfw.report.diff import BAD, GOOD, Change, RunDiff

        changes = RunDiff(
            baseline={"session_id": "s-old", "pipeline": "recon-to-vuln", "seed": "example.com",
                      "started_at": "2026-10-01T10:00:00+00:00"},
            changes=[
                Change("finding", "added", "new finding", "SQL injection", "https://a.example.com/login", "high", BAD),
                Change("port", "added", "port opened", "a.example.com:22"),
                Change("finding", "removed", "gone", "<b>XSS</b>", "https://a.example.com/q", "medium", GOOD),
            ],
            not_compared=["nuclei did not run (or did not finish) in the earlier run"],
        )
        text = self._page(tmp_path, changes=changes)
        section = self._section(text, "changes")
        assert "1 October 2026, 10:00 UTC" in section and "s-old" in section
        assert '<span class="sev high">new finding</span>' in section  # bad news wears its severity
        assert "<td>port opened</td>" in section and "<td>gone</td>" in section  # the rest does not
        assert "&lt;b&gt;XSS&lt;/b&gt;" in section and "<b>XSS</b>" not in section  # scan data is escaped
        assert "nuclei did not run" in section
        assert '<a href="#changes">Since the scan of 1 October 2026</a>: 1 new finding' in text
        assert text.index('id="changes"') < text.index('id="findings"')

    def test_nothing_changed_takes_a_sentence_not_a_section(self, tmp_path: Path) -> None:
        from cyberfw.report.diff import RunDiff

        text = self._page(tmp_path, changes=RunDiff(baseline={"started_at": "2026-10-01T10:00:00+00:00"}))
        assert "Nothing changed since the scan of 1 October 2026." in text
        assert '<section id="changes">' not in text

    def test_the_stages_say_what_they_read_and_why_they_failed(self, tmp_path: Path) -> None:
        result = _scan_result()
        result.excluded = ["partner.example.com"]
        scan = self._section(self._page(tmp_path, result, RunInfo(seed="example.com", tool_versions={"nuclei": "3.6.0"})), "scan")
        rows = [re.findall(r"<td[^>]*>(.*?)</td>", row) for row in scan.split("<tr>")[2:]]
        assert [row[:3] for row in rows[:4]] == [
            ["subs", "subfinder", "example.com"], ["live", "httpx", "subs"],
            ["vulns", "nuclei 3.6.0", "live"], ["shots", "gowitness", "live"],
        ]
        assert '<span class="bad">skipped</span>' in rows[3] and "partner.example.com" in scan

    def test_every_record_is_in_the_page_without_javascript(self, tmp_path: Path) -> None:
        records = [_rec("subfinder", {"host": f"h{i}.example.com"}, i) for i in range(1, 1201)]
        table = self._section(self._page(tmp_path, self._one(*records)), "records")
        assert table.count('<tr data-tool="subfinder"') == 1200
        assert '<button id="more" type="button" hidden>' in table

    def test_a_record_s_row_has_every_field_the_tool_printed(self, tmp_path: Path) -> None:
        """Also one no section knows about: a flag the user added in registry.yaml, a newer tool."""
        records = self._section(self._page(tmp_path, self._one(
            _rec("httpx", {"url": "https://a.example.com", "status_code": 200, "favicon": "-123", "asn": {"as_number": "AS64500"}}),
            _rec("ffuf", {"input": {"FUZZ": "YWRtaW4="}, "url": "https://a.example.com/admin", "status": 200, "position": 7}, 2),
            _rec("nuclei", {"template-id": "t", "matched-at": "https://a.example.com", "template-path": "/home/ann/templates/t.yaml",
                            "extractor-name": "version", "info": {"name": "Version", "severity": "info"}}, 3),
        )), "records")
        assert "favicon: -123" in records and "AS64500" in records
        assert "word: admin" in records and "position: 7" in records
        assert "name: Version; severity: info" in records and "extractor-name: version" in records
        assert "/home/ann" not in records  # where the templates lie is this computer's business

    def test_secrets_say_where_they_are(self, tmp_path: Path) -> None:
        secret = _rec("gitleaks", {"RuleID": "aws-key", "Description": "AWS key", "File": "src/config.py", "StartLine": 12,
                                   "StartColumn": 5, "Match": "REDACTED", "Entropy": 4.1219, "Commit": "0123456789abcdef",
                                   "Author": "Ann", "Email": "ann@example.com", "Message": "add config"})
        section = self._section(self._page(tmp_path, self._one(secret)), "secrets")
        for shown in ("aws-key", "AWS key", "src/config.py", "12:5", "REDACTED", "4.12", "0123456789<", "Ann ann@example.com", "add config"):
            assert shown in section, shown
