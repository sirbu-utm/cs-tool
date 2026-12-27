"""Smoke tests for every registered tool adapter command builder."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from cyberfw.exceptions import ToolNotFoundError
from cyberfw.manager.registry import ToolSpec
from cyberfw.pipeline.schemas import ToolRecord, validate_record
from cyberfw.plugin import BaseTool, ParseError, ScanControls, ToolContext
from cyberfw.tools import adapter_for
from cyberfw.tools.targets import hostname_of


def _adapter(name: str) -> object:
    spec = ToolSpec(name=name, repo=f"org/{name}", asset_patterns=[], binary=name)
    return adapter_for(spec, Path("tools_bin") / name)


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("subfinder", "example.com"),
        ("naabu", "example.com"),
        ("rustscan", "example.com"),
        ("httpx", "https://example.com"),
        ("nuclei", "https://example.com"),
        ("gitleaks", "."),
    ],
)
def test_registered_adapter_builds_command(name: str, target: str) -> None:
    adapter = adapter_for(
        ToolSpec(name=name, repo=f"org/{name}", asset_patterns=[], binary=name),
        Path("tools_bin") / name,
    )

    command = adapter.build_cmd(ToolContext(target=target))

    assert command[0].endswith(name)
    expected_target = "example.com" if name == "rustscan" else target
    assert expected_target in command


def test_projectdiscovery_tools_use_json_not_jsonl() -> None:
    """subfinder/httpx JSONL flag is -json; -jsonl is undefined and exits 2."""
    for name in ("subfinder", "httpx"):
        command = _adapter(name).build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]
        assert "-json" in command
        assert "-jsonl" not in command


def test_httpx_grabs_the_tls_certificate_on_the_same_probe() -> None:
    command = _adapter("httpx").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]
    assert "-tls-grab" in command


def test_httpx_lists_the_hostnames_a_page_mentions() -> None:
    command = _adapter("httpx").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]
    assert "-extract-fqdn" in command


def test_subfinder_reduces_url_seed_to_bare_domain() -> None:
    command = _adapter("subfinder").build_cmd(  # type: ignore[attr-defined]
        ToolContext(target="https://ltnvg.buiucanidets.md/")
    )
    assert "ltnvg.buiucanidets.md" in command
    assert "https://ltnvg.buiucanidets.md/" not in command


def test_gowitness_uses_v3_scan_single_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chrome")
    command = _adapter("gowitness").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]
    assert command[1:3] == ["scan", "single"]
    assert "--log-level" not in command  # v2 flag that no longer exists
    assert "--chrome-path" in command


def test_gowitness_saves_screenshots_in_the_output_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Screenshots belong to the session, not to whatever directory cyberfw was started from."""
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chrome")
    command = _adapter("gowitness").build_cmd(  # type: ignore[attr-defined]
        ToolContext(target="https://example.com", output_dir=tmp_path / "sess")
    )
    assert command[command.index("--screenshot-path") + 1] == str(tmp_path / "sess" / "screenshots")


def _visiting(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[object, Path]:
    """The adapter with a visit to https://example.com under way, and the file its result goes to."""
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chrome")
    adapter = _adapter("gowitness")
    command = adapter.build_cmd(ToolContext(target="https://example.com", output_dir=tmp_path))  # type: ignore[attr-defined]
    result = Path(command[command.index("--write-jsonl-file") + 1])
    result.parent.mkdir(parents=True)
    return adapter, result


def test_gowitness_s_result_is_read_from_its_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """--write-stdout prints only the URL of a visited page; the rest is in the JSON Lines file."""
    adapter, result = _visiting(monkeypatch, tmp_path)
    result.write_text('{"url": "https://example.com", "file_name": "a.jpeg", "response_code": 200, "title": "A", '
                      '"cookies": [{"name": "sid"}]}\n', encoding="utf-8")

    record = adapter.parse_line("https://example.com\n", 1)  # type: ignore[attr-defined]

    assert (record.kind, record.target, record.filename, record.status_code) == ("screenshot", "https://example.com", "a.jpeg", 200)
    assert '"cookies"' in record.raw  # the report reads the rest of the visit from here
    assert list(result.parent.iterdir()) == []  # only images stay beside the report


@pytest.mark.parametrize("written", [None, ""])
def test_a_visit_without_a_result_is_a_bad_line_not_a_crash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, written: str | None
) -> None:
    adapter, result = _visiting(monkeypatch, tmp_path)
    if written is not None:
        result.write_text(written, encoding="utf-8")
    with pytest.raises(ParseError, match="no result for https://example.com"):
        adapter.parse_line("https://example.com", 1)  # type: ignore[attr-defined]


def test_gowitness_takes_screenshots_one_by_one() -> None:
    """Headless Chromes that take them at the same time hang each other until --timeout."""
    assert _adapter("gowitness").max_parallel == 1  # type: ignore[attr-defined]


def test_the_registry_gives_a_slow_target_time() -> None:
    """The tools' own limits drop a slow target without a word: its results are just missing."""
    from cyberfw.manager.registry import load_registry

    registry = load_registry(Path(__file__).resolve().parents[2] / "registry.yaml")
    flags = {name: registry.require(name).interactive_input for name in registry.names()}

    # no limit of their own
    assert {name for name, given in flags.items() if not given} == {"gitleaks", "trufflehog"}
    assert flags["gowitness"] == {"--timeout": "180"}
    assert flags["httpx"] == {"-timeout": "30", "-retries": "2"}
    assert flags["nuclei"] == {"-timeout": "30", "-retries": "2", "-max-host-error": "100"}
    assert flags["urlfinder"] == {"-timeout": "90"}
    assert flags["naabu"] == {"-top-ports": "1000", "-timeout": "3000"}
    assert flags["nmap"] == {"--script": "default,vulners"}


def test_ffuf_leaves_out_a_site_s_answer_to_everything() -> None:
    from cyberfw.manager.registry import load_registry

    registry = load_registry(Path(__file__).resolve().parents[2] / "registry.yaml")

    assert registry.require("ffuf").interactive_input == {"-timeout": "30", "-ac": "", "-rate": "100"}


def test_ffuf_says_how_many_words_it_lost() -> None:
    """A server that turns connections away: the paths behind them are missing without a word."""
    def progress(done: int, errors: int) -> str:
        return f"\r\x1b[2K:: Progress: [{done}/1669] :: Job [1/1] :: 99 req/sec :: Duration: [0:00:16] :: Errors: {errors} ::"

    adapter = _adapter("ffuf")
    assert isinstance(adapter, BaseTool)
    adapter.read_stderr(progress(40, 14) + progress(1669, 0) * 2)
    assert adapter.notes == []
    adapter.read_stderr(progress(40, 14))  # not the end yet
    adapter.read_stderr("[WARN] Caught keyboard interrupt")
    assert adapter.notes == []

    adapter.read_stderr(progress(40, 14) + progress(1669, 1316) * 2)
    adapter.read_stderr(progress(1669, 4))  # another site

    assert adapter.notes == ["1,320 request(s) got no answer, so paths may be missing: try a lower --rate-limit"]


def test_the_bundled_wordlist_asks_for_each_path_once() -> None:
    """Every line is a request to every site."""
    words = (Path(__file__).resolve().parents[2] / "wordlists" / "common.txt").read_text(encoding="utf-8").splitlines()

    assert len(words) == len(set(words)) and 1000 < len(words) < 3000
    assert [word for word in words if not word.strip() or word != word.strip() or word.startswith(("/", "#"))] == []
    assert {".env", ".git/HEAD", "backup.zip", "admin", "swagger.json", "actuator/heapdump"} <= set(words)


def test_the_registry_bounds_the_crawl() -> None:
    """A crawl ends by itself only when the site does."""
    from cyberfw.manager.registry import load_registry

    registry = load_registry(Path(__file__).resolve().parents[2] / "registry.yaml")

    assert registry.require("katana").interactive_input == {
        "-depth": "3", "-max-domain-pages": "300", "-crawl-duration": "10m", "-rate-limit": "50", "-timeout": "30",
    }


@pytest.mark.parametrize(
    ("owner", "kept"),
    [("dead", False), ("alive", True), ("garbage", True)],
)
def test_a_lock_left_by_a_killed_nuclei_does_not_stall_the_next_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, owner: str, kept: bool
) -> None:
    """Stopped while it updates its templates, nuclei leaves a lock the next one waits for."""
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    lock = tmp_path / "nuclei-templates-update.lock"
    lock.write_text({"dead": str(finished.pid), "alive": str(os.getpid()), "garbage": "?"}[owner], encoding="ascii")

    _adapter("nuclei").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]

    assert lock.exists() is kept


def test_two_pages_do_not_share_a_result_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chrome")
    adapter = _adapter("gowitness")
    files = set()
    for target in ("https://a.example.com", "https://a.example.com:8443"):
        command = adapter.build_cmd(ToolContext(target=target, output_dir=tmp_path))  # type: ignore[attr-defined]
        files.add(command[command.index("--write-jsonl-file") + 1])
    assert len(files) == 2


def test_gowitness_without_chrome_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: None)
    with pytest.raises(ToolNotFoundError, match="Chrome"):
        _adapter("gowitness").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]


def test_gowitness_without_target_raises_toolnotfound_like_other_adapters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chrome")
    with pytest.raises(ToolNotFoundError):
        _adapter("gowitness").build_cmd(ToolContext())  # type: ignore[attr-defined]


def test_ffuf_builds_command_with_a_real_wordlist(tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nlogin\n", encoding="utf-8")
    command = _adapter("ffuf").build_cmd(  # type: ignore[attr-defined]
        ToolContext(target="https://example.com", extra_input=str(wordlist))
    )
    assert "-w" in command
    assert str(wordlist) in command
    assert "https://example.com/FUZZ" in command


def test_ffuf_prefixes_https_onto_a_bare_host(tmp_path: Path) -> None:
    """ffuf rejects ``-u host/FUZZ`` (no scheme); a bare host from subfinder must become https://host."""
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")
    command = _adapter("ffuf").build_cmd(  # type: ignore[attr-defined]
        ToolContext(target="api.example.com", extra_input=str(wordlist))
    )
    assert "https://api.example.com/FUZZ" in command


def test_gitleaks_uses_v8_dir_command_not_detect() -> None:
    """gitleaks v8 uses `dir <path>`; the old `detect` verb is gone."""
    command = _adapter("gitleaks").build_cmd(ToolContext(target="/repo"))  # type: ignore[attr-defined]
    assert command[1] == "dir"
    assert "/repo" in command
    assert "detect" not in command
    # findings must not look like a crash (gitleaks exits 1 on leaks otherwise)
    assert "--exit-code" in command and "0" in command
    assert "--report-path" in command and "-" in command


def test_gitleaks_redacts_secrets_at_the_source_by_default() -> None:
    """A recon tool must not print live credentials; gitleaks runs with --redact by default."""
    command = _adapter("gitleaks").build_cmd(ToolContext(target="/repo"))  # type: ignore[attr-defined]
    assert "--redact" in command


def test_gitleaks_show_secrets_drops_the_redact_flag() -> None:
    adapter = _adapter("gitleaks")
    adapter.redact_secrets = False  # type: ignore[attr-defined]
    command = adapter.build_cmd(ToolContext(target="/repo"))  # type: ignore[attr-defined]
    assert "--redact" not in command


def test_gitleaks_scrubs_a_secret_from_the_parsed_record_and_raw() -> None:
    """Defence in depth: even if the tool did not redact, the framework must not store the secret."""
    adapter = _adapter("gitleaks")
    report = (
        '[{"RuleID": "aws", "Description": "AWS key", "Secret": "AKIAsupersecretVALUE", '
        '"Match": "key = AKIAsupersecretVALUE", "File": "/repo/leak.txt"}]'
    )
    records = adapter.parse_output(report)  # type: ignore[attr-defined]
    assert records[0].secret == "REDACTED"
    assert "AKIAsupersecretVALUE" not in records[0].raw
    assert records[0].rule_id == "aws" and records[0].target == "/repo/leak.txt"


def test_gitleaks_show_secrets_preserves_the_value() -> None:
    adapter = _adapter("gitleaks")
    adapter.redact_secrets = False  # type: ignore[attr-defined]
    report = '[{"RuleID": "aws", "Secret": "AKIAsupersecretVALUE", "File": "/repo/x"}]'
    records = adapter.parse_output(report)  # type: ignore[attr-defined]
    assert records[0].secret == "AKIAsupersecretVALUE"


def test_gitleaks_parses_json_array_report() -> None:
    """gitleaks emits a JSON array (not JSONL), parsed once via parse_output."""
    adapter = _adapter("gitleaks")
    report = (
        '[\n {\n  "RuleID": "gitlab-pat",\n  "Description": "GitLab token",\n'
        '  "Secret": "glpat-x",\n  "File": "/repo/leak.txt"\n }\n]'
    )
    records = adapter.parse_output(report)  # type: ignore[attr-defined]
    assert len(records) == 1
    assert records[0].kind == "secret"
    assert records[0].rule_id == "gitlab-pat"
    assert records[0].target == "/repo/leak.txt"


def test_gitleaks_empty_report_yields_no_records() -> None:
    adapter = _adapter("gitleaks")
    assert adapter.parse_output("[]") == []  # type: ignore[attr-defined]
    assert adapter.parse_output("") == []  # type: ignore[attr-defined]


class TestNmapAdapter:
    """nmap does service/version detection on a discovered open port (buffered XML)."""

    @staticmethod
    def _nmap() -> object:
        spec = ToolSpec(name="nmap", source="local", binary="nmap")
        return adapter_for(spec, Path("nmap"))

    _XML = (
        '<?xml version="1.0"?><nmaprun><host>'
        '<address addr="93.184.216.34" addrtype="ipv4"/>'
        '<hostnames><hostname name="example.com" type="user"/></hostnames>'
        '<ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="8.9p1"/></port>'
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="nginx" version="1.18.0"/></port>'
        '</ports></host></nmaprun>'
    )

    def test_scans_the_discovered_port_for_service_and_version(self) -> None:
        command = self._nmap().build_cmd(ToolContext(target="example.com:22"))  # type: ignore[attr-defined]

        assert command[0].endswith("nmap")
        assert "-sV" in command and "-Pn" in command
        assert "-p" in command and "22" in command
        assert "example.com" in command
        assert "-oX" in command and "-" in command  # XML to stdout

    def test_a_url_target_is_reduced_to_a_host_and_its_port(self) -> None:
        command = self._nmap().build_cmd(ToolContext(target="https://example.com:8443/x"))  # type: ignore[attr-defined]

        assert "example.com" in command and "8443" in command
        assert "https://example.com:8443/x" not in command

    def test_a_bare_host_scans_default_ports(self) -> None:
        command = self._nmap().build_cmd(ToolContext(target="example.com"))  # type: ignore[attr-defined]

        assert "example.com" in command
        assert "-p" not in command  # no known port → nmap's own default set

    def test_parses_services_from_the_xml_report(self) -> None:
        records = self._nmap().parse_output(self._XML)  # type: ignore[attr-defined]

        assert len(records) == 2
        ssh = records[0]
        assert ssh.target == "example.com:22" and ssh.kind == "service"
        assert ssh.service == "ssh" and ssh.product == "OpenSSH" and ssh.version == "8.9p1"
        assert records[1].target == "example.com:80" and records[1].service == "http"

    def test_keeps_the_cpe_and_the_rest_of_what_nmap_recognised(self) -> None:
        xml = (
            '<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" '
            'version="8.9p1" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" tunnel="ssl">'
            '<cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>'
            '</ports></host></nmaprun>'
        )
        (ssh,) = self._nmap().parse_output(xml)  # type: ignore[attr-defined]

        assert ssh.cpe == ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"]
        assert (ssh.ip, ssh.protocol, ssh.ostype, ssh.tunnel) == ("192.0.2.1", "tcp", "Linux", "ssl")
        assert ssh.service_detail == "ssh OpenSSH 8.9p1 (Ubuntu Linux; protocol 2.0)"

    def test_a_closed_port_is_not_a_service(self) -> None:
        """nmap names a closed port's service from its table of port numbers."""
        xml = (
            '<nmaprun><host><address addr="192.0.2.1"/><ports>'
            '<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh" method="table"/></port>'
            '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
            '</ports></host></nmaprun>'
        )
        assert [r.port for r in self._nmap().parse_output(xml)] == [80]  # type: ignore[attr-defined]

    def test_keeps_the_scripts_the_reason_and_the_reverse_name(self) -> None:
        xml = (
            '<nmaprun><host><address addr="192.0.2.1"/><hostnames><hostname name="a.example.com" type="user"/>'
            '<hostname name="vps1.hoster.example" type="PTR"/></hostnames><ports>'
            '<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
            '<service name="http" devicetype="WAP" servicefp="SF-Port443-TCP"/>'
            '<script id="http-title" output="&#xa;  Shop"/><script id="empty" output=""/></port>'
            '</ports></host></nmaprun>'
        )
        (web,) = self._nmap().parse_output(xml)  # type: ignore[attr-defined]

        assert (web.host, web.ptr) == ("a.example.com", "vps1.hoster.example")
        assert (web.state, web.reason, web.devicetype, web.fingerprint) == ("open", "syn-ack", "WAP", "SF-Port443-TCP")
        assert web.scripts == {"http-title": "Shop"}

    def test_an_open_port_nmap_cannot_name_is_still_open(self) -> None:
        xml = (
            '<nmaprun><host><address addr="192.0.2.1"/><ports>'
            '<port protocol="tcp" portid="9999"><state state="open"/></port>'
            '<port protocol="tcp" portid="9998"><state state="filtered"/></port></ports></host></nmaprun>'
        )
        (port,) = self._nmap().parse_output(xml)  # type: ignore[attr-defined]

        assert (port.port, port.service, port.target) == (9999, "", "192.0.2.1:9999")

    def test_malformed_or_empty_xml_yields_no_records(self) -> None:
        assert self._nmap().parse_output("not xml <<<") == []  # type: ignore[attr-defined]
        assert self._nmap().parse_output("") == []  # type: ignore[attr-defined]


class TestScanControls:
    """ScanControls on the ToolContext reach the tools that understand them, and
    add nothing to a tool that does not (or when unset)."""

    def test_nuclei_takes_severity_tags_and_rate(self) -> None:
        cmd = _adapter("nuclei").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="https://x", controls=ScanControls(rate_limit=50, severity="critical,high", tags="cve"))
        )
        assert "-severity" in cmd and "critical,high" in cmd
        assert "-tags" in cmd and "cve" in cmd
        assert "-rate-limit" in cmd and "50" in cmd

    def test_nuclei_without_controls_is_byte_for_byte_the_same(self) -> None:
        plain = _adapter("nuclei").build_cmd(ToolContext(target="https://x"))  # type: ignore[attr-defined]
        empty = _adapter("nuclei").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="https://x", controls=ScanControls())
        )
        assert plain == empty
        assert "-severity" not in plain and "-tags" not in plain and "-rate-limit" not in plain

    def test_httpx_takes_the_rate_limit(self) -> None:
        cmd = _adapter("httpx").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="https://x", controls=ScanControls(rate_limit=20))
        )
        assert "-rate-limit" in cmd and "20" in cmd

    def test_naabu_takes_the_rate(self) -> None:
        cmd = _adapter("naabu").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="example.com", controls=ScanControls(rate_limit=100))
        )
        assert "-rate" in cmd and "100" in cmd

    def test_ffuf_takes_the_rate(self, tmp_path: Path) -> None:
        wordlist = tmp_path / "w.txt"
        wordlist.write_text("admin\n", encoding="utf-8")
        cmd = _adapter("ffuf").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="https://x", extra_input=str(wordlist), controls=ScanControls(rate_limit=30))
        )
        assert "-rate" in cmd and "30" in cmd

    def test_a_rate_limit_outweighs_the_registry_s(self, tmp_path: Path) -> None:
        """The last of two equal flags is the one ffuf takes."""
        (tmp_path / "w.txt").write_text("admin\n", encoding="utf-8")
        spec = ToolSpec(name="ffuf", repo="org/ffuf", interactive_input={"-rate": "100"})
        ctx = ToolContext(target="https://x", extra_input=str(tmp_path / "w.txt"), controls=ScanControls(rate_limit=30))
        cmd = adapter_for(spec, Path("ffuf")).build_cmd(ctx)

        assert [value for flag, value in zip(cmd, cmd[1:], strict=False) if flag == "-rate"] == ["100", "30"]

    def test_a_passive_tool_ignores_the_controls(self) -> None:
        cmd = _adapter("subfinder").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="example.com", controls=ScanControls(rate_limit=10, severity="high", tags="cve"))
        )
        assert not any(flag in cmd for flag in ("-rate", "-rate-limit", "-severity", "-tags"))


def test_ffuf_falls_back_to_the_bundled_wordlist(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """With no --wordlist, ffuf uses the bundled list instead of skipping the stage."""
    bundled = tmp_path / "common.txt"
    bundled.write_text("admin\nlogin\n", encoding="utf-8")
    monkeypatch.setattr("cyberfw.tools.ffuf.default_wordlist", lambda: bundled)

    command = _adapter("ffuf").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]

    assert "-w" in command and str(bundled) in command


def test_ffuf_errors_only_when_there_is_no_wordlist_and_no_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cyberfw.tools.ffuf.default_wordlist", lambda: None)
    with pytest.raises(ToolNotFoundError, match="wordlist"):
        _adapter("ffuf").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]


def test_ffuf_rejects_nonexistent_wordlist_path() -> None:
    with pytest.raises(ToolNotFoundError, match="not found"):
        _adapter("ffuf").build_cmd(  # type: ignore[attr-defined]
            ToolContext(target="https://example.com", extra_input="/no/such/words.txt")
        )


def test_rustscan_normalizes_url_tohostname_of() -> None:
    assert hostname_of("https://utm.md/path") == "utm.md"
    assert hostname_of("192.0.2.10") == "192.0.2.10"


def test_rustscan_strips_port_from_naabu_style_host_port() -> None:
    """``--addresses`` takes hosts only; a ``host:port`` record from naabu must lose its port."""
    assert hostname_of("192.168.1.50:8080") == "192.168.1.50"
    assert hostname_of("api.example.com:443") == "api.example.com"
    assert hostname_of("[::1]:8080") == "::1"


def test_rustscan_passes_a_host_list_file_instead_of_a_giant_argv(tmp_path: Path) -> None:
    """Thousands of subfinder hosts comma-joined into one argument overflow Windows' command-line limit."""
    hosts = tmp_path / "ports.input"
    hosts.write_text("a.example.com\nb.example.com\n", encoding="utf-8")
    command = _adapter("rustscan").build_cmd(  # type: ignore[attr-defined]
        ToolContext(inputs=["a.example.com", "b.example.com"], input_file=hosts)
    )
    assert command[command.index("--addresses") + 1] == str(hosts)
    assert not any("," in part for part in command)


def test_rustscan_declares_addresses_as_its_list_flag_and_normalises_hosts() -> None:
    adapter = _adapter("rustscan")
    assert adapter.input_flag == "--addresses"  # type: ignore[attr-defined]
    # scheme/path and port are stripped; dedup is the engine's job
    assert adapter.prepare_inputs(
        ["https://a.example.com/x", "10.0.0.1:8080", "a.example.com"]
    ) == [  # type: ignore[attr-defined]
        "a.example.com",
        "10.0.0.1",
        "a.example.com",
    ]


def test_rustscan_parses_greppable_output() -> None:
    """Real RustScan --greppable output is ``host -> [port,port]``, not "Open host:port"."""
    spec = ToolSpec(name="rustscan", repo="org/rustscan", asset_patterns=[], binary="rustscan")
    adapter = adapter_for(spec, Path("tools_bin") / "rustscan")

    record = adapter.parse_line("192.0.2.10 -> [443]", 1)

    assert record.target == "192.0.2.10"
    assert record.ports_list == "443"
    assert record.port_state == "open"


def test_rustscan_parses_multiple_ports_on_one_host() -> None:
    spec = ToolSpec(name="rustscan", repo="org/rustscan", asset_patterns=[], binary="rustscan")
    adapter = adapter_for(spec, Path("tools_bin") / "rustscan")

    record = adapter.parse_line("192.0.2.10 -> [22,80,443]", 1)

    assert record.target == "192.0.2.10"
    assert record.ports_list == "22,80,443"


def test_rustscan_scans_an_address_once_and_names_every_host_on_it() -> None:
    """RustScan prints addresses; the names are what a site is found by."""
    adapter = _adapter("rustscan")
    upstream = [
        ToolRecord(tool="seed", kind="host", target="https://example.com/"),
        validate_record("dnsx", '{"host": "example.com", "a": ["192.0.2.1", "192.0.2.2"]}', 1),
        validate_record("dnsx", '{"host": "www.example.com", "a": ["192.0.2.1"]}', 2),
        validate_record("dnsx", '{"host": "mail-only.example.com", "mx": ["mx.example.com"]}', 3),
        validate_record("dnsx", '{"host": "six.example.com", "aaaa": ["2001:db8::1"]}', 4),
        validate_record("naabu", '{"host": "cdn.example.com", "ip": "192.0.2.3", "port": 443}', 1),
    ]

    assert adapter.inputs_from(upstream) == ["192.0.2.1", "six.example.com", "192.0.2.3"]  # type: ignore[attr-defined]
    records = adapter.parse_output("192.0.2.1 -> [22,8443]\n\n192.0.2.9 -> [80]\n[!] a warning\n")  # type: ignore[attr-defined]

    assert [(record.target, record.host, record.ip, record.ports_list) for record in records] == [
        ("example.com", "example.com", "192.0.2.1", "22,8443"),
        ("www.example.com", "www.example.com", "192.0.2.1", "22,8443"),
        ("192.0.2.9", "192.0.2.9", "192.0.2.9", "80"),
    ]
    assert adapter.notes == ["1 line(s) of its output were not understood and left out"]  # type: ignore[attr-defined]


def test_the_ports_rustscan_found_reach_the_next_stage_one_by_one() -> None:
    found = validate_record("rustscan", '{"host": "a.example.com", "ports_list": "22, 443"}', 1)
    six = validate_record("rustscan", '{"host": "2001:db8::1", "ports_list": "22"}', 2)

    for name in ("nmap", "httpx", "nuclei", "tlsx", "ffuf"):
        assert _adapter(name).inputs_from([found, six]) == [  # type: ignore[attr-defined]
            "a.example.com:22", "a.example.com:443", "[2001:db8::1]:22",
        ], name


def test_rustscan_uses_supported_output_arguments() -> None:
    spec = ToolSpec(name="rustscan", repo="org/rustscan", asset_patterns=[], binary="rustscan")
    adapter = adapter_for(spec, Path("tools_bin") / "rustscan")

    command = adapter.build_cmd(ToolContext(target="example.com"))

    assert "--addresses" in command
    assert "--greppable" in command
    assert "--json" not in command


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("subfinder", "example.com"),
        ("naabu", "example.com"),
        ("rustscan", "example.com"),
        ("httpx", "https://example.com"),
        ("nuclei", "https://example.com"),
        ("gitleaks", "."),
    ],
)
def test_each_tool_builds_standalone_command(name: str, target: str, tmp_path: Path) -> None:
    spec = ToolSpec(name=name, repo=f"org/{name}", asset_patterns=[], binary=name)
    adapter = adapter_for(spec, Path("tools_bin") / name)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n", encoding="utf-8")

    command = adapter.build_cmd(ToolContext(target=target, extra_input=str(wordlist)))

    assert command[0].endswith(name)
    assert len(command) > 1


class TestTargetKnowledgeLivesInTheAdapter:
    """Prompts and target validation belong to the adapter, so the CLI/launcher need no
    per-tool branches and a new tool brings its own wording."""

    def test_gitleaks_rejects_a_url_before_any_binary_is_touched(self) -> None:
        from cyberfw.tools.gitleaks import GitleaksTool

        with pytest.raises(ValueError, match="local repository directory"):
            GitleaksTool.validate_target("https://utm.md/")

    def test_gitleaks_accepts_an_existing_directory(self, tmp_path: Path) -> None:
        from cyberfw.tools.gitleaks import GitleaksTool

        GitleaksTool.validate_target(str(tmp_path))

    def test_default_validation_accepts_anything(self) -> None:
        from cyberfw.tools.subfinder import SubfinderTool

        SubfinderTool.validate_target("https://example.com/whatever")

    def test_prompts_are_tool_specific(self) -> None:
        from cyberfw.tools.ffuf import FfufTool
        from cyberfw.tools.gitleaks import GitleaksTool
        from cyberfw.tools.rustscan import RustscanTool
        from cyberfw.tools.subfinder import SubfinderTool

        assert GitleaksTool.target_prompt == "Local repository path"
        assert RustscanTool.target_prompt == "Target host, IP or URL"
        assert SubfinderTool.target_prompt == "Target (domain, URL or host)"
        assert FfufTool.extra_input_prompt == "Wordlist path"
        assert SubfinderTool.extra_input_prompt is None

    def test_adapter_class_lookup_without_a_binary(self) -> None:
        from cyberfw.exceptions import RegistryError
        from cyberfw.tools import adapter_class
        from cyberfw.tools.gitleaks import GitleaksTool

        assert adapter_class("gitleaks") is GitleaksTool
        with pytest.raises(RegistryError, match="bogus"):
            adapter_class("bogus")


class TestPortScannersGetHostsNotUrls:
    """naabu and rustscan scan hosts. Handing them the URL the user typed makes naabu
    exit 1 with "no valid ipv4 or ipv6 targets were found" — a real `ports-to-vuln
    --target https://999.md` run died on its first stage for exactly this reason.
    """

    def test_naabu_strips_the_scheme_from_a_url_target(self) -> None:
        command = _adapter("naabu").build_cmd(ToolContext(target="https://999.md"))  # type: ignore[attr-defined]

        assert command[command.index("-host") + 1] == "999.md"

    def test_naabu_strips_path_and_port_too(self) -> None:
        command = _adapter("naabu").build_cmd(ToolContext(target="https://999.md:8443/admin"))  # type: ignore[attr-defined]

        assert command[command.index("-host") + 1] == "999.md"

    @pytest.mark.parametrize("target", ["999.md", "192.0.2.10", "sub.example.com"])
    def test_a_bare_host_is_passed_through(self, target: str) -> None:
        command = _adapter("naabu").build_cmd(ToolContext(target=target))  # type: ignore[attr-defined]

        assert command[command.index("-host") + 1] == target

    def test_naabu_normalises_upstream_urls_before_the_list_file(self) -> None:
        """Fed httpx's live hosts (URLs), the -iL file must still hold bare hosts."""
        adapter = _adapter("naabu")

        assert adapter.prepare_inputs(  # type: ignore[attr-defined]
            ["https://a.example.com/", "http://b.example.com:8080/x", "c.example.com"]
        ) == ["a.example.com", "b.example.com", "c.example.com"]

    def test_rustscan_uses_the_same_normalisation(self) -> None:
        from cyberfw.tools.targets import hostname_of

        assert hostname_of("https://utm.md/path") == "utm.md"
        assert _adapter("rustscan").prepare_inputs(["https://utm.md/path"]) == ["utm.md"]  # type: ignore[attr-defined]

    def test_an_unparseable_target_is_left_alone(self) -> None:
        """Better to let the tool reject it with its own message than to mangle it."""
        from cyberfw.tools.targets import hostname_of

        assert hostname_of("") == ""
        assert hostname_of("not a url at all") == "not a url at all"


class TestExternalRequirements:
    """A tool that cannot work without something outside tools_bin says so itself, so
    the pipeline can ask before a scan rather than fail a stage minutes in."""

    def test_gowitness_needs_chrome(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from cyberfw.tools.gowitness import GowitnessTool

        monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: None)
        message = GowitnessTool.missing_requirement()

        assert message is not None
        assert "Chrome" in message
        assert "install" in message.lower(), "the message says how to fix it"

    def test_gowitness_is_satisfied_when_chrome_is_there(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from cyberfw.tools.gowitness import GowitnessTool

        monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: "/usr/bin/chromium")

        assert GowitnessTool.missing_requirement() is None

    def test_build_cmd_raises_exactly_what_the_check_reports(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """One message, one place: the pre-flight and the stage failure must agree."""
        from cyberfw.tools.gowitness import GowitnessTool

        monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_: None)
        expected = GowitnessTool.missing_requirement()

        with pytest.raises(ToolNotFoundError) as excinfo:
            _adapter("gowitness").build_cmd(ToolContext(target="https://example.com"))  # type: ignore[attr-defined]

        assert str(excinfo.value) == expected

    def test_tools_without_an_external_requirement_report_none(self) -> None:
        from cyberfw.tools.httpx_tool import HttpxTool
        from cyberfw.tools.rustscan import RustscanTool

        assert HttpxTool.missing_requirement() is None
        # nmap is optional for rustscan: it loses version detection, not the scan.
        assert RustscanTool.missing_requirement() is None



def test_ffuf_is_given_the_wordlist_with_its_home_expanded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (tmp_path / "words.txt").write_text("admin\n", encoding="utf-8")

    command = _adapter("ffuf").build_cmd(  # type: ignore[attr-defined]
        ToolContext(target="https://a.example.com", extra_input="~/words.txt")
    )

    assert command[command.index("-w") + 1] == str(tmp_path / "words.txt")
