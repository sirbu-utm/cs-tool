"""The full-scan pipeline: every tool is in it, and each gets what it needs from the others.

The stages run in the real engine with the real adapters and registry; only the processes
are replaced, by what the real tools print.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import anyio
import pytest

from cyberfw.config import Settings
from cyberfw.core.scan import plan_of, prepare_pipeline
from cyberfw.manager import ToolManager
from cyberfw.manager.registry import load_registry
from cyberfw.pipeline.engine import PipelineEngine, PipelineResult, stage_sources
from cyberfw.pipeline.schemas import ToolRecord
from cyberfw.pipelines import build
from cyberfw.pipelines.loader import load_pipeline_file
from cyberfw.plugin import BaseTool
from cyberfw.tools import BUILTIN, adapter_for

REPO_ROOT = Path(__file__).resolve().parents[2]
PIPELINE = REPO_ROOT / "pipelines" / "full-scan.yaml"
KEY = "ghp_" + "x" * 36


def test_every_tool_cyberfw_ships_has_a_stage() -> None:
    nodes = load_pipeline_file(PIPELINE)

    assert {node.tool for node in nodes} == set(BUILTIN) == set(load_registry(REPO_ROOT / "registry.yaml").names())
    assert [node.tool for node in nodes if not node.optional] == ["subfinder", "httpx", "nuclei"]


def test_each_stage_reads_what_it_scans() -> None:
    assert stage_sources(load_pipeline_file(PIPELINE)) == {
        "subdomains": (),
        "archive": (),
        "dns": ("seed", "subdomains", "archive"),
        "ports": ("seed", "subdomains", "dns"),
        "all_ports": ("seed", "dns", "ports"),
        "services": ("ports", "all_ports"),
        "live_http": ("seed", "subdomains", "dns", "ports", "all_ports"),
        "crawl": ("live_http",),
        "tls": ("live_http", "ports", "all_ports"),
        "leads": ("live_http", "dns", "archive", "crawl", "tls"),
        "fuzz": ("live_http", "leads"),
        "screenshots": ("live_http", "leads"),
        "vulns": ("live_http", "crawl", "leads", "ports", "all_ports"),
        "secrets": ("crawl",),
        "leaks": ("crawl",),
    }


def test_the_flags_for_stages_it_has_anyway_are_not_ignored(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="cyberfw.pipelines"):
        build("full-scan", pipelines_dir=PIPELINE.parent, include_ffuf=True, include_gowitness=True)
        assert caplog.text == ""
        build("full-scan", pipelines_dir=PIPELINE.parent, include_ffuf=True, max_httpx=5)

    assert "max_httpx" in caplog.text and "include_ffuf" not in caplog.text


# -- a run ------------------------------------------------------------------------------
def _lines(*records: dict[str, object]) -> str:
    return "\n".join(json.dumps(record) for record in records)


def _port(host: str, port: int) -> dict[str, object]:
    return {"host": host, "ip": "192.0.2.1", "port": port, "protocol": "tcp"}


def _page(url: str, stored: Path) -> dict[str, object]:
    return {
        "request": {"method": "GET", "endpoint": url},
        "response": {"status_code": 200, "headers": {}, "stored_response_path": str(stored)},
    }


@pytest.fixture
def printed(tmp_path: Path) -> dict[str, str]:
    """What the tool of each stage prints. example.com and www.example.com are one server:
    ssh on 22, a site on 443 and another on 31337, which only rustscan looks at."""
    saved = tmp_path / "pages" / "example.com_443" / "0f.txt"
    saved.parent.mkdir(parents=True)
    saved.write_text(
        "https://example.com:443/app.js\n\n\nGET /app.js HTTP/1.1\nHost: example.com\n\n\n\n"
        f"HTTP/1.1 200 OK\nSet-Cookie: s={KEY}\n\nconst a = 1;\nconst key = '{KEY}';\n",
        encoding="utf-8",
    )
    leak = {"RuleID": "github-pat", "Description": "A token", "File": str(saved), "Secret": KEY, "Match": KEY,
            "Fingerprint": f"{saved}:github-pat:13"}
    return {
        "subdomains": _lines({"host": "www.example.com", "source": "x"}, {"host": "gone.example.com", "source": "x"}),
        "dns": _lines(*({"host": f"{name}example.com", "a": ["192.0.2.1"]} for name in ("", "www."))),
        "archive": _lines(*({"url": url} for url in (
            "https://example.com/app.js", "https://example.com/old/backup.zip", "https://shop.example.com/cart",
        ))),
        "ports": _lines(*(_port(host, port) for host in ("example.com", "www.example.com") for port in (22, 443))),
        "all_ports": "192.0.2.1 -> [22,443,31337]\n",
        "live_http": _lines(*(
            {"url": f"https://{host}:{port}", "status_code": 200}
            for host in ("example.com", "www.example.com") for port in (443, 31337)
        )),
        "crawl": _lines(_page("https://example.com:443/app.js", saved)),
        "tls": _lines({"host": "example.com", "port": "443", "subject_an": ["example.com", "vpn.example.com"]}),
        "leads": _lines({"url": "https://vpn.example.com", "status_code": 200, "input": "vpn.example.com"}),
        "leaks": json.dumps([{**leak, "StartLine": 13}, {**leak, "StartLine": 10}]),
    }


@pytest.fixture
def given(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, printed: dict[str, str]) -> Iterator[dict[str, list[str]]]:
    """The targets each stage's tool was started with, collected as the pipeline runs."""
    started: dict[str, list[str]] = {}

    async def run(
        cmd: list[str], *, stage: str, parse_line: Callable[[str, int], ToolRecord | None],
        parse_buffer: Callable[[str], list[ToolRecord]] | None = None, **_kwargs: object,
    ) -> list[ToolRecord]:
        targets = started.setdefault(stage, [])
        lists = [Path(part) for part in cmd if part.endswith(".input")]
        targets += [line for path in lists for line in path.read_text(encoding="utf-8").splitlines()] or [" ".join(cmd)]
        text = printed.get(stage, "")
        if parse_buffer is not None:
            return parse_buffer(text)
        found = [parse_line(line, number) for number, line in enumerate(text.splitlines(), start=1)]
        return [record for record in found if record is not None]

    def build_tool(self: PipelineEngine, name: str) -> BaseTool:
        return adapter_for(self.tool_manager.spec(name), Path(name))

    monkeypatch.setattr("cyberfw.pipeline.engine.run_stage", run)
    monkeypatch.setattr(PipelineEngine, "build_tool", build_tool)
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_a: "chrome")
    yield started


def _run(tmp_path: Path, **settings: object) -> PipelineResult:
    manager = ToolManager(Settings(root_dir=tmp_path, **settings), load_registry(REPO_ROOT / "registry.yaml"))  # type: ignore[arg-type]
    try:
        return anyio.run(PipelineEngine(manager.settings, manager).run, load_pipeline_file(PIPELINE), "example.com")
    finally:
        manager.close()


def test_each_tool_gets_what_the_others_found(tmp_path: Path, given: dict[str, list[str]]) -> None:
    result = _run(tmp_path)

    assert result.succeeded(), [(node.node.stage, node.error) for node in result.nodes if not node.ok]
    assert set(given) == {node.node.stage for node in result.nodes}
    sites = [f"https://{host}:{port}" for host in ("example.com", "www.example.com") for port in (443, 31337)]
    names = ["example.com", "www.example.com", "gone.example.com"]
    assert given["dns"] == [*names, "shop.example.com"]  # the last one only an archive knows
    assert given["ports"] == names
    # One address, however many names; its ports come back under each of them.
    assert given["all_ports"] == ["192.0.2.1"]
    assert given["live_http"] == [
        "gone.example.com",  # no port known: by name
        "example.com:22", "example.com:443", "www.example.com:22", "www.example.com:443",
        "example.com:31337", "www.example.com:31337",
    ]
    # The same port of the same server is looked at once.
    assert [cmd.split(" -p ")[1].split(" -oX")[0] for cmd in given["services"]] == [
        "22 example.com", "443 example.com", "31337 example.com",
    ]
    assert given["crawl"] == sites
    # What the crawl saw on port 443 is not an old address to look up again.
    assert given["leads"] == ["shop.example.com", "vpn.example.com", "https://example.com/old/backup.zip"]
    found = [*sites, "https://vpn.example.com"]
    assert [cmd.split(" -u ")[1].split()[0] for cmd in given["fuzz"]] == [f"{site}/FUZZ" for site in found]
    assert [cmd.split(" -u ")[1].split()[0] for cmd in given["screenshots"]] == found
    assert given["vulns"] == [*found, "example.com:22"]


def test_a_key_in_a_script_is_named_by_its_address_on_the_site(tmp_path: Path, given: dict[str, list[str]]) -> None:
    leaks = [record for record in _run(tmp_path).records if record.tool == "gitleaks"]

    # The other one is the site's own cookie, in the headers of the answer.
    assert [(leak.target, getattr(leak, "line", "")) for leak in leaks] == [("https://example.com:443/app.js", "2")]
    assert str(tmp_path / "pages") in given["leaks"][0] and "--redact" in given["leaks"][0]
    kept = json.dumps(leaks[0].as_dict())
    assert KEY not in kept and "0f.txt" not in kept


def test_an_excluded_host_is_scanned_by_no_stage(tmp_path: Path, given: dict[str, list[str]]) -> None:
    result = _run(tmp_path, exclude=["www.example.com"])

    assert "www.example.com" in result.excluded
    after = {stage: targets for stage, targets in given.items() if stage not in ("subdomains", "archive")}
    assert not [stage for stage, targets in after.items() if "www.example.com" in " ".join(targets)]


# -- what can be left out ------------------------------------------------------------------
@pytest.fixture
def manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ToolManager]:
    monkeypatch.setattr("cyberfw.core.scan.tool_state", lambda *_a: "ready")
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_a: "chrome")
    settings = Settings(root_dir=tmp_path, pipelines_dir=PIPELINE.parent)
    manager = ToolManager(settings, load_registry(REPO_ROOT / "registry.yaml"))
    yield manager
    manager.close()


def _stages(manager: ToolManager, **options: object) -> tuple[list[str], list[str]]:
    """The stages of the plan, and those of them that cannot run."""
    prepared = prepare_pipeline("full-scan", "example.com", settings=manager.settings, manager=manager, **options)  # type: ignore[arg-type]
    return [stage.stage for stage in plan_of(prepared).stages], [blocker.stage for blocker in prepared.blocking]


ALL = [node.stage for node in load_pipeline_file(PIPELINE)]


def test_a_missing_tool_stops_it_instead_of_making_it_less_than_full(
    manager: ToolManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = {"rustscan", "gitleaks"}
    monkeypatch.setattr(
        "cyberfw.core.scan.tool_state", lambda _manager, name, _dir: "not installed" if name in missing else "ready"
    )
    monkeypatch.setattr("cyberfw.tools.gowitness._find_chrome", lambda *_a: None)

    assert _stages(manager) == (ALL, ["all_ports", "screenshots", "leaks"])
    stages, blocked = _stages(manager, skip=["rustscan", "gitleaks"], gowitness=False)
    assert blocked == [] and stages == [stage for stage in ALL if stage not in ("all_ports", "screenshots", "leaks")]


@pytest.mark.parametrize(
    ("options", "without"),
    [
        ({"gowitness": False}, {"screenshots"}),
        ({"skip": ["ffuf", "rustscan"]}, {"fuzz", "all_ports"}),
        ({"skip": ["katana"]}, {"crawl", "secrets", "leaks"}),
        ({"skip": ["naabu", "rustscan"]}, {"ports", "all_ports", "services"}),
    ],
    ids=["--no-gowitness", "two tools", "the crawl and what reads it", "no port scan"],
)
def test_stages_are_left_out_by_hand(manager: ToolManager, options: dict[str, object], without: set[str]) -> None:
    assert _stages(manager, **options) == ([stage for stage in ALL if stage not in without], [])
