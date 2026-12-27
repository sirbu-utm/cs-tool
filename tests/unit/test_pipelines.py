"""Tests for the ready-made pipeline definitions (node wiring, not execution)."""

from __future__ import annotations

from pathlib import Path

from cyberfw.pipeline.engine import stage_sources
from cyberfw.pipelines import build
from cyberfw.pipelines.loader import load_pipeline_file
from cyberfw.pipelines.recon_to_vuln import ReconToVulnOptions, build_recon_to_vuln

CHAIN = ["subfinder", "dnsx", "httpx", "urlfinder", "katana", "tlsx", "httpx", "nuclei", "trufflehog"]


def test_recon_to_vuln_default_chain() -> None:
    nodes = build_recon_to_vuln()

    assert [n.tool for n in nodes] == CHAIN
    assert [n.tool for n in nodes if not n.optional] == ["subfinder", "httpx", "nuclei"]


def test_recon_to_vuln_stages_read_what_they_scan() -> None:
    """The stages that look at sites read httpx's live hosts — never the previous stage's findings.

    Otherwise a clean nuclei run (0 records) makes ffuf fall back to the bare seed,
    and gowitness would screenshot ffuf's fuzz hits instead of the live hosts.
    """
    nodes = build_recon_to_vuln(ReconToVulnOptions(include_ffuf=True, include_gowitness=True))

    assert [n.tool for n in nodes] == [*CHAIN, "ffuf", "gowitness"]
    assert stage_sources(nodes) == {
        "subdomains": (),
        "dns": ("seed", "subdomains"),
        "live_http": ("seed", "subdomains"),
        "archive": (),
        "crawl": ("live_http",),
        "tls": ("live_http",),
        "leads": ("live_http", "dns", "archive", "crawl", "tls"),
        "vulns": ("live_http", "crawl", "leads"),
        "secrets": ("crawl",),
        "fuzz": ("live_http", "leads"),
        "screenshots": ("live_http", "leads"),
    }


def test_build_by_name_passes_options_through() -> None:
    nodes = build("recon-to-vuln", include_gowitness=True, max_httpx=5)

    assert [n.tool for n in nodes] == [*CHAIN, "gowitness"]
    assert {n.stage: n.max_records for n in nodes if n.max_records} == {"live_http": 5}


def test_the_shipped_port_scan_pipeline_crawls_and_checks_tls_on_every_port() -> None:
    nodes = load_pipeline_file(Path(__file__).resolve().parents[2] / "pipelines" / "ports-to-vuln.yaml")

    assert stage_sources(nodes) == {
        "ports": (),
        "services": ("ports",),
        "tls": ("ports",),
        "live_http": ("ports",),
        "crawl": ("live_http",),
        "vulns": ("live_http", "crawl", "ports"),
        "secrets": ("crawl",),
    }
    assert [n.tool for n in nodes if n.optional] == ["tlsx", "katana", "trufflehog"]
