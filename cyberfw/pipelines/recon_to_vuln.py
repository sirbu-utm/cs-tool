"""`recon-to-vuln` pipeline: Subfinder → Httpx → Katana → Nuclei, and what goes along.

::

    subfinder  --passive subdomain discovery from a seed domain
    dnsx       --the DNS records of every name: which are alive
    httpx      --probe live hosts, tech detection, drop non-200s
    urlfinder  --addresses of the domain that web archives remember
    katana     --crawl the live hosts: pages, forms, API addresses in scripts
    tlsx       --TLS versions and ciphers the live hosts accept
    nuclei     --template-driven vuln scan against live hosts, and the
                 applications katana found in their directories
    trufflehog --keys and passwords in the scripts katana downloaded
    httpx      --a second round over what all of them led to: hosts named by a
                 certificate, a script or an archive, and old addresses that
                 may still answer (``leads``)
    ffuf*      --brute-force open .git dirs on live hosts      (--ffuf)
    gowitness* --headless screenshots of live hosts            (--gowitness)

subfinder and urlfinder seed from the user's ``-d`` target; dnsx and httpx read
subfinder's records and the target itself, which subfinder does not list. The stages that look at sites httpx's live hosts
(``input_from="live_http"``). subfinder, httpx and nuclei are the pipeline; the
others are ``optional``: one whose tool is not installed is left out, and
``--skip`` leaves out any. Every record is written to the Context Store as
it arrives, so a crash mid-run loses nothing already written.
"""

from __future__ import annotations

from dataclasses import dataclass

from cyberfw.pipeline.engine import SEED, Node

__all__ = ["ReconToVulnOptions", "build_recon_to_vuln"]


@dataclass
class ReconToVulnOptions:
    include_ffuf: bool = False
    include_gowitness: bool = False
    max_httpx: int = 0  # cap on live hosts passed onward (0 = unlimited)
    max_nuclei: int = 0


def build_recon_to_vuln(options: ReconToVulnOptions | None = None) -> list[Node]:
    """Return the ordered node list for ``recon-to-vuln``."""
    opts = options or ReconToVulnOptions()
    # Every stage after httpx scans the *live hosts*, not the previous stage's
    # findings: chaining them linearly would make ffuf fuzz nuclei's matched
    # URLs (or fall back to the bare seed when nuclei found nothing) and make
    # gowitness screenshot ffuf's hits instead of the hosts themselves.
    # A stage that reads several runs on what the ones that finished gave it.
    nodes: list[Node] = [
        Node(tool="subfinder", stage="subdomains"),
        Node(tool="dnsx", stage="dns", input_from=(SEED, "subdomains"), optional=True),
        Node(tool="httpx", stage="live_http", max_records=opts.max_httpx, input_from=(SEED, "subdomains")),
        Node(tool="urlfinder", stage="archive", input_from=SEED, optional=True),
        Node(tool="katana", stage="crawl", input_from="live_http", optional=True),
        Node(tool="tlsx", stage="tls", input_from="live_http", optional=True),
        Node(
            tool="httpx", stage="leads", input_from=("live_http", "dns", "archive", "crawl", "tls"), optional=True,
        ),
        Node(tool="nuclei", stage="vulns", max_records=opts.max_nuclei, input_from=("live_http", "crawl", "leads")),
        Node(tool="trufflehog", stage="secrets", input_from="crawl", optional=True),
    ]
    if opts.include_ffuf:
        nodes.append(Node(tool="ffuf", stage="fuzz", input_from=("live_http", "leads")))
    if opts.include_gowitness:
        nodes.append(Node(tool="gowitness", stage="screenshots", input_from=("live_http", "leads")))
    return nodes
