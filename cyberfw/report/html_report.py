"""HTML report generation from a pipeline result.

Writes ``report.html`` under ``reports/<session>/``: a document that says what was
scanned, what was wrong, and then everything else the tools found out — a block per host
with its addresses, ports, services, pages, certificate and paths, the evidence behind
each finding, and a table of every record with every field its tool printed. The style
sheet and scripts are inline (:mod:`cyberfw.report.html_page`), so the page opens offline
and can be mailed; only the gowitness screenshots are linked, from the session's
``screenshots/`` directory next to the report.

Everything taken from a scan (page titles, URLs, responses, the seed) is
attacker-influenced and HTML-escaped; on top of that a Content-Security-Policy admits
only the page's own two scripts. Without JavaScript the page is complete: the scripts
only filter the record table, switch the theme and open blocks a link points into.
"""

from __future__ import annotations

import html
import json
import logging
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from cyberfw.exceptions import ReportError
from cyberfw.logging import get_logger
from cyberfw.pipeline.engine import SEED, NodeResult, PipelineResult, stage_sources
from cyberfw.pipeline.schemas import (
    CveIntel,
    KatanaResult,
    MailSecurity,
    NetworkInfo,
    TlsxResult,
    ToolRecord,
    TrufflehogResult,
    as_int,
    as_mapping,
)
from cyberfw.posture.tls import SOON_DAYS, URGENT_DAYS, Cert, certificates, version_name
from cyberfw.report.diff import REAL, RunDiff
from cyberfw.report.hosts import SEVERITIES, Host, Port, collect_hosts, printed, severity_of, texts
from cyberfw.report.html_page import PAGE
from cyberfw.report.run_info import RunInfo, replace_text
from cyberfw.threatintel import exploit_url
from cyberfw.tools.targets import hostname_of

LOG = get_logger("report.html")

__all__ = ["generate_html_report"]

#: Severities that call for a fix. The rest are observations: facts worth knowing.
_PROBLEMS = SEVERITIES[:4]

#: Caps that keep a huge scan from building a page the browser chokes on. Each says so
#: where it cuts; ``report.json`` holds everything.
_MAX_HOSTS = 500
_MAX_ENTRIES = 400
_MAX_SHOTS = 300
_MAX_CHANGES = 300
_MAX_FIX_FIRST = 10
_MAX_REQUESTS = 200
#: Crawled pages and archived addresses listed per host, CVEs per address, and records of
#: one tool in the table of all records.
_MAX_PAGES = 300
_MAX_ARCHIVED = 300
_MAX_CVES = 15
_MAX_PORT_CVES = 8
_MAX_RECORDS = 2000
#: Request and response pairs shown per finding, and characters of each response.
_MAX_EVIDENCE = 20
_MAX_RESPONSE = 4000


def generate_html_report(
    result: PipelineResult,
    output_path: Path | None = None,
    *,
    session_id: str | None = None,
    reports_dir: Path | None = None,
    run: RunInfo | None = None,
    changes: RunDiff | None = None,
    interim: bool = False,
) -> Path:
    """Write the HTML report and return its path.

    ``output_path`` takes priority; otherwise ``reports_dir / session_id /
    report.html`` is used (creating directories as needed). ``run`` supplies
    the provenance (pipeline, seed, timing, tool versions); ``changes``, the
    comparison with an earlier run, adds a section about it. An ``interim`` report, one of
    many while the scan goes on, is not announced in the log.
    """
    path = _resolve_path(output_path, session_id, reports_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        replace_text(path, _render_page(result, run or RunInfo(), changes))
    except OSError as exc:
        raise ReportError(f"cannot write {path}: {exc}") from exc
    LOG.log(logging.DEBUG if interim else logging.INFO, "HTML report written to %s", path)
    return path


def _resolve_path(output_path: Path | None, session_id: str | None, reports_dir: Path | None) -> Path:
    if output_path is not None:
        return output_path
    return (reports_dir or Path.cwd() / "reports") / (session_id or "default") / "report.html"


# -- the page ---------------------------------------------------------------------------
@dataclass
class _Report:
    """A run, sorted out once for all sections."""

    result: PipelineResult
    run: RunInfo
    changes: RunDiff | None
    #: When the scan ended: a certificate's days are counted from then, so a report
    #: opened next month still says what was true at scan time.
    now: datetime
    hosts: list[Host]
    entries: list[_Entry]
    muted: list[ToolRecord]
    secrets: list[ToolRecord]
    certs: list[Cert]
    mail: list[MailSecurity]
    networks: list[NetworkInfo]
    tls: list[TlsxResult]
    #: Tools whose stage completed: only those can vouch for "nothing found".
    ran: set[str]

    @property
    def problems(self) -> list[_Entry]:
        return [entry for entry in self.entries if entry.severity in _PROBLEMS]

    @property
    def observations(self) -> list[_Entry]:
        return [entry for entry in self.entries if entry.severity not in _PROBLEMS]


def _render_page(result: PipelineResult, run: RunInfo, changes: RunDiff | None = None) -> str:
    records = result.records
    findings = [r for r in records if r.kind == "vuln"]
    secrets = [r for r in records if r.kind == "secret"]
    report = _Report(
        result=result,
        run=run,
        changes=changes,
        now=result.finished_at or datetime.now(timezone.utc),
        hosts=collect_hosts(records),
        entries=_entries([r for r in findings if _muted(r) is None]),
        muted=[r for r in findings + secrets if _muted(r) is not None],
        secrets=[r for r in secrets if _muted(r) is None],
        certs=certificates(records),
        mail=[r for r in records if isinstance(r, MailSecurity)],
        networks=[r for r in records if isinstance(r, NetworkInfo)],
        tls=[r for r in records if isinstance(r, TlsxResult)],
        ran={nr.node.tool for nr in result.nodes if nr.ok},
    )
    sections = [
        (anchor, title, body)
        for anchor, title, body in (
            ("changes", "Changes since the last scan", _changes_section(changes)),
            ("findings", "Findings", _findings_section(report)),
            ("secrets", "Keys and passwords", _secrets_section(report.secrets)),
            ("hosts", "Hosts", _hosts_section(report)),
            ("observations", "Observations", _observations_section(report.observations)),
            ("certificates", "Certificates and TLS", _certificates_section(report.certs, report.now) + _tls_section(report.tls)),
            ("networks", "Networks", _networks_section(report)),
            ("email", "Email", _mail_section(report.mail) + _contacts(report.hosts)),
            ("reputation", "Reputation", _reputation_section(records)),
            ("screenshots", "Screenshots", _screenshots_section(records)),
            ("muted", "Muted findings", _muted_section(report.muted)),
            ("scan", "How the scan ran", _scan_section(report)),
            ("records", "All records", _records_section(records)),
        )
        if body
    ]
    contents = "\n".join(
        f'<li><span class="no">{index}</span><a href="#{anchor}">{title}</a></li>'
        for index, (anchor, title, _) in enumerate(sections, start=1)
    )
    body = _opening(report) + "\n".join(
        f'<section id="{anchor}"><h2>{index}. {title}</h2>\n{content}\n</section>'
        for index, (anchor, title, content) in enumerate(sections, start=1)
    )
    info = run.as_dict(result)
    generated = _parse(info["generated_at"])
    return PAGE.format(
        title=_e("cyberfw report" + (f": {run.seed}" if run.seed else "")),
        contents=contents,
        body=body,
        footer=_e(f"Generated {_moment(generated) if generated else ''} by cyberfw {info['cyberfw_version']}"),
    )


# -- opening: what was scanned and what came of it ------------------------------------------
def _opening(report: _Report) -> str:
    run, result = report.run, report.result
    title = f"Scan of {run.seed}" if run.seed else f"Scan report{f': {run.pipeline}' if run.pipeline else ''}"
    return (
        f'<header id="top"><h1>{_e(title)}</h1>\n{_run_facts(run, result)}\n'
        + "\n".join(f"<p>{text}</p>" for text in _summary(report) if text)
        + _tally(report)
        + _fix_first(report)
        + "</header>\n"
    )


def _run_facts(run: RunInfo, result: PipelineResult) -> str:
    rows = [
        ("Target", _e(run.seed or "")),
        ("Pipeline", _e(run.pipeline or "")),
        ("Started", _e(_moment(result.started_at)) if result.started_at else ""),
        ("Took", _e(_duration(result.duration_s)) if result.duration_s is not None else ""),
        ("Outcome", _e(_outcome(result))),
        ("Platform", _e(run.platform or "")),
        ("Session", f'<span class="m">{_e(run.session_id)}</span>' if run.session_id else ""),
    ]
    return _pairs(rows, caption="This scan", css="run")


def _outcome(result: PipelineResult) -> str:
    if not result.nodes:
        return "no stages ran"
    if result.unfinished:
        return f"not finished: {sum(1 for node in result.nodes if node.ok)} of {_n(len(result.nodes), 'stage')} done"
    failed = sum(1 for node in result.nodes if not node.ok and not node.skipped)
    skipped = sum(1 for node in result.nodes if node.skipped)
    if not failed and not skipped:
        return "success"
    parts = [f"{failed} failed" if failed else "", f"{skipped} skipped" if skipped else ""]
    return f"{_and(part for part in parts if part)} of {_n(len(result.nodes), 'stage')}"


def _summary(report: _Report) -> list[str]:
    """The run in a few sentences, each with a link to where the details are."""
    return [
        _summary_stages(report.result),
        _summary_hosts(report),
        " ".join(text for text in _summary_checks(report) if text),
        _summary_changes(report.changes),
    ]


def _summary_stages(result: PipelineResult) -> str:
    broken = [node for node in result.nodes if not node.ok]
    if not result.nodes:
        return "No stages ran, so there is nothing to report."
    if not broken:
        return ""
    names = _and(f"{_e(node.node.stage)} ({_state(node)})" for node in broken)
    start = (
        '<span class="bad">The scan was stopped, or is still running:</span> this is what it had found by then.'
        if result.unfinished else '<span class="bad">The scan is incomplete.</span>'
    )
    return (
        f'{start} {_n(len(broken), "stage")} of {len(result.nodes)} '
        f'did not finish: {names}. <a href="#scan">Reasons</a>'
    )


def _summary_hosts(report: _Report) -> str:
    hosts = report.hosts
    if not hosts:
        return "" if report.secrets or report.muted else "The tools printed no records about any host."
    answering = sum(1 for host in hosts if host.pages)
    ports = sum(len(host.ports) for host in hosts)
    silent = sum(1 for host in hosts if host.name_only)
    siteless = sum(1 for host in hosts if host.resolves and not host.pages)
    pages = sum(len(host.crawled) for host in hosts)
    recovered = sum(len(host.recovered) for host in hosts)
    text = f'The scan found <a href="#hosts">{_n(len(hosts), "host")}</a>'
    of_them = "it" if len(hosts) == 1 else f"{answering:,} of them"
    facts = [
        f"{of_them} {'answers' if answering == 1 else 'answer'} over HTTP" if answering else "",
        f"{siteless:,} {'has' if siteless == 1 else 'have'} an address but no site" if siteless else "",
        f"{_n(ports, 'port')} {'is' if ports == 1 else 'are'} open" if ports else "",
        f"the crawl reached {_n(pages, 'page')}" if pages else "",
        f"{recovered:,} old {'address' if recovered == 1 else 'addresses'} from web archives still "
        f"{'answers' if recovered == 1 else 'answer'}" if recovered else "",
        f"{silent:,} {'is' if silent == 1 else 'are'} known by name only" if silent else "",
    ]
    listed = _and(fact for fact in facts if fact)
    return f"{text}: {listed}." if listed else f"{text}."


def _summary_checks(report: _Report) -> list[str]:
    expired = sum(1 for cert in report.certs if cert.is_expired(report.now))
    soon = sum(1 for cert in report.certs if _expires_soon(cert, report.now))
    running_out = _and(
        part
        for part in (
            f"{_n(expired, 'certificate')} {'has' if expired == 1 else 'have'} expired" if expired else "",
            f"{_n(soon, 'certificate')} {'runs' if soon == 1 else 'run'} out within {SOON_DAYS} days" if soon else "",
        )
        if part
    )
    forged = _and(_e(posture.domain) for posture in report.mail if posture.verdict != "protected")
    on_sites = sum(1 for record in report.secrets if _served(record))
    secrets = len(report.secrets) - on_sites
    return [
        f'<a href="#certificates">{running_out[0].upper()}{running_out[1:]}</a>.' if running_out else "",
        f'<a href="#email">Mail can be forged</a> in the name of {forged}.' if forged else "",
        f'gitleaks found <a href="#secrets">{_n(secrets, "secret")}</a> in the files.' if secrets else "",
        (
            f'What the sites serve seems to hold <a href="#secrets">{_n(on_sites, "key")} or '
            f'password{"" if on_sites == 1 else "s"}</a>.'
        ) if on_sites else "",
    ]


def _summary_changes(changes: RunDiff | None) -> str:
    if changes is None:
        return ""
    when = _parse(changes.baseline.get("started_at"))
    since = f"the scan of {_day(when)}" if when else "the earlier scan"
    parts = changes.summary()
    if not parts:
        return f"Nothing changed since {since}."
    return f'<a href="#changes">Since {since}</a>: {_and(_e(part) for part in parts)}.'


def _tally(report: _Report) -> str:
    counts = Counter(entry.severity for entry in report.entries)
    if not counts:
        return "<p>nuclei ran and none of its checks matched.</p>" if "nuclei" in report.ran else ""
    shown = [s for s in SEVERITIES if s != "unknown" or counts[s]]
    head = "".join(f'<th scope="col" class="{s}">{s}</th>' for s in shown)
    cells = "".join(f"<td>{counts[s]:,}</td>" for s in shown)
    total = sum(counts[s] for s in _PROBLEMS)
    text = (
        f'There {"is" if total == 1 else "are"} <a href="#findings">{_n(total, "problem")}</a> to look at.'
        if total
        else "Nothing found calls for a fix."
    )
    rest = len(report.entries) - total
    if rest:
        text += f' {_n(rest, "observation").capitalize()} {"describes" if rest == 1 else "describe"} the setup.'
    return f'<p>{text}</p>\n<table class="tally"><thead><tr>{head}</tr></thead><tbody><tr>{cells}</tr></tbody></table>'


def _fix_first(report: _Report) -> str:
    """The short list to act on: exploited in the wild first, then likely to be, then severe."""
    ranked = sorted(
        (e for e in report.problems if e.severity in ("critical", "high") or (e.intel and e.intel.priority)),
        key=lambda e: (*_urgency(e.intel), SEVERITIES.index(e.severity)),
    )
    if not ranked:
        return ""
    items = []
    for entry in ranked[:_MAX_FIX_FIRST]:
        where = _and(_e(name) for name in entry.places[:3])
        more = f" and {len(entry.places) - 3} more" if len(entry.places) > 3 else ""
        why = f"<br>{_why_urgent(entry.intel)}" if entry.intel else ""
        items.append(f'<li><a href="#{entry.anchor}">{_e(entry.name)}</a> ({entry.severity}) on {where}{more}.{why}</li>')
    return f'<h3>What to fix first</h3><ol class="first">{"".join(items)}</ol>\n'


# -- findings ---------------------------------------------------------------------------
@dataclass
class _Sighting:
    """One place a check matched, however many of its matchers did."""

    target: str
    matched: list[str] = field(default_factory=list)
    extracted: list[str] = field(default_factory=list)
    address: str = ""
    time: str = ""
    #: Distinct ``(curl command, request, response)``.
    evidence: list[tuple[str, str, str]] = field(default_factory=list)


@dataclass
class _Entry:
    """One problem or observation, with every place it was seen."""

    tool: str
    check: str
    name: str
    severity: str
    info: dict[str, Any]
    data: dict[str, Any]
    anchor: str = ""
    intel: CveIntel | None = None
    sightings: dict[str, _Sighting] = field(default_factory=dict)

    @property
    def places(self) -> list[str]:
        """The hosts it was seen on."""
        return list(dict.fromkeys(hostname_of(target) or target for target in self.sightings))


def _entries(records: Iterable[ToolRecord]) -> list[_Entry]:
    """Findings grouped by check, worst first: the same header missing from forty pages is
    one entry with forty places."""
    entries: dict[tuple[str, str, str, str], _Entry] = {}
    for record in records:
        severity, name = severity_of(record), _finding_name(record)
        check = str(getattr(record, "template_id", "") or "")
        entry = entries.get((record.tool, check, name, severity))
        if entry is None:
            entry = entries[record.tool, check, name, severity] = _Entry(
                tool=record.tool, check=check, name=name, severity=severity,
                info=as_mapping(getattr(record, "info", None)), data=printed(record),
            )
        intel = getattr(record, "intel", None)
        if isinstance(intel, CveIntel) and _urgency(intel) < _urgency(entry.intel):
            entry.intel = intel
        _sight(entry, record)
    ordered = sorted(entries.values(), key=lambda e: (SEVERITIES.index(e.severity), *_urgency(e.intel)))
    for index, entry in enumerate(ordered, start=1):
        entry.anchor = f"entry-{index}"
    return ordered


def _sight(entry: _Entry, record: ToolRecord) -> None:
    data = printed(record)
    sighting = entry.sightings.setdefault(record.target, _Sighting(record.target))
    for items, values in (
        (sighting.matched, texts(data.get("matcher-name") or getattr(record, "matcher_name", ""))),
        (sighting.extracted, _strings(data.get("extracted-results") or getattr(record, "extracted_results", None))),
    ):
        items.extend(value for value in values if value not in items)
    sighting.address = sighting.address or str(data.get("ip") or getattr(record, "ip", "") or "")
    sighting.time = sighting.time or str(data.get("timestamp") or "")
    curl = str(data.get("curl-command") or getattr(record, "curl_command", "") or "")
    evidence = (curl, str(data.get("request") or ""), str(data.get("response") or ""))
    if any(evidence) and evidence not in sighting.evidence:
        sighting.evidence.append(evidence)


def _findings_section(report: _Report) -> str:
    problems = report.problems
    if not problems:
        if report.entries or "nuclei" in report.ran:
            return "<p>No problems were found. That covers the checks that ran, not every way in.</p>"
        return ""
    parts = [_entry(entry) for entry in problems[:_MAX_ENTRIES]]
    if len(problems) > _MAX_ENTRIES:
        parts.append(f"<p>{len(problems) - _MAX_ENTRIES:,} more are in the table of all records.</p>")
    return "\n".join(parts)


def _entry(entry: _Entry) -> str:
    heading = f'<h3><span class="sev {entry.severity}">{entry.severity}</span>{_e(entry.name)}</h3>'
    return f'<article id="{entry.anchor}">{heading}\n{_entry_body(entry)}</article>'


def _entry_body(entry: _Entry) -> str:
    info = entry.info
    classification = as_mapping(info.get("classification"))
    description = str(info.get("description") or "").strip()
    metadata = as_mapping(info.get("metadata"))
    score = " ".join(str(v) for v in (classification.get("cvss-score"), classification.get("cvss-metrics")) if v)
    template = str(entry.data.get("template-url") or "")
    check = _link(template, entry.check) if template else f'<span class="m">{_e(entry.check)}</span>'
    facts = _pairs(
        [
            ("How to fix", _prose(str(info.get("remediation") or "").strip())),
            ("Impact", _prose(str(info.get("impact") or "").strip())),
            ("Urgency", _why_urgent(entry.intel) if entry.intel else ""),
            ("CVE", ", ".join(_cve(cve) for cve in texts(classification.get("cve-id")))),
            ("Weakness", ", ".join(_cwe(cwe) for cwe in texts(classification.get("cwe-id")))),
            ("CVSS", _e(score)),
            ("Product", f'<span class="m">{_e(", ".join(texts(classification.get("cpe"))))}</span>'
             if classification.get("cpe") else ""),
            ("References", "<br>".join(_link(ref) for ref in _strings(info.get("reference")))),
            ("Check", f"{check} ({_e(entry.tool)})" if entry.check else _e(entry.tool)),
            ("Written by", _e(", ".join(texts(info.get("author"))))),
            ("Tags", _e(", ".join(texts(info.get("tags"))))),
            ("Other data", _e("; ".join(f"{key}: {_flat(value)}" for key, value in metadata.items()))),
        ]
    )
    sightings = list(entry.sightings.values())
    places = _table(
        ["Seen at", "Matched", "Value", "Address", "Time (UTC)"],
        (
            [_link(s.target), _e(", ".join(s.matched)), _lines(s.extracted), _e(s.address), _e(_clock(s.time))]
            for s in sightings
        ),
    )
    return (f"<p>{_prose(description)}</p>\n" if description else "") + facts + places + _evidence(sightings)


def _evidence(sightings: list[_Sighting]) -> str:
    """The requests that reproduce a finding, with what came back."""
    pairs = [(s.target, *evidence) for s in sightings for evidence in s.evidence]
    if not pairs:
        return ""
    blocks = []
    for target, curl, request, response in pairs[:_MAX_EVIDENCE]:
        blocks.append(
            f"<h4>{_e(target)}</h4>"
            + (f"<pre>{_e(curl)}</pre>" if curl else "")
            + (f"<pre>{_e(_cut(request))}</pre>" if request and request != curl else "")
            + (f"<pre>{_e(_cut(response))}</pre>" if response else "")
        )
    hidden = len(pairs) - _MAX_EVIDENCE
    if hidden > 0:
        blocks.append(f"<p>{_n(hidden, 'more pair')} in report.json.</p>")
    return _aside(f"Request and response ({len(pairs)})" if len(pairs) > 1 else "Request and response", "".join(blocks))


def _observations_section(entries: list[_Entry]) -> str:
    if not entries:
        return ""
    rows = []
    for entry in entries[:_MAX_ENTRIES]:
        values = list(dict.fromkeys(v for s in entry.sightings.values() for v in (s.extracted or s.matched)))
        rows.append(
            _row(entry.anchor, [
                f'<span class="name">{_e(entry.name)}</span>',
                _e(_clip(", ".join(values), 160)),
                _e(entry.places[0] if len(entry.places) == 1 else _n(len(entry.places), "host")),
            ], _entry_body(entry))
        )
    return (
        "<p>Facts about the setup that are not a problem by themselves. Open a row for the values, "
        "the places and the evidence.</p>"
        + _rows("observations", ["Observation", "Values", "Where"], rows, "minmax(0, 5fr) minmax(0, 6fr) minmax(0, 3fr)")
    )


#: Where an entry goes in a list of what to act on; no signal ranks last.
_PRIORITY = {"now": 0, "soon": 1}


def _urgency(intel: CveIntel | None) -> tuple[int, float]:
    if intel is None:
        return (3, 0.0)
    return (_PRIORITY.get(intel.priority, 2), -(intel.epss or 0.0))


def _why_urgent(intel: CveIntel) -> str:
    """Why a finding cannot wait: known attacks, their likelihood, published exploits."""
    advice = {"now": "Fix now", "soon": "Fix soon"}.get(intel.priority, "")
    since = f" since {intel.kev_added}" if intel.kev_added else ""
    due = f", CISA's deadline was {intel.kev_due}" if intel.kev_due else ""
    exploits = [number for number in intel.exploits if number.isdigit()]
    links = ", ".join(_link(exploit_url(number), number) for number in exploits)
    why = [
        f"exploited in real attacks (CISA KEV{since}{due})" if intel.kev else "",
        "used by ransomware" if intel.ransomware else "",
        f"{_e(_pct(intel.epss))} chance of an attack within 30 days (EPSS)" if intel.epss is not None else "",
        "a Metasploit module exists" if intel.metasploit else "",
        f"public exploits: {links}" if links else "",
    ]
    text = "; ".join(part for part in why if part)
    return f"{advice}: {text}." if advice and text else (f"{text[0].upper()}{text[1:]}." if text else advice)


def _pct(value: float) -> str:
    """An EPSS probability as a percentage: ``>99.9%``, ``94%``, ``3.2%``, ``0.04%``.

    Never rounds up to "100%": EPSS tops out just below certainty.
    """
    pct = value * 100
    if pct >= 99.9:
        return ">99.9%"
    if pct >= 10:
        return f"{min(pct, 99.0):.0f}%"
    return f"{pct:.1f}%" if pct >= 1 else f"{pct:.2f}%"


def _cve(cve: str) -> str:
    name = cve.upper()
    return _link(f"https://nvd.nist.gov/vuln/detail/{name}", name) if re.fullmatch(r"CVE-\d+-\d+", name) else _e(cve)


def _cwe(cwe: str) -> str:
    match = re.fullmatch(r"cwe-(\d+)", cwe.lower())
    return _link(f"https://cwe.mitre.org/data/definitions/{match[1]}.html", cwe.upper()) if match else _e(cwe)


# -- muted and secrets ---------------------------------------------------------------------
def _muted(record: ToolRecord) -> dict[str, Any] | None:
    mark = getattr(record, "muted", None)
    return mark if isinstance(mark, dict) else None


#: Label for a triage reason code (mirrors cyberfw.triage.REASONS).
_MUTE_REASON = {
    "false_positive": "false positive",
    "accepted_risk": "accepted risk",
    "wont_fix": "won't fix",
}


def _muted_section(records: list[ToolRecord]) -> str:
    """Findings an owner has judged: kept out of the counts and the lists above."""
    if not records:
        return ""
    rows = []
    for record in records[:_MAX_ENTRIES]:
        mark = _muted(record) or {}
        name = _finding_name(record) if record.kind == "vuln" else str(getattr(record, "rule_id", "") or "secret")
        rows.append([
            _severity_cell(severity_of(record)) if record.kind == "vuln" else "secret",
            _e(name),
            _link(record.target),
            _e(_MUTE_REASON.get(str(mark.get("reason") or ""), "muted")),
            _e(str(mark.get("note") or "")),
            _e(str(mark.get("until") or "")),
        ])
    return "<p>Judged earlier in triage.yaml and left out of the counts above.</p>" + _table(
        ["Severity", "Finding", "Where", "Reason", "Note", "Until"], rows
    )


def _served(record: ToolRecord) -> bool:
    """True for a secret in a file a site serves, not in one on this computer."""
    return record.target.startswith(("http://", "https://"))


def _about_key(record: ToolRecord) -> str:
    """What trufflehog read out of the key itself, and how to revoke it."""
    facts = dict(as_mapping(getattr(record, "facts", None)))
    guide = str(facts.pop("rotation_guide", "") or "")
    known = _e("; ".join(f"{str(name).replace('_', ' ')}: {_flat(value)}" for name, value in facts.items()))
    return "<br>".join(part for part in (known, _link(guide, "How to revoke it") if guide else "") if part)


def _secrets_section(records: list[ToolRecord]) -> str:
    if not records:
        return ""
    served = any(_served(record) for record in records)
    hint = (
        "<p>The tools know a key by its shape. cyberfw never tries one, so a key listed here may be a sample "
        "or already revoked.</p>"
        if served
        else ""
    )
    if any(str(getattr(record, "secret", "") or "REDACTED") != "REDACTED" for record in records):
        hint += "<p>The values are here as they were found: whoever gets this report gets the keys.</p>"
    return hint + _secrets_table(records)


def _secrets_table(records: list[ToolRecord]) -> str:
    rows = []
    for record in records[:_MAX_ENTRIES]:
        data = printed(record)
        line = str(getattr(record, "line", "") or "")
        column = data.get("StartColumn")
        commit = str(getattr(record, "commit", "") or "")
        author = " ".join(str(v) for v in (getattr(record, "author", ""), data.get("Email")) if v)
        rows.append([
            _e(str(getattr(record, "rule_id", "") or "secret")),
            _e(_clip(str(getattr(record, "description", "") or "").partition(". ")[0], 120)),
            _link(record.target) if _served(record) else _mono(record.target),
            _e(f"{line}:{column}" if line and column else line),
            _mono(str(data.get("Match") or getattr(record, "secret", "") or "")),
            _e(f"{data['Entropy']:.2f}" if isinstance(data.get("Entropy"), float) else ""),
            _mono(commit[:10]),
            _e(author),
            _e(str(getattr(record, "date", "") or "")),
            _e(str(data.get("Message") or "")),
            _about_key(record),
        ])
    return _table(
        ["Rule", "What it is", "File", "Line", "Match", "Entropy", "Commit", "Author", "Date", "Commit message",
         "About the key"],
        rows,
    )


# -- hosts ----------------------------------------------------------------------------------
def _hosts_section(report: _Report) -> str:
    known = [host for host in report.hosts if not host.name_only]
    names = [host for host in report.hosts if host.name_only]
    parts = []
    if known:
        certs = _by_host(report.certs)
        anchors = {(e.tool, e.check, e.name, e.severity): e.anchor for e in report.entries}
        rows = [
            _row(
                f"host-{index}",
                [
                    f'<span class="name">{_e(host.name)}</span>',
                    _e(_clip(", ".join(host.addresses), 60)),
                    _e(_clip(", ".join(str(number) for number, _ in sorted(host.ports)), 60)),
                    _answers(host),
                    _tallied(host),
                ],
                _host_body(host, certs.get(host.name, []), anchors, report.now),
            )
            for index, host in enumerate(known[:_MAX_HOSTS], start=1)
        ]
        parts.append("<p>The riskiest come first. Open a row for everything found out about a host.</p>")
        parts.append(_rows(
            "hosts", ["Host", "Address", "Open ports", "Answers with", "Findings"], rows,
            "minmax(0, 5fr) minmax(0, 3fr) minmax(0, 3fr) minmax(0, 5fr) minmax(0, 3fr)",
        ))
        if len(known) > _MAX_HOSTS:
            parts.append(f"<p>{len(known) - _MAX_HOSTS:,} more hosts are in the table of all records.</p>")
    if names:
        def note(host: Host) -> str:
            unresolved = "no address in DNS" if host.listed and "dnsx" in report.ran else ""
            return "; ".join(part for part in (", ".join(host.found_by), unresolved) if part)

        listed = "".join(f'<li>{_e(host.name)} <span class="soft">{_e(note(host))}</span></li>' for host in names)
        parts.append(
            "<h3>Known by name only</h3><p>These names came up, but nothing answered there or was scanned. "
            f'Where each one is known from stands beside it.</p><ul class="names">{listed}</ul>'
        )
    return "\n".join(parts)


def _by_host(certs: list[Cert]) -> dict[str, list[Cert]]:
    found: dict[str, list[Cert]] = {}
    for cert in certs:
        for name in {cert.host, hostname_of(cert.url)}:
            found.setdefault(name, []).append(cert)
    return found


def _answers(host: Host) -> str:
    if not host.pages:
        return ""
    page = host.pages[0]
    title = str(getattr(page, "title", "") or "")
    more = f" and {len(host.pages) - 1} more" if len(host.pages) > 1 else ""
    return _e(f"{as_int(getattr(page, 'status_code', 0)) or ''} {_clip(title, 70)}{more}".strip())


def _tallied(host: Host) -> str:
    counts = host.severities
    worst = [f'<span class="sev {s}">{counts[s]} {s}</span>' for s in _PROBLEMS if counts[s]]
    if host.secrets:
        worst.append(f'<span class="sev high">{_n(len(host.secrets), "key")}</span>')
    noted = counts["info"] + counts["unknown"]
    return " ".join(worst) or (_e(_n(noted, "observation")) if noted else "")


def _host_body(
    host: Host, certs: list[Cert], anchors: dict[tuple[str, str, str, str], str], now: datetime
) -> str:
    parts = [
        _pairs([
            ("Addresses", _e(", ".join(host.addresses))),
            ("Reverse DNS", _e(", ".join(host.reverse_names))),
            ("Alias of", _e(", ".join(host.aliases))),
            ("Behind", _e(", ".join(host.front))),
            ("Network", "<br>".join(_network_line(network) for network in host.networks)),
            *((label, _lines(_dns_values(host, name))) for label, name in _DNS_FIELDS),
            ("Email addresses", _e(", ".join(host.emails))),
            *_product(host),
            ("Known from", _e(", ".join(host.found_by))),
            ("Named on", "<br>".join(_link(url) for url in host.seen_on)),
        ]),
        _ports_table(host),
        _pages_table(host),
        _crawl(host),
        _visits(host),
        "<h4>Keys and passwords it serves</h4>" + _secrets_table(host.secrets) if host.secrets else "",
        _host_certificates(certs, now),
        "<h4>TLS it accepts</h4>" + _tls_table(host.tls) if host.tls else "",
        _host_findings(host, anchors),
        _paths_table(host),
        _recovered(host),
        _archived(host),
        _links(host),
        _host_reputation(host),
    ]
    if host.other:
        parts.append("<h4>Other records</h4>" + _table(
            ["Tool", "Kind", "Target", "Details"],
            ([_e(r.tool), _e(r.kind), _link(r.target), _fields(r)] for r in host.other),
        ))
    return "".join(parts)


def _port_cves(port: Port) -> str:
    shown = [
        f"{_cve(cve)} ({score:g}{', exploit' if exploit else ''})" for cve, score, exploit in port.cves[:_MAX_PORT_CVES]
    ]
    more = len(port.cves) - _MAX_PORT_CVES
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


#: DNS records listed for a host, besides its addresses and aliases.
_DNS_FIELDS = (("Mail servers", "mx"), ("Name servers", "ns"), ("TXT records", "txt"), ("CAA records", "caa"))


def _dns_values(host: Host, name: str) -> list[str]:
    return list(dict.fromkeys(value for record in host.dns for value in _strings(getattr(record, name, None))))


def _network_line(network: NetworkInfo) -> str:
    owner = " ".join(part for part in (network.owner, f"({network.asn})" if network.asn else "") if part)
    seen = f'<a href="#networks">Shodan knows ports {", ".join(map(str, network.ports))}</a>' if network.ports else ""
    return f"{_e(network.ip)}: {'; '.join(part for part in (_e(owner), seen) if part) or 'owner unknown'}"


def _crawl(host: Host) -> str:
    """What the crawl found on a host: its forms, the addresses its scripts name, every page."""
    if not host.crawled:
        return ""
    forms: dict[tuple[str, str, str], list[str]] = {}
    for page in host.crawled:
        for form in getattr(page, "forms", None) or []:
            key = (
                str(form.get("method") or "GET").upper(),
                str(form.get("action") or page.target),
                ", ".join(texts(form.get("parameters"))),
            )
            forms.setdefault(key, []).append(page.target)
    scripted = [page for page in host.crawled if str(getattr(page, "found_in", "")).startswith("js ")]

    def row(page: ToolRecord) -> list[str]:
        return [
            _link(page.target),
            _e(str(as_int(getattr(page, "status_code", 0)) or "")),
            _e(str(getattr(page, "content_type", "") or "")),
            _e(_size(as_int(getattr(page, "content_length", 0)))),
            _link(str(getattr(page, "source", "") or "")),
        ]

    head = ["URL", "Status", "Type", "Size", "Found on"]
    hidden = len(host.crawled) - _MAX_PAGES
    return (
        ("<h4>Forms</h4>" + _table(
            ["Method", "Sends to", "Fields", "On"],
            (
                [_e(method), _link(action), _e(fields), _link(pages[0]) + (f" and {len(pages) - 1} more" if len(pages) > 1 else "")]
                for (method, action, fields), pages in forms.items()
            ),
        ) if forms else "")
        + ("<h4>Addresses named in scripts</h4>" + _table(head, map(row, scripted[:_MAX_PAGES])) if scripted else "")
        + _aside(
            f"Everything the crawl reached ({len(host.crawled):,})",
            _table(head, map(row, host.crawled[:_MAX_PAGES]))
            + (f"<p>{hidden:,} more in report.json.</p>" if hidden > 0 else ""),
        )
    )


def _product(host: Host) -> list[tuple[str, str]]:
    """What a site's icon and markup say about the product it runs."""
    icons: dict[str, None] = {}
    products: list[str] = []
    extensions: list[str] = []
    protocols: list[str] = []
    for page in host.pages:
        data = printed(page)
        icon = str(getattr(page, "favicon", "") or "")
        if icon:
            icons[icon] = None
        for item in _items(data.get("cpe")):
            products.append(str(as_mapping(item).get("cpe") or "") or _flat(item))
        for group, names in as_mapping(data.get("wordpress")).items():
            extensions += [f"{name} ({str(group).rstrip('s')})" for name in texts(names)]
        if getattr(page, "http2", False):
            protocols.append("HTTP/2")
    search = "https://www.shodan.io/search?query=http.favicon.hash%3A"
    return [
        ("Protocol", _e(", ".join(dict.fromkeys(protocols)))),
        ("Icon", ", ".join(
            f"{_mono(icon)} ({_link(search + quote(icon), 'servers with the same one')})" for icon in icons
        )),
        ("Product", _mono(", ".join(dict.fromkeys(products)))),
        ("WordPress", _e(", ".join(dict.fromkeys(extensions)))),
    ]


def _recovered(host: Host) -> str:
    """Addresses only a web archive remembered, that still answer."""
    if not host.recovered:
        return ""
    rows = [
        [
            _link(page.target),
            _e(str(as_int(getattr(page, "status_code", 0)))),
            _e(str(getattr(page, "title", "") or "")),
            _e(str(getattr(page, "content_type", "") or "")),
            _e(_size(as_int(getattr(page, "content_length", 0)))),
            _link(str(getattr(page, "location", "") or "")),
        ]
        for page in host.recovered
    ]
    table = _table(["URL", "Status", "Title", "Type", "Size", "Redirects to"], rows)
    title = f"Old addresses that still answer ({len(rows)})"
    note = "<p>Web archives remember them, and the crawl found no link to them.</p>"
    return _aside(title, note + table) if len(rows) > 25 else f"<h4>{title}</h4>{note}{table}"


def _links(host: Host) -> str:
    if not host.links:
        return ""
    rows = [
        [_e(name), _link(str(getattr(record, "url", ""))), _link(record.target)] for name, record in sorted(host.links.items())
    ]
    return _aside(f"Other hosts its pages link to ({len(rows)})", _table(["Host", "One such link", "Found on"], rows))


def _contacts(hosts: list[Host]) -> str:
    """Email addresses the sites publish: where phishing would be sent."""
    rows = [[_e(host.name), _lines(host.emails)] for host in hosts if host.emails]
    return "<h3>Addresses the sites publish</h3>" + _table(["Host", "Email addresses"], rows) if rows else ""


def _archived(host: Host) -> str:
    if not host.archived:
        return ""
    rows = ([_link(r.target), _e(str(getattr(r, "source", "") or ""))] for r in host.archived[:_MAX_ARCHIVED])
    hidden = len(host.archived) - _MAX_ARCHIVED
    note = (
        "<p>At most 50 of them, the most promising, were opened: see the old addresses that still answer.</p>"
        if host.recovered
        else "<p>Some are gone, some may have been forgotten and still answer.</p>"
    )
    return _aside(
        f"Addresses web archives remember ({len(host.archived):,})",
        note
        + _table(["URL", "Archive"], rows)
        + (f"<p>{hidden:,} more in report.json.</p>" if hidden > 0 else ""),
    )


def _ports_table(host: Host) -> str:
    if not host.ports:
        return ""

    def row(port: Port) -> list[str]:
        return [
            f"{port.number}/{_e(port.protocol)}",
            _e(port.service),
            _e(port.product),
            "yes" if port.encrypted else "",
            _e(port.system),
            _mono(", ".join(port.cpe)),
            _port_cves(port),
            _e(", ".join(port.seen_by)),
        ]

    ports = [port for _, port in sorted(host.ports.items())]
    scripts = [
        (f"{port.number}/{port.protocol}, {name}", output) for port in ports for name, output in port.scripts.items()
    ]
    return (
        "<h4>Open ports</h4>"
        + _table(["Port", "Service", "Software", "TLS", "System", "CPE", "Known CVEs", "Seen by"], map(row, ports))
        + (
            "<p>Known CVEs are what vulners.com lists for the version the service names. A patched build often keeps "
            "its version, so check before acting.</p>"
            if any(port.cves for port in ports)
            else ""
        )
        + (
            _aside("What nmap's scripts printed", "".join(f"<h4>{_e(n)}</h4><pre>{_e(_cut(o))}</pre>" for n, o in scripts))
            if scripts
            else ""
        )
    )


def _pages_table(host: Host) -> str:
    if not host.pages:
        return ""
    rows, headers = [], []
    mentioned: list[str] = []
    for page in host.pages:
        data = printed(page)
        size = as_int(getattr(page, "content_length", 0))
        counted = [_n(as_int(data[key]), key[:-1]) for key in ("words", "lines") if as_int(data.get(key))]
        rows.append([
            _link(page.target),
            _e(str(as_int(getattr(page, "status_code", 0)) or "")),
            _e(str(getattr(page, "title", "") or "")),
            _e(str(getattr(page, "webserver", "") or "")),
            _e(", ".join(texts(getattr(page, "tech", None)))),
            _e(str(data.get("content_type") or getattr(page, "content_type", "") or "")),
            _e(", ".join([_size(size), *counted]) if size else ", ".join(counted)),
            _e(_seconds(data.get("time"))),
            _link(str(data.get("location") or getattr(page, "location", "") or "")),
        ])
        found = as_mapping(data.get("header"))
        if found:
            lines = "\n".join(f"{str(name).replace('_', '-')}: {_flat(value)}" for name, value in found.items())
            headers.append(f"<h4>{_e(page.target)}</h4><pre>{_e(lines)}</pre>")
        names = [*texts(as_mapping(data.get("csp")).get("fqdn")), *texts(data.get("body_fqdn"))]
        mentioned.extend(name for name in names if name not in mentioned)
    return (
        "<h4>Web pages</h4>"
        + _table(["URL", "Status", "Title", "Server", "Technologies", "Type", "Size", "Time", "Redirects to"], rows)
        + (_aside("Response headers", "".join(headers)) if headers else "")
        + (_aside(f"Host names the pages mention ({len(mentioned)})", f"<p>{_e(', '.join(mentioned))}</p>")
           if mentioned else "")
    )


def _visits(host: Host) -> str:
    """What a real browser saw: cookies, console messages, and every request the page made."""
    parts = []
    for visit in host.visits:
        data = printed(visit)
        requests = [as_mapping(item) for item in _items(data.get("network"))]
        others = Counter(hostname_of(str(r.get("url") or "")) for r in requests)
        third = [f"{name} ({count})" for name, count in others.most_common() if name and name != host.name]
        console = [str(as_mapping(item).get("value") or "") for item in _items(data.get("console"))]
        cookies = _table(
            ["Cookie", "Domain", "Path", "Secure", "HttpOnly", "Expires"],
            (
                [
                    _mono(str(c.get("name") or "")),
                    _e(str(c.get("domain") or "")),
                    _e(str(c.get("path") or "")),
                    "yes" if c.get("secure") else "no",
                    "yes" if c.get("http_only") else "no",
                    "with the session" if c.get("session") else _e(str(c.get("expires") or "")[:10]),
                ]
                for c in (as_mapping(item) for item in _items(data.get("cookies")))
            ),
        )
        name = _image_name(visit)
        image = f'<a href="{_image(name)}" target="_blank">{_e(name)}</a>' if name else ""
        if data.get("failed"):
            image = _e(f"not taken: {data.get('failed_reason') or 'gowitness gave no reason'}")
        parts.append(
            _pairs([
                ("Opened", _link(visit.target)),
                ("Ended up at", _link(str(data.get("final_url") or ""))),
                ("Protocol", _e(str(data.get("protocol") or ""))),
                ("Technologies", _e(", ".join(str(as_mapping(t).get("value") or "")
                                              for t in _items(data.get("technologies"))))),
                ("Other hosts", _e(", ".join(third))),
                ("Console", _lines([line for line in console if line])),
                ("Screenshot", image),
            ])
            + cookies
            + (_aside(f"Requests the page made ({len(requests)})", _table(
                ["Status", "Address", "Type", "URL", "Error"],
                (
                    [
                        _e(str(r.get("status_code") or "")),
                        _e(str(r.get("remote_ip") or "")),
                        _e(str(r.get("mime_type") or "")),
                        _link(str(r.get("url") or "")),
                        _e(str(r.get("error") or "")),
                    ]
                    for r in requests[:_MAX_REQUESTS]
                ),
            )) if requests else "")
        )
    return "<h4>In a browser</h4>" + "".join(parts) if parts else ""


def _host_certificates(certs: list[Cert], now: datetime) -> str:
    if not certs:
        return ""
    lines = [
        f'Port {_e(cert.port)}: issued by {_e(cert.issuer or "an unknown issuer")}, {_expiry(cert, now)}.' for cert in certs
    ]
    return f'<h4>Certificate</h4><p>{"<br>".join(lines)} <a href="#certificates">All details</a></p>'


def _host_findings(host: Host, anchors: dict[tuple[str, str, str, str], str]) -> str:
    """Problems and observations on this host, one row per check, with the values it read."""
    rows: dict[str, tuple[str, str, list[str]]] = {}
    for record in sorted(host.findings, key=lambda r: SEVERITIES.index(severity_of(r))):
        severity, name = severity_of(record), _finding_name(record)
        check = str(getattr(record, "template_id", "") or "")
        anchor = anchors.get((record.tool, check, name, severity), "")
        label = f'<a href="#{anchor}">{_e(name)}</a>' if anchor else f"{_e(name)} (muted)"
        _, _, values = rows.setdefault(f"{severity} {label}", (severity, label, []))
        data = printed(record)
        read = _strings(data.get("extracted-results") or getattr(record, "extracted_results", None))
        read = read or texts(data.get("matcher-name") or getattr(record, "matcher_name", ""))
        values.extend(value for value in read if value not in values)
    return (
        "<h4>Findings and observations</h4>"
        + _table(
            ["Severity", "What", "Values"],
            ([_severity_cell(severity), label, _lines(values)] for severity, label, values in rows.values()),
        )
        if rows
        else ""
    )


def _paths_table(host: Host) -> str:
    if not host.paths:
        return ""
    rows = []
    for record in host.paths:
        data = printed(record)
        nanoseconds = as_int(data.get("duration"))
        rows.append([
            _link(record.target),
            _e(str(as_int(getattr(record, "status", 0)) or "")),
            _e(_size(as_int(getattr(record, "length", 0)))),
            _e(f"{as_int(getattr(record, 'words', 0) or data.get('words')):,}"),
            _e(f"{as_int(getattr(record, 'lines', 0) or data.get('lines')):,}"),
            _e(str(getattr(record, "content_type", "") or data.get("content-type") or "")),
            _e(f"{nanoseconds / 1e6:.0f} ms" if nanoseconds else ""),
            _link(str(getattr(record, "redirectlocation", "") or "")),
        ])
    table = _table(["URL", "Status", "Size", "Words", "Lines", "Type", "Time", "Redirects to"], rows)
    title = f"Paths found ({len(rows)})"
    return _aside(title, table) if len(rows) > 25 else f"<h4>{title}</h4>{table}"


# -- certificates, email, reputation -----------------------------------------------------------
def _expires_soon(cert: Cert, now: datetime) -> bool:
    days = cert.days_left(now)
    return not cert.is_expired(now) and days is not None and days <= SOON_DAYS


def _expiry(cert: Cert, now: datetime) -> str:
    """``expired``, ``5 days left (2026-10-14)``: red when it is, or is about to be, an outage."""
    until = f" ({cert.not_after:%Y-%m-%d})" if cert.not_after else ""
    if cert.is_expired(now):
        return f'<span class="bad">expired{until}</span>'
    days = cert.days_left(now)
    if days is None:
        return "no expiry date known"
    left = "runs out today" if days <= 0 else f"{_n(days, 'day')} left"
    return f'<span class="bad">{left}{until}</span>' if days <= URGENT_DAYS else f"{left}{until}"


def _certificates_section(certs: list[Cert], now: datetime) -> str:
    """Every certificate, the soonest to run out first."""
    if not certs:
        return ""
    far = 10**6

    def order(cert: Cert) -> tuple[int, str]:
        days = cert.days_left(now)
        return (-far if cert.is_expired(now) else (far if days is None else days), cert.host)

    rows = []
    for cert in sorted(certs, key=order)[:_MAX_HOSTS]:
        problems = [
            "not trusted by browsers" if cert.self_signed else "",
            "issued for another name" if cert.mismatched else "",
            f"nothing newer than {cert.version_name}" if cert.old_protocol else "",
        ]
        subject = " / ".join(part for part in (cert.subject, cert.organization) if part)
        issuer = " / ".join(part for part in (cert.issuer, cert.issuer_organization) if part and part != cert.issuer)
        details = _pairs([
            ("Valid from", f"{cert.not_before:%Y-%m-%d}" if cert.not_before else ""),
            ("Covers", _e(", ".join(cert.sans))),
            ("Cipher", _mono(cert.cipher)),
            ("Serial", _mono(cert.serial)),
            *((name.upper(), _mono(digest)) for name, digest in cert.fingerprints),
        ])
        rows.append([
            _e(cert.host if cert.port == "443" else f"{cert.host}:{cert.port}"),
            _expiry(cert, now),
            _e(subject) + (_aside("Names and fingerprints", details) if details else ""),
            _e(cert.issuer + (f" / {issuer}" if issuer else "")),
            _e(cert.version_name),
            f'<span class="bad">{_e(_and(p for p in problems if p))}</span>' if any(problems) else "",
        ])
    return _table(["Host", "Validity", "Issued to", "Issued by", "Protocol", "Problem"], rows)


def _tls_section(servers: list[TlsxResult]) -> str:
    """Every TLS version and cipher each server accepts."""
    return "<h3>What the servers accept</h3>" + _tls_table(servers) if servers else ""


def _tls_table(servers: Sequence[ToolRecord]) -> str:
    rows = []
    for server in servers[:_MAX_HOSTS]:
        if not isinstance(server, TlsxResult):
            continue
        found: dict[str, list[str]] = {}
        for strengths in server.ciphers.values():
            for strength, names in strengths.items():
                known = found.setdefault(strength, [])
                known.extend(name for name in names if name not in known)
        by_version = "".join(
            f"<h4>{_e(version_name(version))}</h4><p>{_e(', '.join(name for names in strengths.values() for name in names))}</p>"
            for version, strengths in sorted(server.ciphers.items())
        )
        old = {"ssl30", "tls10", "tls11"}
        rows.append([
            _e(server.target),
            ", ".join(
                f'<span class="bad">{version_name(v)}</span>' if v in old else _e(version_name(v)) for v in server.versions
            ),
            str(len(found["secure"])) if found.get("secure") else "",
            str(len(found["weak"])) if found.get("weak") else "",
            f'<span class="bad">{_e(", ".join(found["insecure"]))}</span>' if found.get("insecure") else "",
            _aside("Ciphers by version", by_version) if by_version else "",
        ])
    table = _table(["Server", "Versions", "Secure ciphers", "Weak ciphers", "Broken ciphers", "All ciphers"], rows)
    return table + (
        "<p>TLS 1.0 to 1.3 were tried, SSL 3.0 was not. The ciphers of TLS 1.3 are fixed and all secure. "
        "A weak cipher is one without forward secrecy or with CBC.</p>"
        if table
        else ""
    )


def _networks_section(report: _Report) -> str:
    """Whose network each address is in, and what Shodan's last pass saw there."""
    if not report.networks:
        return ""
    names: dict[str, list[str]] = {}
    for host in report.hosts:
        for network in host.networks:
            names.setdefault(network.ip, []).append(host.name)
    rows = []
    for network in report.networks[:_MAX_HOSTS]:
        hosts = names.get(network.ip, [])
        more = len(network.vulns) - _MAX_CVES
        rows.append([
            _e(network.ip),
            _e(", ".join(hosts[:5]) + (f" and {len(hosts) - 5} more" if len(hosts) > 5 else "")),
            _e(" ".join(part for part in (network.owner, f"({network.asn})" if network.asn else "") if part)),
            _e(network.prefix),
            _e(network.country),
            _e(", ".join(map(str, network.ports))),
            ", ".join(map(_cve, network.vulns[:_MAX_CVES])) + (f" and {more} more" if more > 0 else ""),
            _mono(", ".join(network.cpes)),
            _e(", ".join(network.tags)),
            _e(", ".join(dict.fromkeys([*network.ptr, *network.hostnames]))),
        ])
    seen = any(network.in_shodan for network in report.networks)
    return _table(
        ["Address", "Hosts", "Owner", "Network", "Country", "Ports in Shodan", "CVEs in Shodan", "Software", "Tags",
         "Other names"],
        rows,
    ) + (
        "<p>Ports, software and CVEs are what Shodan saw on its last weekly pass. It guesses CVEs from versions, "
        "so treat them as a place to look, not as findings. Behind a CDN the address and all of this are the CDN's.</p>"
        if seen
        else ""
    )


_SPF_ALL = {
    "-all": "mail from any other server fails",
    "~all": "mail from any other server is marked as suspicious, not refused",
    "?all": "says nothing about mail from other servers",
    "+all": "lets any server send",
    "": "has no closing rule, so mail from other servers is not refused",
}
_VERDICT = {
    "protected": "Mail that forges {domain} is refused or put in spam.",
    "partial": "Some of the mail that forges {domain} gets through.",
    "spoofable": "Anyone can send mail that looks like it comes from {domain}.",
}


def _mail_section(mail: list[MailSecurity]) -> str:
    """Per checked domain: whether mail can be forged in its name, and the records that decide it."""
    parts = []
    for posture in mail:
        verdict = _VERDICT.get(posture.verdict, "{domain}: " + posture.verdict).format(domain=posture.domain)
        spf = (
            f'{_mono(posture.spf)}<br>{_e(_SPF_ALL.get(posture.spf_all, posture.spf_all))}' if posture.spf else "none"
        )
        dmarc = "none"
        if posture.dmarc:
            place = f"_dmarc.{posture.dmarc_domain}" if posture.dmarc_domain else ""
            inherited = " (the parent domain's)" if posture.dmarc_domain != posture.domain else ""
            dmarc = (
                f"{_mono(posture.dmarc)}<br>"
                + _e(f"policy {posture.dmarc_policy or 'missing'}, subdomains {posture.dmarc_subdomain_policy or 'missing'}, "
                     f"applied to {posture.dmarc_pct}% of mail")
                + (f"<br>published at {_mono(place)}{inherited}" if place else "")
            )
        tone = "" if posture.verdict == "protected" else ' class="bad"'
        parts.append(
            f"<p><span{tone}>{_e(verdict)}</span></p>"
            + _pairs([
                ("Mail servers", _e(", ".join(posture.mx)) or "none, the domain receives no mail"),
                ("SPF", spf),
                ("DMARC", dmarc),
            ])
        )
    return "".join(parts)


_REPUTATION_HEAD = [
    "Target", "Malicious", "Suspicious", "Harmless", "No verdict", "Score", "Flagged by", "Categories", "Also known",
]


def _in_virustotal(record: ToolRecord) -> bool:
    return bool(getattr(record, "found", False))


def _reputation_row(record: ToolRecord) -> list[str]:
    counts = [as_int(getattr(record, name, 0)) for name in ("malicious", "suspicious", "harmless", "undetected")]
    facts = as_mapping(getattr(record, "facts", None))
    return [
        _link(str(getattr(record, "permalink", "") or ""), record.target),
        *(f'<span class="bad">{n}</span>' if n and index < 2 else str(n) for index, n in enumerate(counts)),
        str(as_int(getattr(record, "reputation", 0))),
        _e(", ".join(texts(getattr(record, "flagged_by", None)))),
        _e(", ".join(texts(getattr(record, "categories", None)))),
        _e("; ".join(f"{name}: {_flat(value)}" for name, value in facts.items())),
    ]


def _reputation_section(records: Iterable[ToolRecord]) -> str:
    rated = [record for record in records if record.kind == "reputation"]
    if not rated:
        return ""
    rated.sort(key=lambda r: (-as_int(getattr(r, "malicious", 0)), -as_int(getattr(r, "suspicious", 0))))
    known = _table(_REPUTATION_HEAD, (_reputation_row(record) for record in rated if _in_virustotal(record)))
    strangers = [record.target for record in rated if not _in_virustotal(record)]
    return (
        ("<p>What VirusTotal's engines say about each address.</p>" + known if known else "")
        + (f"<p>VirusTotal has never seen {_e(_and(strangers))}.</p>" if strangers else "")
    )


def _host_reputation(host: Host) -> str:
    known = [record for record in host.reputation if _in_virustotal(record)]
    return "<h4>Reputation at VirusTotal</h4>" + _table(_REPUTATION_HEAD, map(_reputation_row, known)) if known else ""


# -- screenshots -------------------------------------------------------------------------------
def _image_name(record: ToolRecord) -> str:
    return re.split(r"[\\/]", str(getattr(record, "filename", "") or ""))[-1]


def _image(name: str) -> str:
    return _e("screenshots/" + quote(name))


def _screenshots_section(records: Iterable[ToolRecord]) -> str:
    shots = [record for record in records if record.kind == "screenshot" and _image_name(record)]
    if not shots:
        return ""
    figures = []
    for record in shots[:_MAX_SHOTS]:
        source = _image(_image_name(record))
        status = as_int(getattr(record, "status_code", 0))
        title = str(getattr(record, "title", "") or "")
        figures.append(
            f'<figure><a href="{source}" target="_blank"><img src="{source}" loading="lazy" '
            f'alt="{_e(record.target)}"></a><figcaption>{_link(record.target)}<br>'
            f'{_e(" ".join(part for part in (str(status or ""), title) if part))}</figcaption></figure>'
        )
    hidden = len(shots) - _MAX_SHOTS
    note = f"<p>{_n(hidden, 'more image')} in the screenshots folder.</p>" if hidden > 0 else ""
    return f'<div class="shots">{"".join(figures)}</div>{note}'


# -- changes -------------------------------------------------------------------------------------
def _changes_section(changes: RunDiff | None) -> str:
    if changes is None or not (changes.changes or changes.not_compared):
        return ""
    base = changes.baseline
    when = _parse(base.get("started_at"))
    session = f", session {_mono(str(base['session_id']))}" if base.get("session_id") else ""
    intro = f"<p>Compared with the scan of {_e(_moment(when)) if when else 'an earlier date'}{session}.</p>"
    rows = [
        [
            _severity_cell(change.severity, change.label)
            if change.tone == "bad" and change.severity in REAL
            else (f'<span class="bad">{_e(change.label)}</span>' if change.tone == "bad" else _e(change.label)),
            _e(change.subject),
            _e(change.severity),
            _e(change.detail),
        ]
        for change in changes.changes[:_MAX_CHANGES]
    ]
    hidden = len(changes.changes) - _MAX_CHANGES
    skipped = "".join(f"<li>{_e(text)}</li>" for text in changes.not_compared)
    return (
        intro
        + (_table(["Change", "What", "Severity", "Details"], rows) if rows else "<p>Nothing changed.</p>")
        + (f"<p>{_n(hidden, 'more change')} in report.json.</p>" if hidden > 0 else "")
        + (f'<p>Left out of the comparison:</p><ul class="plain">{skipped}</ul>' if skipped else "")
    )


# -- how the scan ran -------------------------------------------------------------------------------
#: What the checks after the scan are, by the name a run records them under.
_CHECKS = {
    "surface": "host names given away by the scanned hosts",
    "takeover": "subdomains that can be taken over",
}


def _scan_section(report: _Report) -> str:
    result, run = report.result, report.run
    rows = []
    try:
        sources = stage_sources([node_result.node for node_result in result.nodes])
    except ValueError:  # a result put together by hand, with a stage missing
        sources = {}
    for node_result in result.nodes:
        node = node_result.node
        target = run.seed or "the target"
        source = ", ".join(target if name == SEED else name for name in sources.get(node.stage, ())) or target
        limits = [
            f"severity {node.severity}" if node.severity else "",
            f"tags {node.tags}" if node.tags else "",
            f"{node.rate_limit} requests a second" if node.rate_limit else "",
        ]
        rows.append([
            _e(node.stage),
            _e(" ".join(part for part in (node.tool, run.tool_versions.get(node.tool) or "") if part)),
            _e(source),
            _e(", ".join(part for part in limits if part)),
            f"{node_result.count:,}" + (f" of {node_result.count + node_result.cut:,}" if node_result.cut else ""),
            _e(_state(node_result)) if node_result.ok else f'<span class="bad">{_state(node_result)}</span>',
            _lines([part for part in (node_result.error or "", *node_result.notes) if part]),
        ])
    versions = [
        f"{tool} {version or '(version unknown)'}" + (f", from {run.tool_plugins[tool]}" if tool in run.tool_plugins else "")
        for tool, version in sorted(run.tool_versions.items())
    ]
    checks = [_CHECKS.get(check, check) for check in result.checks]
    return (
        (_table(["Stage", "Tool", "Reads", "Limits", "Records", "Outcome", "Notes"], rows) if rows
         else "<p>no stages ran</p>")
        + _pairs([
            ("Tools", _e(", ".join(versions))),
            ("Checks after", _e("; ".join(checks))),
            ("Out of scope", _e(", ".join(result.excluded))),
        ])
    )


def _state(node: NodeResult) -> str:
    if node.unfinished:
        return "not started" if node.skipped else "not finished"
    if node.stalled:
        return "got stuck"
    return "done" if node.ok else ("skipped" if node.skipped else "failed")


# -- all records --------------------------------------------------------------------------------------
#: Fields the record table leaves out: its own columns, and long ones shown in a section above.
_ELSEWHERE = frozenset({
    "tool", "kind", "target", "raw", "line_number", "stage", "intel", "muted", "info", "tls", "csp",
    "request", "response", "curl-command", "curl_command", "template-encoded", "header", "headers", "html",
    "network", "cookies", "scripts", "fingerprint", "id",
    # Where the template lies on this computer, with its user's name: the report is mailed.
    "template-path",
})
_MAX_VALUE = 300


def _fields(record: ToolRecord) -> str:
    """Every field the tool printed for a record, as ``name: value``."""
    # These print blocks within blocks; the record has the same laid out flat.
    nested = isinstance(record, (KatanaResult, TlsxResult, TrufflehogResult))
    fields = record.as_dict() if nested else printed(record) or record.as_dict()
    if isinstance(fields.get("info"), dict):  # a finding: its name and severity stand for the block
        fields = {"name": _finding_name(record), "severity": severity_of(record), **fields}
    word = getattr(record, "word", "")
    if word:  # ffuf prints it in base64
        fields = {"word": word, **{key: value for key, value in fields.items() if key != "input"}}
    shown = [
        f"{key}: {_clip(_flat(value), _MAX_VALUE)}"
        for key, value in fields.items()
        if key not in _ELSEWHERE and value not in ("", None, [], {}, False)
    ]
    return _e("; ".join(shown))


def _records_section(records: list[ToolRecord]) -> str:
    if not records:
        return "<p>no records</p>"
    tools = "".join(
        f'<option value="{_e(tool)}">{_e(tool)} ({count:,})</option>'
        for tool, count in Counter(record.tool for record in records).most_common()
    )
    shown: Counter[str] = Counter()
    listed = []
    for index, record in enumerate(records, start=1):
        shown[record.tool] += 1
        if shown[record.tool] <= _MAX_RECORDS:
            listed.append((index, record))
    cut = _and(f"{tool} ({count:,})" for tool, count in shown.items() if count > _MAX_RECORDS)
    rows = "\n".join(
        f'<tr data-tool="{_e(record.tool)}"><td class="n">{index}</td><td>{_e(record.tool)}</td><td>{_e(record.kind)}</td>'
        f"<td>{_link(record.target)}</td><td>{_fields(record)}</td></tr>"
        for index, record in listed
    )
    head = "".join(
        f'<th scope="col"{" aria-sort=ascending" if label == "No." else ""}><button type="button">{label}</button></th>'
        for label in ("No.", "Tool", "Kind", "Target", "What the tool printed")
    )
    return (
        "<p>Requests, responses and page headers are left out here; they are in the sections above and in report.json.</p>"
        + (f"<p>Only the first {_MAX_RECORDS:,} records are listed of {_e(cut)}; report.json has all.</p>" if cut else "")
        + '<div class="controls"><input id="q" type="search" placeholder="Filter" aria-label="Filter the records">'
        f'<select id="tool" aria-label="Tool"><option value="">All tools</option>{tools}</select>'
        f'<span id="shown" class="soft">{_n(len(records), "record")}</span></div>\n'
        f'<div class="wide"><table id="record-table"><thead><tr>{head}</tr></thead><tbody>\n{rows}\n</tbody></table></div>'
        '<button id="more" type="button" hidden>Show more</button>'
    )


# -- pieces of HTML ----------------------------------------------------------------------------------
#: Columns whose cells are numbers.
_NUMERIC = frozenset({
    "Status", "Size", "Words", "Lines", "Time", "Records", "Malicious", "Suspicious", "Harmless", "No verdict", "Score",
    "Entropy",
})


def _table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """A table of ready-made cells, without the columns that are empty all the way down."""
    body = [list(row) for row in rows]
    if not body:
        return ""
    kept = [index for index in range(len(head)) if any(row[index] for row in body)]
    titles = "".join(f'<th scope="col">{head[index]}</th>' for index in kept)
    lines = "\n".join(
        "<tr>" + "".join(f'<td{" class=n" if head[i] in _NUMERIC else ""}>{row[i]}</td>' for i in kept) + "</tr>"
        for row in body
    )
    return f'<div class="wide"><table><thead><tr>{titles}</tr></thead><tbody>\n{lines}\n</tbody></table></div>\n'


def _pairs(rows: Iterable[tuple[str, str]], *, caption: str = "", css: str = "facts") -> str:
    """Labelled values, one per line, without the empty ones."""
    lines = "".join(f'<tr><th scope="row">{label}</th><td>{value}</td></tr>' for label, value in rows if value)
    title = f"<caption>{caption}</caption>" if caption else ""
    return f'<table class="{css}">{title}<tbody>{lines}</tbody></table>\n' if lines else ""


def _row(anchor: str, cells: Sequence[str], body: str) -> str:
    summary = "".join(f"<span>{cell}</span>" for cell in cells)
    return f'<details id="{anchor}"><summary>{summary}</summary><div class="inside">{body}</div></details>'


def _rows(section: str, labels: Sequence[str], rows: list[str], columns: str) -> str:
    """Rows that open. ``columns`` is the CSS grid they share with their labels."""
    head = "".join(f"<span>{label}</span>" for label in labels)
    button = f'<p><button type="button" data-toggle="{section}">Open all</button></p>' if len(rows) > 1 else ""
    return f'{button}<div class="rows" style="--columns: {columns}"><div class="labels">{head}</div>\n' + "\n".join(rows) + "</div>"


def _aside(title: str, body: str) -> str:
    return f'<details class="aside"><summary>{_e(title)}</summary>{body}</details>\n'


def _severity_cell(severity: str, label: str = "") -> str:
    return f'<span class="sev {severity}">{_e(label or severity)}</span>'


def _e(value: str) -> str:
    return html.escape(value, quote=True)


def _mono(text: str) -> str:
    return f'<span class="m">{_e(text)}</span>' if text else ""


def _lines(items: Iterable[str]) -> str:
    return "<br>".join(_e(item) for item in items)


_CODE_SPAN = re.compile(r"`([^`]+)`")


def _prose(text: str) -> str:
    """Escape, then render ``code`` spans: finding texts quote DNS records that way."""
    return _CODE_SPAN.sub(r"<code>\1</code>", _e(text))


def _link(target: str, label: str = "") -> str:
    """A link when ``target`` is a web URL; anything else (``javascript:``, a file path, a
    bare host) stays plain text."""
    if target.lower().startswith(("http://", "https://")):
        return (
            f'<a class="url" href="{_e(target)}" target="_blank" rel="noopener noreferrer">{_e(label or target)}</a>'
        )
    return _e(label or target)


# -- words and numbers --------------------------------------------------------------------------------
def _n(count: int, noun: str) -> str:
    return f"{count:,} {noun}" if count == 1 else f"{count:,} {noun}s"


def _and(parts: Iterable[str]) -> str:
    items = list(parts)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}" if items else ""


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _cut(text: str) -> str:
    """A request, a response or a script's output, short enough to read here."""
    text = text.replace("\r\n", "\n").strip("\n")
    if len(text) <= _MAX_RESPONSE:
        return text
    return f"{text[:_MAX_RESPONSE]}\n\n[cut here: {len(text) - _MAX_RESPONSE:,} more characters in report.json]"


def _strings(value: Any) -> list[str]:
    """A list of strings as it is: an extracted value or a reference may contain a comma."""
    return [value] if isinstance(value, str) and value else texts(value) if isinstance(value, (list, tuple)) else []


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _flat(value: Any) -> str:
    """Any JSON value on one line."""
    if isinstance(value, (list, tuple)) and all(isinstance(item, (str, int, float)) for item in value):
        return ", ".join(str(item) for item in value)
    return json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list, tuple)) else str(value)


def _finding_name(record: ToolRecord) -> str:
    return str(getattr(record, "name", "") or getattr(record, "template_id", "") or "finding")


def _size(count: int) -> str:
    if count < 1000:
        return f"{count} B" if count else ""
    return f"{count / 1000:.1f} kB" if count < 1_000_000 else f"{count / 1_000_000:.1f} MB"


def _seconds(value: Any) -> str:
    """httpx's ``2.3722687s`` or ``84.1ms`` with the digits that matter."""
    match = re.fullmatch(r"([\d.]+)(ms|s)", str(value or ""))
    if match is None:
        return str(value or "")
    amount = float(match[1])
    return f"{amount:.2f} s" if match[2] == "s" else f"{amount:.0f} ms"


def _duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, secs = divmod(round(seconds), 60)
    if minutes < 60:
        return f"{minutes} min {secs} s"
    return f"{minutes // 60} h {minutes % 60} min"


def _parse(value: Any) -> datetime | None:
    """An ISO time as the tools print it: Go writes seven or nine digits of a second."""
    text = re.sub(r"(\.\d+)", "", str(value or "")).replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _day(moment: datetime) -> str:
    utc = moment.astimezone(timezone.utc)
    return f"{utc.day} {utc:%B %Y}"


def _moment(moment: datetime) -> str:
    return f"{_day(moment)}, {moment.astimezone(timezone.utc):%H:%M} UTC"


def _clock(value: str) -> str:
    moment = _parse(value)
    return f"{moment.astimezone(timezone.utc):%H:%M:%S}" if moment else ""
