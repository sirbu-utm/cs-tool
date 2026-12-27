"""The checks after a scan — TLS, surface, networks, mail, takeover, threat intel, VirusTotal — without printing.

Each step adds its records to the run's result and reports through the
observer: ``start``, then any notes, then ``done`` — sent even when the step
fails or is interrupted. None of them ever fails the scan: a step that cannot
finish sends a warning :class:`~cyberfw.core.events.Note` instead.
"""

from __future__ import annotations

import functools
import json
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

import anyio

from cyberfw import threatintel, vt
from cyberfw.config import Settings
from cyberfw.core.events import (
    MailSummary,
    NetworkSummary,
    Note,
    RunObserver,
    StepEvent,
    StepName,
    StepSummary,
    TakeoverSummary,
    TlsSummary,
    VtSummary,
)
from cyberfw.pipeline.engine import PipelineResult
from cyberfw.pipeline.schemas import validate_record
from cyberfw.posture import mail as mailcheck
from cyberfw.posture import network as networkcheck
from cyberfw.posture import surface as surfacecheck
from cyberfw.posture import takeover as takeovercheck
from cyberfw.posture import tls as tlscheck
from cyberfw.tools.targets import in_scope

#: The most subdomains the takeover check looks at in one run.
_TAKEOVER_LIMIT = 300
#: How many of the hosts the surface check found its note names.
_SURFACE_NAMED = 5
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _advance(observer: RunObserver, step: StepName, total: int) -> Callable[[int], None]:
    """A ``progress`` callback that reports how many units of ``step`` are finished."""
    return lambda completed: observer.on_step(StepEvent("advance", step, total=total, completed=completed))


def check_tls(result: PipelineResult, observer: RunObserver) -> None:
    """Certificate health from what httpx's -tls-grab already collected (no network)."""
    certs = tlscheck.certificates(result.records)
    if not certs:
        return
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "tls"))
    try:
        now = datetime.now(timezone.utc)
        result.records.extend(tlscheck.findings(certs, result.records, now=now))
        expired = sum(1 for cert in certs if cert.is_expired(now))
        soon = sum(
            1
            for cert in certs
            if not cert.is_expired(now) and (days := cert.days_left(now)) is not None
            and days <= tlscheck.SOON_DAYS
        )
        untrusted = sum(1 for cert in certs if cert.self_signed or cert.mismatched)
        summary = TlsSummary(certificates=len(certs), expired=expired, soon=soon, untrusted=untrusted)
    finally:
        observer.on_step(StepEvent("done", "tls", summary=summary))


def check_surface(result: PipelineResult, seed: str, observer: RunObserver) -> None:
    """Add the seed's hosts that what httpx collected mentions and no stage found (no network).

    Too quick to be a step of its own: a note says what it added."""
    probes = [node for node in result.nodes if node.node.tool == "httpx"]
    try:
        found = surfacecheck.hosts(result.records, seed)
    except Exception as exc:  # noqa: BLE001 - a posture check must never fail the scan
        observer.on_note(Note("warn", f"Surface check failed: {exc}"))
        return
    if probes and all(node.ok for node in probes):
        result.checks.append(surfacecheck.TOOL)
    if not found:
        return
    result.records.extend(found)
    names = ", ".join(host.host for host in found[:_SURFACE_NAMED])
    more = f" and {len(found) - _SURFACE_NAMED} more" if len(found) > _SURFACE_NAMED else ""
    # With a second round of httpx (`leads`) they were tried.
    state = "no site answers there" if len(probes) > 1 and probes[-1].ok else "not scanned"
    observer.on_note(Note(
        "info", f"Surface: {len(found)} more host(s) named by certificates, pages and archives, {state} — {names}{more}"
    ))


def check_network(result: PipelineResult, observer: RunObserver, exclude: Sequence[str] = ()) -> None:
    """Who owns each in-scope address, and what Shodan's InternetDB knows about it."""
    wanted = [address for address in networkcheck.addresses(result.records) if in_scope(address, exclude)]
    if not wanted:
        return
    total = min(len(wanted), networkcheck.LIMIT)
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "network", total=total))
    try:
        found, notes = anyio.run(
            functools.partial(networkcheck.scan, wanted, progress=_advance(observer, "network", total))
        )
        result.records.extend(found)
        for note in notes:
            observer.on_note(Note("warn", f"Networks: {note}"))
        owners = Counter(record.owner for record in found if record.owner)
        summary = NetworkSummary(
            addresses=total, owners=tuple(name for name, _ in owners.most_common()),
            exposed=sum(1 for record in found if record.vulns),
            cves=len({cve for record in found for cve in record.vulns}),
        )
    except Exception as exc:  # noqa: BLE001 - a posture check must never fail the scan
        observer.on_note(Note("warn", f"Network lookup failed: {exc}"))
    finally:
        observer.on_step(StepEvent("done", "network", summary=summary))


def check_mail(result: PipelineResult, seed: str, observer: RunObserver) -> None:
    """Whether mail can be forged as the seed domain (SPF / DMARC over DNS-over-HTTPS)."""
    domain = mailcheck.mail_domain(seed)
    if domain is None:
        return
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "mail", subject=domain))
    try:
        record, found = anyio.run(mailcheck.check, domain)
        result.records.append(record)
        result.records.extend(found)
        worst = min(found, key=lambda f: _SEVERITY_RANK.get(f.severity, 4)).name if found else None
        summary = MailSummary(domain=domain, verdict=record.verdict, worst=worst)
    except mailcheck.DnsError as exc:
        observer.on_note(Note("warn", f"Email check skipped — DNS-over-HTTPS unreachable: {exc}"))
    except Exception as exc:  # noqa: BLE001 - a posture check must never fail the scan
        observer.on_note(Note("warn", f"Email check failed: {exc}"))
    finally:
        observer.on_step(StepEvent("done", "mail", summary=summary))


def check_takeover(result: PipelineResult, observer: RunObserver, exclude: Sequence[str] = ()) -> None:
    """Check in-scope subdomains for a dangling CNAME to an unclaimed service."""
    hosts = [host for host in takeovercheck.candidates(result.records) if in_scope(host, exclude)]
    if not hosts:
        return
    total = min(len(hosts), _TAKEOVER_LIMIT)
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "takeover", total=total))
    try:
        findings, notes = anyio.run(
            functools.partial(takeovercheck.scan, hosts, progress=_advance(observer, "takeover", total))
        )
        result.records.extend(findings)
        for note in notes:
            observer.on_note(Note("warn", f"Takeover: {note}"))
        if takeovercheck.SKIPPED not in notes:
            result.checks.append("takeover")
        hit = tuple(sorted({f.target.split("//", 1)[-1] for f in findings})[:3])
        summary = TakeoverSummary(checked=len(hosts), possible=len(findings), hosts=hit)
    except Exception as exc:  # noqa: BLE001 - a posture check must never fail the scan
        observer.on_note(Note("warn", f"Subdomain-takeover check failed: {exc}"))
    finally:
        observer.on_step(StepEvent("done", "takeover", summary=summary))


def rate_cves(result: PipelineResult, cache_dir: Path, observer: RunObserver) -> None:
    """Rate CVE findings by real-world exploitation (CISA KEV, EPSS, Exploit-DB)."""
    if not any(threatintel.cve_ids(r) for r in result.records if r.kind == "vuln"):
        return
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "intel"))
    try:
        rated = anyio.run(threatintel.enrich, result.records, cache_dir)
        for error in rated.errors:
            observer.on_note(Note("warn", f"Threat intel — {error}"))
        summary = rated
    except Exception as exc:  # noqa: BLE001 - intel must never fail the scan
        observer.on_note(Note("warn", f"Threat intel failed: {exc}"))
    finally:
        observer.on_step(StepEvent("done", "intel", summary=summary))


def enrich_vt(
    result: PipelineResult, api_key: str, limit: int, observer: RunObserver, exclude: Sequence[str] = ()
) -> None:
    """Append VirusTotal reputation records for the run's in-scope discovered targets:
    a host ``exclude`` keeps out of scope is never sent to VirusTotal."""
    targets = [target for target in vt.enrichment_targets(result.records) if in_scope(target, exclude)]
    if not targets:
        return
    count = min(len(targets), limit)
    summary: StepSummary | None = None
    observer.on_step(StepEvent("start", "vt", total=count))
    try:
        try:
            reps = anyio.run(
                functools.partial(vt.enrich, targets, api_key, limit, progress=_advance(observer, "vt", count))
            )
        except vt.VtAborted as exc:  # a rejected key or a spent quota: keep what was found
            reps = exc.partial
            observer.on_note(Note("warn", f"VirusTotal stopped: {exc}"))
        for index, rep in enumerate(reps, 1):
            result.records.append(validate_record("virustotal", json.dumps(rep.as_record()), index))
        summary = VtSummary(looked_up=len(reps), flagged=sum(1 for rep in reps if rep.flagged))
    except Exception as exc:  # noqa: BLE001 - enrichment must never fail the scan
        observer.on_note(Note("warn", f"VirusTotal enrichment failed: {exc}"))
    finally:
        observer.on_step(StepEvent("done", "vt", summary=summary))


def post_scan(
    result: PipelineResult,
    *,
    seed: str,
    settings: Settings,
    network: bool,
    mail: bool,
    takeover: bool,
    intel: bool,
    vt_key: str | None,
    vt_limit: int,
    observer: RunObserver,
) -> None:
    """The checks after the scan, in order: TLS and surface always, the others when asked for
    (VirusTotal only with a key). Each adds its records to ``result``; those that
    reach out to a host or a third party keep ``settings.exclude`` out of scope."""
    check_tls(result, observer)
    check_surface(result, seed, observer)  # before the checks that look at every known host
    if network:
        check_network(result, observer, settings.exclude)
    if mail:
        check_mail(result, seed, observer)
    if takeover:
        check_takeover(result, observer, settings.exclude)
    if intel:
        rate_cves(result, settings.cache_dir, observer)
    if vt_key:
        enrich_vt(result, vt_key, vt_limit, observer, settings.exclude)
