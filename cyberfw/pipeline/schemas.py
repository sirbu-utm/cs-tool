"""Pydantic models validating each tool's JSON Lines output.

Every tool model subclasses :class:`ToolRecord`, which carries the pipeline's
normalised cross-tool view plus the typed fields a specific utility emits.
``validate_record(tool, raw, lineno)`` dispatches on the tool name and either
returns a validated record or raises :class:`ParseError` (a malformed line is
skipped by the executor without aborting the stage).
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Annotated, Any, cast

from pydantic import AliasChoices, BaseModel, BeforeValidator, ConfigDict, Field

from cyberfw.exceptions import ParseError

__all__ = [
    "ToolRecord",
    "SubfinderResult",
    "NaabuResult",
    "HttpxResult",
    "FfufResult",
    "NucleiResult",
    "GitleaksResult",
    "GowitnessResult",
    "RustscanResult",
    "SurfaceHost",
    "VirusTotalResult",
    "CveIntel",
    "Finding",
    "PostureFinding",
    "MailSecurity",
    "as_int",
    "as_mapping",
    "validate_record",
]


def _text(value: Any) -> str:
    return str(value) if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def _texts(value: Any) -> list[str]:
    items = value if isinstance(value, (list, tuple)) else [value]
    return [text for text in map(_text, items) if text]


#: Fields a tool prints beside the ones a record stands on. They are read leniently:
#: an unexpected shape there costs that field, never the record.
ExtraText = Annotated[str, BeforeValidator(_text)]
ExtraTexts = Annotated[list[str], BeforeValidator(_texts)]
ExtraMapping = Annotated[dict[str, Any], BeforeValidator(lambda value: value if isinstance(value, dict) else {})]


class ToolRecord(BaseModel):
    """Base of every validated record; carries the pipeline-normalised view.

    .. attribute:: tool
       The registry name that produced this record.

    .. attribute:: line_number
       Its 1-based index within the tool's stdout stream.

    .. attribute:: raw
       The original unparsed line (kept for provenance / diffing).

    .. attribute:: target
       The normalised object the finding relates to (host, URL or file path).

    .. attribute:: kind
       One of ``host | port | http | fuzz | vuln | secret | screenshot | scan``.
    """

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    tool: str
    line_number: int = -1
    raw: str = Field(default="", repr=False)
    target: str = ""
    kind: str = "finding"

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> ToolRecord:
        """Validate one raw JSONL line into this model, raising ``ParseError``."""
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"[{tool}:{lineno}] invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ParseError(f"[{tool}:{lineno}] expected a JSON object")
        return cls(tool=tool, line_number=lineno, raw=text, **data)

    def as_dict(self) -> dict[str, Any]:
        """Render for the JSONL context store and reports."""
        return self.model_dump(mode="json")


# -- Subfinder -----------------------------------------------------------------
class SubfinderResult(ToolRecord):
    """Passive subdomain discovery: ``{"host", "sources", "input"}``.

    ``sources`` is every passive source that knows the name (``-collect-sources``);
    ``source`` is the same as one string, and all an older record has.
    """

    host: str = Field(default="", validation_alias="host")
    source: str = ""
    sources: ExtraTexts = Field(default_factory=list)

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> SubfinderResult:
        rec = cast("SubfinderResult", super().from_json(tool, text, lineno))
        rec.target = rec.model_dump().get("host", "")
        rec.source = rec.source or ", ".join(rec.sources)
        rec.kind = "host"
        return rec


# -- Naabu ---------------------------------------------------------------------
class NaabuResult(ToolRecord):
    """Fast port scan: ``{"host", "ip", "port", "protocol", "tls"}``.

    Given an IP address naabu prints ``ip`` and no ``host``; the address is the host then.
    """

    host: str = ""
    ip: ExtraText = ""
    port: int = 0
    protocol: str = "tcp"
    tls: bool = False

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> NaabuResult:
        rec = cast("NaabuResult", super().from_json(tool, text, lineno))
        rec.host = rec.host or rec.ip
        rec.target = f"[{rec.host}]:{rec.port}" if ":" in rec.host else f"{rec.host}:{rec.port}"
        rec.kind = "port"
        return rec


# -- Httpx ---------------------------------------------------------------------
class HttpxResult(ToolRecord):
    """HTTP probing / tech detection: ``{"url", "status_code", ...}``.

    ``tls`` is httpx's ``-tls-grab`` block for an HTTPS URL (certificate subject,
    SANs, issuer, ``not_after``, negotiated version, and ``expired`` /
    ``self_signed`` / ``mismatched`` flags when true). It stays a raw mapping —
    read leniently by :mod:`cyberfw.posture.tls` — so an unexpected shape there
    can never cost the whole live-host record.

    ``ip`` / ``a`` / ``aaaa`` / ``cname`` are what the name resolved to, ``cdn_name`` the
    CDN or WAF in front of it, ``body_fqdn`` and ``csp`` the hostnames the page and its
    Content-Security-Policy mention (``-extract-fqdn``) — see :mod:`cyberfw.posture.surface`.
    """

    url: str = ""
    status_code: int = 0
    title: str = ""
    tech: list[str] = Field(default_factory=list)
    webserver: str = ""
    content_length: int = 0
    content_type: ExtraText = ""
    location: ExtraText = ""
    ip: ExtraText = Field(default="", validation_alias=AliasChoices("host_ip", "ip"))
    a: ExtraTexts = Field(default_factory=list)
    aaaa: ExtraTexts = Field(default_factory=list)
    cname: ExtraTexts = Field(default_factory=list)
    cdn_name: ExtraText = ""
    cdn_type: ExtraText = ""
    body_fqdn: ExtraTexts = Field(default_factory=list)
    csp: ExtraMapping = Field(default_factory=dict)
    tls: dict[str, Any] | None = None

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> HttpxResult:
        rec = cast("HttpxResult", super().from_json(tool, text, lineno))
        rec.target = rec.url
        rec.kind = "http"
        return rec


# -- Ffuf ----------------------------------------------------------------------
class FfufResult(ToolRecord):
    """Web fuzzing: ``{"input", "status", "length", "url", "redirectlocation", ...}``.

    ffuf prints the word it tried as ``{"input": {"FUZZ": "<base64>"}}``; ``word`` is
    that word decoded.
    """

    input1: str = ""
    status: int = 0
    length: int = 0
    url: str = ""
    redirectlocation: str = ""
    word: ExtraText = ""
    words: int = 0
    lines: int = 0
    content_type: ExtraText = Field(default="", validation_alias=AliasChoices("content-type", "content_type"))

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> FfufResult:
        rec = cast("FfufResult", super().from_json(tool, text, lineno))
        rec.word = rec.word or _fuzz_word(json.loads(text).get("input"))
        rec.target = rec.url
        rec.kind = "fuzz"
        return rec


def _fuzz_word(value: Any) -> str:
    """The word ffuf put in place of ``FUZZ``, from its base64 ``input`` block."""
    encoded = value.get("FUZZ") if isinstance(value, dict) else None
    if not isinstance(encoded, str):
        return ""
    try:
        return base64.b64decode(encoded, validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return ""


# -- Nuclei --------------------------------------------------------------------
class CveIntel(BaseModel):
    """How urgent a CVE finding is, from public feeds (see :mod:`cyberfw.threatintel`).

    Not something nuclei prints: attached to a finding after the scan, from
    CISA KEV, EPSS and Exploit-DB, looked up by CVE id only.
    """

    cves: list[str] = Field(default_factory=list)
    #: ``now`` — exploited in real attacks (KEV); ``soon`` — likely to be
    #: (high EPSS) or a public exploit exists; ``""`` — no signal.
    priority: str = ""
    kev: bool = False
    kev_added: str = ""
    kev_due: str = ""
    ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None
    exploits: list[str] = Field(default_factory=list)
    metasploit: bool = False


class NucleiResult(ToolRecord):
    """Template-based vulnerability scan: ``{"template-id", "info", "matched-at", ...}``.

    ``extracted_results`` is what the template pulled out of the response (a version, a
    path, a key name), ``matcher_name`` which of its matchers fired (for ``waf-detect``,
    the WAF), ``curl_command`` the request that reproduces an HTTP finding.
    """

    template_id: str = Field(default="", validation_alias="template-id")
    template: str = ""
    matched_at: str = Field(default="", validation_alias="matched-at")
    info: dict[str, Any] = Field(default_factory=dict)
    matcher_name: ExtraText = Field(default="", validation_alias=AliasChoices("matcher-name", "matcher_name"))
    extracted_results: ExtraTexts = Field(
        default_factory=list, validation_alias=AliasChoices("extracted-results", "extracted_results")
    )
    protocol: ExtraText = Field(default="", validation_alias=AliasChoices("type", "protocol"))
    ip: ExtraText = ""
    curl_command: ExtraText = Field(default="", validation_alias=AliasChoices("curl-command", "curl_command"))
    intel: CveIntel | None = None
    #: Set by :mod:`cyberfw.triage` when a rule silences this finding
    #: (``{"reason", "note", "rule", "until"}``); ``None`` otherwise.
    muted: dict[str, Any] | None = None

    @property
    def name(self) -> str:
        name = self.info.get("name", "")
        return str(name) if name else self.template_id

    @property
    def severity(self) -> str:
        severity = self.info.get("severity", "")
        return str(severity) if severity else "unknown"

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> NucleiResult:
        rec = cast("NucleiResult", super().from_json(tool, text, lineno))
        rec.target = rec.matched_at
        rec.kind = "vuln"
        return rec


# -- Gitleaks ------------------------------------------------------------------
class GitleaksResult(ToolRecord):
    """Secret leak in a git repo: ``{"RuleID", "Description", "Secret", "File"}``."""

    rule_id: str = Field(default="", validation_alias="RuleID")
    description: str = Field(default="", validation_alias="Description")
    secret: str = Field(default="", validation_alias="Secret")
    file_path: str = Field(default="", validation_alias="File", alias="File")
    commit: str = Field(default="", validation_alias="Commit")
    line: ExtraText = Field(default="", validation_alias=AliasChoices("StartLine", "line"))
    author: ExtraText = Field(default="", validation_alias=AliasChoices("Author", "author"))
    date: ExtraText = Field(default="", validation_alias=AliasChoices("Date", "date"))
    fingerprint: ExtraText = Field(default="", validation_alias=AliasChoices("Fingerprint", "fingerprint"))
    muted: dict[str, Any] | None = None  # see NucleiResult.muted

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> GitleaksResult:
        rec = cast("GitleaksResult", super().from_json(tool, text, lineno))
        rec.target = rec.file_path
        rec.kind = "secret"
        return rec


# -- Gowitness -----------------------------------------------------------------
class GowitnessResult(ToolRecord):
    """Headless browser screenshot: ``{"url", "title", "file_name", "response_code"}``.

    gowitness v3 names the image ``file_name`` and the HTTP status
    ``response_code``; the v2-era ``filename`` / ``status_code`` are still read.
    The rest of the visit (technologies, cookies, console, the requests the page
    made) stays in ``raw``, where the report reads it.
    """

    url: str = ""
    title: str = ""
    filename: str = Field(default="", validation_alias=AliasChoices("file_name", "filename"))
    status_code: int = Field(default=0, validation_alias=AliasChoices("response_code", "status_code"))

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> GowitnessResult:
        rec = cast("GowitnessResult", super().from_json(tool, text, lineno))
        rec.target = rec.url or rec.filename
        rec.kind = "screenshot"
        return rec


# -- RustScan ------------------------------------------------------------------
class RustscanResult(ToolRecord):
    """Port scan (RustScan): ``{"host", "ports_list", "port_state"}``."""

    host: str = ""
    ports_list: str = ""
    port_state: str = "open"

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> RustscanResult:
        rec = cast("RustscanResult", super().from_json(tool, text, lineno))
        rec.target = rec.host
        rec.kind = "scan"
        return rec


class NmapResult(ToolRecord):
    """nmap service/version detection on one open port.

    Not JSONL — nmap emits an XML document, so these are built by the adapter's
    ``parse_output`` rather than :func:`validate_record`."""

    host: str = ""
    port: int = 0
    service: str = ""
    product: str = ""
    version: str = ""
    protocol: str = "tcp"
    ip: str = ""
    #: What nmap adds to the version: ``Ubuntu Linux; protocol 2.0``, ``PHP 7.4.3``.
    extrainfo: str = ""
    ostype: str = ""
    #: ``ssl`` when the service answers inside TLS.
    tunnel: str = ""
    #: The products nmap recognised, as CPE names (``cpe:/a:openbsd:openssh:8.9p1``).
    cpe: list[str] = Field(default_factory=list)
    devicetype: str = ""
    #: ``open`` or ``open|filtered``, and what the verdict rests on (``syn-ack``).
    state: str = ""
    reason: str = ""
    #: The reverse DNS name of the address.
    ptr: str = ""
    #: What each NSE script printed about the port; nmap runs them only when asked to
    #: (``interactive_input: {-sC: ""}`` in ``registry.yaml``).
    scripts: dict[str, str] = Field(default_factory=dict)
    #: nmap's fingerprint of a service it did not recognise: the raw answers it got.
    fingerprint: str = ""
    #: ``ssh OpenSSH 8.9p1`` — the one-line detail the record tables surface.
    service_detail: str = ""


class VirusTotalResult(ToolRecord):
    """VirusTotal reputation: ``{"target", "vt_kind", "malicious", "suspicious", ...}``.

    Not a downloaded binary — emitted by the reputation enrichment (see
    :mod:`cyberfw.vt`), but validated like every other record.
    """

    vt_kind: str = ""
    found: bool = False
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    categories: list[str] = Field(default_factory=list)
    permalink: str = ""
    #: The engines that flagged the target, with their verdicts: ``Fortinet (malware)``.
    flagged_by: ExtraTexts = Field(default_factory=list)
    #: What else VirusTotal knows: registrar, creation date, network, owner, country, tags.
    facts: ExtraMapping = Field(default_factory=dict)

    @classmethod
    def from_json(cls, tool: str, text: str, lineno: int) -> VirusTotalResult:
        rec = cast("VirusTotalResult", super().from_json(tool, text, lineno))
        rec.kind = "reputation"
        return rec


class SurfaceHost(ToolRecord):
    """A hostname under the seed that a scanned host gave away (kind ``host``) and no
    stage found. Built by :mod:`cyberfw.posture.surface`; it was not scanned.

    ``source`` says where the name was seen: ``certificate``, ``csp``, ``page``,
    ``redirect``, ``cname``; ``seen_on`` on which URLs.
    """

    host: str = ""
    source: str = ""
    seen_on: list[str] = Field(default_factory=list)


class Finding(ToolRecord):
    """A problem a scan found, shaped like a nuclei finding.

    ``template_id``, ``matched_at`` and an ``info`` block with ``name`` /
    ``severity`` / ``description`` / ``remediation``: the report, SARIF, the run
    comparison and triage read every finding that way, so a record of this
    shape is treated exactly like one of nuclei's. A tool whose records are
    findings subclasses it (see :mod:`cyberfw.plugin`).
    """

    kind: str = "vuln"
    template_id: str = ""
    matched_at: str = ""
    info: dict[str, Any] = Field(default_factory=dict)
    muted: dict[str, Any] | None = None  # see NucleiResult.muted

    @property
    def name(self) -> str:
        return str(self.info.get("name") or self.template_id)

    @property
    def severity(self) -> str:
        return str(self.info.get("severity") or "unknown")


class PostureFinding(Finding):
    """A finding cyberfw works out itself (TLS certificates, email spoofing,
    subdomain takeover); ``tool`` names the check (``tlscheck`` / ``mailcheck`` /
    ``takeover``)."""

    @classmethod
    def make(
        cls,
        tool: str,
        check_id: str,
        target: str,
        *,
        name: str,
        severity: str,
        description: str,
        remediation: str,
        tags: list[str] | None = None,
    ) -> PostureFinding:
        return cls(
            tool=tool,
            kind="vuln",
            target=target,
            template_id=check_id,
            matched_at=target,
            info={
                "name": name,
                "severity": severity,
                "description": description,
                "remediation": remediation,
                "tags": tags or [],
            },
        )


class MailSecurity(ToolRecord):
    """Whether mail can be forged as a domain (kind ``mail``): SPF, DMARC, MX.

    ``verdict`` is ``protected`` (DMARC rejects or quarantines all forged mail),
    ``partial`` (enforced, but not for every message or subdomain) or
    ``spoofable``. Built by :mod:`cyberfw.posture.mail`.
    """

    domain: str = ""
    verdict: str = ""
    mx: list[str] = Field(default_factory=list)
    spf: str = ""
    spf_all: str = ""
    dmarc: str = ""
    dmarc_domain: str = ""
    dmarc_policy: str = ""
    dmarc_subdomain_policy: str = ""
    dmarc_pct: int = 100


# -- Reading a record's fields leniently --------------------------------------------
def as_int(value: Any) -> int:
    """A record's field as a whole number, or ``0`` when it holds none.

    A built-in tool's schema types its fields, but a plugin's record — a manifest
    record keeps every field of its line as the tool printed it — may hold any JSON
    value under any name: ``"N/A"`` or a list where a reader wants a number must
    cost it a zero, never a report, an export, the comparison or a live view.
    """
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def as_mapping(value: Any) -> dict[str, Any]:
    """A record's field as a JSON object, or an empty one when it holds something else."""
    return value if isinstance(value, dict) else {}


def validate_record(tool: str, line: str, lineno: int) -> ToolRecord:
    """Validate one raw JSONL line for ``tool``, with the record model its
    description names (:data:`cyberfw.tools.MODELS`).

    Raises :class:`ParseError` for malformed or unknown-tool input.
    """
    from cyberfw.tools import MODELS  # the tools import this module, so not at its top

    model = MODELS.get(tool)
    if model is None:
        raise ParseError(f"[{tool}:{lineno}] no schema for tool {tool!r}")
    return model.from_json(tool, line, lineno)
