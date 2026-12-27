"""TLS certificate health from httpx's -tls-grab data (offline, fixed clock)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from cyberfw.pipeline.schemas import PostureFinding, ToolRecord, validate_record
from cyberfw.posture import tls

NOW = datetime(2026, 10, 9, 12, 0, tzinfo=timezone.utc)


def _httpx(host: str, *, days: float | None = 90, lineno: int = 1, **flags: object) -> ToolRecord:
    """An httpx record whose certificate runs out ``days`` after NOW."""
    block: dict[str, object] = {
        "host": host, "port": "443", "probe_status": True, "tls_version": "tls13",
        "subject_cn": host, "subject_an": [host], "issuer_cn": "R11",
        **flags,
    }
    if days is not None:
        block["not_after"] = (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw = {"url": f"https://{host}", "status_code": 200, "tls": block}
    return validate_record("httpx", json.dumps(raw), lineno)


def _findings_for(record: ToolRecord, *others: ToolRecord) -> list[PostureFinding]:
    records = [record, *others]
    return tls.findings(tls.certificates(records), records, now=NOW)


def _ids(found: list[PostureFinding]) -> dict[str, str]:
    """``{check_id: severity}``."""
    return {finding.template_id: finding.severity for finding in found}


def test_certificates_one_per_host_and_port() -> None:
    plain = validate_record("httpx", json.dumps({"url": "http://plain.example.com", "status_code": 200}), 3)
    failed = _httpx("down.example.com", probe_status=False)
    certs = tls.certificates([_httpx("a.example.com"), _httpx("a.example.com", days=1, lineno=2), plain, failed])
    assert [cert.host for cert in certs] == ["a.example.com"]  # first probe wins; no-TLS / failed skipped
    cert = certs[0]
    assert cert.days_left(NOW) == 90 and cert.issuer == "R11" and cert.version_name == "TLS 1.3"
    assert cert.not_after is not None and cert.not_after.tzinfo is not None  # the Z suffix parsed on 3.10


def test_a_certificate_keeps_the_rest_of_what_httpx_says() -> None:
    (cert,) = tls.certificates([_httpx(
        "a.example.com", subject_org=["Shop Ltd"], issuer_org=["Let's Encrypt"], cipher="TLS_AES_256_GCM_SHA384",
        serial="62:BA", not_before="2026-09-01T00:00:00Z", fingerprint_hash={"sha1": "f656", "sha256": "f16f"},
    )])
    assert (cert.organization, cert.issuer_organization) == ("Shop Ltd", "Let's Encrypt")
    assert (cert.cipher, cert.serial) == ("TLS_AES_256_GCM_SHA384", "62:BA")
    assert cert.fingerprints == (("sha1", "f656"), ("sha256", "f16f"))
    assert cert.not_before == datetime(2026, 9, 1, tzinfo=timezone.utc)


def test_healthy_certificate_has_no_findings() -> None:
    assert _findings_for(_httpx("ok.example.com", days=120)) == []


def test_expiry_countdown_escalates() -> None:
    assert _ids(_findings_for(_httpx("a.example.com", days=20))) == {"tls-cert-expiring": "low"}
    assert _ids(_findings_for(_httpx("a.example.com", days=3))) == {"tls-cert-expiring": "medium"}
    assert _findings_for(_httpx("a.example.com", days=3))[0].name == "TLS certificate expires in 3 days"
    assert _findings_for(_httpx("a.example.com", days=0.2))[0].name == "TLS certificate expires today"


def test_expired_by_date_or_by_httpx_flag() -> None:
    by_date = _findings_for(_httpx("old.example.com", days=-5))
    assert _ids(by_date) == {"tls-cert-expired": "high"}
    assert by_date[0].name == "TLS certificate expired 5 days ago"
    assert _ids(_findings_for(_httpx("old.example.com", days=None, expired=True))) == {"tls-cert-expired": "high"}


def test_untrusted_mismatched_and_outdated_protocol() -> None:
    record = _httpx(
        "legacy.example.com", self_signed=True, mismatched=True, tls_version="tls10",
        subject_an=["*.hosting.example.net"],
    )
    found = _findings_for(record)
    assert _ids(found) == {
        "tls-cert-self-signed": "medium", "tls-cert-mismatch": "medium", "tls-old-protocol": "medium",
    }
    mismatch = next(f for f in found if f.template_id == "tls-cert-mismatch")
    assert "*.hosting.example.net" in mismatch.info["description"]


def test_a_problem_nuclei_already_reported_is_not_repeated() -> None:
    nuclei = validate_record(
        "nuclei",
        json.dumps({"template-id": "expired-ssl", "matched-at": "old.example.com:443",
                    "info": {"name": "Expired SSL", "severity": "low"}}),
        1,
    )
    found = _findings_for(_httpx("old.example.com", days=-5, self_signed=True), nuclei)
    assert _ids(found) == {"tls-cert-self-signed": "medium"}  # expiry left to nuclei's own finding


def test_findings_look_like_nuclei_findings() -> None:
    data = _findings_for(_httpx("a.example.com", days=2))[0].as_dict()
    assert data["tool"] == tls.TOOL and data["kind"] == "vuln"
    assert data["template_id"] == "tls-cert-expiring"
    assert data["matched_at"] == data["target"] == "https://a.example.com"
    assert data["info"]["severity"] == "medium" and data["info"]["remediation"]


def _tlsx(host: str, port: str = "443", *versions: str, insecure: tuple[str, ...] = (), **more: object) -> ToolRecord:
    return validate_record("tlsx", json.dumps({
        "host": host, "port": port, "tls_version": "tls12", "subject_cn": host, "issuer_cn": "R11",
        "not_after": (NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version_enum": list(versions), "cipher_enum": [{"version": "tls12", "ciphers": {"insecure": list(insecure)}}], **more,
    }), 1)


def test_tlsx_adds_the_certificates_of_ports_httpx_did_not_see() -> None:
    records = [_httpx("a.example.com"), _tlsx("a.example.com"), _tlsx("mail.example.com", "993", self_signed=True)]

    certs = tls.certificates(records)

    assert [(cert.host, cert.port, cert.check) for cert in certs] == [
        ("a.example.com", "443", "tlscheck"), ("mail.example.com", "993", "tlsx"),
    ]
    (found,) = tls.findings(certs, records, now=NOW)
    # Under tlsx's name: in a run without tlsx it could not have been seen.
    assert (found.tool, found.template_id, found.target) == ("tlsx", "tls-cert-self-signed", "mail.example.com:993")


def test_what_a_server_accepts_besides_the_good_is_a_low_finding() -> None:
    record = _tlsx("a.example.com", "443", "tls10", "tls11", "tls12", insecure=("TLS_RSA_WITH_RC4_128_SHA",))

    found = tls.findings([], [record], now=NOW)

    assert _ids(found) == {"tls-legacy-protocol": "low", "tls-broken-cipher": "low"}
    assert found[0].name == "Server still accepts TLS 1.0 and TLS 1.1"
    assert "RC4" in found[1].info["description"]


def test_a_server_with_nothing_newer_is_the_old_protocol_check_s() -> None:
    assert tls.findings([], [_tlsx("a.example.com", "443", "tls10", tls_version="tls10")], now=NOW) == []
    assert tls.findings([], [_tlsx("a.example.com", "443", "tls12", "tls13")], now=NOW) == []
