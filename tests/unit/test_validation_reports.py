import hashlib
import json

import pytest

from codeguardian.common.config import get_settings
from codeguardian.policy.severity import load_severity_map, merge_duplicates, normalise, redact_secrets
from codeguardian.reports.render import build_report_data, render_html, render_json, render_pdf
from codeguardian.schemas.v1 import Report, ReportFormat, Severity, ToolFinding, ValidatedFinding, Verdict
from codeguardian.services.agents.report_validator import validate_report
from codeguardian.services.agents.validator import evidence_matches
from codeguardian.services.github_integration.app import verify_signature
from codeguardian.storage import get_blob_store


def test_evidence_matching_handles_whitespace_and_redaction():
    src = 'AWS_SECRET = "q8Vt3nPz7LmK2xR9wB4s"\n'
    assert evidence_matches('AWS_SECRET = "q8Vt****"', src)
    assert evidence_matches("cur.execute(f'x {a}')", "    cur.execute(f'x {a}')   ")
    assert not evidence_matches("os.system(cmd)", src)
    assert not evidence_matches("", src)


def test_redact_secrets():
    assert redact_secrets('PASSWORD = "Pr0d-Adm1n-P@ss"') == 'PASSWORD = "Pr0d****"'


def test_normalise_and_merge():
    smap = load_severity_map(str(get_settings().severity_map_file))
    b = normalise("bandit", ToolFinding(rule_id="B608", file_path="a.py", start_line=3, end_line=3, message="sql",
                                        tool_severity="MEDIUM", tool_confidence="HIGH", cwe_id="CWE-89",
                                        snippet="cur.execute(q)"), "s", smap)
    assert b.severity == Severity.MAJOR and b.category == "injection"
    sg = normalise("semgrep", ToolFinding(rule_id="sql-injection-string-built-query", file_path="a.py", start_line=3,
                                          end_line=3, message="sql", tool_severity="ERROR", cwe_id="CWE-89",
                                          snippet="cur.execute(q)", metadata={"codeguardian_severity": "CRITICAL"}), "s", smap)
    merged = merge_duplicates([b, sg])
    assert len(merged) == 1 and merged[0].severity == Severity.CRITICAL
    assert merged[0].source_tools == ["bandit", "semgrep"] and merged[0].confidence > sg.confidence
    gl = normalise("gitleaks", ToolFinding(rule_id="aws", file_path="c.py", start_line=1, end_line=1, message="k",
                                           tool_severity="HIGH", snippet='K = "AKIAABCDEFGHIJKLMNOP"'), "s", smap)
    assert gl.severity == Severity.CRITICAL and "ABCDEFGHIJ" not in gl.evidence


def test_webhook_signature():
    body = b'{"a":1}'
    import hmac
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature("s3cret", body, sig)
    assert not verify_signature("s3cret", body + b" ", sig)
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("", body, sig)


def _vf(**kw):
    base = dict(scan_id="scan_1", category="injection", severity=Severity.CRITICAL, file_path="app/db.py", start_line=15,
                end_line=15, title="SQLi", rule_id="semgrep:x", source_tool="semgrep", verdict=Verdict.TRUE_POSITIVE,
                evidence_verified=True, cwe_id="CWE-89", evidence="cur.execute(f'...')", confidence=0.9)
    base.update(kw)
    return ValidatedFinding(**base)


async def _store_report(data, scan_id="scan_1"):
    blobs = get_blob_store()
    formats = {}
    for fmt, content, ct in (("json", render_json(data), "application/json"), ("html", render_html(data), "text/html"),
                             ("pdf", render_pdf(data), "application/pdf")):
        uri = await blobs.put("reports", f"r/{scan_id}.{fmt}", content, ct)
        formats[fmt] = ReportFormat(blob_uri=uri, sha256=hashlib.sha256(content).hexdigest(), content_type=ct,
                                    size_bytes=len(content))
    return formats


@pytest.fixture
def findings():
    return [_vf(), _vf(severity=Severity.MINOR, title="redirect", cwe_id="CWE-601", start_line=41, end_line=41),
            _vf(verdict=Verdict.FALSE_POSITIVE, title="dismissed", start_line=50, end_line=50)]


async def test_report_validator_accepts_consistent_report(findings):
    scan = {"id": "scan_1", "repository_id": "r", "repository_url": "u", "branch": "main", "commit_sha": "a" * 40,
            "scan_type": "FULL"}
    data = build_report_data("rpt_1", scan, {"owner": "o", "name": "n"}, findings, [], "summary")
    assert data["summary"]["counts"] == {"CRITICAL": 1, "MAJOR": 0, "MINOR": 1, "INFORMATIONAL": 0}
    report = Report(id="rpt_1", scan_id="scan_1", repository_id="r", formats=await _store_report(data),
                    summary_counts=data["summary"]["counts"], finding_ids=[f["finding_id"] for f in data["findings"]])
    v = await validate_report(report, findings, None, None)
    assert v.status == "VALID", v.errors


async def test_report_validator_rejects_tampering(findings):
    scan = {"id": "scan_2", "repository_id": "r", "repository_url": "u", "branch": "main", "commit_sha": None,
            "scan_type": "FULL"}
    data = build_report_data("rpt_2", scan, {"owner": "o", "name": "n"}, findings, [], "summary")
    # 1) an unsupported (hallucinated) finding and a wrong line number
    bad = json.loads(json.dumps(data))
    bad["findings"].append({**bad["findings"][0], "finding_id": "fnd_hallucinated"})
    bad["findings"][0]["start_line"] = 99
    bad["summary"]["counts"]["CRITICAL"] = 0
    report = Report(id="rpt_2", scan_id="scan_2", repository_id="r", formats=await _store_report(bad, "scan_2"),
                    summary_counts=data["summary"]["counts"])
    v = await validate_report(report, findings, None, None)
    assert v.status == "REJECTED"
    joined = " ".join(v.errors)
    assert "unsupported finding fnd_hallucinated" in joined and "start_line" in joined and "CRITICAL" in joined
    # 2) a stored file modified after generation
    good_formats = await _store_report(data, "scan_3")
    await get_blob_store().put("reports", "r/scan_3.json", b"{}", "application/json")
    report = Report(id="rpt_2", scan_id="scan_2", repository_id="r", formats=good_formats,
                    summary_counts=data["summary"]["counts"])
    v = await validate_report(report, findings, None, None)
    assert v.status == "REJECTED" and any("hash mismatch" in e for e in v.errors)
