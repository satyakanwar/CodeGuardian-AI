"""Report Validation Agent: deterministic checks that a generated report matches the validated scan results.

Checks: hashes of every stored format; JSON schema sections; summary counts recomputed from validated findings;
every report finding exists in the validated set with identical path/lines/severity/confidence; no open validated
finding is missing; file paths and line ranges re-verified against the workspace; HTML contains every finding.
An optional narrative check can run on Microsoft Foundry Agent Service (REPORT_VALIDATOR_ENGINE=foundry);
deterministic checks always decide.
"""
from __future__ import annotations

import hashlib
import json
import logging
from collections import Counter

from codeguardian.a2a_support import AgentFailure, build_agent_app, build_agent_card
from codeguardian.common.config import Settings, get_settings
from codeguardian.mcp_support import McpToolClient, ToolCallError
from codeguardian.reports.render import REQUIRED_SECTIONS, SEV_ORDER
from codeguardian.schemas.v1 import AgentTask, Report, ReportValidation, ValidatedFinding
from codeguardian.services.common.clients import ServiceClient
from codeguardian.storage import get_blob_store

log = logging.getLogger(__name__)
NAME = "report-validator"


class FoundryNarrativeChecker:  # pragma: no cover - requires Microsoft Foundry
    """PLANNED INTEGRATION: narrative consistency check by an agent hosted in Foundry Agent Service.

    Wire this up with Microsoft Agent Framework once a Foundry project is available (see docs/foundry.md).
    Until configured it reports itself as unavailable; deterministic checks remain authoritative.
    """

    def __init__(self, s: Settings):
        self.available = bool(s.foundry_project_endpoint and s.foundry_agent_id)

    async def check(self, summary: str, counts: dict) -> list[str]:
        if not self.available:
            return []
        raise NotImplementedError("Foundry narrative check is not configured in this build")


async def _blob_fetch(report: Report, fmt: str) -> bytes:
    return await get_blob_store().get(report.formats[fmt].blob_uri)


async def reporting_fetch(report: Report, fmt: str) -> bytes:
    """Report files are owned by the Reporting service; fetch raw bytes through its internal API."""
    r = await ServiceClient("reporting", timeout=60).raw("GET", f"/internal/reports/{report.id}/files/{fmt}")
    if r.status_code != 200:
        raise RuntimeError(f"reporting service returned {r.status_code}")
    return r.content


async def validate_report(report: Report, findings: list[ValidatedFinding], workspace_id: str | None,
                          repo: McpToolClient | None, fetch=None) -> ReportValidation:
    errors: list[str] = []
    checks: list[str] = []
    fetch = fetch or _blob_fetch
    content: dict[str, bytes] = {}
    for fmt in ("json", "html", "pdf"):
        checks.append(f"{fmt}_integrity")
        meta = report.formats.get(fmt)
        if not meta:
            errors.append(f"missing {fmt} report")
            continue
        try:
            content[fmt] = await fetch(report, fmt)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{fmt} report unreadable: {type(e).__name__}")
            continue
        if hashlib.sha256(content[fmt]).hexdigest() != meta.sha256:
            errors.append(f"{fmt} report hash mismatch")
    if "pdf" in content and not content["pdf"].startswith(b"%PDF"):
        errors.append("pdf report is not a PDF document")
    if "json" not in content:
        return ReportValidation(report_id=report.id, status="REJECTED", errors=errors, checks_run=checks)

    checks.append("json_structure")
    try:
        data = json.loads(content["json"])
    except json.JSONDecodeError:
        return ReportValidation(report_id=report.id, status="REJECTED", errors=errors + ["json report invalid"],
                                checks_run=checks)
    missing = [k for k in REQUIRED_SECTIONS if k not in data]
    if missing:
        errors.append(f"json report missing sections: {missing}")
    if data.get("report_id") != report.id:
        errors.append("report_id mismatch")

    checks.append("summary_counts")
    open_v = {f.finding_id: f for f in findings if f.counts_as_open}
    expected = Counter(f.severity.value for f in open_v.values())
    for sev in SEV_ORDER:
        if data.get("summary", {}).get("counts", {}).get(sev) != expected.get(sev, 0):
            errors.append(f"summary count for {sev} does not match validated findings")
    if report.summary_counts != {s: expected.get(s, 0) for s in SEV_ORDER}:
        errors.append("report metadata counts do not match validated findings")
    if data.get("summary", {}).get("open_findings") != len(open_v):
        errors.append("open finding total does not match")

    checks.append("findings_supported")
    seen = set()
    for f in data.get("findings", []):
        fid = f.get("finding_id")
        v = open_v.get(fid)
        if v is None:
            errors.append(f"report contains unsupported finding {fid}")
            continue
        seen.add(fid)
        for field, val in (("file_path", v.file_path), ("start_line", v.start_line), ("end_line", v.end_line),
                           ("severity", v.severity.value), ("cwe_id", v.cwe_id), ("verdict", v.verdict.value)):
            if f.get(field) != val:
                errors.append(f"finding {fid}: {field} differs from validated result")
        if abs(float(f.get("confidence", -1)) - round(v.confidence, 2)) > 0.011:
            errors.append(f"finding {fid}: confidence differs from validated result")
    for fid in set(open_v) - seen:
        errors.append(f"validated finding {fid} is missing from the report")

    checks.append("html_completeness")
    html = content.get("html", b"").decode("utf-8", "replace")
    for fid in seen:
        if fid not in html:
            errors.append(f"html report is missing finding {fid}")

    if repo is not None and workspace_id:
        checks.append("paths_and_lines")
        for fid in list(seen)[:300]:
            v = open_v[fid]
            try:
                r = await repo.call("read_file", {"workspace_id": workspace_id, "path": v.file_path,
                                                  "start_line": v.start_line, "end_line": v.end_line})
                if r["end_line"] < v.end_line or v.start_line > r["total_lines"]:
                    errors.append(f"finding {fid}: line range not present in {v.file_path}")
            except ToolCallError as e:
                errors.append(f"finding {fid}: path {v.file_path} not verifiable ({str(e)[:100]})")

    engine = "local"
    s = get_settings()
    if s.report_validator_engine == "foundry":
        checker = FoundryNarrativeChecker(s)
        if checker.available:
            engine = "local+foundry"
            errors += await checker.check(data["summary"].get("executive_summary", ""), dict(expected))
    return ReportValidation(report_id=report.id, status="REJECTED" if errors else "VALID", errors=errors[:100],
                            checks_run=checks, engine=engine)


async def handle(task: AgentTask) -> dict:
    if task.operation != "validate_report":
        raise AgentFailure("unknown_operation", task.operation)
    p = task.payload
    s = get_settings()
    report = Report.model_validate(p["report"])
    findings = [ValidatedFinding.model_validate(f) for f in p["validated_findings"]]
    repo = McpToolClient(s.mcp_repository_url, "mcp-repository", NAME) if p.get("workspace_id") else None
    result = await validate_report(report, findings, p.get("workspace_id"), repo, fetch=reporting_fetch)
    return {"validation": result.model_dump(mode="json")}


def create_app():
    s = get_settings()
    card = build_agent_card(NAME, "Independently verifies generated reports against validated scan results (counts, "
                                  "paths, lines, severities, integrity). Separately deployable; optional Foundry check.",
                            s.a2a_report_validator_url, "validate_report", "Validate a generated report.")
    return build_agent_app(NAME, card, handle, allowed_callers={"orchestrator"})
