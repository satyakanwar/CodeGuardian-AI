"""Report Generator Agent: groups validated findings and writes JSON (canonical), HTML and PDF to Blob storage."""
from __future__ import annotations

import asyncio
import hashlib
from collections import Counter

from codeguardian.a2a_support import AgentFailure, build_agent_app, build_agent_card
from codeguardian.common.config import get_settings
from codeguardian.llm.adapters import get_llm
from codeguardian.reports.render import build_report_data, render_html, render_json, render_pdf
from codeguardian.schemas.v1 import AgentTask, Report, ReportFormat, ValidatedFinding, Verdict, new_id
from codeguardian.services.common.clients import ServiceCallError, ServiceClient

NAME = "reporter"
CONTENT_TYPES = {"json": "application/json", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}


async def handle(task: AgentTask) -> dict:
    if task.operation != "generate":
        raise AgentFailure("unknown_operation", task.operation)
    p = task.payload
    scan, repository = p["scan"], p["repository"]
    findings = [ValidatedFinding.model_validate(f) for f in p["validated_findings"]]
    open_f = [f for f in findings if f.counts_as_open]
    counts = Counter(f.severity.value for f in open_f)
    facts = {"repository": f"{repository['owner']}/{repository['name']}", "commit_sha": scan.get("commit_sha"),
             "scan_type": scan["scan_type"], "counts": dict(counts), "open_findings": len(open_f),
             "false_positives": sum(f.verdict == Verdict.FALSE_POSITIVE and not f.disputed for f in findings)}
    summary = await get_llm().executive_summary(facts)
    report_id = new_id("rpt")
    data = build_report_data(report_id, scan, repository, findings, p.get("tools", []), summary)
    rendered = {"json": render_json(data)}
    rendered["html"], rendered["pdf"] = await asyncio.gather(asyncio.to_thread(render_html, data),
                                                             asyncio.to_thread(render_pdf, data))
    # The Reporting service owns report storage; this agent never touches the blob store directly.
    reporting = ServiceClient("reporting", timeout=120)
    formats = {}
    for fmt, content in rendered.items():
        try:
            stored = await reporting.call("PUT", f"/internal/files/{scan['repository_id']}/{scan['id']}/{report_id}.{fmt}",
                                          content=content, headers={"Content-Type": CONTENT_TYPES[fmt]})
        except ServiceCallError as e:
            raise AgentFailure("report_storage_failed", str(e), retryable=e.status >= 500) from e
        if stored["sha256"] != hashlib.sha256(content).hexdigest():
            raise AgentFailure("report_storage_corrupted", f"{fmt} stored with a different hash", retryable=True)
        formats[fmt] = ReportFormat(**stored)
    report = Report(id=report_id, scan_id=scan["id"], repository_id=scan["repository_id"], formats=formats,
                    summary_counts=data["summary"]["counts"], finding_ids=[f["finding_id"] for f in data["findings"]],
                    attempt=int(p.get("attempt", 1)))
    try:
        await reporting.post("/internal/reports", json=report.model_dump(mode="json"))
    except ServiceCallError as e:
        raise AgentFailure("report_storage_failed", str(e), retryable=e.status >= 500) from e
    return {"report": report.model_dump(mode="json")}


def create_app():
    s = get_settings()
    card = build_agent_card(NAME, "Generates JSON, HTML and PDF security reports from validated findings and stores them "
                                  "in Blob Storage.", s.a2a_reporter_url, "generate_report", "Generate a scan report.")
    return build_agent_app(NAME, card, handle, allowed_callers={"orchestrator"})
