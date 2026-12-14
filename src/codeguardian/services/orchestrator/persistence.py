"""Orchestrator persistence through the owning services (database-per-service).

The orchestrator owns only `agent_runs` and its checkpoints. Everything else is read or written through the
owning service's internal REST API (synchronous, because the workflow needs the result) or published as an event.
Function names are unchanged from the single-database version so the LangGraph graph stays the same.
"""
from __future__ import annotations

from collections import Counter

from pydantic_core import to_jsonable_python

from codeguardian.bus import publish_event
from codeguardian.schemas.v1 import AgentRun, AuditEvent, EventType, Scan, StageState, ValidatedFinding
from codeguardian.services.common.clients import ServiceClient
from codeguardian.storage import get_store


def _jsonable(fields: dict) -> dict:
    return to_jsonable_python(fields)


# ------------------------------------------------------------------ Scan Management service
async def load_scan(scan_id: str) -> Scan:
    return Scan.model_validate(await ServiceClient("scan").get(f"/internal/scans/{scan_id}"))


async def update_scan(scan_id: str, **fields) -> Scan:
    return Scan.model_validate(await ServiceClient("scan").patch(f"/internal/scans/{scan_id}", json=_jsonable(fields)))


async def set_stage(scan_id: str, stage: str, state: StageState, error: str | None = None, attempts: int | None = None) -> None:
    await ServiceClient("scan").put(f"/internal/scans/{scan_id}/stages/{stage}",
                                    json={"state": state.value, "error": error, "attempts": attempts})


# ------------------------------------------------------------------ own data
async def record_agent_run(run: AgentRun) -> None:
    await get_store().upsert("agent_runs", run.model_dump(mode="json"))


# ------------------------------------------------------------------ Memory service
async def audit(event: AuditEvent) -> None:
    await publish_event(EventType.AUDIT_RECORDED, event.model_dump(mode="json"), subject=event.target_id)


async def prior_feedback(repository_id: str, fingerprints: list[str]) -> dict[str, list[str]]:
    if not fingerprints:
        return {}
    res = await ServiceClient("memory").get("/internal/feedback-hints",
                                            params={"repository_id": repository_id, "fingerprints": fingerprints})
    return res["hints"]


async def apply_history(scan: Scan, findings: list[ValidatedFinding], history_branch: str) -> list[ValidatedFinding]:
    res = await ServiceClient("memory").post("/internal/history/apply", json={
        "scan_id": scan.id, "repository_id": scan.repository_id, "scan_type": scan.scan_type.value,
        "history_branch": history_branch, "findings": [f.model_dump(mode="json") for f in findings]})
    statuses = res["statuses"]
    return [f.model_copy(update={"status": statuses[f.finding_id]}) if f.finding_id in statuses else f for f in findings]


# ------------------------------------------------------------------ Findings / Repository / Reporting / GitHub Integration
async def store_findings(findings: list[ValidatedFinding], scan: Scan | None = None) -> None:
    if not findings:
        return
    await ServiceClient("findings", timeout=120).post("/internal/findings/bulk", json={
        "repository_id": scan.repository_id if scan else "", "repository_name": scan.repository_name if scan else "",
        "findings": [f.model_dump(mode="json") for f in findings]})


async def get_repository(repository_id: str) -> dict:
    return await ServiceClient("repository").get(f"/internal/repositories/{repository_id}")


async def set_report_validation(report_id: str, status: str, errors: list[str]) -> dict:
    return await ServiceClient("reporting").patch(f"/internal/reports/{report_id}/validation",
                                                  json={"status": status, "errors": errors})


async def record_pr_review(review: dict) -> None:
    await ServiceClient("github-integration").post("/internal/pr-reviews", json=review)


def severity_counts(findings: list[ValidatedFinding]) -> dict[str, int]:
    c = Counter(f.severity.value for f in findings if f.counts_as_open)
    return {s: c.get(s, 0) for s in ("CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL")}


async def finish_repository(scan: Scan, counts: dict[str, int]) -> None:
    """The Repository service updates last-scan info and the security score from this event."""
    await publish_event(EventType.SCAN_COMPLETED, {
        "scan_id": scan.id, "repository_id": scan.repository_id, "workflow_status": scan.workflow_status.value,
        "scan_type": scan.scan_type.value, "branch": scan.branch, "counts": counts}, subject=scan.id)
