"""Scan Management service: scan lifecycle, stage status, superseding, human-review approvals.

Starts work by publishing scan.requested / scan.resume_requested for the orchestrator; never calls it directly.
"""
from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from codeguardian.bus import publish_event
from codeguardian.common.auth import Principal
from codeguardian.schemas.v1 import (
    Event,
    EventType,
    Scan,
    ScanRequest,
    ScanType,
    StageState,
    StageStatus,
    WorkflowStatus,
    utcnow,
)
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.audit import emit_audit
from codeguardian.services.common.http import (
    ApiError,
    PageOut,
    correlation_id,
    current_user,
    internal_only,
    page_params,
    require,
)
from codeguardian.storage import get_store

NAME = "scan"
router = APIRouter(prefix="/api/v1", tags=["scans"])
internal = APIRouter(prefix="/internal", tags=["internal"])
# fields the orchestrator may update
UPDATABLE = {"workflow_status", "commit_sha", "base_sha", "started_at", "completed_at", "counts_by_severity",
             "finding_count", "report_id", "decision", "error_messages", "check_run_id"}


async def _get(scan_id: str) -> dict:
    doc = await get_store().get("scans", scan_id)
    if not doc:
        raise ApiError(404, "not_found", "scan not found")
    return doc


async def supersede_pr_scans(repo_id: str, pr_number: int | None, keep: str | None = None) -> None:
    store = get_store()
    for s in await store.query_all("scans", {"repository_id": repo_id, "pr_number": pr_number, "scan_type": "PR"}):
        if s["id"] != keep and not WorkflowStatus(s["workflow_status"]).terminal:
            s.update(workflow_status=WorkflowStatus.SUPERSEDED.value, completed_at=utcnow().isoformat())
            await store.upsert("scans", s)


async def create_scan(repo: dict, req: ScanRequest, requested_by: str, scan_id: str | None = None) -> dict:
    kwargs = {"id": scan_id} if scan_id else {}
    scan = Scan(repository_id=repo["id"], repository_url=repo["url"], repository_name=f"{repo['owner']}/{repo['name']}",
                branch=req.branch, commit_sha=req.commit_sha, scan_type=req.scan_type, pr_number=req.pr_number,
                requested_by=requested_by, **kwargs)
    doc = scan.model_dump(mode="json")
    if await get_store().get("scans", scan.id):  # idempotent re-delivery
        return await _get(scan.id)
    await get_store().upsert("scans", doc)
    await publish_event(EventType.SCAN_REQUESTED, {"scan_id": scan.id}, subject=scan.id)
    return doc


# ------------------------------------------------------------------ user API
@router.get("/scans", response_model=PageOut)
async def list_scans(repository_id: str | None = None, status: WorkflowStatus | None = None,
                     scan_type: ScanType | None = None, page=Depends(page_params), _: Principal = Depends(current_user)):
    filters = {k: v.value if hasattr(v, "value") else v for k, v in
               {"repository_id": repository_id, "workflow_status": status, "scan_type": scan_type}.items() if v}
    p = await get_store().query("scans", filters, order_by="created_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, _: Principal = Depends(current_user)):
    return await _get(scan_id)


class ApprovalIn(BaseModel):
    decisions: dict[str, str] = Field(description="finding_id -> CONFIRM | DISMISS")
    reason: str = Field(min_length=10, max_length=2000)


@router.post("/scans/{scan_id}/approval", status_code=202, summary="Resolve disputed findings (HITL)")
async def approve(scan_id: str, body: ApprovalIn, cid: str = Depends(correlation_id),
                  user: Principal = Depends(require("security_admin"))):
    scan = await _get(scan_id)
    if scan["workflow_status"] != WorkflowStatus.AWAITING_APPROVAL.value:
        raise ApiError(409, "not_awaiting_approval", "scan is not waiting for human review")
    if any(v not in ("CONFIRM", "DISMISS") for v in body.decisions.values()):
        raise ApiError(422, "invalid_decision", "decisions must be CONFIRM or DISMISS")
    await publish_event(EventType.SCAN_RESUME_REQUESTED, {"scan_id": scan_id, "answer": {
        "decisions": body.decisions, "actor": user.name, "reason": body.reason}}, subject=scan_id)
    await emit_audit(user.name, "approval_submitted", "scan", scan_id, reason=body.reason, after={"decisions": body.decisions})
    return {"scan_id": scan_id, "status": "resume_queued"}


class CancelIn(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


@router.post("/scans/{scan_id}/cancel", summary="Cancel a queued, running or paused scan")
async def cancel(scan_id: str, body: CancelIn, user: Principal = Depends(require("security_admin"))):
    """Marks the scan CANCELLED at once; the orchestrator stops its work within seconds. A cancelled PR scan
    never approves: its decision is BLOCK until a new scan runs."""
    scan = await _get(scan_id)
    status = WorkflowStatus(scan["workflow_status"])
    if status.terminal:
        raise ApiError(409, "already_finished", f"scan is already {status.value}")
    scan.update(workflow_status=WorkflowStatus.CANCELLED.value, completed_at=utcnow().isoformat(),
                error_messages=[*scan.get("error_messages", []), f"Cancelled by {user.name}: {body.reason}"][-20:])
    if scan.get("scan_type") == ScanType.PR.value:
        scan["decision"] = "BLOCK"
    await get_store().upsert("scans", scan)
    await publish_event(EventType.SCAN_CANCELLED, {"scan_id": scan_id, "actor": user.name, "reason": body.reason},
                        subject=scan_id)
    await emit_audit(user.name, "scan_cancelled", "scan", scan_id, reason=body.reason,
                     before={"workflow_status": status.value}, after={"workflow_status": WorkflowStatus.CANCELLED.value})
    return scan


# ------------------------------------------------------------------ internal API
class CreateIn(BaseModel):
    request: ScanRequest
    repository: dict[str, Any]
    requested_by: str


@internal.post("/scans", status_code=202, dependencies=[Depends(internal_only("gateway"))])
async def internal_create(body: CreateIn):
    if body.request.scan_type == ScanType.PR:
        await supersede_pr_scans(body.repository["id"], body.request.pr_number)
    return await create_scan(body.repository, body.request, body.requested_by)


@internal.get("/scans/{scan_id}", dependencies=[Depends(internal_only("gateway", "orchestrator", "github-integration"))])
async def internal_get(scan_id: str):
    return await _get(scan_id)


@internal.patch("/scans/{scan_id}", dependencies=[Depends(internal_only("orchestrator"))])
async def internal_patch(scan_id: str, fields: dict[str, Any]):
    bad = set(fields) - UPDATABLE
    if bad:
        raise ApiError(422, "invalid_fields", f"fields not updatable: {sorted(bad)}")
    doc = await _get(scan_id)
    # a superseded or cancelled scan stays that way, whatever the workflow was doing when it was stopped
    if WorkflowStatus(doc["workflow_status"]).stopped and "workflow_status" in fields:
        fields.pop("workflow_status")
    merged = Scan.model_validate({**doc, **fields}).model_dump(mode="json")
    await get_store().upsert("scans", merged)
    return merged


class StageIn(BaseModel):
    state: StageState
    error: str | None = None
    attempts: int | None = None


@internal.put("/scans/{scan_id}/stages/{stage}", dependencies=[Depends(internal_only("orchestrator"))])
async def internal_stage(scan_id: str, stage: str, body: StageIn):
    doc = await _get(scan_id)
    scan = Scan.model_validate(doc)
    st = scan.stage_status.get(stage, StageStatus())
    now = utcnow()
    scan.stage_status[stage] = st.model_copy(update={
        "state": body.state, "started_at": st.started_at or (now if body.state == StageState.RUNNING else None),
        "finished_at": now if body.state in (StageState.OK, StageState.FAILED, StageState.SKIPPED) else None,
        "error": body.error, "attempts": body.attempts if body.attempts is not None else st.attempts})
    out = scan.model_dump(mode="json")
    await get_store().upsert("scans", out)
    return out


@internal.get("/scans", dependencies=[Depends(internal_only("gateway"))])
async def internal_latest(latest_per_repository: bool = True, workflow_status: str = "COMPLETED",
                          scan_type: str = "FULL", repository_id: str | None = None):
    filters = {"workflow_status": workflow_status, "scan_type": scan_type}
    if repository_id:
        filters["repository_id"] = repository_id
    latest: dict[str, dict] = {}
    for s in await get_store().query_all("scans", filters, order_by="created_at", max_items=5000):
        latest.setdefault(s["repository_id"], s)
    return {"items": list(latest.values())}


@internal.get("/stats", dependencies=[Depends(internal_only("gateway"))])
async def stats():
    scans = await get_store().query_all("scans", order_by="created_at", max_items=10000)
    by_day = Counter(s["created_at"][:10] for s in scans)
    days = [(utcnow() - timedelta(days=i)).date().isoformat() for i in range(13, -1, -1)]
    return {"total_scans": len(scans), "scan_activity": [{"date": d, "scans": by_day.get(d, 0)} for d in days],
            "recent_scans": scans[:10]}


# ------------------------------------------------------------------ events
async def on_event(event: Event) -> None:
    d = event.data
    if event.event_type == EventType.PULL_REQUEST_OPENED:
        r = d["repository"]
        repo = {"id": r["id"], "url": r["url"], "owner": r["full_name"].split("/")[0], "name": r["full_name"].split("/")[1]}
        await supersede_pr_scans(repo["id"], d["pr_number"], keep=d["scan_id"])
        req = ScanRequest(repository_id=repo["id"], branch=d["head_ref"], commit_sha=d["head_sha"],
                          scan_type=ScanType.PR, pr_number=d["pr_number"])
        await create_scan(repo, req, f"github:{d.get('author', 'unknown')}", scan_id=d["scan_id"])
    elif event.event_type == EventType.PR_DECISION_OVERRIDDEN:
        doc = await get_store().get("scans", d["scan_id"])
        if doc:
            doc["decision"] = d["decision"]
            await get_store().upsert("scans", doc)


def create_app():
    return create_service_app(NAME, [router, internal], allowed_callers={"gateway", "orchestrator", "github-integration"},
                              description="Scan lifecycle, stages, superseding and approvals.", consumer=on_event)
