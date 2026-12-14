"""Memory service: long-term memory.

* finding lifecycle history per repository/branch (NEW / EXISTING / FIXED / SUPPRESSED, by fingerprint)
* explicit, expiring suppressions (feedback never suppresses automatically)
* feedback hints for the validator (projection of feedback.submitted events)
* the audit trail (projection of audit.recorded events from every service)
Short-term memory (LangGraph checkpoints) stays with the orchestrator.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from codeguardian.common.auth import Principal
from codeguardian.schemas.v1 import (
    AuditEvent,
    Event,
    EventType,
    FindingHistory,
    FindingStatus,
    ScanType,
    ValidatedFinding,
    utcnow,
)
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.http import ApiError, PageOut, current_user, internal_only, page_params
from codeguardian.storage import get_store

NAME = "memory"
router = APIRouter(prefix="/api/v1", tags=["memory"])
internal = APIRouter(prefix="/internal", tags=["internal"])


def _history_id(repository_id: str, branch: str, fingerprint: str) -> str:
    return "fh_" + hashlib.sha256(f"{repository_id}|{branch}|{fingerprint}".encode()).hexdigest()[:28]


class ApplyIn(BaseModel):
    scan_id: str
    repository_id: str
    scan_type: ScanType
    history_branch: str
    findings: list[dict]


@internal.post("/history/apply", dependencies=[Depends(internal_only("orchestrator"))],
               summary="Classify findings as NEW/EXISTING/SUPPRESSED; FULL scans also update history and mark FIXED")
async def apply_history(body: ApplyIn):
    store = get_store()
    now = utcnow()
    existing = {d["fingerprint"]: d for d in await store.query_all(
        "finding_history", {"repository_id": body.repository_id, "branch": body.history_branch}, max_items=20000)}
    statuses: dict[str, str] = {}
    seen: set[str] = set()
    for raw in body.findings:
        f = ValidatedFinding.model_validate(raw)
        if not f.counts_as_open:
            continue
        seen.add(f.fingerprint)
        h = existing.get(f.fingerprint)
        status = FindingStatus.NEW
        if h:
            until = h.get("suppressed_until")
            still = h["status"] == FindingStatus.SUPPRESSED and (not until or datetime.fromisoformat(until) > now)
            status = FindingStatus.SUPPRESSED if still else FindingStatus.EXISTING
            h.update(last_seen_scan_id=body.scan_id, last_seen_at=now.isoformat(), occurrences=h.get("occurrences", 1) + 1,
                     status=status.value, fixed_at=None, severity=f.severity.value)
        else:
            h = FindingHistory(id=_history_id(body.repository_id, body.history_branch, f.fingerprint),
                               repository_id=body.repository_id, branch=body.history_branch, fingerprint=f.fingerprint,
                               rule_id=f.rule_id, file_path=f.file_path, title=f.title, severity=f.severity,
                               status=FindingStatus.NEW, first_seen_scan_id=body.scan_id, last_seen_scan_id=body.scan_id,
                               first_seen_at=now, last_seen_at=now).model_dump(mode="json")
        if body.scan_type == ScanType.FULL:
            await store.upsert("finding_history", h)
        statuses[f.finding_id] = status.value
    if body.scan_type == ScanType.FULL:
        for fp, h in existing.items():
            if fp not in seen and h["status"] in (FindingStatus.NEW, FindingStatus.EXISTING):
                h.update(status=FindingStatus.FIXED.value, fixed_at=now.isoformat())
                await store.upsert("finding_history", h)
    return {"statuses": statuses}


@internal.get("/feedback-hints", dependencies=[Depends(internal_only("orchestrator"))])
async def feedback_hints(repository_id: str, fingerprints: list[str] = Query(default=[])):
    if not fingerprints:
        return {"hints": {}}
    docs = await get_store().query_all("feedback_hints", {"repository_id": repository_id, "fingerprint": fingerprints},
                                       max_items=2000)
    out: dict[str, list[str]] = {}
    for d in docs:
        out.setdefault(d["fingerprint"], []).append(f"{d['type']}: {d.get('comment', '')}")
    return {"hints": out}


class SuppressIn(BaseModel):
    repository_id: str
    fingerprint: str
    finding_id: str
    actor: str
    reason: str = Field(min_length=20, max_length=2000)
    days: int = Field(default=30, ge=1, le=365)


@internal.post("/suppressions", dependencies=[Depends(internal_only("gateway"))])
async def suppress(body: SuppressIn):
    store = get_store()
    hist = await store.query_all("finding_history", {"repository_id": body.repository_id, "fingerprint": body.fingerprint})
    if not hist:
        raise ApiError(409, "no_history", "finding has no branch history (suppress from a FULL scan finding)")
    until = (utcnow() + timedelta(days=body.days)).isoformat()
    for h in hist:
        before = h["status"]
        h.update(status=FindingStatus.SUPPRESSED.value, suppressed_reason=body.reason, suppressed_until=until,
                 suppressed_by=body.actor)
        await store.upsert("finding_history", h)
        await store.upsert("audit_events", AuditEvent(actor=body.actor, action="suppress", target_type="finding",
                                                      target_id=body.finding_id, reason=body.reason,
                                                      before={"status": before},
                                                      after={"status": "SUPPRESSED", "until": until}).model_dump(mode="json"))
    return {"finding_id": body.finding_id, "suppressed_until": until}


@router.get("/memory/history", summary="Lifecycle history of a finding fingerprint")
async def history(repository_id: str, fingerprint: str, _: Principal = Depends(current_user)):
    return {"items": await get_store().query_all("finding_history", {"repository_id": repository_id,
                                                                     "fingerprint": fingerprint}, max_items=20)}


@router.get("/audit", response_model=PageOut, summary="Audit trail (filter by target)")
async def audit(target_id: str | None = None, page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("audit_events", {"target_id": target_id} if target_id else None,
                                order_by="timestamp", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


@internal.get("/stats", dependencies=[Depends(internal_only("gateway"))])
async def stats():
    return {"fixed_findings": len(await get_store().query_all("finding_history", {"status": "FIXED"}, max_items=100000))}


async def on_event(event: Event) -> None:
    store = get_store()
    if event.event_type == EventType.AUDIT_RECORDED:
        a = AuditEvent.model_validate(event.data)
        await store.upsert("audit_events", a.model_dump(mode="json"))
    elif event.event_type == EventType.FEEDBACK_SUBMITTED:
        d = event.data
        await store.upsert("feedback_hints", {"id": d["id"], "repository_id": d["repository_id"],
                                              "fingerprint": d["fingerprint"], "type": d["type"],
                                              "comment": d.get("comment", ""), "created_at": d["created_at"]})


def create_app():
    return create_service_app(NAME, [router, internal], allowed_callers={"gateway", "orchestrator"},
                              description="Long-term memory: finding history, suppressions, feedback hints, audit trail.",
                              consumer=on_event)
