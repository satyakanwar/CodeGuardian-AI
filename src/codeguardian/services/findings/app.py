"""Findings service: validated findings per scan and developer feedback (feedback.submitted -> Memory hints)."""
from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ValidationError

from codeguardian.bus import publish_event
from codeguardian.common.auth import Principal
from codeguardian.schemas.v1 import DeveloperFeedback, DeveloperFeedbackCreate, EventType, ValidatedFinding
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.audit import emit_audit
from codeguardian.services.common.http import (
    ApiError,
    PageOut,
    current_user,
    internal_only,
    page_params,
    require,
)
from codeguardian.storage import get_store

NAME = "findings"
router = APIRouter(prefix="/api/v1", tags=["findings"])
internal = APIRouter(prefix="/internal", tags=["internal"])
SEVS = ("CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL")
EXTRA_FIELDS = ("id", "repository_id", "repository_name")


def _open(doc: dict) -> bool:
    return ValidatedFinding.model_validate({k: v for k, v in doc.items() if k not in EXTRA_FIELDS}).counts_as_open


def _sorted(items: list[dict]) -> list[dict]:
    order = {s: i for i, s in enumerate(SEVS)}
    return sorted(items, key=lambda f: (order[f["severity"]], f.get("repository_name", ""), f["file_path"], f["start_line"]))


def _paginate(items: list[dict], page: dict) -> PageOut:
    start = int(page["cursor"] or 0)
    nxt = str(start + page["limit"]) if start + page["limit"] < len(items) else None
    return PageOut(items=items[start:start + page["limit"]], next_cursor=nxt)


async def _finding(finding_id: str) -> dict:
    doc = await get_store().get("findings", finding_id)
    if not doc:
        raise ApiError(404, "not_found", "finding not found")
    return doc


@router.get("/scans/{scan_id}/findings", response_model=PageOut)
async def scan_findings(scan_id: str, severity: str | None = None, category: str | None = None,
                        include_dismissed: bool = False, page=Depends(page_params), _: Principal = Depends(current_user)):
    filters: dict = {"scan_id": scan_id}
    if severity:
        if severity not in SEVS:
            raise ApiError(422, "invalid_severity", "unknown severity")
        filters["severity"] = severity
    if category:
        filters["category"] = category
    items = await get_store().query_all("findings", filters, max_items=5000)
    if not include_dismissed:
        items = [f for f in items if _open(f)]
    return _paginate(_sorted(items), page)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, _: Principal = Depends(current_user)):
    f = await _finding(finding_id)
    feedback = await get_store().query_all("feedback", {"repository_id": f.get("repository_id", ""),
                                                        "fingerprint": f["fingerprint"]}, max_items=100)
    return {**f, "feedback": feedback}


@router.post("/findings/{finding_id}/feedback", status_code=201,
             summary="Developer feedback (a hint for future validation; never auto-suppresses)")
async def add_feedback(finding_id: str, body: DeveloperFeedbackCreate, user: Principal = Depends(require("developer"))):
    f = await _finding(finding_id)
    fb = DeveloperFeedback(finding_id=finding_id, fingerprint=f["fingerprint"], repository_id=f.get("repository_id", ""),
                           scan_id=f["scan_id"], user_id=user.name, type=body.type, comment=body.comment)
    doc = fb.model_dump(mode="json")
    await get_store().upsert("feedback", doc)
    await publish_event(EventType.FEEDBACK_SUBMITTED, doc, subject=finding_id)
    await emit_audit(user.name, "feedback", "finding", finding_id, after={"type": body.type.value})
    return doc


@router.get("/feedback", response_model=PageOut)
async def list_feedback(page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("feedback", order_by="created_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


class BulkIn(BaseModel):
    repository_id: str
    repository_name: str
    findings: list[dict]


@internal.post("/findings/bulk", dependencies=[Depends(internal_only("orchestrator"))])
async def bulk(body: BulkIn):
    store = get_store()
    try:  # strict validation at the service boundary: reject the whole batch if any finding is malformed
        validated = [ValidatedFinding.model_validate(f) for f in body.findings]
    except ValidationError as e:
        raise ApiError(422, "invalid_finding", str(e)[:500]) from e
    for vf in validated:
        await store.upsert("findings", {"id": vf.finding_id, **vf.model_dump(mode="json"),
                                        "repository_id": body.repository_id, "repository_name": body.repository_name})
    return {"stored": len(body.findings)}


class QueryIn(BaseModel):
    scan_ids: list[str]
    severity: str | None = None
    open_only: bool = True


@internal.post("/findings/query", dependencies=[Depends(internal_only("gateway"))])
async def query(body: QueryIn, limit: int = 50, cursor: str | None = None):
    items = []
    for sid in body.scan_ids[:500]:
        for f in await get_store().query_all("findings", {"scan_id": sid}, max_items=5000):
            if (not body.open_only or _open(f)) and (not body.severity or f["severity"] == body.severity):
                items.append(f)
    return _paginate(_sorted(items), {"limit": min(max(limit, 1), 500), "cursor": cursor}).model_dump()


@internal.post("/findings/by-ids", dependencies=[Depends(internal_only("gateway", "github-integration"))])
async def by_ids(ids: list[str]):
    out = []
    for fid in ids[:500]:
        doc = await get_store().get("findings", fid)
        if doc:
            out.append(doc)
    return {"items": out}


@internal.post("/stats", dependencies=[Depends(internal_only("gateway"))])
async def stats(scan_ids: list[str]):
    sev: Counter = Counter()
    cats: Counter = Counter()
    for sid in scan_ids[:500]:
        for f in await get_store().query_all("findings", {"scan_id": sid}, max_items=5000):
            if _open(f):
                sev[f["severity"]] += 1
                cats[f["category"]] += 1
    return {"severity": {s: sev[s] for s in SEVS}, "categories": [{"category": k, "count": v} for k, v in cats.most_common(12)]}


def create_app():
    return create_service_app(NAME, [router, internal], allowed_callers={"gateway", "orchestrator", "github-integration"},
                              description="Validated findings and developer feedback.")
