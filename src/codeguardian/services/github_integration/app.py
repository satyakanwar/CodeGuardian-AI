"""GitHub Integration service: webhook intake (HMAC, de-duplication), PR review records, authorised overrides."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
from collections import Counter

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from codeguardian.a2a_support import A2AAgentClient, A2ACallError
from codeguardian.bus import publish_event
from codeguardian.common.auth import Principal
from codeguardian.common.config import get_settings
from codeguardian.policy.engine import OverrideError, check_override, load_policy
from codeguardian.schemas.v1 import (
    AgentTask,
    Decision,
    EventType,
    OverrideRecord,
    PullRequestReview,
    new_id,
    repository_id_for,
    utcnow,
    validate_repo_url,
)
from codeguardian.services.common.app import create_service_app
from codeguardian.services.common.audit import emit_audit
from codeguardian.services.common.clients import ServiceClient
from codeguardian.services.common.http import (
    ApiError,
    PageOut,
    current_user,
    internal_only,
    page_params,
    require,
)
from codeguardian.storage import ConflictError, get_store

log = logging.getLogger(__name__)
NAME = "github-integration"
router = APIRouter(prefix="/api/v1", tags=["pull-requests"])
internal = APIRouter(prefix="/internal", tags=["internal"])
hooks = APIRouter(tags=["webhooks"])
HANDLED_ACTIONS = {"opened", "synchronize", "reopened"}
MAX_BODY = 5 * 1024 * 1024


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256=") or not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


@hooks.post("/webhooks/github", summary="GitHub App webhook (pull_request events)")
async def github_webhook(request: Request):
    body = await request.body()
    if len(body) > MAX_BODY:
        return _err(413, "too_large", "payload too large")
    s = get_settings()
    if not verify_signature(s.github_webhook_secret, body, request.headers.get("x-hub-signature-256")):
        log.warning("webhook signature verification failed")
        return _err(401, "invalid_signature", "signature verification failed")
    delivery = request.headers.get("x-github-delivery", "")
    event = request.headers.get("x-github-event", "")
    if not delivery or len(delivery) > 100:
        return _err(400, "missing_delivery", "X-GitHub-Delivery header required")
    try:
        await get_store().create("webhook_deliveries", {"id": delivery, "event": event, "received_at": utcnow().isoformat()})
    except ConflictError:
        return JSONResponse({"status": "duplicate", "delivery": delivery}, status_code=200)
    if event == "ping":
        return JSONResponse({"status": "pong"})
    payload = json.loads(body)
    if event != "pull_request" or payload.get("action") not in HANDLED_ACTIONS:
        return JSONResponse({"status": "ignored", "event": event, "action": payload.get("action")}, status_code=202)
    repo_p, pr = payload["repository"], payload["pull_request"]
    url = repo_p.get("html_url", "")
    if s.allow_local_repos and repo_p.get("clone_url", "").startswith("file://"):
        url = repo_p["clone_url"]
    try:
        url = validate_repo_url(url, s.allow_local_repos)
    except ValueError as e:
        return _err(422, "invalid_repository", str(e))
    owner, name = repo_p["full_name"].split("/", 1)
    rid = repository_id_for(owner, name)
    scan_id = "scan_" + hashlib.sha256(delivery.encode()).hexdigest()[:20]  # deterministic per delivery
    await publish_event(EventType.PULL_REQUEST_OPENED, {
        "scan_id": scan_id, "action": payload["action"], "delivery": delivery, "pr_number": pr["number"],
        "head_sha": pr["head"]["sha"], "head_ref": pr["head"]["ref"], "base_sha": pr["base"]["sha"],
        "author": (pr.get("user") or {}).get("login", "unknown"),
        "repository": {"id": rid, "full_name": repo_p["full_name"], "url": url,
                       "default_branch": repo_p.get("default_branch", "main"),
                       "installation_id": (payload.get("installation") or {}).get("id")}}, subject=f"{rid}#{pr['number']}")
    await emit_audit("github", f"webhook_{payload['action']}", "pull_request", f"{rid}#{pr['number']}",
                     after={"scan_id": scan_id, "head_sha": pr["head"]["sha"], "delivery": delivery})
    return JSONResponse({"status": "queued", "scan_id": scan_id}, status_code=202)


@router.get("/pull-requests", response_model=PageOut)
async def list_prs(repository_id: str | None = None, page=Depends(page_params), _: Principal = Depends(current_user)):
    p = await get_store().query("pr_reviews", {"repository_id": repository_id} if repository_id else None,
                                order_by="decided_at", **page)
    return PageOut(items=p.items, next_cursor=p.next_cursor)


@router.get("/pull-requests/{pr_id}")
async def get_pr(pr_id: str, _: Principal = Depends(current_user)):
    r = await get_store().get("pr_reviews", pr_id)
    if not r:
        raise ApiError(404, "not_found", "pull request review not found")
    return r


class OverrideIn(BaseModel):
    decision: Decision
    reason: str = Field(min_length=20, max_length=2000)


@router.post("/pull-requests/{pr_id}/override", summary="Authorised human override (mandatory reason, audited)")
async def override(pr_id: str, body: OverrideIn, request: Request, user: Principal = Depends(require("security_admin"))):
    store = get_store()
    r = await store.get("pr_reviews", pr_id)
    if not r:
        raise ApiError(404, "not_found", "pull request review not found")
    if body.decision not in (Decision.APPROVE, Decision.APPROVE_WITH_WARNING, Decision.BLOCK):
        raise ApiError(422, "invalid_decision", "override decision must be APPROVE, APPROVE_WITH_WARNING or BLOCK")
    review = PullRequestReview.model_validate({k: v for k, v in r.items() if k != "scan_status"})
    try:
        check_override(load_policy(get_settings().pr_policy_file), user.name, user.roles, body.reason, review.pr_author)
    except OverrideError as e:
        raise ApiError(403, "override_denied", str(e)) from e
    rec = OverrideRecord(decision=body.decision, reason=body.reason, actor=user.name)
    found = (await ServiceClient("findings").post("/internal/findings/by-ids", json=review.blocking_finding_ids))["items"]
    findings = [{k: v for k, v in f.items() if k not in ("id", "repository_id", "repository_name")} for f in found]
    task = AgentTask(task_id=new_id("ovr"), scan_id=review.scan_id, correlation_id=getattr(request.state, "correlation_id", "-"),
                     repository_id=review.repository_id, commit_sha=review.commit_sha, agent_name="pr-gate",
                     operation="override", payload={"review": review.model_dump(mode="json"),
                                                     "override": rec.model_dump(mode="json"), "validated_findings": findings})
    s = get_settings()
    try:
        res = await A2AAgentClient(s.a2a_pr_gate_url, "pr-gate", NAME, s.agent_task_timeout_seconds).run(task)
    except A2ACallError as e:
        raise ApiError(502, "gate_unavailable", "PR gate agent could not apply the override") from e
    if res.error:
        raise ApiError(502, "gate_error", res.error.message)
    updated = res.result["review"]
    await store.upsert("pr_reviews", updated)
    await publish_event(EventType.PR_DECISION_OVERRIDDEN, {"scan_id": review.scan_id, "decision": body.decision.value},
                        subject=pr_id)
    await emit_audit(user.name, "pr_override", "pull_request", f"{review.repository_id}#{review.pr_number}",
                     reason=body.reason, before={"decision": r["decision"]},
                     after={"decision": body.decision.value, "commit_sha": review.commit_sha})
    return updated


@internal.post("/pr-reviews", dependencies=[Depends(internal_only("orchestrator"))])
async def record_review(review: PullRequestReview):
    doc = review.model_dump(mode="json")
    await get_store().upsert("pr_reviews", doc)
    return doc


@internal.get("/pr-reviews", dependencies=[Depends(internal_only("gateway"))])
async def reviews_for_scan(scan_id: str):
    p = await get_store().query("pr_reviews", {"scan_id": scan_id}, order_by="decided_at", limit=1)
    return {"items": p.items}


@internal.get("/stats", dependencies=[Depends(internal_only("gateway"))])
async def stats():
    latest: dict[str, dict] = {}
    for r in await get_store().query_all("pr_reviews", order_by="decided_at", max_items=10000):
        latest.setdefault(f"{r['repository_id']}#{r['pr_number']}", r)
    c = Counter(r["decision"] for r in latest.values())
    return {"prs_blocked": c["BLOCK"] + c["PENDING_REVIEW"], "prs_passed": c["APPROVE"] + c["APPROVE_WITH_WARNING"]}


def create_app():
    # /webhooks/github is called by GitHub through the gateway with the gateway's service token.
    return create_service_app(NAME, [router, internal, hooks], allowed_callers={"gateway", "orchestrator"},
                              description="GitHub webhooks, PR security reviews and overrides.")
