"""API Gateway: the single public backend entry point for the frontend and GitHub.

* authenticates users (stateless JWT check) before anything reaches a service;
* routes /api/v1/* to the owning service, adding a service token and forwarding the user token;
* composes cross-service views (scan detail, PR detail, dashboard ...) so domain services never call each other;
* passes GitHub webhooks through byte-for-byte (the GitHub Integration service verifies the HMAC).
Paths and response shapes are identical to the former monolithic API, so the frontend is unchanged.
"""
from __future__ import annotations

import asyncio
import logging
import os

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from codeguardian.common.auth import AuthError, Principal, verify_user_token
from codeguardian.common.config import get_settings
from codeguardian.policy.engine import load_policy
from codeguardian.schemas.v1 import ScanRequest
from codeguardian.services.common.clients import (
    SERVICE_URL_SETTINGS,
    ServiceCallError,
    ServiceClient,
    service_url,
)
from codeguardian.services.common.http import ApiError, PageOut, install_common, page_params, require

log = logging.getLogger(__name__)
NAME = "gateway"
SEVS = ("CRITICAL", "MAJOR", "MINOR", "INFORMATIONAL")
PUBLIC_API = {"/api/v1/auth/dev-token"}
FORWARD_REQUEST_HEADERS = ("content-type", "x-hub-signature-256", "x-github-event", "x-github-delivery")
FORWARD_RESPONSE_HEADERS = ("content-type", "content-disposition", "content-security-policy")

# first path segment after /api/v1 -> owning service
ROUTES = {
    "auth": "auth", "me": "auth", "repositories": "repository", "scans": "scan", "findings": "findings",
    "feedback": "findings", "reports": "reporting", "pull-requests": "github-integration", "knowledge": "knowledge",
    "agents": "orchestrator", "memory": "memory", "audit": "memory",
}

compose = APIRouter(prefix="/api/v1")


def user_token(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h.split(" ", 1)[1] if h.lower().startswith("bearer ") else ""


def svc(target: str, request: Request, timeout: float = 30) -> ServiceClient:
    return ServiceClient(target, user_token=user_token(request) or None, timeout=timeout)


def target_for(path: str) -> str | None:
    parts = path.removeprefix("/api/v1/").split("/")
    if parts[0] == "scans" and len(parts) >= 3 and parts[2] == "findings":
        return "findings"
    return ROUTES.get(parts[0])


async def proxy(request: Request, target: str, path: str) -> Response:
    body = await request.body()
    headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
    try:
        r = await svc(target, request, timeout=120).raw(request.method, path, params=list(request.query_params.multi_items()),
                                                        content=body or None, headers=headers)
    except ServiceCallError as e:
        return JSONResponse({"error": {"code": e.code, "message": e.message,
                                       "correlation_id": getattr(request.state, "correlation_id", "-")}}, status_code=e.status)
    out = {k: v for k, v in r.headers.items() if k.lower() in FORWARD_RESPONSE_HEADERS}
    return Response(r.content, status_code=r.status_code, headers=out)


# ------------------------------------------------------------------ composed views
@compose.post("/scans", status_code=202, tags=["scans"], summary="Queue a scan (runs asynchronously)")
async def create_scan(body: ScanRequest, request: Request, user: Principal = Depends(require("developer"))):
    if body.repository_id:
        repo = await svc("repository", request).get(f"/internal/repositories/{body.repository_id}")
    else:
        repo = await svc("repository", request).post("/internal/repositories/ensure", json={"url": body.repository_url})
    scan = await svc("scan", request).post("/internal/scans", json={
        "request": body.model_dump(mode="json"), "repository": repo, "requested_by": user.name})
    return {"scan_id": scan["id"], "status": scan["workflow_status"], "correlation_id": scan["correlation_id"]}


@compose.get("/scans/{scan_id}", tags=["scans"])
async def scan_detail(scan_id: str, request: Request, _: Principal = Depends(require("viewer"))):
    scan = await svc("scan", request).get(f"/api/v1/scans/{scan_id}")
    runs, report, review = await asyncio.gather(
        svc("orchestrator", request).get("/api/v1/agents/runs", params={"scan_id": scan_id, "limit": 200}),
        svc("reporting", request).get("/internal/reports", params={"scan_id": scan_id}),
        svc("github-integration", request).get("/internal/pr-reviews", params={"scan_id": scan_id}))
    return {**scan, "agent_runs": list(reversed(runs["items"])), "report": (report["items"] or [None])[0],
            "pr_review": (review["items"] or [None])[0]}


@compose.get("/repositories/{repo_id}", tags=["repositories"])
async def repository_detail(repo_id: str, request: Request, _: Principal = Depends(require("viewer"))):
    repo, scans = await asyncio.gather(svc("repository", request).get(f"/api/v1/repositories/{repo_id}"),
                                       svc("scan", request).get("/api/v1/scans", params={"repository_id": repo_id,
                                                                                         "limit": 20}))
    return {**repo, "recent_scans": scans["items"]}


@compose.get("/findings", response_model=PageOut, tags=["findings"], summary="Open findings across latest scans")
async def open_findings(request: Request, severity: str | None = None, repository_id: str | None = None,
                        page=Depends(page_params), _: Principal = Depends(require("viewer"))):
    params = {"repository_id": repository_id} if repository_id else {}
    latest = (await svc("scan", request).get("/internal/scans", params=params))["items"]
    res = await svc("findings", request).post("/internal/findings/query", params={"limit": page["limit"],
                                                                                  **({"cursor": page["cursor"]} if page["cursor"] else {})},
                                              json={"scan_ids": [s["id"] for s in latest], "severity": severity})
    return PageOut(**res)


@compose.get("/findings/{finding_id}", tags=["findings"])
async def finding_detail(finding_id: str, request: Request, _: Principal = Depends(require("viewer"))):
    f = await svc("findings", request).get(f"/api/v1/findings/{finding_id}")
    scan, history = await asyncio.gather(
        svc("scan", request).get(f"/internal/scans/{f['scan_id']}"),
        svc("memory", request).get("/api/v1/memory/history", params={"repository_id": f.get("repository_id", ""),
                                                                     "fingerprint": f["fingerprint"]}))
    keys = ("id", "repository_name", "branch", "commit_sha", "scan_type", "pr_number")
    return {**f, "scan": {k: scan.get(k) for k in keys}, "history": history["items"]}


class SuppressIn(BaseModel):
    reason: str = Field(min_length=20, max_length=2000)
    days: int = Field(default=30, ge=1, le=365)


@compose.post("/findings/{finding_id}/suppress", tags=["findings"], summary="Explicitly suppress (security_admin, expires)")
async def suppress(finding_id: str, body: SuppressIn, request: Request, user: Principal = Depends(require("security_admin"))):
    f = await svc("findings", request).get(f"/api/v1/findings/{finding_id}")
    return await svc("memory", request).post("/internal/suppressions", json={
        "repository_id": f.get("repository_id", ""), "fingerprint": f["fingerprint"], "finding_id": finding_id,
        "actor": user.name, "reason": body.reason, "days": body.days})


@compose.get("/pull-requests", response_model=PageOut, tags=["pull-requests"])
async def list_prs(request: Request, repository_id: str | None = None, page=Depends(page_params),
                   _: Principal = Depends(require("viewer"))):
    params = {"limit": page["limit"], **({"cursor": page["cursor"]} if page["cursor"] else {}),
              **({"repository_id": repository_id} if repository_id else {})}
    res = await svc("github-integration", request).get("/api/v1/pull-requests", params=params)
    scans = await asyncio.gather(*(svc("scan", request).get(f"/internal/scans/{r['scan_id']}") for r in res["items"]),
                                 return_exceptions=True)
    items = [{**r, "scan_status": s.get("workflow_status") if isinstance(s, dict) else None}
             for r, s in zip(res["items"], scans, strict=True)]
    return PageOut(items=items, next_cursor=res["next_cursor"])


@compose.get("/pull-requests/{pr_id}", tags=["pull-requests"])
async def pr_detail(pr_id: str, request: Request, _: Principal = Depends(require("viewer"))):
    r = await svc("github-integration", request).get(f"/api/v1/pull-requests/{pr_id}")
    findings, audit, scan = await asyncio.gather(
        svc("findings", request).post("/internal/findings/by-ids", json=r["blocking_finding_ids"] + r["warning_finding_ids"]),
        svc("memory", request).get("/api/v1/audit", params={"target_id": f"{r['repository_id']}#{r['pr_number']}",
                                                            "limit": 50}),
        svc("scan", request).get(f"/internal/scans/{r['scan_id']}"))
    return {**r, "findings": findings["items"], "audit": audit["items"], "scan_status": scan.get("workflow_status")}


@compose.get("/dashboard/summary", tags=["dashboard"])
async def dashboard(request: Request, _: Principal = Depends(require("viewer"))):
    latest = (await svc("scan", request).get("/internal/scans"))["items"]
    repos, scans, f, mem, prs = await asyncio.gather(
        svc("repository", request).get("/internal/stats"), svc("scan", request).get("/internal/stats"),
        svc("findings", request).post("/internal/stats", json=[s["id"] for s in latest]),
        svc("memory", request).get("/internal/stats"), svc("github-integration", request).get("/internal/stats"))
    sev = f["severity"]
    return {
        "total_repositories": repos["total_repositories"], "total_scans": scans["total_scans"],
        "critical": sev["CRITICAL"], "major": sev["MAJOR"], "minor": sev["MINOR"], "informational": sev["INFORMATIONAL"],
        "open_findings": sum(sev.values()), "fixed_findings": mem["fixed_findings"], **prs,
        "severity_distribution": [{"severity": k, "count": sev[k]} for k in SEVS],
        "category_distribution": f["categories"], "scan_activity": scans["scan_activity"],
        "recent_scans": scans["recent_scans"],
    }


@compose.get("/settings", tags=["settings"])
async def settings_view(_: Principal = Depends(require("viewer"))):
    s = get_settings()
    policy = load_policy(s.pr_policy_file)
    return {
        "app_env": s.app_env, "adapter_mode": s.adapter_mode, "blob_mode": s.blob_mode or s.adapter_mode,
        "llm_mode": s.llm_mode, "rag_mode": s.rag_mode,
        "github_mode": s.github_mode, "auth_mode": s.auth_mode, "report_validator_engine": s.report_validator_engine,
        "event_bus_mode": s.event_bus_mode, "check_name": s.github_check_name,
        "limits": {"max_repo_size_mb": s.max_repo_size_mb, "max_files": s.max_files, "max_file_size_kb": s.max_file_size_kb,
                   "scan_timeout_seconds": s.scan_timeout_seconds, "pr_scan_timeout_seconds": s.pr_scan_timeout_seconds,
                   "max_retries": s.max_retries},
        "policy": policy.model_dump(mode="json"),
        "mock_components": [n for n, on in [("LLM", s.llm_mode == "mock"), ("RAG retriever", s.rag_mode == "local"),
                                            ("GitHub", s.github_mode == "mock"),
                                            ("database", s.adapter_mode == "local"),
                                            ("report storage", (s.blob_mode or s.adapter_mode) == "local"),
                                            ("event bus", s.event_bus_mode == "local"),
                                            ("user auth", s.auth_mode == "dev")] if on],
    }


@compose.get("/agents/status", tags=["agents"], summary="Health of every microservice, agent and MCP server")
async def agents_status(_: Principal = Depends(require("viewer"))):
    s = get_settings()
    targets = {name: service_url(name) for name in SERVICE_URL_SETTINGS}
    targets |= {"scanner": s.a2a_scanner_url, "validator": s.a2a_validator_url, "reporter": s.a2a_reporter_url,
                "report-validator": s.a2a_report_validator_url, "pr-gate": s.a2a_pr_gate_url,
                "mcp-repository": s.mcp_repository_url.removesuffix("/mcp"),
                "mcp-analysis": s.mcp_analysis_url.removesuffix("/mcp"), "mcp-github": s.mcp_github_url.removesuffix("/mcp")}
    agents = {"scanner", "validator", "reporter", "report-validator", "pr-gate"}

    async def probe(c: httpx.AsyncClient, name: str, url: str) -> dict:
        entry = {"name": name, "url": url, "healthy": False, "ready": None, "card": None}
        try:
            entry["healthy"] = (await c.get(url.rstrip("/") + "/health")).status_code == 200
            entry["ready"] = (await c.get(url.rstrip("/") + "/ready")).json()
            if name in agents:
                card = (await c.get(url.rstrip("/") + "/.well-known/agent-card.json")).json()
                entry["card"] = {k: card.get(k) for k in ("name", "description", "version", "skills")}
        except (httpx.HTTPError, ValueError):
            pass
        return entry

    async with httpx.AsyncClient(timeout=3) as c:
        services = await asyncio.gather(*(probe(c, n, u) for n, u in targets.items()))
    return {"services": list(services)}


# ------------------------------------------------------------------ app
def create_app() -> FastAPI:
    app = FastAPI(title="CodeGuardian AI API Gateway", version="2.0.0",
                  description="Single entry point. All /api/v1 endpoints require a bearer token (except dev sign-in).",
                  docs_url="/docs", openapi_url="/openapi.json")
    origins = [o for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o]
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST", "PUT", "PATCH"],
                       allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"], allow_credentials=False)
    install_common(app, NAME, None)

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/v1/") and path not in PUBLIC_API and request.method != "OPTIONS":
            try:
                verify_user_token(user_token(request))
            except AuthError:
                return JSONResponse({"error": {"code": "unauthorized", "message": "missing or invalid bearer token",
                                               "correlation_id": getattr(request.state, "correlation_id", "-")}},
                                    status_code=401)
        return await call_next(request)

    @app.get("/health", tags=["health"])
    async def health():
        return {"status": "ok", "service": NAME}

    @app.get("/ready", tags=["health"])
    async def ready():
        async with httpx.AsyncClient(timeout=2) as c:
            names = list(SERVICE_URL_SETTINGS)
            results = await asyncio.gather(*(c.get(service_url(n) + "/health") for n in names), return_exceptions=True)
        checks = {n: not isinstance(r, Exception) and r.status_code == 200 for n, r in zip(names, results, strict=True)}
        ok = all(checks.values())
        return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)

    app.include_router(compose)

    @app.post("/webhooks/github", tags=["webhooks"], summary="GitHub webhook pass-through")
    async def webhook(request: Request):
        return await proxy(request, "github-integration", "/webhooks/github")

    @app.api_route("/api/v1/{path:path}", methods=["GET", "POST", "PUT", "PATCH"], include_in_schema=False)
    async def route(path: str, request: Request):
        target = target_for(request.url.path)
        if target is None:
            raise ApiError(404, "not_found", "no such endpoint")
        return await proxy(request, target, request.url.path)

    return app
