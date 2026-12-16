"""Contract tests for each microservice: its own database, its API, its auth rules and the events it publishes."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import json

import pytest
from fastapi.testclient import TestClient

from codeguardian.bus import get_bus, reset_bus
from codeguardian.common.auth import issue_dev_user_token, issue_service_token
from codeguardian.common.config import reset_settings_cache
from codeguardian.schemas.v1 import Event, EventType, Severity, ValidatedFinding, Verdict, repository_id_for
from codeguardian.storage import get_store, reset_adapters

MODULES = {
    "auth": "codeguardian.services.auth.app", "repository": "codeguardian.services.repository.app",
    "scan": "codeguardian.services.scan.app", "findings": "codeguardian.services.findings.app",
    "memory": "codeguardian.services.memory.app", "reporting": "codeguardian.services.reporting.app",
    "github-integration": "codeguardian.services.github_integration.app",
}


@pytest.fixture
def service(monkeypatch):
    def make(name: str):
        monkeypatch.setenv("SERVICE_NAME", name)
        monkeypatch.setenv("DB_OWNER", name)
        reset_settings_cache()
        reset_adapters()
        reset_bus()
        app = importlib.import_module(MODULES[name]).create_app()
        return TestClient(app), importlib.import_module(MODULES[name])
    yield make
    reset_bus()


def hdr(target: str, caller: str = "gateway", role: str | None = "security_admin", user: str = "alice") -> dict:
    h = {"X-Service-Token": issue_service_token(caller, target)}
    if role:
        h["Authorization"] = f"Bearer {issue_dev_user_token(user, [role])}"
    return h


def drain(subscriber: str) -> list[Event]:
    got, stop = [], asyncio.Event()

    async def handler(e):
        got.append(e)

    async def run():
        t = asyncio.create_task(get_bus().consume(subscriber, handler, stop))
        await asyncio.sleep(0.8)
        stop.set()
        await t
    asyncio.run(run())
    return got


def vf(**kw) -> dict:
    base = dict(scan_id="scan_1", category="injection", severity=Severity.MAJOR, file_path="app/db.py", start_line=3,
                end_line=3, title="SQLi", rule_id="bandit:B608", source_tool="bandit", evidence="cur.execute(q)",
                verdict=Verdict.TRUE_POSITIVE, evidence_verified=True)
    base.update(kw)
    return ValidatedFinding(**base).model_dump(mode="json")


# ------------------------------------------------------------------ auth
def test_auth_service(service):
    c, _ = service("auth")
    assert c.get("/api/v1/me").status_code == 401  # no service token: not callable directly
    tok = c.post("/api/v1/auth/dev-token", json={"user": "bob", "role": "developer"}, headers=hdr("auth", role=None)).json()
    me = c.get("/api/v1/me", headers={**hdr("auth", role=None), "Authorization": f"Bearer {tok['access_token']}"}).json()
    assert me["name"] == "bob" and me["roles"] == ["developer"]
    body = {"group_id": "aad-group-1", "role": "developer"}
    assert c.put("/api/v1/auth/role-mappings", json=body, headers=hdr("auth", role="developer")).status_code == 403
    assert c.put("/api/v1/auth/role-mappings", json=body, headers=hdr("auth")).status_code == 200
    assert c.get("/api/v1/auth/role-mappings", headers=hdr("auth")).json()["items"][0]["role"] == "developer"
    wrong = {"X-Service-Token": issue_service_token("gateway", "scan")}  # token for another service
    assert c.get("/api/v1/auth/role-mappings", headers=wrong).status_code == 401


# ------------------------------------------------------------------ repository
def test_repository_service_registration_and_score_events(service, monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_REPOS", "false")
    c, mod = service("repository")
    r = c.post("/api/v1/repositories", json={"url": "https://github.com/acme/shop"}, headers=hdr("repository", role="developer"))
    assert r.status_code == 201 and r.json()["id"] == repository_id_for("acme", "shop")
    assert c.post("/api/v1/repositories", json={"url": "file:///etc"}, headers=hdr("repository")).status_code == 422
    assert c.post("/api/v1/repositories", json={"url": "https://github.com/a/b"},
                  headers=hdr("repository", role="viewer")).status_code == 403
    rid = r.json()["id"]
    asyncio.run(mod.on_event(Event(event_type=EventType.SCAN_COMPLETED, source="orchestrator", data={
        "scan_id": "scan_x", "repository_id": rid, "workflow_status": "COMPLETED", "scan_type": "FULL",
        "branch": "main", "counts": {"CRITICAL": 1, "MAJOR": 1}})))
    repo = c.get(f"/api/v1/repositories/{rid}", headers=hdr("repository", role="viewer")).json()
    assert repo["security_score"] == 65 and repo["last_scan_id"] == "scan_x"
    # only the gateway and orchestrator may call it
    assert c.get(f"/internal/repositories/{rid}", headers=hdr("repository", caller="scanner")).status_code == 403


# ------------------------------------------------------------------ scan
def test_scan_service_lifecycle_and_events(service):
    c, mod = service("scan")
    repo = {"id": "repo_1", "url": "https://github.com/a/b", "owner": "a", "name": "b"}
    req = {"repository_id": "repo_1", "branch": "main", "scan_type": "FULL"}
    scan = c.post("/internal/scans", json={"request": req, "repository": repo, "requested_by": "alice"},
                  headers=hdr("scan")).json()
    events = drain("orchestrator")
    assert [e.event_type for e in events] == [EventType.SCAN_REQUESTED] and events[0].data["scan_id"] == scan["id"]
    sid = scan["id"]
    o = hdr("scan", caller="orchestrator", role=None)
    assert c.patch(f"/internal/scans/{sid}", json={"workflow_status": "RUNNING"}, headers=o).json()["workflow_status"] == "RUNNING"
    assert c.patch(f"/internal/scans/{sid}", json={"repository_id": "evil"}, headers=o).status_code == 422
    assert c.patch(f"/internal/scans/{sid}", json={"workflow_status": "RUNNING"}, headers=hdr("scan")).status_code == 403
    st = c.put(f"/internal/scans/{sid}/stages/scan", json={"state": "OK"}, headers=o).json()
    assert st["stage_status"]["scan"]["state"] == "OK"
    assert c.post(f"/api/v1/scans/{sid}/approval", json={"decisions": {}, "reason": "0123456789"},
                  headers=hdr("scan")).status_code == 409  # not awaiting approval
    c.patch(f"/internal/scans/{sid}", json={"workflow_status": "AWAITING_APPROVAL"}, headers=o)
    assert c.post(f"/api/v1/scans/{sid}/approval", json={"decisions": {"f": "CONFIRM"}, "reason": "0123456789"},
                  headers=hdr("scan", role="developer")).status_code == 403
    assert c.post(f"/api/v1/scans/{sid}/approval", json={"decisions": {"f": "CONFIRM"}, "reason": "confirmed real"},
                  headers=hdr("scan")).status_code == 202
    assert drain("orchestrator")[0].event_type == EventType.SCAN_RESUME_REQUESTED
    # cancel: security_admin only, with a reason; becomes CANCELLED at once, tells the orchestrator, is audited,
    # and the orchestrator can no longer change its status
    assert c.post(f"/api/v1/scans/{sid}/cancel", json={"reason": "wrong branch"},
                  headers=hdr("scan", role="developer")).status_code == 403
    assert c.post(f"/api/v1/scans/{sid}/cancel", json={"reason": "no"}, headers=hdr("scan")).status_code == 422
    done = c.post(f"/api/v1/scans/{sid}/cancel", json={"reason": "wrong branch"}, headers=hdr("scan"))
    assert done.status_code == 200 and done.json()["workflow_status"] == "CANCELLED"
    assert "Cancelled by alice: wrong branch" in done.json()["error_messages"][-1]
    ev = drain("orchestrator")
    assert [e.event_type for e in ev] == [EventType.SCAN_CANCELLED] and ev[0].data["actor"] == "alice"
    assert any(e.data.get("action") == "scan_cancelled" for e in drain("memory"))
    assert c.patch(f"/internal/scans/{sid}", json={"workflow_status": "COMPLETED"}, headers=o).json()["workflow_status"] == "CANCELLED"
    assert c.post(f"/api/v1/scans/{sid}/cancel", json={"reason": "again please"}, headers=hdr("scan")).status_code == 409
    # pull_request.opened creates the PR scan with the id chosen by the GitHub Integration service, idempotently
    pr_event = Event(event_type=EventType.PULL_REQUEST_OPENED, source="github-integration", data={
        "scan_id": "scan_" + "a" * 20, "pr_number": 5, "head_sha": "b" * 40, "head_ref": "f", "base_sha": "c" * 40,
        "author": "dev", "repository": {"id": "repo_1", "full_name": "a/b", "url": "https://github.com/a/b"}})
    asyncio.run(mod.on_event(pr_event))
    asyncio.run(mod.on_event(pr_event))
    pr_scans = asyncio.run(get_store().query_all("scans", {"pr_number": 5}))
    assert len(pr_scans) == 1 and pr_scans[0]["id"] == "scan_" + "a" * 20


# ------------------------------------------------------------------ findings
def test_findings_service(service):
    c, _ = service("findings")
    o = hdr("findings", caller="orchestrator", role=None)
    f1, f2 = vf(), vf(verdict=Verdict.FALSE_POSITIVE, start_line=9, end_line=9, evidence="x = 1", rule_id="r2")
    assert c.post("/internal/findings/bulk", json={"repository_id": "repo_1", "repository_name": "a/b",
                                                   "findings": [f1, f2]}, headers=o).json() == {"stored": 2}
    bad = {**vf(), "hallucinated": 1}
    assert c.post("/internal/findings/bulk", json={"repository_id": "r", "repository_name": "a/b", "findings": [bad]},
                  headers=o).status_code == 422
    items = c.get("/api/v1/scans/scan_1/findings", headers=hdr("findings", role="viewer")).json()["items"]
    assert [i["finding_id"] for i in items] == [f1["finding_id"]]  # dismissed hidden by default
    fb = c.post(f"/api/v1/findings/{f1['finding_id']}/feedback", json={"type": "FALSE_POSITIVE", "comment": "?"},
                headers=hdr("findings", role="developer"))
    assert fb.status_code == 201 and fb.json()["repository_id"] == "repo_1"
    mem = drain("memory")
    assert {e.event_type for e in mem} == {EventType.FEEDBACK_SUBMITTED, EventType.AUDIT_RECORDED}
    stats = c.post("/internal/stats", json=["scan_1"], headers=hdr("findings")).json()
    assert stats["severity"]["MAJOR"] == 1


# ------------------------------------------------------------------ memory
def test_memory_service_history_hints_audit(service):
    c, mod = service("memory")
    o = hdr("memory", caller="orchestrator", role=None)

    def apply(scan_id, findings, scan_type="FULL", branch="main"):
        return c.post("/internal/history/apply", json={"scan_id": scan_id, "repository_id": "repo1", "scan_type": scan_type,
                                                       "history_branch": branch, "findings": findings}, headers=o).json()

    a, b = vf(evidence="a()"), vf(evidence="b()")
    assert set(apply("s1", [a, b])["statuses"].values()) == {"NEW"}
    moved = vf(evidence="a()", start_line=40, end_line=40)  # same fingerprint, different lines
    assert list(apply("s2", [moved])["statuses"].values()) == ["EXISTING"]
    hist = asyncio.run(get_store().query_all("finding_history", {"repository_id": "repo1"}))
    assert sorted(h["status"] for h in hist) == ["EXISTING", "FIXED"]
    pr = apply("s3", [vf(evidence="a()"), vf(evidence="c()")], scan_type="PR")
    assert sorted(pr["statuses"].values()) == ["EXISTING", "NEW"]
    assert len(asyncio.run(get_store().query_all("finding_history", {"repository_id": "repo1"}))) == 2  # PR = read-only
    asyncio.run(mod.on_event(Event(event_type=EventType.FEEDBACK_SUBMITTED, source="findings", data={
        "id": "fb1", "repository_id": "repo1", "fingerprint": a["fingerprint"], "type": "FALSE_POSITIVE",
        "comment": "test helper", "created_at": "2026-12-14T00:00:00Z"})))
    hints = c.get("/internal/feedback-hints", params={"repository_id": "repo1", "fingerprints": [a["fingerprint"]]},
                  headers=o).json()["hints"]
    assert hints[a["fingerprint"]] == ["FALSE_POSITIVE: test helper"]
    r = c.post("/internal/suppressions", headers=hdr("memory"), json={
        "repository_id": "repo1", "fingerprint": a["fingerprint"], "finding_id": a["finding_id"], "actor": "admin",
        "reason": "accepted risk tracked in SEC-1", "days": 7})
    assert r.status_code == 200
    assert list(apply("s4", [vf(evidence="a()")])["statuses"].values()) == ["SUPPRESSED"]
    audit = c.get("/api/v1/audit", params={"target_id": a["finding_id"]}, headers=hdr("memory", role="viewer")).json()
    assert audit["items"][0]["action"] == "suppress"


# ------------------------------------------------------------------ reporting
def test_reporting_service_storage_and_integrity(service):
    c, _ = service("reporting")
    rep_h = hdr("reporting", caller="reporter", role=None)
    path = "/internal/files/repo_" + "1" * 20 + "/scan_" + "2" * 20 + "/rpt_" + "3" * 20 + ".json"
    stored = c.put(path, content=b'{"a": 1}', headers={**rep_h, "Content-Type": "application/json"}).json()
    assert stored["sha256"] == hashlib.sha256(b'{"a": 1}').hexdigest()
    assert c.put(path.replace("rpt_", "../rpt_"), content=b"x", headers=rep_h).status_code in (404, 422)
    report = {"id": "rpt_" + "3" * 20, "scan_id": "scan_" + "2" * 20, "repository_id": "repo_" + "1" * 20,
              "formats": {"json": stored}}
    assert c.post("/internal/reports", json=report, headers=rep_h).status_code == 201
    assert c.post("/internal/reports", json=report, headers=hdr("reporting")).status_code == 403  # only the reporter
    got = c.get(f"/api/v1/reports/{report['id']}?format=json", headers=hdr("reporting", role="viewer"))
    assert got.status_code == 200 and got.content == b'{"a": 1}'
    # tamper with the stored blob: downloads refuse to serve it
    from codeguardian.storage import get_blob_store
    asyncio.run(get_blob_store().put("reports", stored["blob_uri"].removeprefix("cg-blob://reports/"), b"evil", "x"))
    assert c.get(f"/api/v1/reports/{report['id']}?format=json", headers=hdr("reporting", role="viewer")).status_code == 500


# ------------------------------------------------------------------ github integration
def test_github_integration_webhook(service, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    c, _ = service("github-integration")
    body = json.dumps({"action": "opened", "repository": {"full_name": "acme/shop", "html_url": "https://github.com/acme/shop",
                                                          "default_branch": "main"},
                       "pull_request": {"number": 3, "head": {"sha": "a" * 40, "ref": "f"}, "base": {"sha": "b" * 40},
                                        "user": {"login": "dev"}}}).encode()
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    h = {**hdr("github-integration", role=None), "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d1",
         "X-Hub-Signature-256": sig}
    assert c.post("/webhooks/github", content=body, headers={**h, "X-Hub-Signature-256": "sha256=00"}).status_code == 401
    r = c.post("/webhooks/github", content=body, headers=h)
    assert r.status_code == 202 and r.json()["scan_id"].startswith("scan_")
    assert c.post("/webhooks/github", content=body, headers=h).json()["status"] == "duplicate"
    scan_events = drain("scan")
    assert len(scan_events) == 1 and scan_events[0].data["scan_id"] == r.json()["scan_id"]
    assert scan_events[0].data["repository"]["id"] == repository_id_for("acme", "shop")
    assert [e.event_type for e in drain("repository")] == [EventType.PULL_REQUEST_OPENED]
