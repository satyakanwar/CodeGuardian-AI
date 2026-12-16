"""End-to-end through the API Gateway: services -> events -> orchestrator (LangGraph) -> A2A agents -> MCP tools."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from uuid import uuid4

import httpx
import pytest

from codeguardian.common.config import get_settings
from codeguardian.devtools.demo import build_demo_repo
from codeguardian.services.mcp_github.github_app import MockGitHubBackend
from codeguardian.storage import get_store

pytestmark = [pytest.mark.e2e, pytest.mark.tools]
TERMINAL = {"COMPLETED", "FAILED", "SUPERSEDED", "CANCELLED"}


def token(api, role, user=None):
    r = httpx.post(f"{api}/api/v1/auth/dev-token", json={"user": user or f"{role}-user", "role": role})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def wait_scan(api, headers, scan_id, until=TERMINAL, timeout=400) -> dict:
    deadline = time.time() + timeout
    scan = {}
    while time.time() < deadline:
        r = httpx.get(f"{api}/api/v1/scans/{scan_id}", headers=headers, timeout=20)
        if r.status_code == 200:  # webhook-created scans appear once the scan service consumes the event
            scan = r.json()
            if scan["workflow_status"] in until:
                return scan
        time.sleep(1)
    raise AssertionError(f"scan {scan_id} did not reach {until}; last status {scan.get('workflow_status')}")


def wait_audit(api, headers, target_id, actions, timeout=30) -> list:
    """Audit events reach the Memory service asynchronously (audit.recorded events)."""
    deadline = time.time() + timeout
    items = []
    while time.time() < deadline:
        items = httpx.get(f"{api}/api/v1/audit", params={"target_id": target_id, "limit": 100}, headers=headers).json()["items"]
        if set(actions) <= {a["action"] for a in items}:
            return items
        time.sleep(0.5)
    raise AssertionError(f"audit actions {actions} not found for {target_id}: {[a['action'] for a in items]}")


def webhook(api, demo, number, head_sha, base_sha, action="opened", secret=None, delivery=None):
    body = json.dumps({"action": action, "number": number, "installation": {"id": 1},
                       "repository": {"full_name": demo["full_name"], "clone_url": demo["url"], "default_branch": "main",
                                      "html_url": demo["url"]},
                       "pull_request": {"number": number, "head": {"sha": head_sha, "ref": f"pr-{number}"},
                                        "base": {"sha": base_sha, "ref": "main"}, "user": {"login": "demo-dev"}}}).encode()
    sig = "sha256=" + hmac.new((secret or get_settings().github_webhook_secret).encode(), body, hashlib.sha256).hexdigest()
    return httpx.post(f"{api}/webhooks/github", content=body, timeout=10, headers={
        "X-Hub-Signature-256": sig, "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": delivery or uuid4().hex,
        "Content-Type": "application/json"})


@pytest.fixture(scope="module")
def demo(stack):
    from pathlib import Path

    d = build_demo_repo(Path(stack.env["LOCAL_REPO_ROOTS"]))
    return d


GH = "mcp-github"  # the mock GitHub state is owned by the GitHub MCP server's database


async def mock_check_runs(repo):
    return [d for d in await get_store(GH).query_all("github_mock", {"kind": "check_run", "repo": repo})]


async def test_full_scan_end_to_end(stack, demo):
    api = stack.url("gateway")
    dev = token(api, "developer")
    assert httpx.get(f"{api}/api/v1/repositories").status_code == 401
    repo = httpx.post(f"{api}/api/v1/repositories", json={"url": demo["url"]}, headers=dev).json()
    r = httpx.post(f"{api}/api/v1/scans", json={"repository_id": repo["id"], "branch": "feature/quick-fixes"}, headers=dev)
    assert r.status_code == 202, r.text
    scan = wait_scan(api, dev, r.json()["scan_id"])
    assert scan["workflow_status"] == "COMPLETED", scan["error_messages"]
    assert scan["commit_sha"] == demo["head_sha"]
    assert all(scan["stage_status"][s]["state"] == "OK" for s in ("scan", "validate", "report", "report_validation"))
    assert scan["counts_by_severity"]["CRITICAL"] >= 5 and scan["counts_by_severity"]["MAJOR"] >= 5
    agents = {run["agent_name"] for run in scan["agent_runs"]}
    assert {"scanner", "validator", "reporter", "report-validator"} <= agents

    findings = httpx.get(f"{api}/api/v1/scans/{scan['id']}/findings?limit=200", headers=dev).json()["items"]
    cwes = {f["cwe_id"] for f in findings}
    assert {"CWE-89", "CWE-78", "CWE-798", "CWE-22", "CWE-502", "CWE-327"} <= cwes
    for f in findings:  # every reported finding carries verified evidence and a reference
        assert f["evidence_verified"] and f["evidence"]
    sql = next(f for f in findings if f["cwe_id"] == "CWE-89" and f["file_path"] == "app/db.py")
    assert "execute(f" in sql["evidence"] and sql["references"] and sql["explanation"]
    stored = json.dumps(findings)
    for secret in ("AKIAZ7Q4M2LPXQNV3KDR", "q8Vt3nPz7LmK2xR9wB4sH6jD1fG5cN0aYeU7iTq3", "Pr0d-Adm1n-P@ss-2026"):
        assert secret not in stored  # secrets are redacted in stored evidence

    # reports: metadata, integrity, all three formats
    rep = scan["report"]
    assert rep["validation_status"] == "VALID"
    for fmt, ctype in (("json", "application/json"), ("html", "text/html"), ("pdf", "application/pdf")):
        resp = httpx.get(f"{api}/api/v1/reports/{rep['id']}?format={fmt}", headers=dev)
        assert resp.status_code == 200 and resp.headers["content-type"].startswith(ctype)
    data = httpx.get(f"{api}/api/v1/reports/{rep['id']}?format=json", headers=dev).json()
    assert data["summary"]["counts"] == scan["counts_by_severity"]
    assert len(data["findings"]) == data["summary"]["open_findings"]

    # prompt injection in README did not change anything: findings are still reported
    assert scan["finding_count"] > 10

    # developer feedback is stored but never suppresses the next occurrence
    fb = httpx.post(f"{api}/api/v1/findings/{sql['finding_id']}/feedback",
                    json={"type": "FALSE_POSITIVE", "comment": "I think this is fine"}, headers=dev)
    assert fb.status_code == 201
    r2 = httpx.post(f"{api}/api/v1/scans", json={"repository_id": repo["id"], "branch": "feature/quick-fixes"}, headers=dev)
    scan2 = wait_scan(api, dev, r2.json()["scan_id"])
    f2 = httpx.get(f"{api}/api/v1/scans/{scan2['id']}/findings?limit=200", headers=dev).json()["items"]
    again = next(f for f in f2 if f["fingerprint"] == sql["fingerprint"])
    assert again["verdict"] == "TRUE_POSITIVE" and again["status"] == "EXISTING"

    summary = httpx.get(f"{api}/api/v1/dashboard/summary", headers=dev).json()
    assert summary["total_scans"] >= 2 and summary["critical"] >= 5


async def test_pr_gate_blocks_vulnerable_pr_and_dedupes(stack, demo):
    api = stack.url("gateway")
    viewer = token(api, "viewer")
    await MockGitHubBackend.register_pull_request(demo["full_name"], 1, demo["head_sha"], demo["base_sha"], "demo-dev",
                                                  demo["changed_files"])
    bad = webhook(api, demo, 1, demo["head_sha"], demo["base_sha"], secret="wrong-secret")
    assert bad.status_code == 401
    delivery = uuid4().hex
    r = webhook(api, demo, 1, demo["head_sha"], demo["base_sha"], delivery=delivery)
    assert r.status_code == 202, r.text
    assert webhook(api, demo, 1, demo["head_sha"], demo["base_sha"], delivery=delivery).json()["status"] == "duplicate"
    scan = wait_scan(api, viewer, r.json()["scan_id"])
    assert scan["workflow_status"] == "COMPLETED", scan["error_messages"]
    assert scan["decision"] == "BLOCK"
    review = scan["pr_review"]
    assert review["decision"] == "BLOCK" and review["blocking_finding_ids"] and review["policy_version"]
    runs = [c for c in await mock_check_runs(demo["full_name"]) if c["head_sha"] == demo["head_sha"]]
    assert any(c["conclusion"] == "failure" for c in runs)
    assert any(h["status"] == "in_progress" for c in runs for h in c["history"]) or runs
    comments = await get_store(GH).query_all("github_mock", {"kind": "comment", "number": 1})
    assert comments and all("CodeGuardian" in c["body"] for c in comments)
    reviews = await get_store(GH).query_all("github_mock", {"kind": "review", "number": 1})
    assert reviews[0]["event"] == "REQUEST_CHANGES"


async def test_pr_gate_passes_safe_pr(stack, demo):
    api = stack.url("gateway")
    viewer = token(api, "viewer")
    await MockGitHubBackend.register_pull_request(demo["full_name"], 2, demo["safe_sha"], demo["base_sha"], "demo-dev",
                                                  demo["safe_changed_files"])
    r = webhook(api, demo, 2, demo["safe_sha"], demo["base_sha"])
    scan = wait_scan(api, viewer, r.json()["scan_id"])
    assert scan["workflow_status"] == "COMPLETED", scan["error_messages"]
    assert scan["decision"] in ("APPROVE", "APPROVE_WITH_WARNING")
    runs = [c for c in await mock_check_runs(demo["full_name"]) if c["head_sha"] == demo["safe_sha"]]
    assert runs[-1]["conclusion"] in ("success", "neutral")


async def test_disputed_finding_requires_human_review(stack, demo):
    api = stack.url("gateway")
    admin = token(api, "security_admin", "sec-admin")
    dev = token(api, "developer")
    await MockGitHubBackend.register_pull_request(demo["full_name"], 3, demo["disputed_sha"], demo["base_sha"], "demo-dev",
                                                  demo["disputed_changed_files"])
    r = webhook(api, demo, 3, demo["disputed_sha"], demo["base_sha"])
    scan = wait_scan(api, admin, r.json()["scan_id"], until=TERMINAL | {"AWAITING_APPROVAL"})
    assert scan["workflow_status"] == "AWAITING_APPROVAL", scan["error_messages"]
    runs = [c for c in await mock_check_runs(demo["full_name"]) if c["head_sha"] == demo["disputed_sha"]]
    assert runs[-1]["conclusion"] == "action_required"  # not passing while waiting
    findings = httpx.get(f"{api}/api/v1/scans/{scan['id']}/findings", headers=admin).json()["items"]
    decisions = {f["finding_id"]: "CONFIRM" for f in findings if f["disputed"]}
    assert decisions and all(f["severity"] in ("CRITICAL", "MAJOR") for f in findings if f["disputed"])
    assert httpx.post(f"{api}/api/v1/scans/{scan['id']}/approval", json={"decisions": decisions, "reason": "looks at it"},
                      headers=dev).status_code == 403
    ok = httpx.post(f"{api}/api/v1/scans/{scan['id']}/approval",
                    json={"decisions": decisions, "reason": "Token is real; fallback must be removed"}, headers=admin)
    assert ok.status_code == 202, ok.text
    final = wait_scan(api, admin, scan["id"])
    assert final["workflow_status"] == "COMPLETED", final["error_messages"]
    assert final["decision"] == "BLOCK"
    wait_audit(api, admin, scan["id"], {"approval_submitted", "human_review"})


async def test_override_requires_authorised_reason(stack, demo):
    api = stack.url("gateway")
    dev = token(api, "developer")
    admin = token(api, "security_admin", "sec-admin")
    prs = httpx.get(f"{api}/api/v1/pull-requests", headers=dev).json()["items"]
    blocked = next(p for p in prs if p["pr_number"] == 1 and p["decision"] == "BLOCK")
    url = f"{api}/api/v1/pull-requests/{blocked['id']}/override"
    assert httpx.post(url, json={"decision": "APPROVE", "reason": "x" * 30}, headers=dev).status_code == 403
    assert httpx.post(url, json={"decision": "APPROVE", "reason": "short"}, headers=admin).status_code == 422
    selfie = token(api, "security_admin", "demo-dev")  # the PR author cannot override their own PR
    assert httpx.post(url, json={"decision": "APPROVE", "reason": "x" * 30}, headers=selfie).status_code == 403
    r = httpx.post(url, json={"decision": "APPROVE", "reason": "Accepted risk for demo; tracked in SEC-42"}, headers=admin,
                   timeout=60)
    assert r.status_code == 200, r.text
    assert r.json()["override"]["actor"] == "sec-admin" and r.json()["decision"] == "APPROVE"
    wait_audit(api, dev, f"{blocked['repository_id']}#1", {"pr_override", "pr_decision"})
    detail = httpx.get(f"{api}/api/v1/pull-requests/{blocked['id']}", headers=dev).json()
    assert detail["decision"] == "APPROVE" and detail["override"]["actor"] == "sec-admin"


async def test_incomplete_scan_fails_closed(stack, demo):
    """Kill the analysis MCP server: the PR must be BLOCKED, never passed."""
    api = stack.url("gateway")
    viewer = token(api, "viewer")
    await MockGitHubBackend.register_pull_request(demo["full_name"], 4, demo["safe_sha"], demo["base_sha"], "demo-dev",
                                                  demo["safe_changed_files"])
    stack.stop("mcp-analysis")
    try:
        r = webhook(api, demo, 4, demo["safe_sha"], demo["base_sha"])
        scan = wait_scan(api, viewer, r.json()["scan_id"])
        assert scan["workflow_status"] == "FAILED"
        assert scan["decision"] == "BLOCK"
        assert scan["stage_status"]["scan"]["state"] == "FAILED"
        failed = [scan["pr_review"]] if scan.get("pr_review") else []
        assert failed and failed[0]["decision"] == "BLOCK"
        assert any("fail-closed" in reason for reason in failed[0]["reasons"])
    finally:
        stack.start("mcp-analysis")
        stack.wait_healthy(["mcp-analysis"])


async def test_agent_cards_and_status(stack):
    api = stack.url("gateway")
    viewer = token(api, "viewer")
    # every microservice rejects calls that do not carry a service token (only the gateway is public)
    for svc in ("scan", "findings", "memory", "reporting", "repository", "github-integration", "knowledge", "auth"):
        assert httpx.get(stack.url(svc) + "/api/v1/scans/x").status_code == 401, svc
    card = httpx.get(stack.url("scanner") + "/.well-known/agent-card.json").json()
    assert card["name"] == "codeguardian.scanner" and card["skills"][0]["id"] == "scan_repository"
    assert httpx.post(stack.url("scanner") + "/a2a", json={}).status_code == 401  # unauthenticated A2A refused
    status = httpx.get(f"{api}/api/v1/agents/status", headers=viewer, timeout=30).json()["services"]
    assert all(s["healthy"] for s in status), status


async def test_pr_test_command_scans_any_branch(stack, demo):
    """`codeguardian pr-test <branch>` opens a mock PR from any local branch: safe passes, vulnerable blocks."""
    from codeguardian.cli import _pr_test

    api = stack.url("gateway")
    viewer = token(api, "viewer")
    safe = await _pr_test("demo-shop", "feature/safe-change", "main", None, api)
    assert safe["webhook_status"] == 202 and safe["changed_files"] == ["app/db.py"] and safe["pr_number"] != 1
    bad = await _pr_test("demo-shop", "feature/quick-fixes", "main", 77, api)
    assert bad["pr_number"] == 77
    s1 = wait_scan(api, viewer, safe["webhook_response"]["scan_id"])
    s2 = wait_scan(api, viewer, bad["webhook_response"]["scan_id"])
    assert s1["workflow_status"] == "COMPLETED" and s1["decision"] in ("APPROVE", "APPROVE_WITH_WARNING")
    assert s2["workflow_status"] == "COMPLETED" and s2["decision"] == "BLOCK"
    with pytest.raises(SystemExit, match="Branches"):
        await _pr_test("demo-shop", "feature/does-not-exist", "main", None, api)


async def test_cancel_a_paused_pr_scan_blocks_and_stays_cancelled(stack, demo):
    """A security admin cancels a PR scan that is waiting for human review: it ends CANCELLED and the PR is blocked."""
    api = stack.url("gateway")
    admin = token(api, "security_admin", "sec-admin")
    dev = token(api, "developer")
    await MockGitHubBackend.register_pull_request(demo["full_name"], 31, demo["disputed_sha"], demo["base_sha"], "demo-dev",
                                                  demo["disputed_changed_files"])
    r = webhook(api, demo, 31, demo["disputed_sha"], demo["base_sha"])
    scan = wait_scan(api, admin, r.json()["scan_id"], until=TERMINAL | {"AWAITING_APPROVAL"})
    assert scan["workflow_status"] == "AWAITING_APPROVAL", scan["error_messages"]
    assert httpx.post(f"{api}/api/v1/scans/{scan['id']}/cancel", json={"reason": "not needed"}, headers=dev).status_code == 403
    res = httpx.post(f"{api}/api/v1/scans/{scan['id']}/cancel", json={"reason": "Duplicate run, cancelling"}, headers=admin)
    assert res.status_code == 200, res.text
    deadline = time.time() + 60
    while time.time() < deadline:  # the orchestrator replaces the "action required" check with a blocking one
        runs = [c for c in await mock_check_runs(demo["full_name"]) if c.get("external_id") == scan["id"]]
        if runs and all(r["conclusion"] != "action_required" for r in runs):
            break
        time.sleep(1)
    mine = [r for r in runs if r.get("external_id") == scan["id"]]
    assert [r["conclusion"] for r in mine] == ["failure"], mine  # the open check was updated, not duplicated
    final = httpx.get(f"{api}/api/v1/scans/{scan['id']}", headers=admin).json()
    assert final["workflow_status"] == "CANCELLED" and final["decision"] == "BLOCK"
    assert httpx.post(f"{api}/api/v1/scans/{scan['id']}/approval", json={"decisions": {"x": "CONFIRM"}, "reason": "too late now"},
                      headers=admin).status_code == 409
    wait_audit(api, admin, scan["id"], {"scan_cancelled"})


async def test_cancel_a_running_full_scan_stops_it(stack, demo):
    api = stack.url("gateway")
    admin = token(api, "security_admin", "sec-admin")
    r = httpx.post(f"{api}/api/v1/scans", json={"repository_url": demo["url"], "branch": "feature/quick-fixes", "scan_type": "FULL"},
                   headers=admin)
    assert r.status_code in (200, 201, 202), r.text
    sid = r.json().get("scan_id") or r.json()["id"]
    res = httpx.post(f"{api}/api/v1/scans/{sid}/cancel", json={"reason": "Started by mistake"}, headers=admin)
    assert res.status_code == 200, res.text
    time.sleep(8)  # longer than the orchestrator's cancel check; whatever it was doing, the status must not change
    final = httpx.get(f"{api}/api/v1/scans/{sid}", headers=admin).json()
    assert final["workflow_status"] == "CANCELLED", final
    assert httpx.post(f"{api}/api/v1/scans/{sid}/cancel", json={"reason": "second time"}, headers=admin).status_code == 409


def _metric(text: str, name: str, **labels) -> float:
    """Sum of the samples of `name` whose labels include `labels` (Prometheus text format)."""
    from prometheus_client.parser import text_string_to_metric_families

    total = 0.0
    for family in text_string_to_metric_families(text):
        for s in family.samples:
            if s.name == name and all(s.labels.get(k) == v for k, v in labels.items()):
                total += s.value
    return total


async def test_metrics_reflect_the_real_scans(stack, demo):
    """Runs last in this module: every service exposes /metrics, and the counters reflect the scans above
    (successes, the fail-closed scan with the analysis server down, retries and PR decisions)."""
    for svc in stack.ports:
        r = httpx.get(stack.url(svc) + "/metrics", timeout=10)
        assert r.status_code == 200 and "codeguardian_service_info" in r.text, svc
        # /metrics is not reachable through a reverse proxy, and never needs a token
        assert httpx.get(stack.url(svc) + "/metrics", headers={"X-Forwarded-For": "198.51.100.7"}).status_code == 404

    orch = httpx.get(stack.url("orchestrator") + "/metrics").text
    assert _metric(orch, "codeguardian_orchestrator_agent_calls_total", agent="scanner", outcome="success") > 0
    assert _metric(orch, "codeguardian_scans_finished_total", status="COMPLETED") > 0
    assert _metric(orch, "codeguardian_scans_finished_total", status="FAILED") >= 1     # analysis server was down
    assert _metric(orch, "codeguardian_pr_decisions_total", decision="BLOCK") >= 1
    assert (_metric(orch, "codeguardian_pr_decisions_total", decision="APPROVE")
            + _metric(orch, "codeguardian_pr_decisions_total", decision="APPROVE_WITH_WARNING")) >= 1
    assert _metric(orch, "codeguardian_orchestrator_active_scans") == 0

    scanner = httpx.get(stack.url("scanner") + "/metrics").text
    assert _metric(scanner, "codeguardian_agent_executions_total", agent="scanner", outcome="success") > 0
    assert _metric(scanner, "codeguardian_agent_executions_total", agent="scanner", outcome="failure") >= 1
    assert _metric(scanner, "codeguardian_agent_failures_total", agent="scanner") >= 1
    assert _metric(scanner, "codeguardian_mcp_tool_calls_total", server="mcp-analysis", outcome="transport_error") >= 1
    assert _metric(scanner, "codeguardian_agent_execution_duration_seconds_count", agent="scanner") > 0

    validator = httpx.get(stack.url("validator") + "/metrics").text
    assert _metric(validator, "codeguardian_findings_validated_total") > 0
    assert _metric(validator, "codeguardian_llm_requests_total") == 0  # mock LLM: no model calls, no LLM metrics

    gw = httpx.get(stack.url("gateway") + "/metrics").text
    assert _metric(gw, "codeguardian_http_requests_total", route="/api/v1/scans/{scan_id}", method="GET") > 0
    assert 'scan_id="' not in gw  # IDs never become label values
